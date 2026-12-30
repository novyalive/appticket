//! How long the entries of the security record are kept, and their removal once that time has passed
//! (docs/domain-rules.md, "Security record").
//!
//! The database holds the rule: it refuses a retention time outside the limits, and deletes no entry
//! whose time has not passed by its own clock. What is counted and removed here is what has passed by
//! the core's clock and by the database's, so that two clocks some seconds apart are no error.

use std::fmt;
use std::time::Duration;

use serde::Serialize;
use sqlx::{PgExecutor, PgPool};
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::{Concerned, Recording, What};
use crate::advisory_locks::{SECURITY_RECORD_REMOVAL, try_the_turn};
use crate::clock::Clock;
use crate::error::{Error, Result, rule};

/// What only an Administrator does, as its refusals say it.
pub const CHANGE: &str = "change how long the security record is kept";

/// The shortest and the longest retention time, in months; the database holds them too.
const LIMITS: std::ops::RangeInclusive<i32> = 6..=120;

/// How many entries are removed at once, in a transaction of their own.
const BATCH: i64 = 500;

/// How long the entries of the security record are kept.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecurityRecordRetention {
    /// In calendar months, from 6 to 120: 12 unless an Administrator changed it. An entry's time
    /// passes on the same day and hour, by UTC, so many months later, or on the last day of a month
    /// that has no such day.
    pub months: i32,
}

/// What keeping the entries for a time would remove.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecurityRecordRemoval {
    /// How many entries there are now whose time would have passed.
    pub removes: i64,
}

/// Why a shorter time is not set: what was confirmed is not what it removes.
#[derive(Debug)]
pub struct RetentionNotConfirmed {
    months: i32,
    removes: i64,
}

impl fmt::Display for RetentionNotConfirmed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let RetentionNotConfirmed { months, removes } = self;
        write!(
            f,
            "nothing was changed: keeping the security record for {months} months, less than now, \
             removes the entries that are older ({removes} at this moment), which cannot be undone; \
             to confirm it, send that number as removes"
        )
    }
}

/// How long the entries are kept now.
pub async fn current(db: impl PgExecutor<'_>) -> Result<SecurityRecordRetention> {
    let months =
        sqlx::query_scalar("SELECT security_record_retention_months FROM installation_settings")
            .fetch_one(db)
            .await?;
    Ok(SecurityRecordRetention { months })
}

fn check(months: i32) -> Result<()> {
    if LIMITS.contains(&months) {
        return Ok(());
    }
    rule(format!(
        "the security record is kept for {} to {} months",
        LIMITS.start(),
        LIMITS.end()
    ))
}

/// What keeping the entries for `months` would remove at `now`.
pub async fn removal(
    db: impl PgExecutor<'_>,
    months: i32,
    now: OffsetDateTime,
) -> Result<SecurityRecordRemoval> {
    check(months)?;
    let removes = sqlx::query_scalar(
        "SELECT count(*) FROM security_record
         WHERE security_record_retention_passed(at, $1, least($2, now()))",
    )
    .bind(months)
    .bind(now)
    .fetch_one(db)
    .await?;
    Ok(SecurityRecordRemoval { removes })
}

/// Keeps the entries for `months` from now on, with the entry of the change; the same time as before
/// changes nothing and has none. A shorter time takes `confirmed`, how many entries whoever asks knows
/// that it removes: with none, or with fewer than it does remove, nothing changes. The caller checks
/// the agent's role and access.
pub async fn change(
    db: &PgPool,
    recording: Recording<'_>,
    months: i32,
    confirmed: Option<i64>,
) -> Result<()> {
    let agent = recording.by.require_agent(CHANGE)?;
    check(months)?;
    let mut tx = db.begin().await?;
    // Whether they are active and their access, as they are now.
    crate::agents::lock_signed_in(&mut tx, agent)
        .await?
        .require_all(CHANGE)?;
    // Counted before the settings are locked, which sign-ins read: a large record takes a while. A
    // change of the settings meanwhile does not change how many entries are older than `months`.
    let now = recording.clock.now();
    let counted = if months < current(&mut *tx).await?.months {
        Some(removal(&mut *tx, months, now).await?)
    } else {
        None
    };
    let before: i32 = sqlx::query_scalar(
        "SELECT security_record_retention_months FROM installation_settings FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await?;
    if months == before {
        return Ok(());
    }
    if months < before {
        let SecurityRecordRemoval { removes } = match counted {
            Some(counted) => counted,
            // It was no shortening until the time was changed just now.
            None => removal(&mut *tx, months, now).await?,
        };
        if confirmed.is_none_or(|confirmed| confirmed < removes) {
            let refused = RetentionNotConfirmed { months, removes };
            return Err(Error::RetentionNotConfirmed(refused));
        }
    }
    sqlx::query("UPDATE installation_settings SET security_record_retention_months = $1")
        .bind(months)
        .execute(&mut *tx)
        .await?;
    let what = What::RetentionChanged {
        before,
        after: months,
    };
    let entry = super::write(&mut *tx, recording, what, &Concerned::SecurityRecord).await?;
    tx.commit().await?;
    entry.log();
    Ok(())
}

/// Removes the entries whose retention time has passed, again and again, `every` so often.
pub async fn remove_past_every(db: PgPool, clock: Clock, every: Duration) {
    loop {
        remove_past(&db, &clock).await;
        tokio::time::sleep(every).await;
    }
}

/// Removes the entries whose retention time has passed, the oldest first, a batch at a time: what was
/// removed stays so when a later batch fails or the core stops, and the next call goes on from there.
/// A failure is only logged. One core does this at a time: one that comes upon another's batch leaves
/// the rest to it, and comes back at its next round.
pub async fn remove_past(db: &PgPool, clock: &Clock) {
    let mut removed = 0;
    let failure = loop {
        match remove_batch(db, clock.now()).await {
            Ok(0) => break None,
            Ok(entries) => removed += entries,
            Err(error) => break Some(error),
        }
    };
    if removed > 0 {
        tracing::info!(
            entries = removed,
            "removed entries of the security record past their retention time"
        );
    }
    if let Some(error) = failure {
        tracing::warn!(%error, "removing entries of the security record past their retention time failed: trying again later");
    }
}

/// Removes at most [`BATCH`] entries whose time has passed at `now`, and says how many: none also
/// while another core is removing some. The settings are read under a share lock, for as long as this
/// takes: a longer time being set at the same moment comes before all of these or after. With one core
/// at a time that lock is free between two batches, for whoever waits to change the settings.
async fn remove_batch(db: &PgPool, now: OffsetDateTime) -> sqlx::Result<u64> {
    let mut tx = db.begin().await?;
    if !try_the_turn(&mut tx, SECURITY_RECORD_REMOVAL).await? {
        return Ok(0);
    }
    let months: i32 = sqlx::query_scalar(
        "SELECT security_record_retention_months FROM installation_settings FOR SHARE",
    )
    .fetch_one(&mut *tx)
    .await?;
    let removed = sqlx::query(
        "DELETE FROM security_record WHERE id = ANY(ARRAY(
             SELECT id FROM security_record
             WHERE security_record_retention_passed(at, $1, least($2, now()))
             ORDER BY at LIMIT $3))",
    )
    .bind(months)
    .bind(now)
    .bind(BATCH)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(removed)
}
