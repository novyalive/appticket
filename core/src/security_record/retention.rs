//! How long the entries of the activity record are kept, and their removal once that time has passed
//! (docs/domain-rules.md, "Security record"). The entries of security have a time of their own, and those of
//! the other categories share another.
//!
//! The database holds the rule: it refuses a retention time outside the limits, and deletes no entry
//! whose time has not passed by its own clock. What is counted and removed here is what has passed by
//! the core's clock and by the database's, so that two clocks some seconds apart are no error.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::{PgExecutor, PgPool};
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::categories::Category;
use super::{Concerned, Kind, Recording, What};
use crate::advisory_locks::{SECURITY_RECORD_REMOVAL, try_the_turn};
use crate::clock::Clock;
use crate::error::{Error, Result, rule};

/// What only an Administrator does, as its refusals say it.
pub const CHANGE: &str = "change how long the activity record is kept";

/// Which entries have a retention time together.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SecurityRecordEntriesKept)]
pub enum EntriesKept {
    /// The entries of security.
    #[default]
    Security,
    /// Those of all the other categories.
    Others,
}

impl EntriesKept {
    fn of(category: Category) -> EntriesKept {
        match category {
            Category::Security => EntriesKept::Security,
            Category::Configuration | Category::Tickets | Category::Operation => {
                EntriesKept::Others
            }
        }
    }

    fn categories(self) -> Vec<Category> {
        let all = Category::ALL.into_iter();
        all.filter(|category| EntriesKept::of(*category) == self)
            .collect()
    }

    /// The shortest and the longest retention time, in months; the database holds them too.
    fn limits(self) -> std::ops::RangeInclusive<i32> {
        match self {
            EntriesKept::Security => 6..=120,
            EntriesKept::Others => 1..=24,
        }
    }
}

/// As the sentences of the refusals name them.
impl fmt::Display for EntriesKept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            EntriesKept::Security => "the entries of security",
            EntriesKept::Others => "the entries that are not of security",
        })
    }
}

/// How many entries are removed at once, in a transaction of their own.
const BATCH: i64 = 500;

/// How long after an entry told of the entries removed another one may: some may go at every round.
pub(crate) const TOLD_EVERY: time::Duration = time::Duration::hours(24);

/// How long the entries of the activity record are kept.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct SecurityRecordRetention {
    /// Those of security, in calendar months, from 6 to 120: 12 unless an Administrator changed it. An
    /// entry's time passes on the same day and hour, by UTC, so many months later, or on the last day of a
    /// month that has no such day.
    pub months: i32,
    /// Those of the other categories, in calendar months, from 1 to 24: 3 unless an Administrator changed
    /// it.
    pub other_entries_months: i32,
}

impl SecurityRecordRetention {
    fn of(&self, entries: EntriesKept) -> i32 {
        match entries {
            EntriesKept::Security => self.months,
            EntriesKept::Others => self.other_entries_months,
        }
    }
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
    of: EntriesKept,
    months: i32,
    removes: i64,
}

/// `months` in words.
pub(crate) fn in_months(months: i32) -> String {
    format!("{months} {}", if months == 1 { "month" } else { "months" })
}

/// Whether what the core did by itself is told now, the last time having been `told_at`: at most once every
/// [`TOLD_EVERY`], and at once when the clock was put back since.
pub(crate) fn is_told_again(told_at: Option<OffsetDateTime>, now: OffsetDateTime) -> bool {
    told_at.is_none_or(|told_at| !(now - TOLD_EVERY..=now).contains(&told_at))
}

impl fmt::Display for RetentionNotConfirmed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let RetentionNotConfirmed {
            of,
            months,
            removes,
        } = self;
        let months = in_months(*months);
        write!(
            f,
            "nothing was changed: keeping {of} for {months}, less than now, \
             removes the entries that are older ({removes} at this moment), which cannot be undone; \
             to confirm it, send that number as removes"
        )
    }
}

/// Reads the two times, under a lock or without one. Expands to a literal, to put into `concat!`.
macro_rules! both_times {
    () => {
        "SELECT security_record_retention_months AS months,
                other_entries_retention_months AS other_entries_months
         FROM installation_settings"
    };
}

/// How long the entries are kept now.
pub async fn current(db: impl PgExecutor<'_>) -> Result<SecurityRecordRetention> {
    Ok(sqlx::query_as(both_times!()).fetch_one(db).await?)
}

fn check(of: EntriesKept, months: i32) -> Result<()> {
    let limits = of.limits();
    if limits.contains(&months) {
        return Ok(());
    }
    let (shortest, longest) = (limits.start(), limits.end());
    rule(format!("{of} are kept for {shortest} to {longest} months"))
}

/// What keeping the entries `of` those that share a time for `months` would remove at `now`.
pub async fn removal(
    db: impl PgExecutor<'_>,
    of: EntriesKept,
    months: i32,
    now: OffsetDateTime,
) -> Result<SecurityRecordRemoval> {
    check(of, months)?;
    let removes = sqlx::query_scalar(
        "SELECT count(*) FROM security_record
         WHERE retention_passed(at, $1, least($2, now())) AND category = ANY($3)",
    )
    .bind(months)
    .bind(now)
    .bind(of.categories())
    .persistent(false)
    .fetch_one(db)
    .await?;
    Ok(SecurityRecordRemoval { removes })
}

/// Keeps the entries `of` those that share a time for `months` from now on, with the entry of the change;
/// the same time as before changes nothing and has none. A shorter time takes `confirmed`, how many entries
/// whoever asks knows that it removes: with none, or with fewer than it does remove, nothing changes. The
/// caller checks the agent's role and access.
pub async fn change(
    db: &PgPool,
    recording: Recording<'_>,
    of: EntriesKept,
    months: i32,
    confirmed: Option<i64>,
) -> Result<()> {
    let agent = recording.by.require_agent(CHANGE)?;
    check(of, months)?;
    let mut tx = db.begin().await?;
    // Whether they are active and their access, as they are now.
    crate::agents::lock_signed_in(&mut tx, agent)
        .await?
        .require_all(CHANGE)?;
    // Counted before the settings are locked, which sign-ins read: a large record takes a while. A
    // change of the settings meanwhile does not change how many entries are older than `months`.
    let now = recording.clock.now();
    let counted = if months < current(&mut *tx).await?.of(of) {
        Some(removal(&mut *tx, of, months, now).await?)
    } else {
        None
    };
    let locked: SecurityRecordRetention = sqlx::query_as(concat!(both_times!(), " FOR UPDATE"))
        .fetch_one(&mut *tx)
        .await?;
    let before = locked.of(of);
    if months == before {
        return Ok(());
    }
    if months < before {
        let SecurityRecordRemoval { removes } = match counted {
            Some(counted) => counted,
            // It was no shortening until the time was changed just now.
            None => removal(&mut *tx, of, months, now).await?,
        };
        if confirmed.is_none_or(|confirmed| confirmed < removes) {
            return Err(Error::RetentionNotConfirmed(RetentionNotConfirmed {
                of,
                months,
                removes,
            }));
        }
    }
    sqlx::query(match of {
        EntriesKept::Security => {
            "UPDATE installation_settings SET security_record_retention_months = $1"
        }
        EntriesKept::Others => {
            "UPDATE installation_settings SET other_entries_retention_months = $1"
        }
    })
    .bind(months)
    .execute(&mut *tx)
    .await?;
    let what = What::RetentionChanged {
        of,
        before,
        after: months,
    };
    super::record_and_commit(tx, recording, what, &Concerned::SecurityRecord).await
}

/// Removes the entries whose retention time has passed, again and again, `every` so often.
pub async fn remove_past_every(db: PgPool, clock: Clock, every: Duration) {
    loop {
        remove_past(&db, &clock).await;
        tokio::time::sleep(every).await;
    }
}

/// Removes the entries whose retention time has passed, a category after the other and the oldest first, a
/// batch at a time: what was removed stays so when a later batch fails or the core stops, and the next
/// call goes on from there. A failure is only logged. One core does this at a time: one that comes upon
/// another's batch leaves the rest to it, of every category, and comes back at its next round. So whoever
/// goes on has gone through the categories before, and none is left out.
pub async fn remove_past(db: &PgPool, clock: &Clock) {
    let mut removed = 0;
    let mut failure = None;
    let mut categories = Category::ALL.into_iter().peekable();
    while let Some(category) = categories.peek() {
        match remove_batch(db, *category, clock.now()).await {
            Ok(Batch::AnothersTurn) => break,
            Ok(Batch::Removed(0)) => {
                categories.next();
            }
            Ok(Batch::Removed(entries)) => removed += entries,
            Err(error) => {
                failure = Some(error);
                break;
            }
        }
    }
    if removed > 0 {
        tracing::info!(
            entries = removed,
            "removed entries of the activity record past their retention time"
        );
    }
    if let Some(error) = failure {
        tracing::warn!(%error, "removing entries of the activity record past their retention time failed: trying again later");
    }
    if let Err(error) = tell_of_the_removed(db, clock).await {
        tracing::warn!(%error, "recording how many entries of the activity record were removed failed: trying again later");
    }
}

/// Writes the entry of how many entries were removed since the last one of its kind, at most once every
/// [`TOLD_EVERY`]. What each batch removed was counted in its own transaction, so that none is lost or told
/// twice.
async fn tell_of_the_removed(db: &PgPool, clock: &Clock) -> sqlx::Result<()> {
    let some = "SELECT EXISTS (SELECT FROM entries_removed WHERE entries > 0)";
    if !sqlx::query_scalar(some).fetch_one(db).await? {
        return Ok(());
    }
    let now = clock.now();
    let mut tx = db.begin().await?;
    let removed: Vec<(Category, i64, Option<OffsetDateTime>)> = sqlx::query_as(
        "SELECT category, entries, told_at FROM entries_removed ORDER BY category FOR UPDATE",
    )
    .fetch_all(&mut *tx)
    .await?;
    let told_at = removed.iter().filter_map(|(_, _, told_at)| *told_at).max();
    let of_each: BTreeMap<Category, i64> = removed
        .into_iter()
        .filter(|(_, entries, _)| *entries > 0)
        .map(|(category, entries, _)| (category, entries))
        .collect();
    if of_each.is_empty() || !is_told_again(told_at, now) {
        return Ok(());
    }
    sqlx::query("UPDATE entries_removed SET entries = 0, told_at = $1")
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let what = What::EntriesRemoved(&of_each);
    let recording = Recording::core(clock);
    let entry = super::write(&mut *tx, recording, what, &Concerned::SecurityRecord).await?;
    tx.commit().await?;
    entry.log();
    Ok(())
}

/// What came of a batch.
enum Batch {
    /// So many entries were removed: none when none is left.
    Removed(i64),
    /// Another core is removing some.
    AnothersTurn,
}

/// Removes at most [`BATCH`] entries of `category` whose time has passed at `now`, unless another core is
/// removing some. The settings are read under a share lock, for as long as this
/// takes: a longer time being set at the same moment comes before all of these or after. With one core
/// at a time that lock is free between two batches, for whoever waits to change the settings.
async fn remove_batch(db: &PgPool, category: Category, now: OffsetDateTime) -> sqlx::Result<Batch> {
    let mut tx = db.begin().await?;
    if !try_the_turn(&mut tx, SECURITY_RECORD_REMOVAL).await? {
        return Ok(Batch::AnothersTurn);
    }
    let times: SecurityRecordRetention = sqlx::query_as(concat!(both_times!(), " FOR SHARE"))
        .fetch_one(&mut *tx)
        .await?;
    // Those that only told of a removal are not counted: or the record would tell for ever of its own
    // entries about itself.
    let (removed, counted): (i64, i64) = sqlx::query_as(
        "WITH removed AS (
             DELETE FROM security_record WHERE id = ANY(ARRAY(
                 SELECT id FROM security_record
                 WHERE retention_passed(at, $1, least($2, now())) AND category = $4
                 ORDER BY at LIMIT $3))
             RETURNING kind)
         SELECT count(*), count(*) FILTER (WHERE kind <> $5) FROM removed",
    )
    .bind(times.of(EntriesKept::of(category)))
    .bind(now)
    .bind(BATCH)
    .bind(category)
    .bind(Kind::EntriesRemoved)
    // Planned for this category: the entries of security have an index, and the others another.
    .persistent(false)
    .fetch_one(&mut *tx)
    .await?;
    if counted > 0 {
        sqlx::query(
            "INSERT INTO entries_removed AS told (category, entries) VALUES ($1, $2)
             ON CONFLICT (category) DO UPDATE SET entries = told.entries + $2",
        )
        .bind(category)
        .bind(counted)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(Batch::Removed(removed))
}
