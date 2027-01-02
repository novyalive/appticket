//! The age and the end of an add-on's token (docs/domain-rules.md, "Add-ons"): when it was made and last used,
//! from when on it is refused, and what Administration points out of it.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sqlx::{PgPool, Postgres, Transaction};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime, UtcOffset};
use uuid::Uuid;

use crate::clock::Clock;
use crate::error::{Result, rule};
use crate::security_record::{self, Concerned, Recording, What, Written};

/// How old a token is when it is pointed out, in months of the calendar, as the SQL of
/// [`super::list`] counts them.
pub(super) const OLD_AFTER_MONTHS: i32 = 12;

/// How long before a token's end it is pointed out.
pub(super) const ENDS_SOON: Duration = Duration::days(14);

/// An add-on's token as those who manage add-ons see it; never the token itself.
#[derive(Debug, serde::Serialize, utoipa::ToSchema, sqlx::FromRow)]
#[schema(as = AddonTokenState)]
pub struct State {
    /// When it was made. For a token from before the upgrade that made the core keep it, which
    /// `made_before_upgrade` says, the time of that upgrade: its age counts from then.
    #[serde(with = "time::serde::rfc3339")]
    pub made_at: OffsetDateTime,
    pub made_before_upgrade: bool,
    /// The start of the hour, in UTC, in which the add-on last called with it; none when it has not since it was
    /// made or, for a token from before the upgrade, since then.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
    /// From when on it is refused; none for a token without an end.
    #[serde(with = "time::serde::rfc3339::option")]
    pub ends_at: Option<OffsetDateTime>,
    /// Why it asks for a new one, if it does; of an old token with an end, the end comes first.
    pub notice: Option<Notice>,
}

/// Why a token asks for a new one.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    utoipa::ToSchema,
    sqlx::Type,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = AddonTokenNotice)]
pub enum Notice {
    /// It was made 12 months ago or more.
    Old,
    /// It ends within 14 days.
    EndsSoon,
    /// It has ended, and the add-on is refused.
    Ended,
}

/// An instant as the commands and the refusals have it, in UTC and to the second, such as `2026-06-30T16:00:00Z`.
pub fn rfc3339_utc(at: OffsetDateTime) -> String {
    let at = at.to_offset(UtcOffset::UTC);
    let at = at - Duration::nanoseconds(at.nanosecond().into());
    at.format(&Rfc3339).unwrap_or_else(|_| at.to_string())
}

/// The end to give a token, as it is typed: a date with its time and its difference from UTC, so that nobody has
/// to guess a time zone.
pub fn parse_end(typed: &str) -> std::result::Result<OffsetDateTime, String> {
    OffsetDateTime::parse(typed, &Rfc3339)
        .ok()
        // At the last days there are, the instant may have no date in UTC.
        .and_then(|end| end.checked_to_offset(UtcOffset::UTC))
        .ok_or_else(|| {
            "write the date, the time and its difference from UTC, such as 2027-06-30T18:00:00+02:00, \
             or 2027-06-30T16:00:00Z for a time in UTC"
                .to_owned()
        })
}

/// Refuses an end that is not later than `now`, which would make a token that never works.
pub(super) fn check_end(ends_at: Option<OffsetDateTime>, now: OffsetDateTime) -> Result<()> {
    match ends_at {
        Some(end) if end <= now => rule(format!(
            "a token can only end later than now: {} is past, as it is {} now",
            rfc3339_utc(end),
            rfc3339_utc(now)
        )),
        _ => Ok(()),
    }
}

/// The start of the hour `now` is in.
fn hour_of(now: OffsetDateTime) -> OffsetDateTime {
    let now = now.to_offset(UtcOffset::UTC);
    now - Duration::nanoseconds(i64::from(now.minute()) * 60_000_000_000)
        - Duration::seconds(now.second().into())
        - Duration::nanoseconds(now.nanosecond().into())
}

/// Whether a use at `now` is still to be written, when the last one written was in the hour of `last_used_at`.
pub(super) fn to_be_written(last_used_at: Option<OffsetDateTime>, now: OffsetDateTime) -> bool {
    last_used_at.is_none_or(|last| last < hour_of(now))
}

/// The add-ons whose use of their token this core is writing: one write at a time for each. While the database
/// does not take it, every call finds it still to be written, and would otherwise hold a connection for it.
#[derive(Clone, Default)]
pub struct UsesBeingWritten(Arc<Mutex<HashSet<Uuid>>>);

impl UsesBeingWritten {
    /// The turn to write for `addon`, until it is dropped; none while another has it.
    pub fn turn(&self, addon: Uuid) -> Option<Turn> {
        self.addons().insert(addon).then(|| Turn {
            of: self.clone(),
            addon,
        })
    }

    fn addons(&self) -> MutexGuard<'_, HashSet<Uuid>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub struct Turn {
    of: UsesBeingWritten,
    addon: Uuid,
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.of.addons().remove(&self.addon);
    }
}

/// How long writing a use waits for whoever holds the whole table.
const WAIT_FOR_THE_TABLE: &str = "SET LOCAL lock_timeout = '1s'";

/// Keeps that `addon` used the token with the hash `token_hash` at `now`, to the hour. The statement itself
/// looks at whether that is written already, so that of many calls at the same moment, to any core, one
/// writes it. It does not wait for a change of the add-on, and only shortly for the table: a later call writes
/// it then. A failure is only logged, as the call it is of is answered all the same.
pub async fn used(db: PgPool, addon: Uuid, token_hash: Vec<u8>, now: OffsetDateTime) {
    if let Err(error) = write_use(&db, addon, &token_hash, now).await {
        tracing::warn!(%addon, %error, "keeping when an add-on's token was last used failed: a later call tries again");
    }
}

async fn write_use(
    db: &PgPool,
    addon: Uuid,
    token_hash: &[u8],
    now: OffsetDateTime,
) -> sqlx::Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query(WAIT_FOR_THE_TABLE).execute(&mut *tx).await?;
    sqlx::query(
        "UPDATE addons SET token_last_used_at = $3
         WHERE id = (SELECT id FROM addons
                     WHERE id = $1 AND token_hash = $2
                       AND (token_last_used_at IS NULL OR token_last_used_at < $3)
                     FOR NO KEY UPDATE SKIP LOCKED)",
    )
    .bind(addon)
    .bind(token_hash)
    .bind(hour_of(now))
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// Writes the entry of the end of `addon`'s token, and that it is written, in the transaction that holds the
/// add-on.
pub(super) async fn record_end(
    tx: &mut Transaction<'_, Postgres>,
    clock: &Clock,
    addon: Uuid,
    name: String,
    ended_at: OffsetDateTime,
) -> sqlx::Result<Written> {
    sqlx::query("UPDATE addons SET token_end_recorded = true WHERE id = $1")
        .bind(addon)
        .execute(&mut **tx)
        .await?;
    let what = What::AddonTokenEnded { ended_at };
    let concerned = Concerned::Addon { id: addon, name };
    security_record::write(&mut **tx, Recording::core(clock), what, &concerned).await
}

/// Writes the entry of each token that has ended and has none yet: once each, whatever the cores and their
/// restarts. Done in the background and not as a call is refused, so that an add-on that never calls has it too,
/// and a refusal writes nothing, however many there are.
pub async fn tell_of_the_ended(db: &PgPool, clock: &Clock) -> sqlx::Result<()> {
    let mut tx = db.begin().await?;
    // One that another core is telling of, or whose token is being replaced, is left to them.
    let ended: Vec<(Uuid, String, OffsetDateTime)> = sqlx::query_as(
        "SELECT id, name, token_ends_at FROM addons
         WHERE token_ends_at <= $1 AND NOT token_end_recorded
         ORDER BY id FOR NO KEY UPDATE SKIP LOCKED",
    )
    .bind(clock.now())
    .fetch_all(&mut *tx)
    .await?;
    if ended.is_empty() {
        return Ok(());
    }
    let mut entries = Vec::with_capacity(ended.len());
    for (id, name, ended_at) in ended {
        entries.push(record_end(&mut tx, clock, id, name, ended_at).await?);
    }
    tx.commit().await?;
    security_record::log(entries);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_use_at_a_time_is_written_for_each_add_on() {
        let uses = UsesBeingWritten::default();
        let (one, other) = (Uuid::new_v4(), Uuid::new_v4());
        let turn = uses.turn(one);
        assert!(turn.is_some());
        assert!(uses.clone().turn(one).is_none());
        assert!(uses.turn(other).is_some());
        drop(turn);
        assert!(uses.turn(one).is_some());
    }

    #[test]
    fn an_end_is_typed_with_its_time_and_its_difference_from_utc() {
        for typed in [
            "2027-06-30T18:00:00+02:00",
            "2027-06-30T16:00:00Z",
            "2027-06-30T11:30:00-04:30",
        ] {
            let end = parse_end(typed).unwrap();
            assert_eq!(rfc3339_utc(end), "2027-06-30T16:00:00Z", "{typed}");
        }
        for typed in [
            "",
            "2027-06-30",
            "2027-06-30T18:00:00",
            "2027-06-30 18:00",
            "30/06/2027",
            "2027-02-30T18:00:00Z",
            "in a month",
            // The year 10000 in UTC, which cannot be written.
            "9999-12-31T23:59:59-10:00",
        ] {
            let refused = parse_end(typed).unwrap_err();
            assert!(refused.contains("2027-06-30T18:00:00+02:00"), "{typed}");
        }
    }
}
