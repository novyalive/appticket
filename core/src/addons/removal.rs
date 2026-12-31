//! The removal of the events for add-ons (docs/domain-rules.md, "Add-ons"). An event goes with the
//! delivery that makes it delivered to every add-on that receives it ([`super::deliver_due`]). What is
//! removed here is the rest: the events not delivered within [`super::KEPT`] of when they were made,
//! counted for the add-ons that did not get them, and those of before this rule, which were kept once
//! delivered and stored also with no add-on to receive them.

use std::time::Duration;

use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::KEPT;
use crate::advisory_locks::{ADDON_EVENTS_REMOVAL, try_the_turn};
use crate::clock::Clock;
use crate::security_record::{self, Concerned, Recording, What};

/// How many events are looked at, and removed if their time has come, at once, in a transaction of
/// their own.
const BATCH: i64 = 500;

/// How long after an entry of the record told of the events that ended undelivered for an add-on another
/// one may: one that is away for long loses some at every round.
const TOLD_EVERY: time::Duration = time::Duration::hours(24);

/// Removes the events that have ended, again and again, `every` so often.
pub async fn remove_ended_every(db: PgPool, clock: Clock, every: Duration) {
    loop {
        remove_ended(&db, &clock).await;
        tokio::time::sleep(every).await;
    }
}

/// Removes the events delivered to all their add-ons and those older than [`KEPT`], a batch at a time:
/// what was removed and counted stays so when a later batch fails or the core stops, and the next call
/// removes what is left. A failure is only logged. One core does this at a time: one that comes upon
/// another's batch leaves the rest to it, and comes back at its next round.
///
/// It goes through the events by their id, each batch from where the one before ended, so that no batch
/// takes longer for the many events before it that stay or have just gone, and none needs an index
/// that a large table would take long to get.
pub async fn remove_ended(db: &PgPool, clock: &Clock) {
    let (mut events, mut undelivered) = (0, 0);
    let mut after = Uuid::nil();
    let failure = loop {
        match remove_batch(db, clock.now(), after).await {
            Ok(None) => break None,
            Ok(Some(batch)) => {
                events += batch.events;
                undelivered += batch.undelivered;
                after = batch.last;
            }
            Err(error) => break Some(error),
        }
    };
    if events > 0 || undelivered > 0 {
        tracing::info!(
            events,
            undelivered,
            "removed events for add-ons, delivered or not delivered in time"
        );
    }
    if let Some(error) = failure {
        tracing::warn!(%error, "removing events for add-ons failed: trying again later");
    }
    if let Err(error) = tell_of_the_undelivered(db, clock).await {
        tracing::warn!(%error, "recording the events that ended undelivered failed: trying again later");
    }
}

/// Writes the entry of the events that ended undelivered, one for each add-on that has some no entry told
/// of: the count in its row says which, so that none is lost or told twice, whatever failed before.
async fn tell_of_the_undelivered(db: &PgPool, clock: &Clock) -> sqlx::Result<()> {
    let now = clock.now();
    let mut tx = db.begin().await?;
    let untold: Vec<(Uuid, String, i64, i64)> = sqlx::query_as(
        "SELECT id, name, ended_undelivered - ended_undelivered_told, ended_undelivered FROM addons
         WHERE ended_undelivered > ended_undelivered_told
           AND (ended_undelivered_told_at IS NULL OR ended_undelivered_told_at NOT BETWEEN $1 AND $2)
         ORDER BY id FOR NO KEY UPDATE",
    )
    .bind(now - TOLD_EVERY)
    .bind(now)
    .fetch_all(&mut *tx)
    .await?;
    if untold.is_empty() {
        return Ok(());
    }
    let mut entries = Vec::with_capacity(untold.len());
    for (id, name, events, in_all) in untold {
        sqlx::query(
            "UPDATE addons SET ended_undelivered_told = $2, ended_undelivered_told_at = $3
             WHERE id = $1",
        )
        .bind(id)
        .bind(in_all)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let what = What::AddonEventsUndelivered { events, in_all };
        let concerned = Concerned::Addon { id, name };
        let recording = Recording::core(clock);
        entries.push(security_record::write(&mut *tx, recording, what, &concerned).await?);
    }
    tx.commit().await?;
    security_record::log(entries);
    Ok(())
}

struct Batch {
    /// The last event looked at.
    last: Uuid,
    /// How many events were removed.
    events: u64,
    /// How many deliveries ended undelivered: one for each event and add-on.
    undelivered: i64,
}

/// Looks at the [`BATCH`] events that follow `after` and removes those that have ended at `now`: nothing
/// when no event follows, or while another core is removing some.
async fn remove_batch(
    db: &PgPool,
    now: OffsetDateTime,
    after: Uuid,
) -> sqlx::Result<Option<Batch>> {
    let mut tx = db.begin().await?;
    if !try_the_turn(&mut tx, ADDON_EVENTS_REMOVAL).await? {
        return Ok(None);
    }
    let events: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT id, created_at <= $2 FROM events WHERE id > $1 ORDER BY id LIMIT $3",
    )
    .bind(after)
    .bind(now - KEPT)
    .bind(BATCH)
    .fetch_all(&mut *tx)
    .await?;
    let Some(&(last, _)) = events.last() else {
        return Ok(None);
    };
    let past: Vec<Uuid> = events.iter().filter(|e| e.1).map(|e| e.0).collect();
    let undelivered = if past.is_empty() {
        0
    } else {
        end_undelivered(&mut tx, &past, now).await?
    };
    let all: Vec<Uuid> = events.iter().map(|e| e.0).collect();
    let events = remove_delivered(&mut tx, &all).await?;
    tx.commit().await?;
    Ok(Some(Batch {
        last,
        events,
        undelivered,
    }))
}

/// Gives up the deliveries still to make of the events `past`, and adds them to the count of the
/// add-ons they were for, in the same transaction; how many they were. One under way is left as it is:
/// the event goes with it if it arrives, and at a later round if it does not.
///
/// The add-ons are locked first, as whoever changes one and has its events retried does
/// (`crate::advisory_locks`).
async fn end_undelivered(
    tx: &mut PgConnection,
    past: &[Uuid],
    now: OffsetDateTime,
) -> sqlx::Result<i64> {
    sqlx::query(
        "SELECT 1 FROM addons WHERE id IN (SELECT addon_id FROM event_deliveries
                                           WHERE event_id = ANY($1) AND delivered_at IS NULL)
         ORDER BY id FOR NO KEY UPDATE",
    )
    .bind(past)
    .execute(&mut *tx)
    .await?;
    sqlx::query_scalar(
        "WITH waiting AS (
             SELECT event_id, addon_id FROM event_deliveries
             WHERE event_id = ANY($1) AND delivered_at IS NULL
             FOR UPDATE SKIP LOCKED
         ), ended AS (
             DELETE FROM event_deliveries d USING waiting w
             WHERE d.event_id = w.event_id AND d.addon_id = w.addon_id
             RETURNING d.addon_id
         ), counted AS (
             SELECT addon_id, count(*) AS events FROM ended GROUP BY addon_id
         ), added AS (
             UPDATE addons a
             SET ended_undelivered = a.ended_undelivered + c.events,
                 ended_undelivered_since = coalesce(a.ended_undelivered_since, $2)
             FROM counted c WHERE a.id = c.addon_id
         )
         SELECT coalesce(sum(events), 0)::bigint FROM counted",
    )
    .bind(past)
    .bind(now)
    .fetch_one(tx)
    .await
}

/// Removes those of `events` that wait for no delivery, with the deliveries made; how many they were.
/// One that another transaction is removing is left to it.
pub(super) async fn remove_delivered(tx: &mut PgConnection, events: &[Uuid]) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "WITH delivered AS (
             SELECT e.id FROM events e
             WHERE e.id = ANY($1) AND NOT EXISTS (
                 SELECT 1 FROM event_deliveries d
                 WHERE d.event_id = e.id AND d.delivered_at IS NULL)
             FOR UPDATE SKIP LOCKED
         ), made AS (
             DELETE FROM event_deliveries d USING delivered WHERE d.event_id = delivered.id
         )
         DELETE FROM events e USING delivered WHERE e.id = delivered.id",
    )
    .bind(events)
    .execute(tx)
    .await?
    .rows_affected())
}
