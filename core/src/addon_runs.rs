//! What an add-on changes of the assets by itself, told in the activity record one run at a time
//! (docs/domain-rules.md, "Security record"). An add-on sends its assets one by one, again and again, and
//! does not say where a round begins or ends: a run is what it sends without pausing for [`QUIET`]. What
//! changes something is counted in the add-on's row of `addon_runs`, in the transaction of the change; an
//! asset sent again as it is only says that the run goes on. The core writes the entry once the run is
//! over, or has lasted [`LONGEST`], and removes the row in the same transaction: the count outlives a
//! restart, and no change is told twice or lost.

use std::net::IpAddr;

use sqlx::{PgPool, Postgres, Transaction};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::actor::Actor;
use crate::clock::Clock;
use crate::security_record::{self, AssetsChanged, Concerned, Recording, What};

/// How long an add-on sends nothing before its run is over: less than the shortest time that the add-ons
/// here can be set to wait between two rounds, a minute.
pub const QUIET: Duration = Duration::seconds(30);

/// How long a run lasts before its entry is written all the same, for an add-on that never pauses.
pub const LONGEST: Duration = Duration::hours(1);

/// What an add-on did to an asset it is the source of, or is linked to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    Created,
    Edited,
    BroughtBack,
    Retired,
    Unlinked,
}

/// Counts what `addon` did to an asset in its run, in the transaction of the change, whose last lock
/// this is.
pub(crate) async fn count(
    tx: &mut Transaction<'_, Postgres>,
    recording: Recording<'_>,
    addon: &str,
    change: Change,
) -> sqlx::Result<()> {
    let one = |it| i64::from(change == it);
    sqlx::query(
        "INSERT INTO addon_runs AS run (addon_id, began_at, last_seen_at, address,
                                        created, edited, brought_back, retired, unlinked)
         SELECT id, $2, $2, $3, $4, $5, $6, $7, $8 FROM addons WHERE name = $1
         ON CONFLICT (addon_id) DO UPDATE SET
             last_seen_at = greatest(run.last_seen_at, excluded.last_seen_at),
             address = excluded.address,
             created = run.created + excluded.created,
             edited = run.edited + excluded.edited,
             brought_back = run.brought_back + excluded.brought_back,
             retired = run.retired + excluded.retired,
             unlinked = run.unlinked + excluded.unlinked",
    )
    .bind(addon)
    .bind(recording.clock.now())
    .bind(recording.by.address().map(|address| address.to_string()))
    .bind(one(Change::Created))
    .bind(one(Change::Edited))
    .bind(one(Change::BroughtBack))
    .bind(one(Change::Retired))
    .bind(one(Change::Unlinked))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Notes that `addon` is still at work, with an asset sent as it was: its run, if it has changed anything,
/// goes on.
pub(crate) async fn goes_on(
    tx: &mut Transaction<'_, Postgres>,
    recording: Recording<'_>,
    addon: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE addon_runs SET last_seen_at = greatest(last_seen_at, $2)
         WHERE addon_id = (SELECT id FROM addons WHERE name = $1)",
    )
    .bind(addon)
    .bind(recording.clock.now())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct Run {
    addon_id: Uuid,
    name: String,
    began_at: OffsetDateTime,
    last_seen_at: OffsetDateTime,
    address: Option<String>,
    #[sqlx(flatten)]
    assets: AssetsChanged,
}

/// Writes the entry of each run that is over.
pub async fn tell_of_those_over(db: &PgPool, clock: &Clock) -> sqlx::Result<()> {
    let now = clock.now();
    let mut tx = db.begin().await?;
    // One that another core is telling of is left to it. A run seen well after now is of a clock put back
    // since, and would otherwise wait for it.
    let over: Vec<Run> = sqlx::query_as(
        "SELECT r.*, a.name FROM addon_runs r JOIN addons a ON a.id = r.addon_id
         WHERE r.last_seen_at NOT BETWEEN $1 AND $2 OR r.began_at <= $3
         ORDER BY r.addon_id FOR UPDATE OF r SKIP LOCKED",
    )
    .bind(now - QUIET)
    .bind(now + QUIET)
    .bind(now - LONGEST)
    .fetch_all(&mut *tx)
    .await?;
    if over.is_empty() {
        return Ok(());
    }
    let mut entries = Vec::with_capacity(over.len());
    for run in over {
        let address: Option<IpAddr> = run.address.and_then(|address| address.parse().ok());
        let by = Actor::addon(address);
        let what = What::AddonAssetsChanged {
            assets: &run.assets,
            from: run.began_at,
            until: run.last_seen_at,
        };
        let concerned = Concerned::Addon {
            id: run.addon_id,
            name: run.name,
        };
        let recording = Recording { by: &by, clock };
        entries.push(security_record::write(&mut *tx, recording, what, &concerned).await?);
        sqlx::query("DELETE FROM addon_runs WHERE addon_id = $1")
            .bind(run.addon_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    security_record::log(entries);
    Ok(())
}

/// Tells of the runs that are over, and of the add-ons' tokens that have ended, every `interval`, for as long as
/// the core runs.
pub async fn tell_every(db: PgPool, clock: Clock, interval: std::time::Duration) {
    let mut turn = tokio::time::interval(interval);
    turn.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        turn.tick().await;
        if let Err(error) = tell_of_those_over(&db, &clock).await {
            tracing::warn!(%error, "recording what add-ons changed failed: trying again later");
        }
        if let Err(error) = crate::addons::token::tell_of_the_ended(&db, &clock).await {
            tracing::warn!(%error, "recording the add-ons' tokens that ended failed: trying again later");
        }
    }
}
