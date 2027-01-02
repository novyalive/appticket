//! How many new tickets one address opens by e-mail within an hour (docs/domain-rules.md, "Incoming messages").
//! Past that its messages that would open one are held back: they wait in the inbox, marked with the customer
//! whose ticket each would have opened, which is whom the inbox attributes them to (`triage`). An agent
//! sorts them as any other; none becomes a ticket by itself later.
//!
//! What counts is the tickets that messages from the address opened as they were read, those that follow a closed
//! ticket included, whatever became of the ticket since. Nothing more is kept of the sender than the messages
//! themselves: one that is anonymised has no address any more, and counts for nobody.

use sqlx::{PgExecutor, PgPool, Postgres, Transaction};
use time::{Duration, OffsetDateTime};

use crate::advisory_locks::{NEW_TICKETS_FROM_ADDRESS, take_turn};
use crate::error::{Result, rule};
use crate::security_record::{self, Concerned, Recording, What};

/// What only an Administrator does, as its refusals say it.
pub const CHANGE: &str = "change how many new tickets one address opens by e-mail within an hour";

/// The time within which the tickets are counted, back from the message that would open another.
const WITHIN: Duration = Duration::HOUR;

/// How many new tickets one address opens by e-mail within an hour.
pub async fn limit(db: impl PgExecutor<'_>) -> Result<i32> {
    Ok(
        sqlx::query_scalar("SELECT new_tickets_per_address FROM installation_settings")
            .fetch_one(db)
            .await?,
    )
}

/// Sets the limit, for the messages read from then on. The limit there is changes nothing.
pub async fn set_limit(db: &PgPool, recording: Recording<'_>, after: i32) -> Result<()> {
    if !(1..=1000).contains(&after) {
        return rule("one address opens from 1 to 1000 new tickets by e-mail within an hour");
    }
    let mut tx = db.begin().await?;
    sqlx::query("SELECT FROM installation_settings FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let before = limit(&mut *tx).await?;
    if before == after {
        return Ok(());
    }
    sqlx::query("UPDATE installation_settings SET new_tickets_per_address = $1")
        .bind(after)
        .execute(&mut *tx)
        .await?;
    let what = What::NewTicketLimitChanged { before, after };
    security_record::record_and_commit(tx, recording, what, &Concerned::NewTicketLimit).await
}

/// Takes the turn of `address` until `tx` ends, before anything else its message takes, so that of two messages
/// read at the same moment the second counts the ticket the first one opened.
pub(crate) async fn take_turn_of(
    tx: &mut Transaction<'_, Postgres>,
    address: &str,
) -> sqlx::Result<()> {
    take_turn(tx, NEW_TICKETS_FROM_ADDRESS, address).await
}

/// Whether `address`, in lower case, opened as many tickets as it may in the hour before `at`. One opened exactly an
/// hour before counts no more. In the turn of the address ([`take_turn_of`]).
pub(crate) async fn is_reached(
    tx: &mut Transaction<'_, Postgres>,
    address: &str,
    at: OffsetDateTime,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM messages
                 WHERE opened_ticket_by_itself AND from_address = $1 AND created_at > $2)
                >= new_tickets_per_address
         FROM installation_settings",
    )
    .bind(address)
    .bind(at - WITHIN)
    .fetch_one(&mut **tx)
    .await
}
