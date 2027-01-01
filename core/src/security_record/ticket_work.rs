//! The work on tickets in the activity record (docs/domain-rules.md, "Security record"): whether the help
//! desk has it recorded, and the entries of what is done on a ticket. Off until an Administrator turns it
//! on. What is recorded is decided where the ticket's history is written ([`crate::ticket_history`]), in the
//! same transaction and at the same instant, so that the two agree.
//!
//! An entry names the ticket by its number and says who worked on it: not from which address, nor from whom
//! a message was. It never has the ticket's title or a text written on it. These entries go to no log of the
//! core's own: turning them on shows an agent's work to those who read the record, and to the syslog server
//! once its settings say so, not to whoever reads the logs of the installation.

use serde::Serialize;
use sqlx::{PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{
    ByWhom, Concerned, Concerns, Kind, LONGEST, Recording, What, cut_all, cut_name, keep_to_send,
};
use crate::advisory_locks::{TICKET_WORK_RECORDING, share_the_turn, take_the_turn};
use crate::clock::Clock;
use crate::error::{Result, rule};
use crate::ticket_history::Changer;

/// What only an Administrator does, as its refusals say it.
pub const SWITCH: &str = "turn the recording of the work on tickets on or off";

/// Whether the work on tickets is in the activity record, as every agent reads it.
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
pub struct TicketWorkRecording {
    /// Off until an Administrator turns it on; while off no work on a ticket leaves an entry.
    pub on: bool,
    /// Since when it is on; empty while it is off.
    #[serde(with = "time::serde::rfc3339::option")]
    pub since: Option<OffsetDateTime>,
}

/// Whether the work on tickets is recorded, and since when.
pub async fn state(db: impl PgExecutor<'_>) -> sqlx::Result<TicketWorkRecording> {
    let since: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT ticket_work_recorded_since FROM installation_settings")
            .fetch_one(db)
            .await?;
    Ok(TicketWorkRecording {
        on: since.is_some(),
        since,
    })
}

/// How long turning it on or off waits for each of the two things that may be in use, the work under way, then
/// the settings: about 1.6 seconds in all, for which it holds new work up. Each is less than the second after
/// which the database ends a circle of changes that wait for one another by failing one, unless its
/// `deadlock_timeout` was changed: so it is not work on a ticket that fails for it.
const WAIT_FOR_WORK: &str = "SET LOCAL lock_timeout = '800ms'";

/// Has the work on tickets recorded from now on, which needs the acknowledgement, or no longer, with the
/// entry of it. Where it is so already nothing changes and nothing is recorded. Work under way is waited
/// for: once this is done, what is recorded and what is not is as it says. The entries there are stay until
/// their retention time ends. The caller checks the agent's role and access.
pub async fn switch(
    db: &PgPool,
    recording: Recording<'_>,
    on: bool,
    acknowledged: bool,
) -> Result<()> {
    let agent = recording.by.require_agent(SWITCH)?;
    if on && !acknowledged {
        return rule(
            "recording the work on tickets needs acknowledged to be true: it says that you know \
             that the record then shows each agent's work act by act, that rules on monitoring at \
             work may ask for more, such as telling the agents, and that the help desk must check \
             its own obligations",
        );
    }
    let mut tx = db.begin().await?;
    // Whether they are active, their access and their role, as they are now.
    crate::agents::lock_signed_in(&mut tx, agent)
        .await?
        .require_all(SWITCH)?;
    crate::roles::require_administrator_now(&mut tx, agent, SWITCH).await?;
    match write_switch(&mut tx, recording.clock, on).await {
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("55P03") => {
            return rule(
                "nothing was changed: work on tickets that takes long, or another change of the \
                 settings, is under way; try again in a moment",
            );
        }
        Ok(false) => return Ok(()),
        written => written?,
    };
    let what = What::TicketWorkRecordingTurned { on };
    super::record_and_commit(tx, recording, what, &Concerned::TicketWorkRecording).await
}

/// Writes that the work on tickets is recorded from now on, or no longer, once the work under way is done:
/// whether that changes it. It holds new work up, so no lock is waited for longer than
/// [`WAIT_FOR_WORK`], that of the settings included, which other changes of them take.
async fn write_switch(tx: &mut PgConnection, clock: &Clock, on: bool) -> sqlx::Result<bool> {
    sqlx::query(WAIT_FOR_WORK).execute(&mut *tx).await?;
    take_the_turn(tx, TICKET_WORK_RECORDING).await?;
    if state(&mut *tx).await?.on == on {
        return Ok(false);
    }
    sqlx::query("UPDATE installation_settings SET ticket_work_recorded_since = $1")
        .bind(on.then(|| clock.now()))
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL lock_timeout TO DEFAULT")
        .execute(&mut *tx)
        .await?;
    Ok(true)
}

/// Whether the work on tickets is recorded, which stays so until the transaction of `tx` ends: either all
/// that it does on tickets has its entries, or none of it.
pub(crate) async fn is_recorded(tx: &mut PgConnection) -> sqlx::Result<bool> {
    share_the_turn(tx, TICKET_WORK_RECORDING).await?;
    // Apart from the turn, which may have been waited for: what was changed meanwhile is read.
    Ok(state(tx).await?.on)
}

/// Who works on a ticket, as its entry has it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Worker {
    Agent(Uuid),
    Addon(Uuid),
    /// A received message: from whom is not said.
    Message,
    /// Whoever runs the server, with an `hd` command.
    CommandLine,
}

impl From<Changer> for Worker {
    fn from(changer: Changer) -> Worker {
        match changer {
            Changer::Agent(id) => Worker::Agent(id),
            Changer::Addon(id) => Worker::Addon(id),
            Changer::Message(_) => Worker::Message,
            Changer::CommandLine => Worker::CommandLine,
        }
    }
}

/// Something done on a ticket.
pub(crate) struct Act<'a> {
    pub ticket: Uuid,
    /// The instant it has in the ticket's history, or that of what was written on the ticket.
    pub at: OffsetDateTime,
    pub what: What<'a>,
}

/// Writes the entry of each of `acts`, done by `by`, and keeps those that the syslog server takes to be sent
/// to it. Only while the work on tickets is recorded ([`is_recorded`]). In one statement, as a change can
/// reach many tickets at once.
///
/// What one act does has one instant, by which the record is ordered and then by identifier: these grow as
/// they are made, so that it reads in the order it was written.
pub(crate) async fn write(tx: &mut PgConnection, by: Worker, acts: &[Act<'_>]) -> sqlx::Result<()> {
    let (by_whom, agent, addon) = match by {
        Worker::Agent(id) => (ByWhom::Agent, Some(id), None),
        Worker::Addon(id) => (ByWhom::Addon, None, Some(id)),
        Worker::Message => (ByWhom::Message, None, None),
        Worker::CommandLine => (ByWhom::CommandLine, None, None),
    };
    let kinds: Vec<Kind> = acts.iter().map(|act| act.what.kind()).collect();
    let severity = |kind: &Kind| kind.severity() as i16;
    let severities: Vec<i16> = kinds.iter().map(severity).collect();
    let (before, after): (Vec<_>, Vec<_>) = acts
        .iter()
        .map(|act| {
            let (before, after) = act.what.values();
            (before.map(cut_all), after.map(cut_all))
        })
        .unzip();
    sqlx::query(concat!(
        "WITH act AS (
             SELECT a.*, t.number
             FROM unnest($1::uuid[], $2::timestamptz[], $3::text[], $4::text[], $5::smallint[],
                         $6::jsonb[], $7::jsonb[], $13::uuid[])
                  AS a (ticket_id, at, kind, category, severity, before, after, id)
             JOIN tickets t ON t.id = a.ticket_id
         ), entry AS (
             INSERT INTO security_record
                 (id, kind, at, by_whom, by_agent_id, by_name, concerns, concerns_id,
                  concerns_name, before, after, category)
             SELECT id, kind, at, $8, $9,
                    (SELECT ",
        cut_name!("$12"),
        " FROM (SELECT name FROM agents WHERE id = $9
                           UNION ALL SELECT name FROM addons WHERE id = $10) worker),
                    $11, ticket_id, number::text, before, after, category
             FROM act
         ) ",
        keep_to_send!("act", "written.severity", "written.category"),
    ))
    .bind(acts.iter().map(|act| act.ticket).collect::<Vec<_>>())
    .bind(acts.iter().map(|act| act.at).collect::<Vec<_>>())
    .bind(&kinds)
    .bind(kinds.iter().map(|kind| kind.category()).collect::<Vec<_>>())
    .bind(severities)
    .bind(before)
    .bind(after)
    .bind(by_whom)
    .bind(agent)
    .bind(addon)
    .bind(Concerns::Ticket)
    .bind(LONGEST as i32)
    .bind(acts.iter().map(|_| Uuid::now_v7()).collect::<Vec<_>>())
    .execute(tx)
    .await?;
    Ok(())
}
