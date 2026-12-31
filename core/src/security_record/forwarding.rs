//! Sending the entries of the activity record to the syslog server, by a task of the core that nobody
//! waits for.
//!
//! # None is lost
//!
//! Who writes an entry also writes, in the same transaction, that it is to be sent
//! (`security_record_to_send`); who has sent it deletes that. Entries are committed in another order
//! than their times, as the transactions they are written in end sooner or later: one whose time is
//! before those already sent is still there to be sent, from the moment it is committed. So nothing
//! depends on a mark that could pass it, nobody who writes waits for anybody, and what was not sent
//! outlives an outage, a restart and a restored dump.
//!
//! What waits goes in the order of the record, by time. An entry that was committed only after a later
//! one had been sent goes after it, with its own time.
//!
//! Each connection carries what waits, at most [`BATCH`] entries, and they count as sent once the server has
//! closed it ([`super::connection`]). When anything goes wrong before that, they are all sent again: a
//! server may have an entry twice, with the same `id`, rather than never.
//!
//! An entry that the server never takes holds back those after it for as long: the order is kept and none
//! is left out, so it is for whoever runs the server to have it take them (docs/guide/syslog.md).
//!
//! No connection is kept open between one time and the next, so that none can have been closed without
//! the core noticing.
//!
//! # What is said of it
//!
//! Any core may be asked how the sending goes, not only the one that sends. So the server's row keeps the
//! attempts that failed, since when, and why the last one did, from the first failure until nothing waits
//! ([`super::syslog_server::current`] reads them), and how many entries were removed at the end of their
//! retention time before they could be sent.
//!
//! A server that fails for longer than a moment has a fault, which the record tells of as of any other
//! ([`crate::faults`]): the entry of its beginning is written once, waits with the others and reaches the server
//! when it is back; that of its end is written when nothing waits any more, and is sent right after. So the
//! two say the same as Administration does, and a server that takes nothing is given no more entries than
//! one for its failing.

use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::connection::{Failed, send};
use super::syslog_message::{frames, hostname};
use super::syslog_server::{SyslogServer, being_changed, set_up_now};
use super::{Concerned, Recording, SecurityRecordEntry, What, Written};
use crate::clock::Clock;
use crate::faults::{EndedBy, FaultOf, is_a_fault};

/// The SQL condition that an `entry` of the record that waits is of a category that the `server` is not sent.
/// One of a change of the server is never left out: until the server confirms it, it goes whatever the
/// categories are. Expands to a literal, to put into `concat!`.
macro_rules! is_left_out {
    () => {
        "entry.category <> ALL (server.categories) AND entry.kind <> 'syslog_server.changed'"
    };
}
pub(super) use is_left_out;

/// How many entries go over one connection. After a failure it is one, until one arrives: what a server
/// may be sent twice stays little, and one that is slow gets on.
const BATCH: i64 = 100;

/// How long a core has the turn, and the longest that one connection takes.
const TURN: Duration = Duration::from_secs(120);

/// How far apart the clocks of two cores may be without either taking the other's turn, or making a change
/// of the server while the other makes one. A core that ends without giving its turn back holds the others
/// up for so long after it.
pub(super) const CLOCKS_APART: Duration = Duration::from_secs(60);

/// How long the core waits after a failure before it tries again: twice as long each time, from the
/// first to the longest.
const FIRST_WAIT: Duration = Duration::from_secs(5);
const LONGEST_WAIT: Duration = Duration::from_secs(300);

/// How long a core that stops goes on with what it is sending.
pub const STOPPING: Duration = Duration::from_secs(3);

/// The server there is, and which setting up it is of.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SetUp {
    id: Uuid,
    server: SyslogServer,
}

/// The last attempt, when it failed.
#[derive(Debug)]
struct Failure {
    set_up: SetUp,
    reason: String,
    at: OffsetDateTime,
    wait: Duration,
}

/// Sends the entries that wait. One core does it at a time.
pub struct Forwarder {
    db: PgPool,
    clock: Clock,
    /// What the messages say they come from.
    hostname: String,
    /// This core among those that take turns.
    core: Uuid,
    failure: Option<Failure>,
}

impl Forwarder {
    /// `public_url` (HD_PUBLIC_URL) is what agents open: see [`hostname`].
    pub fn new(db: PgPool, clock: Clock, public_url: Option<&str>) -> Forwarder {
        Forwarder {
            db,
            clock,
            hostname: hostname(public_url),
            core: Uuid::new_v4(),
            failure: None,
        }
    }

    /// Sends what waits, `every` so often, until `stop`: then it has [`STOPPING`] in all to end what it is
    /// sending and to send what waits, such as the entry of the stop, and leaves the turn to the next core.
    pub async fn forward_every(mut self, every: Duration, stop: CancellationToken) {
        let clock = self.clock.clone();
        let time_is_over = async {
            stop.cancelled().await;
            clock.deadline(STOPPING).await;
        };
        tokio::pin!(time_is_over);
        loop {
            let last = stop.is_cancelled();
            tokio::select! {
                () = self.send_waiting() => {}
                () = &mut time_is_over => {
                    // Cut short, it still has the turn.
                    if let Err(error) = self.give_the_turn_back().await {
                        tracing::warn!(%error, "leaving the turn to send the activity record failed");
                    }
                    return;
                }
            }
            if last {
                return;
            }
            tokio::select! {
                () = tokio::time::sleep(every) => {}
                () = stop.cancelled() => {}
            }
        }
    }

    /// Sends the entries that wait, until none does, the server does not take them, or another core has
    /// the turn.
    pub async fn send_waiting(&mut self) {
        loop {
            match self.send_batch().await {
                Ok(true) => {}
                Ok(false) => return,
                Err(error) => {
                    tracing::warn!(%error, "reading what the syslog server is to be sent failed: trying again later");
                    return;
                }
            }
        }
    }

    /// Clears what can no longer be sent, or sends the first entries that wait, over a connection: whether to
    /// go on with others. No transaction is open and no connection to the database is held while the server
    /// is waited for.
    async fn send_batch(&mut self) -> sqlx::Result<bool> {
        let waiting = sqlx::query_scalar("SELECT EXISTS (SELECT FROM security_record_to_send)");
        if !waiting.fetch_one(&self.db).await? {
            return Ok(false);
        }
        let Some((id, server)) = set_up_now(&self.db).await? else {
            return Ok(false);
        };
        let set_up = SetUp { id, server };
        if !self.may_try(&set_up) || !self.take_the_turn().await? {
            return Ok(false);
        }
        let outcome = match self.clear().await {
            Ok(false) => self.send_first().await,
            cleared => cleared,
        };
        self.give_the_turn_back().await?;
        outcome
    }

    /// Whether it is time to try the server: always but for a while after it failed. A server that was
    /// changed since is another one.
    fn may_try(&self, set_up: &SetUp) -> bool {
        let Some(failure) = &self.failure else {
            return true;
        };
        let since = self.clock.now() - failure.at;
        // A clock put back does not make the wait longer.
        failure.set_up != *set_up || since >= failure.wait || since.is_negative()
    }

    /// Clears, among the first [`BATCH`] that wait, those that can no longer be sent: whether there were any.
    /// Their entries were removed at the end of the retention time, which is counted, or are of a setting up
    /// that was over when they were committed, or of a category that was left out meanwhile.
    async fn clear(&self) -> sqlx::Result<bool> {
        let mut tx = self.holding_the_server().await?;
        let cleared: Vec<Option<Uuid>> = sqlx::query_scalar(concat!(
            "DELETE FROM security_record_to_send waiting
             USING (SELECT at, entry_id FROM security_record_to_send
                    ORDER BY at, entry_id LIMIT $1) first
             WHERE (waiting.at, waiting.entry_id) = (first.at, first.entry_id)
               AND (NOT EXISTS (SELECT FROM syslog_server WHERE setup_id = waiting.setup_id)
                    OR NOT EXISTS (SELECT FROM security_record WHERE id = waiting.entry_id)
                    OR EXISTS (SELECT FROM security_record entry, syslog_server server
                               WHERE entry.id = waiting.entry_id AND ",
            is_left_out!(),
            "))
             RETURNING CASE WHEN NOT EXISTS (SELECT FROM security_record WHERE id = waiting.entry_id)
                            THEN waiting.setup_id END"
        ))
        .bind(BATCH)
        .fetch_all(&mut *tx)
        .await?;
        if cleared.is_empty() {
            return Ok(false);
        }
        // Those whose entry is gone, of the setting up there is.
        sqlx::query(
            "UPDATE syslog_server SET ended_unsent = ended_unsent
                 + (SELECT count(*) FROM unnest($1::uuid[]) cleared WHERE cleared = setup_id)",
        )
        .bind(&cleared)
        .execute(&mut *tx)
        .await?;
        let ended = all_well_if_nothing_waits(&mut tx, &self.clock, EndedBy::NothingWaits).await?;
        tx.commit().await?;
        super::log(ended);
        Ok(true)
    }

    /// Sends the first entries that wait to the server there is: whether to go on with others. Which it is and
    /// what waits for it are read under its lock, as it may have been changed since the last look; and it is
    /// sent nothing while it is told of a change, which may be its last entry.
    async fn send_first(&mut self) -> sqlx::Result<bool> {
        let mut tx = self.holding_the_server().await?;
        if being_changed(&mut *tx, &self.clock).await?.is_some() {
            return Ok(false);
        }
        let Some((id, server)) = set_up_now(&mut *tx).await? else {
            return Ok(false);
        };
        let set_up = &SetUp { id, server };
        let entries: Vec<SecurityRecordEntry> = sqlx::query_as(concat!(
            "SELECT ",
            entry_columns!(),
            " FROM security_record entry WHERE id IN (
                 SELECT entry_id FROM security_record_to_send WHERE setup_id = $1
                 ORDER BY at, entry_id LIMIT $2)
             AND NOT EXISTS (SELECT FROM syslog_server server WHERE ",
            is_left_out!(),
            ")
             ORDER BY at, id"
        ))
        .bind(set_up.id)
        .bind(if self.failure.is_none() { BATCH } else { 1 })
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        if entries.is_empty() {
            return Ok(false);
        }
        let messages: Vec<String> = entries
            .iter()
            .map(|entry| frames(entry, &self.hostname))
            .collect();
        let sent = match send(&self.clock, &set_up.server, &messages, TURN).await {
            Ok(sent) => sent,
            Err(failed) => {
                self.failed(set_up, &failed).await?;
                return Ok(false);
            }
        };
        self.arrived(set_up);
        let (at, ids): (Vec<OffsetDateTime>, Vec<Uuid>) = entries[..sent]
            .iter()
            .map(|entry| (entry.at, entry.id))
            .unzip();
        let mut tx = self.holding_the_server().await?;
        sqlx::query(
            "DELETE FROM security_record_to_send waiting
             USING unnest($1::timestamptz[], $2::uuid[]) sent(at, entry_id)
             WHERE (waiting.at, waiting.entry_id) = (sent.at, sent.entry_id)",
        )
        .bind(&at)
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE syslog_server SET failing_for = NULL
             WHERE setup_id = $1 AND failing_for IS NOT NULL",
        )
        .bind(set_up.id)
        .execute(&mut *tx)
        .await?;
        let ended = all_well_if_nothing_waits(&mut tx, &self.clock, EndedBy::WorksAgain).await?;
        tx.commit().await?;
        super::log(ended);
        Ok(true)
    }

    /// A transaction that holds the server's row, which whoever deletes entries that wait takes first: so
    /// does its removal, which deletes them all.
    async fn holding_the_server(&self) -> sqlx::Result<Transaction<'static, Postgres>> {
        let mut tx = self.db.begin().await?;
        sqlx::query("SELECT FROM syslog_server FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }

    /// Takes the turn, unless another core has it. A turn that is over, or that ends later than one taken
    /// now, by a clock since put right, holds nobody: both by more than clocks are apart.
    async fn take_the_turn(&self) -> sqlx::Result<bool> {
        let now = self.clock.now();
        let taken = sqlx::query(
            "UPDATE syslog_server SET sending_core = $1, sending_until = $3
             WHERE sending_core IS NULL OR sending_core = $1
                OR sending_until NOT BETWEEN $2 AND $4",
        )
        .bind(self.core)
        .bind(now - CLOCKS_APART)
        .bind(now + TURN)
        .bind(now + TURN + CLOCKS_APART)
        .execute(&self.db)
        .await?;
        Ok(taken.rows_affected() == 1)
    }

    async fn give_the_turn_back(&self) -> sqlx::Result<()> {
        sqlx::query(
            "UPDATE syslog_server SET sending_core = NULL, sending_until = NULL
             WHERE sending_core = $1",
        )
        .bind(self.core)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    fn arrived(&mut self, set_up: &SetUp) {
        let last = self.failure.take();
        if last.is_some_and(|last| last.set_up == *set_up) {
            tracing::info!(
                host = set_up.server.host,
                port = set_up.server.port,
                "the syslog server takes the entries of the activity record again"
            );
        }
    }

    /// Keeps that the server did not take the entries, and why, for who reads the record, and says it in
    /// the core's log unless it is what it said last. A server that was changed meanwhile has not failed.
    async fn failed(&mut self, set_up: &SetUp, failed: &Failed) -> sqlx::Result<()> {
        let reason = failed.words();
        let last = self.failure.take().filter(|last| last.set_up == *set_up);
        if last.as_ref().is_none_or(|last| last.reason != reason) {
            // As a string, which the log quotes: it may hold names out of the server's certificate.
            tracing::warn!(
                host = set_up.server.host,
                port = set_up.server.port,
                error = reason,
                "the syslog server did not take the entries of the activity record: they wait and are \
                 sent again"
            );
        }
        let now = self.clock.now();
        self.failure = Some(Failure {
            set_up: set_up.clone(),
            reason,
            at: now,
            wait: last.map_or(FIRST_WAIT, |last| (last.wait * 2).min(LONGEST_WAIT)),
        });
        let mut tx = self.db.begin().await?;
        // The server is the same by the values that `SyslogServer::is_reached_as` compares.
        let failing: Option<(i32, OffsetDateTime, bool)> = sqlx::query_as(
            "UPDATE syslog_server SET failed_attempts = failed_attempts + 1,
                 failing_since = coalesce(failing_since, $1), failing_for = $2,
                 fault_recorded = fault_recorded AND failing_since IS NOT NULL
             WHERE setup_id = $3 AND (host, port, encrypted) = ($4, $5, $6)
               AND certificate_authority IS NOT DISTINCT FROM $7
             RETURNING failed_attempts, failing_since, fault_recorded",
        )
        .bind(now)
        .bind(failed.why)
        .bind(set_up.id)
        .bind(&set_up.server.host)
        .bind(i32::from(set_up.server.port))
        .bind(set_up.server.encrypted)
        .bind(&set_up.server.certificate_authority)
        .fetch_optional(&mut *tx)
        .await?;
        let began = match failing {
            Some((attempts, since, false)) if is_a_fault(attempts, since, now) => {
                sqlx::query("UPDATE syslog_server SET fault_recorded = true")
                    .execute(&mut *tx)
                    .await?;
                let what = What::FaultBegan {
                    of: FaultOf::SyslogServer,
                    since,
                    reason: failed.why.into(),
                };
                let recording = Recording::core(&self.clock);
                let entry = super::write(&mut *tx, recording, what, &Concerned::SyslogServer);
                Some(entry.await?)
            }
            _ => None,
        };
        tx.commit().await?;
        super::log(began);
        Ok(())
    }
}

/// Forgets the attempts that failed once nothing waits for the server any more, whose row `tx` holds: with the
/// entry of the end of its fault, ended `by` what the caller knows, if it had one. That entry then waits in
/// its turn, for a server that does not fail.
pub(super) async fn all_well_if_nothing_waits(
    tx: &mut Transaction<'_, Postgres>,
    clock: &Clock,
    by: EndedBy,
) -> sqlx::Result<Option<Written>> {
    let failing: Option<(OffsetDateTime, bool)> = sqlx::query_as(
        "UPDATE syslog_server server
         SET failed_attempts = 0, failing_since = NULL, failing_for = NULL, fault_recorded = false
         FROM (SELECT failing_since, fault_recorded FROM syslog_server) until_now
         WHERE server.failing_since IS NOT NULL AND NOT EXISTS (
             SELECT FROM security_record_to_send waiting
             WHERE waiting.setup_id = server.setup_id)
         RETURNING until_now.failing_since, until_now.fault_recorded",
    )
    .fetch_optional(&mut **tx)
    .await?;
    match failing {
        Some((since, true)) => end_of_fault(tx, clock, since, by).await.map(Some),
        _ => Ok(None),
    }
}

/// Writes the entry of the end of the server's fault, which it had `since`.
pub(super) async fn end_of_fault(
    tx: &mut Transaction<'_, Postgres>,
    clock: &Clock,
    since: OffsetDateTime,
    by: EndedBy,
) -> sqlx::Result<Written> {
    let what = What::FaultEnded {
        of: FaultOf::SyslogServer,
        since,
        until: clock.now(),
        by,
    };
    super::write(
        &mut **tx,
        Recording::core(clock),
        what,
        &Concerned::SyslogServer,
    )
    .await
}
