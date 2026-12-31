//! Sending the entries of the security record to the syslog server, over TLS (RFC 5425), by a task of
//! the core that nobody waits for.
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
//! # What "sent" means
//!
//! Syslog has no answer that says "I have it": what was written to a connection that breaks may have
//! arrived or not. The one thing a server must answer is the end of the connection (RFC 5425, section
//! 4.4), which it reads after everything sent before. So each connection carries what waits, at most
//! [`BATCH`] entries, and is then closed, and the entries count as sent when the server has closed it
//! too. When anything goes wrong before that, they are all sent again: a server may have an entry
//! twice, with the same `id`, rather than never.
//!
//! Only a close that answers the core's own counts. A server that wants a certificate of the core refuses it
//! once the handshake is done here, and one that ends, or a proxy that finds nobody behind it, closes a
//! connection it has just taken: such a close comes without being asked for, and is a failure. So the core
//! listens for a moment ([`LISTENING`]) before it writes and again before it closes.
//!
//! What is left is a close that the core takes for the answer and is none, as whoever makes it has not
//! passed on, or read, everything:
//!
//! - from the last time the core listens until it has the answer, for which it waits up to [`STEP`]: a
//!   server that has stalled and is stopped meanwhile may close in order without having read the rest, and
//!   so may whoever holds the network between the two, in its place;
//! - at every connection, by a proxy that ends the TLS connection itself and closes it when it is asked to
//!   while the server behind it does not answer. Every entry of such an outage counts as sent, and nothing
//!   here can tell: the guide says how not to have one.
//!
//! A `close_notify` is not asked for: some servers close without the one that the RFC asks of them
//! (rsyslog does with GnuTLS), and would be sent the same entries for ever. Nor does the answer say that
//! the server has written them to its disk.
//!
//! An entry that the server never takes holds back those after it for as long: the order is kept and none
//! is left out, so it is for whoever runs the server to have it take them (docs/guide/syslog.md).
//!
//! No connection is kept open between one time and the next, so that none can have been closed without
//! the core noticing.

use std::future::Future;
use std::io::{self, ErrorKind};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use futures_util::FutureExt;
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{self, CertificateError, RootCertStore};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::SecurityRecordEntry;
use super::syslog_message::messages;
use super::syslog_server::{SyslogServer, set_up_now};
use crate::clock::Clock;
use crate::tls;

/// How many entries go over one connection. After a failure it is one, until one arrives: what a server
/// may be sent twice stays little, and one that is slow gets on.
const BATCH: i64 = 100;

/// How long the core waits to be connected, for the TLS handshake, to write an entry, and for the server
/// to close the connection.
const STEP: Duration = Duration::from_secs(10);

/// How long entries are written to one connection: those left go over the next.
const WRITING: Duration = Duration::from_secs(60);

/// How long the core listens for a server that closes the connection without being asked to, once before
/// it writes and once before it closes: what a server says on the other side of the world is here by then.
const LISTENING: Duration = Duration::from_millis(500);

/// How much a server may say, in octets, each time it is listened to: it has nothing to say.
const MOST_SAID: usize = 64 * 1024;

/// How long a core has the turn: more than one connection can take.
const TURN: Duration = Duration::from_secs(120);

/// How far apart the clocks of two cores may be without either taking the other's turn. A core that ends
/// without giving its turn back holds the others up for so long after it.
const CLOCKS_APART: Duration = Duration::from_secs(60);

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
    /// `public_url` (HD_PUBLIC_URL) is what agents open, whose host names the installation in the
    /// messages: the name of the machine is another one each time a container starts.
    pub fn new(db: PgPool, clock: Clock, public_url: Option<&str>) -> Forwarder {
        let hostname = public_url
            .and_then(|url| url::Url::parse(url.trim()).ok())
            .and_then(|url| match url.host()? {
                url::Host::Domain(name) => Some(name.to_owned()),
                url::Host::Ipv4(address) => Some(address.to_string()),
                url::Host::Ipv6(address) => Some(address.to_string()),
            })
            .filter(|host| {
                (1..=255).contains(&host.len()) && host.bytes().all(|b| b.is_ascii_graphic())
            });
        Forwarder {
            db,
            clock,
            hostname: hostname.unwrap_or_else(|| "-".to_owned()),
            core: Uuid::new_v4(),
            failure: None,
        }
    }

    /// Sends what waits, `every` so often, until `stop`: then it ends what it is sending if that takes
    /// no longer than [`STOPPING`], and leaves the turn to the next core.
    pub async fn forward_every(mut self, every: Duration, stop: CancellationToken) {
        while !stop.is_cancelled() {
            let stopping = async {
                stop.cancelled().await;
                tokio::time::sleep(STOPPING).await;
            };
            tokio::select! {
                () = self.send_waiting() => {}
                () = stopping => {
                    // Cut short, it still has the turn.
                    if let Err(error) = self.give_the_turn_back().await {
                        tracing::warn!(%error, "leaving the turn to send the security record failed");
                    }
                }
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
            Ok(false) => self.send_first(&set_up).await,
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
    /// Their entries were removed at the end of the retention time, or are of a setting up that was over
    /// when they were committed.
    async fn clear(&self) -> sqlx::Result<bool> {
        let mut tx = self.holding_the_server().await?;
        let cleared = sqlx::query(
            "DELETE FROM security_record_to_send waiting
             USING (SELECT at, entry_id FROM security_record_to_send
                    ORDER BY at, entry_id LIMIT $1) first
             WHERE (waiting.at, waiting.entry_id) = (first.at, first.entry_id)
               AND (NOT EXISTS (SELECT FROM syslog_server WHERE setup_id = waiting.setup_id)
                    OR NOT EXISTS (SELECT FROM security_record WHERE id = waiting.entry_id))",
        )
        .bind(BATCH)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(cleared.rows_affected() > 0)
    }

    /// Sends the first entries that wait: whether to go on with others.
    async fn send_first(&mut self, set_up: &SetUp) -> sqlx::Result<bool> {
        let entries: Vec<SecurityRecordEntry> = sqlx::query_as(concat!(
            "SELECT ",
            entry_columns!(),
            " FROM security_record WHERE id IN (
                 SELECT entry_id FROM security_record_to_send WHERE setup_id = $1
                 ORDER BY at, entry_id LIMIT $2)
             ORDER BY at, id"
        ))
        .bind(set_up.id)
        .bind(if self.failure.is_none() { BATCH } else { 1 })
        .fetch_all(&self.db)
        .await?;
        if entries.is_empty() {
            return Ok(false);
        }
        let sent = match self.send(&set_up.server, &entries).await {
            Ok(sent) => sent,
            Err(error) => {
                self.failed(set_up, reason(&error));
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
        tx.commit().await?;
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
                "the syslog server takes the entries of the security record again"
            );
        }
    }

    /// Keeps why the server did not take the entries, and says it in the core's log unless it is what it
    /// said last.
    fn failed(&mut self, set_up: &SetUp, reason: String) {
        let last = self.failure.take().filter(|last| last.set_up == *set_up);
        if last.as_ref().is_none_or(|last| last.reason != reason) {
            // As a string, which the log quotes: it may hold names out of the server's certificate.
            tracing::warn!(
                host = set_up.server.host,
                port = set_up.server.port,
                error = reason,
                "the syslog server did not take the entries of the security record: they wait and are \
                 sent again"
            );
        }
        self.failure = Some(Failure {
            set_up: set_up.clone(),
            reason,
            at: self.clock.now(),
            wait: last.map_or(FIRST_WAIT, |last| (last.wait * 2).min(LONGEST_WAIT)),
        });
    }

    /// Sends `entries` over a connection of their own: how many of them the server has, all unless it was
    /// slow. On an error it may have some, none of which counts.
    async fn send(
        &self,
        server: &SyslogServer,
        entries: &[SecurityRecordEntry],
    ) -> anyhow::Result<usize> {
        let mut connection = self.connect(server).await?;
        still_open(&mut connection).await?;
        let started = self.clock.now();
        let mut sent = 0;
        for entry in entries {
            if sent > 0 && self.clock.now() - started > WRITING {
                break;
            }
            // As far as is known here by now.
            open(closed_by_the_server(&mut connection).now_or_never())?;
            // Octet counting: each message after its length, so that nothing in it can end it.
            let frames: String = messages(entry, &self.hostname)
                .iter()
                .map(|message| format!("{} {message}", message.len()))
                .collect();
            self.within("sending an entry", async {
                connection.write_all(frames.as_bytes()).await?;
                connection.flush().await
            })
            .await?;
            sent += 1;
        }
        still_open(&mut connection).await?;
        self.within("ending the connection", async {
            connection.get_mut().1.send_close_notify();
            connection.flush().await?;
            closed_by_the_server(&mut connection).await
        })
        .await?;
        Ok(sent)
    }

    async fn connect(&self, server: &SyslogServer) -> anyhow::Result<TlsStream<TcpStream>> {
        let name = ServerName::try_from(server.host.clone()).context("the server's name")?;
        let authorities = authorities(server.certificate_authority.as_deref())?;
        let tls = TlsConnector::from(Arc::new(tls::client_config(authorities)?));
        let tcp = TcpStream::connect((server.host.as_str(), server.port));
        let tcp = self.within("connecting", tcp).await?;
        self.within("the TLS handshake", tls.connect(name, tcp))
            .await
    }

    /// Does `work`, a step of sending, within [`STEP`]; an error says which step it was. The time is looked at
    /// first: work that always has something to go on with, as when the server never stops talking, would
    /// leave no moment for it.
    async fn within<T>(
        &self,
        step: &'static str,
        work: impl Future<Output = io::Result<T>>,
    ) -> anyhow::Result<T> {
        tokio::select! {
            biased;
            () = self.clock.deadline(STEP) => bail!("{step}: no answer within {} seconds", STEP.as_secs()),
            done = work => done.context(step),
        }
    }
}

/// Passes once the server has closed `connection`, with a `close_notify` or without; a connection that broke
/// is an error, as when the server refuses it. What the server says is read and left aside.
async fn closed_by_the_server(connection: &mut TlsStream<TcpStream>) -> io::Result<()> {
    let mut said = [0; 1024];
    let mut in_all = 0;
    while in_all <= MOST_SAID {
        match connection.read(&mut said).await {
            Ok(0) => return Ok(()),
            Err(end) if end.kind() == ErrorKind::UnexpectedEof => return Ok(()),
            Ok(octets) => in_all += octets,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other("the server goes on talking"))
}

/// Fails when the server closes `connection` while it is listened to, for [`LISTENING`].
async fn still_open(connection: &mut TlsStream<TcpStream>) -> anyhow::Result<()> {
    open(
        tokio::time::timeout(LISTENING, closed_by_the_server(connection))
            .await
            .ok(),
    )
}

/// Fails when the server has `closed` a connection that it was not asked to close.
fn open(closed: Option<io::Result<()>>) -> anyhow::Result<()> {
    match closed {
        None => Ok(()),
        Some(Ok(())) => bail!("the server closed the connection before it had everything"),
        Some(Err(error)) => Err(error).context("the connection broke"),
    }
}

/// Why sending failed, in the same words each time it is for the same reason: what the library says of a
/// certificate out of date has the time of the attempt in it.
fn reason(error: &anyhow::Error) -> String {
    let tls = error.chain().find_map(|cause| {
        let cause = cause.downcast_ref::<io::Error>()?.get_ref()?;
        cause.downcast_ref::<rustls::Error>()
    });
    let (when, bound) = match tls {
        Some(rustls::Error::InvalidCertificate(CertificateError::ExpiredContext {
            not_after,
            ..
        })) => ("it expired on", not_after),
        Some(rustls::Error::InvalidCertificate(CertificateError::NotValidYetContext {
            not_before,
            ..
        })) => ("it is not valid before", not_before),
        _ => return format!("{error:#}"),
    };
    let bound = i64::try_from(bound.as_secs())
        .ok()
        .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
        .and_then(|time| time.format(&Rfc3339).ok())
        .unwrap_or_default();
    format!("{error}: invalid peer certificate: {when} {bound}")
}

/// Those a server's certificate is checked against: the ones whose certificates are given, and no other;
/// without any, the public ones.
fn authorities(certificates: Option<&str>) -> anyhow::Result<RootCertStore> {
    let Some(certificates) = certificates else {
        return Ok(tls::public_authorities());
    };
    let mut authorities = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(certificates.as_bytes()) {
        authorities.add(certificate.context("reading the authority's certificate")?)?;
    }
    Ok(authorities)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server of a public authority is refused when an authority is given: the public ones are not there.
    #[test]
    fn an_authority_given_takes_the_place_of_the_public_ones() {
        let made = rcgen::generate_simple_self_signed(vec!["logs.example.com".to_owned()]).unwrap();
        let given = authorities(Some(&made.cert.pem())).unwrap();
        assert_eq!(given.len(), 1);
        assert_eq!(
            authorities(None).unwrap().len(),
            webpki_roots::TLS_SERVER_ROOTS.len()
        );
    }
}
