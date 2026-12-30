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
//! Some servers close without the `close_notify` that the RFC asks of them (rsyslog does with GnuTLS):
//! that counts too, or they would be sent the same entries for ever. So this cannot be told from a server
//! that has read everything: one that stops, or whoever holds the network between the two, closing the
//! connection at the very moment entries are on their way. Nor does the answer say that the server has
//! written them to its disk.
//!
//! No connection is kept open between one time and the next, so that none can have been closed without
//! the core noticing.

use std::future::Future;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use futures_util::FutureExt;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, crypto};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::SecurityRecordEntry;
use super::syslog_message::messages;
use crate::clock::Clock;

/// How many entries go over one connection. After a failure it is one, until one arrives: what a server
/// may be sent twice stays little, and one that is slow gets on.
const BATCH: i64 = 100;

/// How long the core waits to be connected, for the TLS handshake, to write an entry, and for the server
/// to close the connection.
const STEP: Duration = Duration::from_secs(10);

/// How long entries are written to one connection: those left go over the next.
const WRITING: Duration = Duration::from_secs(60);

/// How long a core has the turn: more than one connection can take. One that ends without giving it back
/// holds the others up for so long.
const TURN: Duration = Duration::from_secs(120);

/// How long the core waits after a failure before it tries again: twice as long each time, from the
/// first to the longest.
const FIRST_WAIT: Duration = Duration::from_secs(5);
const LONGEST_WAIT: Duration = Duration::from_secs(300);

/// How long a core that stops goes on with what it is sending.
pub const STOPPING: Duration = Duration::from_secs(3);

/// The server as it is connected to.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
struct Server {
    setup_id: Uuid,
    host: String,
    port: i32,
    certificate_authority: Option<String>,
}

/// The last attempt, when it failed.
#[derive(Debug)]
struct Failure {
    server: Server,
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

    /// Sends the first entries that wait, over a connection: whether to go on with others. No
    /// transaction is open and no connection to the database is held while the server is waited for.
    async fn send_batch(&mut self) -> sqlx::Result<bool> {
        let waiting: Option<Server> = sqlx::query_as(
            "SELECT setup_id, host, port, certificate_authority FROM syslog_server server
             WHERE EXISTS (SELECT FROM security_record_to_send WHERE setup_id = server.setup_id)",
        )
        .fetch_optional(&self.db)
        .await?;
        let Some(server) = waiting else {
            return Ok(false);
        };
        if !self.may_try(&server) || !self.take_the_turn().await? {
            return Ok(false);
        }
        let outcome = self.send_first(&server).await;
        self.give_the_turn_back().await?;
        outcome
    }

    /// Whether it is time to try `server`: always but for a while after it failed. A server that was
    /// changed since is another one.
    fn may_try(&self, server: &Server) -> bool {
        let Some(failure) = &self.failure else {
            return true;
        };
        let since = self.clock.now() - failure.at;
        // A clock put back does not make the wait longer.
        failure.server != *server || since >= failure.wait || since.is_negative()
    }

    async fn send_first(&mut self, server: &Server) -> sqlx::Result<bool> {
        let first: Vec<Uuid> = sqlx::query_scalar(
            "SELECT entry_id FROM security_record_to_send WHERE setup_id = $1
             ORDER BY at, entry_id LIMIT $2",
        )
        .bind(server.setup_id)
        .bind(if self.failure.is_none() { BATCH } else { 1 })
        .fetch_all(&self.db)
        .await?;
        let entries: Vec<SecurityRecordEntry> = sqlx::query_as(concat!(
            "SELECT ",
            entry_columns!(),
            " FROM security_record WHERE id = ANY($1) ORDER BY at, id"
        ))
        .bind(&first)
        .fetch_all(&self.db)
        .await?;
        let sent = if entries.is_empty() {
            0
        } else {
            match self.send(server, &entries).await {
                Ok(sent) => {
                    self.arrived(server);
                    sent
                }
                Err(error) => {
                    self.failed(server, format!("{error:#}"));
                    return Ok(false);
                }
            }
        };
        // With those whose retention time ended before their turn came, which are no longer in the
        // record.
        let unsent: Vec<Uuid> = entries[sent..].iter().map(|entry| entry.id).collect();
        sqlx::query(
            "DELETE FROM security_record_to_send WHERE entry_id = ANY($1) AND entry_id <> ALL($2)",
        )
        .bind(&first)
        .bind(&unsent)
        .execute(&self.db)
        .await?;
        Ok(true)
    }

    /// Takes the turn, unless another core has it. A turn that is over, or that ends later than one
    /// taken now, by a clock since put right, holds nobody.
    async fn take_the_turn(&self) -> sqlx::Result<bool> {
        let now = self.clock.now();
        let taken = sqlx::query(
            "UPDATE syslog_server SET sending_core = $1, sending_until = $3
             WHERE sending_core IS NULL OR sending_core = $1
                OR sending_until NOT BETWEEN $2 AND $3",
        )
        .bind(self.core)
        .bind(now)
        .bind(now + TURN)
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

    fn arrived(&mut self, server: &Server) {
        let last = self.failure.take();
        if last.is_some_and(|last| last.server == *server) {
            tracing::info!(
                host = server.host,
                port = server.port,
                "the syslog server takes the entries of the security record again"
            );
        }
    }

    /// Keeps why the server did not take the entries, and says it in the core's log unless it is what it
    /// said last.
    fn failed(&mut self, server: &Server, reason: String) {
        let last = self.failure.take().filter(|last| last.server == *server);
        if last.as_ref().is_none_or(|last| last.reason != reason) {
            // As a string, which the log quotes: it may hold names out of the server's certificate.
            tracing::warn!(
                host = server.host,
                port = server.port,
                error = reason,
                "the syslog server did not take the entries of the security record: they wait and are \
                 sent again"
            );
        }
        self.failure = Some(Failure {
            server: server.clone(),
            reason,
            at: self.clock.now(),
            wait: last.map_or(FIRST_WAIT, |last| (last.wait * 2).min(LONGEST_WAIT)),
        });
    }

    /// Sends `entries` over a connection of their own: how many of them the server has, all unless it was
    /// slow. On an error it may have some, none of which counts.
    async fn send(
        &self,
        server: &Server,
        entries: &[SecurityRecordEntry],
    ) -> anyhow::Result<usize> {
        let mut connection = self.connect(server).await?;
        let started = self.clock.now();
        let mut sent = 0;
        for entry in entries {
            if sent > 0 && self.clock.now() - started > WRITING {
                break;
            }
            still_open(&mut connection)?;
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
        // Closed by the server before it is asked to, it may have left some unread.
        still_open(&mut connection)?;
        self.within("ending the connection", async {
            connection.get_mut().1.send_close_notify();
            connection.flush().await?;
            let mut said = [0; 1024];
            loop {
                match connection.read(&mut said).await {
                    Ok(0) => return Ok(()),
                    // Closed without a `close_notify`. A connection that broke is another error.
                    Err(end) if end.kind() == ErrorKind::UnexpectedEof => return Ok(()),
                    Ok(_) => {}
                    Err(error) => return Err(error),
                }
            }
        })
        .await?;
        Ok(sent)
    }

    async fn connect(&self, server: &Server) -> anyhow::Result<TlsStream<TcpStream>> {
        let port = u16::try_from(server.port).context("the port")?;
        let name = ServerName::try_from(server.host.clone()).context("the server's name")?;
        let tls = tls_connector(server.certificate_authority.as_deref())?;
        let tcp = TcpStream::connect((server.host.as_str(), port));
        let tcp = self.within("connecting", tcp).await?;
        self.within("the TLS handshake", tls.connect(name, tcp))
            .await
    }

    /// Does `work`, a step of sending, within [`STEP`]; an error says which step it was.
    async fn within<T>(
        &self,
        step: &'static str,
        work: impl Future<Output = std::io::Result<T>>,
    ) -> anyhow::Result<T> {
        tokio::select! {
            biased;
            done = work => done.context(step),
            () = self.clock.deadline(STEP) => bail!("{step}: no answer within {} seconds", STEP.as_secs()),
        }
    }
}

/// Fails when the server has closed `connection`, as far as is known here by now. What it says is read
/// and left aside: it has nothing to say.
fn still_open(connection: &mut TlsStream<TcpStream>) -> anyhow::Result<()> {
    let mut said = [0; 1024];
    match connection.read(&mut said).now_or_never() {
        Some(Ok(0)) => bail!("the server closed the connection before it had everything"),
        Some(Err(error)) => Err(error).context("the connection broke"),
        Some(Ok(_)) | None => Ok(()),
    }
}

/// Trusts the authorities whose certificates are given, and no other; without any, the public ones.
fn tls_connector(certificate_authority: Option<&str>) -> anyhow::Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    match certificate_authority {
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        Some(certificates) => {
            for certificate in CertificateDer::pem_slice_iter(certificates.as_bytes()) {
                roots.add(certificate.context("reading the authority's certificate")?)?;
            }
        }
    }
    // TLS 1.2 or later: the library has nothing older.
    let config = ClientConfig::builder_with_provider(Arc::new(crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}
