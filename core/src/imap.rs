//! Reading the help desk's mailbox over IMAP, with TLS (`imaps://`) or, on the local machine only,
//! without it (`imap://`).

use std::collections::{BTreeMap, HashMap};
use std::fmt::Debug;
use std::io;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Poll, ready};
use std::time::Duration;

use anyhow::{Context, bail};
use async_imap::Session;
use async_imap::imap_proto::{AttributeValue, Response, Status};
use sqlx::PgPool;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc2822;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};

use crate::clock::Clock;
use crate::connection_failure::{ConnectionFailure, of_connection};
use crate::error::of_the_database_itself;
use crate::faults::{self, Answered, Attempted, Reason};
use crate::mail::{self, TextNotKept};
use crate::tls;

/// The largest message read whole unless HD_MAIL_MAX_MESSAGE_BYTES says otherwise: 25 MiB, what
/// mail servers commonly accept.
pub const DEFAULT_MAX_MESSAGE_BYTES: u64 = 25 * 1024 * 1024;

/// The highest limit HD_MAIL_MAX_MESSAGE_BYTES may set, 256 MiB: a message is held in memory while
/// it is stored, and one of 512 MiB is more than the IMAP client takes in.
const HIGHEST_MAX_MESSAGE_BYTES: u64 = 256 * 1024 * 1024;

/// The most read of the headers of a message over the limit, which can be of any size too. Those
/// that tell the sender, the subject and the ticket fit in far less.
const MAX_HEADER_BYTES: usize = 256 * 1024;

/// The slowest a message may arrive, besides the time of a step: at 8 KiB a second one of 25 MiB
/// takes less than an hour, so that a slow line still gets it through.
const SLOWEST_BYTES_PER_SECOND: u64 = 8 * 1024;

/// The limit HD_MAIL_MAX_MESSAGE_BYTES sets, in bytes.
pub fn parse_max_message_bytes(text: &str) -> Result<u64, String> {
    text.trim()
        .parse()
        .ok()
        .filter(|bytes| (1..=HIGHEST_MAX_MESSAGE_BYTES).contains(bytes))
        .ok_or_else(|| {
            format!(
                "HD_MAIL_MAX_MESSAGE_BYTES must be a positive number of bytes, at most \
                 {HIGHEST_MAX_MESSAGE_BYTES}, such as {DEFAULT_MAX_MESSAGE_BYTES}"
            )
        })
}

/// How long reading the mailbox waits for the mail server.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    /// To connect, and again to agree on TLS.
    pub connect: Duration,
    /// With no byte coming or going, in any step: what a server that stopped answering takes.
    pub silence: Duration,
    /// For a whole step, such as logging in or listing the new messages, however busy the server
    /// looks; a message gets the time its size takes at the slowest rate on top.
    pub step: Duration,
}

impl Default for Timeouts {
    fn default() -> Timeouts {
        Timeouts {
            connect: Duration::from_secs(30),
            // Servers may take a while to open a large mailbox before they say anything.
            silence: Duration::from_secs(60),
            // The first read of a large mailbox lists every message in it.
            step: Duration::from_secs(600),
        }
    }
}

/// Connection details of the mailbox the help desk reads.
#[derive(Debug, Clone)]
pub struct MailboxConfig {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub user: String,
    pub password: String,
    pub mailbox: String,
    /// Extra certificate authorities to trust (PEM), for servers with a private CA.
    pub ca_file: Option<PathBuf>,
    /// Whether the first read imports the mail already in the mailbox; otherwise only mail that
    /// arrives afterwards is read.
    pub import_existing: bool,
    /// The largest message read whole, in bytes; of a larger one only the headers are.
    pub max_message_bytes: u64,
    pub timeouts: Timeouts,
}

impl MailboxConfig {
    /// Parses `imaps://user:password@host[:port]/MAILBOX` (TLS, port 993 by default) or
    /// `imap://…` (no TLS, port 143 by default, accepted only for a host on this machine).
    pub fn from_url(raw: &str, ca_file: Option<PathBuf>) -> anyhow::Result<MailboxConfig> {
        let url = url::Url::parse(raw).context("HD_IMAP_URL is not a valid URL")?;
        let host = url
            .host_str()
            .context("HD_IMAP_URL has no host")?
            .to_owned();
        let (tls, default_port) = match url.scheme() {
            "imaps" => (true, 993),
            "imap" if is_local(&host) => (false, 143),
            "imap" => {
                bail!("HD_IMAP_URL must use imaps:// for a server that is not on this machine")
            }
            other => bail!("HD_IMAP_URL has an unknown scheme {other}://"),
        };
        let decode = |s: &str| {
            percent_encoding::percent_decode_str(s)
                .decode_utf8_lossy()
                .into_owned()
        };
        let mailbox = decode(url.path().trim_start_matches('/'));
        Ok(MailboxConfig {
            host,
            port: url.port().unwrap_or(default_port),
            tls,
            user: decode(url.username()),
            password: decode(url.password().unwrap_or_default()),
            mailbox: if mailbox.is_empty() {
                "INBOX".into()
            } else {
                mailbox
            },
            ca_file,
            import_existing: false,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            timeouts: Timeouts::default(),
        })
    }
}

pub fn is_local(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Reads the mailbox every `interval`, forever. Errors are logged and retried on the next round.
pub async fn poll(
    db: PgPool,
    config: MailboxConfig,
    interval: Duration,
    status: crate::mail_status::Tracker,
    clock: Clock,
) {
    let tls = match config
        .tls
        .then(|| tls_connector(config.ca_file.as_ref()))
        .transpose()
    {
        Ok(tls) => tls,
        Err(error) => {
            tracing::error!(
                error = format!("{error:#}"),
                "cannot read mail: TLS setup failed"
            );
            let why = Answered::AuthoritiesNotRead;
            faults::failed_for_good(&db, &clock, Attempted::MailReading, why).await;
            status.failed(&error.context("cannot read mail: TLS setup failed"));
            return;
        }
    };
    loop {
        match read_new(&db, &clock, &config, tls.as_ref()).await {
            Ok(n) => {
                faults::works(&db, &clock, Attempted::MailReading).await;
                status.succeeded();
                if n > 0 {
                    tracing::info!(messages = n, "read new mail");
                }
            }
            Err(error) => {
                tracing::warn!(error = format!("{error:#}"), "reading mail failed");
                if let Some(why) = why_not_read(&error) {
                    faults::failed(&db, &clock, Attempted::MailReading, why).await;
                }
                status.failed(&error);
            }
        }
        tokio::time::sleep(interval).await;
    }
}

/// Why the mailbox could not be read, as the record tells it; none when it is the database that did not
/// answer, which is another fault.
fn why_not_read(error: &anyhow::Error) -> Option<Reason> {
    let mut causes = error.chain();
    if let Some(of_database) = causes.find_map(|cause| cause.downcast_ref::<sqlx::Error>()) {
        let refused = of_database
            .as_database_error()
            .is_some_and(|refused| !of_the_database_itself(refused));
        return refused.then(|| Answered::MessageNotStored.into());
    }
    if error.chain().any(|cause| cause.is::<TimedOut>()) {
        return Some(ConnectionFailure::NoAnswer.into());
    }
    if let Some(why) = of_connection(error.as_ref()) {
        return Some(why.into());
    }
    let refused =
        error.chain().find_map(
            |cause| match cause.downcast_ref::<async_imap::error::Error>()? {
                async_imap::error::Error::No(why) | async_imap::error::Error::Bad(why) => Some(why),
                _ => None,
            },
        );
    let later = refused.is_some_and(|why| Refused(why.clone()).is_temporary());
    Some(match error.downcast_ref::<&'static str>() {
        _ if error.chain().any(|cause| {
            matches!(
                cause.downcast_ref(),
                Some(async_imap::error::Error::ConnectionLost)
            )
        }) =>
        {
            ConnectionFailure::Closed.into()
        }
        Some(&LOGGING_IN) if refused.is_some() && !later => Answered::CredentialsRefused.into(),
        Some(&SELECTING) if refused.is_some() && !later => Answered::MailboxNotOpened.into(),
        Some(&HANDSHAKE) => ConnectionFailure::NoTls.into(),
        Some(&STORING) => Answered::MessageNotStored.into(),
        _ if refused.is_some() || error.chain().any(|cause| cause.is::<Refused>()) => {
            Answered::ServerRefused.into()
        }
        _ => Answered::UnexpectedAnswer.into(),
    })
}

/// Trusts the public web PKI plus, when given, the authorities in `ca_file`.
fn tls_connector(ca_file: Option<&PathBuf>) -> anyhow::Result<TlsConnector> {
    let mut roots = tls::public_authorities();
    if let Some(path) = ca_file {
        let mut added = 0;
        for cert in CertificateDer::pem_file_iter(path)
            .with_context(|| format!("reading {}", path.display()))?
        {
            roots
                .add(cert.with_context(|| format!("parsing {}", path.display()))?)
                .with_context(|| format!("trusting a certificate in {}", path.display()))?;
            added += 1;
        }
        if added == 0 {
            bail!("{} holds no PEM certificate", path.display());
        }
    }
    Ok(TlsConnector::from(Arc::new(tls::client_config(roots)?)))
}

/// Reads the messages that arrived since the last run and routes them. Returns how many.
async fn read_new(
    db: &PgPool,
    clock: &Clock,
    config: &MailboxConfig,
    tls: Option<&TlsConnector>,
) -> anyhow::Result<usize> {
    match read_over(db, clock, config, tls, true).await {
        // Not to be talked to any more after such an answer: from the start, without that question.
        Err(error) if error.downcast_ref() == Some(&LISTING_ARRIVALS) => {
            warn_without_arrivals(&error);
            read_over(db, clock, config, tls, false).await
        }
        done => done,
    }
}

/// Says that the mail is read without knowing when it arrived.
fn warn_without_arrivals(error: &anyhow::Error) {
    tracing::warn!(
        error = format!("{error:#}"),
        "the mail server did not say when the messages arrived: once it numbers the mailbox anew, only their \
         identifiers tell those read before"
    );
}

/// Reads the mailbox over a connection of its own, asking when the messages arrived if `ask_arrivals`.
async fn read_over(
    db: &PgPool,
    clock: &Clock,
    config: &MailboxConfig,
    tls: Option<&TlsConnector>,
    ask_arrivals: bool,
) -> anyhow::Result<usize> {
    let connect = config.timeouts.connect;
    let tcp = step(
        "connecting to the IMAP server",
        connect,
        TcpStream::connect((config.host.as_str(), config.port)),
    )
    .await?;
    match tls {
        Some(tls) => {
            let name = ServerName::try_from(config.host.clone())
                .context("the IMAP host is not a valid TLS server name")?;
            let handshake = tls.connect(name, tcp);
            let stream = step(HANDSHAKE, connect, handshake).await?;
            read_mailbox(db, clock, config, stream, ask_arrivals).await
        }
        None => read_mailbox(db, clock, config, tcp, ask_arrivals).await,
    }
}

/// The steps whose failure has a reason of its own ([`why_not_read`]).
const HANDSHAKE: &str = "TLS handshake with the IMAP server";
const LOGGING_IN: &str = "logging in to the IMAP server";
const SELECTING: &str = "selecting the mailbox";
const STORING: &str = "storing a message";
/// The one that is left out when it fails ([`read_new`]).
const LISTING_ARRIVALS: &str = "listing when the messages arrived";

/// A step that was not done in time.
#[derive(Debug)]
struct TimedOut(Duration);

impl std::fmt::Display for TimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "timed out: not done after {:?}", self.0)
    }
}

impl std::error::Error for TimedOut {}

/// A connection to the mail server, with TLS or without.
trait Connection: AsyncRead + AsyncWrite + Unpin + Send + Debug {}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + Debug> Connection for S {}

/// Does `work`, a step of reading the mailbox, within `limit`; an error says which step it was.
async fn step<T, E>(
    name: &'static str,
    limit: Duration,
    work: impl Future<Output = Result<T, E>>,
) -> anyhow::Result<T>
where
    E: Into<anyhow::Error>,
{
    match tokio::time::timeout(limit, work).await {
        Ok(done) => done.map_err(Into::into),
        Err(_) => Err(anyhow::Error::new(TimedOut(limit))),
    }
    .context(name)
}

/// Reads the new messages one at a time: each is stored, and the cursor moved past it, before the
/// next is fetched, so that no more than one is in memory and an error keeps those before it.
async fn read_mailbox<S: Connection>(
    db: &PgPool,
    clock: &Clock,
    config: &MailboxConfig,
    stream: S,
    ask_arrivals: bool,
) -> anyhow::Result<usize> {
    let limit = config.timeouts.step;
    let client = async_imap::Client::new(Impatient::new(stream, config.timeouts.silence));
    let login = async {
        client
            .login(&config.user, &config.password)
            .await
            .map_err(|(error, _)| error)
    };
    let mut session = step(LOGGING_IN, limit, login).await?;
    let mailbox = step(SELECTING, limit, session.select(&config.mailbox)).await?;
    let uidvalidity = i64::from(mailbox.uid_validity.context("server sent no UIDVALIDITY")?);
    let mut arrivals = Arrivals {
        ask: ask_arrivals,
        // An INTERNALDATE has whole seconds: what arrives later in this one has the same.
        by: clock.now().replace_nanosecond(0)?,
        latest: None,
    };

    let cursor: Option<Cursor> = sqlx::query_as(
        "SELECT uidvalidity, last_uid, latest_arrival, arrival_so_far, account, numbered_anew_to
         FROM mailbox_cursors WHERE mailbox = $1",
    )
    .bind(&config.mailbox)
    .fetch_optional(db)
    .await?;
    let start = Cursor {
        uidvalidity,
        last_uid: 0,
        latest_arrival: None,
        arrival_so_far: None,
        account: Some(config.user.clone()),
        numbered_anew_to: 0,
    };
    let (mut cursor, numbered_anew) = match cursor {
        Some(cursor) if cursor.uidvalidity == uidvalidity => (cursor, false),
        // The old UIDs are meaningless: read everything again, but for what was read before.
        Some(old) => {
            let latest_arrival = old.latest_arrival.filter(|_| old.account == start.account);
            let start = Cursor {
                latest_arrival,
                ..start
            };
            (start, true)
        }
        None if config.import_existing => (start, false),
        None => {
            // First contact: start after the newest message already there.
            let next = i64::from(mailbox.uid_next.context("server sent no UIDNEXT")?);
            arrivals.of_the_last(&mut session, config, next - 1).await?;
            log_out(session, limit).await;
            let cursor = Cursor {
                last_uid: next - 1,
                latest_arrival: arrivals.latest,
                ..start
            };
            start_after(db, &config.mailbox, &cursor).await?;
            return Ok(0);
        }
    };

    arrivals.latest = cursor.arrival_so_far;

    let new = list_after(&mut session, cursor.last_uid);
    let new = step("listing the new messages", limit, new).await?;
    if numbered_anew {
        cursor.numbered_anew_to = new.last().map_or(0, |(uid, _)| *uid);
        // At once, also when there is nothing to read: what comes from now on is new, whatever its date.
        cursor
            .save(&mut *db.acquire().await?, &config.mailbox)
            .await?;
    } else if cursor.account.is_none() {
        arrivals
            .of_the_last(&mut session, config, cursor.last_uid)
            .await?;
    }
    let mut reading = Reading {
        cursor,
        arrivals,
        read: 0,
        skipped_unknown: 0,
    };
    let read = reading
        .read_messages(db, clock, config, &mut session, new)
        .await;
    if reading.skipped_unknown > 0 {
        tracing::warn!(
            messages = reading.skipped_unknown,
            "the mail server numbered the mailbox anew: messages skipped, as they arrived before the last one \
             read then, whose identifiers are not known here; one moved into the mailbox meanwhile with an old \
             date is only there"
        );
    }
    read?;
    // Only now: until all that was listed is read, one of an earlier instant may not have been.
    sqlx::query(
        "UPDATE mailbox_cursors SET latest_arrival = greatest(latest_arrival, $3), account = $4
         WHERE mailbox = $1 AND uidvalidity = $2
           AND (latest_arrival < $3 OR latest_arrival IS NULL AND $3 IS NOT NULL
                OR account IS DISTINCT FROM $4)",
    )
    .bind(&config.mailbox)
    .bind(uidvalidity)
    .bind(reading.arrivals.latest)
    .bind(&config.user)
    .execute(db)
    .await?;
    log_out(session, limit).await;
    Ok(reading.read)
}

/// A reading of the mailbox, as far as it went, also when it failed on the way.
struct Reading {
    cursor: Cursor,
    arrivals: Arrivals,
    read: usize,
    /// How many messages were skipped by when they arrived, whose identifiers are not known here.
    skipped_unknown: usize,
}

impl Reading {
    /// Reads the messages `new`.
    async fn read_messages<S: Connection>(
        &mut self,
        db: &PgPool,
        clock: &Clock,
        config: &MailboxConfig,
        session: &mut Session<S>,
        new: Vec<(i64, Option<u64>)>,
    ) -> anyhow::Result<()> {
        for range in new.chunks(ARRIVALS_AT_ONCE) {
            let uids = (range[0].0, range[range.len() - 1].0);
            let anew_to = self.cursor.numbered_anew_to;
            let cut = self.cursor.latest_arrival.filter(|_| uids.0 <= anew_to);
            let arrivals = &mut self.arrivals;
            let arrived = arrivals.list(session, config, uids, cut.is_some()).await?;
            self.cursor.arrival_so_far = arrivals.latest;
            // Whether it arrived before the latest read when the mailbox was found numbered anew. One of the
            // same instant may not have been read: its identifier tells.
            let read_before = |uid: i64| {
                let at = arrived.get(&uid).and_then(|message| message.at);
                uid <= anew_to && at.is_some_and(|at| cut.is_some_and(|cut| at < cut))
            };
            let (skipped, to_read): (Vec<_>, Vec<_>) =
                range.iter().partition(|(uid, _)| read_before(*uid));
            let ids = skipped.iter().map(|(uid, _)| &arrived[uid].identifier);
            let ids: Vec<&String> = ids.flatten().collect();
            self.skipped_unknown += skipped.len() - how_many_known(db, &ids).await?;
            for (uid, size) in to_read {
                let Some(message) = fetch_message(session, config, uid, size).await? else {
                    tracing::warn!(uid, "a message was gone before it was read; skipped");
                    continue;
                };
                let mut tx = db.begin().await?;
                match message {
                    Fetched::Whole(raw) => mail::store(&mut tx, clock, uid, &raw)
                        .await
                        .context(STORING)?,
                    Fetched::Headers(headers, why) => {
                        tracing::warn!(uid, ?why, "a message kept without its body");
                        mail::store_headers(&mut tx, clock, uid, &headers, why)
                            .await
                            .context(STORING)?;
                    }
                }
                self.cursor.last_uid = uid;
                self.cursor.save(&mut tx, &config.mailbox).await?;
                tx.commit().await?;
                self.read += 1;
            }
            if let Some((last, _)) = skipped.last()
                && *last > self.cursor.last_uid
            {
                self.cursor.last_uid = *last;
                let mut db = db.acquire().await?;
                self.cursor.save(&mut db, &config.mailbox).await?;
            }
        }
        Ok(())
    }
}

/// How many of the identifiers `ids` are those of messages here.
async fn how_many_known(db: &PgPool, ids: &[&String]) -> anyhow::Result<usize> {
    if ids.is_empty() {
        return Ok(0);
    }
    let known: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM unnest($1::text[]) AS asked (identifier)
         WHERE EXISTS (SELECT 1 FROM messages WHERE rfc_message_id = asked.identifier)",
    )
    .bind(ids)
    .fetch_one(db)
    .await?;
    Ok(usize::try_from(known)?)
}

/// How far a mailbox was read.
#[derive(Debug, sqlx::FromRow)]
struct Cursor {
    uidvalidity: i64,
    last_uid: i64,
    /// When the latest message read arrived. While a mailbox numbered anew is read again, that of the
    /// latest read until then.
    latest_arrival: Option<OffsetDateTime>,
    /// The latest of a reading that was interrupted: `latest_arrival` once all is read.
    arrival_so_far: Option<OffsetDateTime>,
    /// The user name of the account it is of; none until the server was asked for it.
    account: Option<String>,
    /// The last message the mailbox had when it was found numbered anew; 0 when it never was.
    numbered_anew_to: i64,
}

impl Cursor {
    async fn save(&self, tx: &mut sqlx::PgConnection, mailbox: &str) -> sqlx::Result<()> {
        sqlx::query(
            "INSERT INTO mailbox_cursors
                 (mailbox, uidvalidity, last_uid, latest_arrival, account, numbered_anew_to,
                  arrival_so_far)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (mailbox) DO UPDATE SET uidvalidity = $2, last_uid = $3, latest_arrival = $4,
                 account = $5, numbered_anew_to = $6, arrival_so_far = $7",
        )
        .bind(mailbox)
        .bind(self.uidvalidity)
        .bind(self.last_uid)
        .bind(self.latest_arrival)
        .bind(&self.account)
        .bind(self.numbered_anew_to)
        .bind(self.arrival_so_far)
        .execute(tx)
        .await?;
        Ok(())
    }
}

/// How many messages the server is asked at once when they arrived.
const ARRIVALS_AT_ONCE: usize = 500;

/// When messages arrived, as the mail server says.
struct Arrivals {
    /// Whether the server is asked: not again in a reading once it refused.
    ask: bool,
    /// When the reading started. A message dated later counts as arrived then, so that it does not make
    /// those that come meanwhile look like read before.
    by: OffsetDateTime,
    /// The latest so far.
    latest: Option<OffsetDateTime>,
}

/// A message as [`Arrivals::list`] has it.
#[derive(Default)]
struct Arrived {
    at: Option<OffsetDateTime>,
    /// Its Message-ID, when asked for.
    identifier: Option<String>,
}

impl Arrivals {
    /// When the messages `from` to `to` arrived, by UID, and their identifiers if `identifiers`. One whose
    /// instant is not given is without it; none is given once the server refuses, which stops no reading.
    async fn list<S: Connection>(
        &mut self,
        session: &mut Session<S>,
        config: &MailboxConfig,
        (from, to): (i64, i64),
        identifiers: bool,
    ) -> anyhow::Result<HashMap<i64, Arrived>> {
        let mut arrived = HashMap::new();
        if !self.ask {
            return Ok(arrived);
        }
        let identifier = if identifiers {
            " BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]"
        } else {
            ""
        };
        let query = format!("{from}:{to} (UID INTERNALDATE{identifier})");
        let listing = uid_fetch(session, &query, |attributes| {
            let mut uid = None;
            let mut message = Arrived::default();
            for attribute in attributes {
                match attribute {
                    AttributeValue::Uid(n) => uid = Some(i64::from(*n)),
                    AttributeValue::InternalDate(text) => message.at = arrival(text),
                    AttributeValue::BodySection {
                        data: Some(data), ..
                    } => message.identifier = mail::identifier_in(data),
                    _ => {}
                }
            }
            if let Some(uid) = uid.filter(|uid| (from..=to).contains(uid)) {
                arrived.insert(uid, message);
            }
        });
        let listed = step(
            LISTING_ARRIVALS,
            config.timeouts.step,
            without_panic(listing),
        );
        if let Err(error) = listed.await {
            return match error.downcast_ref::<Refused>() {
                Some(refused) if !refused.is_temporary() => {
                    warn_without_arrivals(&error);
                    self.ask = false;
                    Ok(HashMap::new())
                }
                // While messages read before are looked for, a server that is there again later still tells
                // them: without their instants, those whose identifiers are gone would be stored again.
                _ if identifiers && may_answer_later(&error) => {
                    Err(error.context("reading again a mailbox numbered anew"))
                }
                _ => Err(error),
            };
        }
        let latest = arrived.values().filter_map(|message| message.at).max();
        self.latest = self.latest.max(latest.map(|at| at.min(self.by)));
        Ok(arrived)
    }

    /// Learns when the latest message up to `last_uid` arrived, of those with the last numbers: the last
    /// one may be gone, or may have been moved there with an old date.
    async fn of_the_last<S: Connection>(
        &mut self,
        session: &mut Session<S>,
        config: &MailboxConfig,
        last_uid: i64,
    ) -> anyhow::Result<()> {
        if last_uid > 0 {
            let from = (last_uid - ARRIVALS_AT_ONCE as i64 + 1).max(1);
            self.list(session, config, (from, last_uid), false).await?;
        }
        Ok(())
    }
}

/// Whether the connection broke, or the server says that it may answer later, rather than answering what
/// the core cannot read.
fn may_answer_later(error: &anyhow::Error) -> bool {
    of_connection(error.as_ref()).is_some()
        || error.chain().any(|cause| {
            cause.is::<TimedOut>()
                || cause.is::<Refused>()
                || matches!(
                    cause.downcast_ref(),
                    Some(async_imap::error::Error::ConnectionLost)
                )
        })
}

/// Starts a mailbox read for the first time at `cursor`.
async fn start_after(db: &PgPool, mailbox: &str, cursor: &Cursor) -> anyhow::Result<()> {
    cursor.save(&mut *db.acquire().await?, mailbox).await?;
    tracing::info!(
        mailbox,
        last_uid = cursor.last_uid,
        "first read: mail already in the mailbox is left alone (set HD_IMAP_IMPORT_EXISTING to import it)"
    );
    Ok(())
}

/// Logs out. The mail is read by then, so a server that does not answer is only left.
async fn log_out<S: Connection>(mut session: Session<S>, limit: Duration) {
    if let Err(error) = step("logging out of the IMAP server", limit, session.logout()).await {
        tracing::debug!(error = format!("{error:#}"), "the mailbox is read");
    }
}

/// The messages after `last_uid`, as (UID, size in bytes), oldest first; without a size when the
/// server gave none.
async fn list_after<S: Connection>(
    session: &mut Session<S>,
    last_uid: i64,
) -> anyhow::Result<Vec<(i64, Option<u64>)>> {
    // By UID, since a server may speak of a message more than once.
    let mut messages: BTreeMap<i64, Option<u64>> = BTreeMap::new();
    let query = format!("{}:* (UID RFC822.SIZE)", last_uid + 1);
    uid_fetch(session, &query, |attributes| {
        let mut uid = None;
        let mut size = None;
        for attribute in attributes {
            match attribute {
                AttributeValue::Uid(n) => uid = Some(i64::from(*n)),
                AttributeValue::Rfc822Size(n) => size = Some(u64::from(*n)),
                _ => {}
            }
        }
        if let Some(uid) = uid {
            let listed = messages.entry(uid).or_default();
            *listed = size.or(*listed);
        }
    })
    .await?;
    // `N:*` always returns the newest message, even when its UID is below N.
    Ok(messages.split_off(&(last_uid + 1)).into_iter().collect())
}

/// The instant an INTERNALDATE says, such as `17-Jul-2026 02:44:25 +0200`, whose day may start with a space.
fn arrival(text: &str) -> Option<OffsetDateTime> {
    let (date, rest) = text.trim().split_once(' ')?;
    let (day, month_and_year) = date.split_once('-')?;
    let (month, year) = month_and_year.split_once('-')?;
    // As a mail header writes it, but for the hyphens.
    let day: u8 = day.parse().ok()?;
    OffsetDateTime::parse(&format!("{day:02} {month} {year} {rest}"), &Rfc2822).ok()
}

/// `work`, whose panic is an error: the IMAP client panics on an INTERNALDATE that is NIL.
async fn without_panic<T>(work: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
    let mut work = pin!(work);
    std::future::poll_fn(|cx| {
        catch_unwind(AssertUnwindSafe(|| work.as_mut().poll(cx))).unwrap_or_else(|_| {
            Poll::Ready(Err(anyhow::anyhow!(
                "the IMAP client could not read the answer"
            )))
        })
    })
    .await
}

/// What was fetched of a message.
enum Fetched {
    Whole(Vec<u8>),
    /// Its headers only, empty when the server did not give them either, and why.
    Headers(Vec<u8>, TextNotKept),
}

/// Fetches the message `uid` of `size` bytes, or only its headers when it is over the limit, its
/// size is unknown or the server does not give it whole; none when it is gone.
async fn fetch_message<S: Connection>(
    session: &mut Session<S>,
    config: &MailboxConfig,
    uid: i64,
    size: Option<u64>,
) -> anyhow::Result<Option<Fetched>> {
    let limit = config.timeouts.step;
    let why = match size {
        Some(size) if size > config.max_message_bytes => TextNotKept::TooLarge { size },
        Some(size) => {
            let limit = limit + Duration::from_secs(size / SLOWEST_BYTES_PER_SECOND);
            let whole = fetch_part(session, uid, "BODY.PEEK[]");
            match step("fetching a message", limit, whole).await? {
                Part::Given(raw) => return Ok(Some(Fetched::Whole(raw))),
                Part::Gone => return Ok(None),
                Part::NotGiven => TextNotKept::NotGiven,
            }
        }
        None => TextNotKept::NotGiven,
    };
    let part = format!("BODY.PEEK[HEADER]<0.{MAX_HEADER_BYTES}>");
    let headers = fetch_part(session, uid, &part);
    let headers = match step("fetching the headers of a message", limit, headers).await? {
        Part::Given(headers) => whole_headers(headers),
        Part::Gone => return Ok(None),
        Part::NotGiven => Vec::new(),
    };
    Ok(Some(Fetched::Headers(headers, why)))
}

/// `headers` without the last one when they reach [`MAX_HEADER_BYTES`], where it may go on beyond
/// them: a part of a header is no value of it.
fn whole_headers(mut headers: Vec<u8>) -> Vec<u8> {
    if headers.len() >= MAX_HEADER_BYTES {
        headers.truncate(MAX_HEADER_BYTES);
        // A header starts a line; one that starts with a space or a tab goes on with the header.
        let last = headers
            .windows(2)
            .rposition(|pair| pair[0] == b'\n' && !matches!(pair[1], b' ' | b'\t'));
        headers.truncate(last.map_or(0, |newline| newline + 1));
    }
    headers
}

/// The server's answer to a fetch of a part of a message.
enum Part {
    Given(Vec<u8>),
    /// Refused, or answered with nothing.
    NotGiven,
    /// The message is gone.
    Gone,
}

/// Fetches `part` of the message `uid`. A refusal that the server calls temporary is an error, as
/// a lost connection is: the message is asked for again at the next read.
async fn fetch_part<S: Connection>(
    session: &mut Session<S>,
    uid: i64,
    part: &str,
) -> anyhow::Result<Part> {
    let mut answer = Part::Gone;
    let query = format!("{uid} (UID {part})");
    let done = uid_fetch(session, &query, |attributes| {
        for attribute in attributes {
            if let AttributeValue::BodySection { data, .. } = attribute {
                answer = match data {
                    Some(data) => Part::Given(data.to_vec()),
                    None => Part::NotGiven,
                };
            }
        }
    })
    .await;
    match done {
        Ok(()) => Ok(answer),
        Err(error) => match error.downcast_ref::<Refused>() {
            Some(refused) if !refused.is_temporary() => {
                tracing::warn!(uid, part, %error, "a message was not given");
                Ok(Part::NotGiven)
            }
            _ => Err(error),
        },
    }
}

/// The mail server's refusal of a command, with its reason.
#[derive(Debug)]
struct Refused(String);

impl Refused {
    /// Whether the server says that it may do it later (RFC 5530). The IMAP client leaves a code
    /// it does not know at the start of the reason.
    fn is_temporary(&self) -> bool {
        self.0.to_ascii_uppercase().starts_with("[UNAVAILABLE]")
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the IMAP server refused: {}", self.0)
    }
}

impl std::error::Error for Refused {}

/// Runs `UID FETCH` with `query`, handing the attributes of each message to `each`. Fails with
/// [`Refused`] when the server refuses, which the client's own `uid_fetch` does not tell from
/// finding no message.
async fn uid_fetch<S: Connection>(
    session: &mut Session<S>,
    query: &str,
    mut each: impl FnMut(&[AttributeValue<'_>]),
) -> anyhow::Result<()> {
    let command = session.run_command(format!("UID FETCH {query}")).await?;
    loop {
        let answer = session
            .read_response()
            .await?
            .ok_or(async_imap::error::Error::ConnectionLost)
            .context("the IMAP server closed the connection")?;
        match answer.parsed() {
            Response::Fetch(_, attributes) => each(attributes),
            Response::Done {
                tag,
                status,
                outcome,
            } if *tag == command => {
                if *status == Status::Ok {
                    return Ok(());
                }
                let why = outcome.information.as_deref().unwrap_or("no reason given");
                return Err(Refused(why.to_owned()).into());
            }
            _ => {}
        }
    }
}

/// A connection whose reads and writes fail once nothing has come or gone for `silence`: it bounds
/// how long a server says nothing, not how long a message takes to arrive.
#[derive(Debug)]
struct Impatient<S> {
    stream: S,
    silence: Duration,
    /// When the wait under way ends.
    deadline: Pin<Box<Sleep>>,
    waiting: bool,
}

impl<S> Impatient<S> {
    fn new(stream: S, silence: Duration) -> Impatient<S> {
        Impatient {
            stream,
            silence,
            deadline: Box::pin(tokio::time::sleep(silence)),
            waiting: false,
        }
    }

    /// What the stream answered, `polled`, or an error when it has kept waiting for too long.
    fn or_timed_out<T>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        polled: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if polled.is_ready() {
            self.waiting = false;
            return polled;
        }
        if !self.waiting {
            self.waiting = true;
            self.deadline.as_mut().reset(Instant::now() + self.silence);
        }
        ready!(self.deadline.as_mut().poll(cx));
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("timed out: no answer for {:?}", self.silence),
        )))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Impatient<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.or_timed_out(cx, polled)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Impatient<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.or_timed_out(cx, polled)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.stream).poll_flush(cx);
        self.or_timed_out(cx, polled)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.stream).poll_shutdown(cx);
        self.or_timed_out(cx, polled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_imap_is_only_for_this_machine() {
        assert!(MailboxConfig::from_url("imap://u:p@127.0.0.1:25143/INBOX", None).is_ok());
        assert!(MailboxConfig::from_url("imap://u:p@localhost/INBOX", None).is_ok());
        assert!(MailboxConfig::from_url("imap://u:p@[::1]/INBOX", None).is_ok());
        assert!(MailboxConfig::from_url("imap://u:p@mail.example.com/INBOX", None).is_err());
        assert!(MailboxConfig::from_url("pop3://u:p@localhost/", None).is_err());
    }

    #[test]
    fn imaps_defaults_to_port_993_and_decodes_credentials() {
        let c = MailboxConfig::from_url("imaps://help%40example.com:p%2Fw@mail.example.com", None)
            .unwrap();
        assert!(c.tls);
        assert_eq!((c.port, c.mailbox.as_str()), (993, "INBOX"));
        assert_eq!(
            (c.user.as_str(), c.password.as_str()),
            ("help@example.com", "p/w")
        );
    }

    /// The first read of a mailbox leaves the mail already there alone and starts after it.
    #[sqlx::test]
    #[ignore = "needs the local test mail server (podman compose up -d)"]
    async fn the_first_read_skips_existing_mail(db: PgPool) {
        let config =
            MailboxConfig::from_url("imap://helpdesk:helpdesk@127.0.0.1:25143/INBOX", None)
                .unwrap();
        assert_eq!(
            read_new(&db, &Clock::system(), &config, None)
                .await
                .unwrap(),
            0
        );
        let messages: i64 = sqlx::query_scalar("SELECT count(*) FROM messages")
            .fetch_one(&db)
            .await
            .unwrap();
        let cursors: i64 = sqlx::query_scalar("SELECT count(*) FROM mailbox_cursors")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!((messages, cursors), (0, 1));
    }

    /// Puts a TLS terminator with a freshly made certificate in front of the local test mail
    /// server, then reads it over `imaps://`: once trusting that certificate (works) and once
    /// without it (refused).
    #[sqlx::test]
    #[ignore = "needs the local test mail server (podman compose up -d)"]
    async fn reads_over_tls_and_refuses_an_untrusted_certificate(db: PgPool) {
        use tokio_rustls::TlsAcceptor;
        use tokio_rustls::rustls::pki_types::PrivateKeyDer;
        use tokio_rustls::rustls::{self, ServerConfig};

        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let ca = std::env::temp_dir().join(format!("hd-test-ca-{}.pem", uuid::Uuid::new_v4()));
        std::fs::write(&ca, made.cert.pem()).unwrap();
        let server =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![made.cert.der().clone()],
                    PrivateKeyDer::try_from(made.signing_key.serialize_der()).unwrap(),
                )
                .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (client, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(client).await else {
                        return;
                    };
                    let mut upstream = TcpStream::connect("127.0.0.1:25143").await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut tls, &mut upstream).await;
                });
            }
        });

        let url = format!("imaps://helpdesk:helpdesk@localhost:{port}/INBOX");
        let mut trusted = MailboxConfig::from_url(&url, Some(ca.clone())).unwrap();
        trusted.import_existing = true;
        let connector = tls_connector(trusted.ca_file.as_ref()).unwrap();
        read_new(&db, &Clock::system(), &trusted, Some(&connector))
            .await
            .expect("reading over TLS");

        let untrusted = MailboxConfig::from_url(&url, None).unwrap();
        let connector = tls_connector(None).unwrap();
        let error = read_new(&db, &Clock::system(), &untrusted, Some(&connector))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("TLS handshake"), "{error:#}");
        std::fs::remove_file(ca).ok();
    }
}
