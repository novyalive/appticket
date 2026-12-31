//! Outgoing mail: the help desk's sender identity, and the outbox that delivers queued messages
//! over SMTP, retrying failures with a growing delay.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use lettre::message::{
    Mailbox,
    header::{ContentType, HeaderName, HeaderValue},
};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::connection_failure::{ConnectionFailure, of_connection};
use crate::faults::{self, Answered, Attempted, Reason};

/// After this many failed attempts a message stays in the outbox with its last error.
pub const MAX_ATTEMPTS: i32 = 8;

/// The address the help desk writes from.
#[derive(Debug, Clone)]
pub struct Sender {
    pub address: String,
    pub name: String,
    domain: String,
}

impl Sender {
    pub fn new(address: &str, name: &str) -> anyhow::Result<Sender> {
        let address = address.trim().to_lowercase();
        let Some((local, domain)) = address.rsplit_once('@') else {
            bail!("HD_MAIL_FROM is not an e-mail address: {address}");
        };
        if local.is_empty() || domain.is_empty() {
            bail!("HD_MAIL_FROM is not an e-mail address: {address}");
        }
        let domain = domain.to_owned();
        Ok(Sender {
            address,
            name: name.trim().to_owned(),
            domain,
        })
    }

    /// A new, globally unique Message-ID (without angle brackets).
    pub fn new_message_id(&self) -> String {
        format!("{}@{}", Uuid::new_v4().simple(), self.domain)
    }
}

pub type Transport = AsyncSmtpTransport<Tokio1Executor>;

/// Builds the SMTP transport from `smtps://user:password@host[:port]` (TLS from the start, port
/// 465 by default), `smtp://…?tls=required` (STARTTLS, port 587 by default) or plain `smtp://…`
/// (port 25 by default, only for a server on this machine). `ca_file` adds trusted authorities.
/// Where the outbox records what it does: the server, never the credentials.
pub fn tracker(raw: &str) -> anyhow::Result<crate::mail_status::Tracker> {
    let url = url::Url::parse(raw).context("HD_SMTP_URL is not a valid URL")?;
    let host = url.host_str().context("HD_SMTP_URL has no host")?;
    let server = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let password = percent_encoding::percent_decode_str(url.password().unwrap_or_default())
        .decode_utf8_lossy()
        .into_owned();
    Ok(crate::mail_status::Tracker::new(server, vec![password]))
}

pub fn transport(raw: &str, ca_file: Option<&PathBuf>) -> anyhow::Result<Transport> {
    let url = url::Url::parse(raw).context("HD_SMTP_URL is not a valid URL")?;
    let host = url
        .host_str()
        .context("HD_SMTP_URL has no host")?
        .to_owned();
    let starttls = url
        .query_pairs()
        .any(|(key, value)| key == "tls" && value == "required");
    let tls = || -> anyhow::Result<TlsParameters> {
        let mut builder = TlsParameters::builder(host.clone());
        if let Some(path) = ca_file {
            let pem = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
            builder = builder.add_root_certificate(
                Certificate::from_pem(&pem)
                    .with_context(|| format!("parsing {}", path.display()))?,
            );
        }
        builder.build_rustls().context("setting up TLS for SMTP")
    };
    let (security, default_port) = match url.scheme() {
        "smtps" => (Tls::Wrapper(tls()?), 465),
        "smtp" if starttls => (Tls::Required(tls()?), 587),
        "smtp" if crate::imap::is_local(&host) => (Tls::None, 25),
        "smtp" => bail!(
            "HD_SMTP_URL must use smtps:// or smtp://…?tls=required for a server that is not on this machine"
        ),
        other => bail!("HD_SMTP_URL has an unknown scheme {other}://"),
    };
    let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
        .port(url.port().unwrap_or(default_port))
        .tls(security)
        .timeout(Some(Duration::from_secs(30)));
    if !url.username().is_empty() {
        let decode = |s: &str| {
            percent_encoding::percent_decode_str(s)
                .decode_utf8_lossy()
                .into_owned()
        };
        builder = builder.credentials(Credentials::new(
            decode(url.username()),
            decode(url.password().unwrap_or_default()),
        ));
    }
    Ok(builder.build())
}

/// Sends what is due in the outbox every `interval`, forever. Sign-in links end by `clock`.
pub async fn deliver(
    db: PgPool,
    transport: Transport,
    interval: Duration,
    status: crate::mail_status::Tracker,
    clock: crate::clock::Clock,
) {
    loop {
        match deliver_due(&db, &transport, &clock, Some(&status)).await {
            Ok(0) => {}
            Ok(n) => {
                tracing::info!(messages = n, "sent mail");
                status.succeeded();
            }
            Err(error) => {
                tracing::warn!(error = format!("{error:#}"), "sending mail failed");
                status.failed(&error);
            }
        }
        tokio::time::sleep(interval).await;
    }
}

/// The server that mail goes through, which can be asked whether it is there.
pub trait MailServer: AsyncTransport {
    /// Whether it takes a connection, and the password if there is one: no message is sent.
    fn takes_the_password(&self) -> impl Future<Output = bool> + Send;
}

impl MailServer for Transport {
    async fn takes_the_password(&self) -> bool {
        matches!(self.test_connection().await, Ok(true))
    }
}

#[cfg(test)]
impl MailServer for lettre::transport::stub::AsyncStubTransport {
    async fn takes_the_password(&self) -> bool {
        true
    }
}

/// Why sending failed, as the record tells it.
#[derive(Debug, Clone, Copy)]
enum Failure {
    /// The server did not take the password, whatever the message.
    Server(Reason),
    /// The connection broke or the server put it off, or wants a password that was not given: before it had
    /// the message or while it was given it.
    Either(Reason),
    /// The server refused this message, and may take another; or, in the same words, the connection.
    Refused,
    /// The message could not be made; the server was not asked.
    NotMade,
}

fn why_not_sent(error: &anyhow::Error) -> Failure {
    let Some(error) = error.downcast_ref::<lettre::transport::smtp::Error>() else {
        return Failure::NotMade;
    };
    match error.status().map(u16::from) {
        Some(534 | 535 | 538) => Failure::Server(Answered::CredentialsRefused.into()),
        // It takes messages only of those who sign in.
        Some(530) => Failure::Either(Answered::CredentialsRefused.into()),
        // It closes, or cannot check the password, or has had enough of the account's messages for now.
        Some(421 | 454) => Failure::Either(Answered::ServerRefused.into()),
        Some(_) => Failure::Refused,
        None => Failure::Either(match of_connection(error) {
            _ if error.is_timeout() => ConnectionFailure::NoAnswer.into(),
            Some(why) => why.into(),
            None if error.is_tls() => ConnectionFailure::NoTls.into(),
            None => Answered::UnexpectedAnswer.into(),
        }),
    }
}

/// Keeps what sending `queued` says of the server: that it takes the connection and the password, or not, and
/// that it takes messages, or not. The words of a refusal do not say which of the two it is of, so that the
/// server is asked.
async fn note<T: MailServer>(
    db: &PgPool,
    clock: &crate::clock::Clock,
    server: &T,
    outcome: Result<(), Failure>,
    queued: &Queued,
) -> sqlx::Result<()> {
    let first_attempt = queued.send_attempts == 0;
    // Why it fails, if it is the server and if it is the messages; none when this one says nothing of others.
    let (of_server, of_messages) = match outcome {
        Ok(()) => {
            faults::works(db, clock, Attempted::MailServer).await;
            faults::works(db, clock, Attempted::Messages).await;
            return Ok(());
        }
        Err(Failure::NotMade) => return Ok(()),
        Err(Failure::Server(why)) => {
            faults::failed(db, clock, Attempted::MailServer, why).await;
            return Ok(());
        }
        Err(Failure::Either(why)) => {
            // While there is a fault, the next look at the server or message sent says whether it is over.
            if faults::since(db, Attempted::MailServer).await?.is_some() {
                return Ok(());
            }
            (why, Some(why))
        }
        Err(Failure::Refused) => {
            // The first attempt has said it of the server, unless that fails since.
            if !first_attempt && faults::mail_server_fails(db).await?.is_none() {
                return Ok(());
            }
            // Each message once, however often it is tried: one address that the server does not take is no
            // fault. Nor are those of sign-in links, which anybody can ask for.
            let counts = first_attempt && queued.message_id.is_some();
            let why = Answered::MessagesRefused.into();
            (Answered::ServerRefused.into(), counts.then_some(why))
        }
    };
    if !server.takes_the_password().await {
        faults::failed(db, clock, Attempted::MailServer, of_server).await;
        return Ok(());
    }
    faults::works(db, clock, Attempted::MailServer).await;
    if let Some(why) = of_messages {
        faults::failed(db, clock, Attempted::Messages, why).await;
    }
    Ok(())
}

/// How often the core tries a password that the mail server refuses: many tries can lock the account.
const PASSWORD_AGAIN: Duration = Duration::from_secs(30 * 60);

/// Looks, `every` so often, whether the mail server that failed is back: no message may be due then.
pub async fn look_for_it_back(
    db: PgPool,
    transport: Transport,
    clock: crate::clock::Clock,
    every: Duration,
) {
    let mut look = Look::default();
    loop {
        tokio::time::sleep(every).await;
        look.whether_back(&db, &transport, &clock).await;
    }
}

/// The core's looks at a mail server that fails.
#[derive(Debug, Default)]
pub struct Look {
    /// When it last looked, or had no reason to; none for a core that starts, which looks at once, as it may
    /// have been given another password.
    last: Option<OffsetDateTime>,
    /// Whether the password was refused then; none while it has not looked.
    password_refused: Option<bool>,
}

impl Look {
    /// Connects to the mail server, as to send, when it failed, which counts as any other attempt; seldom
    /// when it refuses the password ([`PASSWORD_AGAIN`]). That it answers says nothing of whether it takes
    /// messages: only one sent does.
    pub async fn whether_back(
        &mut self,
        db: &PgPool,
        transport: &Transport,
        clock: &crate::clock::Clock,
    ) {
        let now = clock.now();
        let fails = match faults::mail_server_fails(db).await {
            Ok(Some(fails)) => fails,
            Ok(None) => {
                (self.last, self.password_refused) = (Some(now), None);
                return;
            }
            Err(error) => {
                return tracing::warn!(%error, "looking whether mail can be sent failed");
            }
        };
        let refused = self.password_refused.unwrap_or(fails.password_refused);
        // A clock put back does not make it wait longer.
        let too_soon = |last| (Duration::ZERO..PASSWORD_AGAIN).contains(&(now - last));
        if refused && self.last.is_some_and(too_soon) {
            return;
        }
        let failure = match transport.test_connection().await {
            Ok(true) => None,
            Ok(false) => Some(ConnectionFailure::Closed.into()),
            Err(error) => match why_not_sent(&error.into()) {
                Failure::Server(why) | Failure::Either(why) => Some(why),
                Failure::Refused | Failure::NotMade => Some(Answered::ServerRefused.into()),
            },
        };
        self.last = Some(now);
        self.password_refused = Some(failure == Some(Answered::CredentialsRefused.into()));
        match failure {
            None => faults::works(db, clock, Attempted::MailServer).await,
            Some(why) => faults::failed(db, clock, Attempted::MailServer, why).await,
        }
    }
}

/// The outbox's queues, each delivered the same way: one e-mail at a time in a transaction of its
/// own, so that several cores can share them, with a failure tried again after a growing delay.
#[derive(Debug, Clone, Copy)]
enum Queue {
    /// E-mail with links to sign in to the portal (`portal::send_link`). It is no message of any
    /// ticket, and leaves the queue once sent, with its link's token in clear. It goes by the
    /// core's clock, which sets when its link ends.
    SignInLinks,
    /// The tickets' outgoing messages, kept once sent. Each is due as soon as it is written, and
    /// tried again by the database's clock, which stamps when.
    Messages,
}

/// An e-mail waiting in a queue.
#[derive(sqlx::FromRow)]
struct Queued {
    /// The ticket's message, in [`Queue::Messages`].
    message_id: Option<Uuid>,
    /// The hash of the link's token, in [`Queue::SignInLinks`].
    link_token_hash: Option<Vec<u8>>,
    rfc_message_id: Option<String>,
    in_reply_to: Option<String>,
    references: Vec<String>,
    from_address: String,
    from_name: Option<String>,
    to_address: Option<String>,
    subject: String,
    body_text: String,
    /// The places of the marks in `body_text` where passages were removed before it was sent.
    removed_passages: Vec<i32>,
    /// The portal language of the requester it goes to, in which they read the marks.
    portal_language: Option<String>,
    send_attempts: i32,
}

impl Queue {
    /// The first e-mail due now, locked for this transaction and skipped by the others. An e-mail
    /// with a sign-in link is due only while its link has not ended; once it has, it goes with its
    /// link (`portal::forget_ended_links`).
    async fn next(
        self,
        tx: &mut sqlx::PgConnection,
        clock: &crate::clock::Clock,
    ) -> sqlx::Result<Option<Queued>> {
        match self {
            Queue::SignInLinks => {
                sqlx::query_as(
                    r#"SELECT NULL::uuid AS message_id, m.link_token_hash,
                              NULL::text AS rfc_message_id, NULL::text AS in_reply_to,
                              '{}'::text[] AS "references", m.from_address, m.from_name,
                              m.to_address, m.subject, m.body_text,
                              '{}'::integer[] AS removed_passages, NULL::text AS portal_language,
                              m.send_attempts
                       FROM portal_sign_in_mail m
                       JOIN portal_sign_in_links l ON l.token_hash = m.link_token_hash
                       WHERE l.ends_at > $2 AND m.send_attempts < $1
                         AND coalesce(m.next_attempt_at, m.created_at) <= $2
                       ORDER BY m.created_at
                       LIMIT 1
                       FOR UPDATE OF m SKIP LOCKED"#,
                )
                .bind(MAX_ATTEMPTS)
                .bind(clock.now())
                .fetch_optional(tx)
                .await
            }
            Queue::Messages => {
                sqlx::query_as(
                    r#"SELECT id AS message_id, NULL::bytea AS link_token_hash, rfc_message_id,
                              in_reply_to, "references", from_address, from_name, to_address,
                              subject, body_text, removed_passages,
                              (SELECT r.portal_language FROM requesters r
                               JOIN requester_addresses a ON a.requester_id = r.id
                               WHERE a.address = messages.to_address) AS portal_language,
                              send_attempts
                       FROM messages
                       WHERE direction = 'outbound' AND sent_at IS NULL AND sent_with IS NULL
                         AND send_attempts < $1
                         AND (next_attempt_at IS NULL OR next_attempt_at <= now())
                       ORDER BY created_at
                       LIMIT 1
                       FOR UPDATE SKIP LOCKED"#,
                )
                .bind(MAX_ATTEMPTS)
                .fetch_optional(tx)
                .await
            }
        }
    }

    /// Records that `queued` was sent.
    async fn sent(self, tx: &mut sqlx::PgConnection, queued: &Queued) -> sqlx::Result<()> {
        match self {
            Queue::SignInLinks => {
                sqlx::query("DELETE FROM portal_sign_in_mail WHERE link_token_hash = $1")
                    .bind(&queued.link_token_hash)
                    .execute(tx)
                    .await?
            }
            Queue::Messages => {
                sqlx::query(
                    "UPDATE messages SET sent_at = now(), last_error = NULL,
                            send_attempts = send_attempts + 1
                     WHERE id = $1",
                )
                .bind(queued.message_id)
                .execute(tx)
                .await?
            }
        };
        Ok(())
    }

    /// Records that `queued` could not be sent, for the `attempts`th time, with `error`, to be
    /// tried again after `delay`. Logs it: a message by its ID, an e-mail with a sign-in link by
    /// the start of its token's hash, which names the link without giving the token. The mail server's
    /// refusal may quote the recipient's address, which stays out of the log only.
    async fn failed(
        self,
        tx: &mut sqlx::PgConnection,
        clock: &crate::clock::Clock,
        queued: &Queued,
        attempts: i32,
        error: &str,
    ) -> sqlx::Result<()> {
        let delay = retry_delay(attempts);
        let logged = without_addresses(error);
        match self {
            Queue::SignInLinks => {
                let link: String = queued
                    .link_token_hash
                    .iter()
                    .flatten()
                    .take(6)
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                tracing::warn!(link = %link, attempts, error = %logged, "could not send a sign-in link");
                sqlx::query(
                    "UPDATE portal_sign_in_mail SET send_attempts = $2, last_error = $3,
                            next_attempt_at = $4
                     WHERE link_token_hash = $1",
                )
                .bind(&queued.link_token_hash)
                .bind(attempts)
                .bind(error)
                .bind(clock.now() + delay)
                .execute(tx)
                .await?
            }
            Queue::Messages => {
                let message = queued.message_id.unwrap_or_default();
                tracing::warn!(message = %message, attempts, error = %logged, "could not send a message");
                sqlx::query(
                    "UPDATE messages SET send_attempts = $2, last_error = $3,
                            next_attempt_at = now() + make_interval(secs => $4)
                     WHERE id = $1",
                )
                .bind(queued.message_id)
                .bind(attempts)
                .bind(error)
                .bind(delay.as_secs_f64())
                .execute(tx)
                .await?
            }
        };
        Ok(())
    }
}

/// Sends everything due in the outbox: e-mail with sign-in links first, as their links end
/// within minutes by `clock`, then the tickets' messages. Returns how many were sent; each that
/// could not be is recorded in `status`.
pub async fn deliver_due<T>(
    db: &PgPool,
    transport: &T,
    clock: &crate::clock::Clock,
    status: Option<&crate::mail_status::Tracker>,
) -> anyhow::Result<usize>
where
    T: MailServer + Sync,
    T::Error: std::error::Error + Send + Sync + 'static,
{
    let mut sent = 0;
    for queue in [Queue::SignInLinks, Queue::Messages] {
        sent += deliver_queue(db, transport, queue, clock, status).await?;
    }
    Ok(sent)
}

/// Sends every e-mail due in `queue`, one transaction each.
async fn deliver_queue<T>(
    db: &PgPool,
    transport: &T,
    queue: Queue,
    clock: &crate::clock::Clock,
    status: Option<&crate::mail_status::Tracker>,
) -> anyhow::Result<usize>
where
    T: MailServer + Sync,
    T::Error: std::error::Error + Send + Sync + 'static,
{
    let mut sent = 0;
    loop {
        let mut tx = db.begin().await?;
        let Some(queued) = queue.next(&mut tx, clock).await? else {
            return Ok(sent);
        };
        let outcome = match build(&queued) {
            Ok(message) => transport
                .send(message)
                .await
                .map(|_| ())
                .map_err(anyhow::Error::from),
            Err(error) => Err(error),
        };
        // What it says of the server, kept once the message's own transaction is over.
        let said = outcome.as_ref().copied().map_err(why_not_sent);
        match outcome {
            Ok(()) => {
                queue.sent(&mut tx, &queued).await?;
                sent += 1;
            }
            Err(error) => {
                if let Some(status) = status {
                    status.failed(&error);
                }
                let attempts = queued.send_attempts + 1;
                queue
                    .failed(&mut tx, clock, &queued, attempts, &format!("{error:#}"))
                    .await?;
            }
        }
        tx.commit().await?;
        if let Err(error) = note(db, clock, transport, said, &queued).await {
            tracing::warn!(%error, "keeping whether the mail server takes messages failed");
        }
    }
}

/// `text` with `***` in place of every e-mail address, whoever's: a mail server's refusal quotes the recipient's
/// in angle brackets, bare, with a quoted local part, in the letters of any language, or within a link, where
/// the `@` is encoded. Rather more than an address is covered than a part of one left.
fn without_addresses(text: &str) -> String {
    let mut masked = String::with_capacity(text.len());
    // What is before `kept_to` is in `masked`; the signs before `looked_to` are none of an address.
    let (mut kept_to, mut looked_to) = (0, 0);
    while let Some(found) = text[looked_to..].find(['@', '%', '+']) {
        let at = looked_to + found;
        let Some(sign) = ["@", "%40", "+40"]
            .into_iter()
            .find(|sign| text[at..].starts_with(sign))
        else {
            looked_to = at + 1;
            continue;
        };
        let after = &text[at + sign.len()..];
        let (local, domain) = (local_part(&text[kept_to..at]), domain(after));
        let end = at + sign.len() + domain.len();
        if local.is_empty() && domain.is_empty() {
            masked.push_str(&text[kept_to..end]);
        } else {
            masked.push_str(&text[kept_to..at - local.len()]);
            masked.push_str("***");
        }
        (kept_to, looked_to) = (end, end);
    }
    masked + &text[kept_to..]
}

/// The local part of an address at the end of `text`, up to its `@`.
fn local_part(text: &str) -> &str {
    if let Some(quoted) = text.strip_suffix('"') {
        // Within the quotes a backslash takes the next character as it is.
        let escaped = |quote: usize| {
            let backslashes = quoted[..quote].bytes().rev().take_while(|b| *b == b'\\');
            backslashes.count() % 2 == 1
        };
        let quotes = || quoted.match_indices('"').map(|(place, _)| place);
        // A server may escape the quotes themselves: the first is as good then.
        let opening = quotes().rfind(|quote| !escaped(*quote));
        if let Some(opening) = opening.or_else(|| quotes().next()) {
            return &text[opening..];
        }
    }
    let ends = |c: char| c.is_whitespace() || c.is_control() || "<>()[],;:\"".contains(c);
    let start = text.rfind(ends).map_or(0, |last| {
        last + text[last..].chars().next().map_or(0, char::len_utf8)
    });
    text[start..].trim_start_matches('\'')
}

/// The domain of an address at the start of `text`, after its `@`.
fn domain(text: &str) -> &str {
    // An IP address in square brackets.
    if let Some(literal) = text.strip_prefix('[')
        && let Some(end) = literal.find(|c: char| !(c.is_ascii_alphanumeric() || ".:".contains(c)))
        && literal[end..].starts_with(']')
    {
        return &text[..end + 2];
    }
    let ends = |c: char| match c {
        '-' | '.' | '_' => false,
        c if c.is_ascii() => !c.is_ascii_alphanumeric(),
        c => c.is_whitespace() || c.is_control(),
    };
    let end = text.find(ends).unwrap_or(text.len());
    text[..end].trim_end_matches(['.', '-'])
}

/// 30 s after the first failure, doubling up to about an hour.
fn retry_delay(attempts: i32) -> Duration {
    Duration::from_secs(30 * 2u64.pow(attempts.clamp(1, 8) as u32 - 1))
        .min(Duration::from_secs(3600))
}

fn build(queued: &Queued) -> anyhow::Result<Message> {
    let from = Mailbox::new(
        queued.from_name.clone().filter(|n| !n.is_empty()),
        queued.from_address.parse().context("the sender address")?,
    );
    let to: Mailbox = queued
        .to_address
        .as_deref()
        .context("the message has no recipient")?
        .parse()
        .context("the recipient address")?;
    let mut builder = Message::builder()
        .from(from)
        .to(to)
        .subject(&queued.subject)
        .message_id(queued.rfc_message_id.as_ref().map(|id| format!("<{id}>")))
        .header(ContentType::TEXT_PLAIN);
    if let Some(parent) = &queued.in_reply_to {
        builder = builder.in_reply_to(format!("<{parent}>"));
    }
    if !queued.references.is_empty() {
        let chain: Vec<String> = queued
            .references
            .iter()
            .map(|id| format!("<{id}>"))
            .collect();
        builder = builder.references(chain.join(" "));
    }
    // The core writes the e-mail with a sign-in link by itself, and says so (RFC 3834), so that
    // other systems do not answer it. The tickets' messages are agents' words.
    if queued.link_token_hash.is_some() {
        builder = builder.raw_header(HeaderValue::new(
            HeaderName::new_from_ascii_str("Auto-Submitted"),
            "auto-generated".to_owned(),
        ));
    }
    let language = queued.portal_language.as_deref().unwrap_or_default();
    let marks = &queued.removed_passages;
    builder
        .body(crate::removed_passages::read_in(
            language,
            &queued.body_text,
            marks,
        ))
        .context("building the message")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;
    use crate::tickets::{self, TicketState};

    #[test]
    fn plain_smtp_is_only_for_this_machine() {
        assert!(transport("smtp://127.0.0.1:25025", None).is_ok());
        assert!(transport("smtp://mail.example.com", None).is_err());
        assert!(transport("smtp://u:p@mail.example.com?tls=required", None).is_ok());
        assert!(transport("smtps://u:p@mail.example.com", None).is_ok());
    }

    #[test]
    fn addresses_are_covered_however_a_refusal_quotes_them() {
        for (said, logged) in [
            (
                "permanent error (550): 5.1.1 <ada@brightfield.test>: Recipient address rejected: User unknown",
                "permanent error (550): 5.1.1 <***>: Recipient address rejected: User unknown",
            ),
            ("no mailbox ada@brightfield.test.", "no mailbox ***."),
            (
                "ada@brightfield.test... User unknown",
                "***... User unknown",
            ),
            (
                "'ada.o'neil+help@brightfield.test' is full",
                "'***' is full",
            ),
            (
                "\"Ada Ferrini\" <ada@brightfield.test>, bruno@brightfield.test;lena@oakmont.test",
                "\"Ada Ferrini\" <***>, ***;***",
            ),
            (
                "\"ada@brightfield.test\" <ada@brightfield.test>",
                "\"***\" <***>",
            ),
            (
                r#"to <"ada \"the\" ferrini"@brightfield.test> refused"#,
                "to <***> refused",
            ),
            (
                r#"to <\"ada ferrini\"@brightfield.test> refused"#,
                r"to <\***> refused",
            ),
            ("RCPT TO:<ada@[192.0.2.7]> refused", "RCPT TO:<***> refused"),
            ("100% +4 ada@brightfield.test", "100% +4 ***"),
            ("<àda@brîghtfield.test> <用户@例子.test>", "<***> <***>"),
            (
                "see https://mail.example.com/why?id=ada%40brightfield.test&ip=192.0.2.7",
                "see https:***&ip=192.0.2.7",
            ),
            ("rfc822;ada+40brightfield.test", "rfc822;***"),
            ("ada@relay@brightfield.test", "******"),
            (
                "wait 5 @ most, or call +40 now",
                "wait 5 @ most, or call +40 now",
            ),
            ("no address, à, \"quoted\"", "no address, à, \"quoted\""),
            ("@", "@"),
            ("", ""),
        ] {
            assert_eq!(without_addresses(said), logged, "{said}");
        }
    }

    #[test]
    fn retries_slow_down_and_stop_growing() {
        assert_eq!(retry_delay(1), Duration::from_secs(30));
        assert_eq!(retry_delay(2), Duration::from_secs(60));
        assert_eq!(retry_delay(8), Duration::from_secs(3600));
    }

    /// The tickets' messages are queued, sent and retried by the database's time, whatever the
    /// core's clock says: a reply is due as soon as it is written, and is sent after it was.
    #[sqlx::test]
    async fn replies_go_by_the_database_s_time(db: PgPool) {
        let c = testing::customer(&db, "Brightfield").await;
        let r = testing::requester(&db, c, "ada@brightfield.test").await;
        let a = testing::agent(&db, "marco@northgate.test").await;
        let n = testing::ticket(&db, c, Some(r), "first@brightfield.test").await;
        let reply = |text: &'static str| {
            let db = db.clone();
            async move {
                tickets::reply(
                    &db,
                    &crate::clock::Clock::system(),
                    &testing::sender(),
                    n,
                    &tickets::Reply {
                        author: a,
                        body: text,
                        removals: None,
                        then: TicketState::Waiting,
                        works: true,
                    },
                    None,
                )
                .await
                .unwrap();
            }
        };
        // A core whose clock is months behind the database's.
        let behind = crate::clock::Clock::test();

        reply("Restart it.").await;
        let broken = lettre::transport::stub::AsyncStubTransport::new_error();
        assert_eq!(deliver_due(&db, &broken, &behind, None).await.unwrap(), 0);
        let (retry_later,): (bool,) = sqlx::query_as(
            "SELECT next_attempt_at > now() + interval '20 seconds' FROM messages
             WHERE direction = 'outbound'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert!(retry_later, "the retry waits by the database's time");

        reply("Again.").await;
        let working = lettre::transport::stub::AsyncStubTransport::new_ok();
        assert_eq!(deliver_due(&db, &working, &behind, None).await.unwrap(), 1);
        let (in_order,): (bool,) = sqlx::query_as(
            "SELECT sent_at >= created_at FROM messages
             WHERE direction = 'outbound' AND sent_at IS NOT NULL",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert!(in_order, "sent after it was written");
    }

    /// A reply is due as soon as it is written, also when the clock of the core that wrote it is
    /// ahead of the database's.
    #[sqlx::test]
    async fn a_reply_written_by_a_clock_ahead_is_due_at_once(db: PgPool) {
        let c = testing::customer(&db, "Brightfield").await;
        let r = testing::requester(&db, c, "ada@brightfield.test").await;
        let author = testing::agent(&db, "marco@northgate.test").await;
        let n = testing::ticket(&db, c, Some(r), "first@brightfield.test").await;
        let ahead = crate::clock::Clock::shifted();
        ahead.advance(Duration::from_secs(3600));
        let reply = tickets::Reply {
            author,
            body: "Restart it.",
            removals: None,
            then: TicketState::Waiting,
            works: true,
        };
        tickets::reply(&db, &ahead, &testing::sender(), n, &reply, None)
            .await
            .unwrap();
        let working = lettre::transport::stub::AsyncStubTransport::new_ok();
        assert_eq!(deliver_due(&db, &working, &ahead, None).await.unwrap(), 1);
    }

    #[test]
    fn a_reply_carries_its_threading_headers() {
        let queued = Queued {
            message_id: Some(Uuid::new_v4()),
            link_token_hash: None,
            rfc_message_id: Some("out-1@helpdesk.test".into()),
            in_reply_to: Some("first@brightfield.test".into()),
            references: vec![
                "first@brightfield.test".into(),
                "second@brightfield.test".into(),
            ],
            from_address: "helpdesk@helpdesk.test".into(),
            from_name: Some("Help desk".into()),
            to_address: Some("ada@brightfield.test".into()),
            subject: "Re: Printer jams [#7]".into(),
            body_text: "Please restart it.".into(),
            removed_passages: Vec::new(),
            portal_language: None,
            send_attempts: 0,
        };
        let raw = String::from_utf8(build(&queued).unwrap().formatted()).unwrap();
        for expected in [
            "From: \"Help desk\" <helpdesk@helpdesk.test>",
            "To: ada@brightfield.test",
            "Subject: Re: Printer jams [#7]",
            "Message-ID: <out-1@helpdesk.test>",
            "In-Reply-To: <first@brightfield.test>",
            "References: <first@brightfield.test> <second@brightfield.test>",
        ] {
            assert!(raw.contains(expected), "missing {expected:?} in\n{raw}");
        }
    }

    /// Sends a queued reply through the local test mail server and checks the outbox records it;
    /// then checks that a failure is recorded for a retry.
    #[sqlx::test]
    #[ignore = "needs the local test mail server (podman compose up -d)"]
    async fn the_outbox_sends_and_records_failures(db: PgPool) {
        let c = testing::customer(&db, "Brightfield").await;
        let r = testing::requester(&db, c, "ada@brightfield.test").await;
        let a = testing::agent(&db, "marco@northgate.test").await;
        let n = testing::ticket(&db, c, Some(r), "first@brightfield.test").await;
        tickets::reply(
            &db,
            &crate::clock::Clock::system(),
            &testing::sender(),
            n,
            &tickets::Reply {
                author: a,
                body: "Restart it.",
                removals: None,
                then: TicketState::Waiting,
                works: true,
            },
            None,
        )
        .await
        .unwrap();

        let clock = crate::clock::Clock::system();
        let working = transport("smtp://127.0.0.1:25025", None).unwrap();
        assert_eq!(deliver_due(&db, &working, &clock, None).await.unwrap(), 1);
        assert_eq!(
            deliver_due(&db, &working, &clock, None).await.unwrap(),
            0,
            "nothing left"
        );

        tickets::reply(
            &db,
            &crate::clock::Clock::system(),
            &testing::sender(),
            n,
            &tickets::Reply {
                author: a,
                body: "Again.",
                removals: None,
                then: TicketState::Waiting,
                works: true,
            },
            None,
        )
        .await
        .unwrap();
        // Nothing listens on port 9 of this machine.
        let broken = transport("smtp://127.0.0.1:9", None).unwrap();
        let status = tracker("smtp://127.0.0.1:9").unwrap();
        assert_eq!(
            deliver_due(&db, &broken, &clock, Some(&status))
                .await
                .unwrap(),
            0
        );
        assert!(
            status.snapshot().last_error.is_some(),
            "the failure is recorded"
        );
        let (attempts, error, later): (i32, Option<String>, bool) = sqlx::query_as(
            "SELECT send_attempts, last_error, next_attempt_at > now() FROM messages
             WHERE direction = 'outbound' AND sent_at IS NULL",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(attempts, 1);
        assert!(error.is_some());
        assert!(later, "the retry waits");
    }
}
