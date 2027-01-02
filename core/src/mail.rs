//! Incoming mail: routing each received message to a ticket or to the inbox.
//!
//! Routing follows docs/domain-rules.md ("Incoming messages"):
//! a reply joins its ticket, a new message from a known requester opens a ticket, and anything
//! else waits in the inbox, as does everything from a departed requester or an offboarded
//! customer ("People", "Customers, assets and services"). A message a mail system wrote by itself
//! joins the ticket it answers without changing it, and waits in the inbox rather than open one. So does a
//! new message from an address that has opened as many tickets in the last hour as it may
//! (`new_ticket_limit`).

use mail_parser::{Message, MessageParser};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::clock::Clock;
use crate::error::{crossed_another_change, of_the_database_itself};
use crate::new_ticket_limit;
use crate::requesters::Recognised;
use crate::security_record::{MadeFor, Written};
use crate::tickets::{Opener, Opening, Priority, TicketState};

/// The most text kept of a message, in bytes, the line saying that it was cut included.
const MAX_TEXT_BYTES: usize = 1024 * 1024;

/// The last line of a text that was cut.
const CUT_NOTICE: &str = "\n[The text was cut here: at most 1 MiB of a message's text is kept.]";

/// `text` as it is kept: whole up to [`MAX_TEXT_BYTES`], a longer one cut at a character boundary
/// with [`CUT_NOTICE`] as its last line.
fn kept_text(mut text: String) -> String {
    if text.len() > MAX_TEXT_BYTES {
        text.truncate(text.floor_char_boundary(MAX_TEXT_BYTES - CUT_NOTICE.len()));
        text.push_str(CUT_NOTICE);
    }
    text
}

/// The most characters kept of a message's subject, the ellipsis of a cut one included.
const MAX_SUBJECT_CHARS: usize = 500;

/// The most characters kept of a sender's name, the ellipsis of a cut one included.
const MAX_NAME_CHARS: usize = 200;

/// How many of the messages listed in References are read: the last, the nearest to the answer.
const MAX_REFERENCES: usize = 100;

/// A decoded header `text` as it is kept: trimmed, and one longer than `max` characters cut, with
/// an ellipsis as the last of them.
fn kept_header(text: &str, max: usize) -> String {
    let text = text.trim();
    if text.chars().nth(max).is_none() {
        return text.to_owned();
    }
    text.chars().take(max - 1).chain(['…']).collect()
}

/// The first word of a header's value as written, in lower case, without the comments and what
/// follows a `;`, which are for people and parameters; none when nothing is left.
fn first_word(value: &[u8]) -> Option<String> {
    let mut words = String::new();
    let mut comments = 0_u32;
    let mut bytes = value.iter();
    while let Some(&byte) = bytes.next() {
        match byte {
            // Within a comment a backslash takes the next character as it is.
            b'\\' if comments > 0 => drop(bytes.next()),
            b'(' => {
                comments += 1;
                words.push(' ');
            }
            b')' if comments > 0 => comments -= 1,
            b';' if comments == 0 => break,
            _ if comments == 0 => words.push(char::from(byte)),
            _ => {}
        }
    }
    let word = words.split_ascii_whitespace().next()?;
    Some(word.to_ascii_lowercase())
}

/// Whether a mail system wrote the message by itself, as an out-of-office reply, by its headers:
/// `Auto-Submitted` (RFC 3834) with any value but `no` or, when the message has none,
/// `Precedence` with a value that mail systems give their automatic replies. `list` is not one of
/// them: people write through mailing lists. A delivery report (RFC 3464) is none either, whatever
/// it says of itself: it is treated as any other message.
fn is_automatic(message: &Message) -> bool {
    let delivery_report = message.is_content_type("multipart", "report")
        && message
            .content_type()
            .and_then(|c| c.attribute("report-type"))
            .is_some_and(|report| report.eq_ignore_ascii_case("delivery-status"));
    if delivery_report {
        return false;
    }
    let words = |name: &'static str| -> Vec<String> {
        let headers = message.headers().all(name);
        headers.filter_map(|h| first_word(h.raw_value())).collect()
    };
    let submitted = words("Auto-Submitted");
    if submitted.is_empty() {
        let automatic = ["auto_reply", "bulk", "junk"];
        return words("Precedence")
            .iter()
            .any(|word| automatic.contains(&word.as_str()));
    }
    submitted.iter().any(|word| word != "no")
}

/// Why the text of a received e-mail is not kept. Its original is only in the mailbox the help desk reads.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "why", rename_all = "snake_case")]
pub enum TextNotKept {
    /// It is larger than the install reads: `size` bytes.
    TooLarge { size: u64 },
    /// The mail server did not give the whole message, or not its size.
    NotGiven,
    /// It has no usable sender, or the database did not take it.
    Unreadable,
}

impl TextNotKept {
    /// The text kept in place of the message's own, for scripts, for add-ons and for the requester who wrote
    /// it. Agents are told in their language, and to look in the mailbox, which only they can do.
    fn notice(self) -> String {
        match self {
            TextNotKept::TooLarge { size } => {
                let size = readable_size(size);
                format!("[This message was too large to read ({size}).]")
            }
            TextNotKept::NotGiven => {
                "[This message could not be read: the mail server did not give it.]".to_owned()
            }
            TextNotKept::Unreadable => "[This message could not be read.]".to_owned(),
        }
    }
}

/// `bytes` as a person reads a size, such as "31.4 MiB".
fn readable_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    match bytes {
        ..KIB => format!("{bytes} bytes"),
        KIB..MIB => format!("{:.1} KiB", bytes as f64 / KIB as f64),
        MIB.. => format!("{:.1} MiB", bytes as f64 / MIB as f64),
    }
}

/// A received e-mail, reduced to what routing and display need.
#[derive(Debug, Clone)]
pub struct Incoming {
    pub rfc_message_id: Option<String>,
    pub in_reply_to: Vec<String>,
    /// At most the last 100.
    pub references: Vec<String>,
    pub from_address: String,
    /// At most 200 characters: a longer name is cut, and ends with an ellipsis.
    pub from_name: Option<String>,
    /// At most 500 characters, cut as the name is.
    pub subject: String,
    /// At most 1 MiB: a longer text is cut, and says so in its last line.
    pub body_text: String,
    /// A mail system wrote it by itself ([`is_automatic`]).
    pub automatic: bool,
    /// Why `body_text` is not the message's own, if it is not.
    pub text_not_kept: Option<TextNotKept>,
}

impl Incoming {
    /// Parses a raw RFC 5322 message. Returns `None` when it has no usable sender.
    pub fn parse(raw: &[u8]) -> Option<Incoming> {
        let message = MessageParser::default().parse(raw)?;
        let from = message.from()?.first()?;
        let from_address = from.address()?.trim().to_lowercase();
        match from_address.rsplit_once('@') {
            Some((local, domain)) if !local.is_empty() && !domain.is_empty() => {}
            _ => return None,
        }
        // PostgreSQL text cannot hold NUL characters.
        let clean = |s: &str| s.replace('\0', "");
        let list = |l: Option<mail_parser::TextList<'_>>| -> Vec<String> {
            l.map(|l| l.iter().map(|s| s.replace('\0', "")).collect())
                .unwrap_or_default()
        };
        let mut references = list(message.references());
        references.drain(..references.len().saturating_sub(MAX_REFERENCES));
        Some(Incoming {
            rfc_message_id: message.message_id().map(clean),
            in_reply_to: list(message.in_reply_to()),
            references,
            from_name: from.name().map(|n| kept_header(&clean(n), MAX_NAME_CHARS)),
            from_address: clean(&from_address),
            subject: kept_header(
                &clean(message.subject().unwrap_or_default()),
                MAX_SUBJECT_CHARS,
            ),
            body_text: kept_text(message.body_text(0).map(|b| clean(&b)).unwrap_or_default()),
            automatic: is_automatic(&message),
            text_not_kept: None,
        })
    }
}

/// The identifier, the Message-ID, that `headers` give a message, as [`Incoming::parse`] has it.
pub fn identifier_in(headers: &[u8]) -> Option<String> {
    let message = MessageParser::default().parse(headers)?;
    Some(message.message_id()?.replace('\0', ""))
}

/// Where a message ended up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Routed {
    /// Already stored earlier (same Message-ID).
    Duplicate,
    /// Attached to an existing ticket as a reply.
    Reply { ticket_id: Uuid },
    /// Opened a new ticket.
    NewTicket { ticket_id: Uuid },
    /// Waiting in the inbox for an agent.
    Inbox,
}

/// Stores `incoming`, received now by `clock`, and routes it, inside `tx`. When its sender is made a
/// requester, the entry of it is returned too, to be logged once `tx` is committed.
pub async fn route(
    tx: &mut Transaction<'_, Postgres>,
    clock: &Clock,
    incoming: &Incoming,
) -> anyhow::Result<(Routed, Option<Written>)> {
    if let Some(id) = &incoming.rfc_message_id {
        let seen: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM messages WHERE rfc_message_id = $1)")
                .bind(id)
                .fetch_one(&mut **tx)
                .await?;
        if seen {
            return Ok((Routed::Duplicate, None));
        }
    }

    // An automatic message opens no ticket, and so waits for no turn.
    if !incoming.automatic {
        new_ticket_limit::take_turn_of(tx, &incoming.from_address).await?;
    }
    let at = clock.now();
    // 1. Everything from a departed requester or an offboarded customer waits in the inbox,
    //    replies included.
    if waits_in_the_inbox(tx, &incoming.from_address).await? {
        insert_message(tx, incoming, Goes::ToTheInbox, at).await?;
        return Ok((Routed::Inbox, None));
    }

    // 2. A reply to a message already on a ticket joins that ticket, unless the ticket is closed:
    //    then the ticket it opens follows the closed one.
    let thread: Vec<&str> = incoming
        .in_reply_to
        .iter()
        .chain(&incoming.references)
        .map(String::as_str)
        .collect();
    let mut follows = None;
    match answered(tx, &thread).await? {
        Some(Answered::Open(ticket_id)) => {
            let at = crate::ticket_history::instant_on(tx, ticket_id, clock).await?;
            let message = insert_message(tx, incoming, Goes::OnTicket(ticket_id), at).await?;
            // An automatic one changes nothing on the ticket, not even when it last changed.
            if incoming.automatic {
                return Ok((Routed::Reply { ticket_id }, None));
            }
            // A reply reopens a waiting or resolved ticket, and always counts as an update.
            crate::tickets::reopen(tx, ticket_id, message, None, at)
                .await
                .map_err(crate::error::Error::into_anyhow)?;
            return Ok((Routed::Reply { ticket_id }, None));
        }
        Some(Answered::Closed(closed)) => follows = Some(closed),
        None => {}
    }

    // 3. An automatic message opens no ticket and registers no requester.
    if incoming.automatic {
        insert_message(tx, incoming, Goes::ToTheInbox, at).await?;
        return Ok((Routed::Inbox, None));
    }

    // 4. Identify the sender: a registered requester, or a domain registered on a customer.
    let address = &incoming.from_address;
    let (customer_id, known) = match crate::requesters::recognise(tx, address).await? {
        Recognised::Requester { id, customer } => (customer, Some(id)),
        Recognised::Domain { customer } => (customer, None),
        // A departed requester, one of an offboarded customer, or an address of no registered
        // domain: not identified.
        Recognised::Excluded | Recognised::Unknown => {
            insert_message(tx, incoming, Goes::ToTheInbox, at).await?;
            return Ok((Routed::Inbox, None));
        }
    };

    // 5. Past the limit of its address it is held back, and registers no requester. One that answers a
    //    closed ticket is a reply, which never is.
    if follows.is_none() && new_ticket_limit::is_reached(tx, address, at).await? {
        let held_back = Goes::HeldBack {
            customer: customer_id,
        };
        insert_message(tx, incoming, held_back, at).await?;
        return Ok((Routed::Inbox, None));
    }
    let (requester_id, made) = match known {
        Some(requester) => (requester, None),
        None => {
            let (requester, entry) = crate::requesters::create_by_core(
                tx,
                clock,
                MadeFor::IncomingMail,
                customer_id,
                address,
                incoming.from_name.as_deref(),
            )
            .await
            .map_err(crate::error::Error::into_anyhow)?;
            (requester, Some(entry))
        }
    };

    // 6. A new message from a known requester opens a ticket, one answering a closed ticket too:
    //    the sender's, which may be another customer's than the closed ticket's.
    let ticket_id = Uuid::new_v4();
    let title = if incoming.subject.is_empty() {
        "(no subject)"
    } else {
        incoming.subject.as_str()
    };
    crate::tickets::insert_opened(
        tx,
        Opening {
            id: ticket_id,
            opener: Opener::Mail { sorted_by: None },
            customer: customer_id,
            requester: Some(requester_id),
            title,
            priority: Priority::Normal,
            topic: None,
            follows,
            at,
        },
    )
    .await?;
    insert_message(tx, incoming, Goes::OpensTicket(ticket_id), at).await?;
    Ok((Routed::NewTicket { ticket_id }, made))
}

/// The SQL expression for the id of the ticket a message answers, recognised by its mail headers,
/// not by its sender: that of the latest message on a ticket among those whose Message-ID is in
/// `$thread`, an SQL array of the message's In-Reply-To and References; null when no message there
/// is on a ticket. Closed or not is for the query it is put into to judge, of this ticket only:
/// an older closed one in the thread does not count. Expands to a literal, to put into `concat!`.
macro_rules! answered_ticket {
    ($thread:literal) => {
        concat!(
            "(SELECT answered.ticket_id FROM messages answered
              WHERE answered.rfc_message_id = ANY(",
            $thread,
            ") AND answered.ticket_id IS NOT NULL
              ORDER BY answered.created_at DESC LIMIT 1)"
        )
    };
}
pub(crate) use answered_ticket;

/// The ticket a message answers, by its mail headers.
enum Answered {
    /// A ticket that is not closed, which the message joins.
    Open(Uuid),
    /// A closed ticket, which the ticket the message opens follows.
    Closed(Uuid),
}

/// The ticket answered by a message whose In-Reply-To and References are `thread`, as
/// `answered_ticket!` finds it.
async fn answered(
    tx: &mut Transaction<'_, Postgres>,
    thread: &[&str],
) -> sqlx::Result<Option<Answered>> {
    if thread.is_empty() {
        return Ok(None);
    }
    let found: Option<(Uuid, TicketState)> = sqlx::query_as(concat!(
        "SELECT t.id, t.state FROM tickets t WHERE t.id = ",
        answered_ticket!("$1")
    ))
    .bind(thread)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(found.map(|(ticket, state)| {
        if state == TicketState::Closed {
            Answered::Closed(ticket)
        } else {
            Answered::Open(ticket)
        }
    }))
}

/// Whether the sender is a departed requester or a requester of an offboarded customer or, when
/// not a requester, writes from a domain registered on an offboarded customer. The requester is
/// locked, so that one departing or coming back meanwhile is seen; one anonymised meanwhile no longer has
/// the address, whose sender is then someone new.
async fn waits_in_the_inbox(
    tx: &mut Transaction<'_, Postgres>,
    address: &str,
) -> anyhow::Result<bool> {
    let requester: Option<(bool, bool)> = sqlx::query_as(
        "SELECT r.departed_at IS NOT NULL OR c.offboarded_at IS NOT NULL, r.anonymised_at IS NOT NULL
         FROM requester_addresses a
         JOIN requesters r ON r.id = a.requester_id
         JOIN customers c ON c.id = r.customer_id
         WHERE a.address = $1
         FOR SHARE OF r",
    )
    .bind(address)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((waits, false)) = requester {
        return Ok(waits);
    }
    let domain = address.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM customer_domains d JOIN customers c ON c.id = d.customer_id
                        WHERE d.domain = $1 AND c.offboarded_at IS NOT NULL)",
    )
    .bind(domain)
    .fetch_one(&mut **tx)
    .await?)
}

/// Where a message goes as it is stored.
enum Goes {
    /// On a ticket there is, which it answers.
    OnTicket(Uuid),
    /// On the ticket it opens, which counts for the limit of its address.
    OpensTicket(Uuid),
    ToTheInbox,
    /// To the inbox, in place of opening a ticket of `customer`, as its address is at the limit.
    HeldBack {
        customer: Uuid,
    },
}

async fn insert_message(
    tx: &mut Transaction<'_, Postgres>,
    incoming: &Incoming,
    goes: Goes,
    at: OffsetDateTime,
) -> anyhow::Result<Uuid> {
    let (ticket_id, opened_ticket, held_for) = match goes {
        Goes::OnTicket(ticket) => (Some(ticket), false, None),
        Goes::OpensTicket(ticket) => (Some(ticket), true, None),
        Goes::ToTheInbox => (None, false, None),
        Goes::HeldBack { customer } => (None, false, Some(customer)),
    };
    let id = Uuid::new_v4();
    // `in_reply_to` holds one id: the others go with the references, so that a message sorted from
    // the inbox is known to answer the same messages as a routed one.
    let others_answered = incoming.in_reply_to.iter().skip(1);
    let references: Vec<&String> = others_answered
        .filter(|id| !incoming.references.contains(id))
        .chain(&incoming.references)
        .collect();
    sqlx::query(
        "INSERT INTO messages (id, ticket_id, direction, rfc_message_id, in_reply_to, \"references\",
                               from_address, from_name, subject, body_text, automatic,
                               text_not_kept, created_at, opened_ticket_by_itself, held_for_customer_id)
         VALUES ($1, $2, 'inbound', $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
    )
    .bind(id)
    .bind(ticket_id)
    .bind(&incoming.rfc_message_id)
    .bind(incoming.in_reply_to.first())
    .bind(references)
    .bind(&incoming.from_address)
    .bind(&incoming.from_name)
    .bind(&incoming.subject)
    .bind(&incoming.body_text)
    .bind(incoming.automatic)
    .bind(incoming.text_not_kept.map(sqlx::types::Json))
    .bind(at)
    .bind(opened_ticket)
    .bind(held_for)
    .execute(&mut **tx)
    .await?;
    let ticket_number: Option<i64> = match ticket_id {
        Some(ticket) => Some(
            sqlx::query_scalar("SELECT number FROM tickets WHERE id = $1")
                .bind(ticket)
                .fetch_one(&mut **tx)
                .await?,
        ),
        None => None,
    };
    emit_received(
        tx,
        Received {
            id,
            ticket_number,
            from_address: &incoming.from_address,
            from_name: incoming.from_name.as_deref(),
            subject: &incoming.subject,
            body_text: &incoming.body_text,
            automatic: incoming.automatic,
        },
    )
    .await
    .map_err(crate::error::Error::into_anyhow)?;
    Ok(id)
}

/// A message received by e-mail or written in the portal, as add-ons hear of it.
pub(crate) struct Received<'a> {
    pub id: Uuid,
    /// The ticket it is on; none in the inbox.
    pub ticket_number: Option<i64>,
    pub from_address: &'a str,
    pub from_name: Option<&'a str>,
    pub subject: &'a str,
    pub body_text: &'a str,
    pub automatic: bool,
}

/// Records that `message` was received, for the add-ons registered for `message.received`.
pub(crate) async fn emit_received(
    tx: &mut Transaction<'_, Postgres>,
    message: Received<'_>,
) -> crate::error::Result<()> {
    crate::addons::emit(
        tx,
        crate::addons::MESSAGE_RECEIVED,
        serde_json::json!({
            "message_id": message.id,
            "ticket_number": message.ticket_number,
            "from_address": message.from_address,
            "from_name": message.from_name,
            "subject": message.subject,
            "body_text": message.body_text,
            "automatic": message.automatic,
        }),
    )
    .await
}

/// Routes one fetched message. One that cannot be parsed or routed is parked in the inbox, so that one bad
/// message never stops the ones after it. Returns the entry of the requester its sender is made, if they are
/// made one, to be logged once `tx` is committed. The links to choose a new password that are in it end.
pub async fn store(
    tx: &mut Transaction<'_, Postgres>,
    clock: &Clock,
    uid: i64,
    raw: &[u8],
) -> anyhow::Result<Option<Written>> {
    let links = crate::password_links::links_in(tx, raw).await;
    let made = route_or_park(
        tx,
        clock,
        uid,
        Incoming::parse(raw),
        raw,
        TextNotKept::Unreadable,
    )
    .await?;
    crate::password_links::end(tx, &links).await;
    Ok(made)
}

/// Routes, or parks, a message of which at most the `headers` were fetched, as [`store`] does the
/// others: its text says why in place of the body.
pub async fn store_headers(
    tx: &mut Transaction<'_, Postgres>,
    clock: &Clock,
    uid: i64,
    headers: &[u8],
    why: TextNotKept,
) -> anyhow::Result<Option<Written>> {
    let incoming = Incoming::parse(headers).map(|incoming| Incoming {
        body_text: why.notice(),
        text_not_kept: Some(why),
        ..incoming
    });
    route_or_park(tx, clock, uid, incoming, headers, why).await
}

/// Routes `incoming`, or parks it in the inbox, as it is when it cannot be routed: with its text and all that
/// was read of it, as nothing else of it is kept. One without a usable sender, `None`, only says `why` its
/// text is not kept. `raw` is what was fetched of it. When it is the database that cannot take it now, it is
/// an error, for the message to be read again.
async fn route_or_park(
    tx: &mut Transaction<'_, Postgres>,
    clock: &Clock,
    uid: i64,
    incoming: Option<Incoming>,
    raw: &[u8],
    why: TextNotKept,
) -> anyhow::Result<Option<Written>> {
    let Some(incoming) = incoming else {
        tracing::warn!(
            uid,
            "a message without a usable sender; parked in the inbox"
        );
        park(tx, raw, why, clock.now()).await?;
        return Ok(None);
    };
    let mut attempt = sqlx::Connection::begin(&mut **tx).await?;
    let why_not_routed = match route(&mut attempt, clock, &incoming).await {
        Ok((routed, made)) => {
            attempt.commit().await?;
            tracing::debug!(uid, ?routed, "routed message");
            return Ok(made);
        }
        Err(error) => {
            attempt.rollback().await?;
            error
        }
    };
    if stored_meanwhile(&why_not_routed) {
        tracing::debug!(uid, "another core stored the message at the same time");
        return Ok(None);
    }
    if would_pass(&why_not_routed) {
        return Err(why_not_routed);
    }
    park_as_it_is(tx, clock, &incoming, raw, why).await?;
    tracing::warn!(
        uid,
        error = format!("{why_not_routed:#}"),
        "could not route a message; parked in the inbox"
    );
    Ok(None)
}

/// Puts `incoming` in the inbox with as much of it as the database takes: its identifiers may be what it does
/// not, such as one too long for an index.
async fn park_as_it_is(
    tx: &mut Transaction<'_, Postgres>,
    clock: &Clock,
    incoming: &Incoming,
    raw: &[u8],
    why: TextNotKept,
) -> anyhow::Result<()> {
    let without_identifiers = Incoming {
        rfc_message_id: None,
        in_reply_to: Vec::new(),
        references: Vec::new(),
        ..incoming.clone()
    };
    for incoming in [incoming, &without_identifiers] {
        let mut attempt = sqlx::Connection::begin(&mut **tx).await?;
        match insert_message(&mut attempt, incoming, Goes::ToTheInbox, clock.now()).await {
            Ok(_) => return Ok(attempt.commit().await?),
            Err(error) => {
                attempt.rollback().await?;
                if would_pass(&error) {
                    return Err(error);
                }
            }
        }
    }
    park(tx, raw, why, clock.now()).await
}

/// What the database said, when `error` is of it.
fn of_database(error: &anyhow::Error) -> Option<&dyn sqlx::error::DatabaseError> {
    let mut causes = error.chain();
    causes.find_map(|cause| cause.downcast_ref::<sqlx::Error>()?.as_database_error())
}

/// Whether the message could not be stored as another core stored it since it was looked for.
fn stored_meanwhile(error: &anyhow::Error) -> bool {
    of_database(error).is_some_and(|said| said.constraint() == Some("messages_rfc_message_id_key"))
}

/// Whether the message may be stored at another time, as the database could not take it at this one.
fn would_pass(error: &anyhow::Error) -> bool {
    of_database(error)
        .is_some_and(|said| crossed_another_change(said) || of_the_database_itself(said))
}

/// Puts an unreadable message in the inbox, which says `why` in place of its text. It is marked as automatic
/// when the headers in `raw` say so, as any other.
async fn park(
    tx: &mut Transaction<'_, Postgres>,
    raw: &[u8],
    why: TextNotKept,
    at: OffsetDateTime,
) -> anyhow::Result<()> {
    let automatic = MessageParser::default()
        .parse(raw)
        .is_some_and(|message| is_automatic(&message));
    sqlx::query(
        "INSERT INTO messages (id, direction, from_address, subject, body_text, automatic,
                               text_not_kept, created_at)
         VALUES ($1, 'inbound', '(unreadable)', '(unreadable message)', $2, $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(why.notice())
    .bind(automatic)
    .bind(sqlx::types::Json(why))
    .bind(at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::customer_access::CustomerAccess;
    use sqlx::PgPool;

    fn mail(from: &str, id: &str, in_reply_to: Option<&str>) -> Incoming {
        let mut raw = format!(
            "From: Ada Ferrini <{from}>\r\nTo: helpdesk@helpdesk.test\r\nMessage-ID: <{id}>\r\nSubject: PC will not start\r\n"
        );
        if let Some(parent) = in_reply_to {
            raw.push_str(&format!("In-Reply-To: <{parent}>\r\n"));
        }
        raw.push_str("\r\nIt shows a black screen.\r\n");
        Incoming::parse(raw.as_bytes()).expect("test mail parses")
    }

    async fn customer(db: &PgPool, name: &str, domain: Option<&str>) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO customers (id, name) VALUES ($1, $2)")
            .bind(id)
            .bind(name)
            .execute(db)
            .await
            .unwrap();
        if let Some(domain) = domain {
            sqlx::query("INSERT INTO customer_domains (domain, customer_id) VALUES ($1, $2)")
                .bind(domain)
                .bind(id)
                .execute(db)
                .await
                .unwrap();
        }
        id
    }

    async fn route_one(db: &PgPool, incoming: &Incoming) -> Routed {
        let mut tx = db.begin().await.unwrap();
        let (routed, _) = route(&mut tx, &Clock::system(), incoming).await.unwrap();
        tx.commit().await.unwrap();
        routed
    }

    #[test]
    fn parses_sender_and_headers() {
        let m = mail(
            "Ada@Brightfield.test",
            "a1@brightfield.test",
            Some("p@helpdesk.test"),
        );
        assert_eq!(m.from_address, "ada@brightfield.test");
        assert_eq!(m.from_name.as_deref(), Some("Ada Ferrini"));
        assert_eq!(m.rfc_message_id.as_deref(), Some("a1@brightfield.test"));
        assert_eq!(m.in_reply_to, vec!["p@helpdesk.test"]);
        assert_eq!(m.subject, "PC will not start");
        assert!(m.body_text.contains("black screen"));
    }

    #[sqlx::test]
    async fn unknown_sender_goes_to_the_inbox(db: PgPool) {
        assert_eq!(
            route_one(
                &db,
                &mail("someone@elsewhere.test", "x1@elsewhere.test", None)
            )
            .await,
            Routed::Inbox
        );
        let tickets: i64 = sqlx::query_scalar("SELECT count(*) FROM tickets")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(tickets, 0);
    }

    #[sqlx::test]
    async fn known_domain_creates_the_requester_and_opens_a_ticket(db: PgPool) {
        let brightfield = customer(&db, "Brightfield", Some("brightfield.test")).await;
        let Routed::NewTicket { ticket_id } = route_one(
            &db,
            &mail("ada@brightfield.test", "a1@brightfield.test", None),
        )
        .await
        else {
            panic!("expected a new ticket");
        };
        let (customer_id, title): (Uuid, String) =
            sqlx::query_as("SELECT customer_id, title FROM tickets WHERE id = $1")
                .bind(ticket_id)
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(customer_id, brightfield);
        assert_eq!(title, "PC will not start");
        let requesters: i64 =
            sqlx::query_scalar("SELECT count(*) FROM requesters WHERE customer_id = $1")
                .bind(brightfield)
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(requesters, 1);
    }

    #[sqlx::test]
    async fn a_reply_joins_its_ticket_and_reopens_it(db: PgPool) {
        customer(&db, "Brightfield", Some("brightfield.test")).await;
        let Routed::NewTicket { ticket_id } = route_one(
            &db,
            &mail("ada@brightfield.test", "a1@brightfield.test", None),
        )
        .await
        else {
            panic!("expected a new ticket");
        };
        crate::testing::let_tickets_change_past_the_core(&db).await;
        sqlx::query("UPDATE tickets SET state = 'resolved' WHERE id = $1")
            .bind(ticket_id)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(
            route_one(
                &db,
                &mail(
                    "ada@brightfield.test",
                    "a2@brightfield.test",
                    Some("a1@brightfield.test")
                )
            )
            .await,
            Routed::Reply { ticket_id }
        );
        let state: String = sqlx::query_scalar("SELECT state FROM tickets WHERE id = $1")
            .bind(ticket_id)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(state, "open");
    }

    /// A reply reopening a waiting ticket is a change of state by that message, which add-ons
    /// also get as `message.received`; one joining an open ticket changes no state.
    #[sqlx::test]
    async fn a_reply_reopening_its_ticket_is_recorded_as_changed_by_it(db: PgPool) {
        crate::testing::listener(&db).await;
        customer(&db, "Brightfield", Some("brightfield.test")).await;
        let Routed::NewTicket { ticket_id } = route_one(
            &db,
            &mail("ada@brightfield.test", "a1@brightfield.test", None),
        )
        .await
        else {
            panic!("expected a new ticket");
        };
        let reply =
            |id: &'static str| mail("ada@brightfield.test", id, Some("a1@brightfield.test"));
        route_one(&db, &reply("a2@brightfield.test")).await;
        assert_eq!(
            crate::testing::state_changes(&db).await,
            Vec::<serde_json::Value>::new()
        );

        crate::testing::let_tickets_change_past_the_core(&db).await;
        sqlx::query(
            "UPDATE tickets SET state = 'waiting', waiting_reason = 'customer' WHERE id = $1",
        )
        .bind(ticket_id)
        .execute(&db)
        .await
        .unwrap();
        route_one(&db, &reply("a3@brightfield.test")).await;
        let (number, message): (i64, Uuid) = sqlx::query_as(
            "SELECT t.number, m.id FROM tickets t JOIN messages m ON m.ticket_id = t.id
             WHERE m.rfc_message_id = 'a3@brightfield.test'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(
            crate::testing::state_changes(&db).await,
            [
                serde_json::json!({"ticket_number": number, "old_state": "waiting",
                "new_state": "open", "changed_by": {"kind": "message", "message_id": message}})
            ]
        );
    }

    #[sqlx::test]
    async fn a_reply_to_a_closed_ticket_opens_a_new_one(db: PgPool) {
        customer(&db, "Brightfield", Some("brightfield.test")).await;
        let Routed::NewTicket { ticket_id } = route_one(
            &db,
            &mail("ada@brightfield.test", "a1@brightfield.test", None),
        )
        .await
        else {
            panic!("expected a new ticket");
        };
        crate::testing::let_tickets_change_past_the_core(&db).await;
        sqlx::query("UPDATE tickets SET state = 'closed' WHERE id = $1")
            .bind(ticket_id)
            .execute(&db)
            .await
            .unwrap();
        let routed = route_one(
            &db,
            &mail(
                "ada@brightfield.test",
                "a2@brightfield.test",
                Some("a1@brightfield.test"),
            ),
        )
        .await;
        assert!(matches!(routed, Routed::NewTicket { ticket_id: other } if other != ticket_id));
    }

    #[sqlx::test]
    async fn the_requester_answering_our_reply_lands_on_the_same_ticket(db: PgPool) {
        use crate::testing;
        use crate::tickets::{self, TicketState};

        customer(&db, "Brightfield", Some("brightfield.test")).await;
        let Routed::NewTicket { ticket_id } = route_one(
            &db,
            &mail("ada@brightfield.test", "a1@brightfield.test", None),
        )
        .await
        else {
            panic!("expected a new ticket");
        };
        let number: i64 = sqlx::query_scalar("SELECT number FROM tickets WHERE id = $1")
            .bind(ticket_id)
            .fetch_one(&db)
            .await
            .unwrap();
        let agent = testing::agent(&db, "marco@northgate.test").await;
        tickets::reply(
            &db,
            &Clock::system(),
            &testing::sender(),
            number,
            &tickets::Reply {
                author: agent,
                body: "Restart it.",
                removals: None,
                then: TicketState::Waiting,
                works: true,
            },
            None,
        )
        .await
        .unwrap();
        let ours: String =
            sqlx::query_scalar("SELECT rfc_message_id FROM messages WHERE direction = 'outbound'")
                .fetch_one(&db)
                .await
                .unwrap();

        let answer = mail("ada@brightfield.test", "a2@brightfield.test", Some(&ours));
        assert_eq!(route_one(&db, &answer).await, Routed::Reply { ticket_id });
        assert_eq!(testing::state(&db, number).await, "open");
    }

    /// A key requester answering a reply on a ticket without a requester writes on that ticket,
    /// which reopens and stays without a requester.
    #[sqlx::test]
    async fn a_key_requester_s_answer_joins_the_ticket_without_becoming_its_requester(db: PgPool) {
        use crate::testing;
        use crate::tickets::{self, TicketState};

        let brightfield = customer(&db, "Brightfield", Some("brightfield.test")).await;
        let lena = testing::requester(&db, brightfield, "lena@brightfield.test").await;
        crate::key_requesters::mark(&db, crate::testing::cli(), lena, None)
            .await
            .unwrap();
        let number = testing::ticket(&db, brightfield, None, "alert@monitor.test").await;
        let agent = testing::agent(&db, "marco@northgate.test").await;
        tickets::reply(
            &db,
            &Clock::system(),
            &testing::sender(),
            number,
            &tickets::Reply {
                author: agent,
                body: "The backup failed overnight; we are on it.",
                removals: None,
                then: TicketState::Waiting,
                works: true,
            },
            None,
        )
        .await
        .unwrap();
        let ours: String =
            sqlx::query_scalar("SELECT rfc_message_id FROM messages WHERE direction = 'outbound'")
                .fetch_one(&db)
                .await
                .unwrap();

        let answer = mail("lena@brightfield.test", "l1@brightfield.test", Some(&ours));
        let Routed::Reply { .. } = route_one(&db, &answer).await else {
            panic!("the answer did not join the ticket");
        };
        let ticket = tickets::detail_without_remote_sessions(&db, number)
            .await
            .unwrap();
        assert!(ticket.requester.is_none(), "she became its requester");
        assert_eq!(ticket.state, TicketState::Open);
        assert_eq!(ticket.timeline.len(), 3);
    }

    #[sqlx::test]
    async fn the_same_message_is_stored_once(db: PgPool) {
        let m = mail("someone@elsewhere.test", "x1@elsewhere.test", None);
        assert_eq!(route_one(&db, &m).await, Routed::Inbox);
        assert_eq!(route_one(&db, &m).await, Routed::Duplicate);
    }

    #[sqlx::test]
    async fn replies_from_offboarded_customers_go_to_the_inbox(db: PgPool) {
        let brightfield = customer(&db, "Brightfield", Some("brightfield.test")).await;
        route_one(
            &db,
            &mail("ada@brightfield.test", "a1@brightfield.test", None),
        )
        .await;
        sqlx::query("UPDATE customers SET offboarded_at = now() WHERE id = $1")
            .bind(brightfield)
            .execute(&db)
            .await
            .unwrap();
        let reply = mail(
            "ada@brightfield.test",
            "a2@brightfield.test",
            Some("a1@brightfield.test"),
        );
        assert_eq!(route_one(&db, &reply).await, Routed::Inbox);
    }

    #[sqlx::test]
    async fn a_message_that_cannot_be_routed_is_parked_and_does_not_block(db: PgPool) {
        customer(&db, "Brightfield", Some("brightfield.test")).await;
        let bad = b"From: <@brightfield.test>\r\nMessage-ID: <bad@brightfield.test>\r\nSubject: x\r\n\r\nbody\r\n";
        let good = b"From: Ada Ferrini <ada@brightfield.test>\r\nMessage-ID: <good@brightfield.test>\r\nSubject: Printer\r\n\r\nIt jams.\r\n";
        let mut tx = db.begin().await.unwrap();
        store(&mut tx, &Clock::system(), 1, bad).await.unwrap();
        store(&mut tx, &Clock::system(), 2, good).await.unwrap();
        tx.commit().await.unwrap();
        let parked: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM messages WHERE ticket_id IS NULL AND from_address = '(unreadable)'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        let tickets: i64 = sqlx::query_scalar("SELECT count(*) FROM tickets")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!((parked, tickets), (1, 1));
    }

    /// Whatever stops a message from being routed, it waits in the inbox with all that was read of it, as its
    /// original is not kept; one whose identifier the database cannot take, without that.
    #[sqlx::test]
    async fn a_message_that_cannot_be_routed_waits_in_the_inbox_as_it_is(db: PgPool) {
        customer(&db, "Brightfield", Some("brightfield.test")).await;
        crate::testing::fails_to_open_tickets(&db, "22000").await;
        let message = |id: &str| {
            format!(
                "From: Ada Ferrini <ada@brightfield.test>\r\nMessage-ID: <{id}>\r\n\
                 Subject: Printer\r\n\r\nIt jams."
            )
        };
        // Of characters that do not compress, over what an index of PostgreSQL takes.
        let long: String = (0..600)
            .map(|_| Uuid::new_v4().simple().to_string())
            .collect();
        let long = format!("{long}@brightfield.test");
        let mut tx = db.begin().await.unwrap();
        for id in ["1@brightfield.test", &long] {
            store(&mut tx, &Clock::system(), 1, message(id).as_bytes())
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        type Kept = (Option<String>, String, String, String, bool);
        let kept: Vec<Kept> = sqlx::query_as(
            "SELECT rfc_message_id, from_address, subject, body_text, text_not_kept IS NULL
             FROM messages WHERE ticket_id IS NULL ORDER BY rfc_message_id",
        )
        .fetch_all(&db)
        .await
        .unwrap();
        let expected = |id: Option<&str>| {
            let ada = "ada@brightfield.test".to_owned();
            (
                id.map(str::to_owned),
                ada,
                "Printer".into(),
                "It jams.".into(),
                true,
            )
        };
        assert_eq!(kept, [expected(Some("1@brightfield.test")), expected(None)]);
    }

    /// Two cores read the same message at the same time: it is stored once, and not again without its
    /// identifier by the one that comes second.
    #[sqlx::test]
    async fn a_message_two_cores_store_at_once_is_there_once(db: PgPool) {
        let raw = b"From: ada@brightfield.test\r\nMessage-ID: <1@brightfield.test>\r\n\r\nIt jams.";
        let clock = Clock::system();
        let (mut one, mut other) = (db.begin().await.unwrap(), db.begin().await.unwrap());
        store(&mut one, &clock, 1, raw).await.unwrap();
        let waits = async {
            let waiting = "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                           WHERE datname = current_database() AND wait_event_type = 'Lock')";
            while !sqlx::query_scalar::<_, bool>(waiting)
                .fetch_one(&db)
                .await
                .unwrap()
            {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            one.commit().await.unwrap();
        };
        let (stored, ()) = tokio::join!(store(&mut other, &clock, 1, raw), waits);
        stored.unwrap();
        other.commit().await.unwrap();
        let there: i64 = sqlx::query_scalar("SELECT count(*) FROM messages")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(there, 1);
    }

    /// What the database says of a moment, as a change crossed by another, is no reason to park a message: it
    /// is left to be read again.
    #[sqlx::test]
    async fn a_message_the_database_cannot_take_now_is_left_to_be_read_again(db: PgPool) {
        customer(&db, "Brightfield", Some("brightfield.test")).await;
        let raw = b"From: ada@brightfield.test\r\nMessage-ID: <1@brightfield.test>\r\n\r\nIt jams.";
        for code in ["40P01", "53100"] {
            crate::testing::fails_to_open_tickets(&db, code).await;
            let mut tx = db.begin().await.unwrap();
            assert!(store(&mut tx, &Clock::system(), 1, raw).await.is_err());
            tx.rollback().await.unwrap();
        }
    }

    #[sqlx::test]
    async fn a_nul_byte_in_the_body_is_dropped(db: PgPool) {
        customer(&db, "Brightfield", Some("brightfield.test")).await;
        let raw = b"From: Ada Ferrini <ada@brightfield.test>\r\nMessage-ID: <nul@brightfield.test>\r\nSubject: x\r\n\r\nbefore\0after\r\n";
        let mut tx = db.begin().await.unwrap();
        store(&mut tx, &Clock::system(), 1, raw).await.unwrap();
        tx.commit().await.unwrap();
        let body: String = sqlx::query_scalar("SELECT body_text FROM messages")
            .fetch_one(&db)
            .await
            .unwrap();
        assert!(body.starts_with("beforeafter"));
    }

    #[sqlx::test]
    async fn senders_of_offboarded_customers_go_to_the_inbox(db: PgPool) {
        let brightfield = customer(&db, "Brightfield", Some("brightfield.test")).await;
        route_one(
            &db,
            &mail("ada@brightfield.test", "a1@brightfield.test", None),
        )
        .await;
        sqlx::query("UPDATE customers SET offboarded_at = now() WHERE id = $1")
            .bind(brightfield)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(
            route_one(
                &db,
                &mail("ada@brightfield.test", "a2@brightfield.test", None)
            )
            .await,
            Routed::Inbox
        );
        assert_eq!(
            route_one(
                &db,
                &mail("bruno@brightfield.test", "b1@brightfield.test", None)
            )
            .await,
            Routed::Inbox
        );
    }

    #[sqlx::test]
    async fn a_customer_that_comes_back_gets_its_mail_again(db: PgPool) {
        let brightfield = customer(&db, "Brightfield", Some("brightfield.test")).await;
        let Routed::NewTicket { ticket_id } = route_one(
            &db,
            &mail("ada@brightfield.test", "a1@brightfield.test", None),
        )
        .await
        else {
            panic!("expected a new ticket");
        };
        crate::customers::offboard(&db, crate::testing::cli(), brightfield)
            .await
            .unwrap();
        assert_eq!(
            route_one(
                &db,
                &mail("ada@brightfield.test", "a2@brightfield.test", None)
            )
            .await,
            Routed::Inbox
        );

        crate::customers::bring_back(&db, crate::testing::cli(), brightfield)
            .await
            .unwrap();
        let reply = mail(
            "ada@brightfield.test",
            "a3@brightfield.test",
            Some("a1@brightfield.test"),
        );
        assert_eq!(route_one(&db, &reply).await, Routed::Reply { ticket_id });
        assert!(matches!(
            route_one(
                &db,
                &mail("ada@brightfield.test", "a4@brightfield.test", None)
            )
            .await,
            Routed::NewTicket { ticket_id: other } if other != ticket_id
        ));
        assert!(
            matches!(
                route_one(
                    &db,
                    &mail("bruno@brightfield.test", "b1@brightfield.test", None)
                )
                .await,
                Routed::NewTicket { .. }
            ),
            "its domains identify new requesters again"
        );
    }

    #[sqlx::test]
    async fn every_message_from_a_departed_requester_waits_in_the_inbox(db: PgPool) {
        let brightfield = customer(&db, "Brightfield", Some("brightfield.test")).await;
        let ada = crate::testing::requester(&db, brightfield, "ada@brightfield.test").await;
        crate::requesters::add_address(
            &db,
            crate::testing::cli(),
            ada,
            "ada@home.test",
            &CustomerAccess::All,
        )
        .await
        .unwrap();
        let Routed::NewTicket { ticket_id } = route_one(
            &db,
            &mail("ada@brightfield.test", "a1@brightfield.test", None),
        )
        .await
        else {
            panic!("expected a new ticket");
        };

        crate::requesters::depart(&db, crate::testing::cli(), ada)
            .await
            .unwrap();
        for (from, id, reply_to) in [
            ("ada@brightfield.test", "a2@brightfield.test", None),
            ("ada@home.test", "h1@home.test", None),
            (
                "ada@brightfield.test",
                "a3@brightfield.test",
                Some("a1@brightfield.test"),
            ),
            ("ada@home.test", "h2@home.test", Some("a1@brightfield.test")),
        ] {
            assert_eq!(
                route_one(&db, &mail(from, id, reply_to)).await,
                Routed::Inbox,
                "{id} from {from}"
            );
        }

        crate::requesters::bring_back(&db, crate::testing::cli(), ada)
            .await
            .unwrap();
        assert_eq!(
            route_one(
                &db,
                &mail("ada@home.test", "h3@home.test", Some("a1@brightfield.test"))
            )
            .await,
            Routed::Reply { ticket_id }
        );
        assert!(matches!(
            route_one(&db, &mail("ada@home.test", "h4@home.test", None)).await,
            Routed::NewTicket { .. }
        ));
    }

    #[sqlx::test]
    async fn any_address_of_a_requester_identifies_them(db: PgPool) {
        let brightfield = customer(&db, "Brightfield", None).await;
        let ada = crate::testing::requester(&db, brightfield, "ada@brightfield.test").await;
        crate::requesters::add_address(
            &db,
            crate::testing::cli(),
            ada,
            "ada.ferrini@home.test",
            &CustomerAccess::All,
        )
        .await
        .unwrap();
        let Routed::NewTicket { ticket_id } =
            route_one(&db, &mail("ada.ferrini@home.test", "h1@home.test", None)).await
        else {
            panic!("expected a new ticket");
        };
        let requester: Uuid = sqlx::query_scalar("SELECT requester_id FROM tickets WHERE id = $1")
            .bind(ticket_id)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(requester, ada);

        sqlx::query("UPDATE customers SET offboarded_at = now() WHERE id = $1")
            .bind(brightfield)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(
            route_one(
                &db,
                &mail(
                    "ada.ferrini@home.test",
                    "h2@home.test",
                    Some("h1@home.test")
                )
            )
            .await,
            Routed::Inbox,
            "every address of an offboarded customer's requester waits in the inbox"
        );
    }
}
