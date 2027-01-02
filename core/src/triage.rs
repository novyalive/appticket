//! What agents do with a message waiting in the inbox: open a ticket for it, attach it to an
//! existing ticket, or discard it, also with all the others from its sender.

use std::collections::HashSet;

use sqlx::{PgExecutor, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::catalog::CustomerRef;
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::error::{Error, Result, rule};
use crate::pages::PageEnd;
use crate::security_record::Recording;
use crate::snapshot::{Snapshot, there_in_snapshot};
use crate::tickets::{FollowedTicket, Opener, Opening, Priority};

/// The SQL expression for the mail domain of the sender of a message `m`, as it is kept, in lower case;
/// null when it has no usable sender. Expands to a literal, to put into `concat!`.
macro_rules! sender_domain {
    () => {
        "substring(m.from_address FROM '@([^@]+)$')"
    };
}

/// The SQL expression for the customer an inbound message `m` is attributed to, for certain: the one whose
/// ticket it would have opened, when it was held back as its address was at the limit (`new_ticket_limit`),
/// since whoever would see that ticket sees the message in its place; or its
/// sender's address belongs to a departed requester or to a requester of an offboarded customer,
/// or its domain to an offboarded customer, and nothing about the sender leads to another
/// customer. Null for every other sender, whom only agents with access to all customers see: the
/// customer of an unidentified sender is never guessed (ADR 0012). Read with the inbox, so that a
/// requester or a customer brought back takes their messages back to those agents. Its aliases
/// start with `sender_` so that they shadow none of the query it is put into; `sender_row` is a
/// single empty row for the left joins to start from, so that a sender nobody knows still gives
/// a row, with null. One anonymised since, or whose sender was, keeps the customer it was attributed to then. The domain is
/// taken from the address in a query of its own, once for the message rather than once for each domain
/// it is compared with, which over a full inbox takes seconds. Expands to a literal, to put into
/// `concat!`.
macro_rules! attributed_customer {
    () => {
        concat!("(SELECT CASE WHEN m.anonymised_at IS NOT NULL OR m.anonymised_customer_id IS NOT NULL THEN m.anonymised_customer_id
                      WHEN m.held_for_customer_id IS NOT NULL THEN m.held_for_customer_id
                      WHEN (sender_requester.departed_at IS NOT NULL
                            OR sender_requester_customer.offboarded_at IS NOT NULL
                            OR sender_domain_customer.offboarded_at IS NOT NULL)
                       AND (sender_requester.customer_id IS NULL
                            OR sender_domain_customer.id IS NULL
                            OR sender_requester.customer_id = sender_domain_customer.id)
                      THEN coalesce(sender_requester.customer_id, sender_domain_customer.id) END
          FROM (SELECT) sender_row
          LEFT JOIN requester_addresses sender_address ON sender_address.address = m.from_address
          LEFT JOIN requesters sender_requester
                 ON sender_requester.id = sender_address.requester_id
          LEFT JOIN customers sender_requester_customer
                 ON sender_requester_customer.id = sender_requester.customer_id
          LEFT JOIN customer_domains sender_domain
                 ON sender_domain.domain = (SELECT ", $crate::triage::sender_domain!(), ")
          LEFT JOIN customers sender_domain_customer
                 ON sender_domain_customer.id = sender_domain.customer_id)")
    };
}
pub(crate) use {attributed_customer, sender_domain};

/// The SQL condition that the message `m` waits in the inbox and is shown there to an agent whose
/// narrowing is `$1`: what the inbox lists, and what is counted as waiting there. Expands to a literal,
/// to put into `concat!`.
macro_rules! shown_in_the_inbox {
    () => {
        concat!(
            "m.direction = 'inbound' AND m.ticket_id IS NULL AND m.discarded_at IS NULL
             AND ($1::uuid[] IS NULL OR ",
            $crate::triage::attributed_customer!(),
            " = ANY($1))"
        )
    };
}
pub(crate) use shown_in_the_inbox;

/// Whose messages the inbox is narrowed to, in lower case as senders are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SenderFilter {
    /// A whole address, with whatever comes before its last `@`.
    Address(String),
    /// Every address at a mail domain, and none at its subdomains.
    Domain(String),
}

impl SenderFilter {
    /// The sender `text` names: a whole address, or a whole domain, with an `@` before it or not; none when
    /// it is neither. A domain without a dot, as of a device on the local network, is told from a word by that `@`.
    /// An address is not looked at more closely than an incoming e-mail's is, so that any kept one is found.
    pub fn named(text: &str) -> Option<SenderFilter> {
        let text = text.trim().to_lowercase();
        // PostgreSQL text cannot hold NUL characters.
        if text.contains('\0') {
            return None;
        }
        let of_domain = |domain: &str| {
            let one_word = !domain.is_empty() && !domain.contains(char::is_whitespace);
            one_word.then(|| SenderFilter::Domain(domain.to_owned()))
        };
        match text.rsplit_once('@') {
            Some((_, "")) => None,
            Some(("", domain)) => of_domain(domain),
            Some(_) => Some(SenderFilter::Address(text)),
            None if text.contains('.') => of_domain(&text),
            None => None,
        }
    }
}

/// The closed ticket an inbox message answers, which a ticket opened from the message follows.
#[derive(sqlx::FromRow)]
pub struct AnsweredClosed {
    /// The inbox message.
    pub message: Uuid,
    /// The closed ticket's id.
    id: Uuid,
    /// The closed ticket as an agent reads it.
    #[sqlx(flatten)]
    pub ticket: FollowedTicket,
}

/// The closed tickets that those of `messages` answer by their mail headers, as a routed reply
/// does, each as an agent with `access` reads it; nothing for a message answering a ticket that is
/// not closed, or none. The inbox shows them and a ticket opened from the message follows its own.
/// Judged now, closed being final: a ticket that was open when the message came and was closed
/// since counts too.
pub async fn answered_closed(
    db: impl PgExecutor<'_>,
    messages: &[Uuid],
    access: &CustomerAccess,
) -> sqlx::Result<Vec<AnsweredClosed>> {
    sqlx::query_as(concat!(
        "SELECT m.id AS message, t.id, t.number, ",
        crate::tickets::title_within_access!("t"),
        " AS title, ",
        crate::tickets::anonymised_within_access!("t"),
        " AS anonymised_at
         FROM messages m
         JOIN tickets t ON t.state = 'closed' AND t.id = ",
        crate::mail::answered_ticket!(
            "array_remove(ARRAY[m.in_reply_to], NULL) || m.\"references\""
        ),
        " WHERE m.id = ANY($1)"
    ))
    .bind(messages)
    .bind(access.narrowing())
    .fetch_all(db)
    .await
}

/// A message held back in place of a ticket, as its address was at the limit (`new_ticket_limit`).
#[derive(sqlx::FromRow)]
pub struct HeldBack {
    pub message: Uuid,
    /// The customer whose ticket it would have opened, whom it is attributed to.
    #[sqlx(flatten)]
    pub customer: CustomerRef,
}

/// Those of `messages`, which wait in the inbox, that were held back in place of a ticket.
pub async fn held_back(db: impl PgExecutor<'_>, messages: &[Uuid]) -> sqlx::Result<Vec<HeldBack>> {
    sqlx::query_as(
        "SELECT m.id AS message, c.id, c.name, c.is_help_desk FROM messages m
         JOIN customers c ON c.id = m.held_for_customer_id WHERE m.id = ANY($1)",
    )
    .bind(messages)
    .fetch_all(db)
    .await
}

/// An inbound message as it was locked: when it arrived, its sender's address and name, and its subject.
#[derive(sqlx::FromRow)]
struct Locked {
    id: Uuid,
    arrived_at: OffsetDateTime,
    #[sqlx(rename = "from_address")]
    from: String,
    from_name: Option<String>,
    subject: String,
    /// Whether it still waits in the inbox.
    waits: bool,
    /// The customer it is attributed to, if any.
    attributed: Option<Uuid>,
}

/// Fails as not found unless the message is shown to an agent with `access`: one with access to
/// all customers sees every message, a limited agent only those attributed to their customers.
fn require_shown(attributed: Option<Uuid>, access: &CustomerAccess) -> Result<()> {
    if access.is_all() {
        return Ok(());
    }
    match attributed {
        Some(customer) => access.require_customer(customer, "message"),
        None => Err(Error::NotFound("message")),
    }
}

/// Fails as not found unless the inbound message exists and is shown to an agent with `access`,
/// whether it still waits in the inbox or not. Reads nothing for access to all customers.
pub async fn require_within(db: &PgPool, message: Uuid, access: &CustomerAccess) -> Result<()> {
    if access.is_all() {
        return Ok(());
    }
    let attributed: Option<Option<Uuid>> = sqlx::query_scalar(concat!(
        "SELECT ",
        attributed_customer!(),
        " FROM messages m WHERE m.id = $1 AND m.direction = 'inbound'"
    ))
    .bind(message)
    .fetch_optional(db)
    .await?;
    require_shown(attributed.ok_or(Error::NotFound("message"))?, access)
}

/// Locks those of `messages` that are inbound, by id, as whoever takes several messages of the inbox does
/// (`advisory_locks`, "The order of locks").
///
/// Only the messages are locked, not the address, requester or customers their attribution reads: a
/// requester or a customer brought back, or an address passing to another requester, can commit
/// before this transaction does, and the agent then sorts a message that was attributed to their
/// customer when they acted. That reaches nothing of another customer: the message itself was
/// theirs to see, and what the sorting reaches beyond it, the customer or the ticket and the
/// sender's requester, is checked against the access in this transaction. Locking those rows too
/// would put locks of requesters and customers before the message's in every sorting, for no
/// more confidentiality.
async fn lock(tx: &mut Transaction<'_, Postgres>, messages: &[Uuid]) -> sqlx::Result<Vec<Locked>> {
    sqlx::query_as(concat!(
        "SELECT m.id, m.created_at AS arrived_at, m.from_address, m.from_name, m.subject,
                m.ticket_id IS NULL AND m.discarded_at IS NULL AS waits, ",
        attributed_customer!(),
        " AS attributed
         FROM messages m WHERE m.id = ANY($1) AND m.direction = 'inbound'
         ORDER BY m.id FOR UPDATE OF m"
    ))
    .bind(messages)
    .fetch_all(&mut **tx)
    .await
}

/// Locks the message for an agent with `access`: one not shown to them is not found, before
/// whether it still waits, which it must.
async fn lock_waiting(
    tx: &mut Transaction<'_, Postgres>,
    message: Uuid,
    access: &CustomerAccess,
) -> Result<Locked> {
    let Some(message) = lock(tx, &[message]).await?.pop() else {
        return Err(Error::NotFound("message"));
    };
    require_shown(message.attributed, access)?;
    if !message.waits {
        return rule("the message is no longer in the inbox");
    }
    Ok(message)
}

/// What sorting a message does with it, naming the ticket it is on from then on.
enum Sorted {
    Opened(Uuid),
    Attached(Uuid),
    Discarded,
}

/// Takes messages locked as they wait out of the inbox, sorted `at` that instant, or each as it
/// arrived when the clock of the replica that received it runs ahead. Every way out of the inbox
/// goes through here, so that when and how is always kept, but for the messages of a requester who is
/// anonymised, which nobody sorts (`anonymising`); the database refuses one that does not keep them.
///
/// Kept with it is what tells whether that was within the inbox time limit, and to whom the inbox showed
/// it: a limit that cannot be counted keeps no message from being sorted, which is then without one.
/// Whoever sorts it onto a ticket has taken that customer before the ticket. On a ticket it is shown as
/// any other message there, not by the customer of a sender anonymised since.
async fn leave_inbox(
    tx: &mut Transaction<'_, Postgres>,
    messages: &[Locked],
    sorted: Sorted,
    at: OffsetDateTime,
) -> sqlx::Result<()> {
    let (how, ticket) = match sorted {
        Sorted::Opened(ticket) => ("opened", Some(ticket)),
        Sorted::Attached(ticket) => ("attached", Some(ticket)),
        Sorted::Discarded => ("discarded", None),
    };
    let limit = crate::inbox_time_limit::counted(tx).await?;
    let due_at = |message: &Locked| limit.as_ref()?.due_at(message.arrived_at);
    sqlx::query(
        "UPDATE messages m
         SET ticket_id = $2, sorted_as = $3, sorted_at = greatest($4, m.created_at),
             discarded_at = CASE WHEN $3 = 'discarded' THEN greatest($4, m.created_at) END,
             to_be_sorted_by = of_each.due_at, sorted_for_customer_id = of_each.attributed,
             anonymised_customer_id = CASE WHEN $2::uuid IS NULL THEN m.anonymised_customer_id END
         FROM unnest($1::uuid[], $5::timestamptz[], $6::uuid[]) AS of_each (id, due_at, attributed)
         WHERE m.id = of_each.id",
    )
    .bind(messages.iter().map(|m| m.id).collect::<Vec<_>>())
    .bind(ticket)
    .bind(how)
    .bind(at)
    .bind(messages.iter().map(due_at).collect::<Vec<_>>())
    .bind(messages.iter().map(|m| m.attributed).collect::<Vec<_>>())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Of `senders`, those of messages waiting in the inbox, the ones from whose messages only an
/// agent with access to all customers can open a ticket: they belong to nobody, and [`open_ticket`]
/// would refuse an agent with `access` to register them with any customer they can choose. Any
/// other refusal gives its own reason: the requester departed from the customer chosen, the address
/// belongs to a requester of another customer, or the customer is offboarded. A message without a
/// readable sender, which registers no address, is never shown to a limited agent.
pub async fn senders_needing_all_customers(
    db: &PgPool,
    senders: Vec<String>,
    access: &CustomerAccess,
) -> Result<HashSet<String>> {
    // The rule refuses them nothing: reading for it is spared.
    if access.is_all() {
        return Ok(HashSet::new());
    }
    let customers: Vec<Uuid> = crate::customers::getting_tickets(db, access)
        .await?
        .into_iter()
        .map(|customer| customer.id)
        .collect();
    crate::requesters::outside_domains(db, &senders, &customers, access).await
}

/// Opens a ticket of `customer` for the message, as `agent` with `access`, which holds both the
/// message and the customer, or neither is found. The sender becomes the ticket's requester,
/// registered with that customer if new, by the rule of `requesters::source_of`; a message without a readable sender gets no requester.
/// A departed requester gets no ticket, but an address of one who departed from another customer
/// passes to a new requester of `customer`. A message answering a closed ticket by its mail
/// headers, as a routed reply does, opens a ticket that follows that closed ticket, whatever
/// `customer` is. Returns the new ticket's number.
pub async fn open_ticket(
    db: &PgPool,
    recording: Recording<'_>,
    message: Uuid,
    customer: Uuid,
    agent: Uuid,
    access: &CustomerAccess,
) -> Result<i64> {
    let mut tx = db.begin().await?;
    let waiting = lock_waiting(&mut tx, message, access).await?;
    let Locked {
        from,
        from_name,
        subject,
        ..
    } = &waiting;
    let from_name = from_name.as_deref().filter(|name| !name.trim().is_empty());
    access.require_customer(customer, "customer")?;

    let attributed = waiting.attributed;
    crate::customers::share_for_ticket_from_message(&mut tx, customer, attributed).await?;

    let (requester, entry) = if from.contains('@') {
        // A known requester learns their name from the message when it was not known yet.
        let (requester, entry) = crate::requesters::find_or_create(
            &mut tx, recording, customer, from, from_name, access,
        )
        .await?;
        (Some(requester), entry)
    } else {
        (None, None)
    };

    // It may be of another customer than `customer`, even one outside the agent's access, who then
    // sees its number only.
    let follows = answered_closed(&mut *tx, &[message], access)
        .await?
        .pop()
        .map(|closed| closed.id);

    let ticket = Uuid::new_v4();
    let title = if subject.trim().is_empty() {
        "(no subject)"
    } else {
        subject.trim()
    };
    let at = recording.clock.now();
    let number = crate::tickets::insert_opened(
        &mut tx,
        Opening {
            id: ticket,
            opener: Opener::Mail {
                sorted_by: Some(agent),
            },
            customer,
            requester,
            title,
            priority: Priority::Normal,
            topic: None,
            follows,
            at,
        },
    )
    .await?;
    leave_inbox(&mut tx, &[waiting], Sorted::Opened(ticket), at).await?;
    crate::tickets::emit_opened(&mut tx, number).await?;
    tx.commit().await?;
    crate::security_record::log(entry);
    Ok(number)
}

/// Attaches the message to an existing, not closed ticket, which reopens if it was waiting or
/// resolved, as a reply from the requester would: a change of state by `agent`, who attached it.
/// Their `access` holds both the message and the ticket's customer, or neither is found.
pub async fn attach(
    db: &PgPool,
    clock: &Clock,
    message: Uuid,
    number: i64,
    agent: Uuid,
    access: &CustomerAccess,
) -> Result<()> {
    let mut tx = db.begin().await?;
    let waiting = lock_waiting(&mut tx, message, access).await?;
    // The message sorted refers to the customer it was attributed to, taken before the agent and the
    // ticket (`advisory_locks`, "The order of locks").
    if let Some(attributed) = waiting.attributed {
        crate::customers::lock_to_refer_to(&mut tx, &[attributed]).await?;
    }
    // Their access as it is now, which a change of it under way is waited for.
    let access = crate::agents::lock_signed_in(&mut tx, agent).await?;
    require_shown(waiting.attributed, &access)?;
    let ticket: Option<(Uuid, String, Uuid)> =
        sqlx::query_as("SELECT id, state, customer_id FROM tickets WHERE number = $1 FOR UPDATE")
            .bind(number)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((ticket, state, customer)) = ticket else {
        return Err(Error::NotFound("ticket"));
    };
    access.require_customer(customer, "ticket")?;
    if state == "closed" {
        return rule("the ticket is closed; open a new ticket instead");
    }
    leave_inbox(&mut tx, &[waiting], Sorted::Attached(ticket), clock.now()).await?;
    let at = crate::ticket_history::instant_on(&mut tx, ticket, clock).await?;
    crate::tickets::reopen(&mut tx, ticket, message, Some(agent), at).await?;
    tx.commit().await?;
    Ok(())
}

/// Discards the message, as an agent with `access`, which holds it or it is not found.
pub async fn discard(
    db: &PgPool,
    clock: &Clock,
    message: Uuid,
    access: &CustomerAccess,
) -> Result<()> {
    let mut tx = db.begin().await?;
    let waiting = lock_waiting(&mut tx, message, access).await?;
    leave_inbox(&mut tx, &[waiting], Sorted::Discarded, clock.now()).await?;
    tx.commit().await?;
    Ok(())
}

/// The SQL condition that the message `m` waits in the inbox in place of a ticket of the customer `$2`, and is from
/// the requester `$1`: they had its sender's address when it came (`had_address`), which may be somebody else's
/// before or since. One that came while the address was nobody's is of none of those who had it, unless the only one
/// who ever did has it again. It stays with the customer, whose mail domain brought it there: the ticket in its place
/// would have been of a requester made for it, who does not move with another. Expands to a literal, to put into
/// `concat!`.
macro_rules! held_back_from {
    () => {
        concat!(
            "m.ticket_id IS NULL AND m.discarded_at IS NULL AND m.held_for_customer_id = $2 AND ",
            $crate::anonymising::their_address!(),
            " IN (SELECT address FROM requester_address_periods WHERE requester_id = $1)
             AND had_address(m.from_address, m.created_at) = $1"
        )
    };
}

/// The messages that wait in the inbox in place of a ticket of `requester`, who is of `customer`, by id.
pub(crate) async fn held_back_from(
    tx: &mut Transaction<'_, Postgres>,
    requester: Uuid,
    customer: Uuid,
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(concat!(
        "SELECT m.id FROM messages m WHERE ",
        held_back_from!(),
        " ORDER BY m.id"
    ))
    .bind(requester)
    .bind(customer)
    .fetch_all(&mut **tx)
    .await
}

/// [`held_back_from`], each locked by id, as whoever takes several messages of the inbox does.
pub(crate) async fn lock_held_back_from(
    tx: &mut Transaction<'_, Postgres>,
    requester: Uuid,
    customer: Uuid,
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(concat!(
        "SELECT m.id FROM messages m WHERE ",
        held_back_from!(),
        " ORDER BY m.id FOR UPDATE"
    ))
    .bind(requester)
    .bind(customer)
    .fetch_all(&mut **tx)
    .await
}

/// Moves the messages held back from `requester` from the customer `from` to the customer `to`, with the requester, who
/// moves, as the tickets do: with [`lock_held_back_from`] held. One that kept the customer it was attributed to, as
/// its address was lost, is attributed to the new one in the same way.
pub(crate) async fn move_held_back(
    tx: &mut Transaction<'_, Postgres>,
    requester: Uuid,
    from: Uuid,
    to: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(concat!(
        "UPDATE messages m SET held_for_customer_id = $3,
                anonymised_customer_id = CASE WHEN m.anonymised_customer_id IS NOT NULL THEN $3 END
         WHERE ",
        held_back_from!()
    ))
    .bind(requester)
    .bind(from)
    .bind(to)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// How many messages are discarded at once by [`discard_all_from`], in a transaction of their own: whoever sorts
/// one of these waits for it, a few hundredths of a second. The mail that comes in waits for none.
const DISCARDED_AT_ONCE: i64 = 100;

/// How many messages from an address the inbox shows an agent, and as of when.
pub struct WaitingFrom {
    pub messages: i64,
    /// What tells the messages counted from those that come after.
    pub as_of: Snapshot,
}

/// Counts the messages from `address`, in lower case, that the inbox shows an agent with `access`.
pub async fn waiting_from(
    db: &PgPool,
    address: &str,
    access: &CustomerAccess,
) -> Result<WaitingFrom> {
    let (messages, as_of): (i64, String) = sqlx::query_as(concat!(
        "SELECT count(*), pg_current_snapshot()::text FROM messages m
         WHERE ",
        shown_in_the_inbox!(),
        " AND m.from_address = $2"
    ))
    .bind(access.narrowing())
    .bind(address)
    .fetch_one(db)
    .await?;
    let as_of = as_of
        .parse()
        .map_err(|()| anyhow::anyhow!("the database gave {as_of:?} as its snapshot"))?;
    Ok(WaitingFrom { messages, as_of })
}

/// What [`discard_all_from`] did.
pub struct DiscardedAll {
    /// How many messages it discarded.
    pub discarded: u64,
    /// Whether it went through all of them; if not it stopped halfway, and the same asked again does the rest.
    pub finished: bool,
}

/// Discards the messages from `address`, in lower case, that an agent with `access` was shown `as_of` then, each
/// as [`discard`] does: one sorted since by somebody else is left as it is, and so is one that came or changed
/// since. A few at a time, each time on its own: what was discarded stays so when a later part fails, which is
/// told then, or the core stops.
pub async fn discard_all_from(
    db: &PgPool,
    clock: &Clock,
    address: &str,
    as_of: &Snapshot,
    access: &CustomerAccess,
) -> Result<DiscardedAll> {
    if as_of.is_ahead_of(db).await? {
        return Err(Error::CountAgain);
    }
    let mut discarded = 0;
    let mut after = PageEnd::BEFORE_ALL;
    loop {
        match discard_some_from(db, clock, address, as_of, access, after).await {
            Ok(Some((some, end))) => {
                discarded += some;
                after = end;
            }
            Ok(None) => {
                return Ok(DiscardedAll {
                    discarded,
                    finished: true,
                });
            }
            Err(error) if discarded > 0 => {
                let error = error.to_string();
                tracing::error!(
                    error,
                    discarded,
                    "discarding all from a sender stopped halfway"
                );
                return Ok(DiscardedAll {
                    discarded,
                    finished: false,
                });
            }
            Err(error) => return Err(error),
        }
    }
}

/// The next messages after the place `after` that [`discard_all_from`] discards together: how many it discarded,
/// and the place it came to; none when there are no more.
async fn discard_some_from(
    db: &PgPool,
    clock: &Clock,
    address: &str,
    as_of: &Snapshot,
    access: &CustomerAccess,
    after: PageEnd,
) -> Result<Option<(u64, PageEnd)>> {
    let next: Vec<(OffsetDateTime, Uuid)> = sqlx::query_as(concat!(
        "SELECT m.created_at, m.id FROM messages m
         WHERE ",
        shown_in_the_inbox!(),
        " AND m.from_address = $2 AND ",
        there_in_snapshot!("m", "$3"),
        " AND (m.created_at, m.id) > ($4, $5)
         ORDER BY m.created_at, m.id LIMIT $6"
    ))
    .bind(access.narrowing())
    .bind(address)
    .bind(as_of.to_string())
    .bind(after.at)
    .bind(after.id)
    .bind(DISCARDED_AT_ONCE)
    .fetch_all(db)
    .await?;
    let Some((at, id)) = next.last().copied() else {
        return Ok(None);
    };

    let ids: Vec<Uuid> = next.into_iter().map(|(_, id)| id).collect();
    let mut tx = db.begin().await?;
    let mut messages = lock(&mut tx, &ids).await?;
    // Somebody may have sorted one, or its sender may be of another customer, since they were found.
    messages.retain(|m| m.waits && require_shown(m.attributed, access).is_ok());
    leave_inbox(&mut tx, &messages, Sorted::Discarded, clock.now()).await?;
    tx.commit().await?;
    Ok(Some((messages.len() as u64, PageEnd { at, id })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::testing::{self, state};

    #[sqlx::test]
    async fn opening_a_ticket_registers_the_sender_with_the_customer(db: PgPool) {
        let desk = testing::desk(&db).await;
        let c = testing::customer(&db, "Brightfield").await;
        let m = testing::inbox_message(&db, "new.person@mail.test").await;
        let n = open_ticket(&db, testing::cli(), m, c, desk, &CustomerAccess::All)
            .await
            .unwrap();
        let (customer, email): (Uuid, String) = sqlx::query_as(
            "SELECT t.customer_id, a.address FROM tickets t
             JOIN requester_addresses a ON a.requester_id = t.requester_id
             WHERE t.number = $1",
        )
        .bind(n)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!((customer, email.as_str()), (c, "new.person@mail.test"));
        // The message has left the inbox.
        assert!(matches!(
            discard(&db, &Clock::system(), m, &CustomerAccess::All).await,
            Err(Error::Rule(_))
        ));
    }

    #[sqlx::test]
    async fn the_sender_s_name_is_kept(db: PgPool) {
        let desk = testing::desk(&db).await;
        let c = testing::customer(&db, "Brightfield").await;
        let m = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO messages (id, direction, from_address, from_name, subject, body_text)
             VALUES ($1, 'inbound', 'lena.moro@mail.test', 'Lena Moro', 'VPN', '...')",
        )
        .bind(m)
        .execute(&db)
        .await
        .unwrap();
        let n = open_ticket(&db, testing::cli(), m, c, desk, &CustomerAccess::All)
            .await
            .unwrap();
        let ticket = crate::tickets::detail_without_remote_sessions(&db, n)
            .await
            .unwrap();
        assert_eq!(ticket.requester.unwrap().name.as_deref(), Some("Lena Moro"));
    }

    #[sqlx::test]
    async fn a_requester_of_another_customer_is_refused(db: PgPool) {
        let desk = testing::desk(&db).await;
        let brightfield = testing::customer(&db, "Brightfield").await;
        let harbor = testing::customer(&db, "Harbor Lane").await;
        testing::requester(&db, brightfield, "ada@brightfield.test").await;
        let m = testing::inbox_message(&db, "ada@brightfield.test").await;
        assert!(matches!(
            open_ticket(&db, testing::cli(), m, harbor, desk, &CustomerAccess::All).await,
            Err(Error::Rule(_))
        ));
        assert!(
            open_ticket(
                &db,
                testing::cli(),
                m,
                brightfield,
                desk,
                &CustomerAccess::All
            )
            .await
            .is_ok()
        );
    }

    /// No ticket is opened for a departed requester; for another customer, the address passes to a
    /// new requester of that customer.
    #[sqlx::test]
    async fn a_departed_requester_gets_no_ticket(db: PgPool) {
        let desk = testing::desk(&db).await;
        let brightfield = testing::customer(&db, "Brightfield").await;
        let harbor = testing::customer(&db, "Harbor Lane").await;
        let ada = testing::requester(&db, brightfield, "ada@brightfield.test").await;
        crate::requesters::depart(&db, testing::cli(), ada)
            .await
            .unwrap();
        let m = testing::inbox_message(&db, "ada@brightfield.test").await;

        let Err(Error::Rule(why)) = open_ticket(
            &db,
            testing::cli(),
            m,
            brightfield,
            desk,
            &CustomerAccess::All,
        )
        .await
        else {
            panic!("a ticket opened for a departed requester");
        };
        assert!(why.contains("departed"), "{why}");

        let n = open_ticket(&db, testing::cli(), m, harbor, desk, &CustomerAccess::All)
            .await
            .unwrap();
        let requester = crate::tickets::detail_without_remote_sessions(&db, n)
            .await
            .unwrap()
            .requester
            .unwrap();
        assert_ne!(requester.id, ada);
        assert_eq!(requester.addresses, ["ada@brightfield.test"]);
        assert!(!requester.departed);
    }

    #[sqlx::test]
    async fn an_unreadable_sender_gets_a_ticket_without_requester(db: PgPool) {
        let desk = testing::desk(&db).await;
        let c = testing::customer(&db, "Brightfield").await;
        let m = testing::inbox_message(&db, "(unreadable)").await;
        let n = open_ticket(&db, testing::cli(), m, c, desk, &CustomerAccess::All)
            .await
            .unwrap();
        let requester: Option<Uuid> =
            sqlx::query_scalar("SELECT requester_id FROM tickets WHERE number = $1")
                .bind(n)
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(requester.is_none());
    }

    #[sqlx::test]
    async fn offboarded_customers_get_no_new_tickets(db: PgPool) {
        let desk = testing::desk(&db).await;
        let c = testing::customer(&db, "Brightfield").await;
        sqlx::query("UPDATE customers SET offboarded_at = now() WHERE id = $1")
            .bind(c)
            .execute(&db)
            .await
            .unwrap();
        let m = testing::inbox_message(&db, "ada@brightfield.test").await;
        assert!(matches!(
            open_ticket(&db, testing::cli(), m, c, desk, &CustomerAccess::All).await,
            Err(Error::Rule(_))
        ));
    }

    #[sqlx::test]
    async fn attaching_reopens_a_resolved_ticket_but_not_a_closed_one(db: PgPool) {
        let c = testing::customer(&db, "Brightfield").await;
        let marco = testing::agent(&db, "marco@northgate.test").await;
        let n = testing::ticket(&db, c, None, "first@brightfield.test").await;
        testing::set_state(&db, n, crate::tickets::TicketState::Resolved)
            .await
            .unwrap();
        let m = testing::inbox_message(&db, "ada@brightfield.test").await;
        attach(&db, &Clock::system(), m, n, marco, &CustomerAccess::All)
            .await
            .unwrap();
        assert_eq!(state(&db, n).await, "open");

        testing::set_state(&db, n, crate::tickets::TicketState::Closed)
            .await
            .unwrap();
        let m2 = testing::inbox_message(&db, "ada@brightfield.test").await;
        assert!(matches!(
            attach(&db, &Clock::system(), m2, n, marco, &CustomerAccess::All).await,
            Err(Error::Rule(_))
        ));
        assert!(matches!(
            attach(&db, &Clock::system(), m2, 9999, marco, &CustomerAccess::All).await,
            Err(Error::NotFound(_))
        ));
    }

    /// Attaching a message reopens a resolved ticket as a change of state by the agent who
    /// attached it; attaching one to an open ticket changes no state and records nothing.
    #[sqlx::test]
    async fn the_agent_attaching_a_message_reopens_the_ticket(db: PgPool) {
        testing::listener(&db).await;
        let c = testing::customer(&db, "Brightfield").await;
        let marco = testing::agent(&db, "marco@northgate.test").await;
        let n = testing::ticket(&db, c, None, "first@brightfield.test").await;
        let first = testing::inbox_message(&db, "ada@brightfield.test").await;
        attach(&db, &Clock::system(), first, n, marco, &CustomerAccess::All)
            .await
            .unwrap();
        assert_eq!(
            testing::state_changes(&db).await,
            Vec::<serde_json::Value>::new()
        );

        testing::let_tickets_change_past_the_core(&db).await;
        sqlx::query("UPDATE tickets SET state = 'resolved' WHERE number = $1")
            .bind(n)
            .execute(&db)
            .await
            .unwrap();
        let second = testing::inbox_message(&db, "ada@brightfield.test").await;
        attach(
            &db,
            &Clock::system(),
            second,
            n,
            marco,
            &CustomerAccess::All,
        )
        .await
        .unwrap();
        assert_eq!(
            testing::state_changes(&db).await,
            [
                serde_json::json!({"ticket_number": n, "old_state": "resolved",
                "new_state": "open",
                "changed_by": {"kind": "agent", "agent": {"id": marco, "name": "marco"}}})
            ]
        );
    }

    #[sqlx::test]
    async fn a_discarded_message_leaves_the_inbox(db: PgPool) {
        let m = testing::inbox_message(&db, "someone@elsewhere.test").await;
        discard(&db, &Clock::system(), m, &CustomerAccess::All)
            .await
            .unwrap();
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM messages WHERE ticket_id IS NULL AND discarded_at IS NULL",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(waiting, 0);
    }
}
