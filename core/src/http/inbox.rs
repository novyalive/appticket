use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use super::acting_agent::ActingAgent;
use super::{ApiError, AppState, Problem, given, next_page, page_end, page_limit, unknown_cursor};
use crate::auth::SignedIn;
use crate::catalog::CustomerRef;
use crate::customer_access::CustomerAccess;
use crate::error::Error;
use crate::inbox_time_limit::{self, Standing};
use crate::pages::{self, PageEnd};
use crate::removed_passages;
use crate::roles::Permission;
use crate::slas::Amount;
use crate::snapshot::Snapshot;
use crate::tickets::FollowedTicket;
use crate::triage::{self, SenderFilter};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_inbox))
        .routes(routes!(count_inbox))
        .routes(routes!(inbox_message))
        .routes(routes!(open_ticket))
        .routes(routes!(attach))
        .routes(routes!(discard))
        .routes(routes!(waiting_from))
        .routes(routes!(discard_all))
        .routes(routes!(inbox_time_limit, set_inbox_time_limit))
}

/// Why a message that would have opened a ticket waits in the inbox.
#[derive(Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HeldBackReason {
    /// Its address had opened as many tickets by mail in the hour before as the help desk allows one address
    /// (`GET /api/admin/mail/new-ticket-limit`).
    ManyFromAddress,
}

/// That a message would have opened a ticket, and whose.
#[derive(Serialize, ToSchema)]
pub struct HeldBack {
    reason: HeldBackReason,
    /// The customer whose ticket it would have opened.
    customer: CustomerRef,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct InboxMessage {
    id: Uuid,
    /// The open triage proposal of an add-on, if any, or else one this version does not know, whose
    /// content is null. An agent limited to some customers gets it only when it opens a ticket for
    /// one of them, attaches the message to a ticket of one of them, or discards the message.
    #[sqlx(skip)]
    proposal: Option<crate::proposals::ProposalView>,
    from_address: String,
    from_name: Option<String>,
    /// When the sender is a departed requester, the customer they left: their messages wait here
    /// and no ticket is opened for them there.
    departed_from: Option<String>,
    /// The closed ticket the message answers, which a ticket opened from the message follows;
    /// empty when it answers a ticket that is not closed, or none.
    #[sqlx(skip)]
    answers_closed: Option<FollowedTicket>,
    /// A mail system wrote it by itself, such as an out-of-office reply: it waits here rather than
    /// open a ticket, whoever its sender is.
    automatic: bool,
    /// Set when the message would have opened a ticket and was held back; empty when it waits for any other
    /// reason. It opens none by itself later.
    #[sqlx(skip)]
    held_back: Option<HeldBack>,
    /// Only an agent with access to all customers can open a ticket from the message, by hand or by
    /// accepting a proposal: nobody knows its sender, whose address the signed-in agent may register
    /// with none of the customers they can open tickets for. Do not offer it then. Never set for an
    /// agent with access to all customers. When it is not set, opening may still be refused for
    /// another reason, which the refusal says.
    #[sqlx(skip)]
    opening_needs_all_customers: bool,
    subject: String,
    /// The first 300 characters of the message's text; the whole text comes with the message alone.
    preview: String,
    /// Whether the text goes on after the preview.
    preview_is_cut: bool,
    /// Where a removed passage is marked in `preview`: the place of each mark, in characters (Unicode code
    /// points) from 0. The text reads `[removed]` there, to be shown in the reader's language; anywhere
    /// else, somebody wrote it.
    preview_removed_passages: Vec<i32>,
    /// Why the text of the e-mail was not kept, to be told in the reader's language: `preview` only says it in
    /// English. Its original is in the mailbox the help desk reads.
    #[sqlx(json(nullable))]
    text_not_kept: Option<crate::mail::TextNotKept>,
    #[serde(with = "time::serde::rfc3339")]
    received_at: OffsetDateTime,
    /// By when the message should be sorted, and where it stands now, by the inbox time limit;
    /// empty when none is set, and when it cannot be counted, as in the coverage of a default SLA
    /// with no hours on any day.
    #[sqlx(skip)]
    time_limit: Option<Standing>,
}

/// A message waiting in the inbox, with its whole text.
#[derive(Serialize, ToSchema)]
pub struct WholeInboxMessage {
    #[serde(flatten)]
    message: InboxMessage,
    body_text: String,
    /// Where a removed passage is marked in `body_text`: the place of each mark, in characters (Unicode code
    /// points) from 0. The text reads `[removed]` there, to be shown in the reader's language; anywhere
    /// else, somebody wrote it.
    removed_passages: Vec<i32>,
}

/// How many messages wait in the inbox, and how many of them are near the inbox time limit or past
/// it as they are counted.
#[derive(Serialize, ToSchema)]
pub struct InboxCount {
    /// As many as the inbox lists to the agent in all its pages, without a search.
    waiting: usize,
    /// How many of them are near the limit; none while no limit is set, or it cannot be counted.
    near: usize,
    /// How many of them are past the limit; none while no limit is set, or it cannot be counted.
    past: usize,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct InboxFilter {
    /// Whose messages: a whole address such as `ada@example.com`, or a whole domain such as `example.com` or
    /// `@example.com`, which does not stand for its subdomains. In any case.
    sender: Option<String>,
    /// How many messages a page holds at most, from 1 to 200; 200 when omitted.
    // Parsed by the handler, as the ticket list's is.
    #[param(value_type = Option<i64>, minimum = 1, maximum = 200)]
    limit: Option<String>,
    /// Where the page starts: the `hd-next-cursor` the page before answered with, asked with the same
    /// sender. None for the first page.
    cursor: Option<String>,
}

/// Messages waiting in the inbox, a page at a time, oldest first. An agent limited to some customers gets
/// only the messages whose sender leads to one of them for certain: a departed requester, or an address or
/// domain of an offboarded customer, with nothing about the sender leading to another customer. They get as
/// well the messages held back in place of a ticket of one of them (`held_back`).
///
/// A page that is not the last answers with the header `hd-next-cursor`: asked again with it as `cursor`, and
/// the same `sender`, the inbox goes on from there. Every page is of the customer access of its own request. A
/// message that waits all the while comes once, whatever arrives or is sorted meanwhile. One that arrives
/// comes after those read, but for one saved late, or received by a core whose clock is behind, whose place can
/// be before the last ones read: it is there when the inbox is read again from its first page.
#[utoipa::path(get, path = "/api/inbox", tag = "inbox", params(InboxFilter),
    responses(
        (status = OK, body = Vec<InboxMessage>,
            headers(("hd-next-cursor" = String,
                description = "The cursor of the next page; absent on the last page"))),
        (status = BAD_REQUEST, body = Problem,
            description = "A size or a cursor that cannot be, or a sender that is neither a whole address nor a \
                           whole domain (`sender_not_whole`)"),
        (status = UNAUTHORIZED, body = Problem)))]
async fn list_inbox(
    State(state): State<AppState>,
    agent: SignedIn,
    Query(filter): Query<InboxFilter>,
) -> Result<(HeaderMap, Json<Vec<InboxMessage>>), ApiError> {
    let sender = given(&filter.sender)
        .map(|text| SenderFilter::named(text).ok_or(ApiError::SenderNotWhole))
        .transpose()?;
    let limit = page_limit(filter.limit.as_deref())?;
    let after = page_end(filter.cursor.as_deref(), unknown_cursor)?.unwrap_or(PageEnd::BEFORE_ALL);
    let read = Read::Page {
        sender,
        after,
        limit,
    };
    let (messages, next) = waiting(&state, read, &agent.customer_access).await?;
    Ok((next_page(next.as_deref()), Json(messages)))
}

/// How many messages the inbox lists to the agent, in all its pages, and how many of them are near or past the inbox
/// time limit, without the messages.
#[utoipa::path(get, path = "/api/inbox/count", tag = "inbox",
    responses((status = OK, body = InboxCount), (status = UNAUTHORIZED, body = Problem)))]
async fn count_inbox(
    State(AppState { db, clock, .. }): State<AppState>,
    agent: SignedIn,
) -> Result<Json<InboxCount>, ApiError> {
    let arrived: Vec<OffsetDateTime> = sqlx::query_scalar(concat!(
        "SELECT m.created_at FROM messages m WHERE ",
        triage::shown_in_the_inbox!(),
    ))
    .bind(agent.customer_access.narrowing())
    .fetch_all(&db)
    .await?;
    let limit = inbox_time_limit::counted(&mut *db.acquire().await?).await?;
    let (near, past) = limit.map_or((0, 0), |limit| limit.near_and_past(&arrived, clock.now()));
    Ok(Json(InboxCount {
        waiting: arrived.len(),
        near,
        past,
    }))
}

/// A message waiting in the inbox, with its whole text, for the agents the inbox shows it to. One
/// that left the inbox, on a ticket or discarded, is not found.
#[utoipa::path(get, path = "/api/inbox/{id}", tag = "inbox",
    params(("id" = Uuid, Path, description = "The inbox message")),
    responses((status = OK, body = WholeInboxMessage), (status = NOT_FOUND, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn inbox_message(
    State(state): State<AppState>,
    agent: SignedIn,
    Path(id): Path<Uuid>,
) -> Result<Json<WholeInboxMessage>, ApiError> {
    triage::require_within(&state.db, id, &agent.customer_access).await?;
    let (mut message, _) = waiting(&state, Read::One(id), &agent.customer_access).await?;
    let message = message.pop().ok_or(Error::NotFound("message"))?;
    let (mut body_text, mut removed_passages) =
        sqlx::query_as("SELECT body_text, removed_passages FROM messages WHERE id = $1")
            .bind(id)
            .fetch_one(&state.db)
            .await?;
    removed_passages::show(&mut body_text, &mut removed_passages);
    Ok(Json(WholeInboxMessage {
        message,
        body_text,
        removed_passages,
    }))
}

/// What is read of the inbox.
enum Read {
    /// A message alone.
    One(Uuid),
    /// Up to `limit` messages after the place `after`, of a sender if any is asked for.
    Page {
        sender: Option<SenderFilter>,
        after: PageEnd,
        limit: u16,
    },
}

/// What is asked for of the messages waiting in the inbox that an agent with `access` is shown, oldest first,
/// and the cursor of the page after it, if any. The database cuts the previews, so that no text is read whole.
async fn waiting(
    AppState { db, clock, .. }: &AppState,
    read: Read,
    access: &CustomerAccess,
) -> Result<(Vec<InboxMessage>, Option<String>), ApiError> {
    let (id, sender, after, limit) = match read {
        Read::One(id) => (Some(id), None, PageEnd::BEFORE_ALL, 1),
        Read::Page {
            sender,
            after,
            limit,
        } => (None, sender, after, limit),
    };
    let (address, domain) = match sender {
        None => (None, None),
        Some(SenderFilter::Address(address)) => (Some(address), None),
        Some(SenderFilter::Domain(domain)) => (None, Some(domain)),
    };
    let messages: Vec<InboxMessage> = sqlx::query_as(concat!(
        "SELECT m.id, m.from_address, m.from_name, m.automatic, m.subject,
                left(m.body_text, 300) AS preview,
                char_length(left(m.body_text, 301)) > 300 AS preview_is_cut,
                m.removed_passages AS preview_removed_passages, m.text_not_kept,
                m.created_at AS received_at, c.name AS departed_from
         FROM messages m
         LEFT JOIN requester_addresses a ON a.address = m.from_address
         LEFT JOIN requesters r ON r.id = a.requester_id AND r.departed_at IS NOT NULL
         LEFT JOIN customers c ON c.id = r.customer_id
         WHERE ",
        triage::shown_in_the_inbox!(),
        " AND ($2::uuid IS NULL OR m.id = $2)
          AND ($3::text IS NULL OR m.from_address = $3)
          AND ($4::text IS NULL OR ",
        triage::sender_domain!(),
        " = $4)
          AND (m.created_at, m.id) > ($5, $6)
         ORDER BY m.created_at, m.id LIMIT $7",
    ))
    .bind(access.narrowing())
    .bind(id)
    .bind(address)
    .bind(domain)
    .bind(after.at)
    .bind(after.id)
    // One more than the page holds, to know whether another page follows.
    .bind(i64::from(limit) + 1)
    .fetch_all(db)
    .await?;
    let (mut messages, next) = pages::page(messages, limit.into(), |last| PageEnd {
        at: last.received_at,
        id: last.id,
    });
    for message in &mut messages {
        removed_passages::show(&mut message.preview, &mut message.preview_removed_passages);
    }
    let ids: Vec<Uuid> = messages.iter().map(|m| m.id).collect();
    for (message, proposal) in crate::proposals::open_on_messages(db, &ids, access).await? {
        if let Some(m) = messages.iter_mut().find(|m| m.id == message) {
            m.proposal = Some(proposal);
        }
    }
    for held in triage::held_back(db, &ids).await? {
        if let Some(m) = messages.iter_mut().find(|m| m.id == held.message) {
            m.held_back = Some(HeldBack {
                reason: HeldBackReason::ManyFromAddress,
                customer: held.customer,
            });
        }
    }
    for closed in triage::answered_closed(db, &ids, access).await? {
        if let Some(m) = messages.iter_mut().find(|m| m.id == closed.message) {
            m.answers_closed = Some(closed.ticket);
        }
    }
    let senders = messages.iter().map(|m| m.from_address.clone()).collect();
    let needing = triage::senders_needing_all_customers(db, senders, access).await?;
    for message in &mut messages {
        message.opening_needs_all_customers = needing.contains(&message.from_address);
    }
    if let Some(limit) = inbox_time_limit::counted(&mut *db.acquire().await?).await? {
        let now = clock.now();
        for message in &mut messages {
            message.time_limit = limit.standing(message.received_at, now);
        }
    }
    Ok((messages, next))
}

#[derive(Deserialize, ToSchema)]
pub struct OpenTicket {
    /// The customer the new ticket belongs to.
    customer_id: Uuid,
}

#[derive(Serialize, ToSchema)]
pub struct OpenedTicket {
    number: i64,
}

/// Opens a ticket for an inbox message; its sender becomes the ticket's requester. A sender nobody
/// knows is registered with the customer, by an agent without access to all customers only at one of
/// the customer's mail domains.
#[utoipa::path(post, path = "/api/inbox/{id}/ticket", tag = "inbox",
    params(("id" = Uuid, Path, description = "The inbox message")),
    request_body = OpenTicket,
    responses((status = CREATED, body = OpenedTicket), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn open_ticket(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
    Json(request): Json<OpenTicket>,
) -> Result<(StatusCode, Json<OpenedTicket>), ApiError> {
    triage::require_within(&state.db, id, &agent.customer_access).await?;
    agent
        .customer_access
        .require_customer(request.customer_id, "customer")?;
    agent.grant.require(Permission::SortInbox)?;
    let core = state.clone();
    let done = state.to_its_end(async move {
        triage::open_ticket(
            &core.db,
            core.recording(&actor),
            id,
            request.customer_id,
            agent.id,
            &agent.customer_access,
        )
        .await
    });
    let number = done.await??;
    Ok((StatusCode::CREATED, Json(OpenedTicket { number })))
}

#[derive(Deserialize, ToSchema)]
pub struct Attach {
    /// The number of the ticket the message belongs to.
    ticket_number: i64,
}

/// Attaches an inbox message to an existing ticket.
#[utoipa::path(post, path = "/api/inbox/{id}/attach", tag = "inbox",
    params(("id" = Uuid, Path, description = "The inbox message")),
    request_body = Attach,
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn attach(
    State(state): State<AppState>,
    agent: SignedIn,
    Path(id): Path<Uuid>,
    Json(request): Json<Attach>,
) -> Result<StatusCode, ApiError> {
    triage::require_within(&state.db, id, &agent.customer_access).await?;
    crate::tickets::require_within(&state.db, request.ticket_number, &agent.customer_access)
        .await?;
    agent.grant.require(Permission::SortInbox)?;
    triage::attach(
        &state.db,
        &state.clock,
        id,
        request.ticket_number,
        agent.id,
        &agent.customer_access,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Discards an inbox message. It stays stored but leaves the inbox.
#[utoipa::path(post, path = "/api/inbox/{id}/discard", tag = "inbox",
    params(("id" = Uuid, Path, description = "The inbox message")),
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn discard(
    State(state): State<AppState>,
    agent: SignedIn,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    triage::require_within(&state.db, id, &agent.customer_access).await?;
    agent.grant.require(Permission::SortInbox)?;
    triage::discard(&state.db, &state.clock, id, &agent.customer_access).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FromAddress {
    /// A whole address such as `ada@example.com`, in any case.
    address: String,
}

/// The messages from an address that wait in the inbox.
#[derive(Serialize, ToSchema)]
pub struct WaitingFromAddress {
    /// How many of them the agent sees there.
    messages: i64,
    /// What `POST /api/inbox/from-address/discard` takes as `as_of`, to discard these and none that comes after.
    as_of: String,
}

#[derive(Deserialize, ToSchema)]
pub struct DiscardAll {
    /// The whole address, in any case.
    address: String,
    /// The `as_of` that came with the number of messages, which the agent confirms.
    as_of: String,
}

#[derive(Serialize, ToSchema)]
pub struct Discarded {
    /// How many messages were discarded. Fewer than the number shown when some were sorted, or changed,
    /// meanwhile.
    discarded: u64,
    /// Whether all were gone through. False when it stopped halfway, after the `discarded` ones: the same
    /// request does the rest.
    finished: bool,
}

/// The address whose messages are all discarded: a domain is not one.
fn whole_address(text: &str) -> Result<String, ApiError> {
    match SenderFilter::named(text) {
        Some(SenderFilter::Address(address)) => Ok(address),
        Some(SenderFilter::Domain(_)) | None => Err(ApiError::BadRequest(
            "all messages are discarded of one sender: give the whole address, such as \
             ada@example.com"
                .into(),
        )),
    }
}

/// How many messages from an address wait in the inbox, of those the agent sees there, before they are all
/// discarded with `POST /api/inbox/from-address/discard`. It needs the permission to sort the inbox.
#[utoipa::path(get, path = "/api/inbox/from-address", tag = "inbox", params(FromAddress),
    responses((status = OK, body = WaitingFromAddress), (status = BAD_REQUEST, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn waiting_from(
    State(state): State<AppState>,
    agent: SignedIn,
    Query(FromAddress { address }): Query<FromAddress>,
) -> Result<Json<WaitingFromAddress>, ApiError> {
    agent.grant.require(Permission::SortInbox)?;
    let address = whole_address(&address)?;
    let waiting = triage::waiting_from(&state.db, &address, &agent.customer_access).await?;
    Ok(Json(WaitingFromAddress {
        messages: waiting.messages,
        as_of: waiting.as_of.to_string(),
    }))
}

/// Discards the messages from an address that waited in the inbox when their number was read, of those the agent
/// sees there, each as if by hand. One that came after stays, and one sorted meanwhile is left as it is.
/// It goes on when whoever asked goes away. When it stops halfway the answer says so, with how many were
/// discarded, and the same request does the rest.
#[utoipa::path(post, path = "/api/inbox/from-address/discard", tag = "inbox", request_body = DiscardAll,
    responses((status = OK, body = Discarded), (status = BAD_REQUEST, body = Problem),
        (status = CONFLICT, body = Problem,
            description = "An `as_of` from ahead of the database, as after a backup is restored \
                           (`count_again`)"),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn discard_all(
    State(state): State<AppState>,
    agent: SignedIn,
    Json(DiscardAll { address, as_of }): Json<DiscardAll>,
) -> Result<Json<Discarded>, ApiError> {
    agent.grant.require(Permission::SortInbox)?;
    let address = whole_address(&address)?;
    let as_of: Snapshot = as_of.parse().map_err(|()| {
        ApiError::BadRequest(
            "as_of is not one that came with a number of messages: read the number again".into(),
        )
    })?;
    let core = state.clone();
    let done = state.to_its_end(async move {
        let access = &agent.customer_access;
        triage::discard_all_from(&core.db, &core.clock, &address, &as_of, access).await
    });
    let done = done.await??;
    Ok(Json(Discarded {
        discarded: done.discarded,
        finished: done.finished,
    }))
}

/// The time within which a message waiting in the inbox should be sorted.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct InboxTimeLimit {
    /// In minutes or hours, at least 1 and at most 720 hours, 43,200 minutes; null for no limit.
    #[serde(deserialize_with = "Option::deserialize")]
    #[schema(required = true)]
    limit: Option<Amount>,
}

/// The inbox time limit as it holds now.
#[derive(Serialize, ToSchema)]
pub struct CurrentInboxTimeLimit {
    #[serde(flatten)]
    time_limit: InboxTimeLimit,
    /// Whether a limit can be counted now: not in the coverage of a default SLA with no hours on any
    /// day, nor while the core does not know the installation's country or time zone. While it
    /// cannot, the messages in the inbox carry none.
    can_be_counted: bool,
}

/// The inbox time limit, one for the installation. It counts from when a message arrived, in the
/// coverage of the default SLA, and by the clock while no SLA exists.
#[utoipa::path(get, path = "/api/inbox-time-limit", tag = "inbox",
    responses((status = OK, body = CurrentInboxTimeLimit), (status = UNAUTHORIZED, body = Problem)))]
async fn inbox_time_limit(
    State(state): State<AppState>,
    _agent: SignedIn,
) -> Result<Json<CurrentInboxTimeLimit>, ApiError> {
    let limit = inbox_time_limit::limit(&state.db).await?;
    Ok(Json(CurrentInboxTimeLimit {
        time_limit: InboxTimeLimit { limit },
        can_be_counted: inbox_time_limit::can_be_counted(&state.db, state.clock.now()).await?,
    }))
}

/// Sets the inbox time limit, or takes it away with null, for the messages waiting now too. It
/// needs the permission to manage SLAs and access to all customers. A limit in working days, one
/// longer than 720 hours and one that cannot be counted are refused with a sentence.
#[utoipa::path(put, path = "/api/inbox-time-limit", tag = "inbox", request_body = InboxTimeLimit,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn set_inbox_time_limit(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(InboxTimeLimit { limit }): Json<InboxTimeLimit>,
) -> Result<StatusCode, ApiError> {
    super::slas::require_managing(&agent)?;
    let core = state.clone();
    let set = state.to_its_end(async move {
        let recording = core.recording(&actor);
        inbox_time_limit::set_limit(&core.db, recording, limit).await
    });
    set.await??;
    Ok(StatusCode::NO_CONTENT)
}
