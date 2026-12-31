//! The activity record in Administration, for agents whose role allows reading it and who have
//! access to all customers, page by page or as a file, how long it is kept and the syslog server it is
//! sent to, which an Administrator changes. Nothing in the API changes or removes an entry.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::{Semaphore, SemaphorePermit};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use super::acting_agent::ActingAgent;
use super::exports::{Download, export};
use super::{ApiError, AppState, Problem, asked_language, day, given};
use crate::auth::SignedIn;
use crate::roles::Permission;
use crate::security_record::categories::{Category, SyslogSeverity};
use crate::security_record::retention::{
    self, EntriesKept, SecurityRecordRemoval, SecurityRecordRetention,
};
use crate::security_record::syslog_server::{
    self, Encryption, SecurityRecordForwarding, SyslogServer, SyslogServerTried,
};
use crate::security_record::ticket_work::{self, TicketWorkRecording};
use crate::security_record::{
    self, About, By, Filters, Kind, SecurityRecordChoices, SecurityRecordPage,
};
use crate::spreadsheet::Language;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list))
        .routes(routes!(choices))
        .routes(routes!(export_record))
        .routes(routes!(retention, change_retention))
        .routes(routes!(removal))
        .routes(routes!(forwarding, set_syslog_server, remove_syslog_server))
        .routes(routes!(try_syslog_server))
        .routes(routes!(ticket_work_recording, switch_ticket_work_recording))
}

/// Fails unless `agent` may read the record, and so how long it is kept and where it is sent.
fn require_reader(agent: &SignedIn) -> Result<(), ApiError> {
    agent
        .customer_access
        .require_all("read the activity record")?;
    agent.grant.require(Permission::ViewSecurityRecord)?;
    Ok(())
}

/// What the activity record is filtered by, the same for the page and for the file. Every filter is
/// optional; together they all apply.
// Strings parsed by the handler, so that a bad value is refused with a Problem body.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct SecurityRecordFilter {
    /// The first day, `2026-11-27`, in the installation's time zone, within the years 2000 to 2999. With
    /// neither `from` nor `to`, the whole record.
    #[param(format = Date)]
    from: Option<String>,
    /// The last day, included.
    #[param(format = Date)]
    to: Option<String>,
    /// Who acted: an agent's id, or a word that `by_whom` has in an entry: `agent` for any agent,
    /// `command_line`, `core`, `addon` or `nobody`.
    by: Option<String>,
    /// Whom or what an entry concerns: an id that `concerns_id` has in an entry, such as that of an agent
    /// or of a role, or a word that `concerns` has, such as `agent` for any agent or `unknown_account`.
    concerns: Option<String>,
    /// What an entry tells of.
    #[param(inline, value_type = Option<Kind>)]
    kind: Option<String>,
    /// The category of an entry.
    #[param(inline, value_type = Option<Category>)]
    category: Option<String>,
    /// How severe an entry is: this severity alone, not those above it.
    #[param(inline, value_type = Option<SyslogSeverity>)]
    severity: Option<String>,
}

impl SecurityRecordFilter {
    fn filters(&self) -> Result<Filters, ApiError> {
        let id = |written: &str| Uuid::parse_str(written).ok();
        let by = |written: &str| {
            let agent = id(written).map(By::ThisAgent);
            agent
                .or_else(|| word(written).map(By::Any))
                .ok_or("by must be an agent's id, or agent, command_line, core, addon or nobody")
        };
        let about = |written: &str| {
            let this = id(written).map(About::This);
            this.or_else(|| word(written).map(About::Any)).ok_or(
                "concerns must be the id of an agent or of a role, or a word for what an entry can \
                 concern, such as agent, role or unknown_account",
            )
        };
        let kind = |written: &str| {
            word(written)
                .ok_or("the kind must be one that an entry can have, such as agent.signed_in")
        };
        let category = |written: &str| {
            word(written)
                .ok_or("the category must be security, configuration, tickets or operation")
        };
        let severity = |written: &str| {
            word(written)
                .ok_or("the severity must be critical, error, warning, notice or informational")
        };
        let bad = |why: &str| ApiError::BadRequest(why.into());
        Ok(Filters {
            from: given(&self.from).map(day).transpose()?,
            to: given(&self.to).map(day).transpose()?,
            by: given(&self.by).map(by).transpose().map_err(bad)?,
            concerns: given(&self.concerns).map(about).transpose().map_err(bad)?,
            kind: given(&self.kind).map(kind).transpose().map_err(bad)?,
            category: given(&self.category)
                .map(category)
                .transpose()
                .map_err(bad)?,
            severity: given(&self.severity)
                .map(severity)
                .transpose()
                .map_err(bad)?,
        })
    }
}

/// The value that the API writes as `written`, if one is.
fn word<T: DeserializeOwned>(written: &str) -> Option<T> {
    serde_json::from_value(Value::String(written.to_owned())).ok()
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct SecurityRecordQuery {
    /// The `next` of the page read last, to read the 50 before it; left out for the most recent.
    before: Option<String>,
}

/// The activity record: of the category `security`, agents' sign-ins, the failed ones, the first refused by
/// the limits on failed sign-ins, sign-outs, the changes to agents, roles, customer access, add-ons, the
/// ways to sign in and figures per agent, with the values before and after, those of how long the record is
/// kept and where it is sent, and what agents exported; of `configuration`, the changes to the
/// installation's other settings, with the values before and after. The most recent first, 50 at a time.
/// With filters, only the entries they leave: `next` then goes on under the same ones. Nobody changes them,
/// and each is removed once its retention time has passed. Needs the permission to read it
/// (`security_record.view`) and access to all customers.
#[utoipa::path(get, path = "/api/admin/security-record", tag = "admin",
    params(SecurityRecordFilter, SecurityRecordQuery),
    responses((status = OK, body = SecurityRecordPage), (status = BAD_REQUEST, body = Problem),
        (status = CONFLICT, body = Problem,
            description = "A period that ends before it starts or is not within the years 2000 to \
                           2999, or a time zone of the installation that the core does not know"),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn list(
    State(state): State<AppState>,
    agent: SignedIn,
    Query(filter): Query<SecurityRecordFilter>,
    Query(query): Query<SecurityRecordQuery>,
) -> Result<Json<SecurityRecordPage>, ApiError> {
    require_reader(&agent)?;
    let filters = filter.filters()?;
    let before = super::page_before(query.before.as_deref(), "the activity record")?;
    Ok(Json(
        security_record::list(&state.db, &filters, before).await?,
    ))
}

/// The agents and the roles that the activity record can be filtered on, by name, for who reads it
/// without managing either: every one, also those with no entry. Needs what reading the record does.
#[utoipa::path(get, path = "/api/admin/security-record/choices", tag = "admin",
    responses((status = OK, body = SecurityRecordChoices), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn choices(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<SecurityRecordChoices>, ApiError> {
    require_reader(&agent)?;
    Ok(Json(
        security_record::choices(&mut *state.db.acquire().await?).await?,
    ))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct SecurityRecordExport {
    /// The language of the agent who asks: that of the topics' names. `en` when it is left out.
    #[param(inline, value_type = Option<Language>)]
    language: Option<String>,
}

/// The entries of the activity record that the filters leave, all of them, as a CSV file to go on with
/// in a spreadsheet, the most recent first: separated by semicolons, in UTF-8 with a byte order mark, its
/// columns named in the first row with the words of the API. Its instants are in the installation's time
/// zone. In `before` and `after` the values are told as `name: value`, with semicolons between them and
/// commas between the items of a list, a customer by the name it has now, or by its identifier once it is no
/// longer there. A text that could be read as more than one value is in quotation marks, those in it doubled.
/// In a cell of text an apostrophe stands before each sign that a spreadsheet would start a formula at.
/// The export has an entry in the record, with its period and its filters, which the file itself does not
/// have; when that cannot be written, there is no file. Needs what reading the record does.
#[utoipa::path(get, path = "/api/admin/security-record/export", tag = "admin",
    params(SecurityRecordFilter, SecurityRecordExport),
    responses((status = OK, body = String, content_type = "text/csv",
            description = "The file",
            headers(("content-disposition" = String,
                description = "`attachment`, with the name of the file, which says the period"))),
        (status = SERVICE_UNAVAILABLE, body = Problem,
            description = "Other exports are being made, or read, and the turn of this one did not \
                           come in time",
            headers(("Retry-After" = u64, description = "Seconds to wait before trying again"))),
        (status = BAD_REQUEST, body = Problem),
        (status = CONFLICT, body = Problem,
            description = "A period that ends before it starts or is not within the years 2000 to \
                           2999, a time zone of the installation that the core does not know, or a \
                           file larger than the core makes, or one that takes it too long"),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn export_record(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Query(filter): Query<SecurityRecordFilter>,
    Query(file): Query<SecurityRecordExport>,
) -> Result<Download, ApiError> {
    require_reader(&agent)?;
    let (filters, language) = (filter.filters()?, asked_language(&file.language)?);
    // Before a connection to the database, which it would keep from the others while it waits.
    let turn = state.exports.turn().await?;
    let (db, for_the_database) = (state.db.clone(), turn.for_the_database());
    let making =
        async move { security_record::file(&db, &filters, language, for_the_database).await };
    export(state, turn, actor, making).await
}

/// How long the entries of the activity record are kept before the core removes them, those of security and
/// the others. Needs what reading the record does.
#[utoipa::path(get, path = "/api/admin/security-record/retention", tag = "admin",
    responses((status = OK, body = SecurityRecordRetention), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn retention(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<SecurityRecordRetention>, ApiError> {
    require_reader(&agent)?;
    Ok(Json(retention::current(&state.db).await?))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct WhichEntries {
    /// Which entries it is for: `security`, as unless given, or `others`, those of the other categories.
    #[param(inline, value_type = Option<EntriesKept>)]
    entries: Option<String>,
}

/// How many entries of the activity record a retention time would remove, were it set now: what to
/// confirm a shorter one with. Nothing changes. Needs what reading the record does.
#[utoipa::path(get, path = "/api/admin/security-record/retention/{months}", tag = "admin",
    params(("months" = i32, Path, description = "The retention time, from 6 to 120 months for the \
        entries of security, from 1 to 24 for the others"), WhichEntries),
    responses((status = OK, body = SecurityRecordRemoval), (status = BAD_REQUEST, body = Problem),
        (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn removal(
    State(state): State<AppState>,
    Path(months): Path<i32>,
    Query(which): Query<WhichEntries>,
    agent: SignedIn,
) -> Result<Json<SecurityRecordRemoval>, ApiError> {
    require_reader(&agent)?;
    let of = match given(&which.entries) {
        None => EntriesKept::default(),
        Some(written) => word(written).ok_or_else(|| {
            ApiError::BadRequest("the entries must be security or others".to_owned())
        })?,
    };
    let now = state.clock.now();
    Ok(Json(retention::removal(&state.db, of, months, now).await?))
}

#[derive(Deserialize, ToSchema)]
pub struct ChangeSecurityRecordRetention {
    /// Which entries it is for: those of security, unless given, or those of the other categories, which
    /// share a time.
    #[serde(default)]
    entries: EntriesKept,
    /// The retention time, in calendar months, from 6 to 120 for the entries of security and from 1 to 24
    /// for the others.
    months: i32,
    /// For a shorter time than now: how many entries whoever asks knows that it removes, as
    /// `GET /api/admin/security-record/retention/{months}` says. Not needed for a longer one.
    removes: Option<i64>,
}

/// Changes how long the entries of the activity record are kept, those of security or the others, and
/// records it with the time before and after. Only an Administrator can. A shorter time is refused, with the
/// code `retention_not_confirmed`, unless `removes` is at least the number of entries it removes at that
/// moment; the core removes them soon after. The same time as now changes nothing, and is not recorded.
#[utoipa::path(put, path = "/api/admin/security-record/retention", tag = "admin",
    request_body = ChangeSecurityRecordRetention,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn change_retention(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(asked): Json<ChangeSecurityRecordRetention>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all(retention::CHANGE)?;
    agent.grant.require_administrator(retention::CHANGE)?;
    let core = state.clone();
    let changed = state.to_its_end(async move {
        let recording = core.recording(&actor);
        let ChangeSecurityRecordRetention {
            entries,
            months,
            removes,
        } = asked;
        retention::change(&core.db, recording, entries, months, removes).await
    });
    changed.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// The syslog server that the entries of the activity record are sent to, whether they arrive there, and
/// how many ended before they could be sent. Needs what reading the record does.
#[utoipa::path(get, path = "/api/admin/security-record/syslog-server", tag = "admin",
    responses((status = OK, body = SecurityRecordForwarding), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn forwarding(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<SecurityRecordForwarding>, ApiError> {
    require_reader(&agent)?;
    Ok(Json(syslog_server::current(&state.db).await?))
}

#[derive(Deserialize, ToSchema)]
pub struct SetSyslogServer {
    /// The server's name, such as `logs.example.com`, or its IP address, without a scheme or a port.
    /// Its certificate must be for it.
    host: String,
    /// Unless given, that of syslog over TLS, 6514, or without encryption the one it has by custom, 514.
    port: Option<u16>,
    /// Whether the entries are sent over TLS, as they are unless it says false. Without encryption
    /// `unencrypted_acknowledged` is needed.
    #[serde(default = "encrypted_by_default")]
    encrypted: bool,
    /// For a server without encryption: that whoever asks knows that the entries can be read on the way,
    /// and that nothing says that the server is the right one. Not needed otherwise.
    #[serde(default)]
    unencrypted_acknowledged: bool,
    /// The certificate of the authority that the server's own is checked against, in PEM; several one
    /// after the other. Left out or null for the public authorities, and without encryption. A private
    /// key is refused.
    certificate_authority: Option<String>,
    /// The entries sent are those of this severity and of the more severe ones; `informational`, which
    /// is all of them, unless given.
    #[serde(default = "every_severity")]
    lowest_severity: SyslogSeverity,
    /// The entries sent are those of these categories, one at least; `security`, `configuration` and
    /// `operation` unless given.
    #[serde(default = "usual_categories")]
    categories: Vec<Category>,
}

fn encrypted_by_default() -> bool {
    true
}

fn every_severity() -> SyslogSeverity {
    SyslogSeverity::Informational
}

fn usual_categories() -> Vec<Category> {
    syslog_server::USUAL_CATEGORIES.to_vec()
}

impl SetSyslogServer {
    fn checked(&self) -> Result<SyslogServer, ApiError> {
        let encryption = match self.encrypted {
            true => Encryption::Tls,
            false => Encryption::None {
                acknowledged: self.unencrypted_acknowledged,
            },
        };
        Ok(SyslogServer::checked(
            &self.host,
            self.port,
            encryption,
            self.certificate_authority.as_deref(),
            self.lowest_severity,
            self.categories.clone(),
        )?)
    }
}

/// The turns that trying a syslog server takes: few, as each holds a connection for up to 15 seconds.
#[derive(Clone)]
pub struct SyslogTries(Arc<Semaphore>);

impl Default for SyslogTries {
    fn default() -> SyslogTries {
        SyslogTries(Arc::new(Semaphore::new(2)))
    }
}

impl SyslogTries {
    /// A turn, over when it is dropped: with the request, also when who asked goes away. Refused when there is
    /// none, without waiting for one.
    fn turn(&self) -> Result<SemaphorePermit<'_>, ApiError> {
        self.0
            .try_acquire()
            .map_err(|_| ApiError::TooManySyslogTries)
    }
}

/// Fails unless `agent` may set up the syslog server, and so try one.
fn require_who_sets_it_up(agent: &SignedIn) -> Result<(), ApiError> {
    agent.customer_access.require_all(syslog_server::CHANGE)?;
    agent.grant.require_administrator(syslog_server::CHANGE)?;
    Ok(())
}

/// Sets up the syslog server, or changes it, and records it. Only an Administrator can. The entries of
/// the activity record made from then on are sent to it (RFC 5424) over TLS (RFC 5425), or without
/// encryption over TCP (RFC 6587), the one of the setting up first, and those that still waited for the
/// server before. That one is sent the entry of the change first, unless it is only to be sent more: when it
/// does not confirm within 5 seconds that it received it the change is made all the same, and the entry says
/// so. Another change is refused meanwhile. The new one is not tried now. The same server as there is
/// changes nothing, and is not recorded. Without encryption it is refused, with the code
/// `unencrypted_not_acknowledged`, unless `unencrypted_acknowledged` is true.
#[utoipa::path(put, path = "/api/admin/security-record/syslog-server", tag = "admin",
    request_body = SetSyslogServer,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn set_syslog_server(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(asked): Json<SetSyslogServer>,
) -> Result<StatusCode, ApiError> {
    require_who_sets_it_up(&agent)?;
    let server = asked.checked()?;
    let core = state.clone();
    let changed = state.to_its_end(async move {
        let recording = core.recording(&actor);
        syslog_server::set(&core.db, recording, &core.syslog_hostname, &server).await
    });
    changed.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// Sends a test message to a syslog server, given as when it is set up, and says whether the server took
/// it, or else why not: one of the reasons there are, and nothing of what the server sent. Only an
/// Administrator can. It takes 15 seconds at most. Nothing is saved, and it is not recorded; the message
/// is no entry of the record, and the lowest severity and the categories have no part in it. Refused as
/// setting that server up would be, and with the `code` `too_many_syslog_tries` while two servers are being
/// tried.
#[utoipa::path(post, path = "/api/admin/security-record/syslog-server/try", tag = "admin",
    request_body = SetSyslogServer,
    responses((status = OK, body = SyslogServerTried), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem),
        (status = SERVICE_UNAVAILABLE, body = Problem,
            description = "Other servers are being tried: try again after the time in Retry-After")))]
async fn try_syslog_server(
    State(state): State<AppState>,
    agent: SignedIn,
    Json(asked): Json<SetSyslogServer>,
) -> Result<Json<SyslogServerTried>, ApiError> {
    require_who_sets_it_up(&agent)?;
    let server = asked.checked()?;
    let _turn = state.syslog_tries.turn()?;
    let tried = syslog_server::try_out(&state.clock, &state.syslog_hostname, &server);
    Ok(Json(tried.await))
}

/// Removes the syslog server, and records it. Only an Administrator can. The server is sent the entry of
/// its removal first: when it does not confirm within 5 seconds that it received it, it is removed all the
/// same, and the entry says so. Another change is refused meanwhile. No other entry is sent from then on, not
/// those that still wait either: they stay in the record.
/// Without a server it changes nothing, and is not recorded.
#[utoipa::path(delete, path = "/api/admin/security-record/syslog-server", tag = "admin",
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn remove_syslog_server(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
) -> Result<StatusCode, ApiError> {
    require_who_sets_it_up(&agent)?;
    let core = state.clone();
    let removed = state.to_its_end(async move {
        let recording = core.recording(&actor);
        syslog_server::remove(&core.db, recording, &core.syslog_hostname).await
    });
    removed.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// Whether the work on tickets is in the activity record, act by act, and since when. Every agent reads it.
/// It is off after installing and after upgrading.
#[utoipa::path(get, path = "/api/ticket-work-recording", tag = "tickets",
    responses((status = OK, body = TicketWorkRecording), (status = UNAUTHORIZED, body = Problem)))]
async fn ticket_work_recording(
    State(state): State<AppState>,
    _agent: SignedIn,
) -> Result<Json<TicketWorkRecording>, ApiError> {
    let recording = ticket_work::state(&state.db).await;
    Ok(Json(recording.map_err(crate::error::Error::from)?))
}

#[derive(Deserialize, ToSchema)]
pub struct SwitchTicketWorkRecording {
    /// Whether to turn it on, or off.
    on: bool,
    /// True to turn it on: whoever asks knows that the record then shows each agent's work act by act to
    /// those who read it, and on the syslog server if it is sent there, that rules on monitoring at work
    /// may ask for more, such as telling the agents, and that the help desk must check its own
    /// obligations, which the product cannot do for it. Not needed to turn it off.
    #[serde(default)]
    acknowledged: bool,
}

/// Turns the recording of the work on tickets on or off, and records it. Only an Administrator can, and
/// turning it on needs the acknowledgement. From then on each ticket opened, each change of its state, its
/// priority, its topic, its assignee and its customer, each reply sent and each note added leaves an entry
/// of the category `tickets`, or none any more; the entries there are stay until their retention time ends.
/// It does not send them to the syslog server: the categories of that say so. Where it is so already
/// nothing changes and nothing is recorded. The history of each ticket does not depend on it.
#[utoipa::path(put, path = "/api/ticket-work-recording", tag = "tickets",
    request_body = SwitchTicketWorkRecording,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn switch_ticket_work_recording(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(asked): Json<SwitchTicketWorkRecording>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all(ticket_work::SWITCH)?;
    agent.grant.require_administrator(ticket_work::SWITCH)?;
    let core = state.clone();
    let switched = state.to_its_end(async move {
        let SwitchTicketWorkRecording { on, acknowledged } = asked;
        ticket_work::switch(&core.db, core.recording(&actor), on, acknowledged).await
    });
    switched.await??;
    Ok(StatusCode::NO_CONTENT)
}
