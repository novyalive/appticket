//! The security record in Administration, for agents whose role allows reading it and who have
//! access to all customers, and how long it is kept, which an Administrator changes. Nothing in the
//! API changes or removes an entry.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::acting_agent::ActingAgent;
use super::{ApiError, AppState, Problem};
use crate::auth::SignedIn;
use crate::roles::Permission;
use crate::security_record::retention::{self, SecurityRecordRemoval, SecurityRecordRetention};
use crate::security_record::{self, SecurityRecordPage};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list))
        .routes(routes!(retention, change_retention))
        .routes(routes!(removal))
}

/// Fails unless `agent` may read the record, and so how long it is kept.
fn require_reader(agent: &SignedIn) -> Result<(), ApiError> {
    agent
        .customer_access
        .require_all("read the security record")?;
    agent.grant.require(Permission::ViewSecurityRecord)?;
    Ok(())
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct SecurityRecordQuery {
    /// The `next` of the page read last, to read the 50 before it; left out for the most recent.
    before: Option<String>,
}

/// The security record: agents' sign-ins, the failed ones, the first refused by the limits on
/// failed sign-ins, sign-outs, the changes to agents, roles and customer access, with the values before
/// and after, and those of how long the record is kept. The most recent first, 50 at a time. Nobody
/// changes them, and each is removed once its retention time has passed. Needs the permission to read
/// it (`security_record.view`) and access to all customers.
#[utoipa::path(get, path = "/api/admin/security-record", tag = "admin",
    params(SecurityRecordQuery),
    responses((status = OK, body = SecurityRecordPage), (status = BAD_REQUEST, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn list(
    State(state): State<AppState>,
    agent: SignedIn,
    Query(query): Query<SecurityRecordQuery>,
) -> Result<Json<SecurityRecordPage>, ApiError> {
    require_reader(&agent)?;
    let before = super::page_before(query.before.as_deref(), "the security record")?;
    Ok(Json(security_record::list(&state.db, before).await?))
}

/// How long the entries of the security record are kept before the core removes them. Needs what
/// reading the record does.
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

/// How many entries of the security record a retention time would remove, were it set now: what to
/// confirm a shorter one with. Nothing changes. Needs what reading the record does.
#[utoipa::path(get, path = "/api/admin/security-record/retention/{months}", tag = "admin",
    params(("months" = i32, Path, description = "The retention time, from 6 to 120 months")),
    responses((status = OK, body = SecurityRecordRemoval), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn removal(
    State(state): State<AppState>,
    Path(months): Path<i32>,
    agent: SignedIn,
) -> Result<Json<SecurityRecordRemoval>, ApiError> {
    require_reader(&agent)?;
    let now = state.clock.now();
    Ok(Json(retention::removal(&state.db, months, now).await?))
}

#[derive(Deserialize, ToSchema)]
pub struct ChangeSecurityRecordRetention {
    /// The retention time, in calendar months, from 6 to 120.
    months: i32,
    /// For a shorter time than now: how many entries whoever asks knows that it removes, as
    /// `GET /api/admin/security-record/retention/{months}` says. Not needed for a longer one.
    removes: Option<i64>,
}

/// Changes how long the entries of the security record are kept, and records it with the time before
/// and after. Only an Administrator can. A shorter time is refused, with the code
/// `retention_not_confirmed`, unless `removes` is at least the number of entries it removes at that
/// moment; the core removes them soon after. The same time as now changes nothing, and is not recorded.
#[utoipa::path(put, path = "/api/admin/security-record/retention", tag = "admin",
    request_body = ChangeSecurityRecordRetention,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn change_retention(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(ChangeSecurityRecordRetention { months, removes }): Json<ChangeSecurityRecordRetention>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all(retention::CHANGE)?;
    agent.grant.require_administrator(retention::CHANGE)?;
    let core = state.clone();
    let changed = state.to_its_end(async move {
        let recording = core.recording(&actor);
        retention::change(&core.db, recording, months, removes).await
    });
    changed.await??;
    Ok(StatusCode::NO_CONTENT)
}
