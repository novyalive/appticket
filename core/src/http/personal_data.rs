//! Anonymising by itself in Administration (docs/domain-rules.md, "Anonymising"; ADR 0022): whether closed
//! tickets and departed requesters are, and after how long, for those who manage the personal data of every
//! customer.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::acting_agent::ActingAgent;
use super::{ApiError, AppState, Problem};
use crate::anonymising::retention::{
    self, ChangePersonalDataRetention, PersonalDataConcerned, PersonalDataRetention,
};
use crate::auth::SignedIn;
use crate::roles::Permission;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(kept, change))
        .routes(routes!(concerned))
}

/// Fails unless `agent` manages personal data, of every customer: what this says and changes is of the whole
/// help desk, and so are its numbers.
fn require_all(agent: &SignedIn) -> Result<(), ApiError> {
    agent.customer_access.require_all(retention::CHANGE)?;
    agent.grant.require(Permission::ManagePersonalData)?;
    Ok(())
}

/// How long personal data is kept.
#[derive(Serialize, ToSchema)]
struct PersonalDataKept {
    retention: PersonalDataRetention,
    /// How many resolved tickets were never closed and are older than the retention time, since they were
    /// resolved. They keep their texts until somebody closes them. Those that `GET /api/tickets` lists with
    /// `resolved_past_retention`.
    resolved_past_retention: i64,
}

/// Whether closed tickets and departed requesters are anonymised by themselves, and after how long. Needs the
/// permission to manage personal data (`personal_data.manage`) and access to all customers.
#[utoipa::path(get, path = "/api/admin/personal-data/retention", tag = "admin",
    responses((status = OK, body = PersonalDataKept), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn kept(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<PersonalDataKept>, ApiError> {
    require_all(&agent)?;
    let retention = retention::current(&state.db).await?;
    let now = state.clock.now();
    Ok(Json(PersonalDataKept {
        retention,
        resolved_past_retention: retention::never_closed(&state.db, retention.months, now).await?,
    }))
}

/// How many closed tickets and departed requesters a retention time concerns, in the whole help desk, were it
/// set now and anonymising turned on: what to confirm it with. Nothing changes. Needs what reading the
/// retention time does.
#[utoipa::path(get, path = "/api/admin/personal-data/retention/{months}", tag = "admin",
    params(("months" = i32, Path, description = "The retention time, from 1 to 120 months")),
    responses((status = OK, body = PersonalDataConcerned), (status = BAD_REQUEST, body = Problem),
        (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn concerned(
    State(state): State<AppState>,
    Path(months): Path<i32>,
    agent: SignedIn,
) -> Result<Json<PersonalDataConcerned>, ApiError> {
    require_all(&agent)?;
    let now = state.clock.now();
    Ok(Json(retention::concerned(&state.db, months, now).await?))
}

/// Changes whether closed tickets and departed requesters are anonymised by themselves, or after how long, or both:
/// what is left out stays as it is. Records it with the values before and after. Turning it on, also to confirm it
/// while `waits_to_be_confirmed`, and a shorter time are refused, with the code `anonymising_not_confirmed`, how it
/// is set and the numbers of that moment, unless `confirmed` has those very ones; the core anonymises them soon
/// after, and it cannot be undone. A `confirmed` with another `on` or other `months` than those set is refused
/// whatever is asked. As it is already changes nothing, and is not recorded. Needs what reading the retention time
/// does.
#[utoipa::path(put, path = "/api/admin/personal-data/retention", tag = "admin",
    request_body = ChangePersonalDataRetention,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn change(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(asked): Json<ChangePersonalDataRetention>,
) -> Result<StatusCode, ApiError> {
    require_all(&agent)?;
    let core = state.clone();
    let changed = state.to_its_end(async move {
        let recording = core.recording(&actor);
        retention::change(&core.db, recording, asked).await
    });
    changed.await??;
    Ok(StatusCode::NO_CONTENT)
}
