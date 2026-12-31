//! The SLAs and the installation's settings that go with them (ADR 0019): every agent reads them;
//! making, renaming, editing and retiring an SLA, choosing the default and changing the settings
//! need the permission to manage SLAs and access to all customers, as SLAs belong to the whole
//! help desk.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use super::acting_agent::ActingAgent;
use super::{ApiError, AppState, Problem};
use crate::auth::SignedIn;
use crate::roles::Permission;
use crate::slas::{self, Content, Settings, Sla};
use crate::statistics::{self, Limited, WhatIf};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_slas, create_sla))
        .routes(routes!(rename_sla))
        .routes(routes!(edit_sla))
        .routes(routes!(sla_what_if))
        .routes(routes!(make_sla_default))
        .routes(routes!(retire_sla))
        .routes(routes!(sla_settings, change_sla_settings))
}

/// Refuses an agent who may not manage SLAs: one limited to some customers, whatever their role
/// allows, then one whose role does not allow it.
pub(super) fn require_managing(agent: &SignedIn) -> Result<(), ApiError> {
    agent.customer_access.require_all("manage SLAs")?;
    agent.grant.require(Permission::ManageSlas)?;
    Ok(())
}

#[derive(Serialize, ToSchema)]
pub struct Created {
    id: Uuid,
}

/// Every SLA as it reads now, with its latest version and how many of the agent's customers have
/// it: those not retired first, then by name.
#[utoipa::path(get, path = "/api/slas", tag = "slas",
    responses((status = OK, body = Vec<Sla>), (status = UNAUTHORIZED, body = Problem)))]
async fn list_slas(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<Vec<Sla>>, ApiError> {
    Ok(Json(slas::list(&state.db, &agent.customer_access).await?))
}

#[derive(Deserialize, ToSchema)]
pub struct NewSla {
    /// Its name, which no other SLA that is not retired has, ignoring case.
    name: String,
    /// What it says: its first version.
    content: Content,
}

/// Makes an SLA. The first one made becomes the default. What the calculator of working time
/// cannot count is refused with a sentence: hours that do not close after they open, a day given
/// twice, a time in a coverage with no hours on any day, a time that reaches too far. Every refusal
/// of a name or a content has a `code`, and `field` says which part of the SLA it is about.
#[utoipa::path(post, path = "/api/slas", tag = "slas", request_body = NewSla,
    responses((status = CREATED, body = Created), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn create_sla(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(sla): Json<NewSla>,
) -> Result<(StatusCode, Json<Created>), ApiError> {
    require_managing(&agent)?;
    let core = state.clone();
    let created = state.to_its_end(async move {
        let recording = core.recording(&actor);
        slas::create(&core.db, recording, &sla.name, &sla.content).await
    });
    let id = created.await??;
    Ok((StatusCode::CREATED, Json(Created { id })))
}

#[derive(Deserialize, ToSchema)]
pub struct SlaName {
    name: String,
}

/// Renames an SLA that is not retired. Its versions stay as they are.
#[utoipa::path(put, path = "/api/slas/{id}/name", tag = "slas",
    params(("id" = Uuid, Path, description = "The SLA")), request_body = SlaName,
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn rename_sla(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
    Json(sla): Json<SlaName>,
) -> Result<StatusCode, ApiError> {
    require_managing(&agent)?;
    let core = state.clone();
    let renamed = state.to_its_end(async move {
        let recording = core.recording(&actor);
        slas::rename(&core.db, recording, id, &sla.name).await
    });
    renamed.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// Edits an SLA that is not retired: what is given becomes its new version, and the versions
/// before stay as they were, on the tickets that took them: each takes the current one when its
/// priority changes. Refused as making an SLA is.
#[utoipa::path(post, path = "/api/slas/{id}/versions", tag = "slas",
    params(("id" = Uuid, Path, description = "The SLA")), request_body = Content,
    responses((status = CREATED, body = Created, description = "The new version"),
        (status = NOT_FOUND, body = Problem), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn edit_sla(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
    Json(content): Json<Content>,
) -> Result<(StatusCode, Json<Created>), ApiError> {
    require_managing(&agent)?;
    let core = state.clone();
    let edited = state.to_its_end(async move {
        let recording = core.recording(&actor);
        slas::edit(&core.db, recording, id, &content).await
    });
    let version = edited.await??;
    Ok((StatusCode::CREATED, Json(Created { id: version })))
}

/// How the deadlines that an SLA that is not retired gave went in the last 90 days, beside how they
/// would have gone had it said what is given: for who edits it to see before saving. Nothing is
/// kept. Refused as the edit would be. The core counts few at once, each for a while at most: one whose
/// turn does not come in time is refused with the `code` `too_many_what_ifs`, and one that takes too long
/// with `what_if_too_long`.
#[utoipa::path(post, path = "/api/slas/{id}/what-if", tag = "slas",
    params(("id" = Uuid, Path, description = "The SLA")), request_body = Content,
    responses((status = OK, body = WhatIf), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem),
        (status = SERVICE_UNAVAILABLE, body = Problem,
            description = "Others are being counted and the turn of this one did not come in time, or \
                           it took too long to count")))]
async fn sla_what_if(
    State(state): State<AppState>,
    agent: SignedIn,
    Path(id): Path<Uuid>,
    Json(draft): Json<Content>,
) -> Result<Json<WhatIf>, ApiError> {
    require_managing(&agent)?;
    let now = state.clock.now();
    let counting = async move |for_a_query, given_up| {
        let limited = Limited {
            for_a_query,
            given_up,
        };
        statistics::what_if(&state.db, id, &draft, limited, now).await
    };
    Ok(Json(state.what_ifs.count(counting).await?))
}

/// Makes an SLA that is not retired the default, taking it from the one before; a retired one is
/// refused with the `code` `retired_sla_as_default`.
#[utoipa::path(post, path = "/api/slas/{id}/default", tag = "slas",
    params(("id" = Uuid, Path, description = "The SLA")),
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn make_sla_default(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    require_managing(&agent)?;
    let core = state.clone();
    let made = state.to_its_end(async move {
        let recording = core.recording(&actor);
        slas::make_default(&core.db, recording, id).await
    });
    made.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// Retires an SLA: nothing is deleted. The default is not retired until another SLA is made the
/// default: until then it is refused with the `code` `retiring_default_sla`. One retired already is
/// refused with `sla_already_retired`.
#[utoipa::path(post, path = "/api/slas/{id}/retire", tag = "slas",
    params(("id" = Uuid, Path, description = "The SLA")),
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn retire_sla(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    require_managing(&agent)?;
    let core = state.clone();
    let retired = state.to_its_end(async move {
        let recording = core.recording(&actor);
        slas::retire(&core.db, recording, id).await
    });
    retired.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// What the installation says for every SLA: its country, its time zone and the two standard
/// values.
#[utoipa::path(get, path = "/api/sla-settings", tag = "slas",
    responses((status = OK, body = Settings), (status = UNAUTHORIZED, body = Problem)))]
async fn sla_settings(
    State(state): State<AppState>,
    _agent: SignedIn,
) -> Result<Json<Settings>, ApiError> {
    Ok(Json(slas::settings(&state.db).await?))
}

/// Changes the installation's country, time zone and standard values, all four together. A change
/// applies to what is worked out afterwards: nothing is counted again. What the product cannot work
/// with is refused with the `code` `unknown_time_zone`, `share_to_respect_out_of_range` or
/// `at_risk_out_of_range`; the time zone there is passes unchanged also when the core no longer
/// knows it.
#[utoipa::path(put, path = "/api/sla-settings", tag = "slas", request_body = Settings,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn change_sla_settings(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(settings): Json<Settings>,
) -> Result<StatusCode, ApiError> {
    require_managing(&agent)?;
    let core = state.clone();
    let changed = state.to_its_end(async move {
        let recording = core.recording(&actor);
        slas::change_settings(&core.db, recording, &settings).await
    });
    changed.await??;
    Ok(StatusCode::NO_CONTENT)
}
