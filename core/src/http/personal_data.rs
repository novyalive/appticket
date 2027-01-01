//! Anonymising by itself in Administration (docs/domain-rules.md, "Anonymising"; ADR 0022): whether closed
//! tickets and departed requesters are, and discarded messages, and after how long, and the guided step after an
//! upgrade, for those who manage the personal data of every customer.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::acting_agent::ActingAgent;
use super::{ApiError, AppState, Problem};
use crate::anonymising::retention::{
    self, ChangeDiscardedMessagesRetention, ChangePersonalDataRetention,
    DiscardedMessagesConcerned, DiscardedMessagesRetention, PersonalDataConcerned,
    PersonalDataRetention,
};
use crate::anonymising::upgrade_step::{self, ConfirmUpgradeStep, UpgradeStep};
use crate::auth::SignedIn;
use crate::roles::Permission;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(kept, change))
        .routes(routes!(concerned))
        .routes(routes!(change_discarded))
        .routes(routes!(discarded_concerned))
        .routes(routes!(step, confirm_step))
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
    discarded_messages: DiscardedMessagesRetention,
    /// Whether nothing is removed by itself, however it is set, until the guided step after an upgrade is
    /// confirmed: `GET /api/admin/personal-data/upgrade-step`.
    upgrade_step_due: bool,
    /// How many originals of e-mails are still to be removed, once that is confirmed: 0 before, and when it is done.
    originals_left: i64,
    /// When the last of them was removed: null before, and when there were none.
    #[serde(with = "time::serde::rfc3339::option")]
    originals_removed_at: Option<OffsetDateTime>,
}

/// Whether closed tickets, departed requesters and discarded messages are anonymised by themselves, and after how
/// long, and what an upgrade left to choose or to remove. Needs the permission to manage personal data
/// (`personal_data.manage`) and access to all customers.
#[utoipa::path(get, path = "/api/admin/personal-data/retention", tag = "admin",
    responses((status = OK, body = PersonalDataKept), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn kept(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<PersonalDataKept>, ApiError> {
    require_all(&agent)?;
    let set = retention::current(&state.db).await?;
    let retention = set.tickets_and_requesters;
    let now = state.clock.now();
    Ok(Json(PersonalDataKept {
        retention,
        resolved_past_retention: retention::never_closed(&state.db, retention.months, now).await?,
        discarded_messages: set.discarded_messages,
        upgrade_step_due: set.upgrade_step_due,
        originals_left: if set.removes_originals {
            upgrade_step::originals_left(&state.db).await?
        } else {
            0
        },
        originals_removed_at: set.originals_removed_at,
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
/// whatever is asked. As it is already changes nothing, and is not recorded. Until the guided step after an upgrade
/// is done it is refused, with the code `upgrade_step_due`. Needs what reading the retention time does.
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

/// How many discarded messages a retention time concerns, in the whole help desk, were it set now and turned on: what
/// to confirm it with. Nothing changes. Needs what reading the retention time does.
#[utoipa::path(get, path = "/api/admin/personal-data/discarded-messages/{days}", tag = "admin",
    params(("days" = i32, Path, description = "The retention time, from 1 to 365 days")),
    responses((status = OK, body = DiscardedMessagesConcerned), (status = BAD_REQUEST, body = Problem),
        (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn discarded_concerned(
    State(state): State<AppState>,
    Path(days): Path<i32>,
    agent: SignedIn,
) -> Result<Json<DiscardedMessagesConcerned>, ApiError> {
    require_all(&agent)?;
    let now = state.clock.now();
    Ok(Json(
        retention::discarded_concerned(&state.db, days, now).await?,
    ))
}

/// Changes whether discarded messages are anonymised by themselves, or after how long, or both, by the rules of
/// `PUT /api/admin/personal-data/retention`, with the same codes.
#[utoipa::path(put, path = "/api/admin/personal-data/discarded-messages", tag = "admin",
    request_body = ChangeDiscardedMessagesRetention,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn change_discarded(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(asked): Json<ChangeDiscardedMessagesRetention>,
) -> Result<StatusCode, ApiError> {
    require_all(&agent)?;
    let core = state.clone();
    let changed = state.to_its_end(async move {
        let recording = core.recording(&actor);
        retention::change_discarded(&core.db, recording, asked).await
    });
    changed.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// Whether the guided step after an upgrade is to be done, how many originals of e-mails are still stored and how much
/// room they take. Nothing changes. Needs what reading the retention time does.
#[utoipa::path(get, path = "/api/admin/personal-data/upgrade-step", tag = "admin",
    responses((status = OK, body = UpgradeStep), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn step(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<UpgradeStep>, ApiError> {
    require_all(&agent)?;
    Ok(Json(upgrade_step::read(&state.db).await?))
}

/// Does the guided step after an upgrade: both switches are as chosen from then on, and the originals of e-mails still
/// stored are removed soon after, whatever was chosen, which cannot be undone. Records it. Refused, with the code
/// `anonymising_not_confirmed` and the numbers of that moment, unless `confirmed` has those very ones, and with
/// `upgrade_step_done` when it is not to be done. Needs what reading the retention time does.
#[utoipa::path(post, path = "/api/admin/personal-data/upgrade-step", tag = "admin",
    request_body = ConfirmUpgradeStep,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn confirm_step(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(asked): Json<ConfirmUpgradeStep>,
) -> Result<StatusCode, ApiError> {
    require_all(&agent)?;
    let core = state.clone();
    let confirmed = state.to_its_end(async move {
        let recording = core.recording(&actor);
        upgrade_step::confirm(&core.db, recording, asked).await
    });
    confirmed.await??;
    Ok(StatusCode::NO_CONTENT)
}
