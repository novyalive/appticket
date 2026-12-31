//! Whether the work on tickets is in the activity record, which every agent reads, and turning that on and
//! off, for an Administrator with access to all customers.

use axum::{Json, extract::State, http::StatusCode};
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::acting_agent::ActingAgent;
use super::{ApiError, AppState, Problem};
use crate::auth::SignedIn;
use crate::security_record::ticket_work::{self, TicketWorkRecording};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(ticket_work_recording, switch_ticket_work_recording))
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
/// waiting reason, its priority, its topic, its assignee and its customer, each reply sent and each note
/// added leaves an entry of the category `tickets`, or none any more; the entries there are stay until their
/// retention time ends.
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
