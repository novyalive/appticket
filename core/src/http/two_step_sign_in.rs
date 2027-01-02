//! An agent's own two-step sign-in (docs/domain-rules.md, "Signing in"; ADR 0024): how it is, and setting it
//! up. The code it then asks for at each sign-in is a step of the sign-in under way.

use axum::extract::{Path, State};
use axum::http::{HeaderName, StatusCode, header};
use axum::{Json, response::IntoResponse};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use super::acting_agent::ActingAgent;
use super::client_address::ClientAddress;
use super::{ApiError, AppState, Problem, marks_of, refused_or_internal};
use crate::auth::SignedIn;
use crate::sign_in_limits::Checked;
use crate::two_step_sign_in;

/// For the answers that show what is not shown again: no cache keeps them.
const SHOWN_ONCE: [(HeaderName, &str); 1] = [(header::CACHE_CONTROL, "no-store")];

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(own_two_step_sign_in))
        .routes(routes!(begin_setup))
        .routes(routes!(prove_app))
        .routes(routes!(confirm_setup))
}

#[derive(Serialize, ToSchema)]
struct TwoStepSignIn {
    /// Whether the agent has set it up: each sign-in with the password then asks for a code too.
    on: bool,
    /// How many recovery codes are left; none when it is off.
    recovery_codes_left: i64,
    /// Whether the core has the key it needs: the installation's, without which nobody sets it up; once it is on,
    /// the one that the agent's app was set up with, without which its codes are refused: a recovery code is
    /// taken still.
    key_works: bool,
}

/// How two-step sign-in is for the signed-in agent. Only an agent with a local password sets it up.
#[utoipa::path(get, path = "/api/session/two-step-sign-in", tag = "session",
    responses((status = OK, body = TwoStepSignIn), (status = UNAUTHORIZED, body = Problem)))]
async fn own_two_step_sign_in(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<TwoStepSignIn>, ApiError> {
    let standing = two_step_sign_in::standing(&state.db, agent.id).await?;
    Ok(Json(TwoStepSignIn {
        on: standing.on,
        recovery_codes_left: standing.recovery_codes_left,
        key_works: two_step_sign_in::key_works(&state.db, &state.installation_key, agent.id)
            .await?,
    }))
}

#[derive(Deserialize, ToSchema)]
struct BeginTwoStepSetup {
    current_password: String,
}

/// An authenticator app to set up, shown this once.
#[derive(Serialize, ToSchema)]
struct TwoStepSetup {
    id: Uuid,
    /// What the app makes its codes from, to type it by hand: letters and digits, whatever their case.
    key: String,
    /// What the QR code to scan says, which holds the same key: an `otpauth://` address.
    address: String,
}

/// Begins to set up two-step sign-in for the signed-in agent: an app to add to, which nothing asks for yet. It
/// goes on with the code that proves the app, then with the confirmation that the agent has the recovery codes:
/// until that, which has 30 minutes, nothing is on. One begun before in the same session ends.
///
/// A wrong password (403) counts as a failed sign-in, as for `PUT /api/session/password`, with the same limits.
/// Refused (409) for an agent who has it already (`two_step_already_on`) or has no local password, and while the
/// core has not the installation's key (`installation_key_not_working`).
#[utoipa::path(post, path = "/api/session/two-step-sign-in/setup", tag = "session",
    request_body = BeginTwoStepSetup,
    responses((status = OK, body = TwoStepSetup), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem),
        (status = TOO_MANY_REQUESTS, body = Problem,
            headers(("Retry-After" = u64, description = "Seconds until attempts are accepted again")))))]
async fn begin_setup(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    ActingAgent { agent, actor }: ActingAgent,
    jar: CookieJar,
    Json(BeginTwoStepSetup { current_password }): Json<BeginTwoStepSetup>,
) -> Result<impl IntoResponse, ApiError> {
    // Before the limits: nothing is guessed where nothing would be set up, so nothing is counted.
    if !agent.has_local_password {
        return Err(crate::agents::no_local_password().into());
    }
    two_step_sign_in::require_not_on(&state.db, &state.installation_key, agent.id).await?;
    let marks = marks_of(&jar);
    let attempt = state.attempt(&actor, &agent.email, &marks, address);
    let (attempt, turn) = attempt.await?;
    let core = state.clone();
    let begun = state.to_its_end(async move {
        let recording = core.recording(&actor);
        let (key, now) = (&core.installation_key, core.session_limits.now());
        let check = async {
            let password = &current_password;
            two_step_sign_in::begin(&core.db, turn, recording, key, password, now)
                .await
                .map(|begun| begun.map_or(Checked::Wrong, Checked::Completed))
                .map_err(anyhow::Error::msg)
        };
        core.sign_in_limits
            .conclude(&core.db, recording, attempt, check)
            .await
    });
    match begun.await? {
        Ok(Some(setup)) => {
            let setup = TwoStepSetup {
                id: setup.id,
                key: setup.key.written(),
                address: setup.address,
            };
            Ok((SHOWN_ONCE, Json(setup)))
        }
        Ok(None) => Err(ApiError::Forbidden("the current password is wrong".into())),
        Err(error) => Err(refused_or_internal(error)),
    }
}

#[derive(Deserialize, ToSchema)]
struct AppCode {
    /// The six digits the app shows.
    code: String,
}

#[derive(Serialize, ToSchema)]
struct RecoveryCodes {
    /// Each signs the agent in once without the app. They are kept only as hashes, and not shown again.
    recovery_codes: Vec<String>,
}

/// Proves the app being set up with a code it shows, and gives the ten recovery codes, once: another code of
/// the app gives ten others, in place of those. Nothing is on until the agent confirms that they have them.
///
/// Refused for a code the app does not show now, or given already (403, `wrong_code`), and when the setup has
/// ended (409, `app_setup_ended`).
#[utoipa::path(post, path = "/api/session/two-step-sign-in/setup/{id}/code", tag = "session",
    params(("id" = Uuid, Path)), request_body = AppCode,
    responses((status = OK, body = RecoveryCodes), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn prove_app(
    State(state): State<AppState>,
    ActingAgent { actor, .. }: ActingAgent,
    Path(id): Path<Uuid>,
    Json(AppCode { code }): Json<AppCode>,
) -> Result<impl IntoResponse, ApiError> {
    let (key, now) = (&state.installation_key, state.session_limits.now());
    let recording = state.recording(&actor);
    let recovery_codes = two_step_sign_in::prove(&state.db, recording, key, id, &code, now).await?;
    Ok((SHOWN_ONCE, Json(RecoveryCodes { recovery_codes })))
}

/// Turns two-step sign-in on for the signed-in agent, who says with it that they have the recovery codes.
/// Their other sessions end; this one stays. Each sign-in with the password asks for a code from then on.
///
/// Refused (409) before the app is proved and when the setup has ended (`app_setup_ended`).
#[utoipa::path(post, path = "/api/session/two-step-sign-in/setup/{id}/confirmation", tag = "session",
    params(("id" = Uuid, Path)),
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn confirm_setup(
    State(state): State<AppState>,
    ActingAgent { actor, .. }: ActingAgent,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let (key, now) = (&state.installation_key, state.session_limits.now());
    let recording = state.recording(&actor);
    two_step_sign_in::confirm(&state.db, recording, key, id, now).await?;
    Ok(StatusCode::NO_CONTENT)
}
