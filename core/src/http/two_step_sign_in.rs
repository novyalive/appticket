//! An agent's own two-step sign-in (docs/domain-rules.md, "Signing in"; ADR 0024): how it is, setting it up,
//! and, with a code, moving to another app, making new recovery codes and removing it. The code it then asks for
//! at each sign-in is a step of the sign-in under way; resetting a colleague's is with the other changes of agents.

use std::net::IpAddr;

use axum::extract::{Path, State};
use axum::http::{HeaderName, StatusCode, header};
use axum::{Json, response::IntoResponse};
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use super::acting_agent::ActingAgent;
use super::client_address::ClientAddress;
use super::{ApiError, AppState, Problem, marks_of, refused_or_internal};
use crate::actor::Actor;
use crate::auth::SignedIn;
use crate::sign_in_limits::{Attempt, Checked, Tried};
use crate::two_step_sign_in::{self, Asked, TwoStepRefused};

/// For the answers that show what is not shown again: no cache keeps them.
const SHOWN_ONCE: [(HeaderName, &str); 1] = [(header::CACHE_CONTROL, "no-store")];

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(own_two_step_sign_in))
        .routes(routes!(begin_setup))
        .routes(routes!(prove_app))
        .routes(routes!(confirm_setup))
        .routes(routes!(begin_move))
        .routes(routes!(finish_move))
        .routes(routes!(make_recovery_codes))
        .routes(routes!(keep_recovery_codes))
        .routes(routes!(remove))
}

#[derive(Serialize, ToSchema)]
struct TwoStepSignIn {
    /// Whether the agent has set it up: each sign-in with the password then asks for a code too.
    on: bool,
    /// When the app that the agent has was set up; null when it is off.
    #[serde(with = "time::serde::rfc3339::option")]
    set_up_at: Option<OffsetDateTime>,
    /// How many recovery codes are left; none when it is off.
    recovery_codes_left: i64,
    /// Whether the core has the key it needs: the installation's, without which nobody sets it up; once it is on,
    /// the one that the agent's app was set up with, without which its codes are refused: a recovery code is
    /// taken still.
    key_works: bool,
    /// Whether the core has the installation's key, without which no app is set up, in place of another either.
    /// With `key_works` it differs once another key has taken the place of the one the agent's app was set up with.
    app_can_be_set_up: bool,
}

/// How two-step sign-in is for the signed-in agent. Only an agent with a local password sets it up.
#[utoipa::path(get, path = "/api/session/two-step-sign-in", tag = "session",
    responses((status = OK, body = TwoStepSignIn), (status = UNAUTHORIZED, body = Problem)))]
async fn own_two_step_sign_in(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<TwoStepSignIn>, ApiError> {
    let (db, key) = (&state.db, &state.installation_key);
    let standing = two_step_sign_in::standing(db, agent.id).await?;
    Ok(Json(TwoStepSignIn {
        on: standing.on(),
        set_up_at: standing.set_up_at,
        recovery_codes_left: standing.recovery_codes_left,
        key_works: two_step_sign_in::key_works(db, key, agent.id).await?,
        app_can_be_set_up: two_step_sign_in::can_set_up(db, key).await?,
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

impl From<two_step_sign_in::Setup> for TwoStepSetup {
    fn from(setup: two_step_sign_in::Setup) -> TwoStepSetup {
        TwoStepSetup {
            id: setup.id,
            key: setup.key.written(),
            address: setup.address,
        }
    }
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
    let (core, by) = (state.clone(), actor.clone());
    let begun = checked(&state, actor, attempt, async move {
        let begun = two_step_sign_in::begin(&core.db, turn, asked(&core, &by), &current_password);
        Ok((begun.await?).map_or(Checked::Wrong, Checked::CurrentPassword))
    });
    let setup = (begun.await?)
        .ok_or_else(|| ApiError::Forbidden("the current password is wrong".into()))?;
    Ok((SHOWN_ONCE, Json(TwoStepSetup::from(setup))))
}

/// What the agent of `actor` asks now of their two-step sign-in.
fn asked<'a>(state: &'a AppState, actor: &'a Actor) -> Asked<'a> {
    Asked {
        recording: state.recording(actor),
        key: &state.installation_key,
        now: state.session_limits.now(),
    }
}

/// Brings `check` to its end, and `attempt` with it, which counts as a failure by what it says: what was asked for, or
/// none when the password or the code was wrong.
async fn checked<T: Send + 'static>(
    state: &AppState,
    actor: Actor,
    attempt: Attempt,
    check: impl Future<Output = crate::error::Result<Checked<T>>> + Send + 'static,
) -> Result<Option<T>, ApiError> {
    let core = state.clone();
    let concluded = state.to_its_end(async move {
        let check = async { check.await.map_err(anyhow::Error::msg) };
        core.sign_in_limits
            .conclude(&core.db, core.recording(&actor), attempt, check)
            .await
    });
    concluded.await?.map_err(refused_or_internal)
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
    let recovery_codes =
        two_step_sign_in::prove(&state.db, asked(&state, &actor), id, &code).await?;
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
    two_step_sign_in::confirm(&state.db, asked(&state, &actor), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
struct CodeForChange {
    /// The six digits the authenticator app shows, or a recovery code.
    code: String,
}

/// A change of their two-step sign-in that an agent asks for with a code, which the change itself takes.
struct AskedWithCode {
    core: AppState,
    actor: Actor,
    code: String,
    /// When it came: a code is judged by it, also when it then waits.
    at: OffsetDateTime,
}

impl AskedWithCode {
    fn asked(&self) -> Asked<'_> {
        Asked {
            now: self.at,
            ..asked(&self.core, &self.actor)
        }
    }
}

/// Makes or begins `change` with `code`. A wrong one is a failed sign-in of the agent's account and from the address,
/// as a wrong current password is, under the same limits. A right one clears the account's failures in that browser
/// only when it makes the change: one that begins it has steps left, and a recovery code is not used up by it.
async fn with_code<T, F>(
    state: &AppState,
    ActingAgent { agent, actor }: ActingAgent,
    address: IpAddr,
    jar: &CookieJar,
    code: String,
    change: impl FnOnce(AskedWithCode) -> F + Send + 'static,
) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: Future<Output = crate::error::Result<Checked<T>>> + Send,
{
    let at = state.session_limits.now();
    let key = &state.installation_key;
    // Before the limits: what would not be looked at is no guess, so nothing is counted.
    two_step_sign_in::require_to_change(&state.db, key, agent.id, &code).await?;
    let marks = marks_of(jar);
    let attempt = state.count_attempt(&actor, Tried::Code(agent.id), &marks, address);
    let attempt = attempt.await?;
    let with_it = AskedWithCode {
        core: state.clone(),
        actor: actor.clone(),
        code,
        at,
    };
    let changed = checked(state, actor, attempt, async move { change(with_it).await });
    (changed.await?).ok_or(ApiError::TwoStep(TwoStepRefused::WrongCode))
}

/// Begins to move the signed-in agent to another authenticator app, as on a new phone, with a code of the one they
/// have or a recovery code: an app to add to, as when setting it up. The one they have works until a code of the
/// other proves it, which has 30 minutes. One begun before in the same session ends. A recovery code is used up only
/// when the move is made, and no longer serves for it if it was used elsewhere meanwhile.
///
/// A wrong code (403, `wrong_code`) counts as a failed sign-in of the agent's account and from the address, and
/// failed sign-ins count here: past the limits it is refused for a while (429, `Retry-After` says how long)
/// without being checked. Refused (409), which counts for nothing, for an agent without two-step sign-in
/// (`two_step_not_on`), for a code of the app while the core has not the key its codes are checked with
/// (`app_codes_not_checked`), and while it has not the installation's key (`installation_key_not_working`).
#[utoipa::path(post, path = "/api/session/two-step-sign-in/move", tag = "session",
    request_body = CodeForChange,
    responses((status = OK, body = TwoStepSetup), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem),
        (status = TOO_MANY_REQUESTS, body = Problem,
            headers(("Retry-After" = u64, description = "Seconds until codes are accepted again")))))]
async fn begin_move(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    acting: ActingAgent,
    jar: CookieJar,
    Json(CodeForChange { code }): Json<CodeForChange>,
) -> Result<impl IntoResponse, ApiError> {
    two_step_sign_in::require_can_set_up(&state.db, &state.installation_key).await?;
    let begun = with_code(&state, acting, address, &jar, code, |it| async move {
        let begun = two_step_sign_in::begin_move(&it.core.db, it.asked(), &it.code).await?;
        Ok(begun.map_or(Checked::WrongCode, Checked::StepsLeft))
    });
    Ok((SHOWN_ONCE, Json(TwoStepSetup::from(begun.await?))))
}

/// Proves the app that the signed-in agent moves to with a code it shows, and puts it in the place of the one they
/// had, whose codes are refused from then on. Their recovery codes stay as they are; their other sessions end, and
/// this one stays.
///
/// Refused for a code the app does not show now, or given already (403, `wrong_code`), and when the move has ended
/// (409, `app_setup_ended`). Neither counts as a failed sign-in: the agent has the app's key already.
#[utoipa::path(post, path = "/api/session/two-step-sign-in/move/{id}/code", tag = "session",
    params(("id" = Uuid, Path)), request_body = AppCode,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn finish_move(
    State(state): State<AppState>,
    ActingAgent { actor, .. }: ActingAgent,
    Path(id): Path<Uuid>,
    Json(AppCode { code }): Json<AppCode>,
) -> Result<StatusCode, ApiError> {
    two_step_sign_in::finish_move(&state.db, asked(&state, &actor), id, &code).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Recovery codes just made, shown this once.
#[derive(Serialize, ToSchema)]
struct NewRecoveryCodes {
    id: Uuid,
    /// As when two-step sign-in is set up. They work once the agent confirms that they have them.
    recovery_codes: Vec<String>,
}

/// Makes ten new recovery codes for the signed-in agent, with a code of their app or a recovery code. Those they had
/// hold until the agent confirms that they have the new ones, which has 30 minutes; others made before in the same
/// session, and not confirmed, are void.
///
/// The code is taken, counted and refused as for `POST /api/session/two-step-sign-in/move`, but the installation's
/// key is needed only for a code of the app.
#[utoipa::path(post, path = "/api/session/two-step-sign-in/recovery-codes", tag = "session",
    request_body = CodeForChange,
    responses((status = OK, body = NewRecoveryCodes), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem),
        (status = TOO_MANY_REQUESTS, body = Problem,
            headers(("Retry-After" = u64, description = "Seconds until codes are accepted again")))))]
async fn make_recovery_codes(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    acting: ActingAgent,
    jar: CookieJar,
    Json(CodeForChange { code }): Json<CodeForChange>,
) -> Result<impl IntoResponse, ApiError> {
    let made = with_code(&state, acting, address, &jar, code, |it| async move {
        let made = two_step_sign_in::make_recovery_codes(&it.core.db, it.asked(), &it.code).await?;
        Ok(made.map_or(Checked::WrongCode, Checked::StepsLeft))
    });
    let two_step_sign_in::NewRecoveryCodes { id, codes } = made.await?;
    let made = NewRecoveryCodes {
        id,
        recovery_codes: codes,
    };
    Ok((SHOWN_ONCE, Json(made)))
}

/// Puts the recovery codes just made in the place of those the signed-in agent had, all of which are void from then
/// on: the agent says with it that they have the new ones. Their other sessions end; this one stays.
///
/// Refused (409, `recovery_codes_ended`) when they are no longer there, as after 30 minutes, when others were
/// made or when the recovery code given for them was used since.
#[utoipa::path(post, path = "/api/session/two-step-sign-in/recovery-codes/{id}/confirmation", tag = "session",
    params(("id" = Uuid, Path)),
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn keep_recovery_codes(
    State(state): State<AppState>,
    ActingAgent { actor, .. }: ActingAgent,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let (recording, now) = (state.recording(&actor), state.session_limits.now());
    two_step_sign_in::keep_recovery_codes(&state.db, recording, id, now).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes the two-step sign-in of the signed-in agent, with a code of their app or a recovery code: from then on
/// their password alone signs them in. Their other sessions end; this one stays.
///
/// The code is taken, counted and refused as for `POST /api/session/two-step-sign-in/move`, but the installation's
/// key is needed only for a code of the app.
#[utoipa::path(post, path = "/api/session/two-step-sign-in/removal", tag = "session",
    request_body = CodeForChange,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem),
        (status = TOO_MANY_REQUESTS, body = Problem,
            headers(("Retry-After" = u64, description = "Seconds until codes are accepted again")))))]
async fn remove(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    acting: ActingAgent,
    jar: CookieJar,
    Json(CodeForChange { code }): Json<CodeForChange>,
) -> Result<StatusCode, ApiError> {
    let removed = with_code(&state, acting, address, &jar, code, |it| async move {
        let removed = two_step_sign_in::remove(&it.core.db, it.asked(), &it.code).await?;
        Ok(removed.map_or(Checked::WrongCode, Checked::Completed))
    });
    removed.await?;
    Ok(StatusCode::NO_CONTENT)
}
