//! The requests of an agent who has forgotten their password (docs/domain-rules.md, "Signing in"): a link by
//! e-mail, and the new password chosen with it.

use axum::{Json, extract::State, http::StatusCode};
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::client_address::ClientAddress;
use super::{ApiError, AppState, Problem};
use crate::actor::Actor;
use crate::agents;
use crate::password_links;
use crate::portal::Language;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(ask_password_link))
        .routes(routes!(choose_password_with_link))
}

/// An agent's address to send a link to choose a new password to.
#[derive(Deserialize, ToSchema)]
struct PasswordLinkRequest {
    /// The e-mail the agent signs in with.
    email: String,
    /// The language of the page that asks, which the e-mail is written in.
    language: Language,
}

/// Sends a link to choose a new password to the e-mail, valid once for 30 minutes, when it is that of an active
/// agent with a local password; it voids the one sent to the agent before. None goes to an address that the
/// core knows the help desk reads the mail of, where every agent would find it; one that is in an e-mail it takes in
/// ends. Every request counts, for the e-mail and from the client's network address, in limits as those on failed
/// sign-ins, apart from them and from the links of the portal: past them it is slowed, then refused without a link.
///
/// The answer is the same whether or not the e-mail is an agent's, whoever they are, and whether or not the request
/// was refused; it comes once the request is counted, before the e-mail is looked up, so that its time says nothing
/// either. Refused (403) while local sign-in is off, and (503) when the deployment does not say the help desk's
/// public address, its own address or its mail server, which links need.
#[utoipa::path(post, path = "/api/session/password-link", tag = "session",
    request_body = PasswordLinkRequest,
    responses((status = ACCEPTED,
            description = "Sent, if the e-mail is that of an active agent with a local password and the \
                request is within the limits"),
        (status = BAD_REQUEST, body = Problem),
        (status = FORBIDDEN, body = Problem,
            description = "Local sign-in is off: `code` is `local_sign_in_off`"),
        (status = SERVICE_UNAVAILABLE, body = Problem,
            description = "The help desk cannot send these links: `code` is `password_links_unavailable`")))]
async fn ask_password_link(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    Json(PasswordLinkRequest { email, language }): Json<PasswordLinkRequest>,
) -> Result<StatusCode, ApiError> {
    let email = agents::normalized_email(&email);
    if !agents::is_address(&email) {
        return Err(ApiError::BadRequest(
            "an agent signs in with an e-mail address".into(),
        ));
    }
    if !crate::local_sign_in::is_on(&state.db).await? {
        return Err(ApiError::LocalSignInOff);
    }
    let Some(links) = state.password_links.clone() else {
        return Err(ApiError::PasswordLinksUnavailable);
    };
    // As for the portal's links: a refused request is answered as any other, at once, and a slowed one late,
    // whoever's the address is.
    if !state
        .sign_in_limits
        .count_password_link_request(&state.db, &email, address)
        .await?
    {
        return Ok(StatusCode::ACCEPTED);
    }
    // All that depends on whose the address is, which takes longer for some, is done after the answer.
    let (core, now) = (state.clone(), state.session_limits.now());
    state.after_answer.spawn(async move {
        let actor = Actor::nobody(address);
        let recording = core.recording(&actor);
        let sent = password_links::send(&core.db, &links, recording, &email, language, now);
        if let Err(error) = sent.await {
            // Without the address, which may be someone's.
            tracing::error!(
                error = format!("{error}"),
                "sending a link to choose a new password failed"
            );
        }
    });
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize, ToSchema)]
struct PasswordChosenWithLink {
    /// The token of the link, as the page found it in its address.
    token: String,
    new_password: String,
}

/// Chooses a new password for the agent whom a link sent by e-mail leads to, and uses the link up. Their sessions
/// end, the wrong passwords counted for their account are forgotten, and nobody is signed in: the agent then signs
/// in with the new password, and with the code if they have two-step sign-in, which stays as it is. Wrong codes, the
/// tries at the code and what is counted for the network address stay counted, so that a sign-in may still be
/// refused for a while (429).
///
/// Refused (409) for a password that is too short, too long or easily guessed, that contains the agent's name,
/// their e-mail or the help desk's name, or that is the one they were given by someone else: `code` says which, and
/// the link goes on working. Refused (409, `password_link_ended`), the same for every reason, when the link does not
/// work: 30 minutes after it was asked for, once it is used or a newer one is sent, when the password or the e-mail
/// of the agent changes, when it is in an e-mail the help desk takes in, when they are deactivated, when local
/// sign-in is switched off, and after 20 passwords tried with it.
#[utoipa::path(put, path = "/api/session/password-link/password", tag = "session",
    request_body = PasswordChosenWithLink,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem)))]
async fn choose_password_with_link(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    Json(PasswordChosenWithLink {
        token,
        new_password,
    }): Json<PasswordChosenWithLink>,
) -> Result<StatusCode, ApiError> {
    // Before the turn, which only a link that works is given.
    let now = state.session_limits.now();
    let Some(tried) = password_links::count_try(&state.db, &token, now).await? else {
        return Err(ApiError::PasswordLinkEnded);
    };
    let turn = state.passwords.turn().await?;
    let core = state.clone();
    let chosen = state.to_its_end(async move {
        let actor = Actor::nobody(address);
        let recording = core.recording(&actor);
        let now = core.session_limits.now();
        let chosen =
            password_links::choose(&core.db, turn, recording, &token, tried, &new_password, now);
        let agent = chosen.await?.ok_or(ApiError::PasswordLinkEnded)?;
        let cleared = core.sign_in_limits.clear_wrong_passwords(&core.db, agent);
        if let Err(error) = cleared.await {
            // The password is changed, which an error would not tell.
            tracing::warn!(%error, "clearing the failed sign-ins of an account");
        }
        Ok::<_, ApiError>(())
    });
    chosen.await??;
    Ok(StatusCode::NO_CONTENT)
}
