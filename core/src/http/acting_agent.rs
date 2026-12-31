//! The agent who asks for what the activity record tells of, a change or an export, with the address they
//! ask from.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;

use super::client_address::ClientAddress;
use super::{ApiError, AppState};
use crate::actor::Actor;
use crate::auth::SignedIn;

/// The signed-in agent, and the [`Actor`] that what they ask for is done by: the one place
/// where a route gets it from.
pub struct ActingAgent {
    pub agent: SignedIn,
    pub actor: Actor,
}

impl FromRequestParts<AppState> for ActingAgent {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let agent = SignedIn::from_request_parts(parts, state).await?;
        let ClientAddress(address) = ClientAddress::from_request_parts(parts, state).await?;
        let actor = Actor::agent(&agent, address);
        Ok(ActingAgent { agent, actor })
    }
}
