//! Administration: agents and how they sign in, roles, add-ons, and the state of the mail and of
//! the identity provider, each behind its permission (ADR 0007). All of it belongs to the whole
//! installation and needs access to all customers too, checked first (ADR 0012): for agents and
//! roles, so that nobody widens their own customer access or anyone else's. Secrets never leave:
//! no password hashes, add-on tokens, mail credentials or client secrets. What changes agents, roles,
//! customer access or an add-on's URL and switch is carried to its end ([`AppState::to_its_end`]), so
//! that its entry in the security record has its line in the core's log too.

use axum::{
    Json,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use super::acting_agent::ActingAgent;
use super::client_address::ClientAddress;
use super::{ApiError, AppState, Problem};
use crate::agents::{self, AgentAccount};
use crate::anonymising::nothing_anonymised;
use crate::auth::SignedIn;
use crate::customer_access::{CustomerAccessChange, DefaultCustomerAccess};
use crate::faults::{self, Attempted};
use crate::known_browsers::Marks;
use crate::mail_status::Activity;
use crate::new_ticket_limit;
use crate::roles::{self, Permission, Role};
use crate::sign_in_limits::Checked;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_agents, add_agent))
        .routes(routes!(
            default_customer_access,
            set_default_customer_access
        ))
        .merge(
            OpenApiRouter::new()
                .routes(routes!(edit_agent))
                .layer(DefaultBodyLimit::max(super::PASSWORD_BODY_LIMIT)),
        )
        .routes(routes!(set_role))
        .routes(routes!(set_customer_access))
        .routes(routes!(reset_password, remove_password))
        .routes(routes!(unlink_identity))
        .routes(routes!(reset_two_step_sign_in))
        .routes(routes!(deactivate))
        .routes(routes!(reactivate))
        .routes(routes!(list_roles, create_role))
        .routes(routes!(update_role, remove_role))
        .routes(routes!(make_default))
        .routes(routes!(list_permissions))
        .routes(routes!(list_addons))
        .routes(routes!(set_addon_enabled))
        .routes(routes!(set_addon_url))
        .routes(routes!(live_details_order, set_live_details_order))
        .routes(routes!(mail_state))
        .routes(routes!(new_ticket_limit, set_new_ticket_limit))
        .routes(routes!(identity_provider_state))
        .routes(routes!(installation_key_state))
}

/// The issuer of the identity provider configured now, if any.
fn configured_issuer(state: &AppState) -> Option<&str> {
    state
        .identity_provider
        .as_ref()
        .map(|provider| provider.issuer())
}

/// Every agent, deactivated ones last.
#[utoipa::path(get, path = "/api/admin/agents", tag = "admin",
    responses((status = OK, body = Vec<AgentAccount>), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn list_agents(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<Vec<AgentAccount>>, ApiError> {
    agent.customer_access.require_all("manage agents")?;
    agent.grant.require(Permission::ManageAgents)?;
    Ok(Json(agents::list(&state.db).await?))
}

#[derive(Deserialize, ToSchema)]
pub struct NewAgent {
    email: String,
    name: String,
    /// The role; omitted, the default role.
    role_id: Option<Uuid>,
}

/// A password made by the core, shown once to the agent who asked for it.
#[derive(Serialize, ToSchema)]
pub struct GeneratedPassword {
    password: String,
}

#[derive(Serialize, ToSchema)]
pub struct AddedAgent {
    id: Uuid,
    /// The new agent's first password, generated; it is not shown again.
    password: String,
}

/// Adds an agent with a generated password.
#[utoipa::path(post, path = "/api/admin/agents", tag = "admin", request_body = NewAgent,
    responses((status = OK, body = AddedAgent), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn add_agent(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(new): Json<NewAgent>,
) -> Result<Json<AddedAgent>, ApiError> {
    agent.grant.require(Permission::ManageAgents)?;
    agent.customer_access.require_all("manage agents")?;
    let turn = state.passwords.turn().await?;
    let core = state.clone();
    let added = state.to_its_end(async move {
        let recording = core.recording(&actor);
        agents::add(
            &core.db,
            turn,
            recording,
            &new.email,
            &new.name,
            new.role_id,
            None,
        )
        .await
    });
    let added = added.await??;
    Ok(Json(AddedAgent {
        id: added.id,
        password: added.generated_password.unwrap_or_default(),
    }))
}

/// The customer access new agents get, added by hand or at their first sign-in through the
/// identity provider: all customers unless it says none.
#[utoipa::path(get, path = "/api/admin/agents/default-customer-access", tag = "admin",
    responses((status = OK, body = DefaultCustomerAccess), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn default_customer_access(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<DefaultCustomerAccess>, ApiError> {
    agent.customer_access.require_all("manage agents")?;
    agent.grant.require(Permission::ManageAgents)?;
    Ok(Json(agents::default_customer_access(&state.db).await?))
}

/// Sets the customer access new agents get; the agents there already keep theirs, and an
/// Administrator always gets access to all customers.
#[utoipa::path(put, path = "/api/admin/agents/default-customer-access", tag = "admin",
    request_body = DefaultCustomerAccess,
    responses((status = NO_CONTENT), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn set_default_customer_access(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(access): Json<DefaultCustomerAccess>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all("manage agents")?;
    let core = state.clone();
    let set = state.to_its_end(async move {
        agents::set_default_customer_access(&core.db, core.recording(&actor), access).await
    });
    set.await??;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
pub struct AgentDetails {
    email: String,
    name: String,
    /// That of the agent who asks, when they change their own `email` and have a local password; not looked at
    /// otherwise.
    current_password: Option<String>,
}

/// Changes an agent's e-mail and name; refused for an agent linked to the identity provider,
/// which they come from.
///
/// An agent with a local password changes their own e-mail with `current_password`, as a link to choose another
/// password goes there: without it the change is refused (409, `current_password_needed`). A wrong one (403) counts
/// as a failed sign-in, as where the password is changed (`PUT /api/session/password`), and past the limits the
/// change is refused for a while (429).
#[utoipa::path(put, path = "/api/admin/agents/{id}", tag = "admin",
    params(("id" = Uuid, Path, description = "The agent")), request_body = AgentDetails,
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem),
        (status = TOO_MANY_REQUESTS, body = Problem,
            headers(("Retry-After" = u64, description = "Seconds until attempts are accepted again")))))]
async fn edit_agent(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
    Json(details): Json<AgentDetails>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all("manage agents")?;
    agent.grant.require(Permission::ManageAgents)?;
    let AgentDetails {
        email,
        name,
        current_password,
    } = details;
    let asks = agent.id == id
        && agent.has_local_password
        && agents::normalized_email(&email) != agent.email;
    let core = state.clone();
    let Some(current) = current_password.filter(|_| asks) else {
        let edited = state.to_its_end(async move {
            agents::edit(&core.db, core.recording(&actor), id, &email, &name).await
        });
        edited.await??;
        return Ok(StatusCode::NO_CONTENT);
    };
    // No browser is a known one here: what makes it known goes only to the requests about one's own sign-in.
    let marks = Marks::default();
    let attempt = state.attempt(&actor, &agent.email, &marks, address);
    let (attempt, turn) = attempt.await?;
    let edited = state.to_its_end(async move {
        let recording = core.recording(&actor);
        let check = async {
            agents::edit_own(&core.db, turn, recording, &current, &email, &name)
                .await
                .map(|edited| edited.map_or(Checked::Wrong, Checked::CurrentPassword))
                .map_err(anyhow::Error::msg)
        };
        (core.sign_in_limits)
            .conclude(&core.db, recording, attempt, check)
            .await
    });
    match edited.await? {
        Ok(Some(())) => Ok(StatusCode::NO_CONTENT),
        Ok(None) => Err(ApiError::Forbidden("the current password is wrong".into())),
        // Refused for something else than the password, which is no failure.
        Err(error) => Err(super::refused_or_internal(error)),
    }
}

#[derive(Deserialize, ToSchema)]
pub struct RoleChange {
    role_id: Uuid,
}

/// Gives the agent another role.
#[utoipa::path(put, path = "/api/admin/agents/{id}/role", tag = "admin",
    params(("id" = Uuid, Path, description = "The agent")), request_body = RoleChange,
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn set_role(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
    Json(change): Json<RoleChange>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all("manage agents")?;
    let core = state.clone();
    let set = state.to_its_end(async move {
        agents::set_role(&core.db, core.recording(&actor), id, change.role_id).await
    });
    set.await??;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema)]
pub struct CustomerAccessSet {
    /// Tickets that lost the agent as their assignee: those that are not closed of the customers
    /// no longer within their access.
    unassigned: u64,
}

/// Gives the agent access to all customers or to a list of them, from their next request; a list
/// is refused for an Administrator, who always has access to all customers, and for oneself. Their
/// tickets that are not closed of the customers not on the list lose their assignee, as when an
/// agent is deactivated.
#[utoipa::path(put, path = "/api/admin/agents/{id}/customer-access", tag = "admin",
    params(("id" = Uuid, Path, description = "The agent")), request_body = CustomerAccessChange,
    responses((status = OK, body = CustomerAccessSet), (status = NOT_FOUND, body = Problem,
            description = "No such agent, or a customer of the list does not exist"),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn set_customer_access(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
    Json(access): Json<CustomerAccessChange>,
) -> Result<Json<CustomerAccessSet>, ApiError> {
    agent.customer_access.require_all("manage agents")?;
    let core = state.clone();
    let set = state.to_its_end(async move {
        agents::set_customer_access(&core.db, core.recording(&actor), id, &access).await
    });
    let unassigned = set.await??;
    Ok(Json(CustomerAccessSet { unassigned }))
}

/// Gives another agent a new, generated password and ends their sessions. Refused for one's own:
/// an agent changes it with the current one.
#[utoipa::path(post, path = "/api/admin/agents/{id}/password", tag = "admin",
    params(("id" = Uuid, Path, description = "The agent")),
    responses((status = OK, body = GeneratedPassword), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn reset_password(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
) -> Result<Json<GeneratedPassword>, ApiError> {
    agent.grant.require(Permission::ManageAgents)?;
    agent.customer_access.require_all("manage agents")?;
    let turn = state.passwords.turn().await?;
    let core = state.clone();
    let reset = state.to_its_end(async move {
        agents::reset_password(&core.db, turn, core.recording(&actor), id, None).await
    });
    let password = reset.await??;
    Ok(Json(GeneratedPassword {
        password: password.unwrap_or_default(),
    }))
}

/// Removes the agent's local password and ends the sessions opened with it; refused unless they
/// have signed in through the identity provider configured now, and for one's own.
#[utoipa::path(delete, path = "/api/admin/agents/{id}/password", tag = "admin",
    params(("id" = Uuid, Path, description = "The agent")),
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn remove_password(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all("manage agents")?;
    let core = state.clone();
    let removed = state.to_its_end(async move {
        let recording = core.recording(&actor);
        agents::remove_local_password(&core.db, recording, id, configured_issuer(&core)).await
    });
    removed.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// Unlinks the agent's identity and ends the sessions opened through the identity provider; at
/// their next sign-in there, they are linked again by verified e-mail. Refused for an agent
/// without a local password, and for one's own.
#[utoipa::path(delete, path = "/api/admin/agents/{id}/identity", tag = "admin",
    params(("id" = Uuid, Path, description = "The agent")),
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn unlink_identity(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all("manage agents")?;
    let core = state.clone();
    let unlinked = state.to_its_end(async move {
        agents::unlink_identity(&core.db, core.recording(&actor), id).await
    });
    unlinked.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// Resets the two-step sign-in of an agent who has lost their app: their password, which stays, signs them in alone
/// until they set it up again. Their sessions end, and so do their known browsers. Refused (409) for an agent who has
/// none, and for one's own, which an agent changes or removes in their account, with a code.
#[utoipa::path(delete, path = "/api/admin/agents/{id}/two-step-sign-in", tag = "admin",
    params(("id" = Uuid, Path, description = "The agent")),
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn reset_two_step_sign_in(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all("manage agents")?;
    let core = state.clone();
    let reset = state.to_its_end(async move {
        agents::reset_two_step_sign_in(&core.db, core.recording(&actor), id).await
    });
    if reset.await??.is_none() {
        let why = "this agent has no two-step sign-in: there was nothing to reset";
        return Err(crate::error::Error::Rule(why.into()).into());
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema)]
pub struct Deactivated {
    /// Tickets that lost the agent as their assignee.
    unassigned: u64,
}

/// Deactivates an agent who left the help desk.
#[utoipa::path(post, path = "/api/admin/agents/{id}/deactivate", tag = "admin",
    params(("id" = Uuid, Path, description = "The agent")),
    responses((status = OK, body = Deactivated), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn deactivate(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
) -> Result<Json<Deactivated>, ApiError> {
    agent.customer_access.require_all("manage agents")?;
    let core = state.clone();
    let deactivated = state
        .to_its_end(async move { agents::deactivate(&core.db, core.recording(&actor), id).await });
    let unassigned = deactivated.await??;
    Ok(Json(Deactivated { unassigned }))
}

/// Lets a deactivated agent sign in again.
#[utoipa::path(post, path = "/api/admin/agents/{id}/reactivate", tag = "admin",
    params(("id" = Uuid, Path, description = "The agent")),
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn reactivate(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all("manage agents")?;
    let core = state.clone();
    let reactivated = state
        .to_its_end(async move { agents::reactivate(&core.db, core.recording(&actor), id).await });
    reactivated.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// Every role, the Administrator first. Those who manage agents need it to give roles.
#[utoipa::path(get, path = "/api/admin/roles", tag = "admin",
    responses((status = OK, body = Vec<Role>), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn list_roles(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<Vec<Role>>, ApiError> {
    agent
        .customer_access
        .require_all("manage agents and roles")?;
    if !agent.grant.has(Permission::ManageAgents) {
        agent.grant.require(Permission::ManageRoles)?;
    }
    Ok(Json(roles::list(&state.db).await?))
}

#[derive(Deserialize, ToSchema)]
pub struct RoleRequest {
    name: String,
    permissions: Vec<Permission>,
}

#[derive(Serialize, ToSchema)]
pub struct Created {
    id: Uuid,
}

/// Creates a role.
#[utoipa::path(post, path = "/api/admin/roles", tag = "admin", request_body = RoleRequest,
    responses((status = OK, body = Created), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn create_role(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(request): Json<RoleRequest>,
) -> Result<Json<Created>, ApiError> {
    agent.customer_access.require_all("manage roles")?;
    let core = state.clone();
    let created = state.to_its_end(async move {
        let recording = core.recording(&actor);
        roles::create(&core.db, recording, &request.name, &request.permissions).await
    });
    let id = created.await??;
    Ok(Json(Created { id }))
}

/// Renames a role and replaces its permissions.
#[utoipa::path(put, path = "/api/admin/roles/{id}", tag = "admin",
    params(("id" = Uuid, Path, description = "The role")), request_body = RoleRequest,
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn update_role(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
    Json(request): Json<RoleRequest>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all("manage roles")?;
    let core = state.clone();
    let updated = state.to_its_end(async move {
        let recording = core.recording(&actor);
        roles::update(&core.db, recording, id, &request.name, &request.permissions).await
    });
    updated.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a role no agent has.
#[utoipa::path(delete, path = "/api/admin/roles/{id}", tag = "admin",
    params(("id" = Uuid, Path, description = "The role")),
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn remove_role(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all("manage roles")?;
    let core = state.clone();
    let removed =
        state.to_its_end(async move { roles::remove(&core.db, core.recording(&actor), id).await });
    removed.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// Makes the role the one new agents get when none is named. Refused when it has a permission the
/// agent's own role lacks.
#[utoipa::path(post, path = "/api/admin/roles/{id}/default", tag = "admin",
    params(("id" = Uuid, Path, description = "The role")),
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn make_default(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all("manage roles")?;
    let core = state.clone();
    let made = state
        .to_its_end(async move { roles::make_default(&core.db, core.recording(&actor), id).await });
    made.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// Every permission a role can hold, in the product's order.
#[utoipa::path(get, path = "/api/admin/permissions", tag = "admin",
    responses((status = OK, body = Vec<Permission>), (status = UNAUTHORIZED, body = Problem)))]
async fn list_permissions(_agent: SignedIn) -> Json<Vec<Permission>> {
    Json(Permission::ALL.to_vec())
}

/// Every add-on with its deliveries, its state and the age of its token; never its token or event secret.
#[utoipa::path(get, path = "/api/admin/addons", tag = "admin",
    responses((status = OK, body = Vec<crate::addons::AddonState>), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn list_addons(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<Vec<crate::addons::AddonState>>, ApiError> {
    agent.customer_access.require_all("manage add-ons")?;
    agent.grant.require(Permission::ManageAddons)?;
    Ok(Json(
        crate::addons::states(&state.db, state.clock.now()).await?,
    ))
}

#[derive(Deserialize, ToSchema)]
pub struct Switch {
    enabled: bool,
}

/// Switches an add-on on (its token works, its waiting events go out) or off.
#[utoipa::path(put, path = "/api/admin/addons/{name}/enabled", tag = "admin",
    params(("name" = String, Path, description = "The add-on's name")), request_body = Switch,
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn set_addon_enabled(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(name): Path<String>,
    Json(switch): Json<Switch>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all("manage add-ons")?;
    let core = state.clone();
    let switched = state.to_its_end(async move {
        crate::addons::set_enabled(&core.db, core.recording(&actor), &name, switch.enabled).await
    });
    switched.await??;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
pub struct AddonUrl {
    /// The add-on's base URL, http or https; events are sent to <url>/events.
    url: String,
}

/// Changes the URL the core reaches an add-on at, for its events and live details; its
/// undelivered events are retried there at once, and its token and event secret stay as they are.
/// Only an Administrator does it: the permission to manage add-ons is not enough.
#[utoipa::path(put, path = "/api/admin/addons/{name}/url", tag = "admin",
    params(("name" = String, Path, description = "The add-on's name")), request_body = AddonUrl,
    responses((status = NO_CONTENT), (status = NOT_FOUND, body = Problem),
        (status = CONFLICT, body = Problem), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn set_addon_url(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Path(name): Path<String>,
    Json(body): Json<AddonUrl>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all("manage add-ons")?;
    let core = state.clone();
    let changed = state.to_its_end(async move {
        crate::addons::set_url(&core.db, core.recording(&actor), &name, &body.url).await
    });
    changed.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// The order of add-ons for live details: when two add-ons of an asset give the same standard
/// measure, agents read the value of the one that comes first, and the next one's only when the
/// first does not answer or does not give that measure, or when the first's was read more than 15
/// minutes ago and the next one's within the last 15 minutes.
#[derive(Serialize, ToSchema)]
pub struct LiveDetailsOrder {
    /// Every add-on's name, each once, the first to speak first.
    addons: Vec<String>,
    /// The display name each of them gave, in the same order, null for one that gave none; read
    /// only: setting the order does not take it.
    display_names: Vec<Option<String>>,
}

/// The order of add-ons for live details to set, without the display names that reading it gives.
#[derive(Deserialize, ToSchema)]
pub struct LiveDetailsOrderSet {
    /// Every add-on's name, each once, the first to speak first.
    addons: Vec<String>,
}

/// The order of add-ons for live details: by default the order of registration, an add-on
/// registered later going last.
#[utoipa::path(get, path = "/api/admin/addons/live-details-order", tag = "admin",
    responses((status = OK, body = LiveDetailsOrder), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn live_details_order(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<LiveDetailsOrder>, ApiError> {
    agent.customer_access.require_all("manage add-ons")?;
    agent.grant.require(Permission::ManageAddons)?;
    let addons = crate::addons::live_details_order(&state.db).await?;
    let mut given = crate::addons::display_names(&state.db).await?;
    let display_names = addons.iter().map(|name| given.remove(name)).collect();
    Ok(Json(LiveDetailsOrder {
        addons,
        display_names,
    }))
}

/// Sets the order of add-ons for live details, naming every add-on once; an order that names one
/// that does not exist, names one twice or leaves one out is refused.
#[utoipa::path(put, path = "/api/admin/addons/live-details-order", tag = "admin",
    request_body = LiveDetailsOrderSet,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn set_live_details_order(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(order): Json<LiveDetailsOrderSet>,
) -> Result<StatusCode, ApiError> {
    agent.customer_access.require_all("manage add-ons")?;
    agent.grant.require(Permission::ManageAddons)?;
    let core = state.clone();
    let set = state.to_its_end(async move {
        let recording = core.recording(&actor);
        crate::addons::set_live_details_order(&core.db, recording, &order.addons).await
    });
    set.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// A reply the outbox has not managed to send yet.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct FailingReply {
    ticket_number: Option<i64>,
    to_address: Option<String>,
    subject: String,
    attempts: i32,
    /// The outbox has stopped trying (crate::outbound::MAX_ATTEMPTS); the message stays unsent.
    given_up: bool,
    last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    next_attempt_at: Option<OffsetDateTime>,
}

#[derive(Serialize, ToSchema)]
pub struct OutboxState {
    /// Replies not sent yet.
    waiting: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    oldest_waiting_at: Option<OffsetDateTime>,
    /// Replies that failed at least once, most attempted first (at most 50).
    failing: Vec<FailingReply>,
}

#[derive(Serialize, ToSchema)]
pub struct MailState {
    /// Reading the mailbox; null when no mailbox is configured.
    reading: Option<Activity>,
    /// Since when reading does not work, as the activity record tells it: the first failed attempt, once
    /// there were three in a row over 15 seconds or more, also from before the core started; at once when the
    /// file of the certificate authorities (HD_MAIL_CA_FILE) cannot be read. Null while it works.
    #[serde(with = "time::serde::rfc3339::option")]
    reading_failing_since: Option<OffsetDateTime>,
    /// Sending replies; null when no server is configured, and replies wait in the outbox.
    sending: Option<Activity>,
    /// Since when sending does not work, likewise.
    #[serde(with = "time::serde::rfc3339::option")]
    sending_failing_since: Option<OffsetDateTime>,
    /// The address replies come from; null when agents cannot reply.
    from_address: Option<String>,
    outbox: OutboxState,
}

/// What reading and sending mail last did since the core started, and the outbox.
#[utoipa::path(get, path = "/api/admin/mail", tag = "admin",
    responses((status = OK, body = MailState), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn mail_state(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<MailState>, ApiError> {
    agent
        .customer_access
        .require_all("view the state of the mail and of signing in")?;
    agent.grant.require(Permission::ViewMail)?;
    let (waiting, oldest_waiting_at): (i64, Option<OffsetDateTime>) = sqlx::query_as(concat!(
        "SELECT count(*), min(m.created_at) FROM messages m
             WHERE m.direction = 'outbound' AND m.sent_at IS NULL AND m.sent_with IS NULL AND ",
        nothing_anonymised!("m")
    ))
    .fetch_one(&state.db)
    .await?;
    let failing = sqlx::query_as(concat!(
        "SELECT t.number AS ticket_number, m.to_address, m.subject, m.send_attempts AS attempts,
                m.send_attempts >= $1 AS given_up, m.last_error, m.next_attempt_at
         FROM messages m LEFT JOIN tickets t ON t.id = m.ticket_id
         WHERE m.direction = 'outbound' AND m.sent_at IS NULL AND m.send_attempts > 0 AND ",
        nothing_anonymised!("m"),
        " ORDER BY m.send_attempts DESC, m.created_at LIMIT 50",
    ))
    .bind(crate::outbound::MAX_ATTEMPTS)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(MailState {
        reading: state.mail.reading.as_ref().map(|t| t.snapshot()),
        reading_failing_since: faults::since(&state.db, Attempted::MailReading).await?,
        sending: state.mail.sending.as_ref().map(|t| t.snapshot()),
        sending_failing_since: faults::since(&state.db, Attempted::MailServer).await?,
        from_address: state.sender.as_ref().map(|s| s.address.clone()),
        outbox: OutboxState {
            waiting,
            oldest_waiting_at,
            failing,
        },
    }))
}

#[derive(Serialize, ToSchema)]
pub struct IdentityProviderState {
    /// The OpenID Connect identity provider; null when none is configured.
    openid_connect: Option<ProviderState>,
    /// Whether agents can sign in with a local password.
    local_sign_in: bool,
    /// How requesters sign in to the portal.
    portal: PortalSignInState,
}

/// How requesters sign in to the portal.
#[derive(Serialize, ToSchema)]
pub struct PortalSignInState {
    /// Whether they can with a link sent by e-mail: unless switched off with an identity provider
    /// for requesters configured.
    email_link: bool,
    /// The identity provider for requesters; null when none is configured.
    identity_provider: Option<PortalProviderState>,
}

#[derive(Serialize, ToSchema)]
pub struct PortalProviderState {
    /// What the portal's sign-in button names.
    label: String,
    issuer: String,
}

#[derive(Serialize, ToSchema)]
pub struct ProviderState {
    /// What the sign-in button names.
    label: String,
    /// Signing in through it since the core started: the issuer as the server, the last sign-in
    /// it confirmed as the last success, and the last failure in reaching it or in what it
    /// answered, without the client's secret.
    activity: Activity,
}

/// Whether an identity provider is configured and what signing in through it last did since the
/// core started, with whether local sign-in is on; and how requesters sign in to the portal. Shown
/// with the state of the mail; the settings live in the server's configuration.
#[utoipa::path(get, path = "/api/admin/identity-provider", tag = "admin",
    responses((status = OK, body = IdentityProviderState), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn identity_provider_state(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<IdentityProviderState>, ApiError> {
    agent
        .customer_access
        .require_all("view the state of the mail and of signing in")?;
    agent.grant.require(Permission::ViewMail)?;
    let openid_connect = state
        .identity_provider
        .as_ref()
        .map(|provider| ProviderState {
            label: provider.label().to_owned(),
            activity: state
                .identity_provider_activity
                .as_ref()
                .map(|activity| activity.snapshot())
                .unwrap_or_else(|| Activity {
                    server: provider.issuer().to_owned(),
                    ..Activity::default()
                }),
        });
    let portal_provider = state.portal_identity_provider.as_deref();
    let portal = PortalSignInState {
        email_link: super::portal::email_link_on(&state).await?,
        identity_provider: portal_provider.map(|provider| PortalProviderState {
            label: provider.label().to_owned(),
            issuer: provider.issuer().to_owned(),
        }),
    };
    Ok(Json(IdentityProviderState {
        openid_connect,
        local_sign_in: crate::local_sign_in::is_on(&state.db).await?,
        portal,
    }))
}

/// How many new tickets one address opens by e-mail within an hour.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct NewTicketLimit {
    /// From 1 to 1000.
    #[schema(minimum = 1, maximum = 1000)]
    limit: i32,
}

/// How many new tickets one address opens by e-mail within an hour. Past it, its messages that would open one
/// wait in the inbox instead, with `held_back`. Needs the permission to view the state of the mail.
#[utoipa::path(get, path = "/api/admin/mail/new-ticket-limit", tag = "admin",
    responses((status = OK, body = NewTicketLimit), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn new_ticket_limit(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<NewTicketLimit>, ApiError> {
    agent
        .customer_access
        .require_all("view the state of the mail and of signing in")?;
    agent.grant.require(Permission::ViewMail)?;
    let limit = new_ticket_limit::limit(&state.db).await?;
    Ok(Json(NewTicketLimit { limit }))
}

/// Changes how many new tickets one address opens by e-mail within an hour, from the next message read on, and
/// records it with the number before and after. Only an Administrator can. The same number as now changes
/// nothing, and is not recorded. The messages held back until then stay in the inbox.
#[utoipa::path(put, path = "/api/admin/mail/new-ticket-limit", tag = "admin", request_body = NewTicketLimit,
    responses((status = NO_CONTENT), (status = CONFLICT, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn set_new_ticket_limit(
    State(state): State<AppState>,
    ActingAgent { agent, actor }: ActingAgent,
    Json(NewTicketLimit { limit }): Json<NewTicketLimit>,
) -> Result<StatusCode, ApiError> {
    agent
        .customer_access
        .require_all(new_ticket_limit::CHANGE)?;
    agent
        .grant
        .require_administrator(new_ticket_limit::CHANGE)?;
    let core = state.clone();
    let set = state.to_its_end(async move {
        new_ticket_limit::set_limit(&core.db, core.recording(&actor), limit).await
    });
    set.await??;
    Ok(StatusCode::NO_CONTENT)
}

/// How the key that encrypts the secrets of agents' apps is.
#[derive(Serialize, ToSchema)]
pub struct InstallationKeyAnswer {
    state: crate::installation_key::State,
}

/// Whether the installation has the key that encrypts the secrets of agents' apps, and whether it is the
/// one used before. Shown with the state of the mail and of signing in; the key comes with the deployment and
/// is in no answer.
#[utoipa::path(get, path = "/api/admin/installation-key", tag = "admin",
    responses((status = OK, body = InstallationKeyAnswer), (status = FORBIDDEN, body = Problem),
        (status = UNAUTHORIZED, body = Problem)))]
async fn installation_key_state(
    State(state): State<AppState>,
    agent: SignedIn,
) -> Result<Json<InstallationKeyAnswer>, ApiError> {
    agent
        .customer_access
        .require_all("view the state of the mail and of signing in")?;
    agent.grant.require(Permission::ViewMail)?;
    let state = state.installation_key.state(&state.db).await?;
    Ok(Json(InstallationKeyAnswer { state }))
}
