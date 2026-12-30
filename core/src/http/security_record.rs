//! The security record in Administration, for agents whose role allows reading it and who have
//! access to all customers. Nothing in the API changes it.

use axum::{
    Json,
    extract::{Query, State},
};
use serde::Deserialize;
use utoipa::IntoParams;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{ApiError, AppState, Problem};
use crate::auth::SignedIn;
use crate::roles::Permission;
use crate::security_record::{self, SecurityRecordPage};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct SecurityRecordQuery {
    /// The `next` of the page read last, to read the 50 before it; left out for the most recent.
    before: Option<String>,
}

/// The security record: agents' sign-ins, the failed ones, the first refused by the limits on
/// failed sign-ins, and sign-outs, the most recent first, 50 at a time. Nobody changes or deletes
/// them. Needs the permission to read it (`security_record.view`) and access to all customers.
#[utoipa::path(get, path = "/api/admin/security-record", tag = "admin",
    params(SecurityRecordQuery),
    responses((status = OK, body = SecurityRecordPage), (status = BAD_REQUEST, body = Problem),
        (status = FORBIDDEN, body = Problem), (status = UNAUTHORIZED, body = Problem)))]
async fn list(
    State(state): State<AppState>,
    agent: SignedIn,
    Query(query): Query<SecurityRecordQuery>,
) -> Result<Json<SecurityRecordPage>, ApiError> {
    agent
        .customer_access
        .require_all("read the security record")?;
    agent.grant.require(Permission::ViewSecurityRecord)?;
    let before = super::page_before(query.before.as_deref(), "the security record")?;
    Ok(Json(security_record::list(&state.db, before).await?))
}
