//! What the security record tells of changes to agents, roles and customer access
//! (docs/domain-rules.md, "Security record"), made through the API and by a sign-in through the
//! identity provider, read back through the API; and that every route of the API that changes what
//! others may do leaves an entry. The commands do in `security_record_commands`.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::customer_access::agent_named;
use super::own_password::{ADA, ADAS_PASSWORD, add_ada, another_session};
use super::password_links::with_a_password_link;
use super::security_record::{
    OFFICE, all_entries, go_away_while_it_waits, identity, refuse_entries, told,
};
use super::sign_in_under_way::at_the_first_sign_in;
use super::two_step_sign_in::{asked_for_a_code, with_an_app_proved};
use super::two_step_sign_in_changes::{moving_to_another_app, with_recovery_codes_made};
use super::{Client, Logs, before_the_upgrade, role_with, with_identity_provider};
use crate::actor::Actor;
use crate::customer_access::CustomerAccess;
use crate::identities::{AuthorizedGroup, Identity, Refusal};
use crate::roles::Permission;
use crate::testing;

const ISSUER: &str = "https://login.example.com/realms/staff";

/// Signs in through the identity provider from the office, as the return from it does.
pub(super) async fn through_the_provider(
    api: &Client,
    identity: &Identity,
) -> Result<String, Refusal> {
    let by = Actor::core_on_request(OFFICE.parse().unwrap());
    let now = crate::auth::tests::now();
    crate::identities::sign_in(&api.state.db, api.state.recording(&by), identity, now)
        .await
        .unwrap()
}

/// The entries written since there were `before` of them.
pub(super) async fn since(api: &Client, before: usize) -> Vec<Value> {
    all_entries(api).await.split_off(before)
}

/// The kind of each entry, with the values before and after.
pub(super) fn changes(entries: &[Value]) -> Vec<(&str, &Value, &Value)> {
    entries
        .iter()
        .map(|entry| {
            (
                entry["kind"].as_str().unwrap(),
                &entry["before"],
                &entry["after"],
            )
        })
        .collect()
}

async fn role_called(api: &Client, name: &str) -> Uuid {
    crate::roles::id_by_name(&api.state.db, name).await.unwrap()
}

/// The routes that need no entry, with why.
const WITHOUT_ENTRY: &[(&str, &[&str])] = &[
    (
        "trying a syslog server, which changes nothing and sends no entry",
        &["POST /api/admin/security-record/syslog-server/try"],
    ),
    (
        "an agent's own choice of how the UI answers their keys",
        &["PUT /api/session/single-key-shortcuts"],
    ),
    (
        "leaving a sign-in before its last step: nobody was signed in",
        &["DELETE /api/session/under-way"],
    ),
    (
        "asking for a link to choose a new password: the entry, of a link sent and not of one asked for, comes \
         after the answer, as `password_links` tests",
        &["POST /api/session/password-link"],
    ),
    (
        "what comes before an app or recovery codes take effect: nothing asks for them yet, and a recovery code \
         given for it is used up, with its entry, when they do",
        &[
            "POST /api/session/two-step-sign-in/move",
            "POST /api/session/two-step-sign-in/recovery-codes",
            "POST /api/session/two-step-sign-in/setup",
            "POST /api/session/two-step-sign-in/setup/{id}/code",
        ],
    ),
    (
        "remote sessions, opened and ended: they have a record of their own, with who and when",
        &[
            "POST /api/addon/remote-sessions/end",
            "POST /api/assets/{id}/remote-sessions",
        ],
    ),
    (
        "the work an add-on does with its token, within the scopes that the entry of its \
         registration says",
        &[
            "PUT /api/addon/conflicts",
            "PUT /api/addon/names",
            "POST /api/addon/proposals",
        ],
    ),
    (
        "a requester's own choice of the portal's language, which the page of a requester does not show",
        &["PUT /api/portal/language"],
    ),
    (
        "what requesters do in the portal: they are no agents, whose record this is",
        &[
            "DELETE /api/portal/session",
            "POST /api/portal/sign-in-link",
        ],
    ),
    (
        "the work on tickets, which has entries once the help desk has it recorded, as \
         `ticket_work_in_the_record` tests, and none until then",
        &[
            "POST /api/addon/tickets",
            "POST /api/addon/tickets/{number}/notes",
            "POST /api/addon/tickets/{number}/resolve",
            "POST /api/inbox/{id}/attach",
            "POST /api/portal/tickets",
            "POST /api/portal/tickets/{number}/messages",
            "PUT /api/tickets/{number}/assignee",
            "POST /api/tickets/{number}/notes",
            "PUT /api/tickets/{number}/priority",
            "POST /api/tickets/{number}/replies",
            "POST /api/tickets/{number}/resolve-children",
            "PUT /api/tickets/{number}/state",
            "PUT /api/tickets/{number}/topic",
        ],
    ),
    (
        "what else is done on tickets, the inbox and proposals, which is none of the acts that the \
         recording of the work on tickets is said to show",
        &[
            "POST /api/inbox/{id}/discard",
            "POST /api/inbox/from-address/discard",
            "POST /api/proposals/{id}/discard",
            "POST /api/tickets/{number}/announcements",
            "DELETE /api/tickets/{number}/assets/{asset}",
            "PUT /api/tickets/{number}/assets/{asset}",
            "PUT /api/tickets/{number}/draft",
            "DELETE /api/tickets/{number}/parent",
            "PUT /api/tickets/{number}/parent",
            "DELETE /api/tickets/{number}/services/{service}",
            "PUT /api/tickets/{number}/services/{service}",
        ],
    ),
    (
        "looking at what an import would do, which changes nothing",
        &["POST /api/imports/preview"],
    ),
    (
        "counting how past deadlines would have gone under other times, which are not saved",
        &["POST /api/slas/{id}/what-if"],
    ),
    (
        "setting out for an identity provider",
        &[
            "GET /api/portal/identity-provider",
            "GET /api/session/identity-provider",
        ],
    ),
    (
        "reading, which changes nothing",
        &[
            "GET /api/addon/customers",
            "GET /api/addon/customers/{id}/assets",
            "GET /api/addon/customers/{id}/services",
            "GET /api/addon/external-references/offboarded",
            "GET /api/addon/tickets",
            "GET /api/addon/tickets/by-reference",
            "GET /api/addon/tickets/opened",
            "GET /api/addon/tickets/{number}",
            "GET /api/addon/topics",
            "GET /api/addon/whoami",
            "GET /api/admin/addons",
            "GET /api/admin/addons/live-details-order",
            "GET /api/admin/agents",
            "GET /api/admin/agents/default-customer-access",
            "GET /api/admin/identity-provider",
            "GET /api/admin/installation-key",
            "GET /api/admin/mail",
            "GET /api/admin/mail/new-ticket-limit",
            "GET /api/admin/permissions",
            "GET /api/admin/personal-data/discarded-messages/{days}",
            "GET /api/admin/personal-data/retention",
            "GET /api/admin/personal-data/retention/{months}",
            "GET /api/admin/personal-data/upgrade-step",
            "GET /api/admin/remote-sessions",
            "GET /api/admin/roles",
            "GET /api/admin/security-record",
            "GET /api/admin/security-record/choices",
            "GET /api/admin/security-record/retention",
            "GET /api/admin/security-record/retention/{months}",
            "GET /api/admin/security-record/syslog-server",
            "GET /api/agents",
            "GET /api/asset-kinds",
            "GET /api/assets",
            "GET /api/assets/problem-count",
            "GET /api/assets/{id}",
            "GET /api/assets/{id}/live-details",
            "GET /api/assets/{id}/remote-sessions",
            "GET /api/customers",
            "GET /api/customers/all",
            "GET /api/customers/{id}",
            "GET /api/customers/{id}/asset-link-proposals",
            "GET /api/customers/{id}/assets",
            "GET /api/customers/{id}/assets/live-details",
            "GET /api/customers/{id}/services",
            "GET /api/external-references/names",
            "GET /api/external-references/systems",
            "GET /api/figures-per-agent",
            "GET /api/figures-per-agent/record",
            "GET /api/health",
            "GET /api/inbox",
            "GET /api/inbox-time-limit",
            "GET /api/inbox/count",
            "GET /api/inbox/from-address",
            "GET /api/inbox/{id}",
            "GET /api/portal/assets",
            "GET /api/portal/session",
            "GET /api/portal/session/options",
            "GET /api/portal/session/time-left",
            "GET /api/portal/tickets",
            "GET /api/portal/tickets/{number}",
            "GET /api/portal/topics",
            "GET /api/requesters",
            "GET /api/requesters/{id}",
            "GET /api/requesters/{id}/anonymising-preview",
            "GET /api/customers/{id}/anonymising-preview",
            "GET /api/requesters/{id}/move-preview",
            "GET /api/services",
            "GET /api/services/{id}",
            "GET /api/session",
            "GET /api/session/options",
            "GET /api/session/time-left",
            "GET /api/session/two-step-sign-in",
            "GET /api/sla-settings",
            "GET /api/slas",
            "GET /api/statistics/agents",
            "GET /api/statistics/customers",
            "GET /api/statistics/overview",
            "GET /api/statistics/sla",
            "GET /api/statistics/team",
            "GET /api/statistics/times",
            "GET /api/ticket-work-recording",
            "GET /api/tickets",
            "GET /api/tickets/at-risk-count",
            "GET /api/tickets/my-open-count",
            "GET /api/tickets/{number}",
            "GET /api/tickets/{number}/assets/live-details",
            "GET /api/tickets/{number}/assignable-agents",
            "GET /api/tickets/{number}/draft",
            "GET /api/tickets/{number}/history",
            "GET /api/topics",
        ],
    ),
];

/// The routes that leave entries at another time, only at times, or only to who comes from elsewhere, with
/// the tests that look at their entries.
const TESTED_APART: &[(&str, &[&str])] = &[
    (
        "`a_first_sign_in_through_the_identity_provider_is_recorded_whole` and, through the route itself, \
         `a_first_sign_in_in_the_keycloak_group_makes_an_agent`",
        &["GET /api/session/identity-provider/callback"],
    ),
    (
        "a run of the add-on at a time: \
         `what_an_add_on_changes_of_its_assets_is_one_entry_a_run`",
        &[
            "POST /api/addon/assets",
            "PUT /api/addon/assets/{id}",
            "POST /api/addon/assets/{id}/retire",
            "POST /api/addon/assets/{id}/unlink",
        ],
    ),
    (
        "work on tickets, which leaves the entry of the requester it makes, names or moves: \
         `a_ticket_that_makes_or_moves_a_requester_leaves_the_entry_of_that`",
        &[
            "POST /api/inbox/{id}/ticket",
            "POST /api/proposals/{id}/accept",
            "POST /api/tickets",
            "PUT /api/tickets/{number}/customer",
        ],
    ),
    (
        "requesters are no agents, whose sign-ins the record tells of; the requester that a first one \
         makes has an entry: `a_requester_made_by_the_portal_is_made_by_the_core`",
        &[
            "GET /api/portal/identity-provider/callback",
            "POST /api/portal/session",
        ],
    ),
];

/// A request to a route that leaves entries.
pub(super) struct Change<'a> {
    /// As the specification has it.
    pub(super) route: &'static str,
    uri: String,
    body: Option<Value>,
    /// Who asks, when it is not the Administrator: a session, and whose it is.
    by: Option<(&'a Client, Uuid)>,
    /// The add-on that asks with its token, when no agent does.
    addon: Option<&'a Client>,
    /// The kinds of the entries it leaves.
    pub(super) leaves: &'static [&'static str],
    /// Whether asking for the same again is answered, and changes nothing.
    repeats: bool,
}

impl Change<'_> {
    /// Asks for it, as `administrator` unless someone else does.
    pub(super) async fn ask(&self, administrator: &Client) -> (StatusCode, Value) {
        let agent = self.by.map_or(administrator, |(session, _)| session);
        let client = self.addon.unwrap_or(agent);
        let (method, _) = self.route.split_once(' ').unwrap();
        client.call(method, &self.uri, self.body.clone()).await
    }
}

/// One that the Administrator asks for, and may ask for again.
pub(super) fn change<'a>(
    route: &'static str,
    uri: String,
    body: Option<Value>,
    leaves: &'static [&'static str],
) -> Change<'a> {
    Change {
        route,
        uri,
        body,
        by: None,
        addon: None,
        leaves,
        repeats: true,
    }
}

/// `change`, which is refused when it is asked for again, or done again.
pub(super) fn once(change: Change<'_>) -> Change<'_> {
    Change {
        repeats: false,
        ..change
    }
}

/// What agents, roles, customer access, add-ons, the settings of the installation, the notes on tickets,
/// customers, requesters, sites, assets and services are in the database, passwords, sessions and tokens
/// included, which the API does not show; but for when an add-on's token was last used, which every call
/// with it may write.
pub(super) async fn access(db: &PgPool) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object(
             'agents', (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM agents a),
             'identities', (SELECT jsonb_agg(to_jsonb(i) ORDER BY i.agent_id) FROM agent_identities i),
             'customers', (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.agent_id, c.customer_id)
                           FROM agent_customers c),
             'sessions', (SELECT count(*) FROM agent_sessions),
             'sign_in_methods', (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.id)
                                 FROM agent_sign_in_methods m),
             'recovery_codes', (SELECT count(*) FROM agent_recovery_codes),
             'roles', (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM roles r),
             'addons', (SELECT jsonb_agg(to_jsonb(d) - 'token_last_used_at' ORDER BY d.id)
                        FROM addons d),
             'settings', (SELECT to_jsonb(s) FROM installation_settings s),
             'figures_per_agent', (SELECT count(*) FROM figures_per_agent_switches),
             'slas', (SELECT jsonb_agg(to_jsonb(l) ORDER BY l.id) FROM slas l),
             'sla_versions', (SELECT count(*) FROM sla_versions),
             'topics', (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.id) FROM topics t),
             'asset_kinds', (SELECT jsonb_agg(to_jsonb(k) ORDER BY k.id) FROM asset_kinds k),
             'syslog_server', (SELECT to_jsonb(y) FROM syslog_server y),
             'notes', (SELECT jsonb_agg(to_jsonb(n) ORDER BY n.id) FROM notes n))
         || jsonb_build_object(
             'served', (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.id) FROM customers c),
             'domains', (SELECT jsonb_agg(to_jsonb(d) ORDER BY d.domain) FROM customer_domains d),
             'requesters', (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM requesters r),
             'addresses', (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.address)
                           FROM requester_addresses a),
             'key_requesters', (SELECT jsonb_agg(to_jsonb(k) ORDER BY k.requester_id)
                                FROM key_requesters k),
             'merges', (SELECT count(*) FROM requester_merges),
             'sites', (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.id) FROM sites s),
             'assets', (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM assets a),
             'linked_addons', (SELECT count(*) FROM asset_linked_addons),
             'link_proposals', (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.id)
                                FROM asset_link_proposals p),
             'services', (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.id) FROM services s),
             'service_customers', (SELECT count(*) FROM customer_services),
             'service_assets', (SELECT count(*) FROM service_assets),
             'references', (SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id)
                            FROM external_references e))",
    )
    .fetch_one(db)
    .await
    .unwrap()
}

/// Every route of the API leaves the entries of what it changed, or exported, and none when it is asked
/// for what is so already; when the entry cannot be written, nothing changes. The routes are all those
/// of the specification, whatever their method, and clippy refuses one that is not in it
/// (core/clippy.toml): one added later fails here until it is among those walked, or among those that need
/// no entry ([`WITHOUT_ENTRY`]) with why.
#[sqlx::test]
async fn every_route_leaves_an_entry_or_is_listed_as_needing_none(db: PgPool) {
    let api = Client::new(&db)
        .await
        .in_state(with_identity_provider(&db, ISSUER));
    let ada = add_ada(&db).await;
    let session = another_session(&api, ADA, ADAS_PASSWORD).await;
    through_the_provider(&api, &identity("sub-ada", ADA, true))
        .await
        .unwrap();
    let (lena, first_sign_in) = at_the_first_sign_in(&api, "lena@northgate.test").await;
    let (cleo, proved, confirmation, _) = with_an_app_proved(&api, "cleo@northgate.test").await;
    let (dora, asked, recovery_code) = asked_for_a_code(&api, "dora@northgate.test").await;
    let moving = moving_to_another_app(&api, "elsa@northgate.test").await;
    let making = with_recovery_codes_made(&api, "finn@northgate.test").await;
    let (mara, link) = with_a_password_link(&api.state, "mara@northgate.test").await;
    let nobody = Client::anonymous(api.state.clone());
    // Linked, she is not edited by hand.
    let bo = agent_named(&db, "bo@northgate.test", "Bo").await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    let front_desk = role_with(&db, "Front desk", &[Permission::Reply]).await;
    let unused = role_with(&db, "Unused", &[]).await;
    testing::addon(&db, "watchtower").await;
    let lookout = testing::addon(&db, "lookout").await;
    let lookout = Client::new_with_token(&db, &lookout.token, api.agent);
    let content = json!({"coverage": [{"day": "monday", "opens": "08:30", "closes": "18:00"}],
        "national_holidays_closed": true});
    let made = async |uri: &str, body: Value| {
        let made = api.does("POST", uri, body, StatusCode::CREATED).await;
        made["id"].as_str().unwrap().to_owned()
    };
    made("/api/slas", json!({"name": "Standard", "content": content})).await;
    let premium = made("/api/slas", json!({"name": "Premium", "content": content})).await;
    let old = made("/api/slas", json!({"name": "Old", "content": content})).await;
    let sla = |id: &str, what: &str| format!("/api/slas/{id}/{what}");
    let names = |name: &str| json!({"names": {"en": name, "it": name}});
    let mail = made("/api/topics", names("Mail")).await;
    let account = made("/api/topics", names("Account")).await;
    let topic = |what: &str| format!("/api/topics/{mail}/{what}");
    let departed = testing::requester(&db, brightfield, "iris@brightfield.test").await;
    let departed = format!("/api/requesters/{departed}");
    let (status, _) = api.call("POST", &format!("{departed}/depart"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let seen = api.get(&format!("{departed}/anonymising-preview")).await;
    let laptop = json!({"name": "Laptop", "moves_with_holder": true});
    let laptop = made("/api/asset-kinds", laptop).await;
    let ticket = json!({"customer_id": brightfield, "title": "Printer jams"});
    let ticket = api
        .does("POST", "/api/tickets", ticket, StatusCode::CREATED)
        .await["number"]
        .clone();
    let ticket = |what: &str| format!("/api/tickets/{ticket}/{what}");
    let note = json!({"body": "The pin is 1234."});
    api.does("POST", &ticket("notes"), note, StatusCode::CREATED)
        .await;
    let note = api.get(ticket("").trim_end_matches('/')).await["timeline"][0]["id"].clone();
    let leaving = another_session(&api, ADA, ADAS_PASSWORD).await;
    let of = |agent: Uuid, what: &str| format!("/api/admin/agents/{agent}{what}");
    let march = "from=2026-03-01&to=2026-03-31";
    // As after an upgrade, with the guided step to do.
    sqlx::query("UPDATE personal_data_retention SET upgrade_step_due = true")
        .execute(&db)
        .await
        .unwrap();
    let mut walked = vec![
        once(Change {
            by: Some((&session, ada)),
            ..change(
                "POST /api/session",
                "/api/session".to_owned(),
                Some(json!({"email": ADA, "password": ADAS_PASSWORD})),
                &["agent.signed_in"],
            )
        }),
        once(Change {
            by: Some((&leaving, ada)),
            ..change(
                "DELETE /api/session",
                "/api/session".to_owned(),
                None,
                &["agent.signed_out"],
            )
        }),
        once(change(
            "POST /api/admin/agents",
            "/api/admin/agents".to_owned(),
            Some(json!({"email": "cy@northgate.test", "name": "Cy"})),
            &["agent.added"],
        )),
        change(
            "PUT /api/admin/agents/default-customer-access",
            "/api/admin/agents/default-customer-access".to_owned(),
            Some(json!({"kind": "none"})),
            &["new_agents.customer_access_changed"],
        ),
        change(
            "PUT /api/admin/agents/{id}",
            of(bo, ""),
            Some(json!({"email": "bo.lund@northgate.test", "name": "Bo Lund"})),
            &["agent.edited"],
        ),
        change(
            "PUT /api/admin/agents/{id}/role",
            of(bo, "/role"),
            Some(json!({"role_id": front_desk})),
            &["agent.role_changed"],
        ),
        change(
            "PUT /api/admin/agents/{id}/customer-access",
            of(bo, "/customer-access"),
            Some(json!({"kind": "list", "customer_ids": [brightfield]})),
            &["agent.customer_access_changed"],
        ),
        change(
            "POST /api/admin/agents/{id}/deactivate",
            of(bo, "/deactivate"),
            None,
            &["agent.deactivated"],
        ),
        change(
            "POST /api/admin/agents/{id}/reactivate",
            of(bo, "/reactivate"),
            None,
            &["agent.reactivated"],
        ),
        once(Change {
            by: Some((&session, ada)),
            ..change(
                "PUT /api/session/password",
                "/api/session/password".to_owned(),
                Some(json!({
                    "current_password": ADAS_PASSWORD,
                    "new_password": "a long new password",
                })),
                &["agent.password_changed"],
            )
        }),
        once(Change {
            by: Some((&first_sign_in, lena)),
            ..change(
                "PUT /api/session/under-way/password",
                "/api/session/under-way/password".to_owned(),
                Some(json!({"new_password": "a green ladder over the river"})),
                &["agent.password_changed", "agent.signed_in"],
            )
        }),
        once(Change {
            by: Some((&proved, cleo)),
            ..change(
                "POST /api/session/two-step-sign-in/setup/{id}/confirmation",
                confirmation,
                None,
                &["agent.two_step_set_up"],
            )
        }),
        once(Change {
            by: Some((&asked, dora)),
            ..change(
                "POST /api/session/under-way/code",
                "/api/session/under-way/code".to_owned(),
                Some(json!({"code": recovery_code})),
                &["agent.recovery_code_used", "agent.signed_in"],
            )
        }),
        once(Change {
            by: Some((&moving.session, moving.agent)),
            ..change(
                "POST /api/session/two-step-sign-in/move/{id}/code",
                moving.uri.clone(),
                Some(json!({"code": moving.code})),
                &["agent.recovery_code_used", "agent.two_step_app_changed"],
            )
        }),
        once(Change {
            by: Some((&making.session, making.agent)),
            ..change(
                "POST /api/session/two-step-sign-in/recovery-codes/{id}/confirmation",
                making.uri.clone(),
                None,
                &["agent.recovery_code_used", "agent.recovery_codes_made"],
            )
        }),
        once(Change {
            by: Some((&making.session, making.agent)),
            ..change(
                "POST /api/session/two-step-sign-in/removal",
                "/api/session/two-step-sign-in/removal".to_owned(),
                Some(json!({"code": making.code})),
                &["agent.recovery_code_used", "agent.two_step_removed"],
            )
        }),
        once(change(
            "DELETE /api/admin/agents/{id}/two-step-sign-in",
            of(moving.agent, "/two-step-sign-in"),
            None,
            &["agent.two_step_reset"],
        )),
        once(Change {
            by: Some((&nobody, mara)),
            ..change(
                "PUT /api/session/password-link/password",
                "/api/session/password-link/password".to_owned(),
                Some(json!({"token": link, "new_password": "a green ladder over the river"})),
                &["agent.password_chosen_with_link"],
            )
        }),
        once(change(
            "POST /api/admin/agents/{id}/password",
            of(ada, "/password"),
            None,
            &["agent.password_reset"],
        )),
        once(change(
            "DELETE /api/admin/agents/{id}/identity",
            of(ada, "/identity"),
            None,
            &["agent.identity_unlinked"],
        )),
        // Ada's identity is linked again before this one.
        once(change(
            "DELETE /api/admin/agents/{id}/password",
            of(ada, "/password"),
            None,
            &["agent.password_removed"],
        )),
        once(change(
            "POST /api/admin/roles",
            "/api/admin/roles".to_owned(),
            Some(json!({"name": "Sorters", "permissions": ["inbox.triage"]})),
            &["role.created"],
        )),
        change(
            "PUT /api/admin/roles/{id}",
            format!("/api/admin/roles/{front_desk}"),
            Some(json!({"name": "Reception", "permissions": ["tickets.open"]})),
            &["role.renamed", "role.permissions_changed"],
        ),
        change(
            "POST /api/admin/roles/{id}/default",
            format!("/api/admin/roles/{front_desk}/default"),
            None,
            &["role.made_default"],
        ),
        once(change(
            "DELETE /api/admin/roles/{id}",
            format!("/api/admin/roles/{unused}"),
            None,
            &["role.removed"],
        )),
        change(
            "PUT /api/admin/addons/{name}/enabled",
            "/api/admin/addons/watchtower/enabled".to_owned(),
            Some(json!({"enabled": false})),
            &["addon.switched_off"],
        ),
        change(
            "PUT /api/admin/addons/{name}/url",
            "/api/admin/addons/watchtower/url".to_owned(),
            Some(json!({"url": "https://watchtower.example.com"})),
            &["addon.url_changed"],
        ),
        change(
            "PUT /api/figures-per-agent",
            "/api/figures-per-agent".to_owned(),
            Some(json!({"on": true, "acknowledged": true})),
            &["figures_per_agent.turned_on"],
        ),
        change(
            "PUT /api/ticket-work-recording",
            "/api/ticket-work-recording".to_owned(),
            Some(json!({"on": true, "acknowledged": true})),
            &["ticket_work_recording.turned_on"],
        ),
        once(change(
            "POST /api/admin/personal-data/upgrade-step",
            "/api/admin/personal-data/upgrade-step".to_owned(),
            Some(
                json!({"confirmed": {"tickets": 0, "requesters": 0, "messages": 0, "originals": 0}}),
            ),
            &["personal_data.upgrade_step_confirmed"],
        )),
        change(
            "PUT /api/admin/personal-data/discarded-messages",
            "/api/admin/personal-data/discarded-messages".to_owned(),
            Some(json!({"on": false, "days": 90})),
            &["personal_data.retention_changed"],
        ),
        change(
            "PUT /api/admin/personal-data/retention",
            "/api/admin/personal-data/retention".to_owned(),
            Some(json!({"on": false, "months": 24})),
            &["personal_data.retention_changed"],
        ),
        change(
            "PUT /api/admin/security-record/retention",
            "/api/admin/security-record/retention".to_owned(),
            Some(json!({"months": 24})),
            &["security_record.retention_changed"],
        ),
        change(
            "PUT /api/admin/security-record/syslog-server",
            "/api/admin/security-record/syslog-server".to_owned(),
            Some(json!({"host": "logs.example.com"})),
            &["syslog_server.set_up"],
        ),
        once(change(
            "DELETE /api/admin/security-record/syslog-server",
            "/api/admin/security-record/syslog-server".to_owned(),
            None,
            &["syslog_server.removed"],
        )),
        // While the default SLA has hours to count it in.
        change(
            "PUT /api/inbox-time-limit",
            "/api/inbox-time-limit".to_owned(),
            Some(json!({"limit": {"amount": 4, "unit": "hours"}})),
            &["inbox_time_limit.changed"],
        ),
        change(
            "PUT /api/admin/mail/new-ticket-limit",
            "/api/admin/mail/new-ticket-limit".to_owned(),
            Some(json!({"limit": 50})),
            &["new_ticket_limit.changed"],
        ),
        once(change(
            "POST /api/slas",
            "/api/slas".to_owned(),
            Some(json!({"name": "Night", "content": content})),
            &["sla.created"],
        )),
        change(
            "PUT /api/slas/{id}/name",
            sla(&premium, "name"),
            Some(json!({"name": "Gold"})),
            &["sla.renamed"],
        ),
        change(
            "POST /api/slas/{id}/versions",
            sla(&premium, "versions"),
            Some(json!({"coverage": [], "national_holidays_closed": false})),
            &["sla.edited"],
        ),
        change(
            "POST /api/slas/{id}/default",
            sla(&premium, "default"),
            None,
            &["sla.made_default"],
        ),
        once(change(
            "POST /api/slas/{id}/retire",
            sla(&old, "retire"),
            None,
            &["sla.retired"],
        )),
        change(
            "PUT /api/sla-settings",
            "/api/sla-settings".to_owned(),
            Some(json!({"country": "IT", "time_zone": "Europe/Rome",
                "deadlines_to_respect_percent": 95, "at_risk_below_percent": 25})),
            &["sla_settings.changed"],
        ),
        once(change(
            "POST /api/topics",
            "/api/topics".to_owned(),
            Some(names("Printing")),
            &["topic.created"],
        )),
        change(
            "PUT /api/topics/{id}/names",
            topic("names"),
            Some(names("E-mail")),
            &["topic.renamed"],
        ),
        change(
            "PUT /api/topics/{id}/parent",
            topic("parent"),
            Some(json!({"parent_id": account})),
            &["topic.moved"],
        ),
        change(
            "PUT /api/topics/{id}/seen-by-requesters",
            topic("seen-by-requesters"),
            Some(json!({"seen_by_requesters": false})),
            &["topic.visibility_changed"],
        ),
        once(change(
            "POST /api/topics/{id}/retire",
            topic("retire"),
            None,
            &["topic.retired"],
        )),
        once(change(
            "POST /api/topics/{id}/bring-back",
            topic("bring-back"),
            None,
            &["topic.brought_back"],
        )),
        once(change(
            "POST /api/asset-kinds",
            "/api/asset-kinds".to_owned(),
            Some(json!({"name": "Projector", "moves_with_holder": false})),
            &["asset_kind.created"],
        )),
        change(
            "PUT /api/asset-kinds/{id}",
            format!("/api/asset-kinds/{laptop}"),
            Some(json!({"name": "Laptop", "moves_with_holder": true, "icon": "laptop"})),
            &["asset_kind.edited"],
        ),
        change(
            "PUT /api/admin/addons/live-details-order",
            "/api/admin/addons/live-details-order".to_owned(),
            Some(json!({"addons": ["lookout", "watchtower", "scanner"]})),
            &["live_details_order.changed"],
        ),
        Change {
            addon: Some(&lookout),
            ..change(
                "PUT /api/addon/display-name",
                "/api/addon/display-name".to_owned(),
                Some(json!({"display_name": "LookOut"})),
                &["addon.display_name_changed"],
            )
        },
        once(change(
            "POST /api/tickets/{number}/removed-passages",
            ticket("removed-passages"),
            Some(json!({"note_id": note, "start": 11, "passage": "1234"})),
            &["ticket.passage_removed"],
        )),
        once(change(
            "GET /api/requesters/{id}/export",
            format!("{departed}/export"),
            None,
            &["requester.exported"],
        )),
        once(change(
            "POST /api/requesters/{id}/anonymise",
            format!("{departed}/anonymise"),
            Some(json!({"name": seen["name"], "concerns": seen["concerns"]})),
            &["requester.anonymised"],
        )),
        once(change(
            "GET /api/admin/security-record/export",
            "/api/admin/security-record/export".to_owned(),
            None,
            &["security_record.exported"],
        )),
        once(change(
            "GET /api/statistics/export",
            format!("/api/statistics/export?{march}"),
            None,
            &["statistics.exported"],
        )),
        once(change(
            "POST /api/statistics/export/pdf",
            format!("/api/statistics/export/pdf?{march}"),
            None,
            &["statistics.exported"],
        )),
    ];
    walked.extend(super::security_record_customers::walked(&api).await);

    let spec = serde_json::to_value(crate::http::openapi()).unwrap();
    let mut routes: Vec<String> = Vec::new();
    for (path, operations) in spec["paths"].as_object().unwrap() {
        for method in operations.as_object().unwrap().keys() {
            routes.push(format!("{} {path}", method.to_uppercase()));
        }
    }
    let mut known: Vec<&str> = walked.iter().map(|change| change.route).collect();
    known.extend(WITHOUT_ENTRY.iter().flat_map(|(_, routes)| *routes));
    known.extend(TESTED_APART.iter().flat_map(|(_, routes)| *routes));
    known.sort();
    routes.sort();
    assert_eq!(
        routes, known,
        "a route that changes what others may do, or lets data out, is to leave an entry and be walked \
         here; any other is to be named in WITHOUT_ENTRY with why"
    );

    for change in walked {
        let route = change.route;
        if route == "DELETE /api/admin/agents/{id}/password" {
            through_the_provider(&api, &identity("sub-ada", ADA, true))
                .await
                .unwrap();
        }
        let by = change.by.map_or(api.agent, |(_, agent)| agent);
        let before = access(&db).await;
        refuse_entries(&db, true).await;
        let (status, _) = change.ask(&api).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{route}");
        refuse_entries(&db, false).await;
        assert_eq!(
            access(&db).await,
            before,
            "{route}: changed without its entry"
        );

        let written = all_entries(&api).await.len();
        let (status, answer) = change.ask(&api).await;
        assert!(status.is_success(), "{route}: {status} {answer}");
        let entries = since(&api, written).await;
        let kinds: Vec<&str> = entries
            .iter()
            .map(|entry| entry["kind"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, change.leaves, "{route}");
        for entry in &entries {
            let (whom, agent) = match change.addon {
                Some(_) => ("addon", None),
                None => ("agent", Some(by)),
            };
            assert_eq!(entry["by_whom"], whom, "{route}");
            assert_eq!(entry["by_agent_id"], json!(agent));
            assert_eq!(entry["address"], "192.0.2.1", "{route}");
        }
        if change.repeats {
            let (status, answer) = change.ask(&api).await;
            assert!(status.is_success(), "{route}: {status} {answer}");
            assert_eq!(
                since(&api, written + entries.len()).await,
                [] as [Value; 0],
                "{route}: nothing changed"
            );
        }
    }
}

/// An agent added, edited, given another role, and one deactivated and reactivated, by whom and with
/// what they were; what is refused leaves no entry.
#[sqlx::test]
async fn changes_to_an_agent_say_what_they_were_before_and_after(db: PgPool) {
    let api = Client::new(&db).await;
    let agent = role_called(&api, "Agent").await;
    let bo = json!({"email": " Bo@Northgate.test ", "name": " Bo "});
    let added = api
        .does("POST", "/api/admin/agents", bo, StatusCode::OK)
        .await;
    let bo = added["id"].as_str().unwrap().to_owned();
    let uri = |what: &str| format!("/api/admin/agents/{bo}{what}");
    let no_content = StatusCode::NO_CONTENT;
    let name = json!({"email": "bo@northgate.test", "name": "Bo Lund"});
    api.does("PUT", &uri(""), name, no_content).await;
    let both = json!({"email": "lund@northgate.test", "name": "Bo"});
    api.does("PUT", &uri(""), both, no_content).await;
    let taken = json!({"email": "marco@northgate.test", "name": "Bo"});
    api.does("PUT", &uri(""), taken, StatusCode::CONFLICT).await;
    let supervisor = role_called(&api, "Supervisor").await;
    let role = json!({"role_id": supervisor});
    api.does("PUT", &uri("/role"), role, no_content).await;
    let nowhere = json!({"role_id": Uuid::nil()});
    api.does("PUT", &uri("/role"), nowhere, StatusCode::NOT_FOUND)
        .await;
    let (status, _) = api.call("POST", &uri("/deactivate"), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = api.call("POST", &uri("/reactivate"), None).await;
    assert_eq!(status, no_content);
    // The last Administrator stays, and so does their role.
    let me = format!("/api/admin/agents/{}/deactivate", api.agent);
    assert_eq!(api.call("POST", &me, None).await.0, StatusCode::CONFLICT);
    let me = format!("/api/admin/agents/{}/role", api.agent);
    let role = json!({"role_id": agent});
    api.does("PUT", &me, role, StatusCode::CONFLICT).await;

    let entries = all_entries(&api).await;
    assert_eq!(
        entries[0],
        json!({
            "id": entries[0]["id"],
            "kind": "agent.added",
            "category": "security",
            "severity": "notice",
            "at": entries[0]["at"],
            "by_whom": "agent",
            "by_agent_id": api.agent,
            "by_name": "marco",
            "address": "192.0.2.1",
            "concerns": "agent",
            "concerns_id": bo,
            "concerns_name": "Bo",
            "sign_in_method": null,
            "refused_for": null,
            "known_browser": null,
            "before": null,
            "after": {
                "email": "bo@northgate.test",
                "role_id": agent,
                "role_name": "Agent",
                "customer_access": {"kind": "all"},
                "has_local_password": true,
            },
            "customers": [],
            "mentioned": [],
        })
    );
    assert_eq!(
        changes(&entries[1..]),
        [
            (
                "agent.edited",
                &json!({"name": "Bo"}),
                &json!({"name": "Bo Lund"})
            ),
            (
                "agent.edited",
                &json!({"name": "Bo Lund", "email": "bo@northgate.test"}),
                &json!({"name": "Bo", "email": "lund@northgate.test"})
            ),
            (
                "agent.role_changed",
                &json!({"role_id": agent, "role_name": "Agent"}),
                &json!({"role_id": supervisor, "role_name": "Supervisor"})
            ),
            (
                "agent.deactivated",
                &json!({"deactivated": false}),
                &json!({"deactivated": true})
            ),
            (
                "agent.reactivated",
                &json!({"deactivated": true}),
                &json!({"deactivated": false})
            ),
        ]
    );
    // Who is renamed is named as before the change.
    assert_eq!(entries[2]["concerns_name"], "Bo Lund");
}

/// Who edits themselves is there by the name they had, both as who did it and as whom it concerns.
#[sqlx::test]
async fn an_agent_who_edits_themselves_is_named_as_before(db: PgPool) {
    let api = Client::new(&db).await;
    let me = format!("/api/admin/agents/{}", api.agent);
    let details = json!({"email": "marco@northgate.test", "name": "Marco Lenti"});
    api.does("PUT", &me, details, StatusCode::NO_CONTENT).await;
    assert_eq!(
        told(&all_entries(&api).await),
        [("agent.edited", "marco", "marco")]
    );
}

/// A password changed, reset or removed says so, with whether the agent had one, and neither a
/// password nor a hash is in the entries or in the core's log.
#[sqlx::test]
async fn a_password_change_says_that_it_happened_and_holds_no_password(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db)
        .await
        .in_state(with_identity_provider(&db, ISSUER));
    let ada = add_ada(&db).await;
    through_the_provider(&api, &identity("sub-ada", ADA, true))
        .await
        .unwrap();
    let session = another_session(&api, ADA, ADAS_PASSWORD).await;
    let written = all_entries(&api).await.len();
    let change = |current: &str, new: &str| {
        let body = json!({"current_password": current, "new_password": new});
        session.call("PUT", "/api/session/password", Some(body))
    };
    let new = "a long new password";
    assert_eq!(change(ADAS_PASSWORD, "short").await.0, StatusCode::CONFLICT);
    assert_eq!(change(ADAS_PASSWORD, new).await.0, StatusCode::NO_CONTENT);
    let password = format!("/api/admin/agents/{ada}/password");
    let (status, reset) = api.call("POST", &password, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = api.call("DELETE", &password, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // None to remove any more.
    let (status, _) = api.call("DELETE", &password, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, first) = api.call("POST", &password, None).await;
    assert_eq!(status, StatusCode::OK);

    let entries = since(&api, written).await;
    let had = |has: bool| json!({"has_local_password": has});
    assert_eq!(
        changes(&entries),
        [
            ("agent.password_changed", &had(true), &had(true)),
            ("agent.password_reset", &had(true), &had(true)),
            ("agent.password_removed", &had(true), &had(false)),
            ("agent.password_reset", &had(false), &had(true)),
        ]
    );
    let record = json!(all_entries(&api).await).to_string();
    let log = logs.text();
    for secret in [
        ADAS_PASSWORD,
        new,
        "short",
        reset["password"].as_str().unwrap(),
        first["password"].as_str().unwrap(),
        "argon2",
        "sub-ada",
    ] {
        assert!(!record.contains(secret), "{secret}");
        assert!(!log.contains(secret), "{secret}: {log}");
    }
}

/// A role created, renamed, given other permissions, made the default and removed. The new name and
/// the new permissions asked for at once have an entry each.
#[sqlx::test]
async fn changes_to_a_role_say_what_it_was_before_and_after(db: PgPool) {
    let api = Client::new(&db).await;
    let agent = role_called(&api, "Agent").await;
    let role = |name: &str, permissions: Value| json!({"name": name, "permissions": permissions});
    // Kept in the product's order, whatever the order asked for.
    let desk = role("Front desk", json!(["inbox.triage", "tickets.reply"]));
    let created = api
        .does("POST", "/api/admin/roles", desk, StatusCode::OK)
        .await;
    let id = created["id"].as_str().unwrap().to_owned();
    let uri = format!("/api/admin/roles/{id}");
    let ok = StatusCode::NO_CONTENT;
    let same = role(" Front desk ", json!(["tickets.reply", "inbox.triage"]));
    api.does("PUT", &uri, same, ok).await;
    let both = role("Reception", json!(["tickets.reply", "tickets.open"]));
    api.does("PUT", &uri, both, ok).await;
    let taken = role("agent", json!([]));
    api.does("PUT", &uri, taken, StatusCode::CONFLICT).await;
    let default = |id: &str| format!("/api/admin/roles/{id}/default");
    let (status, _) = api.call("POST", &default(&id), None).await;
    assert_eq!(status, ok);
    let (status, _) = api.call("DELETE", &uri, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "it is the default");
    let (status, _) = api.call("POST", &default(&agent.to_string()), None).await;
    assert_eq!(status, ok);
    assert_eq!(api.call("DELETE", &uri, None).await.0, ok);

    let entries = all_entries(&api).await;
    let named = |id: &str, name: &str| json!({"role_id": id, "role_name": name});
    let held = json!({"permissions": ["tickets.reply", "inbox.triage"]});
    let holds = json!({"permissions": ["tickets.reply", "tickets.open"]});
    let nothing = Value::Null;
    assert_eq!(
        changes(&entries),
        [
            ("role.created", &nothing, &held),
            (
                "role.renamed",
                &json!({"name": "Front desk"}),
                &json!({"name": "Reception"})
            ),
            ("role.permissions_changed", &held, &holds),
            (
                "role.made_default",
                &named(&agent.to_string(), "Agent"),
                &named(&id, "Reception")
            ),
            (
                "role.made_default",
                &named(&id, "Reception"),
                &named(&agent.to_string(), "Agent")
            ),
            ("role.removed", &holds, &nothing),
        ]
    );
    let concerned: Vec<(&Value, &Value)> = entries
        .iter()
        .map(|entry| (&entry["concerns"], &entry["concerns_name"]))
        .collect();
    let about = json!("role");
    let names = [
        "Front desk",
        "Front desk",
        "Reception",
        "Reception",
        "Agent",
        "Reception",
    ]
    .map(|name| json!(name));
    assert_eq!(
        concerned,
        names.iter().map(|name| (&about, name)).collect::<Vec<_>>()
    );
    assert_eq!(entries[0]["concerns_id"], json!(id));
}

/// Customer access is kept with the identifiers of the customers. Their names are those they have as
/// the entry is read, given apart, and are in no line of the core's log; a customer that is no longer
/// there has only the identifier.
#[sqlx::test]
async fn customer_access_is_kept_by_identifier_and_read_with_the_names_of_now(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let bo = agent_named(&db, "bo@northgate.test", "Bo").await;
    let mut listed = [
        testing::customer(&db, "Oakmont").await,
        testing::customer(&db, "Brightfield").await,
    ];
    let [oakmont, brightfield] = listed;
    listed.sort();
    let written = all_entries(&api).await.len();
    let uri = format!("/api/admin/agents/{bo}/customer-access");
    let set = async |ids: &[Uuid], expected| {
        let list = json!({"kind": "list", "customer_ids": ids});
        api.does("PUT", &uri, list, expected).await;
    };
    set(&[oakmont, brightfield, oakmont], StatusCode::OK).await;
    set(&[brightfield, oakmont], StatusCode::OK).await;
    set(&[brightfield], StatusCode::OK).await;
    set(&[Uuid::nil()], StatusCode::NOT_FOUND).await;
    let default = "/api/admin/agents/default-customer-access";
    let ok = StatusCode::NO_CONTENT;
    api.does("PUT", default, json!({"kind": "none"}), ok).await;

    let entries = since(&api, written).await;
    let access = |access: Value| json!({"customer_access": access});
    let list = |ids: &[Uuid]| access(json!({"kind": "list", "customer_ids": ids}));
    let all = access(json!({"kind": "all"}));
    assert_eq!(
        changes(&entries),
        [
            ("agent.customer_access_changed", &all, &list(&listed)),
            (
                "agent.customer_access_changed",
                &list(&listed),
                &list(&[brightfield])
            ),
            (
                "new_agents.customer_access_changed",
                &all,
                &access(json!({"kind": "none"}))
            ),
        ]
    );
    let named = |id: Uuid, name: &str| json!({"id": id, "name": name, "is_help_desk": false});
    let both = json!([named(brightfield, "Brightfield"), named(oakmont, "Oakmont")]);
    assert_eq!(entries[0]["customers"], both);
    assert_eq!(entries[1]["customers"], both);
    assert_eq!(entries[2]["customers"], json!([]));
    assert_eq!(entries[2]["concerns"], "new_agents");
    assert_eq!(entries[2]["concerns_id"], Value::Null);
    assert_eq!(entries[2]["concerns_name"], Value::Null);

    let lines = logs.text();
    let line = |entry: &Value| {
        let id = format!("entry={}", entry["id"].as_str().unwrap());
        lines.lines().find(|line| line.contains(&id)).unwrap()
    };
    for entry in &entries[..2] {
        assert!(line(entry).contains(&brightfield.to_string()), "{lines}");
        assert!(line(entry).contains(&oakmont.to_string()), "{lines}");
    }
    let stored: String =
        sqlx::query_scalar("SELECT string_agg(r::text, ' ') FROM security_record r")
            .fetch_one(&db)
            .await
            .unwrap();
    for name in ["Brightfield", "Oakmont"] {
        assert!(!lines.contains(name), "{lines}");
        assert!(!stored.contains(name), "{stored}");
    }

    sqlx::query("UPDATE customers SET name = 'Harbor Lane' WHERE id = $1")
        .bind(brightfield)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("DELETE FROM customers WHERE id = $1")
        .bind(oakmont)
        .execute(&db)
        .await
        .unwrap();
    let entries = since(&api, written).await;
    assert_eq!(
        entries[0]["customers"],
        json!([named(brightfield, "Harbor Lane")])
    );
    assert_eq!(entries[0]["after"], list(&listed));
}

/// The Administrator role comes with access to all customers: an agent limited to some who gets it
/// has an entry for each change.
#[sqlx::test]
async fn the_administrator_role_changes_the_customer_access_of_a_limited_agent(db: PgPool) {
    let api = Client::new(&db).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    let agent = role_called(&api, "Agent").await;
    let limited = CustomerAccess::Only(vec![brightfield]);
    let lena = Client::with_access(&db, "lena@northgate.test", agent, &limited).await;
    let administrator = role_called(&api, "Administrator").await;
    let role = format!("/api/admin/agents/{}/role", lena.agent);
    let body = json!({"role_id": administrator});
    api.does("PUT", &role, body, StatusCode::NO_CONTENT).await;
    assert_eq!(
        changes(&all_entries(&api).await),
        [
            (
                "agent.role_changed",
                &json!({"role_id": agent, "role_name": "Agent"}),
                &json!({"role_id": administrator, "role_name": "Administrator"})
            ),
            (
                "agent.customer_access_changed",
                &json!({"customer_access": {"kind": "list", "customer_ids": [brightfield]}}),
                &json!({"customer_access": {"kind": "all"}})
            ),
        ]
    );
}

/// A first sign-in through the identity provider that makes an agent says that they were added and
/// their identity linked, by the core from the address of the sign-in, before the sign-in; the next
/// one says what the provider calls them now, if that changed. One refused leaves nothing of these.
#[sqlx::test]
async fn a_first_sign_in_through_the_identity_provider_is_recorded_whole(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let agent = role_called(&api, "Agent").await;
    let vera = Identity {
        authorized_group: AuthorizedGroup::Member,
        name: Some("Vera Lind".to_owned()),
        ..identity("sub-vera", "vera.lind@example.com", true)
    };
    through_the_provider(&api, &vera).await.unwrap();
    through_the_provider(&api, &vera).await.unwrap();
    let renamed = Identity {
        name: Some("Vera Moss".to_owned()),
        ..vera.clone()
    };
    through_the_provider(&api, &renamed).await.unwrap();
    // The address of another agent undoes the sign-in, whatever came before it.
    let taken = Identity {
        email: Some("marco@northgate.test".to_owned()),
        name: Some("Vera Reed".to_owned()),
        ..vera
    };
    let refused = through_the_provider(&api, &taken).await;
    assert_eq!(refused, Err(Refusal::EmailOfAnotherAgent));

    let entries = all_entries(&api).await;
    assert_eq!(
        told(&entries),
        [
            ("agent.added", "core", "Vera Lind"),
            ("agent.identity_linked", "core", "Vera Lind"),
            ("agent.signed_in", "Vera Lind", "Vera Lind"),
            ("agent.signed_in", "Vera Lind", "Vera Lind"),
            ("agent.edited", "core", "Vera Lind"),
            ("agent.signed_in", "Vera Moss", "Vera Moss"),
            ("agent.sign_in_failed", "nobody", "Vera Moss"),
        ]
    );
    for entry in &entries {
        assert_eq!(entry["address"], OFFICE);
    }
    assert_eq!(
        changes(&entries[..2]),
        [
            (
                "agent.added",
                &Value::Null,
                &json!({
                    "email": "vera.lind@example.com",
                    "role_id": agent,
                    "role_name": "Agent",
                    "customer_access": {"kind": "all"},
                    "has_local_password": false,
                })
            ),
            (
                "agent.identity_linked",
                &json!({"identity_providers": []}),
                &json!({"identity_providers": [ISSUER]})
            ),
        ]
    );
    let log = logs.text();
    for entry in &entries {
        let id = entry["id"].as_str().unwrap();
        assert_eq!(log.matches(&format!("entry={id}")).count(), 1, "{log}");
    }
    assert!(!log.contains("Reed"), "{log}");
    // The provider's identifier of her is kept with her, not in the record.
    assert!(!json!(entries).to_string().contains("sub-vera"));
    assert!(!log.contains("sub-vera"), "{log}");
}

/// An agent there already is linked at their first sign-in through the identity provider, and
/// unlinked by hand.
#[sqlx::test]
async fn an_identity_linked_and_unlinked_names_the_provider(db: PgPool) {
    let api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    let at_provider = Identity {
        name: None,
        ..identity("sub-ada", ADA, true)
    };
    through_the_provider(&api, &at_provider).await.unwrap();
    let unlink = format!("/api/admin/agents/{ada}/identity");
    let (status, _) = api.call("DELETE", &unlink, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // None is linked any more.
    let (status, _) = api.call("DELETE", &unlink, None).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let entries = since(&api, 1).await;
    let (none, linked) = (
        json!({"identity_providers": []}),
        json!({"identity_providers": [ISSUER]}),
    );
    assert_eq!(
        changes(&entries),
        [
            ("agent.identity_linked", &none, &linked),
            ("agent.signed_in", &Value::Null, &Value::Null),
            ("agent.identity_unlinked", &linked, &none),
        ]
    );
}

/// Of two changes at once, the later one says what the earlier one left, not what both found; and of
/// two that ask for the same, one changes it.
#[sqlx::test]
async fn changes_at_once_say_each_what_it_changed(db: PgPool) {
    let api = Client::new(&db).await;
    let front_desk = role_with(&db, "Front desk", &[]).await;
    let bo = agent_named(&db, "bo@northgate.test", "Bo").await;
    let agent = role_called(&api, "Agent").await;
    let supervisor = role_called(&api, "Supervisor").await;
    let written = all_entries(&api).await.len();
    // Both wait for `holding`, then go one after the other.
    let at_once = async |holding: &'static str, uri: &str, bodies: [Value; 2]| {
        let mut holder = db.begin().await.unwrap();
        sqlx::query(holding).execute(&mut *holder).await.unwrap();
        let [one, other] = bodies.map(|body| api.call("PUT", uri, Some(body)));
        let release = async {
            assert!(testing::statements_wait_for_locks(&db, 2).await);
            holder.commit().await.unwrap();
        };
        let (one, other, ()) = tokio::join!(one, other, release);
        for (status, answer) in [one, other] {
            assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
        }
    };
    let roles = "SELECT 1 FROM roles FOR UPDATE";
    let role = |name: &str| json!({"name": name, "permissions": []});
    let uri = format!("/api/admin/roles/{front_desk}");
    at_once(roles, &uri, [role("Reception"), role("Lobby")]).await;
    let uri = format!("/api/admin/agents/{bo}/role");
    let to = |role: Uuid| json!({"role_id": role});
    at_once(roles, &uri, [to(supervisor), to(front_desk)]).await;
    let uri = format!("/api/admin/agents/{bo}");
    let details = |name: &str| json!({"email": "bo@northgate.test", "name": name});
    at_once(roles, &uri, [details("Bo Lund"), details("Bo Lund")]).await;
    let uri = "/api/admin/agents/default-customer-access";
    let none = || json!({"kind": "none"});
    let settings = "SELECT 1 FROM installation_settings FOR UPDATE";
    at_once(settings, uri, [none(), none()]).await;

    let entries = since(&api, written).await;
    let kinds: Vec<&str> = changes(&entries).iter().map(|(kind, ..)| *kind).collect();
    assert_eq!(
        kinds,
        [
            "role.renamed",
            "role.renamed",
            "agent.role_changed",
            "agent.role_changed",
            "agent.edited",
            "new_agents.customer_access_changed",
        ]
    );
    assert_eq!(entries[0]["before"], json!({"name": "Front desk"}));
    assert_eq!(entries[1]["before"], entries[0]["after"]);
    assert_eq!(entries[2]["before"]["role_id"], json!(agent));
    assert_eq!(entries[3]["before"], entries[2]["after"]);
}

/// What a change began is done to its end, with its entry and the line in the core's log, when
/// whoever asked goes away before the answer.
#[sqlx::test]
async fn a_change_whose_client_goes_away_is_recorded_all_the_same(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let bo = agent_named(&db, "bo@northgate.test", "Bo").await;
    let written = all_entries(&api).await.len();
    let front_desk = json!({"name": "Front desk", "permissions": []});
    let deactivate = format!("/api/admin/agents/{bo}/deactivate");
    for (method, uri, body) in [
        ("POST", "/api/admin/roles", Some(front_desk)),
        ("POST", deactivate.as_str(), None),
    ] {
        let mut holder = db.begin().await.unwrap();
        sqlx::query("LOCK TABLE security_record IN SHARE MODE")
            .execute(&mut *holder)
            .await
            .unwrap();
        go_away_while_it_waits(&api, holder, api.call(method, uri, body)).await;
    }
    let entries = since(&api, written).await;
    assert_eq!(
        told(&entries),
        [
            ("role.created", "marco", "Front desk"),
            ("agent.deactivated", "marco", "Bo"),
        ]
    );
    let log = logs.text();
    for entry in &entries {
        let id = entry["id"].as_str().unwrap();
        assert_eq!(log.matches(&format!("entry={id}")).count(), 1, "{log}");
    }
}

/// The values of a change are on its line of the core's log, which stays one line that no name passes
/// for more of.
#[sqlx::test]
async fn the_values_of_a_change_go_to_the_core_s_own_log(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let name = "Desk\nINFO security record kind=\"made-up\"";
    role_with(&db, name, &[Permission::Reply]).await;
    let role = role_called(&api, name).await;
    let renamed = json!({"name": "Reception", "permissions": ["tickets.reply"]});
    let uri = format!("/api/admin/roles/{role}");
    api.does("PUT", &uri, renamed, StatusCode::NO_CONTENT).await;

    let log = logs.text();
    let lines: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("security record"))
        .collect();
    assert_eq!(lines.len(), 2, "{log}");
    assert!(lines[0].contains("tickets.reply"), "{log}");
    assert!(!lines[0].contains(" before="), "{log}");
    assert!(lines[1].contains("kind=\"role.renamed\""), "{log}");
    assert!(
        lines[1].contains(r#"after="{\"name\":\"Reception\"}""#),
        "{log}"
    );
}

/// An entry, and its line of the core's log, hold the first 255 characters of a name, an address or an
/// issuer, whole ones and with a sign that there were more; what has them keeps them all.
#[sqlx::test]
async fn what_is_very_long_is_cut_in_the_record_only(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let long = |character: &str| character.repeat(256);
    let kept = |character: &str| format!("{}…", character.repeat(255));
    let ok = StatusCode::NO_CONTENT;
    // One of 255 characters is whole, however many bytes they take.
    let role = |name: String| json!({"name": name, "permissions": []});
    let created = api
        .does(
            "POST",
            "/api/admin/roles",
            role("ù".repeat(255)),
            StatusCode::OK,
        )
        .await;
    let role_uri = format!("/api/admin/roles/{}", created["id"].as_str().unwrap());
    api.does("PUT", &role_uri, role(long("è")), ok).await;
    let me = format!("/api/admin/agents/{}", api.agent);
    let details = |name: String| json!({"email": "marco@northgate.test", "name": name});
    api.does("PUT", &me, details(long("ì")), ok).await;
    let email = format!("{}@northgate.test", long("a"));
    let new = json!({"email": email, "name": long("ò"), "role_id": created["id"]});
    api.does("POST", "/api/admin/agents", new, StatusCode::OK)
        .await;
    let ada = add_ada(&db).await;
    let issuer = format!("https://login.example.com/{}", long("r"));
    let at_provider = Identity {
        issuer: issuer.clone(),
        name: None,
        ..identity("sub-ada", ADA, true)
    };
    through_the_provider(&api, &at_provider).await.unwrap();

    let entries = all_entries(&api).await;
    assert_eq!(entries[0]["concerns_name"], json!("ù".repeat(255)));
    assert_eq!(entries[1]["before"], json!({"name": "ù".repeat(255)}));
    assert_eq!(entries[1]["after"], json!({"name": kept("è")}));
    assert_eq!(entries[2]["after"], json!({"name": kept("ì")}));
    assert_eq!(entries[3]["by_name"], json!(kept("ì")));
    assert_eq!(entries[3]["concerns_name"], json!(kept("ò")));
    assert_eq!(entries[3]["after"]["email"], json!(kept("a")));
    assert_eq!(entries[3]["after"]["role_name"], json!(kept("è")));
    assert_eq!(entries[5]["concerns_id"], json!(ada));
    let provider: String = issuer.chars().take(255).chain(['…']).collect();
    assert_eq!(
        entries[5]["after"],
        json!({"identity_providers": [provider]})
    );
    let log = logs.text();
    let lines: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("security record"))
        .collect();
    assert_eq!(lines.len(), entries.len(), "{log}");
    for line in lines {
        for character in ["è", "ì", "ò", "a", "r"] {
            assert!(!line.contains(&long(character)), "{line}");
        }
    }
    let agents = api.get("/api/admin/agents").await;
    let agents = agents.as_array().unwrap();
    let added = agents.iter().find(|agent| agent["email"] == json!(email));
    assert_eq!(added.unwrap()["name"], json!(long("ò")));
    assert_eq!(added.unwrap()["role_name"], json!(long("è")));
}

/// The entries there before the upgrade stay, and changes add theirs after them.
#[sqlx::test(migrations = false)]
async fn the_entries_there_before_the_upgrade_stay(db: PgPool) {
    let migrator = before_the_upgrade(&db, "security record of changes").await;
    sqlx::query(
        "INSERT INTO security_record (id, at, kind, by_whom, address, concerns, sign_in_method)
         VALUES (gen_random_uuid(), now(), 'agent.sign_in_failed', 'nobody', '203.0.113.7',
                 'unknown_account', 'password')",
    )
    .execute(&db)
    .await
    .unwrap();
    migrator.run(&db).await.unwrap();
    let api = Client::new(&db).await;
    role_with(&db, "Front desk", &[]).await;
    assert_eq!(
        told(&all_entries(&api).await),
        [
            ("agent.sign_in_failed", "nobody", "unknown_account"),
            ("role.created", "command_line", "Front desk"),
        ]
    );
}
