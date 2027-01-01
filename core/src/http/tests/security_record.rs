//! The security record (docs/domain-rules.md, "Security record"): agents' sign-ins, the failed and
//! refused ones, and their sign-outs, read back through the API. The changes to agents, roles and
//! customer access are in `security_record_changes`.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::own_password::{ADA, ADAS_PASSWORD, MARCO, add_ada, another_session};
use super::security_record_changes::access;
use super::ticket_turns::instant;
use super::{
    Client, Logs, addon, agent_with, assert_refused, before_the_upgrade, post_from, sign_in_from,
};
use crate::actor::Actor;
use crate::addons::{TICKETS_READ, TICKETS_WRITE};
use crate::auth::SESSION_COOKIE;
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::http::{AppState, parse_proxies};
use crate::identities::{AuthorizedGroup, Identity, Refusal};
use crate::roles::Permission;
use crate::security_record::{Recording, SignInMethod};
use crate::testing;

pub(super) const RECORD: &str = "/api/admin/security-record";
pub(super) const OFFICE: &str = "203.0.113.7";
const ELSEWHERE: &str = "198.51.100.4";

/// The entries of sign-ins and sign-outs as `api`'s agent reads them, the oldest first, without those
/// of the changes a test makes to have its agents. That agent's own session was opened outside the
/// API and has none.
async fn entries(api: &Client) -> Vec<Value> {
    let mut entries = all_entries(api).await;
    entries.retain(|entry| entry["kind"].as_str().unwrap().starts_with("agent.sign"));
    entries
}

/// Every entry as `api`'s agent reads them, the oldest first.
pub(super) async fn all_entries(api: &Client) -> Vec<Value> {
    let mut entries = Vec::new();
    let mut page = api.get(RECORD).await;
    loop {
        entries.extend(page["entries"].take().as_array().unwrap().iter().cloned());
        let Some(next) = page["next"].as_str() else {
            break;
        };
        page = api.get(&format!("{RECORD}?before={next}")).await;
    }
    entries.reverse();
    entries
}

/// What each entry tells: its kind, who did it and what it concerns, by name or as the API says it.
pub(super) fn told(entries: &[Value]) -> Vec<(&str, &str, &str)> {
    entries
        .iter()
        .map(|entry| {
            let named = |name: &str, otherwise: &str| {
                entry[name].as_str().or(entry[otherwise].as_str()).unwrap()
            };
            (
                entry["kind"].as_str().unwrap(),
                named("by_name", "by_whom"),
                named("concerns_name", "concerns"),
            )
        })
        .collect()
}

/// Makes the database refuse every entry from now on, or takes them again.
pub(super) async fn refuse_entries(db: &PgPool, refuse: bool) {
    let statement = if refuse {
        "ALTER TABLE security_record ADD CONSTRAINT no_entries CHECK (false) NOT VALID"
    } else {
        "ALTER TABLE security_record DROP CONSTRAINT no_entries"
    };
    sqlx::query(statement).execute(db).await.unwrap();
}

#[sqlx::test]
async fn a_sign_in_with_a_local_password_is_recorded(db: PgPool) {
    let mut api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    api.state.trusted_proxies = parse_proxies("192.0.2.0/24").unwrap();
    api.state.clock.advance(Duration::from_secs(3600));
    let before = api.state.clock.now();
    // The leftmost entry is whatever the client wrote.
    let answer = sign_in_from(
        &api.state,
        "192.0.2.10",
        &["198.51.100.99, 203.0.113.7"],
        " Ada@Northgate.test ",
        ADAS_PASSWORD,
    )
    .await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT);

    let entries = entries(&api).await;
    assert_eq!(entries.len(), 1);
    let at = instant(&entries[0]["at"]);
    let second = time::Duration::SECOND;
    assert!(before - second <= at && at <= api.state.clock.now() + second);
    assert_eq!(
        entries[0],
        json!({
            "id": entries[0]["id"],
            "kind": "agent.signed_in",
            "category": "security",
            "severity": "informational",
            "at": entries[0]["at"],
            "by_whom": "agent",
            "by_agent_id": ada,
            "by_name": "Ada",
            "address": "203.0.113.7",
            "concerns": "agent",
            "concerns_id": ada,
            "concerns_name": "Ada",
            "sign_in_method": "password",
            "refused_for": null,
            "known_browser": null,
            "before": null,
            "after": null,
            "customers": [],
            "mentioned": [],
        })
    );
}

/// Nobody known tried the account of an agent, whom it concerns also when they cannot sign in at
/// all: deactivated, or without a local password.
#[sqlx::test]
async fn a_failed_sign_in_as_an_agent_is_recorded(db: PgPool) {
    let api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    let vera = crate::auth::tests::agent_without_local_password(&db, "vera.lind@example.com").await;
    let deactivate = format!("/api/admin/agents/{ada}/deactivate");
    let tried = [
        (MARCO, "guess", api.agent, "marco"),
        ("vera.lind@example.com", "", vera, "Vera Lind"),
        (ADA, ADAS_PASSWORD, ada, "Ada"),
    ];
    assert!(api.call("POST", &deactivate, None).await.0.is_success());
    for (email, password, _, _) in tried {
        let answer = sign_in_from(&api.state, OFFICE, &[], email, password).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    }

    let entries = entries(&api).await;
    assert_eq!(entries.len(), 3);
    for (entry, (_, _, agent, name)) in entries.iter().zip(tried) {
        assert_eq!(
            *entry,
            json!({
                "id": entry["id"],
                "kind": "agent.sign_in_failed",
                "category": "security",
                "severity": "warning",
                "at": entry["at"],
                "by_whom": "nobody",
                "by_agent_id": null,
                "by_name": null,
                "address": OFFICE,
                "concerns": "agent",
                "concerns_id": agent,
                "concerns_name": name,
                "sign_in_method": "password",
                "refused_for": null,
                "known_browser": null,
                "before": null,
                "after": null,
                "customers": [],
                "mentioned": [],
            })
        );
    }
}

/// An account no agent has is recorded as unknown. What was typed for it, which may be a password
/// typed in the wrong field, is in no entry and no line of the core's log, and so is no password
/// nor session's token.
#[sqlx::test]
async fn what_is_typed_for_an_unknown_account_is_kept_nowhere(db: PgPool) {
    let api = Client::new(&db).await;
    add_ada(&db).await;
    let logs = Logs::default();
    let _capture = logs.capture();
    let long = "Typed-In-The-Wrong-Field ".repeat(20);
    let tried = [
        ("Typed-In-The-Wrong-Field", "typed-as-password"),
        (long.as_str(), "typed-as-password"),
        ("ghost@northgate.test", "typed-as-password"),
        (MARCO, "typed-as-password"),
    ];
    for (email, password) in tried {
        // Failed, slowed, then refused, from as many addresses as it takes.
        for n in 1..=11 {
            let from = format!("198.51.100.{n}");
            sign_in_from(&api.state, &from, &[], email, password).await;
        }
    }
    let session = another_session(&api, ADA, ADAS_PASSWORD).await;
    let token = session.cookie.split_once('=').unwrap().1.to_owned();
    let change = json!({"current_password": "typed-as-current", "new_password": "typed-as-new"});
    let change = session.call("PUT", "/api/session/password", Some(change));
    assert_eq!(change.await.0, StatusCode::FORBIDDEN);
    let sign_out = session.call("DELETE", "/api/session", None);
    assert_eq!(sign_out.await.0, StatusCode::OK);

    let record = entries(&api).await;
    let unknown: Vec<&Value> = record
        .iter()
        .filter(|entry| entry["concerns"] == "unknown_account")
        .collect();
    // Of each account, nine failures and the entry of the refusals that begin.
    assert_eq!(unknown.len(), 30);
    for entry in unknown {
        assert_eq!(entry["concerns_id"], Value::Null);
        assert_eq!(entry["concerns_name"], Value::Null);
        assert_eq!(entry["by_whom"], "nobody");
    }
    let record = json!(record).to_string().to_lowercase();
    let log = logs.text().to_lowercase();
    let hash = hex::encode(crate::auth::token_hash(&token));
    for secret in [
        "typed-",
        "sha256",
        "ghost",
        ADAS_PASSWORD,
        MARCO,
        ADA,
        &token,
        &hash,
        "argon2",
    ] {
        let secret = secret.to_lowercase();
        assert!(!record.contains(&secret), "{secret}");
        assert!(!log.contains(&secret), "{secret}: {log}");
    }
}

/// A wrong current password, when an agent changes theirs, is a failed sign-in, made by the agent.
#[sqlx::test]
async fn a_wrong_current_password_is_recorded_as_a_failed_sign_in(db: PgPool) {
    let api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    let session = another_session(&api, ADA, ADAS_PASSWORD).await;
    let change = |current: &str, new: &str| {
        let body = json!({"current_password": current, "new_password": new});
        session.call("PUT", "/api/session/password", Some(body))
    };
    assert_eq!(
        change("guess", "a long new password").await.0,
        StatusCode::FORBIDDEN
    );
    // Refused for something else, it is no failure.
    assert_eq!(change(ADAS_PASSWORD, "short").await.0, StatusCode::CONFLICT);

    let entries = entries(&api).await;
    assert_eq!(
        told(&entries),
        [
            ("agent.signed_in", "Ada", "Ada"),
            ("agent.sign_in_failed", "Ada", "Ada"),
        ]
    );
    assert_eq!(entries[1]["by_agent_id"], json!(ada));
    // The address the test client connects from.
    assert_eq!(entries[1]["address"], "192.0.2.1");
    assert_eq!(entries[1]["sign_in_method"], "password");
}

/// The entries of refusals: whom they concern and the limits that began to refuse.
fn refusals(entries: &[Value]) -> Vec<(Value, Value, Value)> {
    entries
        .iter()
        .filter(|entry| entry["kind"] == "agent.sign_in_refused")
        .map(|entry| {
            assert_eq!(entry["sign_in_method"], "password");
            (
                entry["concerns_name"].clone(),
                entry["address"].clone(),
                entry["refused_for"].clone(),
            )
        })
        .collect()
}

/// The first attempt refused has one entry, also when it is the account's limit and the address's
/// that begin to refuse together; those that follow have none, until the refusals end and others
/// begin.
#[sqlx::test]
async fn refused_attempts_add_one_entry_when_the_refusals_begin(db: PgPool) {
    let api = Client::new(&db).await;
    add_ada(&db).await;
    let state = &api.state;
    let guess = async |from: &str, email: &str, times: usize| {
        for _ in 0..times {
            sign_in_from(state, from, &[], email, "guess").await;
        }
    };
    guess(OFFICE, ADA, 9).await;
    assert_eq!(refusals(&entries(&api).await), []);
    for _ in 0..4 {
        assert_refused(&sign_in_from(state, OFFICE, &[], ADA, ADAS_PASSWORD).await);
    }
    let both = || (json!("Ada"), json!(OFFICE), json!(["account", "address"]));
    assert_eq!(refusals(&entries(&api).await), [both()]);
    // The account's from elsewhere and the address's for another account are the same refusals.
    assert_refused(&sign_in_from(state, ELSEWHERE, &[], ADA, ADAS_PASSWORD).await);
    assert_refused(&sign_in_from(state, OFFICE, &[], MARCO, "pw").await);
    assert_eq!(refusals(&entries(&api).await), [both()]);

    state
        .sign_in_limits
        .clock()
        .advance(Duration::from_secs(15 * 60));
    assert_eq!(
        sign_in_from(state, OFFICE, &[], ADA, ADAS_PASSWORD)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    guess(OFFICE, ADA, 12).await;
    assert_eq!(refusals(&entries(&api).await), [both(), both()]);
}

/// The refusals of an account and those of an address begin apart, each with its entry.
#[sqlx::test]
async fn the_refusals_of_an_account_and_of_an_address_have_an_entry_each(db: PgPool) {
    let api = Client::new(&db).await;
    add_ada(&db).await;
    let state = &api.state;
    // Nine accounts nobody has, from one address: the address is refused, whichever comes next.
    for n in 1..=9 {
        let email = format!("ghost{n}@northgate.test");
        sign_in_from(state, OFFICE, &[], &email, "guess").await;
    }
    // One account from as many addresses: the account is refused, wherever from.
    for n in 1..=9 {
        let from = format!("198.51.100.{n}");
        sign_in_from(state, &from, &[], ADA, "guess").await;
    }
    for _ in 0..2 {
        assert_refused(&sign_in_from(state, OFFICE, &[], "ghost1@northgate.test", "pw").await);
        assert_refused(&sign_in_from(state, ELSEWHERE, &[], ADA, ADAS_PASSWORD).await);
        assert_refused(&sign_in_from(state, OFFICE, &[], ADA, ADAS_PASSWORD).await);
    }
    assert_eq!(
        refusals(&entries(&api).await),
        [
            (Value::Null, json!(OFFICE), json!(["address"])),
            (json!("Ada"), json!(ELSEWHERE), json!(["account"])),
        ]
    );
}

/// Changing one's own password is refused by the same limits, and its first refusal is recorded as
/// the agent's, once.
#[sqlx::test]
async fn a_refused_change_of_ones_own_password_is_recorded_once(db: PgPool) {
    let api = Client::new(&db).await;
    let body = json!({"current_password": "guess", "new_password": "a long new password"});
    for _ in 0..12 {
        api.call("PUT", "/api/session/password", Some(body.clone()))
            .await;
    }
    let entries = entries(&api).await;
    assert_eq!(entries.len(), 10);
    assert_eq!(
        told(&entries)[9],
        ("agent.sign_in_refused", "marco", "marco")
    );
}

/// Of attempts refused at once, at two cores on the same database, one has the entry.
#[sqlx::test]
async fn attempts_refused_at_once_add_one_entry(db: PgPool) {
    // Open the pool's connections first, so that the attempts run side by side.
    let mut open = Vec::new();
    for _ in 0..db.options().get_max_connections() {
        open.push(db.acquire().await.unwrap());
    }
    drop(open);
    let api = Client::new(&db).await;
    add_ada(&db).await;
    let cores = [api.state.clone(), AppState::for_tests(&db)];
    let attempts = (0..24).map(|n| {
        let core = &cores[n % 2];
        async move { sign_in_from(core, OFFICE, &[], ADA, "guess").await.status }
    });
    let answers = futures_util::future::join_all(attempts).await;
    let failed = answers
        .iter()
        .filter(|status| **status == StatusCode::UNAUTHORIZED)
        .count();
    let entries = entries(&api).await;
    assert_eq!(refusals(&entries).len(), 1, "{failed} failed");
    assert_eq!(entries.len(), failed + 1);
}

/// Signing out is recorded for the agent whose session it was, once; a session that had ended on
/// its own, or none, has nobody to sign out.
#[sqlx::test]
async fn a_sign_out_is_recorded(db: PgPool) {
    let api = Client::new(&db).await;
    add_ada(&db).await;
    let sign_out = async |session: &Client| {
        let (status, _) = session.call("DELETE", "/api/session", None).await;
        assert_eq!(status, StatusCode::OK);
    };
    let session = another_session(&api, ADA, ADAS_PASSWORD).await;
    sign_out(&session).await;
    sign_out(&session).await;
    sign_out(&Client::anonymous(api.state.clone())).await;
    let made_up = format!("{SESSION_COOKIE}=made-up");
    sign_out(&Client::with_cookie(api.state.clone(), &made_up)).await;

    let expired = another_session(&api, ADA, ADAS_PASSWORD).await;
    let limits = api.state.session_limits.clone();
    limits.clock().advance(Duration::from_secs(61 * 60));
    sign_out(&expired).await;

    // Read by an agent whose session is measured by another clock.
    let reader = api.in_state(AppState::for_tests(&db));
    let entries = entries(&reader).await;
    assert_eq!(
        told(&entries),
        [
            ("agent.signed_in", "Ada", "Ada"),
            ("agent.signed_out", "Ada", "Ada"),
            ("agent.signed_in", "Ada", "Ada"),
        ]
    );
    assert_eq!(entries[1]["address"], "192.0.2.1");
    assert_eq!(entries[1]["sign_in_method"], Value::Null);
}

/// What the identity provider says of the person `subject`.
pub(super) fn identity(subject: &str, email: &str, verified: bool) -> Identity {
    Identity {
        issuer: "https://login.example.com/realms/staff".to_owned(),
        subject: subject.to_owned(),
        email: Some(email.to_owned()),
        email_verified: verified,
        name: Some("Claimed Name".to_owned()),
        authorized_group: AuthorizedGroup::NotConfigured,
        id_token: None,
    }
}

/// A sign-in through the identity provider is recorded as such, and so is one refused after the
/// provider said who it is: for the agent it concerns, linked or by address, or for an unknown
/// account, without what the provider said.
#[sqlx::test]
async fn sign_ins_through_the_identity_provider_are_recorded(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    let through = async |identity: Identity| {
        let recording = Recording {
            by: &Actor::core_on_request(OFFICE.parse().unwrap()),
            clock: &api.state.clock,
        };
        crate::identities::sign_in(&db, recording, &identity, crate::auth::tests::now())
            .await
            .unwrap()
            .map(|_token| ())
    };
    assert_eq!(through(identity("sub-ada", ADA, true)).await, Ok(()));
    let marco = identity("sub-marco", MARCO, false);
    assert_eq!(through(marco).await, Err(Refusal::EmailNotVerified));
    let nadia = identity("sub-nadia", "nadia.quist@example.com", true);
    assert_eq!(through(nadia).await, Err(Refusal::NotAnAgent));
    let outsider = Identity {
        authorized_group: AuthorizedGroup::NotMember,
        email: None,
        ..identity("sub-ada", ADA, true)
    };
    let refused = Err(Refusal::NotInAuthorizedGroup);
    assert_eq!(through(outsider.clone()).await, refused);
    let stranger = Identity {
        subject: "sub-stranger".to_owned(),
        ..outsider
    };
    assert_eq!(through(stranger).await, refused);
    testing::deactivate(&db, ada).await.unwrap();
    let readdressed = identity("sub-ada", "ada.new@example.com", true);
    assert_eq!(through(readdressed).await, Err(Refusal::Deactivated));

    let entries = entries(&api).await;
    let failed = "agent.sign_in_failed";
    assert_eq!(
        told(&entries),
        [
            // As the provider names her, from this sign-in on.
            ("agent.signed_in", "Claimed Name", "Claimed Name"),
            (failed, "nobody", "marco"),
            (failed, "nobody", "unknown_account"),
            (failed, "nobody", "Claimed Name"),
            (failed, "nobody", "unknown_account"),
            (failed, "nobody", "Claimed Name"),
        ]
    );
    for entry in &entries {
        assert_eq!(entry["sign_in_method"], "openid_connect");
        assert_eq!(entry["address"], OFFICE);
    }
    for kept in [json!(entries).to_string(), logs.text()] {
        for said in ["nadia", "sub-", "ada.new", "@example.com"] {
            assert!(!kept.contains(said), "{said}: {kept}");
        }
    }
}

/// Without its entry nothing happens: nobody signs in, with the right password or a wrong one, for
/// a known account or not, and nobody signs out.
#[sqlx::test]
async fn what_cannot_be_recorded_does_not_happen(db: PgPool) {
    let api = Client::new(&db).await;
    add_ada(&db).await;
    let state = &api.state;
    let sessions = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM agent_sessions")
            .fetch_one(&db)
            .await
            .unwrap()
    };
    let before = sessions().await;
    refuse_entries(&db, true).await;
    let internal = json!({"error": "Internal error."});
    for (email, password) in [
        (ADA, ADAS_PASSWORD),
        (ADA, "guess"),
        ("ghost@northgate.test", "guess"),
    ] {
        let answer = sign_in_from(state, OFFICE, &[], email, password).await;
        assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR, "{email}");
        assert_eq!(answer.body, internal);
    }
    assert_eq!(sessions().await, before);
    let recording = Recording {
        by: &Actor::core_on_request(OFFICE.parse().unwrap()),
        clock: &state.clock,
    };
    let now = crate::auth::tests::now();
    // In the authorized group, she becomes an agent as she signs in.
    let nadia = Identity {
        authorized_group: AuthorizedGroup::Member,
        ..identity("sub-nadia", "nadia.quist@example.com", true)
    };
    let as_it_was = access(&db).await;
    for identity in [&identity("sub-ada", ADA, true), &nadia] {
        let answer = crate::identities::sign_in(&db, recording, identity, now).await;
        assert!(answer.is_err());
        assert_eq!(access(&db).await, as_it_was);
    }
    let (status, _) = api.call("DELETE", "/api/session", None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(sessions().await, before);

    refuse_entries(&db, false).await;
    assert_eq!(
        entries(&api).await,
        [] as [Value; 0],
        "and still signed in to read it"
    );
    // The two wrong passwords stay counted, the right one does not: seven more are answered.
    for _ in 0..7 {
        let answer = sign_in_from(state, OFFICE, &[], ADA, "guess").await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    }
    refuse_entries(&db, true).await;
    let refused = sign_in_from(state, OFFICE, &[], ADA, ADAS_PASSWORD).await;
    assert_eq!(refused.status, StatusCode::INTERNAL_SERVER_ERROR);
    refuse_entries(&db, false).await;
    // The refusals still have their entry to write.
    assert_refused(&sign_in_from(state, OFFICE, &[], ADA, ADAS_PASSWORD).await);
    assert_eq!(refusals(&entries(&api).await).len(), 1);
    let answer = crate::identities::sign_in(&db, recording, &nadia, now).await;
    assert!(answer.unwrap().is_ok(), "it was only the entry that failed");
}

/// A failed sign-in waits for no change of the agent under way, which would tell that the account
/// exists.
#[sqlx::test]
async fn a_failed_sign_in_does_not_wait_for_a_change_of_the_agent(db: PgPool) {
    let api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    let mut holder = db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM agents WHERE id = $1 FOR UPDATE")
        .bind(ada)
        .execute(&mut *holder)
        .await
        .unwrap();
    let answer = tokio::time::timeout(
        Duration::from_secs(30),
        sign_in_from(&api.state, OFFICE, &[], ADA, "guess"),
    )
    .await
    .expect("it waits for the agent");
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    holder.rollback().await.unwrap();
    assert_eq!(
        told(&entries(&api).await),
        [("agent.sign_in_failed", "nobody", "Ada")]
    );
}

/// The statements that `sqlx` tells of, as the database was asked them.
#[derive(Clone, Default)]
pub(super) struct Statements(Arc<Mutex<Vec<String>>>);

impl Statements {
    /// Hears those of this thread until what this returns is dropped.
    pub(super) fn capture(&self) -> (tracing::Dispatch, tracing::subscriber::DefaultGuard) {
        use tracing_subscriber::layer::SubscriberExt;
        super::heard_by(tracing_subscriber::registry().with(self.clone()))
    }

    /// Those heard since they were last taken.
    pub(super) fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Statements {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        /// The text of the statement: its beginning, and the whole when that is longer.
        struct Text(String);
        impl tracing::field::Visit for Text {
            fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                if ["summary", "db.statement"].contains(&field.name()) {
                    self.0.push_str(value);
                }
            }
        }
        if event.metadata().target() == "sqlx::query" {
            let mut text = Text(String::new());
            event.record(&mut text);
            // What sqlx asks by itself of the types it meets, once on each connection.
            if !text.0.contains("pg_type") {
                self.0.lock().unwrap().push(text.0);
            }
        }
    }
}

/// A failed sign-in asks the database the same whether or not an agent has the account, and so does
/// the first one refused.
#[sqlx::test]
async fn a_failed_sign_in_asks_the_database_the_same_for_every_account(db: PgPool) {
    let api = Client::new(&db).await;
    add_ada(&db).await;
    let statements = Statements::default();
    let _capture = statements.capture();
    let mut asked = Vec::new();
    for (n, email) in [ADA, "ghost@northgate.test"].into_iter().enumerate() {
        let from = format!("198.51.100.{n}");
        for _ in 0..9 {
            sign_in_from(&api.state, &from, &[], email, "guess").await;
        }
        let failed = statements.take();
        assert_refused(&sign_in_from(&api.state, &from, &[], email, "guess").await);
        let refused = statements.take();
        for statements in [&failed, &refused] {
            let entries = statements
                .iter()
                .filter(|s| s.contains("INTO security_record"));
            assert!(entries.count() > 0, "{statements:?}");
        }
        asked.push((failed, refused));
    }
    assert_eq!(asked[0], asked[1]);
}

/// Sends a request and goes away once it waits for `holder`, which then lets go: whatever the core
/// still does for it is done when this returns.
pub(super) async fn go_away_while_it_waits(
    api: &Client,
    holder: sqlx::Transaction<'_, sqlx::Postgres>,
    request: impl Future,
) {
    tokio::select! {
        _ = request => panic!("it waits for nothing"),
        waits = testing::some_statement_waits_for_a_lock(&api.state.db) => assert!(waits),
    }
    holder.commit().await.unwrap();
    api.state.settle().await;
}

/// What an attempt began is done to its end when whoever made it goes away before the answer: one
/// counted as a failure has its entry, and each entry its line in the core's log.
#[sqlx::test]
async fn an_attempt_whose_client_goes_away_is_recorded_all_the_same(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    let session = another_session(&api, ADA, ADAS_PASSWORD).await;
    let holding = async |statement: &'static str| {
        let mut holder = db.begin().await.unwrap();
        sqlx::query(statement).execute(&mut *holder).await.unwrap();
        holder
    };

    // As the entry of a failure is written, and as a change waits for the agent.
    let no_entries = "LOCK TABLE security_record IN SHARE MODE";
    let holder = holding(no_entries).await;
    let sign_in = sign_in_from(&api.state, OFFICE, &[], ADA, "guess");
    go_away_while_it_waits(&api, holder, sign_in).await;
    let holder = holding("SELECT 1 FROM agents FOR UPDATE").await;
    let change = json!({"current_password": "guess", "new_password": "a long new password"});
    let change = session.call("PUT", "/api/session/password", Some(change));
    go_away_while_it_waits(&api, holder, change).await;
    // As the entry is written, with what it tells of not committed yet.
    let holder = holding(no_entries).await;
    let sign_in = sign_in_from(&api.state, OFFICE, &[], ADA, ADAS_PASSWORD);
    go_away_while_it_waits(&api, holder, sign_in).await;
    let holder = holding(no_entries).await;
    let sign_out = session.call("DELETE", "/api/session", None);
    go_away_while_it_waits(&api, holder, sign_out).await;

    let entries = entries(&api).await;
    assert_eq!(
        told(&entries),
        [
            ("agent.signed_in", "Ada", "Ada"),
            ("agent.sign_in_failed", "nobody", "Ada"),
            ("agent.sign_in_failed", "Ada", "Ada"),
            ("agent.signed_in", "Ada", "Ada"),
            ("agent.signed_out", "Ada", "Ada"),
        ]
    );
    let log = logs.text();
    for entry in &entries {
        let id = entry["id"].as_str().unwrap();
        assert_eq!(log.matches(&format!("entry={id}")).count(), 1, "{log}");
    }
    let sessions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM agent_sessions WHERE agent_id = $1")
            .bind(ada)
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(sessions, 1, "the first ended, the second opened");
}

/// With local sign-in off nothing is checked, so there is nothing to record.
#[sqlx::test]
async fn a_password_while_local_sign_in_is_off_leaves_no_entry(db: PgPool) {
    let api = Client::new(&db).await;
    crate::local_sign_in::switch_off(
        &db,
        Recording::command_line(),
        &crate::auth::SessionLimits::for_tests(),
        true,
    )
    .await
    .unwrap();
    let answer = sign_in_from(&api.state, OFFICE, &[], MARCO, "pw").await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    crate::local_sign_in::switch_on(&db, Recording::command_line())
        .await
        .unwrap();
    let reader = another_session(&api, MARCO, "pw").await;
    let only_the_sign_ins = [("agent.signed_in", "marco", "marco")];
    assert_eq!(told(&entries(&reader).await), only_the_sign_ins);
}

/// Entries keep the name the agent had, whatever becomes of the agent.
#[sqlx::test]
async fn an_entry_keeps_the_name_of_an_agent_renamed_and_deactivated(db: PgPool) {
    let api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    another_session(&api, ADA, ADAS_PASSWORD).await;
    let agent = format!("/api/admin/agents/{ada}");
    let renamed = json!({"email": "ada.moss@northgate.test", "name": "Ada Moss"});
    let (status, answer) = api.call("PUT", &agent, Some(renamed)).await;
    assert!(status.is_success(), "{answer}");
    let (status, answer) = api.call("POST", &format!("{agent}/deactivate"), None).await;
    assert!(status.is_success(), "{answer}");

    let entries = entries(&api).await;
    let last = entries.last().unwrap();
    assert_eq!(last["concerns_name"], "Ada");
    assert_eq!(last["by_name"], "Ada");
    assert_eq!(last["concerns_id"], json!(ada));
}

/// Requesters' sign-ins to the portal, those refused and their sign-outs are no part of the record.
#[sqlx::test]
async fn the_portal_leaves_no_entry(db: PgPool) {
    let api = Client::new(&db).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    testing::requester(&db, brightfield, super::ADA).await;
    let state = &api.state;
    let link = async || {
        let body = json!({"address": super::ADA, "language": "en"});
        let answer = post_from(state, OFFICE, &[], "/api/portal/sign-in-link", body).await;
        state.settle().await;
        answer.0
    };
    assert_eq!(link().await, StatusCode::ACCEPTED);
    let text: String = sqlx::query_scalar("SELECT body_text FROM portal_sign_in_mail")
        .fetch_one(&db)
        .await
        .unwrap();
    let token = text.split_once("#/sign-in/").unwrap().1;
    let token = token.split_whitespace().next().unwrap();
    let portal = Client::anonymous(state.clone());
    let follow = async |token: &str| {
        let body = json!({"token": token, "language": "en"});
        portal
            .call_with_headers("POST", "/api/portal/session", Some(body))
            .await
    };
    assert!(!follow("made-up").await.0.is_success());
    let (status, headers, body) = follow(token).await;
    assert!(status.is_success(), "{status} {body}");
    let cookie = headers
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .map(|line| line.to_str().unwrap().split(';').next().unwrap())
        .find(|cookie| cookie.starts_with(crate::portal::SESSION_COOKIE))
        .expect("a portal session");
    let signed_in = Client::with_cookie(state.clone(), cookie);
    signed_in.get("/api/portal/session").await;
    let (status, _) = signed_in.call("DELETE", "/api/portal/session", None).await;
    assert!(status.is_success(), "{status}");
    // Requests for links are limited by the same code, past the limit too.
    for _ in 0..12 {
        link().await;
    }
    assert_eq!(all_entries(&api).await, [] as [Value; 0]);
}

/// Each entry goes to the core's own log, whole, on one line whatever the name in it.
#[sqlx::test]
async fn each_entry_goes_to_the_core_s_own_log(db: PgPool) {
    let api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    let logs = Logs::default();
    let _capture = logs.capture();
    sqlx::query(
        "UPDATE agents SET name = E'Ada\\nINFO security record kind=made-up' WHERE id = $1",
    )
    .bind(ada)
    .execute(&db)
    .await
    .unwrap();
    sign_in_from(&api.state, OFFICE, &[], "ghost@northgate.test", "guess").await;
    sign_in_from(&api.state, OFFICE, &[], ADA, ADAS_PASSWORD).await;

    let entries = entries(&api).await;
    let log = logs.text();
    let lines: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("security record"))
        .collect();
    assert_eq!(lines.len(), 2, "{log}");
    for (line, entry) in lines.iter().zip(&entries) {
        assert!(line.contains(&format!("entry={}", entry["id"].as_str().unwrap())));
        assert!(line.contains(&format!("kind={}", entry["kind"])), "{line}");
        assert!(line.contains(&format!("address=\"{OFFICE}\"")), "{line}");
        assert!(line.contains(&format!("concerns={}", entry["concerns"])));
    }
    assert!(lines[1].contains(&format!("by_agent_id={ada}")));
}

/// Reading the record takes its permission and access to all customers, both; the Administrator role
/// has the permission as every other.
#[sqlx::test]
async fn reading_the_record_takes_its_permission_and_access_to_all_customers(db: PgPool) {
    let admin = Client::new(&db).await;
    let me = admin.get("/api/session").await;
    let held = me["permissions"].as_array().unwrap();
    assert!(held.contains(&json!("security_record.view")));
    admin.get(RECORD).await;

    let all = &CustomerAccess::All;
    let read = [Permission::ViewSecurityRecord];
    let reader = agent_with(&db, "rhea@northgate.test", &read, all).await;
    reader.get(RECORD).await;

    let others: Vec<Permission> = Permission::ALL
        .into_iter()
        .filter(|p| {
            ![
                Permission::ViewSecurityRecord,
                Permission::ManagePersonalData,
            ]
            .contains(p)
        })
        .collect();
    let other = agent_with(&db, "otto@northgate.test", &others, all).await;
    let (status, body) = other.call("GET", RECORD, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        body,
        json!({"error": "Your role does not allow reading the activity record."})
    );

    let brightfield = testing::customer(&db, "Brightfield").await;
    let limited = CustomerAccess::Only(vec![brightfield]);
    let limited = agent_with(&db, "lena@northgate.test", &read, &limited).await;
    let (status, body) = limited.call("GET", RECORD, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        body,
        json!({"error": "Only an agent with access to all customers can read the activity record."})
    );
    // An add-on's token opens none of the agents' pages, whatever its scopes.
    let scopes = [TICKETS_READ, TICKETS_WRITE];
    let watchtower = addon(&db, &admin, "watchtower", &scopes).await;
    let nobody = Client::anonymous(admin.state.clone());
    for stranger in [watchtower, nobody] {
        assert_eq!(
            stranger.call("GET", RECORD, None).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
}

/// After the upgrade the record is empty and of the roles there before only the Administrator, which
/// allows every permission, reads it: the others keep what they held and no more.
#[sqlx::test(migrations = false)]
async fn after_the_upgrade_the_record_is_empty_and_only_the_administrator_role_reads_it(
    db: PgPool,
) {
    let migrator = before_the_upgrade(&db, "security record").await;
    let before: Vec<&str> = Permission::ALL
        .into_iter()
        .filter(|p| {
            ![
                Permission::ViewSecurityRecord,
                Permission::ManagePersonalData,
            ]
            .contains(p)
        })
        .map(Permission::as_str)
        .collect();
    // Written directly: the code of today knows a permission this schema does not have yet.
    sqlx::query(
        "INSERT INTO roles (id, name, permissions) VALUES (gen_random_uuid(), 'Everything', $1)",
    )
    .bind(&before)
    .execute(&db)
    .await
    .unwrap();
    migrator.run(&db).await.unwrap();

    let admin = Client::new(&db).await;
    assert_eq!(all_entries(&admin).await, [] as [Value; 0]);
    let roles = admin.get("/api/admin/roles").await;
    let roles = roles.as_array().unwrap();
    assert_eq!(roles.len(), 5);
    for role in roles.iter().filter(|r| r["name"] != "Privacy and security") {
        let held = role["permissions"].as_array().unwrap();
        assert!(!held.contains(&json!("security_record.view")), "{role}");
        if role["name"] == "Everything" {
            assert_eq!(held.len(), before.len(), "it keeps what it held");
        }
    }
}

/// The pages go from the newest to the oldest, 50 entries each, and neither repeat nor skip any,
/// though many are of the same instant and new ones are written while they are read.
#[sqlx::test]
async fn the_record_is_read_in_pages_newest_first(db: PgPool) {
    let api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    let now = crate::auth::tests::now();
    // Ada's sessions, opened without checking her password each time.
    let sign_in = async |clock: &Clock| {
        let by = &Actor::nobody(OFFICE.parse::<IpAddr>().unwrap());
        let recording = Recording { by, clock };
        let mut tx = db.begin().await.unwrap();
        let method = SignInMethod::Password;
        let (_, entry) = crate::auth::open_session(&mut tx, recording, ada, method, None, now)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        entry.log();
    };
    let one_instant = Clock::test();
    // One instant that starts within the first page and ends within the third; Ada has an entry too.
    for _ in 0..103 {
        sign_in(&one_instant).await;
    }
    for _ in 0..3 {
        sign_in(&api.state.clock).await;
    }

    let mut read: Vec<Value> = Vec::new();
    let mut uri = RECORD.to_owned();
    let mut sizes = Vec::new();
    loop {
        let page = api.get(&uri).await;
        let entries = page["entries"].as_array().unwrap();
        sizes.push(entries.len());
        read.extend(entries.iter().cloned());
        let Some(next) = page["next"].as_str() else {
            break;
        };
        uri = format!("{RECORD}?before={next}");
        // Newer, and of a time already read: neither shifts what is still to read.
        sign_in(&api.state.clock).await;
    }
    assert_eq!(sizes, [50, 50, 7]);
    let ids: std::collections::HashSet<&str> =
        read.iter().map(|e| e["id"].as_str().unwrap()).collect();
    assert_eq!(ids.len(), 107);
    assert!(read.is_sorted_by(|newer, older| instant(&newer["at"]) >= instant(&older["at"])));

    for wrong in ["yesterday", "12", "-5_x", "99999999999999999999999_x"] {
        let (status, body) = api
            .call("GET", &format!("{RECORD}?before={wrong}"), None)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body,
            json!({"error": "Before must be the next of a page of the activity record."})
        );
    }
}

/// The database keeps the record whatever writes to it: an entry is never changed, nor deleted before
/// its time.
#[sqlx::test]
async fn the_database_keeps_an_entry_as_written_until_its_time(db: PgPool) {
    let api = Client::new(&db).await;
    sign_in_from(&api.state, OFFICE, &[], ADA, "guess").await;
    let before = api.get(RECORD).await;
    for statement in [
        "UPDATE security_record SET at = now()",
        "UPDATE security_record SET address = NULL WHERE kind = 'agent.sign_in_failed'",
        "UPDATE security_record SET before = '{}', after = '{}'",
        "DELETE FROM security_record",
        "TRUNCATE security_record",
    ] {
        let refused = sqlx::query(statement).execute(&db).await.unwrap_err();
        assert_eq!(
            refused.as_database_error().unwrap().message(),
            "an entry of the security record is never changed, nor deleted before its retention time \
             has passed",
            "{statement}"
        );
    }
    assert_eq!(api.get(RECORD).await, before);
}
