//! A password set by someone else is replaced at the first sign-in with it (docs/domain-rules.md,
//! "Signing in"): the right password opens a sign-in under way, which serves only to choose another, and
//! the session opens then.

use std::time::Duration;

use axum::http::{HeaderMap, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::own_password::{ADA, another_session, change};
use super::security_record::{OFFICE, all_entries, identity, refuse_entries, told};
use super::security_record_commands::run;
use super::session_limits::session_set_cookie;
use super::{Client, before_the_upgrade, post_from, sample, sign_in_from, with_identity_provider};
use crate::http::AppState;
use crate::security_record::Recording;
use crate::testing;

pub(super) const GIVEN: &str = "seven plain chairs by noon";
pub(in crate::http) const CHOSEN: &str = "a green ladder over the river";
const STEP: &str = "/api/session/under-way/password";

/// Adds Ada, who is given [`GIVEN`] as her password.
async fn add_ada(db: &PgPool) -> Uuid {
    let turn = crate::passwords::turn_for_tests().await;
    let by = Recording::command_line();
    crate::agents::add(db, turn, by, ADA, "Ada", None, Some(GIVEN))
        .await
        .unwrap()
        .id
}

/// What a sign-in from the office answers.
async fn sign_in(state: &AppState, email: &str, password: &str) -> (StatusCode, HeaderMap, Value) {
    let body = json!({"email": email, "password": password});
    let (status, headers, bytes) = post_from(state, OFFICE, &[], "/api/session", body).await;
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, body)
}

/// What the cookie of a sign-in under way is set to, if it is.
fn under_way_set_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|line| line.to_str().unwrap().to_owned())
        .find(|line| line.starts_with("hd_sign_in="))
}

/// The browser of an agent who has given the right password, and is asked to choose another.
async fn under_way(state: &AppState, email: &str, password: &str) -> Client {
    asked_for(state, "choose_password", email, password).await
}

/// The browser of an agent who has given the right password, and is asked for `step` next.
pub(super) async fn asked_for(state: &AppState, step: &str, email: &str, password: &str) -> Client {
    let (status, headers, body) = sign_in(state, email, password).await;
    assert_eq!((status, body), (StatusCode::OK, json!({"next_step": step})));
    assert_eq!(
        session_set_cookie(&headers),
        None,
        "nobody is signed in yet"
    );
    let set = under_way_set_cookie(&headers).expect("the cookie of the sign-in under way");
    Client::with_cookie(state.clone(), set.split(';').next().unwrap())
}

/// A new agent, and their browser with the sign-in under way that the password given to them opened.
pub(in crate::http) async fn at_the_first_sign_in(api: &Client, email: &str) -> (Uuid, Client) {
    let turn = crate::passwords::turn_for_tests().await;
    let by = Recording::command_line();
    let added = crate::agents::add(&api.state.db, turn, by, email, "New", None, Some(GIVEN)).await;
    (added.unwrap().id, under_way(&api.state, email, GIVEN).await)
}

/// Chooses `new` in a sign-in under way.
pub(in crate::http) async fn choose(browser: &Client, new: &str) -> (StatusCode, HeaderMap, Value) {
    browser
        .call_with_headers("PUT", STEP, Some(json!({"new_password": new})))
        .await
}

/// Leaves a sign-in under way, as **Back** on the page does.
async fn leave(browser: &Client) -> (StatusCode, HeaderMap, Value) {
    browser
        .call_with_headers("DELETE", "/api/session/under-way", None)
        .await
}

/// The sign-in under way of `browser` has ended, and the agent still has `password`.
async fn assert_ended(browser: &Client, why: &str) {
    let (status, headers, _) = choose(browser, CHOSEN).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{why}");
    assert_eq!(session_set_cookie(&headers), None, "{why}");
}

/// The first sign-in with `given` asks for another password, and the one after, with that, for nothing.
async fn assert_replaced_at_the_first_sign_in(
    state: &AppState,
    email: &str,
    given: &str,
    new: &str,
) {
    let browser = under_way(state, email, given).await;
    let (status, headers, body) = choose(&browser, new).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let session = session_set_cookie(&headers).expect("a session cookie");
    let gone = under_way_set_cookie(&headers).expect("the other cookie is taken away");
    assert!(gone.contains("Max-Age=0"), "{gone}");
    let agent = Client::with_cookie(state.clone(), session.split(';').next().unwrap());
    assert_eq!(agent.get("/api/session").await["email"], email);

    let (old, _, _) = sign_in(state, email, given).await;
    assert_eq!(old, StatusCode::UNAUTHORIZED);
    let (status, headers, body) = sign_in(state, email, new).await;
    assert_eq!((status, body), (StatusCode::NO_CONTENT, Value::Null));
    assert!(session_set_cookie(&headers).is_some());
    assert_eq!(under_way_set_cookie(&headers), None);
}

#[sqlx::test]
async fn a_password_set_by_someone_else_is_replaced_at_the_first_sign_in(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    add_ada(&db).await;
    assert_replaced_at_the_first_sign_in(state, ADA, GIVEN, CHOSEN).await;

    run(&db, &["agent", "set-password", ADA, "--password", GIVEN])
        .await
        .unwrap();
    assert_replaced_at_the_first_sign_in(state, ADA, GIVEN, CHOSEN).await;

    let bo = json!({"email": "bo@northgate.test", "name": "Bo"});
    let added = api
        .does("POST", "/api/admin/agents", bo, StatusCode::OK)
        .await;
    let given = added["password"].as_str().unwrap();
    assert_replaced_at_the_first_sign_in(state, "bo@northgate.test", given, CHOSEN).await;

    let reset = format!(
        "/api/admin/agents/{}/password",
        added["id"].as_str().unwrap()
    );
    let (status, answer) = api.call("POST", &reset, None).await;
    assert_eq!(status, StatusCode::OK);
    let given = answer["password"].as_str().unwrap();
    assert_replaced_at_the_first_sign_in(state, "bo@northgate.test", given, CHOSEN).await;
}

/// The very first agent of an installation too, whom `hd agent add` makes.
#[sqlx::test]
async fn the_first_agent_replaces_the_password_of_the_command_line(db: PgPool) {
    let add = ["agent", "add", ADA, "--name", "Ada", "--password", GIVEN];
    run(&db, &add).await.unwrap();
    assert_replaced_at_the_first_sign_in(&AppState::for_tests(&db), ADA, GIVEN, CHOSEN).await;
}

/// Its cookie is kept from scripts, from other sites and from plain HTTP, and ends with the browser, as a
/// session's; and it goes only to what signs in and out.
#[sqlx::test]
async fn the_cookie_of_a_sign_in_under_way_is_as_a_session_s(db: PgPool) {
    add_ada(&db).await;
    let (_, headers, _) = sign_in(&AppState::for_tests(&db), ADA, GIVEN).await;
    let set = under_way_set_cookie(&headers).unwrap();
    for attribute in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/api/session"] {
        assert!(
            set.split("; ").any(|a| a == attribute),
            "{attribute}: {set}"
        );
    }
    for kept in ["Max-Age", "Expires"] {
        assert!(!set.contains(kept), "{kept}: {set}");
    }
}

/// A password that is not taken is refused with why, and the sign-in goes on.
#[sqlx::test]
async fn the_new_password_follows_the_rules_and_is_not_the_one_given(db: PgPool) {
    let api = Client::new(&db).await;
    add_ada(&db).await;
    let browser = under_way(&api.state, ADA, GIVEN).await;
    for (new, code) in [
        ("too short", "password_too_short"),
        ("the lamp of ada by noon", "password_has_name"),
        ("passwordpassword", "password_easily_guessed"),
        (GIVEN, "password_same_as_given"),
    ] {
        let (status, headers, body) = choose(&browser, new).await;
        assert_eq!(status, StatusCode::CONFLICT, "{new}: {body}");
        assert_eq!(body["code"], code, "{new}");
        assert_eq!(session_set_cookie(&headers), None, "{new}");
    }
    assert_eq!(choose(&browser, CHOSEN).await.0, StatusCode::NO_CONTENT);
}

/// The password given is refused as such also when the rule would not take it any more.
#[sqlx::test]
async fn the_one_given_is_refused_before_the_rule_is_asked(db: PgPool) {
    add_ada(&db).await;
    let state = AppState::for_tests(&db);
    let browser = under_way(&state, ADA, GIVEN).await;
    sqlx::query("UPDATE agents SET name = 'Ada Chairs' WHERE email = $1")
        .bind(ADA)
        .execute(&db)
        .await
        .unwrap();
    let (status, _, body) = choose(&browser, GIVEN).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "password_same_as_given");
}

/// What is tried has an end, however many sign-ins it is tried in: whoever has the password given to an
/// agent cannot keep the core at work on passwords. Whoever does not have it holds nobody back.
#[sqlx::test]
async fn the_steps_are_tried_twenty_times_in_ten_minutes_over_all_the_sign_ins(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    add_ada(&db).await;
    let (_, bo) = at_the_first_sign_in(&api, "bo@northgate.test").await;
    let without = Client::with_cookie(state.clone(), "hd_sign_in=invented");
    for _ in 0..25 {
        assert_eq!(choose(&without, CHOSEN).await.0, StatusCode::UNAUTHORIZED);
    }
    for _ in 0..4 {
        let browser = under_way(state, ADA, GIVEN).await;
        for _ in 0..5 {
            assert_eq!(choose(&browser, "short").await.0, StatusCode::CONFLICT);
        }
        assert_eq!(leave(&browser).await.0, StatusCode::NO_CONTENT);
    }
    let clock = state.session_limits.clock();
    clock.advance(Duration::from_secs(4 * 60));
    let browser = under_way(state, ADA, GIVEN).await;
    let (status, headers, _) = choose(&browser, CHOSEN).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(headers[header::RETRY_AFTER], "360");
    assert_eq!(choose(&bo, CHOSEN).await.0, StatusCode::NO_CONTENT);

    // The sign-in goes on once the ten minutes of the tries have passed.
    clock.advance(Duration::from_secs(6 * 60));
    assert_eq!(choose(&browser, CHOSEN).await.0, StatusCode::NO_CONTENT);
}

/// The tries with a password do not hold back whoever is given the next.
#[sqlx::test]
async fn the_tries_go_when_the_password_changes(db: PgPool) {
    add_ada(&db).await;
    let state = AppState::for_tests(&db);
    let browser = under_way(&state, ADA, GIVEN).await;
    for _ in 0..20 {
        assert_eq!(choose(&browser, "short").await.0, StatusCode::CONFLICT);
    }
    let refused = choose(&browser, CHOSEN).await.0;
    assert_eq!(refused, StatusCode::TOO_MANY_REQUESTS);
    let next = "three grey doors in a row";
    run(&db, &["agent", "set-password", ADA, "--password", next])
        .await
        .unwrap();
    let browser = under_way(&state, ADA, next).await;
    assert_eq!(choose(&browser, CHOSEN).await.0, StatusCode::NO_CONTENT);
}

/// How many sign-ins are under way.
async fn how_many(db: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM agent_sign_ins_under_way")
        .fetch_one(db)
        .await
        .unwrap()
}

/// Signs in from the browser that has `cookies`.
async fn sign_in_with(
    state: &AppState,
    cookies: &str,
    email: &str,
    password: &str,
) -> (StatusCode, HeaderMap) {
    let browser = Client::with_cookie(state.clone(), cookies);
    let body = json!({"email": email, "password": password});
    let (status, headers, _) = browser
        .call_with_headers("POST", "/api/session", Some(body))
        .await;
    (status, headers)
}

/// One browser has one sign-in: the one it begins ends the one it had under way, whether a step is left or
/// not; a wrong password ends none.
#[sqlx::test]
async fn a_sign_in_ends_the_one_its_browser_had_under_way(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    add_ada(&db).await;
    let (_, first) = at_the_first_sign_in(&api, "bo@northgate.test").await;

    let (status, headers) = sign_in_with(state, &first.cookie, ADA, "a guess").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(under_way_set_cookie(&headers), None);
    assert_eq!(how_many(&db).await, 1);

    let (status, headers) = sign_in_with(state, &first.cookie, ADA, GIVEN).await;
    assert_eq!(status, StatusCode::OK);
    assert_ended(&first, "the browser signs in as another agent").await;
    let set = under_way_set_cookie(&headers).unwrap();
    let second = Client::with_cookie(state.clone(), set.split(';').next().unwrap());
    assert_eq!(how_many(&db).await, 1);

    let (_, cy) = at_the_first_sign_in(&api, "cy@northgate.test").await;
    assert_eq!(choose(&cy, CHOSEN).await.0, StatusCode::NO_CONTENT);
    let (status, headers) = sign_in_with(state, &second.cookie, "cy@northgate.test", CHOSEN).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let gone = under_way_set_cookie(&headers).expect("the cookie is taken away");
    assert!(gone.contains("Max-Age=0"), "{gone}");
    assert_ended(&second, "the browser has signed in").await;
}

/// The session of a browser where another sign-in gets under way ends, signed out: reloading the page does
/// not show that agent's desk to whoever is signing in.
#[sqlx::test]
async fn a_sign_in_under_way_ends_the_session_its_browser_had(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    add_ada(&db).await;
    let (_, bo) = at_the_first_sign_in(&api, "bo@northgate.test").await;
    let (_, headers, _) = choose(&bo, CHOSEN).await;
    let session = session_set_cookie(&headers).unwrap();
    let session = session.split(';').next().unwrap();
    let bo = Client::with_cookie(state.clone(), session);
    bo.get("/api/session").await;
    let before = all_entries(&api).await.len();

    // A wrong password ends nothing.
    sign_in_with(state, session, ADA, "a guess").await;
    bo.get("/api/session").await;

    let (status, headers) = sign_in_with(state, session, ADA, GIVEN).await;
    assert_eq!(status, StatusCode::OK);
    assert!(under_way_set_cookie(&headers).is_some());
    let gone = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|line| line.to_str().unwrap())
        .find(|line| line.starts_with("hd_session="))
        .expect("the session's cookie is taken away");
    assert!(
        gone.contains("Max-Age=0") && gone.contains("Path=/"),
        "{gone}"
    );
    let (status, _) = bo.call("GET", "/api/session", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let entries = all_entries(&api).await.split_off(before);
    let told = told(&entries);
    assert_eq!(told.len(), 2, "the failure and the sign-out: {told:?}");
    assert_eq!(told[1], ("agent.signed_out", "New", "New"));
}

/// The routes that whoever is not signed in reaches, each answered alike with a sign-in under way and
/// without. Every other needs an agent, a requester or an add-on.
const OPEN: &[&str] = &[
    "GET /api/health",
    "GET /api/session/options",
    "GET /api/session/identity-provider",
    "GET /api/session/identity-provider/callback",
    "POST /api/session",
    "POST /api/session/password-link",
    "PUT /api/session/password-link/password",
    "DELETE /api/session",
    "DELETE /api/session/under-way",
    "GET /api/portal/session/options",
    "GET /api/portal/identity-provider",
    "GET /api/portal/identity-provider/callback",
    "POST /api/portal/sign-in-link",
    "POST /api/portal/session",
    "DELETE /api/portal/session",
];

/// Those that end the sign-in under way, which the walk of the others needs.
const ENDING: &[&str] = &["DELETE /api/session", "DELETE /api/session/under-way"];

/// The steps, the only routes that a sign-in under way opens.
const STEPS: &[&str] = &[
    "POST /api/session/under-way/code",
    "PUT /api/session/under-way/password",
];

/// Every route of the specification, so that one added later is walked here, refuses a sign-in under way as
/// it refuses whoever is not signed in, wherever its token is put: in its own cookie, in an agent's or a
/// requester's, or where an add-on's goes.
#[sqlx::test]
async fn no_route_takes_a_sign_in_under_way_for_a_session(db: PgPool) {
    add_ada(&db).await;
    let state = AppState::for_tests(&db);
    let own = under_way(&state, ADA, GIVEN).await;
    let token = own.cookie.strip_prefix("hd_sign_in=").unwrap().to_owned();
    let everywhere = Client {
        cookie: format!("hd_sign_in={token}; hd_session={token}; hd_portal_session={token}"),
        bearer: Some(token),
        ..Client::anonymous(state.clone())
    };
    let nobody = Client::anonymous(state.clone());

    let spec = serde_json::to_value(crate::http::openapi()).unwrap();
    let mut open = Vec::new();
    let mut refused = 0;
    for (path, operations) in spec["paths"].as_object().unwrap() {
        for (method, operation) in operations.as_object().unwrap() {
            let method = method.to_uppercase();
            let route = format!("{method} {path}");
            if STEPS.contains(&&*route) || ENDING.contains(&&*route) {
                continue;
            }
            let uri = path
                .split('/')
                .map(|part| match part {
                    "{number}" | "{months}" | "{days}" => "12".to_owned(),
                    "{name}" => "watchtower".to_owned(),
                    "{domain}" => "brightfield.test".to_owned(),
                    "{address}" => "ada%40brightfield.test".to_owned(),
                    part if part.starts_with('{') => Uuid::nil().to_string(),
                    part => part.to_owned(),
                })
                .collect::<Vec<_>>()
                .join("/");
            let body = operation
                .pointer("/requestBody/content/application~1json/schema")
                .map(|schema| sample(&spec, schema));
            let (with_none, _) = nobody.call(&method, &uri, body.clone()).await;
            if with_none != StatusCode::UNAUTHORIZED || OPEN.contains(&&*route) {
                let (answer, _) = everywhere.call(&method, &uri, body).await;
                assert_eq!(answer, with_none, "{route}");
                open.push(route);
                continue;
            }
            let (answer, body) = everywhere.call(&method, &uri, body).await;
            assert_eq!(answer, StatusCode::UNAUTHORIZED, "{route}: {body}");
            refused += 1;
        }
    }
    let mut known: Vec<&str> = OPEN.to_vec();
    known.retain(|route| !ENDING.contains(route));
    known.sort();
    open.sort();
    assert_eq!(
        open, known,
        "a route open to whoever is not signed in is named in OPEN"
    );
    assert!(refused > 100, "only {refused} routes refused it");

    let (status, _, _) = choose(&own, CHOSEN).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "it was under way all along");
}

/// Ten minutes from the password, by the core's clock.
#[sqlx::test]
async fn a_sign_in_under_way_ends_after_ten_minutes(db: PgPool) {
    add_ada(&db).await;
    let state = AppState::for_tests(&db);
    let late = under_way(&state, ADA, GIVEN).await;
    let clock = state.session_limits.clock();
    clock.advance(Duration::from_secs(9 * 60 + 59));
    assert_eq!(choose(&late, "short").await.0, StatusCode::CONFLICT);
    clock.advance(Duration::from_secs(1));
    assert_ended(&late, "ten minutes passed").await;
    // Nothing was changed.
    under_way(&state, ADA, GIVEN).await;
}

/// It opens one session and changes the password once, also when it is used twice at once; and so do two of
/// the same agent, in two browsers.
#[sqlx::test]
async fn a_sign_in_under_way_ends_when_it_is_used(db: PgPool) {
    let ada = add_ada(&db).await;
    let state = AppState::for_tests(&db);
    let browser = under_way(&state, ADA, GIVEN).await;
    let other = under_way(&state, ADA, GIVEN).await;
    let another = "two slow clouds above a mill";
    let (one, two, three) = tokio::join!(
        choose(&browser, CHOSEN),
        choose(&browser, another),
        choose(&other, "old maps folded under a lamp"),
    );
    let mut answers = [one.0, two.0, three.0];
    answers.sort();
    assert_eq!(
        answers,
        [
            StatusCode::NO_CONTENT,
            StatusCode::UNAUTHORIZED,
            StatusCode::UNAUTHORIZED
        ]
    );
    let sessions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM agent_sessions WHERE agent_id = $1")
            .bind(ada)
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(sessions, 1);
    assert_ended(&browser, "used").await;
    assert_ended(&other, "the password it began with was replaced").await;
}

#[sqlx::test]
async fn a_sign_in_under_way_ends_when_the_password_changes_again(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    let ada = add_ada(&db).await;
    let browser = under_way(state, ADA, GIVEN).await;
    let reset = format!("/api/admin/agents/{ada}/password");
    let (status, _) = api.call("POST", &reset, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_ended(&browser, "another agent reset the password").await;

    // To the same one, which has another hash.
    let set_again = ["agent", "set-password", ADA, "--password", GIVEN];
    run(&db, &set_again).await.unwrap();
    let browser = under_way(state, ADA, GIVEN).await;
    run(&db, &set_again).await.unwrap();
    assert_ended(&browser, "the command line set the password").await;
}

/// For good: reactivated, the agent signs in again from the password.
#[sqlx::test]
async fn a_sign_in_under_way_ends_when_the_agent_is_deactivated(db: PgPool) {
    let api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    let browser = under_way(&api.state, ADA, GIVEN).await;
    for change in ["deactivate", "reactivate"] {
        let uri = format!("/api/admin/agents/{ada}/{change}");
        let (status, _) = api.call("POST", &uri, None).await;
        assert!(status.is_success(), "{change}: {status}");
        assert_ended(&browser, change).await;
    }
    under_way(&api.state, ADA, GIVEN).await;
}

/// For good as well, and none begins meanwhile.
#[sqlx::test]
async fn a_sign_in_under_way_ends_when_local_sign_in_is_switched_off(db: PgPool) {
    add_ada(&db).await;
    let state = AppState::for_tests(&db);
    let browser = under_way(&state, ADA, GIVEN).await;
    let cli = Recording::command_line();
    let limits = crate::auth::SessionLimits::for_tests();
    crate::local_sign_in::switch_off(&db, cli, &limits, true)
        .await
        .unwrap();
    assert_ended(&browser, "local sign-in is off").await;
    let (status, _, body) = sign_in(&state, ADA, GIVEN).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "local_sign_in_off");
    crate::local_sign_in::switch_on(&db, cli).await.unwrap();
    assert_ended(&browser, "local sign-in is on again").await;
    under_way(&state, ADA, GIVEN).await;
}

/// Whoever leaves it, as with **Back** on the page, leaves nothing that could go on. Nobody is signed out:
/// not who signed in meanwhile in another tab of the browser either.
#[sqlx::test]
async fn a_sign_in_under_way_ends_when_it_is_left(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    add_ada(&db).await;
    let browser = under_way(state, ADA, GIVEN).await;
    let (_, bo) = at_the_first_sign_in(&api, "bo@northgate.test").await;
    let (_, headers, _) = choose(&bo, CHOSEN).await;
    let session = session_set_cookie(&headers).unwrap();
    let session = session.split(';').next().unwrap();
    let before = all_entries(&api).await.len();
    let both = Client::with_cookie(state.clone(), &format!("{}; {session}", browser.cookie));
    let (status, headers, _) = leave(&both).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let gone = under_way_set_cookie(&headers).expect("the cookie is taken away");
    assert!(
        gone.contains("Max-Age=0") && gone.contains("Path=/api/session"),
        "{gone}"
    );
    assert_eq!(session_set_cookie(&headers), None);
    assert_ended(&browser, "left").await;
    both.get("/api/session").await;
    assert_eq!(all_entries(&api).await.len(), before);

    // Signing out leaves none either.
    let browser = under_way(state, ADA, GIVEN).await;
    let (status, _) = browser.call("DELETE", "/api/session", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_ended(&browser, "signed out").await;
}

/// What changed while the choice waited for its turn counts as what changed before.
#[sqlx::test]
async fn a_choice_that_waited_for_its_turn_is_judged_again(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    let ada = add_ada(&db).await;
    let browser = under_way(state, ADA, GIVEN).await;
    let busy = state.passwords.keep_busy().await;
    let meanwhile = async {
        state.passwords.waiting_are(1).await;
        crate::agents::deactivate(&db, Recording::command_line(), ada)
            .await
            .unwrap();
        drop(busy);
    };
    let ((status, headers, _), ()) = tokio::join!(choose(&browser, CHOSEN), meanwhile);
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(session_set_cookie(&headers), None);
}

/// Ada's failures refuse her sign-in until the last step is done: the right password before it clears none,
/// and is none itself.
#[sqlx::test]
async fn only_the_completed_sign_in_clears_the_failures(db: PgPool) {
    add_ada(&db).await;
    let state = AppState::for_tests(&db);
    let guess = async |from: u8| {
        let from = format!("198.51.100.{from}");
        sign_in_from(&state, &from, &[], ADA, "a guess")
            .await
            .status
    };
    for from in 1..=8 {
        assert_eq!(guess(from).await, StatusCode::UNAUTHORIZED);
    }
    let browser = under_way(&state, ADA, GIVEN).await;
    // Eight before the password, one after: the next is refused.
    assert_eq!(guess(9).await, StatusCode::UNAUTHORIZED);
    assert_eq!(guess(10).await, StatusCode::TOO_MANY_REQUESTS);

    // Her password was right before they came.
    assert_eq!(choose(&browser, CHOSEN).await.0, StatusCode::NO_CONTENT);
    assert_eq!(guess(11).await, StatusCode::UNAUTHORIZED);
    let (status, _, _) = sign_in(&state, ADA, CHOSEN).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// The record has the sign-in when the session opens, after the password it took, both by the agent from
/// where they are; the right password alone has no entry. Without the entries nothing is changed.
#[sqlx::test]
async fn the_record_tells_of_the_password_and_of_the_sign_in_once_it_is_completed(db: PgPool) {
    let api = Client::new(&db).await;
    add_ada(&db).await;
    let before = all_entries(&api).await.len();
    let browser = under_way(&api.state, ADA, GIVEN).await;
    assert_eq!(all_entries(&api).await.len(), before);

    refuse_entries(&db, true).await;
    let (status, _, _) = choose(&browser, CHOSEN).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    refuse_entries(&db, false).await;

    assert_eq!(choose(&browser, CHOSEN).await.0, StatusCode::NO_CONTENT);
    let entries = all_entries(&api).await.split_off(before);
    assert_eq!(
        told(&entries),
        [
            ("agent.password_changed", "Ada", "Ada"),
            ("agent.signed_in", "Ada", "Ada")
        ]
    );
    for entry in &entries {
        // Where the test's browser is.
        assert_eq!(entry["address"], "192.0.2.1");
    }
    assert_eq!(entries[1]["sign_in_method"], "password");
}

/// An agent who signs in through the identity provider is asked for nothing, also with a password they were
/// given and never used; signing in with that one asks for another.
#[sqlx::test]
async fn whoever_signs_in_through_the_identity_provider_is_asked_for_nothing(db: PgPool) {
    add_ada(&db).await;
    let state = with_identity_provider(&db, "https://login.example.com/realms/staff");
    let by = crate::actor::Actor::core_on_request(OFFICE.parse().unwrap());
    let now = crate::auth::tests::now();
    let ada = identity("sub-ada", ADA, true);
    let token = crate::identities::sign_in(&db, state.recording(&by), &ada, now)
        .await
        .unwrap()
        .unwrap();
    let signed_in = Client::with_cookie(state.clone(), &format!("hd_session={token}"));
    assert_eq!(signed_in.get("/api/session").await["email"], ADA);

    under_way(&state, ADA, GIVEN).await;
    signed_in.get("/api/session").await;
}

/// An agent signed in through the identity provider who changes the password they were given in their
/// account has chosen it: not the same one again.
#[sqlx::test]
async fn a_password_changed_in_the_account_counts_as_chosen(db: PgPool) {
    let ada = add_ada(&db).await;
    let state = AppState::for_tests(&db);
    let through_provider = crate::auth::OpenedWith::OpenIdConnect;
    let now = crate::auth::tests::now();
    let token = crate::auth::tests::open_session(&db, ada, through_provider, now)
        .await
        .unwrap();
    let account = Client::with_cookie(state.clone(), &format!("hd_session={token}"));
    let (status, _, body) = change(&account, GIVEN, GIVEN).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "password_same_as_given");
    assert_eq!(
        change(&account, GIVEN, CHOSEN).await.0,
        StatusCode::NO_CONTENT
    );
    another_session(&Client::anonymous(state), ADA, CHOSEN).await;
}

/// The passwords there at the upgrade count as chosen: they go on signing in, and nobody is asked.
#[sqlx::test(migrations = false)]
async fn an_upgrade_asks_nobody_for_a_new_password(db: PgPool) {
    let migrator = before_the_upgrade(&db, "sign ins under way").await;
    sqlx::query(
        "INSERT INTO agents (id, email, name, password_hash, role_id)
         VALUES (gen_random_uuid(), $1, 'Ada', $2, (SELECT id FROM roles WHERE is_default))",
    )
    .bind(ADA)
    .bind(crate::passwords::hash_of(GIVEN))
    .execute(&db)
    .await
    .unwrap();
    migrator.run(&db).await.unwrap();
    let (status, headers, _) = sign_in(&AppState::for_tests(&db), ADA, GIVEN).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(session_set_cookie(&headers).is_some());
}

/// The choice and the switch of local sign-in, each holding what the other waits for, would end in an
/// error: whichever comes first, both are answered.
#[sqlx::test]
async fn a_choice_as_local_sign_in_goes_off_is_made_or_refused(db: PgPool) {
    let ada = add_ada(&db).await;
    let state = AppState::for_tests(&db);
    let browser = under_way(&state, ADA, GIVEN).await;
    // The choice waits for the agent, and the switch goes first.
    let mut holder = db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM agents WHERE id = $1 FOR UPDATE")
        .bind(ada)
        .execute(&mut *holder)
        .await
        .unwrap();
    let meanwhile = async {
        assert!(testing::some_statement_waits_for_a_lock(&db).await);
        let limits = crate::auth::SessionLimits::for_tests();
        crate::local_sign_in::switch_off(&db, Recording::command_line(), &limits, true)
            .await
            .unwrap();
        holder.commit().await.unwrap();
    };
    let ((status, _, _), ()) = tokio::join!(choose(&browser, CHOSEN), meanwhile);
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// Whoever ends both an agent's sign-ins under way and their sessions takes them in that order, the switch of
/// local sign-in as a change of the password: two at once never wait for each other.
#[sqlx::test]
async fn the_sign_ins_under_way_end_before_the_sessions(db: PgPool) {
    let ada = add_ada(&db).await;
    let state = AppState::for_tests(&db);
    under_way(&state, ADA, GIVEN).await;
    let with_password = crate::auth::OpenedWith::Password;
    crate::auth::tests::open_session(&db, ada, with_password, crate::auth::tests::now())
        .await
        .unwrap();
    let change = async |switch: bool| {
        let cli = Recording::command_line();
        if switch {
            let limits = crate::auth::SessionLimits::for_tests();
            crate::local_sign_in::switch_off(&db, cli, &limits, true)
                .await
                .unwrap();
        } else {
            let set = ["agent", "set-password", ADA, "--password", CHOSEN];
            run(&db, &set).await.unwrap();
        }
    };
    for switch in [false, true] {
        if switch {
            under_way(&state, ADA, CHOSEN).await;
            crate::auth::tests::open_session(&db, ada, with_password, crate::auth::tests::now())
                .await
                .unwrap();
        }
        let mut holder = db.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM agent_sign_ins_under_way FOR UPDATE")
            .execute(&mut *holder)
            .await
            .unwrap();
        let meanwhile = async {
            assert!(testing::some_statement_waits_for_a_lock(&db).await);
            let free: Vec<i32> =
                sqlx::query_scalar("SELECT 1 FROM agent_sessions FOR UPDATE SKIP LOCKED")
                    .fetch_all(&mut *holder)
                    .await
                    .unwrap();
            assert_eq!(free.len(), 1, "the session is not taken yet: {switch}");
            holder.commit().await.unwrap();
        };
        tokio::join!(change(switch), meanwhile);
    }
}

/// Those whose time has passed are deleted, as the ended sessions are, and so are the tries; the others stay.
#[sqlx::test]
async fn sign_ins_whose_time_has_passed_are_deleted(db: PgPool) {
    add_ada(&db).await;
    let state = AppState::for_tests(&db);
    let bo = Recording::command_line();
    let turn = crate::passwords::turn_for_tests().await;
    let bo = crate::agents::add(&db, turn, bo, "bo@northgate.test", "Bo", None, Some(GIVEN))
        .await
        .unwrap()
        .id;
    let clock = state.session_limits.clock();
    let first = under_way(&state, ADA, GIVEN).await;
    choose(&first, "short").await;
    clock.advance(Duration::from_secs(5 * 60));
    let later = under_way(&state, ADA, GIVEN).await;
    let bos = under_way(&state, "bo@northgate.test", GIVEN).await;
    choose(&bos, "short").await;
    clock.advance(Duration::from_secs(5 * 60));
    crate::sign_in_under_way::forget_ended(&db, clock.now()).await;
    assert_eq!(how_many(&db).await, 2);
    let tried: Vec<Uuid> = sqlx::query_scalar("SELECT agent_id FROM agent_sign_in_tries")
        .fetch_all(&db)
        .await
        .unwrap();
    assert_eq!(tried, [bo], "Ada's only try was ten minutes ago");
    assert_eq!(choose(&later, CHOSEN).await.0, StatusCode::NO_CONTENT);
}
