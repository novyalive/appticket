//! Two-step sign-in (docs/domain-rules.md, "Signing in"; ADR 0024): an agent sets up an authenticator app from
//! their account, and from then on no password of theirs opens a session without a code.

use std::time::Duration;

use axum::http::{StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::known_browser::{Browser, another_address};
use super::own_password::{ADA, ADAS_PASSWORD, add_ada, another_session};
use super::security_record::{OFFICE, RECORD, all_entries, identity, refuse_entries, told};
use super::security_record_commands::run;
use super::sign_in_under_way::{CHOSEN, GIVEN, asked_for};
use super::{Client, Logs, with_identity_provider};
use crate::authenticator_app::AppKey;
use crate::http::AppState;
use crate::installation_key::InstallationKey;
use crate::secret;

pub(super) const OWN: &str = "/api/session/two-step-sign-in";
const SETUP: &str = "/api/session/two-step-sign-in/setup";
const CODE: &str = "/api/session/under-way/code";
pub(super) const PASSWORD: &str = "/api/session/under-way/password";
pub(super) const STEP: Duration = Duration::from_secs(30);

/// An agent's authenticator app, which makes its codes by the clock of the core's sessions.
pub(super) struct App {
    pub(super) key: AppKey,
    pub(super) state: AppState,
}

impl App {
    /// The code it shows now.
    pub(super) fn shows(&self) -> String {
        self.key.code_at(self.state.session_limits.now())
    }

    /// The code it shows once the one of now has gone.
    pub(super) fn shows_next(&self) -> String {
        later(&self.state, STEP);
        self.shows()
    }
}

/// Moves on the clock that codes, sessions and sign-ins under way go by.
pub(super) fn later(state: &AppState, by: Duration) {
    state.session_limits.clock().advance(by);
}

/// Moves on the clock of the limits past their window, after which no failure counts.
pub(super) fn a_window_later(state: &AppState) {
    (state.sign_in_limits.clock()).advance(Duration::from_secs(15 * 60));
}

/// A core with Ada, and the browser she is signed in with.
pub(super) async fn core_with_ada(db: &PgPool) -> (AppState, Browser) {
    add_ada(db).await;
    let state = AppState::for_tests(db);
    let ada = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    (state, ada)
}

impl Browser {
    /// Sends `body` with a POST from an address that nothing else comes from.
    pub(super) async fn posts(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        let (status, _, body) = self.sends(&another_address(), "POST", uri, body).await;
        (status, body)
    }

    pub(super) async fn reads(&self, uri: &str) -> (StatusCode, Value) {
        let (status, _, body) = self.sends(OFFICE, "GET", uri, Value::Null).await;
        (status, body)
    }

    pub(super) async fn is_signed_in(&self) -> bool {
        self.reads("/api/session").await.0 == StatusCode::OK
    }

    /// Begins to set up an app: what it answers, which has the app's key.
    pub(super) async fn begins(&self, state: &AppState) -> (App, String) {
        let body = json!({"current_password": ADAS_PASSWORD});
        let (status, setup) = self.posts(SETUP, body).await;
        assert_eq!(status, StatusCode::OK, "{setup}");
        let app = App {
            key: AppKey::read(setup["key"].as_str().unwrap()),
            state: state.clone(),
        };
        (app, setup["id"].as_str().unwrap().to_owned())
    }

    pub(super) async fn proves(&self, setup: &str, code: &str) -> (StatusCode, Value) {
        let uri = format!("{SETUP}/{setup}/code");
        self.posts(&uri, json!({"code": code})).await
    }

    pub(super) async fn confirms(&self, setup: &str) -> (StatusCode, Value) {
        self.posts(&format!("{SETUP}/{setup}/confirmation"), Value::Null)
            .await
    }

    /// Sets up two-step sign-in: the app, and the recovery codes.
    pub(super) async fn sets_up(&self, state: &AppState) -> (App, Vec<String>) {
        let (app, setup) = self.begins(state).await;
        let codes = proved(self.proves(&setup, &app.shows()).await);
        assert_eq!(self.confirms(&setup).await.0, StatusCode::NO_CONTENT);
        (app, codes)
    }

    /// Gives the right password of `email`, after which a code is asked for and nobody is signed in.
    pub(super) async fn is_asked_for_a_code(&self, email: &str, password: &str) {
        let body = json!({"email": email, "password": password});
        let (status, answer) = self.posts("/api/session", body).await;
        let asked = json!({"next_step": "give_code"});
        assert_eq!((status, answer), (StatusCode::OK, asked));
        assert!(!self.is_signed_in().await, "the password alone");
    }

    pub(super) async fn gives(&self, code: &str) -> (StatusCode, Value) {
        self.posts(CODE, json!({"code": code})).await
    }
}

/// An agent who has the recovery codes of an app and has not confirmed it yet: their session, the address that
/// confirms it, and a recovery code.
pub(super) async fn with_an_app_proved(
    api: &Client,
    email: &str,
) -> (Uuid, Client, String, String) {
    let db = &api.state.db;
    let turn = crate::passwords::turn_for_tests().await;
    let by = crate::security_record::Recording::command_line();
    let added = crate::agents::add(db, turn, by, email, "New", None, Some(ADAS_PASSWORD)).await;
    crate::agents::count_password_as_chosen(db, email).await;
    let session = another_session(api, email, ADAS_PASSWORD).await;
    let body = json!({"current_password": ADAS_PASSWORD});
    let setup = session.does("POST", SETUP, body, StatusCode::OK).await;
    let key = AppKey::read(setup["key"].as_str().unwrap());
    let uri = format!("{SETUP}/{}", setup["id"].as_str().unwrap());
    let body = json!({"code": key.code_at(api.state.session_limits.now())});
    let codes = session
        .call("POST", &format!("{uri}/code"), Some(body))
        .await;
    let recovery = proved(codes).swap_remove(0);
    let confirmation = format!("{uri}/confirmation");
    (added.unwrap().id, session, confirmation, recovery)
}

/// An agent with two-step sign-in who has given their password: the browser where a code is asked for, and a
/// recovery code.
pub(super) async fn asked_for_a_code(api: &Client, email: &str) -> (Uuid, Client, String) {
    let (agent, session, confirmation, recovery) = with_an_app_proved(api, email).await;
    let (status, _) = session.call("POST", &confirmation, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    (
        agent,
        asked_for(&api.state, "give_code", email, ADAS_PASSWORD).await,
        recovery,
    )
}

/// The recovery codes that proving an app answered with.
pub(super) fn proved((status, body): (StatusCode, Value)) -> Vec<String> {
    assert_eq!(status, StatusCode::OK, "{body}");
    let codes = body["recovery_codes"].as_array().unwrap();
    (codes.iter())
        .map(|code| code.as_str().unwrap().to_owned())
        .collect()
}

/// Asserts that an answer is the refusal of a wrong code.
pub(super) fn assert_wrong((status, body): (StatusCode, Value), why: &str) {
    assert_eq!(status, StatusCode::FORBIDDEN, "{why}: {body}");
    assert_eq!(body["code"], "wrong_code", "{why}");
}

pub(super) fn key(digits: &str) -> InstallationKey {
    InstallationKey::read(secret::InstallationKey::given(digits)).unwrap()
}

/// Every sign-in with the password asks for a code from then on, the browser a known one or not.
#[sqlx::test]
async fn a_sign_in_asks_for_a_code_once_the_app_is_set_up(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let off = json!({
        "on": false, "set_up_at": null, "recovery_codes_left": 0, "key_works": true,
        "app_can_be_set_up": true,
    });
    assert_eq!(ada.reads(OWN).await, (StatusCode::OK, off));
    let (app, codes) = ada.sets_up(&state).await;
    let now = state.session_limits.now();
    let now = now.format(&time::format_description::well_known::Rfc3339);
    let on = json!({
        "on": true, "set_up_at": now.unwrap(), "recovery_codes_left": 10, "key_works": true,
        "app_can_be_set_up": true,
    });
    assert_eq!(ada.reads(OWN).await, (StatusCode::OK, on));
    let mut different = codes.clone();
    different.sort();
    different.dedup();
    assert_eq!(different.len(), 10);

    let elsewhere = Browser::new(&state);
    for browser in [&ada, &elsewhere, &ada] {
        browser.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
        let taken = json!({"next_step": null, "recovery_codes_left": null, "key_works": true});
        let answer = browser.gives(&app.shows_next()).await;
        assert_eq!(answer, (StatusCode::OK, taken));
        assert!(browser.is_signed_in().await);
    }
}

/// Until the agent confirms that they have the recovery codes the password is enough, and the record says
/// nothing.
#[sqlx::test]
async fn setting_up_without_finishing_changes_nothing(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let api = Client::new(&db).await;
    let before = all_entries(&api).await.len();
    let elsewhere = Browser::known(&state, ADA, ADAS_PASSWORD).await;

    let (app, setup) = ada.begins(&state).await;
    let (status, body) = ada.confirms(&setup).await;
    assert_eq!(status, StatusCode::CONFLICT, "nothing is proved yet");
    assert_eq!(body["code"], "app_setup_ended");
    assert_wrong(ada.proves(&setup, "123 45").await, "no code of an app");
    proved(ada.proves(&setup, &app.shows()).await);

    assert_eq!(ada.reads(OWN).await.1["on"], false);
    assert!(elsewhere.is_signed_in().await);
    Browser::known(&state, ADA, ADAS_PASSWORD).await;
    let entries = all_entries(&api).await.split_off(before);
    let signed_in = ("agent.signed_in", "Ada", "Ada");
    assert_eq!(told(&entries), [signed_in, signed_in]);
}

/// The recovery codes are those of the last proof: the ones shown before it count for nothing, and the code
/// that proved the app is not taken at a sign-in.
#[sqlx::test]
async fn an_app_proved_again_has_other_recovery_codes(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, setup) = ada.begins(&state).await;
    let first = app.shows();
    let lost = proved(ada.proves(&setup, &first).await);
    assert_wrong(ada.proves(&setup, &first).await, "the same code again");
    let last = app.shows_next();
    let kept = proved(ada.proves(&setup, &last).await);
    assert_eq!(ada.confirms(&setup).await.0, StatusCode::NO_CONTENT);

    ada.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    assert_wrong(ada.gives(&lost[0]).await, "a list that was replaced");
    assert_wrong(ada.gives(&last).await, "the code that proved the app");
    assert_eq!(ada.gives(&kept[0]).await.0, StatusCode::OK);
}

/// What is being set up is of the session it is made in, of its agent, and lasts 30 minutes; beginning again
/// ends the one before.
#[sqlx::test]
async fn a_setup_ends_with_its_time_and_when_another_begins(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let elsewhere = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    let (app, setup) = ada.begins(&state).await;
    let ended = async |browser: &Browser, setup: &str, code: &str, why: &str| {
        for (status, body) in [
            browser.proves(setup, code).await,
            browser.confirms(setup).await,
        ] {
            assert_eq!(status, StatusCode::CONFLICT, "{why}: {body}");
            assert_eq!(body["code"], "app_setup_ended", "{why}");
        }
    };
    ended(&elsewhere, &setup, &app.shows(), "another session").await;
    let made_up = Uuid::new_v4().to_string();
    ended(&ada, &made_up, &app.shows(), "no setup").await;
    proved(ada.proves(&setup, &app.shows()).await);

    let (again, second) = ada.begins(&state).await;
    ended(&ada, &setup, &app.shows_next(), "another has begun").await;
    later(&state, Duration::from_secs(29 * 60 + 29));
    proved(ada.proves(&second, &again.shows()).await);
    later(&state, Duration::from_secs(1));
    ended(&ada, &second, &again.shows_next(), "30 minutes passed").await;
    assert_eq!(ada.reads(OWN).await.1["on"], false);

    let count = "SELECT count(*) FROM agent_app_setups";
    let now = state.session_limits.now();
    crate::two_step_sign_in::forget_ended_changes(&db, now).await;
    let left: i64 = sqlx::query_scalar(count).fetch_one(&db).await.unwrap();
    assert_eq!(left, 0);
}

/// It ends the agent's other sessions and their sign-ins under way, in which nobody was asked for a code.
#[sqlx::test]
async fn setting_it_up_ends_what_was_open_without_it(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let elsewhere = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    // Opened by the password before, and left at the choice of another.
    sqlx::query("UPDATE agents SET password_to_replace = true WHERE email = $1")
        .bind(ADA)
        .execute(&db)
        .await
        .unwrap();
    let choosing = Browser::new(&state);
    assert_eq!(choosing.tries(ADA, ADAS_PASSWORD).await, StatusCode::OK);

    ada.sets_up(&state).await;
    assert!(ada.is_signed_in().await);
    assert!(!elsewhere.is_signed_in().await);
    let chosen = json!({"new_password": CHOSEN});
    let (status, _, _) = choosing.sends(OFFICE, "PUT", PASSWORD, chosen).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// Each code is taken once, whichever the browser, and while it is shown or one step before or after.
#[sqlx::test]
async fn a_code_is_taken_once_and_within_one_step(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, _) = ada.sets_up(&state).await;
    let elsewhere = Browser::new(&state);

    let code = app.shows_next();
    ada.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    assert_eq!(ada.gives(&code).await.0, StatusCode::OK);
    for browser in [&ada, &elsewhere] {
        browser.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
        assert_wrong(browser.gives(&code).await, "taken already");
        assert!(!browser.is_signed_in().await);
    }

    let older = app.shows_next();
    later(&state, 2 * STEP);
    assert_wrong(ada.gives(&older).await, "two steps old");
    let now = state.session_limits.now();
    let newer = app.key.code_at(now + 2 * STEP);
    assert_wrong(ada.gives(&newer).await, "two steps early");

    let just_gone = app.key.code_at(now - STEP);
    assert_eq!(ada.gives(&just_gone).await.0, StatusCode::OK);
    elsewhere.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    let early = app.key.code_at(now + STEP);
    assert_eq!(elsewhere.gives(&early).await.0, StatusCode::OK);
    // One that comes before the last taken is not, though nobody gave it.
    ada.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    assert_wrong(ada.gives(&app.shows()).await, "before the last one");
}

/// Two requests that bring one code at once, in two sign-ins or in the same, open one session.
#[sqlx::test]
async fn a_code_brought_twice_at_once_opens_one_session(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, recovery) = ada.sets_up(&state).await;
    let (one, other) = (Browser::new(&state), Browser::new(&state));
    for code in [app.shows_next(), recovery[0].clone()] {
        for browser in [&one, &other] {
            browser.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
        }
        let (first, second) = tokio::join!(one.gives(&code), other.gives(&code));
        let mut answers = [first.0, second.0];
        answers.sort();
        assert_eq!(answers, [StatusCode::OK, StatusCode::FORBIDDEN]);
        assert!(one.is_signed_in().await != other.is_signed_in().await);
    }

    // In one sign-in, each with a code that is right.
    one.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    let (code, sessions) = (app.shows_next(), how_many_sessions(&db).await);
    let (first, second) = tokio::join!(one.gives(&code), one.gives(&recovery[1]));
    let mut answers = [first.0, second.0];
    answers.sort();
    assert_eq!(answers, [StatusCode::OK, StatusCode::UNAUTHORIZED]);
    assert_eq!(how_many_sessions(&db).await, sessions + 1);
}

pub(super) async fn how_many_sessions(db: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM agent_sessions")
        .fetch_one(db)
        .await
        .unwrap()
}

/// A recovery code signs in once, however it is typed, and the agent reads how many are left.
#[sqlx::test]
async fn a_recovery_code_works_once_and_says_how_many_are_left(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (_, codes) = ada.sets_up(&state).await;
    let typed = [
        codes[0].clone(),
        codes[1].to_lowercase().replace('-', " "),
        format!(" {}\n", codes[2].replace('-', "")),
    ];
    for (used, code) in typed.iter().enumerate() {
        ada.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
        let left = json!({"next_step": null, "recovery_codes_left": 9 - used, "key_works": true});
        assert_eq!(ada.gives(code).await, (StatusCode::OK, left), "{code}");
        assert_eq!(ada.reads(OWN).await.1["recovery_codes_left"], 9 - used);
    }
    ada.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    assert_wrong(ada.gives(&codes[0]).await, "used already");
    for no_code in ["", "-", "AAAA-AAAA-AAAA-AAAA", "ＡＡＡＡ"] {
        assert_wrong(ada.gives(no_code).await, no_code);
    }
}

/// Wrong codes are failed sign-ins of the account: past the limit even the right one is refused, and the
/// password too, in that browser and not in one the agent has signed in with before.
#[sqlx::test]
async fn wrong_codes_count_as_failed_sign_ins_of_the_account(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, recovery) = ada.sets_up(&state).await;
    let elsewhere = Browser::new(&state);
    assert_eq!(
        elsewhere.tries(ADA, "a guess").await,
        StatusCode::UNAUTHORIZED
    );
    elsewhere.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    for n in 2..=9 {
        assert_wrong(elsewhere.gives("000000").await, &n.to_string());
    }
    for code in [app.shows_next(), recovery[0].clone()] {
        let (status, headers, _) = elsewhere
            .sends(OFFICE, "POST", CODE, json!({"code": code}))
            .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(headers.contains_key(header::RETRY_AFTER));
    }
    elsewhere.is_refused(ADA).await;
    assert!(!elsewhere.is_signed_in().await);

    ada.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    assert_eq!(ada.gives(&app.shows_next()).await.0, StatusCode::OK);

    a_window_later(&state);
    elsewhere.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    assert_eq!(elsewhere.gives(&recovery[0]).await.0, StatusCode::OK);
}

/// They count from the address as well, over several accounts.
#[sqlx::test]
async fn wrong_codes_count_as_failed_sign_ins_from_the_address(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, _) = ada.sets_up(&state).await;
    for n in 1..=9 {
        // Each on an account of its own, so that only the address is near its limit.
        let guess = json!({"email": format!("agent{n}@northgate.test"), "password": "a guess"});
        if n < 9 {
            let (status, _, _) = ada.sends(OFFICE, "POST", "/api/session", guess).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
    }
    ada.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    let from_office = async |code: &str| {
        let body = json!({"code": code});
        ada.sends(OFFICE, "POST", CODE, body).await.0
    };
    assert_eq!(from_office("000000").await, StatusCode::FORBIDDEN);
    let right = app.shows_next();
    assert_eq!(from_office(&right).await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(ada.gives(&right).await.0, StatusCode::OK);
}

/// The right password with a code left is no failure and clears none; the sign-in completed clears those of
/// its browser.
#[sqlx::test]
async fn only_the_code_clears_the_failures(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, _) = ada.sets_up(&state).await;
    for _ in 0..4 {
        for _ in 0..2 {
            assert_eq!(ada.tries(ADA, "a guess").await, StatusCode::UNAUTHORIZED);
        }
        ada.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    }
    // Eight, and the ninth is the last that is looked at.
    assert_eq!(ada.gives(&app.shows_next()).await.0, StatusCode::OK);
    for _ in 0..9 {
        assert_eq!(ada.tries(ADA, "a guess").await, StatusCode::UNAUTHORIZED);
    }
    ada.is_refused(ADA).await;
}

/// Over all the sign-ins of an agent, as for every step: what is looked at has an end also where the limits of
/// each browser are not reached. Those the limits refuse are none of them.
#[sqlx::test]
async fn codes_are_tried_twenty_times_in_ten_minutes(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, _) = ada.sets_up(&state).await;
    let elsewhere = Browser::new(&state);
    elsewhere.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    for n in 1..=15 {
        let expected = match n {
            1..=9 => StatusCode::FORBIDDEN,
            _ => StatusCode::TOO_MANY_REQUESTS,
        };
        assert_eq!(elsewhere.gives("000000").await.0, expected, "{n}");
    }
    a_window_later(&state);
    for n in 10..=18 {
        assert_wrong(elsewhere.gives("000000").await, &n.to_string());
    }
    a_window_later(&state);
    for n in 19..=20 {
        assert_wrong(elsewhere.gives("000000").await, &n.to_string());
    }
    let right = app.shows_next();
    let (status, body) = elsewhere.gives(&right).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "Too many tries: try again later.");

    later(&state, Duration::from_secs(10 * 60));
    elsewhere.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    let status = elsewhere.gives(&app.shows_next()).await.0;
    assert_eq!(status, StatusCode::OK);
}

/// A step that is not the next one is refused and counts as no try, so that it takes none of those that the agent
/// has for the one that is.
#[sqlx::test]
async fn a_step_out_of_its_turn_takes_no_try(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, recovery) = ada.sets_up(&state).await;
    let set = ["agent", "set-password", ADA, "--password", GIVEN];
    run(&db, &set).await.unwrap();
    ada.is_asked_for_a_code(ADA, GIVEN).await;
    let choose = async || {
        let body = json!({"new_password": CHOSEN});
        ada.sends(&another_address(), "PUT", PASSWORD, body).await.0
    };
    for _ in 0..20 {
        assert_eq!(choose().await, StatusCode::CONFLICT);
    }
    assert_eq!(ada.gives(&app.shows_next()).await.0, StatusCode::OK);
    for _ in 0..20 {
        assert_eq!(ada.gives(&recovery[0]).await.0, StatusCode::CONFLICT);
    }
    assert_eq!(choose().await, StatusCode::NO_CONTENT);
    assert_eq!(ada.reads(OWN).await.1["recovery_codes_left"], 10);
}

/// What is shown once is kept by no cache.
#[sqlx::test]
async fn no_cache_keeps_the_app_s_key_or_the_recovery_codes(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let body = json!({"current_password": ADAS_PASSWORD});
    let (status, headers, setup) = ada.sends(OFFICE, "POST", SETUP, body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let key = AppKey::read(setup["key"].as_str().unwrap());
    let uri = format!("{SETUP}/{}/code", setup["id"].as_str().unwrap());
    let code = json!({"code": key.code_at(state.session_limits.now())});
    let (status, headers, _) = ada.sends(OFFICE, "POST", &uri, code).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
}

/// A password given by someone else is replaced after the code: with the password alone nothing is changed,
/// and whoever resets it, from the command line too, does not take two-step sign-in away.
#[sqlx::test]
async fn a_password_given_by_someone_else_is_replaced_after_the_code(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, recovery) = ada.sets_up(&state).await;
    let choose = async || {
        let body = json!({"new_password": CHOSEN});
        ada.sends(&another_address(), "PUT", PASSWORD, body).await
    };
    for code in [app.shows_next(), recovery[0].clone()] {
        let set = ["agent", "set-password", ADA, "--password", GIVEN];
        run(&db, &set).await.unwrap();
        ada.is_asked_for_a_code(ADA, GIVEN).await;
        let (status, _, body) = choose().await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(!ada.is_signed_in().await);

        let (status, answer) = ada.gives(&code).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["next_step"], "choose_password");
        let of_recovery = code == recovery[0];
        let left = of_recovery.then_some(9);
        assert_eq!(answer["recovery_codes_left"], json!(left));
        assert!(!ada.is_signed_in().await, "a password is to be chosen");
        let (status, _) = ada.gives(&recovery[1]).await;
        assert_eq!(status, StatusCode::CONFLICT, "the code was given");
        assert_eq!(choose().await.0, StatusCode::NO_CONTENT);
        assert!(ada.is_signed_in().await);
        ada.is_asked_for_a_code(ADA, CHOSEN).await;
    }
    assert_eq!(ada.gives(&recovery[1]).await.0, StatusCode::OK);
}

/// Nor does an Administrator who resets the password, the agent who changes it, or a deactivation.
#[sqlx::test]
async fn no_change_of_the_agent_takes_the_code_away(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (_, recovery) = ada.sets_up(&state).await;
    let body = json!({"current_password": ADAS_PASSWORD, "new_password": CHOSEN});
    let changed = ada.sends(OFFICE, "PUT", "/api/session/password", body);
    assert_eq!(changed.await.0, StatusCode::NO_CONTENT);
    ada.is_asked_for_a_code(ADA, CHOSEN).await;

    let api = Client::new(&db).await;
    let id: Uuid = sqlx::query_scalar("SELECT id FROM agents WHERE email = $1")
        .bind(ADA)
        .fetch_one(&db)
        .await
        .unwrap();
    for done in ["deactivate", "reactivate"] {
        let uri = format!("/api/admin/agents/{id}/{done}");
        assert!(api.call("POST", &uri, None).await.0.is_success(), "{done}");
    }
    let (status, _) = ada.gives(&recovery[0]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "it ended with the agent");
    ada.is_asked_for_a_code(ADA, CHOSEN).await;

    let uri = format!("/api/admin/agents/{id}/password");
    let given = api.call("POST", &uri, None).await.1;
    let given = given["password"].as_str().unwrap();
    ada.is_asked_for_a_code(ADA, given).await;
}

/// The password is asked for, and a wrong one is a failed sign-in, as when it is changed.
#[sqlx::test]
async fn setting_it_up_asks_for_the_password(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let guess = async || {
        ada.posts(SETUP, json!({"current_password": "a guess"}))
            .await
    };
    for _ in 0..9 {
        let (status, body) = guess().await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "The current password is wrong.");
    }
    let right = json!({"current_password": ADAS_PASSWORD});
    let (status, _) = ada.posts(SETUP, right).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    a_window_later(&state);
    ada.sets_up(&state).await;
    let (status, body) = guess().await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "two_step_already_on");
}

/// Without a local password there is nothing to add a step to: it is refused, and whoever signs in through the
/// identity provider is asked for no code, though they have set it up for their password.
#[sqlx::test]
async fn whoever_signs_in_through_the_identity_provider_is_asked_for_no_code(db: PgPool) {
    add_ada(&db).await;
    let state = with_identity_provider(&db, "https://login.example.com/realms/staff");
    let through_provider = async |subject: &str, email: &str| {
        let by = crate::actor::Actor::core_on_request(OFFICE.parse().unwrap());
        let now = crate::auth::tests::now();
        let who = identity(subject, email, true);
        let token = crate::identities::sign_in(&db, state.recording(&by), &who, now)
            .await
            .unwrap()
            .unwrap();
        Client::with_cookie(state.clone(), &format!("hd_session={token}"))
    };
    let ada = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    ada.sets_up(&state).await;
    let signed_in = through_provider("sub-ada", ADA).await;
    assert_eq!(signed_in.get("/api/session").await["email"], ADA);
    Browser::new(&state)
        .is_asked_for_a_code(ADA, ADAS_PASSWORD)
        .await;

    let vera = crate::auth::tests::agent_without_local_password(&db, "vera@northgate.test").await;
    let vera = crate::auth::tests::open_session(
        &db,
        vera,
        crate::auth::OpenedWith::OpenIdConnect,
        crate::auth::tests::now(),
    );
    let vera = format!("hd_session={}", vera.await.unwrap());
    let vera = Client::with_cookie(state.clone(), &vera);
    let any = json!({"current_password": "any password at all"});
    let (status, body) = vera.call("POST", SETUP, Some(any)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let why = body["error"].as_str().unwrap();
    assert!(why.contains("no local password"), "{why}");
}

/// Without the key the app's was encrypted with, its codes are refused, with why, and never skipped: a
/// recovery code still signs in. That is no failure of the agent's.
#[sqlx::test]
async fn without_the_installation_s_key_the_codes_of_the_app_are_refused(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, recovery) = ada.sets_up(&state).await;
    let none = InstallationKey::read(secret::InstallationKey::default()).unwrap();
    let another = key(&"a1".repeat(32));
    for (n, installation_key) in [none, another.clone()].into_iter().enumerate() {
        let state = AppState {
            installation_key,
            ..state.clone()
        };
        let browser = Browser::new(&state);
        browser.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
        let code = app.shows_next();
        // More than the tries of ten minutes: what is not checked is none.
        for _ in 0..21 {
            let (status, body) = browser.gives(&code).await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(body["code"], "app_codes_not_checked");
            let why = body["error"].as_str().unwrap();
            assert!(why.contains("use a recovery code"), "{why}");
        }
        assert!(!browser.is_signed_in().await);
        let left = json!({"next_step": null, "recovery_codes_left": 9 - n, "key_works": false});
        assert_eq!(browser.gives(&recovery[n]).await, (StatusCode::OK, left));
        let now = browser.reads(OWN).await.1;
        assert_eq!(
            (&now["on"], &now["key_works"]),
            (&json!(true), &json!(false))
        );
        later(&state, Duration::from_secs(10 * 60));
    }

    // Also once another has taken its place, which then works for whoever sets it up.
    let by = crate::security_record::Recording::command_line();
    assert!(another.replace(&db, by).await.unwrap());
    let state = AppState {
        installation_key: another,
        ..state
    };
    let browser = Browser::new(&state);
    browser.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    let (_, body) = browser.gives(&app.shows_next()).await;
    assert_eq!(body["code"], "app_codes_not_checked");
    assert_eq!(browser.gives(&recovery[2]).await.0, StatusCode::OK);
    assert_eq!(browser.reads(OWN).await.1["key_works"], false);
}

/// It is not set up without the key in use, and the password is not asked for; one that goes, or another that
/// takes its place, while an app is being set up turns nothing on.
#[sqlx::test]
async fn it_is_set_up_only_with_the_installation_s_key(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, setup) = ada.begins(&state).await;
    proved(ada.proves(&setup, &app.shows()).await);

    let none = InstallationKey::read(secret::InstallationKey::default()).unwrap();
    for installation_key in [none, key(&"a1".repeat(32))] {
        let without = Browser::known(
            &AppState {
                installation_key,
                ..state.clone()
            },
            ADA,
            ADAS_PASSWORD,
        )
        .await;
        assert_eq!(without.reads(OWN).await.1["key_works"], false);
        let guess = json!({"current_password": "a guess"});
        let (status, body) = without.posts(SETUP, guess).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["code"], "installation_key_not_working");
    }

    let by = crate::security_record::Recording::command_line();
    assert!(key(&"a1".repeat(32)).replace(&db, by).await.unwrap());
    let (status, body) = ada.confirms(&setup).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "installation_key_not_working");
    assert_eq!(ada.reads(OWN).await.1["on"], false);
}

/// Confirmed twice at once, or in two sessions at once, it is set up once; and the one that is counts.
#[sqlx::test]
async fn set_up_twice_at_once_it_is_on_once(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let elsewhere = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    let (app, setup) = ada.begins(&state).await;
    let (other_app, other) = elsewhere.begins(&state).await;
    proved(ada.proves(&setup, &app.shows()).await);
    proved(elsewhere.proves(&other, &other_app.shows()).await);

    let (one, two, three) = tokio::join!(
        ada.confirms(&setup),
        ada.confirms(&setup),
        elsewhere.confirms(&other),
    );
    let mut answers = [one.0, two.0, three.0];
    answers.sort();
    assert_eq!(answers[0], StatusCode::NO_CONTENT);
    assert!(answers[1..].iter().all(|answer| !answer.is_success()));
    let (signed_in, app) = match three.0 {
        StatusCode::NO_CONTENT => (&elsewhere, other_app),
        _ => (&ada, app),
    };
    assert!(signed_in.is_signed_in().await);
    assert_eq!(how_many_sessions(&db).await, 1);
    assert_eq!(signed_in.reads(OWN).await.1["recovery_codes_left"], 10);
    signed_in.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    let status = signed_in.gives(&app.shows_next()).await.0;
    assert_eq!(status, StatusCode::OK);
}

/// A sign-in with the password while the setup is being confirmed opens no session that stays: it comes
/// before, and ends with the others, or after, and is asked for a code.
#[sqlx::test]
async fn a_sign_in_as_the_setup_is_confirmed_leaves_no_session_without_a_code(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, setup) = ada.begins(&state).await;
    proved(ada.proves(&setup, &app.shows()).await);
    let browsers: Vec<Browser> = (0..4).map(|_| Browser::new(&state)).collect();
    let (confirmed, ..) = tokio::join!(
        ada.confirms(&setup),
        browsers[0].tries(ADA, ADAS_PASSWORD),
        browsers[1].tries(ADA, ADAS_PASSWORD),
        browsers[2].tries(ADA, ADAS_PASSWORD),
        browsers[3].tries(ADA, ADAS_PASSWORD),
    );
    assert_eq!(confirmed.0, StatusCode::NO_CONTENT);
    for browser in &browsers {
        assert!(!browser.is_signed_in().await);
    }
    assert!(ada.is_signed_in().await);
}

/// The record tells of the setup, of a wrong code and of a recovery code, each in the same change; without the
/// entry nothing is changed.
#[sqlx::test]
async fn the_record_tells_of_two_step_sign_in(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let api = Client::new(&db).await;
    let before = all_entries(&api).await.len();
    let (app, setup) = ada.begins(&state).await;
    let recovery = proved(ada.proves(&setup, &app.shows()).await);
    refuse_entries(&db, true).await;
    assert!(ada.confirms(&setup).await.0.is_server_error());
    assert_eq!(ada.reads(OWN).await.1["on"], false);
    refuse_entries(&db, false).await;
    assert_eq!(ada.confirms(&setup).await.0, StatusCode::NO_CONTENT);

    ada.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    assert_wrong(ada.gives("000000").await, "a guess");
    refuse_entries(&db, true).await;
    assert!(ada.gives(&recovery[0]).await.0.is_server_error());
    assert!(ada.gives("000000").await.0.is_server_error());
    refuse_entries(&db, false).await;
    assert_eq!(ada.gives(&recovery[0]).await.0, StatusCode::OK);

    let entries = all_entries(&api).await.split_off(before);
    assert_eq!(
        told(&entries),
        [
            ("agent.two_step_set_up", "Ada", "Ada"),
            ("agent.signed_out", "Ada", "Ada"),
            ("agent.sign_in_code_failed", "nobody", "Ada"),
            ("agent.recovery_code_used", "Ada", "Ada"),
            ("agent.signed_in", "Ada", "Ada"),
        ]
    );
    let after: Vec<&Value> = entries.iter().map(|entry| &entry["after"]).collect();
    let left = json!({"recovery_codes_left": 9});
    let null = &Value::Null;
    assert_eq!(after, [null, null, null, &left, null]);
    assert!(entries.iter().all(|entry| entry["address"].is_string()));
    assert_eq!(entries[4]["sign_in_method"], "password");
}

/// The key of the app and the codes are in no log, no entry and no answer once they were shown, and the
/// database has them only encrypted or as hashes.
#[sqlx::test]
async fn neither_the_app_s_key_nor_the_codes_are_told_again(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let (state, ada) = core_with_ada(&db).await;
    let api = Client::new(&db).await;
    let (app, recovery) = ada.sets_up(&state).await;
    let codes = [app.shows_next(), recovery[0].clone(), "987 654".to_owned()];
    for code in &codes {
        ada.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
        ada.gives(code).await;
    }
    let (status, mut told) = ada.reads(OWN).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the last was wrong");
    ada.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    ada.gives(&recovery[1]).await;
    // What is shown to move to another app, and the recovery codes made anew, before they are kept and after.
    let move_to = format!("{OWN}/move");
    let (_, moving) = ada.posts(&move_to, json!({"code": recovery[2]})).await;
    let make = format!("{OWN}/recovery-codes");
    let (_, unkept) = ada.posts(&make, json!({"code": recovery[3]})).await;
    let other = AppKey::read(moving["key"].as_str().unwrap());
    let others = proved((StatusCode::OK, unkept));
    for uri in [OWN, "/api/session"] {
        told[uri] = ada.reads(uri).await.1;
    }
    told[RECORD] = json!(all_entries(&api).await);
    told["agents"] = api.get("/api/admin/agents").await;
    let mut kept = vec![told.to_string(), logs.text()];
    for table in [
        "agent_sign_in_methods",
        "agent_recovery_codes",
        "agent_app_setups",
        "agent_new_recovery_codes",
        "security_record",
    ] {
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT t::text FROM {table} t"
        )))
        .fetch_all(&db)
        .await
        .unwrap();
        kept.extend(rows);
    }
    let written = app.key.written();
    let plain = [
        written.clone(),
        hex::encode(app.key.bytes()),
        other.written(),
        hex::encode(other.bytes()),
        codes[0].clone(),
        "987654".to_owned(),
    ];
    let recovery =
        (recovery.iter().chain(&others)).flat_map(|code| [code.clone(), code.replace('-', "")]);
    for secret in plain.into_iter().chain(recovery) {
        for text in &kept {
            assert!(!text.contains(&secret), "{secret} in {text}");
        }
    }
}

/// An agent's password changed in their account, with two-step sign-in being set up in the same session, leaves
/// the setup as it is; taken away by another agent meanwhile, there is nothing to confirm.
#[sqlx::test]
async fn a_setup_rests_on_a_local_password(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, setup) = ada.begins(&state).await;
    proved(ada.proves(&setup, &app.shows()).await);
    let id: Uuid = sqlx::query_scalar("SELECT id FROM agents WHERE email = $1")
        .bind(ADA)
        .fetch_one(&db)
        .await
        .unwrap();
    // Signed in through the identity provider, which the password's end leaves.
    sqlx::query("UPDATE agent_sessions SET opened_with = 'openid_connect' WHERE agent_id = $1")
        .bind(id)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("UPDATE agents SET password_hash = NULL WHERE id = $1")
        .bind(id)
        .execute(&db)
        .await
        .unwrap();
    let (status, body) = ada.confirms(&setup).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(ada.reads(OWN).await.1["on"], false);
}
