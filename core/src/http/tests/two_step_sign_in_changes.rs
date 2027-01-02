//! Two-step sign-in once it is on (docs/domain-rules.md, "Signing in"): an agent moves to another app, makes new
//! recovery codes or removes it, each with a code, and whoever manages agents, or runs the server, resets a
//! colleague's.

use std::time::Duration;

use axum::http::{StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::known_browser::{Browser, another_address};
use super::own_password::{ADA, ADAS_PASSWORD, add_ada};
use super::security_record::{OFFICE, all_entries, identity, refuse_entries, told};
use super::security_record_commands::{printed, run};
use super::sign_in_under_way::{CHOSEN, GIVEN};
use super::two_step_sign_in::{
    App, OWN, PASSWORD, a_window_later, assert_wrong, core_with_ada, how_many_sessions, key, later,
    proved, with_an_app_proved,
};
use super::{Client, agent_with, role_with};
use crate::authenticator_app::AppKey;
use crate::customer_access::CustomerAccess;
use crate::http::AppState;
use crate::installation_key::InstallationKey;
use crate::roles::Permission;
use crate::secret;

const MOVE: &str = "/api/session/two-step-sign-in/move";
const RECOVERY_CODES: &str = "/api/session/two-step-sign-in/recovery-codes";
const REMOVAL: &str = "/api/session/two-step-sign-in/removal";

/// The three changes, each of which takes a code.
const CHANGES: [&str; 3] = [MOVE, RECOVERY_CODES, REMOVAL];

impl Browser {
    async fn asks(&self, change: &str, code: &str) -> (StatusCode, Value) {
        self.posts(change, json!({"code": code})).await
    }

    /// Begins to move to another app with `code`: that app, and the move.
    async fn begins_to_move(&self, state: &AppState, code: &str) -> (App, String) {
        let (status, setup) = self.asks(MOVE, code).await;
        assert_eq!(status, StatusCode::OK, "{setup}");
        let app = App {
            key: AppKey::read(setup["key"].as_str().unwrap()),
            state: state.clone(),
        };
        (app, setup["id"].as_str().unwrap().to_owned())
    }

    async fn moves(&self, id: &str, code: &str) -> (StatusCode, Value) {
        self.asks(&format!("{MOVE}/{id}/code"), code).await
    }

    /// Makes new recovery codes with `code`: them, and what confirms them.
    async fn makes_codes(&self, code: &str) -> (Vec<String>, String) {
        let made = self.asks(RECOVERY_CODES, code).await;
        let id = made.1["id"].as_str().map(str::to_owned);
        (proved(made), id.unwrap())
    }

    async fn keeps(&self, id: &str) -> (StatusCode, Value) {
        let uri = format!("{RECOVERY_CODES}/{id}/confirmation");
        self.posts(&uri, Value::Null).await
    }

    /// Signs in as Ada with her password and `code`.
    async fn signs_in_with(&self, code: &str) {
        self.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
        let (status, answer) = self.gives(code).await;
        assert_eq!(status, StatusCode::OK, "{code}: {answer}");
        assert!(self.is_signed_in().await);
    }

    async fn is_on(&self) -> bool {
        self.reads(OWN).await.1["on"] == true
    }
}

/// An agent half-way through a change of their two-step sign-in, for the walk over the routes.
pub(super) struct HalfWay {
    pub(super) agent: Uuid,
    pub(super) session: Client,
    /// What goes on with it.
    pub(super) uri: String,
    /// What to go on with: the new app's code, or one of the recovery codes just made.
    pub(super) code: String,
}

/// An agent who has begun to move to another app, which shows `code`.
pub(super) async fn moving_to_another_app(api: &Client, email: &str) -> HalfWay {
    let (agent, session, confirmation, recovery) = with_an_app_proved(api, email).await;
    assert!(
        session
            .call("POST", &confirmation, None)
            .await
            .0
            .is_success()
    );
    let body = json!({"code": recovery});
    let setup = session.does("POST", MOVE, body, StatusCode::OK).await;
    let app = AppKey::read(setup["key"].as_str().unwrap());
    HalfWay {
        agent,
        session,
        uri: format!("{MOVE}/{}/code", setup["id"].as_str().unwrap()),
        code: app.code_at(api.state.session_limits.now()),
    }
}

/// An agent who has made recovery codes and not kept them yet, of which `code` is one.
pub(super) async fn with_recovery_codes_made(api: &Client, email: &str) -> HalfWay {
    let (agent, session, confirmation, recovery) = with_an_app_proved(api, email).await;
    assert!(
        session
            .call("POST", &confirmation, None)
            .await
            .0
            .is_success()
    );
    let body = json!({"code": recovery});
    let made = session
        .does("POST", RECOVERY_CODES, body, StatusCode::OK)
        .await;
    let id = made["id"].as_str().unwrap();
    HalfWay {
        agent,
        session,
        uri: format!("{RECOVERY_CODES}/{id}/confirmation"),
        code: proved((StatusCode::OK, made.clone())).swap_remove(0),
    }
}

fn assert_conflict((status, body): (StatusCode, Value), code: &str, why: &str) {
    assert_eq!(status, StatusCode::CONFLICT, "{why}: {body}");
    assert_eq!(body["code"], code, "{why}");
}

/// A core that has `key` in place of the one of `state`.
fn with_key(state: &AppState, key: InstallationKey) -> AppState {
    AppState {
        installation_key: key,
        ..state.clone()
    }
}

fn no_key() -> InstallationKey {
    InstallationKey::read(secret::InstallationKey::default()).unwrap()
}

async fn reset(api: &Client, agent: Uuid) -> (StatusCode, Value) {
    let uri = format!("/api/admin/agents/{agent}/two-step-sign-in");
    api.call("DELETE", &uri, None).await
}

async fn id_of(db: &PgPool, email: &str) -> Uuid {
    crate::agents::id_by_email(db, email).await.unwrap()
}

/// The codes of the app there is are taken until the other app has shown a right one, and those of the other
/// alone from then on; the recovery codes stay.
#[sqlx::test]
async fn the_old_app_works_until_the_new_one_is_proved(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (old, recovery) = ada.sets_up(&state).await;
    let set_up = ada.reads(OWN).await.1["set_up_at"].clone();
    let elsewhere = Browser::new(&state);

    let (new, id) = ada.begins_to_move(&state, &old.shows_next()).await;
    assert_ne!(new.key.written(), old.key.written());
    elsewhere.signs_in_with(&old.shows_next()).await;
    elsewhere.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    assert_wrong(elsewhere.gives(&new.shows()).await, "not proved yet");
    assert_wrong(ada.moves(&id, &old.shows()).await, "of the old app");
    elsewhere.signs_in_with(&old.shows_next()).await;
    assert_eq!(ada.reads(OWN).await.1["set_up_at"], set_up);

    let proof = new.shows();
    assert_eq!(ada.moves(&id, &proof).await.0, StatusCode::NO_CONTENT);
    assert!(ada.is_signed_in().await);
    assert!(!elsewhere.is_signed_in().await, "another session");
    let now = ada.reads(OWN).await.1;
    assert_eq!(now["recovery_codes_left"], 10);
    assert_ne!(now["set_up_at"], set_up);
    elsewhere.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    assert_wrong(elsewhere.gives(&old.shows_next()).await, "the old app");
    assert_wrong(elsewhere.gives(&proof).await, "the code that proved it");
    assert_eq!(elsewhere.gives(&new.shows()).await.0, StatusCode::OK);
    elsewhere.signs_in_with(&recovery[0]).await;
    assert_conflict(
        ada.moves(&id, &new.shows_next()).await,
        "app_setup_ended",
        "moved already",
    );
}

/// New recovery codes count from when the agent says that they have them, and then void all those before, also
/// others that were being made.
#[sqlx::test]
async fn new_recovery_codes_void_the_old_ones(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, old) = ada.sets_up(&state).await;
    let elsewhere = Browser::new(&state);
    elsewhere.signs_in_with(&old[0]).await;
    let (theirs, others) = elsewhere.makes_codes(&old[1]).await;

    let (lost, first) = ada.makes_codes(&app.shows_next()).await;
    let (new, id) = ada.makes_codes(&old[2]).await;
    assert_eq!(new.len(), 10);
    assert_conflict(
        ada.keeps(&first).await,
        "recovery_codes_ended",
        "others made",
    );
    assert_conflict(
        ada.keeps(&others).await,
        "recovery_codes_ended",
        "elsewhere",
    );
    assert_eq!(ada.reads(OWN).await.1["recovery_codes_left"], 9);
    let another = Browser::new(&state);
    another.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    assert_wrong(another.gives(&new[0]).await, "not kept yet");
    another.signs_in_with(&old[3]).await;

    assert_eq!(ada.keeps(&id).await.0, StatusCode::NO_CONTENT);
    assert_eq!(ada.reads(OWN).await.1["recovery_codes_left"], 10);
    assert!(!elsewhere.is_signed_in().await, "another session");
    assert_eq!(elsewhere.keeps(&others).await.0, StatusCode::UNAUTHORIZED);
    another.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    for code in old.iter().chain([&lost[0], &theirs[0]]) {
        a_window_later(&state);
        another.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
        assert_wrong(another.gives(code).await, "void");
    }
    another.signs_in_with(&new[0]).await;
    assert_conflict(ada.keeps(&id).await, "recovery_codes_ended", "kept already");
    // The app is as it was.
    another.signs_in_with(&app.shows_next()).await;
}

/// Removed, the password alone signs in, and nothing of it is left for when it is set up again.
#[sqlx::test]
async fn removed_the_password_is_enough(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, recovery) = ada.sets_up(&state).await;
    let elsewhere = Browser::new(&state);
    elsewhere.signs_in_with(&recovery[0]).await;
    let half_way = Browser::new(&state);
    half_way.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;

    let removed = ada.asks(REMOVAL, &app.shows_next()).await;
    assert_eq!(removed.0, StatusCode::NO_CONTENT);
    let off = json!({
        "on": false, "set_up_at": null, "recovery_codes_left": 0, "key_works": true,
        "app_can_be_set_up": true,
    });
    assert_eq!(ada.reads(OWN).await, (StatusCode::OK, off));
    assert!(!elsewhere.is_signed_in().await, "another session");
    let (status, _) = half_way.gives(&recovery[1]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "it starts again");
    assert!(!half_way.is_signed_in().await);
    half_way.signs_in(ADA, ADAS_PASSWORD).await;

    ada.sets_up(&state).await;
    elsewhere.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    assert_wrong(elsewhere.gives(&recovery[1]).await, "of before");
    assert_wrong(elsewhere.gives(&app.shows_next()).await, "of before");
}

/// Without a right code nothing changes, and a wrong one is a failed sign-in of the account, in the count of its
/// browser, whichever the change: past the limit the right one is refused too, and so is the password there.
#[sqlx::test]
async fn a_change_without_a_right_code_is_a_failed_sign_in(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, recovery) = ada.sets_up(&state).await;
    let used = app.shows_next();
    Browser::new(&state).signs_in_with(&used).await;
    for change in CHANGES {
        for wrong in ["000000", "", &used] {
            assert_wrong(ada.asks(change, wrong).await, change);
        }
    }
    for change in CHANGES {
        let (status, _) = ada.asks(change, &recovery[0]).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{change}");
    }
    ada.is_refused(ADA).await;
    assert!(ada.is_signed_in().await);
    Browser::new(&state).signs_in_with(&recovery[1]).await;
    let now = ada.reads(OWN).await.1;
    assert_eq!(
        (&now["on"], &now["recovery_codes_left"]),
        (&json!(true), &json!(9))
    );
}

/// A right code clears the failures of the account only when it makes the change. One that begins it clears none,
/// those of the current password included, as a recovery code is not used up by it.
#[sqlx::test]
async fn a_change_begun_clears_no_failures(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, recovery) = ada.sets_up(&state).await;
    let guesses = async || {
        let guess = json!({"current_password": "a guess", "new_password": CHOSEN});
        let from = another_address();
        ada.sends(&from, "PUT", "/api/session/password", guess)
            .await
            .0
    };
    for n in 1..=9 {
        assert_eq!(guesses().await, StatusCode::FORBIDDEN, "{n}");
        if n < 8 {
            let (change, code) = match n {
                1 => (MOVE, app.shows_next()),
                2 => (RECOVERY_CODES, app.shows_next()),
                _ => ([MOVE, RECOVERY_CODES][n % 2], recovery[0].clone()),
            };
            let (status, body) = ada.asks(change, &code).await;
            assert_eq!(status, StatusCode::OK, "{n}: {body}");
        }
    }
    assert_eq!(guesses().await, StatusCode::TOO_MANY_REQUESTS);

    a_window_later(&state);
    for n in 1..=8 {
        assert_wrong(ada.asks(REMOVAL, "000000").await, &n.to_string());
    }
    assert!(ada.asks(REMOVAL, &recovery[0]).await.0.is_success());
    for n in 1..=9 {
        assert_eq!(guesses().await, StatusCode::FORBIDDEN, "{n}");
    }
    assert_eq!(guesses().await, StatusCode::TOO_MANY_REQUESTS);
}

impl Browser {
    /// Gives wrong codes for a change, as many as `times`.
    async fn asks_wrongly(&self, times: usize) {
        for change in CHANGES.iter().cycle().take(times) {
            assert_wrong(self.asks(change, "000000").await, change);
        }
    }

    async fn puts(&self, uri: &str, body: Value) -> StatusCode {
        self.sends(&another_address(), "PUT", uri, body).await.0
    }

    /// Past the limit no code is looked at, a right one neither.
    async fn is_refused_a_change(&self, right: &str) {
        for code in ["000000", right] {
            let (status, _) = self.asks(REMOVAL, code).await;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        }
    }
}

/// The right current password clears the wrong ones and no wrong codes: whoever has a session and the password
/// tries no more codes by changing it, in a known browser or in another.
#[sqlx::test]
async fn the_current_password_clears_no_wrong_codes(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (_, recovery) = ada.sets_up(&state).await;
    let change = async |current: &str, new: &str| {
        let body = json!({"current_password": current, "new_password": new});
        ada.puts("/api/session/password", body).await
    };
    let other = "a blue boat on the lake";
    for (current, new) in [(ADAS_PASSWORD, CHOSEN), (CHOSEN, other)] {
        ada.asks_wrongly(5).await;
        for _ in 0..3 {
            assert_eq!(change("a guess", new).await, StatusCode::FORBIDDEN);
        }
        assert_eq!(change(current, new).await, StatusCode::NO_CONTENT);
        ada.asks_wrongly(4).await;
        ada.is_refused_a_change(&recovery[0]).await;
        if new == CHOSEN {
            ada.is_known_no_more();
        }
    }
    a_window_later(&state);
    assert!(ada.asks(REMOVAL, &recovery[0]).await.0.is_success());
}

/// So it is for the e-mail address, which the agent's wrong passwords are counted for: the wrong codes are the agent's,
/// whichever they have, those of each browser.
#[sqlx::test]
async fn another_e_mail_address_clears_no_wrong_codes(db: PgPool) {
    let (state, ada, me) = who_manages_agents(&db).await;
    let (_, recovery) = ada.sets_up(&state).await;
    let elsewhere = Browser::new(&state);
    elsewhere.signs_in_with(&recovery[1]).await;
    elsewhere.is_known_no_more();
    for browser in [&ada, &elsewhere] {
        browser.asks_wrongly(5).await;
    }
    for (email, current, answer) in [
        ("ada.reed@northgate.test", "a guess", StatusCode::FORBIDDEN),
        (
            "ada.reed@northgate.test",
            ADAS_PASSWORD,
            StatusCode::NO_CONTENT,
        ),
        (
            "ada.moss@northgate.test",
            ADAS_PASSWORD,
            StatusCode::NO_CONTENT,
        ),
    ] {
        let body = json!({"email": email, "name": "Ada", "current_password": current});
        assert_eq!(ada.puts(&me, body).await, answer, "{email}");
    }
    for browser in [&ada, &elsewhere] {
        browser.asks_wrongly(4).await;
        browser.is_refused_a_change(&recovery[0]).await;
    }
}

/// A core with Ada, who manages agents, and the browser she is signed in with: how her e-mail address changes, by
/// her own hand with her password.
async fn who_manages_agents(db: &PgPool) -> (AppState, Browser, String) {
    let (state, ada) = core_with_ada(db).await;
    sqlx::query("UPDATE agents SET role_id = (SELECT id FROM roles WHERE is_administrator)")
        .execute(db)
        .await
        .unwrap();
    let edit = format!("/api/admin/agents/{}", id_of(db, ADA).await);
    (state, ada, edit)
}

fn with_address(email: &str) -> Value {
    json!({"email": email, "name": "Ada", "current_password": ADAS_PASSWORD})
}

/// A code is counted for the agent from when it comes: those of a sign-in under way that wait while the agent's
/// address changes, and changes again, are in the same count as those before and after.
#[sqlx::test]
async fn codes_that_wait_while_the_address_changes_count_for_the_agent(db: PgPool) {
    let (state, ada, edit) = who_manages_agents(&db).await;
    let (_, recovery) = ada.sets_up(&state).await;
    let elsewhere = Browser::new(&state);
    elsewhere.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    for _ in 0..3 {
        assert_wrong(elsewhere.gives("000000").await, "before");
    }

    // Each code waits for the tries, once it is counted.
    let mut held = db.begin().await.unwrap();
    sqlx::query("LOCK TABLE agent_sign_in_tries IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *held)
        .await
        .unwrap();
    let waiting = futures_util::future::join_all((0..2).map(|_| elsewhere.gives("000000")));
    let changes = async {
        let counted = async || -> i64 {
            sqlx::query_scalar("SELECT count(*) FROM sign_in_failures")
                .fetch_one(&db)
                .await
                .unwrap()
        };
        while counted().await < 5 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for email in ["ada.reed@northgate.test", "ada.moss@northgate.test"] {
            let changed = ada.puts(&edit, with_address(email)).await;
            assert_eq!(changed, StatusCode::NO_CONTENT, "{email}");
        }
        held.rollback().await.unwrap();
    };
    let both = async { tokio::join!(waiting, changes) };
    let (waited, ()) = tokio::time::timeout(Duration::from_secs(60), both)
        .await
        .expect("the codes did not end in time");
    for answer in waited {
        assert_wrong(answer, "waiting");
    }
    for _ in 0..4 {
        assert_wrong(elsewhere.gives("000000").await, "after");
    }
    let (status, _) = elsewhere.gives(&recovery[0]).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    Browser::new(&state)
        .is_refused("ada.moss@northgate.test")
        .await;
}

/// So it is whoever changes the address: a colleague, or the identity provider at a sign-in.
#[sqlx::test]
async fn an_address_changed_by_another_hand_clears_no_wrong_codes(db: PgPool) {
    let api = Client::new(&db).await;
    add_ada(&db).await;
    let state = &api.state;
    let ada = Browser::known(state, ADA, ADAS_PASSWORD).await;
    let (_, recovery) = ada.sets_up(state).await;
    let edit = format!("/api/admin/agents/{}", id_of(&db, ADA).await);
    for by_the_provider in [false, true] {
        ada.asks_wrongly(5).await;
        if by_the_provider {
            let by = crate::actor::Actor::core_on_request(OFFICE.parse().unwrap());
            let linked = identity("sub-ada", "ada.reed@northgate.test", true);
            let now = state.session_limits.now();
            crate::identities::sign_in(&db, state.recording(&by), &linked, now)
                .await
                .unwrap()
                .unwrap();
            let moved = identity("sub-ada", "ada.moss@northgate.test", true);
            crate::identities::sign_in(&db, state.recording(&by), &moved, now)
                .await
                .unwrap()
                .unwrap();
        } else {
            let body = json!({"email": "ada.reed@northgate.test", "name": "Ada"});
            api.does("PUT", &edit, body, StatusCode::NO_CONTENT).await;
        }
        ada.asks_wrongly(4).await;
        ada.is_refused_a_change(&recovery[0]).await;
        a_window_later(state);
    }
}

/// The address keeps its own count: wrong passwords stay with the one they were typed for, whoever has it, and hold
/// back who takes it; the wrong codes leave nothing with the one before.
#[sqlx::test]
async fn the_wrong_passwords_of_an_address_stay_with_it(db: PgPool) {
    let (state, ada, edit) = who_manages_agents(&db).await;
    let (_, recovery) = ada.sets_up(&state).await;
    ada.is_known_no_more();
    let taken = "ada.reed@northgate.test";
    let guess = async |email: &str| Browser::new(&state).tries(email, "a guess").await;
    for _ in 0..4 {
        assert_eq!(guess(taken).await, StatusCode::UNAUTHORIZED);
    }
    ada.asks_wrongly(3).await;
    let changed = ada.puts(&edit, with_address(taken)).await;
    assert_eq!(changed, StatusCode::NO_CONTENT);
    ada.asks_wrongly(2).await;
    ada.is_refused_a_change(&recovery[0]).await;
    assert_eq!(guess(taken).await, StatusCode::TOO_MANY_REQUESTS);
    for _ in 0..9 {
        assert_eq!(guess(ADA).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(guess(ADA).await, StatusCode::TOO_MANY_REQUESTS);
}

/// They count from the address as well, over several accounts.
#[sqlx::test]
async fn wrong_codes_for_a_change_count_from_the_address(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (_, recovery) = ada.sets_up(&state).await;
    for _ in 0..9 {
        let wrong = json!({"code": "000000"});
        let (status, ..) = ada.sends("198.51.100.77", "POST", MOVE, wrong).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let another = json!({"email": "ghost@northgate.test", "password": "a guess"});
    let another = Browser::new(&state)
        .sends("198.51.100.77", "POST", "/api/session", another)
        .await;
    assert_eq!(another.0, StatusCode::TOO_MANY_REQUESTS);
    a_window_later(&state);
    let right = json!({"code": recovery[0]});
    let (status, ..) = ada.sends("198.51.100.77", "POST", MOVE, right).await;
    assert_eq!(status, StatusCode::OK, "another window");
}

/// An agent without two-step sign-in has nothing to change, and what they send is no guess.
#[sqlx::test]
async fn without_two_step_sign_in_there_is_nothing_to_change(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, setup) = ada.begins(&state).await;
    for change in CHANGES {
        for _ in 0..4 {
            assert_conflict(ada.asks(change, "000000").await, "two_step_not_on", change);
        }
    }
    // What turns it on is no move, which would have given no recovery codes.
    let moved = ada.moves(&setup, &app.shows()).await;
    assert_conflict(moved, "app_setup_ended", "a setup is no move");
    proved(ada.proves(&setup, &app.shows()).await);
    assert!(ada.confirms(&setup).await.0.is_success());
    // Nor is a move a setup: it gives no recovery codes.
    let (new, id) = ada.begins_to_move(&state, &app.shows_next()).await;
    let given = ada.proves(&id, &new.shows()).await;
    assert_conflict(given, "app_setup_ended", "a move is no setup");
}

/// Without the key the codes of the app are not looked at, and count for nothing; a recovery code removes two-step
/// sign-in and makes others, and once another key has taken the place of a lost one, it moves to an app that works.
#[sqlx::test]
async fn without_the_key_a_recovery_code_is_enough(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, recovery) = ada.sets_up(&state).await;
    let another = key(&"a1".repeat(32));
    for missing in [no_key(), another.clone()] {
        let without = ada.in_state(&with_key(&state, missing));
        let how = without.reads(OWN).await.1;
        assert_eq!(
            (&how["key_works"], &how["app_can_be_set_up"]),
            (&json!(false), &json!(false))
        );
        for _ in 0..12 {
            for change in [RECOVERY_CODES, REMOVAL] {
                let refused = without.asks(change, &app.shows_next()).await;
                assert_conflict(refused, "app_codes_not_checked", change);
            }
            let refused = without.asks(MOVE, &recovery[0]).await;
            assert_conflict(refused, "installation_key_not_working", "no key");
        }
    }
    let without = ada.in_state(&with_key(&state, no_key()));
    assert_eq!(without.reads(OWN).await.1["recovery_codes_left"], 10);
    let (new, id) = without.makes_codes(&recovery[0]).await;
    assert_eq!(without.keeps(&id).await.0, StatusCode::NO_CONTENT);

    let by = crate::security_record::Recording::command_line();
    assert!(another.replace(&db, by).await.unwrap());
    let state = with_key(&state, another);
    let after = without.in_state(&state);
    let how = after.reads(OWN).await.1;
    assert_eq!(
        (&how["key_works"], &how["app_can_be_set_up"]),
        (&json!(false), &json!(true))
    );
    let (app, id) = after.begins_to_move(&state, &new[0]).await;
    assert_eq!(
        after.moves(&id, &app.shows()).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(after.reads(OWN).await.1["key_works"], true);
    after.signs_in_with(&app.shows_next()).await;

    let without = after.in_state(&with_key(&state, no_key()));
    let removed = without.asks(REMOVAL, &new[1]).await;
    assert_eq!(removed.0, StatusCode::NO_CONTENT);
    without.signs_in(ADA, ADAS_PASSWORD).await;
}

/// A code of the app is taken once, whatever it is given for, and of two requests at once one has it.
#[sqlx::test]
async fn a_code_of_the_app_serves_for_one_change(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, _) = ada.sets_up(&state).await;
    let code = app.shows_next();
    let (one, two) = tokio::join!(ada.asks(MOVE, &code), ada.asks(RECOVERY_CODES, &code));
    let mut answers = [one.0, two.0];
    answers.sort();
    assert_eq!(answers, [StatusCode::OK, StatusCode::FORBIDDEN]);
    for change in CHANGES {
        assert_wrong(ada.asks(change, &code).await, change);
    }
    let elsewhere = Browser::new(&state);
    elsewhere.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    assert_wrong(elsewhere.gives(&code).await, "taken for a change");
}

/// A recovery code is used up by the change it was given for, when that is made, and by one alone: what else was
/// begun with it ends. Used to sign in meanwhile, it makes no change.
#[sqlx::test]
async fn a_recovery_code_serves_for_one_change(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (_, recovery) = ada.sets_up(&state).await;
    let (app, moving) = ada.begins_to_move(&state, &recovery[0]).await;
    let (_, codes) = ada.makes_codes(&recovery[0]).await;
    assert_eq!(ada.reads(OWN).await.1["recovery_codes_left"], 10);
    let elsewhere = Browser::new(&state);
    elsewhere.signs_in_with(&recovery[0]).await;
    let refused = ada.moves(&moving, &app.shows()).await;
    assert_conflict(refused, "app_setup_ended", "used to sign in");
    let refused = ada.keeps(&codes).await;
    assert_conflict(refused, "recovery_codes_ended", "used to sign in");

    let (app, moving) = ada.begins_to_move(&state, &recovery[1]).await;
    let (_, codes) = ada.makes_codes(&recovery[1]).await;
    let (_, others) = elsewhere.makes_codes(&recovery[1]).await;
    let proof = app.shows();
    let (moved, kept, kept_elsewhere) = tokio::join!(
        ada.moves(&moving, &proof),
        ada.keeps(&codes),
        elsewhere.keeps(&others)
    );
    let made = [&moved, &kept, &kept_elsewhere]
        .iter()
        .filter(|(status, _)| status.is_success())
        .count();
    assert_eq!(made, 1, "{moved:?} {kept:?} {kept_elsewhere:?}");
    let another = Browser::new(&state);
    another.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    assert_wrong(another.gives(&recovery[1]).await, "used for a change");
}

/// The last recovery code stays the agent's until the change they gave it for is made, so that one left half-way
/// leaves them a way in.
#[sqlx::test]
async fn a_change_left_half_way_leaves_the_last_recovery_code(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (_, recovery) = ada.sets_up(&state).await;
    for used in &recovery[1..] {
        ada.signs_in_with(used).await;
    }
    let last = &recovery[0];
    let (_, moving) = ada.begins_to_move(&state, last).await;
    assert_wrong(ada.moves(&moving, "000000").await, "the new app's");
    ada.makes_codes(last).await;
    later(&state, Duration::from_secs(30 * 60));
    assert_eq!(ada.reads(OWN).await.1["recovery_codes_left"], 1);

    let (new, id) = ada.makes_codes(last).await;
    assert_eq!(ada.keeps(&id).await.0, StatusCode::NO_CONTENT);
    assert_eq!(ada.reads(OWN).await.1["recovery_codes_left"], 10);
    let (app, moving) = ada.begins_to_move(&state, &new[0]).await;
    assert!(ada.moves(&moving, &app.shows()).await.0.is_success());
    assert_eq!(ada.reads(OWN).await.1["recovery_codes_left"], 9);
    ada.signs_in_with(&app.shows_next()).await;
}

/// Confirmed twice at once a change is made once, and two changes at once leave either of them whole: never
/// two-step sign-in without an app that signs in.
#[sqlx::test]
async fn two_changes_at_once_are_made_one_after_the_other(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (app, recovery) = ada.sets_up(&state).await;
    let (new, id) = ada.makes_codes(&app.shows_next()).await;
    let (one, two) = tokio::join!(ada.keeps(&id), ada.keeps(&id));
    let mut answers = [one.0, two.0];
    answers.sort();
    assert_eq!(answers, [StatusCode::NO_CONTENT, StatusCode::CONFLICT]);
    assert_eq!(ada.reads(OWN).await.1["recovery_codes_left"], 10);

    let (app, id) = ada.begins_to_move(&state, &app.shows_next()).await;
    let proof = app.shows();
    let (one, two) = tokio::join!(ada.moves(&id, &proof), ada.moves(&id, &proof));
    let mut answers = [one.0, two.0];
    answers.sort();
    assert_eq!(answers, [StatusCode::NO_CONTENT, StatusCode::CONFLICT]);

    let (other, id) = ada.begins_to_move(&state, &new[0]).await;
    let proof = other.shows();
    let (moved, removed) = tokio::join!(ada.moves(&id, &proof), ada.asks(REMOVAL, &new[1]));
    assert_eq!(removed.0, StatusCode::NO_CONTENT, "{}", removed.1);
    assert!(
        [StatusCode::NO_CONTENT, StatusCode::CONFLICT].contains(&moved.0),
        "{}",
        moved.1
    );
    assert!(!ada.is_on().await);
    Browser::new(&state).signs_in(ADA, ADAS_PASSWORD).await;
    assert_wrong_list(&ada, &state, &recovery).await;
}

/// Asserts that `codes` count for nothing once two-step sign-in is set up again.
async fn assert_wrong_list(browser: &Browser, state: &AppState, codes: &[String]) {
    browser.sets_up(state).await;
    let elsewhere = Browser::new(state);
    elsewhere.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    assert_wrong(elsewhere.gives(&codes[0]).await, "of before");
}

/// What is begun and not finished lasts 30 minutes, is of its session, and ends when another change is made.
#[sqlx::test]
async fn a_change_begun_ends_with_its_time_and_with_another_change(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (old, recovery) = ada.sets_up(&state).await;
    let elsewhere = Browser::new(&state);
    elsewhere.signs_in_with(&recovery[0]).await;

    let (new, first) = ada.begins_to_move(&state, &old.shows_next()).await;
    let (_, codes) = ada.makes_codes(&recovery[1]).await;
    let refused = elsewhere.moves(&first, &new.shows()).await;
    assert_conflict(refused, "app_setup_ended", "another session");
    let (newer, second) = ada.begins_to_move(&state, &recovery[2]).await;
    let refused = ada.moves(&first, &new.shows()).await;
    assert_conflict(refused, "app_setup_ended", "another has begun");
    later(&state, Duration::from_secs(30 * 60));
    let refused = ada.moves(&second, &newer.shows()).await;
    assert_conflict(refused, "app_setup_ended", "30 minutes passed");
    assert_conflict(
        ada.keeps(&codes).await,
        "recovery_codes_ended",
        "30 minutes passed",
    );
    let now = state.session_limits.now();
    crate::two_step_sign_in::forget_ended_changes(&db, now).await;
    assert_eq!(how_many_begun(&db).await, 0);

    let (new, id) = ada.begins_to_move(&state, &old.shows_next()).await;
    let (_, codes) = ada.makes_codes(&recovery[3]).await;
    assert!(ada.moves(&id, &new.shows()).await.0.is_success());
    assert_conflict(
        ada.keeps(&codes).await,
        "recovery_codes_ended",
        "moved since",
    );
    assert_eq!(ada.reads(OWN).await.1["recovery_codes_left"], 9);

    let (newer, id) = ada.begins_to_move(&state, &new.shows_next()).await;
    assert!(ada.asks(REMOVAL, &new.shows_next()).await.0.is_success());
    let refused = ada.moves(&id, &newer.shows()).await;
    assert_conflict(refused, "app_setup_ended", "removed since");
    assert!(!ada.is_on().await);
}

async fn how_many_begun(db: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM agent_app_setups)
                + (SELECT count(*) FROM agent_new_recovery_codes)",
    )
    .fetch_one(db)
    .await
    .unwrap()
}

/// A colleague's reset ends all they have open, sessions and sign-ins under way, half-way through a setup, a move
/// or a code; then the password, which stays, is enough until they set it up again.
#[sqlx::test]
async fn a_reset_leaves_the_password_alone(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let id = id_of(&db, ADA).await;
    let api = Client::new(&db).await.in_state(state.clone());
    let (app, recovery) = ada.sets_up(&state).await;
    let (new, moving) = ada.begins_to_move(&state, &app.shows_next()).await;
    let (_, codes) = ada.makes_codes(&recovery[0]).await;
    let asked = Browser::new(&state);
    asked.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    for (n, listed) in api
        .get("/api/admin/agents")
        .await
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let on = listed["email"] == ADA;
        assert_eq!(listed["has_two_step_sign_in"], on, "{n}");
    }

    assert_eq!(reset(&api, id).await.0, StatusCode::NO_CONTENT);
    assert!(!ada.is_signed_in().await);
    for (status, _) in [
        ada.moves(&moving, &new.shows()).await,
        ada.keeps(&codes).await,
        asked.gives(&recovery[1]).await,
        asked.gives(&app.shows_next()).await,
    ] {
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert!(!asked.is_signed_in().await);
    // Her browser is a known one no more: mistakes made elsewhere hold her back there.
    let elsewhere = Browser::new(&state);
    for _ in 0..9 {
        assert_eq!(
            elsewhere.tries(ADA, "a guess").await,
            StatusCode::UNAUTHORIZED
        );
    }
    ada.is_refused(ADA).await;
    a_window_later(&state);
    ada.signs_in(ADA, ADAS_PASSWORD).await;
    assert!(!ada.is_on().await);
    let listed = api.get("/api/admin/agents").await;
    assert!(!listed.to_string().contains("\"has_two_step_sign_in\":true"));

    let (status, body) = reset(&api, id).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let why = "This agent has no two-step sign-in: there was nothing to reset.";
    assert_eq!(body["error"], why);
    assert!(ada.is_signed_in().await, "nothing was changed");

    let (app, _) = ada.sets_up(&state).await;
    ada.signs_in_with(&app.shows_next()).await;
    for of_nobody in [recovery[1].as_str(), "000000"] {
        elsewhere.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
        assert_wrong(elsewhere.gives(of_nobody).await, "of before");
    }
}

/// One who has given the code and is choosing a password in place of one they were given starts again as well.
#[sqlx::test]
async fn a_reset_ends_a_sign_in_past_its_code(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let api = Client::new(&db).await.in_state(state.clone());
    let (_, recovery) = ada.sets_up(&state).await;
    let set = ["agent", "set-password", ADA, "--password", GIVEN];
    run(&db, &set).await.unwrap();
    ada.is_asked_for_a_code(ADA, GIVEN).await;
    let (_, answer) = ada.gives(&recovery[0]).await;
    assert_eq!(answer["next_step"], "choose_password");
    let id = id_of(&db, ADA).await;
    assert_eq!(reset(&api, id).await.0, StatusCode::NO_CONTENT);
    let choose = async || {
        let body = json!({"new_password": CHOSEN});
        ada.sends(&another_address(), "PUT", PASSWORD, body).await.0
    };
    assert_eq!(choose().await, StatusCode::UNAUTHORIZED);
    // Her password is as it was: still the one she was given.
    assert_eq!(ada.tries(ADA, GIVEN).await, StatusCode::OK);
    assert_eq!(choose().await, StatusCode::NO_CONTENT);
    assert!(ada.is_signed_in().await);
}

/// The tries at the code go with two-step sign-in: set up again, they begin anew.
#[sqlx::test]
async fn a_reset_forgets_the_tries(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let api = Client::new(&db).await.in_state(state.clone());
    ada.sets_up(&state).await;
    let elsewhere = Browser::new(&state);
    elsewhere.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
    for n in 0..20 {
        if n % 9 == 0 {
            a_window_later(&state);
        }
        assert_wrong(elsewhere.gives("000000").await, &n.to_string());
    }
    let id = id_of(&db, ADA).await;
    assert_eq!(reset(&api, id).await.0, StatusCode::NO_CONTENT);
    ada.signs_in(ADA, ADAS_PASSWORD).await;
    let (app, _) = ada.sets_up(&state).await;
    a_window_later(&state);
    elsewhere.signs_in_with(&app.shows_next()).await;
}

/// Whichever comes first, a reset and a code, or a change, at the same moment leave no session that was open
/// before, and no two-step sign-in.
#[sqlx::test]
async fn a_reset_and_what_the_agent_does_at_once(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let id = id_of(&db, ADA).await;
    let api = Client::new(&db).await.in_state(state.clone());
    for round in 0..4 {
        let (app, recovery) = ada.sets_up(&state).await;
        let asked = Browser::new(&state);
        asked.is_asked_for_a_code(ADA, ADAS_PASSWORD).await;
        let (new, moving) = ada.begins_to_move(&state, &app.shows_next()).await;
        let proof = new.shows();
        let (done, given, moved) = tokio::join!(
            reset(&api, id),
            asked.gives(&recovery[0]),
            ada.moves(&moving, &proof),
        );
        assert_eq!(done.0, StatusCode::NO_CONTENT, "{round}: {}", done.1);
        for (status, body) in [given, moved] {
            assert!(
                status.is_success() || status == StatusCode::UNAUTHORIZED,
                "{round}: {status} {body}"
            );
        }
        // The Administrator's alone.
        assert_eq!(how_many_sessions(&db).await, 1, "{round}");
        ada.signs_in(ADA, ADAS_PASSWORD).await;
        assert!(!ada.is_on().await);
    }
}

/// The rules for acting on an agent: it takes the permission to manage agents, with access to all customers, and
/// every permission of the other's role; an Administrator's takes an Administrator, and nobody resets their own.
#[sqlx::test]
async fn a_reset_follows_the_rules_for_acting_on_an_agent(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let api = Client::new(&db).await.in_state(state.clone());
    let (all, none) = (CustomerAccess::All, CustomerAccess::Only(Vec::new()));
    let manage = [Permission::ManageAgents];
    let team = [Permission::ManageAgents, Permission::Reply];
    let front_desk = role_with(&db, "Front desk", &[Permission::Reply]).await;
    let id = id_of(&db, ADA).await;
    let role = json!({"role_id": front_desk});
    let uri = format!("/api/admin/agents/{id}/role");
    api.does("PUT", &uri, role, StatusCode::NO_CONTENT).await;
    ada.sets_up(&state).await;

    let less = agent_with(&db, "less@northgate.test", &manage, &all).await;
    let limited = agent_with(&db, "limited@northgate.test", &team, &none).await;
    let replying = agent_with(&db, "replying@northgate.test", &[Permission::Reply], &all).await;
    for (who, agent) in [
        ("less", &less),
        ("limited", &limited),
        ("replying", &replying),
    ] {
        let (status, body) = reset(agent, id).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}: {body}");
        let listed = agent.call("GET", "/api/admin/agents", None).await;
        let may_read = who == "less";
        assert_eq!(listed.0.is_success(), may_read, "{who}");
        assert_eq!(listed.1.to_string().contains("two_step"), may_read, "{who}");
        // The list that every agent reads does not say it.
        let listed = agent.get("/api/agents").await.to_string();
        assert!(
            listed.contains("Ada") && !listed.contains("two_step"),
            "{listed}"
        );
    }
    assert!(ada.is_signed_in().await && ada.is_on().await);

    // Theirs are on too, with the password they all have in these tests.
    for (who, agent) in [("marco", &api), ("less", &less)] {
        give_two_step_sign_in(&db, agent.agent).await;
        let (status, body) = reset(agent, agent.agent).await;
        assert_eq!(status, StatusCode::CONFLICT, "{who}");
        let why = body["error"].as_str().unwrap();
        assert!(why.starts_with("You cannot reset your own"), "{why}");
    }
    let (status, _) = reset(&less, api.agent).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "an Administrator's");
    let (status, _) = reset(&api, Uuid::new_v4()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let enough = agent_with(&db, "enough@northgate.test", &team, &all).await;
    assert_eq!(reset(&enough, id).await.0, StatusCode::NO_CONTENT);
    assert_eq!(reset(&api, less.agent).await.0, StatusCode::NO_CONTENT);
}

/// Gives `agent`, who has no password to set it up with in these tests, two-step sign-in with no app that works.
async fn give_two_step_sign_in(db: &PgPool, agent: Uuid) {
    sqlx::query(
        "INSERT INTO agent_sign_in_methods (id, agent_id, method, set_up_at, app_key, last_step)
         VALUES ($1, $2, 'authenticator_app', now(), '\\x00', 0)",
    )
    .bind(Uuid::new_v4())
    .bind(agent)
    .execute(db)
    .await
    .unwrap();
}

/// The command line resets anyone's, the only Administrator's too, whatever the installation's key is, and says
/// when there is nothing to reset.
#[sqlx::test]
async fn the_command_line_resets_anyone_s(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let id = id_of(&db, ADA).await;
    let administrator = "UPDATE agents SET role_id = (SELECT id FROM roles WHERE is_administrator)
                         WHERE id = $1";
    sqlx::query(administrator)
        .bind(id)
        .execute(&db)
        .await
        .unwrap();
    let command = ["agent", "reset-two-step", ADA];
    let nothing =
        "the agent has no two-step sign-in: there was nothing to reset, and nothing was changed\n";
    assert_eq!(printed(&db, &command).await.unwrap(), nothing);
    assert!(ada.is_signed_in().await);

    let another = key(&"a1".repeat(32));
    for key_now in [no_key(), another.clone()] {
        ada.sets_up(&state).await;
        let without = ada.in_state(&with_key(&state, key_now));
        let said = printed(&db, &["agent", "reset-two-step", " Ada@Northgate.test "])
            .await
            .unwrap();
        assert!(said.starts_with("two-step sign-in reset"), "{said}");
        assert!(said.contains("known browsers") && said.contains("alone signs them in"));
        assert!(!without.is_signed_in().await);
        without.signs_in(ADA, ADAS_PASSWORD).await;
        assert_eq!(printed(&db, &command).await.unwrap(), nothing);
        ada.signs_in(ADA, ADAS_PASSWORD).await;
    }
    // Once another key has taken the place of a lost one, the agent sets it up again with that.
    ada.sets_up(&state).await;
    let by = crate::security_record::Recording::command_line();
    assert!(another.replace(&db, by).await.unwrap());
    let state = with_key(&state, another);
    run(&db, &command).await.unwrap();
    let ada = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    let (app, _) = ada.sets_up(&state).await;
    ada.signs_in_with(&app.shows_next()).await;

    let unknown = printed(&db, &["agent", "reset-two-step", "ghost@northgate.test"]).await;
    assert_eq!(unknown.unwrap_err().to_string(), "agent not found");
}

/// Of an agent who has no local password the command does not say that it signs them in.
#[sqlx::test]
async fn the_command_line_says_what_is_true_without_a_password(db: PgPool) {
    let bo = agent_with(
        &db,
        "bo@northgate.test",
        &[Permission::Reply],
        &CustomerAccess::All,
    );
    let bo = bo.await.agent;
    sqlx::query("UPDATE agents SET password_hash = NULL WHERE id = $1")
        .bind(bo)
        .execute(&db)
        .await
        .unwrap();
    give_two_step_sign_in(&db, bo).await;
    let said = printed(&db, &["agent", "reset-two-step", "bo@northgate.test"]).await;
    let said = said.unwrap();
    assert!(said.contains("they have no local password"), "{said}");
    assert!(!said.contains("alone signs them in"), "{said}");
}

/// Each change is in the record with who did it, in the same transaction: without its entry it is not made.
#[sqlx::test]
async fn the_record_tells_who_changed_it(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let api = Client::new(&db).await;
    let (old, recovery) = ada.sets_up(&state).await;
    let before = all_entries(&api).await.len();

    let (app, moving) = ada.begins_to_move(&state, &old.shows_next()).await;
    let proof = app.shows();
    let (_, codes) = ada.makes_codes(&recovery[0]).await;
    assert_wrong(ada.asks(REMOVAL, "000000").await, "a guess");
    let id = id_of(&db, ADA).await;
    refuse_entries(&db, true).await;
    for (status, body) in [
        ada.asks(REMOVAL, &recovery[1]).await,
        ada.asks(MOVE, "000000").await,
        ada.keeps(&codes).await,
        ada.moves(&moving, &proof).await,
        ada.asks(REMOVAL, &old.shows()).await,
        reset(&api, id).await,
    ] {
        assert!(status.is_server_error(), "{status} {body}");
    }
    assert!(run(&db, &["agent", "reset-two-step", ADA]).await.is_err());
    refuse_entries(&db, false).await;
    let now = ada.reads(OWN).await.1;
    assert_eq!(
        (&now["on"], &now["recovery_codes_left"]),
        (&json!(true), &json!(10))
    );

    assert!(ada.keeps(&codes).await.0.is_success());
    let (app, moving) = ada.begins_to_move(&state, &old.shows_next()).await;
    assert!(ada.moves(&moving, &app.shows()).await.0.is_success());
    assert!(ada.asks(REMOVAL, &app.shows_next()).await.0.is_success());
    ada.sets_up(&state).await;
    assert!(reset(&api, id).await.0.is_success());
    ada.signs_in(ADA, ADAS_PASSWORD).await;
    ada.sets_up(&state).await;
    run(&db, &["agent", "reset-two-step", ADA]).await.unwrap();

    let entries = all_entries(&api).await.split_off(before);
    assert_eq!(
        told(&entries),
        [
            ("agent.sign_in_code_failed", "Ada", "Ada"),
            ("agent.recovery_code_used", "Ada", "Ada"),
            ("agent.recovery_codes_made", "Ada", "Ada"),
            ("agent.two_step_app_changed", "Ada", "Ada"),
            ("agent.two_step_removed", "Ada", "Ada"),
            ("agent.two_step_set_up", "Ada", "Ada"),
            ("agent.two_step_reset", "marco", "Ada"),
            ("agent.signed_in", "Ada", "Ada"),
            ("agent.two_step_set_up", "Ada", "Ada"),
            ("agent.two_step_reset", "command_line", "Ada"),
        ]
    );
    for entry in &entries {
        let by_command = entry["by_whom"] == "command_line";
        assert_eq!(entry["address"].is_null(), by_command);
        if entry["kind"] != "agent.recovery_code_used" {
            assert_eq!(
                (&entry["before"], &entry["after"]),
                (&Value::Null, &Value::Null)
            );
        }
    }
}

/// What a change shows once is kept by no cache.
#[sqlx::test]
async fn no_cache_keeps_what_a_change_shows(db: PgPool) {
    let (state, ada) = core_with_ada(&db).await;
    let (_, recovery) = ada.sets_up(&state).await;
    for (change, code) in [(MOVE, &recovery[0]), (RECOVERY_CODES, &recovery[1])] {
        let body = json!({"code": code});
        let (status, headers, _) = ada.sends(OFFICE, "POST", change, body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CACHE_CONTROL], "no-store", "{change}");
    }
}

/// An agent deactivated with two-step sign-in has it still when they are back, and it can be reset meanwhile.
#[sqlx::test]
async fn a_deactivated_agent_s_is_reset_too(db: PgPool) {
    add_ada(&db).await;
    let state = AppState::for_tests(&db);
    let api = Client::new(&db).await.in_state(state.clone());
    let ada = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    ada.sets_up(&state).await;
    let id = id_of(&db, ADA).await;
    let does = async |what: &str| {
        let uri = format!("/api/admin/agents/{id}/{what}");
        assert!(api.call("POST", &uri, None).await.0.is_success(), "{what}");
    };
    does("deactivate").await;
    assert_eq!(reset(&api, id).await.0, StatusCode::NO_CONTENT);
    assert_eq!(
        ada.tries(ADA, ADAS_PASSWORD).await,
        StatusCode::UNAUTHORIZED
    );
    does("reactivate").await;
    ada.signs_in(ADA, ADAS_PASSWORD).await;
}
