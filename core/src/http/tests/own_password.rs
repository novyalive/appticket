//! Changing one's own password is limited like signing in (docs/domain-rules.md, "Signing in"):
//! a wrong current password is a failed sign-in of the agent's account.

use std::time::Duration;

use axum::http::{HeaderMap, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::known_browser::{Browser, another_address};
use super::{Client, assert_refused, sign_in_from};
use crate::testing;

pub(super) const MARCO: &str = "marco@northgate.test";
const NEW: &str = "a long new password";
pub(super) const ADA: &str = "ada@northgate.test";
pub(super) const ADAS_PASSWORD: &str = "nine quiet boats at dawn";

/// Asks to change the agent's own password from `current`, which is "pw", to `new`.
pub(super) async fn change(
    api: &Client,
    current: &str,
    new: &str,
) -> (StatusCode, HeaderMap, Value) {
    let body = json!({"current_password": current, "new_password": new});
    api.call_with_headers("PUT", "/api/session/password", Some(body))
        .await
}

/// A session of the agent with `email` opened through the API of `api`'s core, from an address
/// no other sign-in of these tests comes from.
pub(super) async fn another_session(api: &Client, email: &str, password: &str) -> Client {
    let body = json!({"email": email, "password": password});
    let (status, headers, _) =
        super::post_from(&api.state, "203.0.113.200", &[], "/api/session", body).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let set_cookie = super::session_limits::session_set_cookie(&headers).expect("a session cookie");
    Client::with_cookie(api.state.clone(), set_cookie.split(';').next().unwrap())
}

/// Ada, another agent with a local password, which she has chosen.
pub(super) async fn add_ada(db: &PgPool) -> Uuid {
    let ada = crate::agents::add(
        db,
        crate::passwords::turn_for_tests().await,
        crate::security_record::Recording::command_line(),
        ADA,
        "Ada",
        None,
        Some(ADAS_PASSWORD),
    )
    .await
    .unwrap();
    crate::agents::count_password_as_chosen(db, ADA).await;
    ada.id
}

async fn signed_in(client: &Client) -> bool {
    client.call("GET", "/api/session", None).await.0 == StatusCode::OK
}

fn wrong_current() -> Value {
    json!({"error": "The current password is wrong."})
}

/// Changes refused for a wrong current password refuse signing in, from any address, and the
/// change itself with the right one, until a window has passed since the last of them.
#[sqlx::test]
async fn wrong_current_passwords_count_as_failed_sign_ins_of_the_account(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    for _ in 0..9 {
        let (status, _, body) = change(&api, "guess", NEW).await;
        assert_eq!((status, body), (StatusCode::FORBIDDEN, wrong_current()));
    }
    // The four past the limit waited, without the test waiting.
    assert_eq!(
        state.sign_in_limits.clock().sleeps(),
        [1, 2, 4, 8].map(Duration::from_secs)
    );

    let sign_in = sign_in_from(state, "198.51.100.4", &[], MARCO, "pw").await;
    assert_refused(&sign_in);
    let (status, headers, body) = change(&api, "pw", NEW).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body, sign_in.body);
    // The last of them waited 8 of the 900 seconds.
    assert_eq!(headers[header::RETRY_AFTER], "892");
    assert_eq!(sign_in.retry_after.as_deref(), Some("892"));
    assert!(signed_in(&api).await, "a refused change ends no session");

    state
        .sign_in_limits
        .clock()
        .advance(Duration::from_secs(892));
    assert_eq!(change(&api, "pw", NEW).await.0, StatusCode::NO_CONTENT);
    let old = sign_in_from(state, "198.51.100.4", &[], MARCO, "pw").await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
    let new = sign_in_from(state, "198.51.100.4", &[], MARCO, NEW).await;
    assert_eq!(new.status, StatusCode::NO_CONTENT);
}

/// They count for the address they come from too: past the limit it is refused any account, which
/// still signs in from elsewhere.
#[sqlx::test]
async fn wrong_current_passwords_count_for_the_address(db: PgPool) {
    let api = Client::new(&db).await;
    add_ada(&db).await;
    for _ in 0..9 {
        change(&api, "guess", NEW).await;
    }
    // The address the test client connects from.
    assert_refused(&sign_in_from(&api.state, "192.0.2.1", &[], ADA, ADAS_PASSWORD).await);
    let elsewhere = sign_in_from(&api.state, "198.51.100.4", &[], ADA, ADAS_PASSWORD).await;
    assert_eq!(elsewhere.status, StatusCode::NO_CONTENT);
}

/// Failed sign-ins of the account, from whatever addresses, refuse the change even with the right
/// current password; those of another account do not.
#[sqlx::test]
async fn failed_sign_ins_refuse_changing_the_password(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    add_ada(&db).await;
    let ada = another_session(&api, ADA, ADAS_PASSWORD).await;
    for n in 1..=9 {
        let from = format!("198.51.100.{n}");
        let answer = sign_in_from(state, &from, &[], MARCO, "guess").await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    }
    let (status, _, body) = change(&api, "pw", NEW).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(
        change(&ada, ADAS_PASSWORD, NEW).await.0,
        StatusCode::NO_CONTENT
    );

    state
        .sign_in_limits
        .clock()
        .advance(Duration::from_secs(15 * 60));
    assert_eq!(change(&api, "pw", NEW).await.0, StatusCode::NO_CONTENT);
}

/// Within the limit the right current password changes it, ends the other sessions and keeps this
/// one; like signing in, it clears the account's earlier failures.
#[sqlx::test]
async fn the_right_current_password_ends_the_other_sessions_and_clears_the_failures(db: PgPool) {
    let api = Client::new(&db).await;
    let elsewhere = another_session(&api, MARCO, "pw").await;
    for _ in 0..4 {
        change(&api, "guess", NEW).await;
    }
    assert_eq!(change(&api, "pw", NEW).await.0, StatusCode::NO_CONTENT);
    assert!(signed_in(&api).await);
    assert!(!signed_in(&elsewhere).await);

    // Eight failures leave one more attempt; with the four forgotten ones there would be none.
    for n in 1..=8 {
        let from = format!("198.51.100.{n}");
        sign_in_from(&api.state, &from, &[], MARCO, "guess").await;
    }
    let right = sign_in_from(&api.state, "198.51.100.99", &[], MARCO, NEW).await;
    assert_eq!(right.status, StatusCode::NO_CONTENT);
}

/// Changes sent all at once try no more passwords than one after the other.
#[sqlx::test]
async fn changes_sent_at_once_try_no_more_passwords_than_the_limits_allow(db: PgPool) {
    // Open the pool's connections first, so that the changes run side by side.
    let mut open = Vec::new();
    for _ in 0..db.options().get_max_connections() {
        open.push(db.acquire().await.unwrap());
    }
    drop(open);
    let api = Client::new(&db).await;
    let answers = futures_util::future::join_all((0..20).map(|_| change(&api, "guess", NEW))).await;
    let answered = |status| answers.iter().filter(|a| a.0 == status).count();
    assert_eq!(answered(StatusCode::FORBIDDEN), 9);
    assert_eq!(answered(StatusCode::TOO_MANY_REQUESTS), 11);
}

/// A new password the rules refuse, with the right current one, is no guess: it is answered the
/// same however often it is sent. With a wrong current password that is what is said, and counted.
#[sqlx::test]
async fn a_new_password_the_rules_refuse_is_no_failure(db: PgPool) {
    let api = Client::new(&db).await;
    let first = change(&api, "pw", "short").await;
    assert_eq!(first.0, StatusCode::CONFLICT, "{}", first.2);
    for _ in 0..12 {
        let again = change(&api, "pw", "short").await;
        assert_eq!((again.0, &again.2), (first.0, &first.2));
    }
    assert!(api.state.sign_in_limits.clock().sleeps().is_empty());

    for _ in 0..9 {
        let (status, _, body) = change(&api, "guess", "short").await;
        assert_eq!((status, body), (StatusCode::FORBIDDEN, wrong_current()));
    }
    assert_eq!(
        change(&api, "pw", "short").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// An agent without a local password has none to guess: told so however often they ask, and
/// nothing is counted for their account or their address.
#[sqlx::test]
async fn a_change_by_an_agent_without_a_local_password_is_not_counted(db: PgPool) {
    let api = Client::new(&db).await;
    let vera = crate::auth::tests::agent_without_local_password(&db, "vera.lind@example.com").await;
    let session = crate::auth::tests::open_session(
        &db,
        vera,
        crate::auth::OpenedWith::OpenIdConnect,
        crate::auth::tests::now(),
    )
    .await
    .unwrap();
    let vera = Client::with_cookie(
        api.state.clone(),
        &format!("{}={session}", crate::auth::SESSION_COOKIE),
    );
    for _ in 0..12 {
        let (status, _, body) = change(&vera, "guess", NEW).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            body,
            json!({"error": "You have no local password: you sign in through the identity \
                provider, and an administrator can give you a password."})
        );
    }
    // Both come from the same address.
    assert_eq!(change(&api, "guess", NEW).await.0, StatusCode::FORBIDDEN);
    assert!(api.state.sign_in_limits.clock().sleeps().is_empty());
}

/// An agent who manages agents resets the passwords of others, not their own, which they change
/// with the current one: refused, it changes nothing. The command line sets anyone's.
#[sqlx::test]
async fn an_agent_does_not_reset_their_own_password(db: PgPool) {
    let api = Client::new(&db).await;
    let other = another_session(&api, MARCO, "pw").await;
    let own = format!("/api/admin/agents/{}/password", api.agent);
    let (status, body) = api.call("POST", &own, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body,
        json!({"error": "You cannot reset your own password: change it from your account, giving \
            the current one, or another agent who manages agents can reset it."})
    );
    assert!(signed_in(&api).await);
    assert!(signed_in(&other).await);
    let sign_in = sign_in_from(&api.state, "198.51.100.4", &[], MARCO, "pw").await;
    assert_eq!(sign_in.status, StatusCode::NO_CONTENT);

    let ada = format!("/api/admin/agents/{}/password", add_ada(&db).await);
    let (status, body) = api.call("POST", &ada, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    crate::agents::reset_password(
        &db,
        crate::passwords::turn_for_tests().await,
        crate::security_record::Recording::command_line(),
        api.agent,
        Some(NEW),
    )
    .await
    .unwrap();
    assert!(!signed_in(&api).await);
    let sign_in = sign_in_from(&api.state, "198.51.100.4", &[], MARCO, NEW).await;
    assert_eq!(sign_in.status, StatusCode::OK, "right, and to be replaced");
}

/// A change under way when another agent resets the password is refused as from a session that has
/// ended, which it is by then, and is no failure: the password the other agent gave stays.
#[sqlx::test]
async fn a_change_under_way_does_not_undo_a_reset_password(db: PgPool) {
    let api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    let reset = format!("/api/admin/agents/{ada}/password");
    let (reset, changed) = change_while(&db, &api, ada, &reset).await;
    assert_eq!(reset.0, StatusCode::OK, "{}", reset.1);
    assert_eq!(changed, StatusCode::UNAUTHORIZED);
    // Eight failures leave one more attempt; had the change counted, there would be none.
    for n in 1..=8 {
        let from = format!("203.0.113.{n}");
        sign_in_from(&api.state, &from, &[], ADA, "guess").await;
    }
    let given = reset.1["password"].as_str().unwrap();
    let sign_in = sign_in_from(&api.state, "198.51.100.4", &[], ADA, given).await;
    assert_eq!(sign_in.status, StatusCode::OK, "right, and to be replaced");
}

/// So is one under way when the agent is deactivated: reactivated, they have the password they
/// had.
#[sqlx::test]
async fn a_change_under_way_when_the_agent_is_deactivated_is_refused(db: PgPool) {
    let api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    let deactivate = format!("/api/admin/agents/{ada}/deactivate");
    let (deactivated, changed) = change_while(&db, &api, ada, &deactivate).await;
    assert!(deactivated.0.is_success(), "{}", deactivated.1);
    assert_eq!(changed, StatusCode::UNAUTHORIZED);
    let reactivate = format!("/api/admin/agents/{ada}/reactivate");
    assert!(api.call("POST", &reactivate, None).await.0.is_success());
    let sign_in = sign_in_from(&api.state, "198.51.100.4", &[], ADA, ADAS_PASSWORD).await;
    assert_eq!(sign_in.status, StatusCode::NO_CONTENT);
}

/// Ada changes her password, with the right current one, while the request of `api`'s agent to
/// `uri` about her goes first: what that request and the status of her change answer.
async fn change_while(
    db: &PgPool,
    api: &Client,
    ada: Uuid,
    uri: &str,
) -> ((StatusCode, Value), StatusCode) {
    let session = another_session(api, ADA, ADAS_PASSWORD).await;
    // Holding Ada makes both wait for her, the other agent's request first.
    let mut holder = db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM agents WHERE id = $1 FOR UPDATE")
        .bind(ada)
        .execute(&mut *holder)
        .await
        .unwrap();
    let let_go = async {
        assert!(testing::statements_wait_for_locks(db, 2).await);
        holder.commit().await.unwrap();
    };
    let second = async {
        assert!(testing::some_statement_waits_for_a_lock(db).await);
        change(&session, ADAS_PASSWORD, NEW).await.0
    };
    // It fails rather than hang when the locks do not go as planned.
    let (first, changed, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(api.call("POST", uri, None), second, let_go)
    })
    .await
    .expect("the requests did not end in time");
    (first, changed)
}

/// A change of one's own e-mail, which a link to choose another password is sent to, takes the current password as
/// a change of the password does. The name takes none, nor does another agent's e-mail, nor one's own without a
/// local password.
#[sqlx::test]
async fn an_agent_gives_the_current_password_to_change_their_own_e_mail(db: PgPool) {
    let api = Client::new(&db).await;
    let of = |agent: Uuid| format!("/api/admin/agents/{agent}");
    let (me, no_content) = (of(api.agent), StatusCode::NO_CONTENT);
    let own = async || api.get("/api/session").await["email"].clone();
    let other = "marco.lenti@northgate.test";

    let name = json!({"email": " Marco@Northgate.test", "name": "Marco Lenti"});
    api.does("PUT", &me, name, no_content).await;
    let without = json!({"email": other, "name": "Marco Lenti"});
    let refused = api.does("PUT", &me, without, StatusCode::CONFLICT).await;
    assert_eq!(refused["code"], "current_password_needed");
    let mut details = json!({"email": other, "name": "Marco", "current_password": "guess"});
    let wrong = api.call("PUT", &me, Some(details.clone())).await;
    assert_eq!(wrong, (StatusCode::FORBIDDEN, wrong_current()));
    assert_eq!(own().await, MARCO);
    details["current_password"] = json!("pw");
    api.does("PUT", &me, details, no_content).await;
    assert_eq!(own().await, other);

    let ada = add_ada(&db).await;
    let edited = json!({"email": "ada.reed@northgate.test", "name": "Ada"});
    api.does("PUT", &of(ada), edited, no_content).await;

    sqlx::query("UPDATE agents SET password_hash = NULL WHERE id = $1")
        .bind(api.agent)
        .execute(&db)
        .await
        .unwrap();
    let session = crate::auth::tests::open_session(
        &db,
        api.agent,
        crate::auth::OpenedWith::OpenIdConnect,
        crate::auth::tests::now(),
    );
    let cookie = format!("{}={}", crate::auth::SESSION_COOKIE, session.await.unwrap());
    let edited = json!({"email": MARCO, "name": "Marco"});
    Client::with_cookie(api.state.clone(), &cookie)
        .does("PUT", &me, edited, no_content)
        .await;
}

/// In whichever browser they are given they count with those not known, which no cookie tells them from there.
#[sqlx::test]
async fn wrong_passwords_given_to_change_the_e_mail_count_with_the_unknown_browsers(db: PgPool) {
    let api = Client::new(&db).await;
    let known = Browser::known(&api.state, MARCO, "pw").await;
    let me = format!("/api/admin/agents/{}", api.agent);
    let edit = async || {
        let body =
            json!({"email": "lenti@northgate.test", "name": "Marco", "current_password": "guess"});
        known.sends(&another_address(), "PUT", &me, body).await.0
    };
    for _ in 0..9 {
        assert_eq!(edit().await, StatusCode::FORBIDDEN);
    }
    assert_eq!(edit().await, StatusCode::TOO_MANY_REQUESTS);
    Browser::new(&api.state).is_refused(MARCO).await;
    known.signs_in(MARCO, "pw").await;
}

/// The wrong ones given for it are failed sign-ins of the account, in one count with the others: past the limit
/// the right one is refused too.
#[sqlx::test]
async fn wrong_passwords_given_to_change_the_e_mail_count_as_failed_sign_ins(db: PgPool) {
    let api = Client::new(&db).await;
    let me = format!("/api/admin/agents/{}", api.agent);
    let edit = async |current: &str| {
        let body = json!({"email": "lenti@northgate.test", "name": "Marco",
            "current_password": current});
        api.call("PUT", &me, Some(body)).await.0
    };
    for _ in 0..8 {
        assert_eq!(edit("guess").await, StatusCode::FORBIDDEN);
    }
    assert_eq!(change(&api, "guess", NEW).await.0, StatusCode::FORBIDDEN);
    assert_eq!(edit("pw").await, StatusCode::TOO_MANY_REQUESTS);
    assert_refused(&sign_in_from(&api.state, "198.51.100.4", &[], MARCO, "pw").await);
}
