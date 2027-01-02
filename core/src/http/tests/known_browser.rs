//! A known browser (docs/domain-rules.md, "Signing in"): one that an agent has signed in from with a
//! password has its own count of their failed sign-ins, apart from that of the browsers they never used.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::own_password::{ADA, ADAS_PASSWORD, add_ada};
use super::security_record::{OFFICE, RECORD, Statements, identity};
use super::security_record_commands::run;
use super::statistics_export::File;
use super::{Client, before_the_upgrade, connection_from, with_identity_provider};
use crate::actor::Actor;
use crate::http::{AppState, router};
use crate::security_record::Recording;

const BO: &str = "bo@northgate.test";
const COOKIE: &str = "hd_known_browser";
const NEW: &str = "a green ladder over the river";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// A browser as far as the cookies go: it keeps those it is set, forgets those it is told to, and sends
/// each to the path it is for. It comes from another address every time, so that only the account's limit
/// holds it back.
pub(super) struct Browser {
    state: AppState,
    /// The value and the path of each, by name.
    cookies: RefCell<BTreeMap<String, (String, String)>>,
}

thread_local! {
    /// How many addresses the browsers of this test have come from.
    static ADDRESSES: Cell<u16> = const { Cell::new(0) };
}

/// An address that nothing else of this test comes from.
pub(super) fn another_address() -> String {
    let n = ADDRESSES.replace(ADDRESSES.get() + 1);
    format!("2001:db8:0:{n:x}::1")
}

impl Browser {
    pub(super) fn new(state: &AppState) -> Browser {
        Browser {
            state: state.clone(),
            cookies: RefCell::default(),
        }
    }

    /// This browser, as another core that serves it has it.
    pub(super) fn in_state(&self, state: &AppState) -> Browser {
        Browser {
            state: state.clone(),
            cookies: self.cookies.clone(),
        }
    }

    /// One where the agent with `email` has signed in with `password`.
    pub(super) async fn known(state: &AppState, email: &str, password: &str) -> Browser {
        let browser = Browser::new(state);
        browser.signs_in(email, password).await;
        browser
    }

    /// It loses what makes it known.
    pub(super) fn is_known_no_more(&self) {
        self.cookies.borrow_mut().remove(COOKIE).unwrap();
    }

    pub(super) async fn sends(
        &self,
        from: &str,
        method: &str,
        uri: &str,
        body: Value,
    ) -> (StatusCode, HeaderMap, Value) {
        let sent: Vec<String> = (self.cookies.borrow().iter())
            .filter(|(_, (_, path))| {
                uri == path || uri.starts_with(&format!("{}/", path.trim_end_matches('/')))
            })
            .map(|(name, (value, _))| format!("{name}={value}"))
            .collect();
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, sent.join("; "))
            .header(header::CONTENT_TYPE, "application/json")
            .extension(connection_from(from));
        let response = router(self.state.clone())
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        for line in headers.get_all(header::SET_COOKIE) {
            let line = line.to_str().unwrap();
            let (name, value) = line.split(';').next().unwrap().split_once('=').unwrap();
            let attribute = |name: &str| {
                line.split("; ")
                    .find_map(|one| one.strip_prefix(&format!("{name}=")))
            };
            let mut cookies = self.cookies.borrow_mut();
            if attribute("Max-Age") == Some("0") {
                cookies.remove(name);
            } else {
                let path = attribute("Path").unwrap().to_owned();
                cookies.insert(name.to_owned(), (value.to_owned(), path));
            }
        }
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, body)
    }

    /// What signing in answers.
    pub(super) async fn tries(&self, email: &str, password: &str) -> StatusCode {
        let body = json!({"email": email, "password": password});
        let from = another_address();
        self.sends(&from, "POST", "/api/session", body).await.0
    }

    pub(super) async fn signs_in(&self, email: &str, password: &str) {
        assert_eq!(self.tries(email, password).await, StatusCode::NO_CONTENT);
    }

    /// Changes the password of the agent signed in here.
    async fn changes(&self, current: &str, new: &str) -> StatusCode {
        let body = json!({"current_password": current, "new_password": new});
        let from = another_address();
        self.sends(&from, "PUT", "/api/session/password", body)
            .await
            .0
    }

    /// Fails to sign in as `email` nine times, all that are checked within a window.
    async fn uses_up(&self, email: &str) {
        for n in 1..=9 {
            let status = self.tries(email, "a guess").await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{n}");
        }
        self.is_refused(email).await;
    }

    /// The right password makes no difference to a refusal, so a wrong one shows it as well.
    pub(super) async fn is_refused(&self, email: &str) {
        let status = self.tries(email, "a guess").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    /// The marks of this browser, as its cookie has them.
    fn marks(&self) -> Option<String> {
        self.cookies.borrow().get(COOKIE).map(|c| c.0.clone())
    }

    /// Has `marks` in the cookie, wherever they come from.
    fn with_marks(self, marks: &str) -> Browser {
        let cookie = (marks.to_owned(), "/api/session".to_owned());
        self.cookies.borrow_mut().insert(COOKIE.to_owned(), cookie);
        self
    }
}

/// Ada, and the core that her browsers sign in to.
async fn core_with_ada(db: &PgPool) -> AppState {
    add_ada(db).await;
    AppState::for_tests(db)
}

/// Bo, another agent, with the same password as Ada.
async fn add_bo(db: &PgPool) {
    let turn = crate::passwords::turn_for_tests().await;
    let by = Recording::command_line();
    crate::agents::add(db, turn, by, BO, "Bo", None, Some(ADAS_PASSWORD))
        .await
        .unwrap();
    crate::agents::count_password_as_chosen(db, BO).await;
}

/// Goes past the window, after which no failure counts.
fn a_window_later(state: &AppState) {
    (state.sign_in_limits.clock()).advance(Duration::from_secs(15 * 60));
}

/// Failures in browsers the agent never used refuse those, and not one they have signed in from.
#[sqlx::test]
async fn mistakes_made_elsewhere_do_not_hold_back_a_known_browser(db: PgPool) {
    let state = core_with_ada(&db).await;
    let known = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    Browser::new(&state).uses_up(ADA).await;
    Browser::new(&state).is_refused(ADA).await;
    known.signs_in(ADA, ADAS_PASSWORD).await;
    // Signing in there clears its own count alone.
    Browser::new(&state).is_refused(ADA).await;
}

/// A known browser past its limit holds back neither the browsers the agent never used nor another
/// known one.
#[sqlx::test]
async fn a_known_browser_past_its_limit_does_not_hold_back_the_others(db: PgPool) {
    let state = core_with_ada(&db).await;
    let known = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    let other = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    known.uses_up(ADA).await;
    other.signs_in(ADA, ADAS_PASSWORD).await;
    Browser::known(&state, ADA, ADAS_PASSWORD).await;
    known.is_refused(ADA).await;
    a_window_later(&state);
    known.signs_in(ADA, ADAS_PASSWORD).await;
}

/// Whether `browser` is a known one of the agent with `email`: past the limit of the browsers they never used,
/// one still has its password checked there. Nothing of it counts any more afterwards.
async fn is_known(browser: &Browser, email: &str) -> bool {
    let elsewhere = Browser::new(&browser.state);
    while elsewhere.tries(email, "a guess").await == StatusCode::UNAUTHORIZED {}
    elsewhere.is_refused(email).await;
    let known = match browser.tries(email, "a guess").await {
        StatusCode::UNAUTHORIZED => true,
        StatusCode::TOO_MANY_REQUESTS => false,
        other => panic!("{other}"),
    };
    a_window_later(&browser.state);
    known
}

/// The current password asked to change one's own counts where signing in there does: a known browser's with
/// its own count, both ways, and that of one never used with the others.
#[sqlx::test]
async fn the_current_password_counts_where_signing_in_there_does(db: PgPool) {
    let state = core_with_ada(&db).await;
    let known = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    let other = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    // Ada signed in there, but it has lost its mark.
    let unknown = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    unknown.cookies.borrow_mut().remove(COOKIE);

    for _ in 0..5 {
        assert_eq!(known.changes("a guess", NEW).await, StatusCode::FORBIDDEN);
    }
    for _ in 0..4 {
        assert_eq!(known.tries(ADA, "a guess").await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        known.changes(ADAS_PASSWORD, NEW).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    known.is_refused(ADA).await;

    for _ in 0..9 {
        assert_eq!(unknown.changes("a guess", NEW).await, StatusCode::FORBIDDEN);
    }
    Browser::new(&state).is_refused(ADA).await;
    assert_eq!(
        other.changes(ADAS_PASSWORD, NEW).await,
        StatusCode::NO_CONTENT
    );
}

/// Without a mark of the agent's that holds, a browser counts with those never used, all in one count:
/// without any, with another agent's, with one that has ended and with one made up.
#[sqlx::test]
async fn without_a_mark_that_holds_attempts_count_with_the_unknown_browsers(db: PgPool) {
    let state = core_with_ada(&db).await;
    add_bo(&db).await;
    let ended = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    run(&db, &["agent", "set-password", ADA, "--password", NEW])
        .await
        .unwrap();
    crate::agents::count_password_as_chosen(&db, ADA).await;
    let known = Browser::known(&state, ADA, NEW).await;
    let browsers = [
        Browser::new(&state),
        Browser::known(&state, BO, ADAS_PASSWORD).await,
        ended,
        Browser::new(&state).with_marks(&"0f".repeat(32)),
        Browser::new(&state).with_marks("..%00.\u{fffd}"),
        Browser::new(&state).with_marks(&"a.".repeat(2000)),
    ];
    for browser in browsers.iter().cycle().take(9) {
        assert_eq!(
            browser.tries(ADA, "a guess").await,
            StatusCode::UNAUTHORIZED
        );
    }
    for browser in &browsers {
        browser.is_refused(ADA).await;
    }
    known.signs_in(ADA, NEW).await;
}

/// It is known until 90 days have passed since the last sign-in there, each of which starts them again.
#[sqlx::test]
async fn a_browser_is_known_for_ninety_days_from_the_last_sign_in(db: PgPool) {
    const MINUTE: Duration = Duration::from_secs(60);
    let state = core_with_ada(&db).await;
    let go_by = |time| {
        state.session_limits.clock().advance(time);
        state.sign_in_limits.clock().advance(time);
    };
    let browser = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    go_by(60 * DAY);
    browser.signs_in(ADA, ADAS_PASSWORD).await;
    go_by(90 * DAY - MINUTE);
    Browser::new(&state).uses_up(ADA).await;
    assert_eq!(
        browser.tries(ADA, "a guess").await,
        StatusCode::UNAUTHORIZED
    );
    go_by(MINUTE);
    browser.is_refused(ADA).await;
}

/// Agents who share a browser have a count each there, apart from the one they have elsewhere.
#[sqlx::test]
async fn agents_who_share_a_browser_have_a_count_each_there(db: PgPool) {
    let state = core_with_ada(&db).await;
    add_bo(&db).await;
    let shared = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    shared.signs_in(BO, ADAS_PASSWORD).await;
    shared.uses_up(ADA).await;
    Browser::new(&state).uses_up(BO).await;
    // Ada is refused there alone, and Bo elsewhere alone.
    shared.signs_in(BO, ADAS_PASSWORD).await;
    shared.is_refused(ADA).await;
    Browser::known(&state, ADA, ADAS_PASSWORD).await;
    a_window_later(&state);
    shared.signs_in(ADA, ADAS_PASSWORD).await;
}

/// A mark is another one at every sign-in, and never one that the browser came with: a copy of the one
/// before, or one put there by somebody else, makes no browser known.
#[sqlx::test]
async fn each_sign_in_gives_the_browser_a_mark_of_its_own(db: PgPool) {
    let state = core_with_ada(&db).await;
    let browser = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    let copied = browser.marks().unwrap();
    browser.signs_in(ADA, ADAS_PASSWORD).await;
    assert_ne!(browser.marks().unwrap(), copied);
    assert!(!is_known(&Browser::new(&state).with_marks(&copied), ADA).await);
    assert!(is_known(&browser, ADA).await);

    let invented = "0f".repeat(32);
    let browser = Browser::new(&state).with_marks(&invented);
    browser.signs_in(ADA, ADAS_PASSWORD).await;
    assert!(!browser.marks().unwrap().contains(&invented));
    assert!(!is_known(&Browser::new(&state).with_marks(&invented), ADA).await);
}

/// The cookie is kept from scripts, from other sites and from plain HTTP, goes only to the requests about an
/// agent's sign-in and session, and stays for as long as the browser is known. The core keeps the mark as a hash.
#[sqlx::test]
async fn the_cookie_goes_only_to_sign_ins_and_sessions_and_no_script_reads_it(db: PgPool) {
    let state = core_with_ada(&db).await;
    let browser = Browser::new(&state);
    let right = json!({"email": ADA, "password": ADAS_PASSWORD});
    let (_, headers, _) = browser.sends(OFFICE, "POST", "/api/session", right).await;
    let set = headers.get_all(header::SET_COOKIE).iter();
    let set = set
        .map(|line| line.to_str().unwrap())
        .find(|line| line.starts_with(&format!("{COOKIE}=")))
        .unwrap();
    for attribute in [
        "HttpOnly",
        "Secure",
        "SameSite=Lax",
        "Path=/api/session",
        "Max-Age=7776000",
    ] {
        assert!(
            set.split("; ").any(|a| a == attribute),
            "{attribute}: {set}"
        );
    }
    let mark = browser.marks().unwrap();
    let kept: String = sqlx::query_scalar("SELECT k::text FROM agent_known_browsers k")
        .fetch_one(&db)
        .await
        .unwrap();
    assert!(!kept.contains(&mark) && !kept.contains(&hex::encode(&mark)));
}

/// The mark comes with the session and not before: a right password with a step left gives none, nor does one
/// that is wrong, nor signing in through the identity provider.
#[sqlx::test]
async fn only_a_completed_sign_in_with_a_password_marks_the_browser(db: PgPool) {
    let state = with_identity_provider(&db, "https://login.example.com/realms/staff");
    add_ada(&db).await;
    run(
        &db,
        &["agent", "set-password", ADA, "--password", ADAS_PASSWORD],
    )
    .await
    .unwrap();
    let browser = Browser::new(&state);
    assert_eq!(
        browser.tries(ADA, "a guess").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(browser.tries(ADA, ADAS_PASSWORD).await, StatusCode::OK);
    assert_eq!(browser.marks(), None);
    let choose = json!({"new_password": NEW});
    let (status, ..) = browser
        .sends(OFFICE, "PUT", "/api/session/under-way/password", choose)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(is_known(&browser, ADA).await);

    let by = Actor::core_on_request(OFFICE.parse().unwrap());
    let now = crate::auth::tests::now();
    crate::identities::sign_in(
        &db,
        state.recording(&by),
        &identity("sub-ada", ADA, true),
        now,
    )
    .await
    .unwrap()
    .unwrap();
    let known: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_known_browsers")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(known, 1);
}

/// An agent who changes their password keeps known the browser they change it in, for what was left of its
/// time, and no other. A change that is refused ends none.
#[sqlx::test]
async fn a_password_changed_by_the_agent_keeps_that_browser_alone(db: PgPool) {
    let state = core_with_ada(&db).await;
    let here = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    let elsewhere = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    assert_eq!(here.changes("a guess", NEW).await, StatusCode::FORBIDDEN);
    assert_eq!(
        here.changes(ADAS_PASSWORD, "short").await,
        StatusCode::CONFLICT
    );
    assert!(is_known(&elsewhere, ADA).await);

    state.sign_in_limits.clock().advance(60 * DAY);
    assert_eq!(
        here.changes(ADAS_PASSWORD, NEW).await,
        StatusCode::NO_CONTENT
    );
    assert!(!is_known(&elsewhere, ADA).await);
    assert!(is_known(&here, ADA).await);
    state.sign_in_limits.clock().advance(30 * DAY);
    assert!(
        !is_known(&here, ADA).await,
        "90 days from the sign-in, not from the change"
    );
    here.signs_in(ADA, NEW).await;
}

/// The browser an agent changes their password in has another mark from then on, as after a sign-in: a copy of
/// the one before makes none known. The marks of others there stay.
#[sqlx::test]
async fn a_password_changed_by_the_agent_gives_that_browser_another_mark(db: PgPool) {
    let state = core_with_ada(&db).await;
    add_bo(&db).await;
    let shared = Browser::known(&state, BO, ADAS_PASSWORD).await;
    shared.signs_in(ADA, ADAS_PASSWORD).await;
    let copied = shared.marks().unwrap();
    assert_eq!(
        shared.changes(ADAS_PASSWORD, NEW).await,
        StatusCode::NO_CONTENT
    );
    assert!(!is_known(&Browser::new(&state).with_marks(&copied), ADA).await);
    assert!(is_known(&shared, ADA).await);
    assert!(is_known(&shared, BO).await);
}

/// A change that is made says so and gives the new mark also when the failures there cannot be cleared, and
/// so does a sign-in: they only stay counted.
#[sqlx::test]
async fn failures_that_cannot_be_cleared_do_not_keep_back_the_new_mark(db: PgPool) {
    let state = core_with_ada(&db).await;
    let browser = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    sqlx::raw_sql(
        "CREATE FUNCTION keep_failures() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'kept'; END $$;
         CREATE TRIGGER keep_failures BEFORE UPDATE ON sign_in_failures
         FOR EACH STATEMENT EXECUTE FUNCTION keep_failures()",
    )
    .execute(&db)
    .await
    .unwrap();
    let before = browser.marks();
    assert_eq!(
        browser.changes(ADAS_PASSWORD, NEW).await,
        StatusCode::NO_CONTENT
    );
    let changed = browser.marks();
    assert_ne!(changed, before);
    browser.signs_in(ADA, NEW).await;
    assert_ne!(browser.marks(), changed);

    sqlx::raw_sql("DROP TRIGGER keep_failures ON sign_in_failures")
        .execute(&db)
        .await
        .unwrap();
    assert!(is_known(&browser, ADA).await);
}

/// The limit per address is one for all browsers: what a known browser fails there refuses any other, for
/// any account, and nobody elsewhere.
#[sqlx::test]
async fn the_address_has_one_count_for_known_browsers_and_all_others(db: PgPool) {
    let state = core_with_ada(&db).await;
    add_bo(&db).await;
    let known = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    let from_the_office = async |browser: &Browser, email: &str, password: &str| {
        let body = json!({"email": email, "password": password});
        browser.sends(OFFICE, "POST", "/api/session", body).await.0
    };
    for _ in 0..9 {
        let status = from_the_office(&known, ADA, "a guess").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let other = Browser::new(&state);
    let status = from_the_office(&other, BO, ADAS_PASSWORD).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    other.signs_in(BO, ADAS_PASSWORD).await;
}

/// A password changed in a browser that was not known makes it none.
#[sqlx::test]
async fn a_password_changed_in_an_unknown_browser_does_not_make_it_known(db: PgPool) {
    let state = core_with_ada(&db).await;
    let browser = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    let marks = browser.cookies.borrow_mut().remove(COOKIE).unwrap().0;
    assert_eq!(
        browser.changes(ADAS_PASSWORD, NEW).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(browser.marks(), None);
    assert!(!is_known(&browser.with_marks(&marks), ADA).await);
}

/// Whoever else sets or removes the password, and whoever deactivates the agent, ends the browsers known to
/// them, and no other agent's.
#[sqlx::test]
async fn the_known_browsers_end_when_somebody_else_changes_how_the_agent_signs_in(db: PgPool) {
    let state = with_identity_provider(&db, "https://login.example.com/realms/staff");
    let admin = Client::new(&db).await.in_state(state.clone());
    let ada = add_ada(&db).await;
    add_bo(&db).await;
    let bos = Browser::known(&state, BO, ADAS_PASSWORD).await;
    let about_ada = |what: &str| format!("/api/admin/agents/{ada}/{what}");
    let does = async |method: &str, what: &str| {
        let (status, answer) = admin.call(method, &about_ada(what), None).await;
        assert!(status.is_success(), "{method} {what}: {answer}");
    };
    let set_from_the_command_line = async || {
        let set = ["agent", "set-password", ADA, "--password", ADAS_PASSWORD];
        run(&db, &set).await.unwrap();
    };
    // Signs in with the password Ada has now, which counts as chosen.
    let known_again = async || {
        set_from_the_command_line().await;
        crate::agents::count_password_as_chosen(&db, ADA).await;
        let browser = Browser::known(&state, ADA, ADAS_PASSWORD).await;
        assert!(is_known(&browser, ADA).await);
        browser
    };

    let browser = known_again().await;
    does("POST", "password").await;
    assert!(!is_known(&browser, ADA).await, "reset in Administration");

    let browser = known_again().await;
    set_from_the_command_line().await;
    assert!(!is_known(&browser, ADA).await, "set from the command line");
    // She replaces it in another browser: the first is no more known than before.
    let other = Browser::new(&state);
    assert_eq!(other.tries(ADA, ADAS_PASSWORD).await, StatusCode::OK);
    let choose = json!({"new_password": NEW});
    let (status, ..) = other
        .sends(OFFICE, "PUT", "/api/session/under-way/password", choose)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(is_known(&other, ADA).await);
    assert!(
        !is_known(&browser, ADA).await,
        "replaced at a first sign-in"
    );

    let browser = known_again().await;
    does("POST", "deactivate").await;
    assert!(!is_known(&browser, ADA).await, "deactivated");
    does("POST", "reactivate").await;
    assert!(!is_known(&browser, ADA).await, "reactivated");

    let browser = known_again().await;
    let by = Actor::core_on_request(OFFICE.parse().unwrap());
    let now = crate::auth::tests::now();
    crate::identities::sign_in(
        &db,
        state.recording(&by),
        &identity("sub-ada", ADA, true),
        now,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(is_known(&browser, ADA).await, "linked to the provider");
    does("DELETE", "password").await;
    assert!(!is_known(&browser, ADA).await, "without a password");

    assert!(is_known(&bos, BO).await);
}

/// Neither the answers nor what the database is asked tell a known browser from any other, nor whether an
/// agent has the account: for as long as the password is checked, and once it no longer is.
#[sqlx::test]
async fn nothing_tells_a_known_browser_from_another_nor_whether_the_account_exists(db: PgPool) {
    let state = core_with_ada(&db).await;
    add_bo(&db).await;
    let known = || Browser::known(&state, ADA, ADAS_PASSWORD);
    let ghost = "ghost@northgate.test";
    let tried = [
        (known().await, ADA),
        (known().await, ghost),
        (Browser::known(&state, BO, ADAS_PASSWORD).await, ADA),
        (Browser::new(&state).with_marks(&"0f".repeat(32)), ADA),
        (Browser::new(&state).with_marks(&"0f".repeat(32)), ghost),
        (Browser::new(&state), ADA),
        (Browser::new(&state), ghost),
    ];
    let statements = Statements::default();
    let _capture = statements.capture();
    let mut first = None;
    for (browser, email) in &tried {
        a_window_later(&state);
        let waited = state.sign_in_limits.clock().sleeps().len();
        statements.take();
        let mut answers = Vec::new();
        for _ in 0..11 {
            let guess = json!({"email": email, "password": "a guess"});
            let from = another_address();
            let (status, headers, body) = browser.sends(&from, "POST", "/api/session", guess).await;
            answers.push((status, headers, body));
        }
        assert_eq!(answers[8].0, StatusCode::UNAUTHORIZED);
        assert_eq!(answers[9].0, StatusCode::TOO_MANY_REQUESTS);
        let waits = state.sign_in_limits.clock().sleeps().split_off(waited);
        let asked = statements.take();
        // Whose the marks are is asked without saying whose account it is for: looking that up could take
        // longer for one that exists.
        let of_marks: Vec<_> = (asked.iter())
            .filter(|one| one.contains("agent_known_browsers"))
            .collect();
        assert_eq!(of_marks.len(), 11, "{asked:?}");
        assert!(of_marks.iter().all(|one| !one.contains("email =")));
        let all = (answers, waits, asked);
        assert_eq!(&all, first.get_or_insert(all.clone()), "{email}");
    }
}

/// Attempts sent at once from a known browser have no more passwords checked than one after the other.
#[sqlx::test]
async fn attempts_sent_at_once_from_a_known_browser_do_not_go_past_its_limit(db: PgPool) {
    let state = core_with_ada(&db).await;
    let known = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    // The pool's connections first, so that the attempts run side by side.
    let mut open = Vec::new();
    for _ in 0..db.options().get_max_connections() {
        open.push(db.acquire().await.unwrap());
    }
    drop(open);
    let attempts = (0..20).map(|_| known.tries(ADA, "a guess"));
    let answers = futures_util::future::join_all(attempts).await;
    let answered = |status| answers.iter().filter(|a| **a == status).count();
    assert_eq!(answered(StatusCode::UNAUTHORIZED), 9);
    assert_eq!(answered(StatusCode::TOO_MANY_REQUESTS), 11);
}

/// The first attempt refused in each count has an entry, which says whether the browser was a known one of the
/// agent, whichever the limit; no other entry says it. So does the file of the record.
#[sqlx::test]
async fn the_record_says_whether_the_refused_browser_was_a_known_one(db: PgPool) {
    let admin = Client::new(&db).await;
    let state = admin.state.clone();
    add_ada(&db).await;
    let known = Browser::known(&state, ADA, ADAS_PASSWORD).await;
    known.uses_up(ADA).await;
    Browser::new(&state).uses_up(ADA).await;
    known.is_refused(ADA).await;
    Browser::new(&state).uses_up("ghost@northgate.test").await;
    a_window_later(&state);
    // The address's limit, which every browser there has.
    for n in 0..9 {
        let guess = json!({"email": format!("ghost{n}@northgate.test"), "password": "a guess"});
        let (status, ..) = known.sends(OFFICE, "POST", "/api/session", guess).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let right = json!({"email": ADA, "password": ADAS_PASSWORD});
    let (status, ..) = known.sends(OFFICE, "POST", "/api/session", right).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    let refused = format!("{RECORD}?kind=agent.sign_in_refused");
    let page = admin.get(&refused).await;
    let said: Vec<Value> = (page["entries"].as_array().unwrap().iter())
        .map(|e| json!([e["concerns_name"], e["refused_for"], e["known_browser"]]))
        .collect();
    assert_eq!(
        said,
        [
            json!(["Ada", ["address"], true]),
            json!([null, ["account"], false]),
            json!(["Ada", ["account"], false]),
            json!(["Ada", ["account"], true]),
        ]
    );
    let file = File::at(&admin, &refused.replace('?', "/export?")).await;
    assert_eq!(
        file.column("known_browser"),
        ["true", "false", "false", "true"]
    );
    for kind in ["agent.sign_in_failed", "agent.signed_in"] {
        let page = admin.get(&format!("{RECORD}?kind={kind}")).await;
        assert_eq!(page["entries"][0]["known_browser"], Value::Null, "{kind}");
    }
}

/// What was there before the upgrade stays: an entry of the record, which does not say which browser it was,
/// and the failures, which count with the browsers never used.
#[sqlx::test(migrations = false)]
async fn an_upgrade_keeps_the_entries_and_the_failures_there(db: PgPool) {
    let migrator = before_the_upgrade(&db, "known browsers").await;
    sqlx::query(
        "INSERT INTO security_record
             (id, at, kind, category, by_whom, address, concerns, sign_in_method, refused_for)
         VALUES (gen_random_uuid(), now(), 'agent.sign_in_refused', 'security', 'nobody', '203.0.113.7',
                 'unknown_account', 'password', '{account}')",
    )
    .execute(&db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sign_in_failures (id, account, address, failed_at)
         SELECT gen_random_uuid(), $1, '203.0.113.' || n, $2 FROM generate_series(1, 9) n",
    )
    .bind(ADA)
    .bind(crate::auth::tests::now())
    .execute(&db)
    .await
    .unwrap();
    migrator.run(&db).await.unwrap();
    let admin = Client::new(&db).await;
    let page = admin.get(RECORD).await;
    assert_eq!(page["entries"][0]["refused_for"], json!(["account"]));
    assert_eq!(page["entries"][0]["known_browser"], Value::Null);
    add_ada(&db).await;
    Browser::new(&admin.state).is_refused(ADA).await;
}
