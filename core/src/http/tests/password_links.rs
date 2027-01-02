//! An agent who has forgotten their password gets a link by e-mail to choose another
//! (docs/domain-rules.md, "Signing in"), which opens no session and tells nobody who is an agent.

use std::time::Duration;

use axum::http::{HeaderMap, StatusCode, header};
use lettre::transport::stub::AsyncStubTransport;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::anonymising_meanwhile::Slow;
use super::known_browser::{Browser, another_address};
use super::own_password::{ADA, ADAS_PASSWORD, add_ada, another_session};
use super::removed_passages::columns_with;
use super::security_record::{OFFICE, all_entries, identity, refuse_entries, told};
use super::security_record_changes::through_the_provider;
use super::security_record_commands::run;
use super::sign_in_under_way::{CHOSEN, GIVEN, asked_for, choose};
use super::two_step_sign_in::asked_for_a_code;
use super::{Client, Logs, post_from, sign_in_from, with_identity_provider};
use crate::http::AppState;
use crate::outbound::Sender;
use crate::password_links::PasswordLinkSender;
use crate::security_record::Recording;
use crate::sign_in_limits::SignInLimits;
use crate::testing;

const ASK: &str = "/api/session/password-link";
const CHOOSE: &str = "/api/session/password-link/password";
const NEW: &str = "a green ladder over the river";
const PAGE: &str = "https://helpdesk.example.com/#/new-password/";

/// Asks for a link for `email` from a page in `language`, and waits for what the core does once it has
/// answered: the answer as it came, but for its date.
async fn ask_from(
    state: &AppState,
    from: &str,
    email: &str,
    language: &str,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let body = json!({"email": email, "language": language});
    let (status, mut headers, bytes) = post_from(state, from, &[], ASK, body).await;
    state.settle().await;
    headers.remove(header::DATE);
    (status, headers, bytes.to_vec())
}

/// An e-mail as it was given to the mail server.
struct Sent {
    to: String,
    headers: String,
    subject: String,
    text: String,
    raw: String,
}

/// Delivers the e-mails that wait to be sent.
async fn delivered(state: &AppState) -> Vec<Sent> {
    let server = AsyncStubTransport::new_ok();
    let clock = state.session_limits.clock();
    crate::outbound::deliver_due(&state.db, &server, clock, None)
        .await
        .unwrap();
    let sent = server.messages().await;
    sent.iter()
        .map(|(envelope, raw)| {
            let message = mail_parser::MessageParser::default().parse(raw).unwrap();
            Sent {
                to: envelope.to()[0].to_string(),
                headers: raw.split("\r\n\r\n").next().unwrap().to_owned(),
                subject: message.subject().unwrap().to_owned(),
                text: message.body_text(0).unwrap().replace("\r\n", "\n"),
                raw: raw.clone(),
            }
        })
        .collect()
}

/// The token of the link in an e-mail's text.
fn token_in(text: &str) -> String {
    text.split_whitespace()
        .find_map(|word| word.strip_prefix(PAGE))
        .unwrap_or_else(|| panic!("no link in {text:?}"))
        .to_owned()
}

/// The token of a link sent to `email`, asked for from an address that nothing else comes from.
async fn token_for(state: &AppState, email: &str) -> String {
    let (status, _, _) = ask_from(state, &another_address(), email, "en").await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let sent = delivered(state).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, email);
    token_in(&sent[0].text)
}

/// An agent added, and the token of a link they asked for.
pub(super) async fn with_a_password_link(state: &AppState, email: &str) -> (uuid::Uuid, String) {
    (agent(&state.db, email).await, token_for(state, email).await)
}

/// Chooses `new` with the link that has `token`, in a browser that nobody has signed in with.
async fn choose_with(state: &AppState, token: &str, new: &str) -> (StatusCode, HeaderMap, Value) {
    let body = json!({"token": token, "new_password": new});
    Browser::new(state)
        .sends(&another_address(), "PUT", CHOOSE, body)
        .await
}

/// The link with `token` chooses no password, and the answer says only that it does not work.
async fn assert_ended(state: &AppState, token: &str, why: &str) {
    let (status, _, body) = choose_with(state, token, NEW).await;
    assert_eq!(status, StatusCode::CONFLICT, "{why}");
    assert_eq!(
        body,
        json!({
            "error": "This link does not work any more: ask for another one on the sign-in page.",
            "code": "password_link_ended",
        }),
        "{why}"
    );
}

/// What signing in answers, from an address that nothing else comes from.
async fn sign_in(state: &AppState, email: &str, password: &str) -> StatusCode {
    sign_in_from(state, &another_address(), &[], email, password)
        .await
        .status
}

async fn core_with_ada(db: &PgPool) -> AppState {
    add_ada(db).await;
    AppState::for_tests(db)
}

fn later(state: &AppState, seconds: u64) {
    (state.session_limits.clock()).advance(Duration::from_secs(seconds));
}

#[sqlx::test]
async fn an_agent_chooses_a_new_password_with_the_link_sent_to_them(db: PgPool) {
    let state = core_with_ada(&db).await;
    let open = Browser::known(&state, ADA, ADAS_PASSWORD).await;

    let (status, _, body) = ask_from(&state, OFFICE, " Ada@Northgate.test ", "en").await;
    assert_eq!((status, body), (StatusCode::ACCEPTED, Vec::new()));
    let sent = delivered(&state).await;
    assert_eq!(sent.len(), 1);
    let Sent { to, subject, .. } = &sent[0];
    assert_eq!(
        (to.as_str(), subject.as_str()),
        (ADA, "Choose a new password for Help desk")
    );
    let token = token_in(&sent[0].text);

    let (status, headers, body) = choose_with(&state, &token, NEW).await;
    assert_eq!((status, body), (StatusCode::NO_CONTENT, Value::Null));
    assert_eq!(headers.get(header::SET_COOKIE), None, "nobody is signed in");
    let (status, _, _) = open.sends(OFFICE, "GET", "/api/session", Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "their sessions end");
    assert_eq!(
        sign_in(&state, ADA, ADAS_PASSWORD).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(sign_in(&state, ADA, NEW).await, StatusCode::NO_CONTENT);
}

/// The e-mail is in the language of the page, greets nobody by name, and says that it is automatic, in words
/// and in the header that other mail systems go by.
#[sqlx::test]
async fn the_e_mail_is_in_the_language_of_the_page(db: PgPool) {
    let state = core_with_ada(&db).await;
    ask_from(&state, OFFICE, ADA, "en").await;
    ask_from(&state, OFFICE, "marco@northgate.test", "en").await;
    let english = delivered(&state).await.remove(0);
    ask_from(&state, OFFICE, ADA, "it").await;
    let italian = delivered(&state).await.remove(0);

    for expected in [
        "Hello,\n",
        "within 30 minutes",
        "If you did not ask for it, ignore this e-mail: nothing has changed.",
        "This is an automatic e-mail",
    ] {
        assert!(english.text.contains(expected), "{}", english.text);
    }
    assert_eq!(italian.subject, "Scegli una nuova password per Help desk");
    for expected in [
        "Ciao,\n",
        "entro 30 minuti",
        "Se non l'hai chiesto tu, ignora questa e-mail: non è cambiato niente.",
        "Questa è un'e-mail automatica",
    ] {
        assert!(italian.text.contains(expected), "{}", italian.text);
    }
    for sent in [english, italian] {
        assert!(!sent.text.contains("Ada"), "{}", sent.text);
        assert!(
            sent.headers.contains("Auto-Submitted: auto-generated"),
            "{}",
            sent.headers
        );
        assert!(
            sent.headers
                .contains("From: \"Help desk\" <helpdesk@helpdesk.test>")
        );
    }
}

/// An agent, one deactivated, one without a local password, an address the help desk reads and one that is
/// nobody's: the answer is the same, headers included, and so is the wait, by the limits' clock. Only the first
/// gets an e-mail.
#[sqlx::test]
async fn the_answer_tells_nothing(db: PgPool) {
    let state = core_with_ada(&db).await;
    let by = Recording::command_line();
    let gone = agent(&db, "gone@northgate.test").await;
    crate::agents::deactivate(&db, by, gone).await.unwrap();
    agent(&db, "helpdesk@helpdesk.test").await;
    sqlx::query("UPDATE agents SET password_hash = NULL WHERE id = $1")
        .bind(agent(&db, "provider@northgate.test").await)
        .execute(&db)
        .await
        .unwrap();
    let asked = [
        (ADA, 1),
        ("gone@northgate.test", 0),
        ("provider@northgate.test", 0),
        ("helpdesk@helpdesk.test", 0),
        ("nobody@nowhere.test", 0),
    ];
    let expected = ask_from(&state, OFFICE, ADA, "en").await;
    assert_eq!(
        (expected.0, &expected.2),
        (StatusCode::ACCEPTED, &Vec::new())
    );
    delivered(&state).await;
    for (email, links) in asked {
        // A window of its own, past the limit of the address and the account too.
        (state.sign_in_limits.clock()).advance(Duration::from_secs(15 * 60));
        let waited = state.sign_in_limits.clock().sleeps().len();
        let from = another_address();
        for _ in 0..11 {
            assert_eq!(
                ask_from(&state, &from, email, "en").await,
                expected,
                "{email}"
            );
        }
        assert_eq!(
            state.sign_in_limits.clock().sleeps()[waited..],
            [1, 2, 4, 8].map(Duration::from_secs),
            "{email}"
        );
        // The last that was not refused voided the others.
        assert_eq!(delivered(&state).await.len(), links, "{email}");
    }
}

/// An agent called after their address, with a local password.
async fn agent(db: &PgPool, email: &str) -> uuid::Uuid {
    let turn = crate::passwords::turn_for_tests().await;
    let by = Recording::command_line();
    crate::agents::add(db, turn, by, email, "New", None, Some(ADAS_PASSWORD))
        .await
        .unwrap()
        .id
}

/// Whose address it is is not looked at before the answer: it comes while nobody can read the agents, nor the
/// links, whichever the address. That holds its time, without a stopwatch, to what is the same for all.
#[sqlx::test]
async fn the_answer_comes_before_the_address_is_looked_up(db: PgPool) {
    let state = core_with_ada(&db).await;
    let mut holder = db.begin().await.unwrap();
    sqlx::query("LOCK TABLE agents, agent_password_links, messages IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *holder)
        .await
        .unwrap();
    for email in [ADA, "nobody@nowhere.test"] {
        let body = json!({"email": email, "language": "en"});
        let asked = post_from(&state, OFFICE, &[], ASK, body);
        // Only a failing test waits.
        let (status, _, _) = tokio::time::timeout(Duration::from_secs(30), asked)
            .await
            .expect("the answer waited for the address to be looked up");
        assert_eq!(status, StatusCode::ACCEPTED);
    }
    holder.commit().await.unwrap();
    state.settle().await;
    assert_eq!(delivered(&state).await.len(), 1);
}

/// No link goes where the help desk reads the mail, whatever the case and after a `+`: the address it writes from,
/// the mailbox it reads, which a server may know by its name alone, and the address it wrote from before.
#[sqlx::test]
async fn no_link_goes_where_the_help_desk_reads_the_mail(db: PgPool) {
    let customer = testing::customer(&db, "Brightfield").await;
    let asker = testing::requester(&db, customer, "ada@brightfield.test").await;
    let ticket = testing::ticket(&db, customer, Some(asker), "first@brightfield.test").await;
    sqlx::query(
        "INSERT INTO messages (id, ticket_id, direction, rfc_message_id, from_address, to_address, subject,
                               body_text, sent_at, author_id)
         SELECT gen_random_uuid(), id, 'outbound', 'out-1@northgate.test', 'Support+old@northgate.test',
                'ada@brightfield.test', 'Re: Printer', 'Done.', now(), $2
         FROM tickets WHERE number = $1",
    )
    .bind(ticket)
    .bind(agent(&db, "bo@northgate.test").await)
    .execute(&db)
    .await
    .unwrap();
    let read = [
        "desk@northgate.test",
        "desk+ada@northgate.test",
        "post@northgate.test",
        "support@northgate.test",
    ];
    for email in read {
        agent(&db, email).await;
    }
    agent(&db, "ada.desk@northgate.test").await;
    let links = |mailbox| {
        let sender = Sender::new("Desk@Northgate.test", "Help desk").unwrap();
        Some(PasswordLinkSender::new(
            "https://helpdesk.example.com/",
            sender,
            Some(mailbox),
        ))
    };
    for mailbox in ["Post@Northgate.test", "post"] {
        let state = AppState {
            password_links: links(mailbox),
            ..AppState::for_tests(&db)
        };
        for email in read {
            ask_from(&state, &another_address(), email, "en").await;
        }
        assert_eq!(delivered(&state).await.len(), 0, "{mailbox}");
        // And an address that only looks like one of them has its link.
        token_for(&state, "ada.desk@northgate.test").await;
        (state.sign_in_limits.clock()).advance(Duration::from_secs(15 * 60));
    }
}

/// The link works once, and choosing a password that the rule refuses does not use it up.
#[sqlx::test]
async fn the_link_works_once_and_a_refused_password_leaves_it(db: PgPool) {
    let state = core_with_ada(&db).await;
    let token = token_for(&state, ADA).await;
    for (new, code) in [
        ("short", "password_too_short"),
        ("ada and her ladder by the river", "password_has_name"),
        ("password1234", "password_easily_guessed"),
    ] {
        let (status, _, body) = choose_with(&state, &token, new).await;
        assert_eq!(
            (status, &body["code"]),
            (StatusCode::CONFLICT, &json!(code)),
            "{body}"
        );
    }
    assert_eq!(
        choose_with(&state, &token, NEW).await.0,
        StatusCode::NO_CONTENT
    );
    assert_ended(&state, &token, "used").await;
    assert_ended(&state, "made-up", "of no link").await;
}

/// Opening the link asks the core for its page and nothing of the link, which is after the `#`: no request but
/// the one that chooses the password says that it was opened, and no route has the token in its address.
#[test]
fn no_route_has_the_token_in_its_address() {
    let spec = serde_json::to_value(crate::http::openapi()).unwrap();
    let of_links: Vec<(&String, Vec<&String>)> = spec["paths"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(path, _)| path.contains("password-link"))
        .map(|(path, methods)| (path, methods.as_object().unwrap().keys().collect()))
        .collect();
    assert_eq!(
        serde_json::to_value(of_links).unwrap(),
        json!([[ASK, ["post"]], [CHOOSE, ["put"]]])
    );
}

/// A link tried with passwords that the rule refuses asks for no more work after twenty.
#[sqlx::test]
async fn a_link_is_tried_twenty_times(db: PgPool) {
    let state = core_with_ada(&db).await;
    let token = token_for(&state, ADA).await;
    for n in 1..=20 {
        let (_, _, body) = choose_with(&state, &token, "short").await;
        assert_eq!(body["code"], "password_too_short", "{n}");
    }
    assert_ended(&state, &token, "tried twenty times").await;
    let another = token_for(&state, ADA).await;
    assert_eq!(
        choose_with(&state, &another, NEW).await.0,
        StatusCode::NO_CONTENT
    );
}

/// Of two requests at once with the same link one chooses the password.
#[sqlx::test]
async fn a_link_used_twice_at_once_chooses_one_password(db: PgPool) {
    let state = core_with_ada(&db).await;
    let token = token_for(&state, ADA).await;
    let mut holder = db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM agents WHERE email = $1 FOR UPDATE")
        .bind(ADA)
        .execute(&mut *holder)
        .await
        .unwrap();
    let another = "seven lamps under a wooden bridge";
    let meanwhile = async {
        assert!(testing::statements_wait_for_locks(&db, 2).await);
        holder.commit().await.unwrap();
    };
    let (one, two, ()) = tokio::join!(
        choose_with(&state, &token, NEW),
        choose_with(&state, &token, another),
        meanwhile
    );
    let mut answers = [one.0, two.0];
    answers.sort();
    assert_eq!(answers, [StatusCode::NO_CONTENT, StatusCode::CONFLICT]);
    let (works, does_not) = if one.0 == StatusCode::NO_CONTENT {
        (NEW, another)
    } else {
        (another, NEW)
    };
    assert_eq!(
        sign_in(&state, ADA, does_not).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(sign_in(&state, ADA, works).await, StatusCode::NO_CONTENT);
}

/// It works for 30 minutes, and then goes from the database, with its e-mail if that was never sent.
#[sqlx::test]
async fn a_link_ends_30_minutes_after_it_was_asked_for(db: PgPool) {
    let state = core_with_ada(&db).await;
    let token = token_for(&state, ADA).await;
    later(&state, 30 * 60 - 1);
    let (_, _, body) = choose_with(&state, &token, "short").await;
    assert_eq!(body["code"], "password_too_short", "it still works");
    later(&state, 1);
    assert_ended(&state, &token, "after 30 minutes").await;

    ask_from(&state, &another_address(), ADA, "en").await;
    later(&state, 30 * 60);
    assert_eq!(delivered(&state).await.len(), 0, "its link has ended");
    crate::outbound::forget_ended_links(&db, state.session_limits.now()).await;
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM agent_password_links) + (SELECT count(*) FROM agent_password_mail)",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(left, 0);
}

/// A password being worked out as the link's time passes is not kept.
#[sqlx::test]
async fn a_choice_that_waited_past_the_end_of_the_link_is_refused(db: PgPool) {
    let state = core_with_ada(&db).await;
    let token = token_for(&state, ADA).await;
    let busy = state.passwords.keep_busy().await;
    let meanwhile = async {
        state.passwords.waiting_are(1).await;
        later(&state, 30 * 60);
        drop(busy);
    };
    let ((status, _, _), ()) = tokio::join!(choose_with(&state, &token, NEW), meanwhile);
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        sign_in(&state, ADA, ADAS_PASSWORD).await,
        StatusCode::NO_CONTENT
    );
}

/// Whatever changes what a link rests on voids it: a newer one, a password changed by any road, an agent
/// deactivated, also when they are back, another e-mail address, and local sign-in switched off, also when it is
/// on again.
#[sqlx::test]
async fn a_link_ends_with_what_it_rests_on(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    let ada = add_ada(&db).await;
    let of_ada = |what: &str| format!("/api/admin/agents/{ada}{what}");
    let link = async || {
        (state.sign_in_limits.clock()).advance(Duration::from_secs(15 * 60));
        token_for(state, ADA).await
    };

    let token = link().await;
    let newer = link().await;
    assert_ended(state, &token, "a newer one").await;

    let session = another_session(&api, ADA, ADAS_PASSWORD).await;
    let change = json!({"current_password": ADAS_PASSWORD, "new_password": NEW});
    let (status, _) = session
        .call("PUT", "/api/session/password", Some(change))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_ended(state, &newer, "changed in the account").await;

    let token = link().await;
    let (status, reset) = api.call("POST", &of_ada("/password"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_ended(state, &token, "reset in Administration").await;

    let token = link().await;
    let first = asked_for(
        state,
        "choose_password",
        ADA,
        reset["password"].as_str().unwrap(),
    )
    .await;
    assert_eq!(choose(&first, CHOSEN).await.0, StatusCode::NO_CONTENT);
    assert_ended(state, &token, "replaced at the sign-in").await;

    let token = link().await;
    run(&db, &["agent", "set-password", ADA, "--password", GIVEN])
        .await
        .unwrap();
    assert_ended(state, &token, "set by command").await;

    let token = link().await;
    for what in ["/deactivate", "/reactivate"] {
        let (status, _) = api.call("POST", &of_ada(what), None).await;
        assert!(status.is_success(), "{what}: {status}");
    }
    assert_ended(state, &token, "deactivated").await;

    let token = link().await;
    for email in ["ada.reed@northgate.test", ADA] {
        let edited = json!({"email": email, "name": "Ada"});
        let (status, body) = api.call("PUT", &of_ada(""), Some(edited)).await;
        assert!(status.is_success(), "{status} {body}");
    }
    assert_ended(state, &token, "another address").await;

    let token = link().await;
    let limits = crate::auth::SessionLimits::for_tests();
    let cli = Recording::command_line();
    crate::local_sign_in::switch_off(&db, cli, &limits, true)
        .await
        .unwrap();
    assert_ended(state, &token, "local sign-in off").await;
    crate::local_sign_in::switch_on(&db, cli).await.unwrap();
    assert_ended(state, &token, "local sign-in on again").await;
}

/// What voids a link as it is being used is seen: the agent deactivated, or local sign-in switched off, before the
/// choice has its turn on them.
#[sqlx::test]
async fn a_link_voided_as_it_is_used_chooses_nothing(db: PgPool) {
    // Another Administrator, without whom Ada could not be deactivated.
    let state = Client::new(&db).await.state;
    add_ada(&db).await;
    let limits = crate::auth::SessionLimits::for_tests();
    for switch in [true, false] {
        let token = token_for(&state, ADA).await;
        let busy = state.passwords.keep_busy().await;
        let meanwhile = async {
            state.passwords.waiting_are(1).await;
            let cli = Recording::command_line();
            if switch {
                crate::local_sign_in::switch_off(&db, cli, &limits, true)
                    .await
                    .unwrap();
            } else {
                run(&db, &["agent", "deactivate", ADA]).await.unwrap();
            }
            drop(busy);
        };
        let ((status, _, _), ()) = tokio::join!(choose_with(&state, &token, NEW), meanwhile);
        assert_eq!(status, StatusCode::CONFLICT, "{switch}");
        if switch {
            let cli = Recording::command_line();
            crate::local_sign_in::switch_on(&db, cli).await.unwrap();
        }
    }
    run(&db, &["agent", "reactivate", ADA]).await.unwrap();
    assert_eq!(
        sign_in(&state, ADA, ADAS_PASSWORD).await,
        StatusCode::NO_CONTENT
    );
}

/// An agent deactivated as their link is being sent has none: whichever comes first, no link works after.
#[sqlx::test]
async fn an_agent_deactivated_as_the_link_is_sent_gets_none(db: PgPool) {
    let state = core_with_ada(&db).await;
    let mut changing = db.begin().await.unwrap();
    sqlx::query("UPDATE agents SET deactivated_at = now() WHERE email = $1")
        .bind(ADA)
        .execute(&mut *changing)
        .await
        .unwrap();
    let meanwhile = async {
        assert!(testing::some_statement_waits_for_a_lock(&db).await);
        changing.commit().await.unwrap();
    };
    tokio::join!(ask_from(&state, OFFICE, ADA, "en"), meanwhile);
    assert_eq!(delivered(&state).await.len(), 0);
}

/// A new password does not take the place of the phone: the code is asked for after it, and the recovery codes
/// are those there were. The sign-in under way until then ends.
#[sqlx::test]
async fn two_step_sign_in_is_left_as_it_is(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    let email = "dora@northgate.test";
    let (_, under_way, recovery) = asked_for_a_code(&api, email).await;
    let token = token_for(state, email).await;
    assert_eq!(
        choose_with(state, &token, NEW).await.0,
        StatusCode::NO_CONTENT
    );

    let code = json!({"code": recovery});
    let give = "/api/session/under-way/code";
    let (status, _) = under_way.call("POST", give, Some(code.clone())).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "it began with the password before"
    );
    let browser = asked_for(state, "give_code", email, NEW).await;
    browser.does("POST", give, code, StatusCode::OK).await;
}

/// The wrong passwords of the account are forgotten with the password they were guesses at, and the wrong codes
/// are not: links asked for one after the other give no more guesses at the code.
#[sqlx::test]
async fn the_wrong_passwords_are_forgotten_and_the_wrong_codes_are_not(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    add_ada(&db).await;
    for _ in 0..9 {
        assert_eq!(
            sign_in(state, ADA, "a guess").await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        sign_in(state, ADA, "a guess").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    let token = token_for(state, ADA).await;
    assert_eq!(
        choose_with(state, &token, NEW).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(sign_in(state, ADA, NEW).await, StatusCode::NO_CONTENT);

    let email = "dora@northgate.test";
    asked_for_a_code(&api, email).await;
    let guess = async |password: &str| {
        let browser = Browser::new(state);
        let body = json!({"email": email, "password": password});
        let (status, _, _) = browser
            .sends(&another_address(), "POST", "/api/session", body)
            .await;
        if status != StatusCode::OK {
            return status;
        }
        let code = json!({"code": "000000"});
        let give = "/api/session/under-way/code";
        browser
            .sends(&another_address(), "POST", give, code)
            .await
            .0
    };
    for _ in 0..9 {
        assert_eq!(guess(ADAS_PASSWORD).await, StatusCode::FORBIDDEN);
    }
    let token = token_for(state, email).await;
    assert_eq!(
        choose_with(state, &token, NEW).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(guess(NEW).await, StatusCode::TOO_MANY_REQUESTS);
}

/// A password somebody else gave the agent is replaced with the link as at a sign-in with it: another one is
/// asked for, and then nothing more.
#[sqlx::test]
async fn a_password_to_replace_is_replaced_with_the_link(db: PgPool) {
    let state = core_with_ada(&db).await;
    run(&db, &["agent", "set-password", ADA, "--password", GIVEN])
        .await
        .unwrap();
    let token = token_for(&state, ADA).await;
    let (_, _, body) = choose_with(&state, &token, GIVEN).await;
    assert_eq!(body["code"], "password_same_as_given");
    assert_eq!(
        choose_with(&state, &token, NEW).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(sign_in(&state, ADA, NEW).await, StatusCode::NO_CONTENT);
}

/// Requests are limited for the e-mail, whatever its case, and for the address they come from: nine in a window,
/// the last four after a wait. They are counted apart from those for the portal's links and from failed sign-ins,
/// the other way round too.
#[sqlx::test]
async fn requests_are_limited_and_counted_apart(db: PgPool) {
    let state = core_with_ada(&db).await;
    agent(&db, "bo@northgate.test").await;
    let has_link = async |from: &str, email: &str| {
        ask_from(&state, from, email, "en").await;
        delivered(&state).await.len() == 1
    };
    for n in 0..9 {
        let email = if n % 2 == 0 {
            ADA
        } else {
            " ADA@northgate.test"
        };
        assert!(has_link(&another_address(), email).await, "{n}");
    }
    assert_eq!(
        state.sign_in_limits.clock().sleeps(),
        [1, 2, 4, 8].map(Duration::from_secs)
    );
    assert!(
        !has_link(&another_address(), ADA).await,
        "the account's limit"
    );
    for n in 1..=9 {
        ask_from(&state, OFFICE, &format!("guess{n}@northgate.test"), "en").await;
    }
    assert!(
        !has_link(OFFICE, "bo@northgate.test").await,
        "the address's limit"
    );
    assert!(has_link(&another_address(), "bo@northgate.test").await);

    let waited = state.sign_in_limits.clock().sleeps().len();
    let wrong = sign_in_from(&state, OFFICE, &[], ADA, "a guess").await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let portal = json!({"address": ADA, "language": "en"});
    post_from(&state, OFFICE, &[], "/api/portal/sign-in-link", portal).await;
    state.settle().await;
    assert_eq!(
        state.sign_in_limits.clock().sleeps().len(),
        waited,
        "counted apart"
    );

    (state.sign_in_limits.clock()).advance(Duration::from_secs(15 * 60));
    for _ in 0..9 {
        sign_in_from(&state, OFFICE, &[], ADA, "a guess").await;
    }
    assert!(
        has_link(OFFICE, ADA).await,
        "failed sign-ins hold no link back"
    );
}

/// The record has the link sent, by nobody known from where it was asked for, and the password chosen with it, by
/// the agent. Of an address that gets no link it has nothing, nor has the database what was typed. Without the
/// entry nothing is changed.
#[sqlx::test]
async fn the_record_tells_of_the_link_and_of_the_password(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    add_ada(&db).await;
    let before = all_entries(&api).await.len();

    ask_from(state, OFFICE, "stranger@nowhere.test", "en").await;
    assert_eq!(all_entries(&api).await.len(), before);
    assert_eq!(columns_with(&db, "stranger").await, []);

    refuse_entries(&db, true).await;
    ask_from(state, OFFICE, ADA, "en").await;
    refuse_entries(&db, false).await;
    assert_eq!(delivered(state).await.len(), 0);

    ask_from(state, OFFICE, ADA, "en").await;
    let token = token_in(&delivered(state).await[0].text);
    refuse_entries(&db, true).await;
    assert!(choose_with(state, &token, NEW).await.0.is_server_error());
    refuse_entries(&db, false).await;
    assert_eq!(
        sign_in(state, ADA, ADAS_PASSWORD).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        choose_with(state, &token, NEW).await.0,
        StatusCode::NO_CONTENT
    );

    let mut entries = all_entries(&api).await.split_off(before);
    entries.retain(|entry| !entry["kind"].as_str().unwrap().starts_with("agent.signed"));
    assert_eq!(
        told(&entries),
        [
            ("agent.password_link_sent", "nobody", "Ada"),
            ("agent.password_chosen_with_link", "Ada", "Ada"),
        ]
    );
    assert_eq!(entries[0]["address"], OFFICE);
    assert!(!json!(entries).to_string().contains(&token));
}

/// The link's token is in no log, from asking for it to using it, and the database has it in clear only until the
/// e-mail has gone.
#[sqlx::test]
async fn the_token_is_kept_and_logged_nowhere(db: PgPool) {
    let state = core_with_ada(&db).await;
    let logs = Logs::default();
    let token = {
        let _capture = logs.capture();
        ask_from(&state, OFFICE, ADA, "en").await;
        let clock = state.session_limits.clock();
        let broken = AsyncStubTransport::new_error();
        crate::outbound::deliver_due(&db, &broken, clock, None)
            .await
            .unwrap();
        later(&state, 30);
        let token = token_in(&delivered(&state).await[0].text);
        assert_eq!(columns_with(&db, &token).await, []);
        choose_with(&state, &token, "short").await;
        choose_with(&state, &token, NEW).await;
        choose_with(&state, &token, NEW).await;
        token
    };
    let logs = logs.text();
    assert!(
        logs.contains("could not send a link"),
        "the capture works: {logs}"
    );
    assert!(!logs.contains(&token), "{logs}");
    assert!(!logs.contains(ADA), "{logs}");
}

/// The link leads to the public address of the settings, whatever the address the request says it came to.
#[sqlx::test]
async fn the_link_leads_to_the_public_address_alone(db: PgPool) {
    use axum::body::Body;
    use tower::ServiceExt;
    let state = core_with_ada(&db).await;
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(ASK)
        .header(header::HOST, "helpdesk.elsewhere.test")
        .header("x-forwarded-host", "helpdesk.elsewhere.test")
        .header("x-forwarded-proto", "http")
        .header("forwarded", "host=helpdesk.elsewhere.test")
        .header(header::ORIGIN, "https://helpdesk.elsewhere.test")
        .header(header::CONTENT_TYPE, "application/json")
        .extension(super::connection_from(OFFICE))
        .body(Body::from(
            json!({"email": ADA, "language": "en"}).to_string(),
        ))
        .unwrap();
    let response = crate::http::router(state.clone()).oneshot(request).await;
    assert_eq!(response.unwrap().status(), StatusCode::ACCEPTED);
    state.settle().await;
    let text = delivered(&state).await.remove(0).text;
    assert!(!text.contains("elsewhere"), "{text}");
    token_in(&text);
}

/// The sign-in page offers it while local sign-in is on and the help desk can send links; otherwise asking for one
/// is refused, the same way for every address.
#[sqlx::test]
async fn it_is_offered_only_while_it_works(db: PgPool) {
    add_ada(&db).await;
    let state = with_identity_provider(&db, "https://login.example.com");
    let without_mail = AppState {
        password_links: None,
        ..state.clone()
    };
    let offered = async |state: &AppState| {
        let page = Client::anonymous(state.clone());
        page.get("/api/session/options").await["forgotten_password"].clone()
    };
    assert_eq!(offered(&state).await, true);
    assert_eq!(offered(&without_mail).await, false);
    for email in [ADA, "nobody@nowhere.test"] {
        let (status, _, body) = ask_from(&without_mail, OFFICE, email, "en").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], "password_links_unavailable");
    }
    run(&db, &["sign-in", "local", "on"]).await.unwrap();
    let limits = crate::auth::SessionLimits::for_tests();
    crate::local_sign_in::switch_off(&db, Recording::command_line(), &limits, true)
        .await
        .unwrap();
    assert_eq!(offered(&state).await, false);
    let (status, _, body) = ask_from(&state, OFFICE, ADA, "en").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["code"], "local_sign_in_off");

    let (status, _, _) = ask_from(&state, OFFICE, "not an address", "en").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// An agent who signs in through the identity provider and has a local password too keeps the first: the link
/// replaces the password alone, and ends the sessions of both, as any change of it does.
#[sqlx::test]
async fn an_agent_linked_to_the_identity_provider_keeps_it(db: PgPool) {
    add_ada(&db).await;
    let state = with_identity_provider(&db, "https://login.example.com");
    let api = Client::anonymous(state.clone());
    through_the_provider(&api, &identity("sub-ada", ADA, true))
        .await
        .unwrap();
    let token = token_for(&state, ADA).await;
    assert_eq!(
        choose_with(&state, &token, NEW).await.0,
        StatusCode::NO_CONTENT
    );
    through_the_provider(&api, &identity("sub-ada", ADA, true))
        .await
        .unwrap();
    assert_eq!(sign_in(&state, ADA, NEW).await, StatusCode::NO_CONTENT);
}

/// The tries at the code are not begun again by a password chosen with a link, whatever the limits on failed
/// sign-ins are: twenty in ten minutes, those before the link included.
#[sqlx::test]
async fn a_link_gives_no_more_tries_at_the_code(db: PgPool) {
    let mut api = Client::new(&db).await;
    api.state.sign_in_limits = SignInLimits::for_tests(100, Duration::from_secs(15 * 60));
    let state = &api.state;
    let email = "dora@northgate.test";
    let give = "/api/session/under-way/code";
    let guess = json!({"code": "000000"});
    let (_, before, recovery) = asked_for_a_code(&api, email).await;
    for n in 0..15 {
        let (status, _) = before.call("POST", give, Some(guess.clone())).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{n}");
    }
    let token = token_for(state, email).await;
    let (status, _, _) = choose_with(state, &token, NEW).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let after = asked_for(state, "give_code", email, NEW).await;
    for n in 15..20 {
        let (status, _) = after.call("POST", give, Some(guess.clone())).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{n}");
    }
    let right = json!({"code": recovery});
    let (status, _) = after.call("POST", give, Some(right.clone())).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    later(state, 10 * 60);
    asked_for(state, "give_code", email, NEW)
        .await
        .does("POST", give, right, StatusCode::OK)
        .await;
}

/// How many messages wait in the inbox or are on a ticket.
async fn messages(db: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM messages")
        .fetch_one(db)
        .await
        .unwrap()
}

/// Takes `raw` in from the mailbox.
async fn takes_in(db: &PgPool, raw: &str) {
    let before = messages(db).await;
    let mut tx = db.begin().await.unwrap();
    crate::mail::store(&mut tx, &crate::clock::Clock::system(), 1, raw.as_bytes())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(messages(db).await, before + 1, "the message is there");
}

/// A link that reaches the help desk in an e-mail ends as that is taken in, before an agent can read it: the
/// e-mail itself, as to an alias of the mailbox, or an answer or a report that has it, whatever the part, its
/// encoding and where its lines are broken. The message is there as any other.
#[sqlx::test]
async fn a_link_ends_as_an_e_mail_with_it_is_taken_in(db: PgPool) {
    use lettre::message::{Body, header::ContentTransferEncoding::Base64};
    let state = core_with_ada(&db).await;
    let base64 = |text: &str| {
        let encoded = Body::new_with_encoding(text.to_owned(), Base64).unwrap();
        String::from_utf8(encoded.into_vec()).unwrap()
    };
    let report = |subtype: &str, part: &str| {
        format!(
            "Content-Type: multipart/{subtype}; boundary=\"b\"\r\n\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\nIt was not delivered.\r\n\
             --b\r\n{part}\r\n--b--\r\n"
        )
    };
    let quoted = |text: &str| text.trim_end().replace('\n', "\r\n> ");
    type Form<'a> = (&'a str, Box<dyn Fn(&Sent, &str) -> String + 'a>);
    let forms: [Form<'_>; 10] = [
        (
            "quoted in the text, broken across lines",
            Box::new(|sent, token| {
                let (start, end) = token.split_at(21);
                let text = sent.text.replace(token, &format!("{start}\n{end}"));
                format!(
                    "Content-Type: text/plain\r\n\r\nI am away.\r\n\r\n> {}\r\n",
                    quoted(&text)
                )
            }),
        ),
        (
            "in quoted-printable",
            Box::new(|_, token| {
                let (start, end) = token.split_at(40);
                format!(
                    "Content-Type: text/plain; charset=utf-8\r\n\
                     Content-Transfer-Encoding: quoted-printable\r\n\r\n\
                     =C3=A8 qui: {PAGE}{start}=\r\n{end}\r\n"
                )
            }),
        ),
        (
            "in HTML, in base64",
            Box::new(|_, token| {
                let html = format!("<p>Open <a href=\"{PAGE}{token}\">this</a></p>");
                format!(
                    "Content-Type: text/html; charset=utf-8\r\n\
                     Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
                    base64(&html)
                )
            }),
        ),
        (
            "in the words of HTML, with tags and entities in it",
            Box::new(|_, token| {
                let (start, end) = token.split_at(30);
                let page = PAGE.replace('/', "&#x2F;");
                format!("Content-Type: text/html\r\n\r\n<p>{page}{start}<br>{end}</p>\r\n")
            }),
        ),
        (
            "in an address that leads on to it",
            Box::new(|_, token| {
                let page = PAGE
                    .replace(':', "%3A")
                    .replace('/', "%2F")
                    .replace('#', "%23");
                format!(
                    "Content-Type: text/html\r\n\r\n\
                     <a href=\"https://links.example.net/?url={page}{token}&amp;x=1\">this</a>\r\n"
                )
            }),
        ),
        (
            "attached as the e-mail it was",
            Box::new(|sent, _| {
                report(
                    "report",
                    &format!("Content-Type: message/rfc822\r\n\r\n{}", sent.raw),
                )
            }),
        ),
        (
            "attached as a file, in base64",
            Box::new(|sent, _| {
                let file = format!(
                    "Content-Type: application/octet-stream; name=\"original.eml\"\r\n\
                     Content-Transfer-Encoding: base64\r\n\r\n{}",
                    base64(&sent.raw)
                );
                report("mixed", &file)
            }),
        ),
        (
            "as its source, in the text",
            Box::new(|sent, _| {
                let source = sent.raw.replace("\r\n", "\r\n> ");
                format!("Content-Type: text/plain\r\n\r\n> {source}\r\n")
            }),
        ),
        ("as it was sent", Box::new(|sent, _| sent.raw.clone())),
        (
            "in the last of many parts one in the other, after many that look like it",
            Box::new(|_, token| {
                let others: String = (0..1000).map(|n| format!("{PAGE}{n:064x}\r\n")).collect();
                let text = format!("Content-Type: text/plain\r\n\r\n{others}{PAGE}{token}\r\n");
                (0..40).fold(text, |part, _| {
                    format!("Content-Type: message/rfc822\r\n\r\n{part}")
                })
            }),
        ),
    ];
    for (n, (form, written)) in forms.iter().enumerate() {
        (state.sign_in_limits.clock()).advance(Duration::from_secs(15 * 60));
        ask_from(&state, &another_address(), ADA, "it").await;
        let sent = delivered(&state).await.remove(0);
        let token = token_in(&sent.text);
        let raw = written(&sent, &token);
        let raw = match raw.starts_with("Content-Type") {
            true => format!(
                "From: post@mail.example.net\r\nMessage-ID: <{n}@mail.example.net>\r\n\
                 Subject: Not delivered\r\nMIME-Version: 1.0\r\n{raw}"
            ),
            false => raw,
        };
        takes_in(&db, &raw).await;
        assert_ended(&state, &token, form).await;
    }

    // One that cannot be routed waits in the inbox, and ends the link too.
    (state.sign_in_limits.clock()).advance(Duration::from_secs(15 * 60));
    let token = token_for(&state, ADA).await;
    takes_in(&db, &format!("Subject: no sender\r\n\r\n{PAGE}{token}\r\n")).await;
    assert_ended(&state, &token, "without a sender").await;
}

/// A link that is not in the e-mail goes on working, and one that somebody holds does not stop the e-mail.
#[sqlx::test]
async fn an_e_mail_is_taken_in_whatever_becomes_of_the_link(db: PgPool) {
    let state = core_with_ada(&db).await;
    let token = token_for(&state, ADA).await;
    let with = |id: &str, token: &str| {
        format!(
            "From: eli@example.net\r\nMessage-ID: <{id}@example.net>\r\nSubject: Link\r\n\r\n\
             {PAGE}{token}\r\n"
        )
    };
    takes_in(&db, &with("other", &"0".repeat(64))).await;
    takes_in(&db, &with("short", &token[..40])).await;

    let mut held = db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM agent_password_links FOR UPDATE")
        .execute(&mut *held)
        .await
        .unwrap();
    takes_in(&db, &with("held", &token)).await;
    held.rollback().await.unwrap();

    let (status, _, body) = choose_with(&state, &token, NEW).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

/// A mail server that does not answer holds up nothing of the agent's nor of the settings: another link is sent,
/// the agent is deactivated and local sign-in switched off meanwhile. The e-mail it has is sent by nobody else.
#[sqlx::test]
async fn a_slow_mail_server_holds_up_nobody(db: PgPool) {
    let state = Client::new(&db).await.state;
    add_ada(&db).await;
    agent(&db, "bo@northgate.test").await;
    let quickly = Duration::from_secs(5);
    let server = Slow::new();
    let sends = crate::outbound::deliver_due(&db, &server, state.session_limits.clock(), None);
    for email in [ADA, "bo@northgate.test"] {
        ask_from(&state, &another_address(), email, "en").await;
    }
    let meanwhile = async {
        server.taken.notified().await;
        let others = async {
            assert_eq!(delivered(&state).await.len(), 1, "Bo's alone");
            ask_from(&state, OFFICE, ADA, "en").await;
            run(&db, &["agent", "deactivate", ADA]).await.unwrap();
            let limits = crate::auth::SessionLimits::for_tests();
            let cli = Recording::command_line();
            crate::local_sign_in::switch_off(&db, cli, &limits, true)
                .await
                .unwrap();
        };
        let done = tokio::time::timeout(quickly, others).await;
        server.answers.notify_one();
        done.expect("nobody waits for the mail server");
    };
    let (sent, ()) = tokio::join!(sends, meanwhile);
    assert_eq!(sent.unwrap(), 1);
    assert_eq!(delivered(&state).await.len(), 0);
}

/// An e-mail with a link that a core took and did not get to send, as when it stops, is sent a little later.
#[sqlx::test]
async fn an_e_mail_taken_and_not_sent_is_sent_later(db: PgPool) {
    let state = core_with_ada(&db).await;
    ask_from(&state, OFFICE, ADA, "en").await;
    let server = Slow::new();
    let sends = crate::outbound::deliver_due(&db, &server, state.session_limits.clock(), None);
    let stops = server.taken.notified();
    tokio::select! {
        _ = sends => panic!("the server has not answered"),
        () = stops => {}
    }
    later(&state, 3 * 60);
    assert_eq!(delivered(&state).await.len(), 1);
}

/// A mail server that takes the connection and then says nothing is given up: the reason is kept with the
/// e-mail, which is tried again later, and Administration tells the fault as it does any other.
#[sqlx::test]
async fn a_mail_server_that_goes_silent_is_given_up(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    add_ada(&db).await;
    ask_from(state, OFFICE, ADA, "en").await;
    let clock = state.session_limits.clock();
    let silent = Slow {
        answers_within: Duration::from_millis(50),
        ..Slow::new()
    };
    // As many times as it takes to call it a fault.
    for attempt in 1..=3 {
        let sends = crate::outbound::deliver_due(&db, &silent, clock, None);
        // Only a failing test waits for it.
        let sent = tokio::time::timeout(Duration::from_secs(30), sends).await;
        assert_eq!(sent.expect("it is given up").unwrap(), 0);
        let kept: (i32, String) =
            sqlx::query_as("SELECT send_attempts, last_error FROM agent_password_mail")
                .fetch_one(&db)
                .await
                .unwrap();
        let why = "the mail server did not answer in time";
        assert_eq!(kept, (attempt, why.to_owned()));
        later(state, 120);
    }
    let failing = api.get("/api/admin/mail").await["sending_failing_since"].clone();
    assert_ne!(failing, Value::Null);
    assert_eq!(delivered(state).await.len(), 1);
}

/// Whether the help desk ever wrote from an address is looked up in an index, however many messages there are.
#[sqlx::test]
async fn the_addresses_written_from_are_looked_up_in_an_index(db: PgPool) {
    let mut tx = db.begin().await.unwrap();
    sqlx::query("SET LOCAL enable_seqscan = off")
        .execute(&mut *tx)
        .await
        .unwrap();
    let plan: Vec<String> = sqlx::query_scalar(
        "EXPLAIN SELECT 1 FROM messages m
         WHERE m.direction = 'outbound' AND mailbox_of(m.from_address) = mailbox_of('a+b@example.com')",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    let plan = plan.join("\n");
    assert!(plan.contains("messages_written_from"), "{plan}");
}
