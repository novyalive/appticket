//! What happens while a ticket or a requester is anonymised (docs/domain-rules.md, "Anonymising"): whatever
//! comes first, nothing of theirs is left, and nothing is written on an anonymised ticket.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::http::StatusCode;
use lettre::address::Envelope;
use lettre::transport::stub::{AsyncStubTransport, Error};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::Notify;

use super::anonymising::{ADA, BO, Desk, NAME, TELLING, e_mail, uri};
use super::removed_passages::columns_with;
use super::{Client, addon, crossed, ticket_id};
use crate::addons::{TICKETS_READ, TICKETS_WRITE};
use crate::anonymising;
use crate::clock::Clock;
use crate::security_record::Recording;
use crate::testing;

pub(super) const HOLD_TICKET: &str = "SELECT 1 FROM tickets WHERE id = $1 FOR UPDATE";
pub(super) const HOLD_CUSTOMER: &str = "SELECT 1 FROM customers WHERE id = $1 FOR UPDATE";
const HOLD_REQUESTER: &str = "SELECT 1 FROM requesters WHERE id = $1 FOR UPDATE";

/// Anonymises the ticket alone, as an answer of the API is given to [`crossed`].
async fn anonymises(db: &PgPool, number: i64) -> (StatusCode, Value) {
    let id = ticket_id(db, number).await;
    let mut tx = db.begin().await.unwrap();
    let now = Clock::system().now();
    let done = anonymising::anonymise(&mut tx, now, &[], &[id]).await;
    assert!(done.unwrap());
    tx.commit().await.unwrap();
    (StatusCode::OK, Value::Null)
}

/// A note, an add-on's note, a draft and a message in the portal written as the ticket is anonymised: the one
/// that comes first loses its text with the rest, and the one that comes after is refused.
#[sqlx::test]
async fn what_is_written_meanwhile_goes_or_is_refused(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.is_key(desk.bo, BO).await;
    let bo = Client::requester(&db, BO).await;
    let watchtower = addon(
        &db,
        &desk.marco,
        "watchtower",
        &[TICKETS_READ, TICKETS_WRITE],
    )
    .await;
    let body = json!({"body": format!("It is {TELLING}")});
    let draft = json!({"mode": "note", "body": format!("It is {TELLING}")});
    for (who, by, method, path, body) in [
        ("note", &desk.marco, "POST", "/api/tickets/{}/notes", &body),
        (
            "add-on",
            &watchtower,
            "POST",
            "/api/addon/tickets/{}/notes",
            &body,
        ),
        ("draft", &desk.marco, "PUT", "/api/tickets/{}/draft", &draft),
        (
            "portal",
            &bo,
            "POST",
            "/api/portal/tickets/{}/messages",
            &body,
        ),
    ] {
        for written_first in [true, false] {
            let number = desk.adas_ticket(&format!("{who}-{written_first}")).await;
            desk.closes(number).await;
            let path = path.replace("{}", &number.to_string());
            let hold = (HOLD_TICKET, ticket_id(&db, number).await);
            let written = by.call(method, &path, Some(body.clone()));
            let ((status, answer), _) =
                crossed(&db, hold, written_first, written, anonymises(&db, number)).await;
            if written_first {
                assert!(status.is_success(), "{who}: {answer}");
            } else {
                assert_eq!(status, StatusCode::CONFLICT, "{who}: {answer}");
                let why = answer["error"].as_str().unwrap().to_lowercase();
                assert!(why.contains("anonymised"), "{who}: {why}");
            }
            let ticket = desk.marco.get(&format!("/api/tickets/{number}")).await;
            assert!(!ticket["timeline"].to_string().contains(TELLING), "{who}");
            for entry in ticket["timeline"].as_array().unwrap() {
                assert!(entry["anonymised_at"].is_string(), "{who}: {entry}");
            }
            let drafts: i64 = sqlx::query_scalar("SELECT count(*) FROM drafts")
                .fetch_one(&db)
                .await
                .unwrap();
            assert_eq!(drafts, 0, "{who}");
        }
    }
    // What Bo wrote first opened a ticket of his, as on any closed one.
    let bos = desk
        .marco
        .get(&format!("/api/tickets?requester={}", desk.bo))
        .await;
    assert_eq!(bos.as_array().unwrap().len(), 1, "{bos}");
}

/// An e-mail of a departed requester that arrives as they are anonymised: the one that comes first waits in the
/// inbox and goes with the rest, and the one that comes after is from somebody new.
#[sqlx::test]
async fn an_e_mail_that_arrives_first_goes_too(db: PgPool) {
    let (desk, _) = arriving(&db, true).await;
    assert_eq!(columns_with(&db, TELLING).await, []);
    assert_eq!(desk.marco.get("/api/inbox").await, json!([]));
}

#[sqlx::test]
async fn an_e_mail_that_arrives_after_is_from_somebody_new(db: PgPool) {
    let (desk, _) = arriving(&db, false).await;
    assert_eq!(desk.marco.get("/api/inbox").await, json!([]));
    let found = desk
        .marco
        .get(&format!("/api/requesters?q={TELLING}"))
        .await;
    let found = found.as_array().unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_ne!(found[0]["id"], json!(desk.ada));
    assert_eq!(found[0]["departed"], false);
    let hers = format!(
        "/api/tickets?requester={}",
        found[0]["id"].as_str().unwrap()
    );
    assert_eq!(desk.marco.get(&hers).await.as_array().unwrap().len(), 1);
}

/// Ada's e-mail arrives as she is anonymised, before it or after.
async fn arriving(db: &PgPool, first: bool) -> (Desk, i64) {
    let desk = Desk::new(db).await;
    let number = desk.adas_ticket("one").await;
    desk.closes(number).await;
    desk.departs(desk.ada).await;
    let raw = e_mail(&format!("{NAME} <{ADA}>"), "two", "", "Me again.\r\n");
    let arrives = async {
        let mut tx = db.begin().await.unwrap();
        crate::mail::store(&mut tx, &Clock::system(), 1, raw.as_bytes())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        (StatusCode::OK, Value::Null)
    };
    let anonymised = async {
        desk.anonymises(desk.ada, NAME).await.unwrap();
        (StatusCode::OK, Value::Null)
    };
    crossed(db, (HOLD_REQUESTER, desk.ada), first, arrives, anonymised).await;
    (desk, number)
}

/// A mail server that takes a message and answers only when told to.
pub(super) struct Slow {
    pub(super) answers_within: Duration,
    pub(super) server: AsyncStubTransport,
    pub(super) taken: Arc<Notify>,
    pub(super) answers: Arc<Notify>,
}

impl Slow {
    pub(super) fn new() -> Slow {
        Slow {
            answers_within: Duration::from_secs(60),
            server: AsyncStubTransport::new_ok(),
            taken: Arc::default(),
            answers: Arc::default(),
        }
    }
}

impl lettre::AsyncTransport for Slow {
    type Ok = ();
    type Error = Error;

    fn send_raw<'a, 'b, 'c, 'd>(
        &'a self,
        envelope: &'b Envelope,
        email: &'c [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), Error>> + Send + 'd>>
    where
        'a: 'd,
        'b: 'd,
        'c: 'd,
        Self: 'd,
    {
        Box::pin(async move {
            self.taken.notify_one();
            self.answers.notified().await;
            self.server.send_raw(envelope, email).await
        })
    }
}

impl crate::outbound::MailServer for Slow {
    fn answers_within(&self) -> Duration {
        self.answers_within
    }

    async fn takes_the_password(&self) -> bool {
        self.answers.notified().await;
        true
    }
}

/// An e-mail being sent is waited for: it arrives, and then nothing of it is left. One not begun is never sent.
#[sqlx::test]
async fn an_e_mail_being_sent_arrives_and_then_goes(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk.adas_ticket("one").await;
    for text in ["First", "Second"] {
        let reply = json!({"body": format!("{text}, {TELLING}"), "then": "waiting"});
        let accepted = StatusCode::ACCEPTED;
        desk.marco
            .does("POST", &uri(number, "replies"), reply, accepted)
            .await;
    }
    desk.closes(number).await;
    desk.departs(desk.ada).await;
    let server = Slow::new();
    let clock = Clock::shifted();
    let sends = crate::outbound::deliver_due(&db, &server, &clock, None);
    let anonymised = async {
        server.taken.notified().await;
        let waits = async {
            assert!(testing::some_statement_waits_for_a_lock(&db).await);
            server.answers.notify_one();
        };
        let (done, ()) = tokio::join!(desk.anonymises(desk.ada, NAME), waits);
        done.unwrap();
        // For one that should not have left.
        server.answers.notify_one();
    };
    let (sent, ()) = tokio::join!(sends, anonymised);
    // The second leaves only when the outbox takes it before the first is let go.
    let sent = sent.unwrap();
    assert!((1..=2).contains(&sent), "{sent}");
    assert_eq!(server.server.messages().await.len(), sent);
    assert_eq!(desk.sends_what_is_due().await, []);
    assert_eq!(columns_with(&db, TELLING).await, []);
}

/// An event on its way to an add-on is waited for, and is not kept to be sent again when the add-on does not take
/// it.
#[sqlx::test]
async fn an_event_on_its_way_is_not_sent_again(db: PgPool) {
    let desk = Desk::new(&db).await;
    let (arrived, mut arrives) = tokio::sync::mpsc::unbounded_channel::<()>();
    let answer = Arc::new(Notify::new());
    let held = Arc::new(AtomicBool::new(true));
    let app = axum::Router::new().route(
        "/events",
        axum::routing::post({
            let answer = answer.clone();
            move || async move {
                arrived.send(()).unwrap();
                if held.swap(false, Ordering::SeqCst) {
                    answer.notified().await;
                }
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }),
    );
    let url = testing::serve(app).await;
    let kinds = [crate::addons::MESSAGE_RECEIVED.to_owned()];
    let line = Recording::command_line();
    crate::addons::register(&db, line, "watchtower", &url, &kinds, &[], None)
        .await
        .unwrap();
    let number = desk.adas_ticket("one").await;
    desk.closes(number).await;
    desk.departs(desk.ada).await;
    let http = crate::addons::http_client().unwrap();
    let clock = Clock::shifted();
    let anonymised = async {
        arrives.recv().await.unwrap();
        let waits = async {
            assert!(testing::some_statement_waits_for_a_lock(&db).await);
            answer.notify_one();
        };
        let (done, ()) = tokio::join!(desk.anonymises(desk.ada, NAME), waits);
        done.unwrap();
    };
    let (delivered, ()) = tokio::join!(crate::addons::deliver_due(&db, &http, &clock), anonymised);
    assert_eq!(delivered.unwrap(), 0);
    assert_eq!(columns_with(&db, TELLING).await, []);
    clock.advance(Duration::from_secs(3600));
    let delivered = crate::addons::deliver_due(&db, &http, &clock).await;
    assert_eq!(delivered.unwrap(), 0);
    assert!(arrives.try_recv().is_err());
}

/// A requester merged into another while they are anonymised is not taken for anonymised: nothing of what is the
/// other's by then changes.
#[sqlx::test]
async fn a_requester_merged_meanwhile_is_not_found(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk.adas_ticket("one").await;
    desk.closes(number).await;
    desk.departs(desk.ada).await;
    let hold = (HOLD_CUSTOMER, desk.brightfield);
    let path = format!("/api/requesters/{}/merge", desk.bo);
    let merged = desk
        .marco
        .call("POST", &path, Some(json!({"requester_id": desk.ada})));
    let anonymised = async {
        let error = desk.anonymises(desk.ada, NAME).await.unwrap_err();
        (StatusCode::OK, json!(error.to_string()))
    };
    let ((status, answer), (_, said)) = crossed(&db, hold, true, merged, anonymised).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
    assert_eq!(
        said,
        "requester not found: give one of their addresses or their identifier"
    );
    let ticket = desk.marco.get(&format!("/api/tickets/{number}")).await;
    assert_eq!(ticket["title"], "Printer one");
    assert_eq!(ticket["requester"]["name"], "Bo");
}
