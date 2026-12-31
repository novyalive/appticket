//! Whoever manages personal data removes a passage from a message or a note (docs/domain-rules.md,
//! "Removing a passage"; ADR 0022): for good, from every copy the core keeps, with a mark in its place,
//! and nothing else changes.

use axum::http::StatusCode;
use lettre::transport::stub::AsyncStubTransport;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::slas::{make, office_hours};
use super::{ADA, Client, addon, agent_with};
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::roles::Permission;
use crate::security_record::Recording;
use crate::testing;

/// What nobody should have written.
const SECRET: &str = "Quokka-4471-Zephyr";

/// How the API gives a mark, in English.
const MARK: &str = "[removed]";

/// Ada of Brightfield, signed in to the portal, and Marco, an Administrator.
struct Desk {
    db: PgPool,
    marco: Client,
    ada: Client,
    brightfield: Uuid,
}

fn uri(number: i64, what: &str) -> String {
    format!("/api/tickets/{number}/{what}")
}

impl Desk {
    async fn new(db: &PgPool) -> Desk {
        let brightfield = testing::customer(db, "Brightfield").await;
        testing::requester(db, brightfield, ADA).await;
        Desk {
            db: db.clone(),
            marco: Client::new(db).await,
            ada: Client::requester(db, ADA).await,
            brightfield,
        }
    }

    /// Ada sends the e-mail `id` with these headers and this body; the number of its ticket.
    async fn e_mail(&self, id: &str, headers: &str, body: &str) -> i64 {
        let raw = format!(
            "From: Ada Ferrini <{ADA}>\r\nTo: helpdesk@helpdesk.test\r\n\
             Message-ID: <{id}@brightfield.test>\r\nSubject: Black screen\r\n{headers}\r\n{body}"
        );
        let mut tx = self.db.begin().await.unwrap();
        crate::mail::store(&mut tx, &Clock::system(), 1, raw.as_bytes())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let ticket: Option<i64> = sqlx::query_scalar(
            "SELECT t.number FROM messages m JOIN tickets t ON t.id = m.ticket_id
             WHERE m.rfc_message_id = $1",
        )
        .bind(format!("{id}@brightfield.test"))
        .fetch_one(&self.db)
        .await
        .unwrap();
        ticket.expect("the e-mail is on a ticket")
    }

    async fn ticket(&self, number: i64) -> Value {
        self.marco.get(&format!("/api/tickets/{number}")).await
    }

    /// The entries of the ticket's timeline, as an agent reads them.
    async fn timeline(&self, number: i64) -> Vec<Value> {
        self.ticket(number).await["timeline"]
            .as_array()
            .unwrap()
            .clone()
    }

    /// The entry of the ticket whose text has `words`.
    async fn entry(&self, number: i64, words: &str) -> Value {
        let timeline = self.timeline(number).await;
        let mut found = timeline.iter().filter(|e| text(e).contains(words));
        found
            .next()
            .unwrap_or_else(|| panic!("{words}: {timeline:?}"))
            .clone()
    }

    async fn replies(&self, number: i64, body: &str, then: &str) {
        let reply = json!({"body": body, "then": then});
        let done = StatusCode::ACCEPTED;
        self.marco
            .does("POST", &uri(number, "replies"), reply, done)
            .await;
    }

    async fn notes(&self, number: i64, body: &str) {
        let note = json!({"body": body});
        let done = StatusCode::CREATED;
        self.marco
            .does("POST", &uri(number, "notes"), note, done)
            .await;
    }

    /// Marco removes `passage` from `entry`, there where it is first; what the core answers.
    async fn removes(&self, number: i64, entry: &Value, passage: &str) -> Value {
        let (status, answer) = removes(&self.marco, number, entry, passage).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer
    }

    /// The tables with a row that has `words` anywhere, whatever its columns are: also in the bytes and the
    /// base64 of an e-mail. A table made later is looked in too.
    async fn tables_with(&self, words: &str) -> Vec<String> {
        let mut forms = vec![words.to_owned()];
        // As base64 writes it, wherever it falls among the groups of three bytes, without the characters
        // that what is around it changes.
        for before in 0..3 {
            let encoded: String =
                sqlx::query_scalar("SELECT encode(convert_to($1, 'UTF8'), 'base64')")
                    .bind(format!("{}{words}", "x".repeat(before)))
                    .fetch_one(&self.db)
                    .await
                    .unwrap();
            let start = [0, 2, 3][before];
            forms.push(encoded[start..encoded.len() - 4].to_owned());
        }
        // A row as text has its bytes in hexadecimal.
        let bytes: Vec<String> = forms.iter().map(hex::encode).collect();
        forms.extend(bytes);
        let forms: Vec<String> = forms.iter().map(|form| format!("%{form}%")).collect();
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT table_name::text FROM information_schema.tables
             WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY table_name",
        )
        .fetch_all(&self.db)
        .await
        .unwrap();
        let mut found = Vec::new();
        for table in tables {
            let has: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT EXISTS (SELECT 1 FROM \"{table}\" one WHERE one::text LIKE ANY($1))"
            )))
            .bind(&forms)
            .fetch_one(&self.db)
            .await
            .unwrap();
            if has {
                found.push(table);
            }
        }
        found
    }

    /// The entries of the activity record of passages removed, newest first.
    async fn recorded(&self) -> Vec<Value> {
        let page = "/api/admin/security-record?kind=ticket.passage_removed";
        self.marco.get(page).await["entries"]
            .as_array()
            .unwrap()
            .clone()
    }
}

fn text(entry: &Value) -> &str {
    let text = entry.get("body_text").or_else(|| entry.get("body"));
    text.and_then(Value::as_str).unwrap_or_default()
}

/// Asks to remove `passage` from `entry`, there where it is first.
fn asking(entry: &Value, passage: &str) -> Value {
    let text = text(entry);
    let start = text[..text.find(passage).unwrap()].chars().count();
    let id = if entry["kind"] == "note" {
        "note_id"
    } else {
        "message_id"
    };
    json!({id: entry["id"], "start": start, "passage": passage})
}

async fn removes(by: &Client, number: i64, entry: &Value, passage: &str) -> (StatusCode, Value) {
    let asked = asking(entry, passage);
    by.call("POST", &uri(number, "removed-passages"), Some(asked))
        .await
}

/// Ada's e-mail, a reply, a note and what Ada wrote in the portal, each with the secret, lose it and
/// nothing else, on a ticket still open and on a closed one, for agents and for Ada.
#[sqlx::test]
async fn a_passage_goes_from_whatever_is_written_on_a_ticket(db: PgPool) {
    let desk = Desk::new(&db).await;
    for closed in [false, true] {
        let id = format!("first-{closed}");
        let number = desk
            .e_mail(&id, "", &format!("Ciao 🧑‍🔧, è {SECRET} ☕\r\nAda\r\n"))
            .await;
        desk.replies(
            number,
            &format!("Did you type {SECRET}, all of it?"),
            "waiting",
        )
        .await;
        desk.notes(number, &format!("{SECRET} works for me")).await;
        let body = json!({"body": format!("Perché? {SECRET}")});
        let portal = format!("/api/portal/tickets/{number}");
        desk.ada
            .does(
                "POST",
                &format!("{portal}/messages"),
                body,
                StatusCode::CREATED,
            )
            .await;
        crate::outbound::deliver_due(&db, &AsyncStubTransport::new_ok(), &Clock::system(), None)
            .await
            .unwrap();
        if closed {
            desk.marco.moves(number, "closed").await;
        }

        let was = desk.ticket(number).await;
        for (n, words) in ["Ciao", "Did you", "works for me", "Perché"]
            .iter()
            .enumerate()
        {
            let entry = desk.entry(number, words).await;
            desk.removes(number, &entry, SECRET).await;
            let left = desk.entry(number, words).await;
            assert_eq!(text(&left), text(&entry).replace(SECRET, MARK));
            let place = text(&left).split(MARK).next().unwrap().chars().count();
            assert_eq!(left["removed_passages"], json!([place]));
            // The others keep it: what someone wrote apart is for whoever removes to judge.
            let with_it = desk.timeline(number).await;
            let with_it = with_it.iter().filter(|e| text(e).contains(SECRET)).count();
            assert_eq!(with_it, 3 - n);
        }
        // Nothing else of the ticket changed.
        let mut is = desk.ticket(number).await;
        for (is, was) in is["timeline"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .zip(was["timeline"].as_array().unwrap())
        {
            for part in ["body", "body_text", "removed_passages"] {
                if was.get(part).is_some() {
                    is[part] = was[part].clone();
                }
            }
        }
        assert_eq!(is, was);

        // Ada reads the marks too, and no note.
        let read = desk.ada.get(&portal).await;
        let conversation = read["conversation"].as_array().unwrap();
        let read: Vec<(&str, &Value)> = conversation
            .iter()
            .map(|m| (m["body"].as_str().unwrap(), &m["removed_passages"]))
            .collect();
        let three: [(&str, Value); 3] = [
            ("Ciao 🧑‍🔧, è [removed] ☕\r\nAda\r\n", json!([12])),
            ("Did you type [removed], all of it?", json!([13])),
            ("Perché? [removed]", json!([8])),
        ];
        let three: Vec<(&str, &Value)> = three.iter().map(|(text, at)| (*text, at)).collect();
        assert_eq!(read[..3], three);
    }
    assert_eq!(desk.tables_with(SECRET).await, Vec::<String>::new());
}

/// Only what the passage was in changes: the state, the deadlines, the times and the history of a ticket
/// stay, open or closed, and so does its place in the list.
#[sqlx::test]
async fn the_ticket_and_its_history_stay_as_they_were(db: PgPool) {
    let desk = Desk::new(&db).await;
    make(&desk.marco, "Standard", office_hours()).await;
    let number = desk.e_mail("one", "", &format!("It is {SECRET}\r\n")).await;
    for closed in [false, true] {
        if closed {
            desk.marco.moves(number, "closed").await;
        }
        let state = async || {
            let mut ticket = desk.ticket(number).await;
            assert_eq!(ticket["deadlines"].as_array().unwrap().len(), 2, "{ticket}");
            ticket.as_object_mut().unwrap().remove("timeline");
            let history = desk.marco.get(&uri(number, "history")).await;
            (ticket, history, desk.marco.get("/api/tickets").await)
        };
        let was = state().await;
        let entry = desk.entry(number, "It is").await;
        let passage = if closed { "It" } else { SECRET };
        desk.removes(number, &entry, passage).await;
        assert_eq!(state().await, was);
    }
}

/// The passage goes from all the copies of the text the core keeps: every table is looked in.
#[sqlx::test]
async fn no_table_holds_the_passage_any_more(db: PgPool) {
    let desk = Desk::new(&db).await;
    let kinds = [crate::addons::MESSAGE_RECEIVED.to_owned()];
    let watchtower = "http://127.0.0.1:9";
    let line = Recording::command_line();
    crate::addons::register(&db, line, "watchtower", watchtower, &kinds, &[])
        .await
        .unwrap();
    let assistant = addon(&db, &desk.marco, "assistant", &["proposals:write"]).await;

    // An e-mail whose original has the text in base64 and, for a program that shows it, in HTML.
    let words = format!("Good morning, my password is {SECRET}: can you try?");
    let encoded: String = sqlx::query_scalar("SELECT encode(convert_to($1, 'UTF8'), 'base64')")
        .bind(&words)
        .fetch_one(&db)
        .await
        .unwrap();
    let parts = format!(
        "--b\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n\
         {encoded}\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>{words}</p>\r\n--b--\r\n"
    );
    let multipart = "MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n";
    let number = desk.e_mail("one", multipart, &parts).await;

    // An agent's draft, and a draft reply with its reason, that say it in their own words.
    let sara = agent_with(
        &db,
        "sara@northgate.test",
        &[Permission::WorkTickets],
        &CustomerAccess::All,
    )
    .await;
    let draft = json!({"mode": "note", "body": format!("I tried {SECRET}.")});
    let no_content = StatusCode::NO_CONTENT;
    sara.does("PUT", &uri(number, "draft"), draft, no_content)
        .await;
    for body in ["Is {} right?", "{} does not work."] {
        let proposal = json!({"ticket_number": number,
            "rationale": {"en": format!("They wrote {SECRET}"), "it": format!("Ha scritto {SECRET}")},
            "content": {"kind": "reply", "body": body.replace("{}", SECRET)}});
        let created = StatusCode::CREATED;
        assistant
            .does("POST", "/api/addon/proposals", proposal, created)
            .await;
    }
    // A reply that quotes it, ending the lines elsewhere, with its own original.
    let quoting = format!(
        "Any news?\r\n\r\nOn Monday Ada wrote:\r\n> Good morning, my password\r\n> is {SECRET}: can\r\n> you try?\r\n"
    );
    desk.e_mail("two", "In-Reply-To: <one@brightfield.test>\r\n", &quoting)
        .await;
    // One whose text does not quote it, while its HTML does.
    let html_only = format!(
        "--b\r\nContent-Type: text/plain\r\n\r\nThanks!\r\n--b\r\nContent-Type: text/html\r\n\r\n\
         <p>Thanks!</p><blockquote>{words}</blockquote>\r\n--b--\r\n"
    );
    let headers = format!("In-Reply-To: <one@brightfield.test>\r\n{multipart}");
    desk.e_mail("three", &headers, &html_only).await;
    // Once the ticket is closed, a reply opens another ticket, and one of somebody nobody knows waits in
    // the inbox: both quote it.
    desk.marco.moves(number, "closed").await;
    let later = desk
        .e_mail("four", "In-Reply-To: <one@brightfield.test>\r\n", &quoting)
        .await;
    assert_ne!(later, number);
    let unknown = format!(
        "From: Otto <otto@example.com>\r\nMessage-ID: <five@example.com>\r\nSubject: Fw\r\n\
         In-Reply-To: <one@brightfield.test>\r\n\r\n{quoting}"
    );
    let mut tx = db.begin().await.unwrap();
    crate::mail::store(&mut tx, &Clock::system(), 2, unknown.as_bytes())
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let everywhere = ["drafts", "events", "messages", "proposals"];
    assert_eq!(desk.tables_with(SECRET).await, everywhere);
    let entry = desk.entry(number, "Good morning, my password is").await;
    let answer = desk.removes(number, &entry, SECRET).await;
    assert_eq!(answer, json!({"still_in": []}));
    assert_eq!(desk.tables_with(SECRET).await, Vec::<String>::new());

    // Each still says all the rest.
    let quoted = format!(
        "Any news?\r\n\r\nOn Monday Ada wrote:\r\n> Good morning, my password\r\n> is {MARK}: can\r\n> you try?\r\n"
    );
    assert_eq!(text(&desk.entry(number, "Any news?").await), quoted);
    assert_eq!(text(&desk.entry(later, "Any news?").await), quoted);
    let inbox = desk.marco.get("/api/inbox").await;
    assert_eq!(inbox[0]["preview"], quoted);
    let place = quoted[..quoted.find(MARK).unwrap()].chars().count();
    assert_eq!(inbox[0]["preview_removed_passages"], json!([place]));
    let whole = format!("/api/inbox/{}", inbox[0]["id"].as_str().unwrap());
    let whole = desk.marco.get(&whole).await;
    assert_eq!(whole["body_text"], quoted);
    assert_eq!(whole["removed_passages"], json!([place]));
    let draft = sara.get(&uri(number, "draft")).await;
    assert_eq!(draft["body"], "I tried [removed].");
    assert_eq!(draft["removed_passages"], json!([8]));

    // The record says who, when and on which ticket: once, and never what.
    let recorded = desk.recorded().await;
    assert_eq!(recorded.len(), 1);
    let entry_of_record = &recorded[0];
    assert_eq!(entry_of_record["category"], "security");
    assert_eq!(entry_of_record["by_name"], "marco");
    assert_eq!(entry_of_record["concerns"], "ticket");
    assert_eq!(entry_of_record["concerns_name"], number.to_string());
    assert_eq!(entry_of_record["before"], Value::Null);
    assert_eq!(
        entry_of_record["after"],
        json!({"message_id": entry["id"], "also_on_tickets": [later]})
    );
}

/// What an add-on gets of a message a passage was removed from says where, and nothing else changed in it.
#[sqlx::test]
async fn an_event_still_to_be_delivered_has_the_mark(db: PgPool) {
    let desk = Desk::new(&db).await;
    let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let app = axum::Router::new().route(
        "/events",
        axum::routing::post({
            let sent = sent.clone();
            move |axum::Json(event): axum::Json<Value>| async move {
                sent.lock().unwrap().push(event["data"].clone());
                StatusCode::NO_CONTENT
            }
        }),
    );
    let url = testing::serve(app).await;
    let kinds = [crate::addons::MESSAGE_RECEIVED.to_owned()];
    let read = [crate::addons::TICKETS_READ.to_owned()];
    let line = Recording::command_line();
    let watchtower = crate::addons::register(&db, line, "watchtower", &url, &kinds, &read)
        .await
        .unwrap();
    let number = desk
        .e_mail("one", "", &format!("It is {SECRET}!\r\n"))
        .await;
    let entry = desk.entry(number, SECRET).await;
    desk.removes(number, &entry, SECRET).await;

    let http = crate::addons::http_client().unwrap();
    crate::addons::deliver_due(&db, &http, &Clock::system())
        .await
        .unwrap();
    let sent = std::mem::take(&mut *sent.lock().unwrap());
    assert_eq!(
        sent,
        [json!({
            "message_id": entry["id"], "ticket_number": number, "from_address": ADA,
            "from_name": "Ada Ferrini", "subject": "Black screen", "body_text": "It is [removed]!\r\n",
            "removed_passages": [6], "automatic": false,
        })]
    );
    // And so has the ticket an add-on reads.
    let watchtower = Client::new_with_token(&db, &watchtower.token, Uuid::nil());
    let ticket = watchtower
        .get(&format!("/api/addon/tickets/{number}"))
        .await;
    assert_eq!(ticket["timeline"][0]["body_text"], "It is [removed]!\r\n");
    assert_eq!(ticket["timeline"][0]["removed_passages"], json!([6]));
}

/// An event on its way to an add-on makes nobody wait: what is under way stays as it was sent, and when
/// the add-on does not take it, it has the mark the next time.
#[sqlx::test]
async fn an_event_on_its_way_is_sent_again_with_the_mark(db: PgPool) {
    let desk = Desk::new(&db).await;
    let (arrived, mut arrives) = tokio::sync::mpsc::unbounded_channel::<Value>();
    let answer = std::sync::Arc::new(tokio::sync::Notify::new());
    let refuses = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let app = axum::Router::new().route(
        "/events",
        axum::routing::post({
            let answer = answer.clone();
            move |axum::Json(event): axum::Json<Value>| async move {
                arrived.send(event["data"]["body_text"].clone()).unwrap();
                if !refuses.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    return StatusCode::NO_CONTENT;
                }
                answer.notified().await;
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }),
    );
    let url = testing::serve(app).await;
    let kinds = [crate::addons::MESSAGE_RECEIVED.to_owned()];
    let line = Recording::command_line();
    crate::addons::register(&db, line, "watchtower", &url, &kinds, &[])
        .await
        .unwrap();
    let number = desk
        .e_mail("one", "", &format!("It is {SECRET}!\r\n"))
        .await;
    let entry = desk.entry(number, SECRET).await;

    let http = crate::addons::http_client().unwrap();
    let clock = Clock::shifted();
    let removed = async {
        let sent = arrives.recv().await.unwrap();
        assert_eq!(sent, format!("It is {SECRET}!\r\n"));
        desk.removes(number, &entry, SECRET).await;
        answer.notify_one();
    };
    let (delivered, ()) = tokio::join!(crate::addons::deliver_due(&db, &http, &clock), removed);
    assert_eq!(delivered.unwrap(), 0);
    clock.advance(std::time::Duration::from_secs(3600));
    let delivered = crate::addons::deliver_due(&db, &http, &clock).await;
    assert_eq!(delivered.unwrap(), 1);
    assert_eq!(arrives.recv().await.unwrap(), "It is [removed]!\r\n");
    assert_eq!(desk.tables_with(SECRET).await, Vec::<String>::new());
}

/// A reply to several people, and the solution given to the children of a parent, are one text kept several
/// times, the notes of children nobody could be written to about included.
#[sqlx::test]
async fn a_passage_goes_from_every_copy_of_a_solution(db: PgPool) {
    let desk = Desk::new(&db).await;
    let own = testing::help_desk(&db).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let parent = testing::ticket(&db, own, None, "outage@northgate.test").await;
    let first = desk.e_mail("one", "", "No mail.\r\n").await;
    let second = desk.e_mail("two", "", "Still no mail.\r\n").await;
    let nobodys = testing::ticket(&db, oakmont, None, "three@oakmont.test").await;
    for child in [first, second, nobodys] {
        testing::attach(&db, child, parent).await.unwrap();
    }
    // Short, and with nothing around it that would tell it from the same words written apart.
    let solution = json!({"body": "Use pw-31."});
    desk.marco
        .does(
            "POST",
            &uri(parent, "resolve-children"),
            solution,
            StatusCode::OK,
        )
        .await;
    // The same words written apart, by another agent and on another ticket, are none of its copies.
    let apart = desk.e_mail("four", "", "Which one?\r\n").await;
    let lena = Client::with_role(&db, "lena@northgate.test", administrator(&db).await).await;
    let reply = json!({"body": "Use pw-31.", "then": "waiting"});
    lena.does("POST", &uri(apart, "replies"), reply, StatusCode::ACCEPTED)
        .await;

    let entry = desk.entry(second, "pw-31").await;
    desk.removes(second, &entry, "pw-31").await;
    for child in [first, second, nobodys] {
        assert_eq!(text(&desk.entry(child, "Use").await), "Use [removed].");
    }
    assert_eq!(text(&desk.entry(apart, "Use").await), "Use pw-31.");
    let recorded = &desk.recorded().await[0];
    assert_eq!(recorded["concerns_name"], second.to_string());
    assert_eq!(
        recorded["after"]["also_on_tickets"],
        json!([first, nobodys])
    );
}

async fn administrator(db: &PgPool) -> Uuid {
    sqlx::query_scalar("SELECT id FROM roles WHERE is_administrator")
        .fetch_one(db)
        .await
        .unwrap()
}

/// The words elsewhere in the conversation that no copy explains stay, and whoever removes is told where.
#[sqlx::test]
async fn the_same_words_written_apart_stay_and_are_told(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk.e_mail("one", "", "Ada here, and Ada again.\r\n").await;
    desk.notes(number, "Called Ada, who is not Adam.").await;
    desk.notes(number, "Adam called.").await;
    let entry = desk.entry(number, "Ada here").await;
    let answer = desk.removes(number, &entry, "Ada").await;
    assert_eq!(
        answer["still_in"],
        json!([
            {"ticket_number": number, "place": "message", "count": 1},
            {"ticket_number": number, "place": "note", "count": 1},
        ])
    );
    assert_eq!(
        text(&desk.entry(number, "here").await),
        "[removed] here, and Ada again.\r\n"
    );
    assert_eq!(
        text(&desk.entry(number, "Called").await),
        "Called Ada, who is not Adam."
    );
}

/// The mark is not a word: what looks like one, in the core's database or in the API, is what somebody
/// wrote, and can be removed as anything else.
#[sqlx::test]
async fn what_someone_writes_is_never_a_mark(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk
        .e_mail(
            "one",
            "Content-Type: text/plain; charset=utf-8\r\n",
            &format!("[removed] \u{fffc} [rimosso] {SECRET}\r\n"),
        )
        .await;
    let entry = desk.entry(number, "[rimosso]").await;
    assert_eq!(entry["removed_passages"], json!([]));
    desk.removes(number, &entry, SECRET).await;
    let entry = desk.entry(number, "[rimosso]").await;
    assert_eq!(text(&entry), "[removed] \u{fffc} [rimosso] [removed]\r\n");
    assert_eq!(entry["removed_passages"], json!([22]));
    desk.removes(number, &entry, MARK).await;
    let entry = desk.entry(number, "[rimosso]").await;
    assert_eq!(entry["removed_passages"], json!([0, 22]));
}

/// Looking for the passage finds nothing, and looking for how a mark reads finds nothing either.
#[sqlx::test]
async fn the_search_finds_neither_the_passage_nor_the_mark(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk.e_mail("one", "", &format!("It is {SECRET}\r\n")).await;
    let entry = desk.entry(number, SECRET).await;
    desk.removes(number, &entry, SECRET).await;
    for words in [SECRET, "removed", "rimosso"] {
        let found = desk.marco.get(&format!("/api/tickets?q={words}")).await;
        assert_eq!(found, json!([]), "{words}");
    }
}

/// The export of the activity record tells of the removal, without the passage.
#[sqlx::test]
async fn the_export_of_the_record_has_no_passage(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk.e_mail("one", "", &format!("It is {SECRET}\r\n")).await;
    let entry = desk.entry(number, SECRET).await;
    desk.removes(number, &entry, SECRET).await;
    let page = "/api/admin/security-record/export?format=json&kind=ticket.passage_removed";
    let (status, _, file) = desk.marco.download(page).await;
    let file = String::from_utf8_lossy(&file);
    assert_eq!(status, StatusCode::OK, "{file}");
    assert!(file.contains("ticket.passage_removed"), "{file}");
    assert!(!file.contains(SECRET), "{file}");
}

/// What the text has not, or has no more, is refused and changes nothing; so is what is no passage.
#[sqlx::test]
async fn a_passage_the_text_does_not_have_is_refused(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk
        .e_mail("one", "", &format!("One {SECRET} two {SECRET} three\r\n"))
        .await;
    let other = desk.e_mail("other", "", "Nothing here.\r\n").await;
    let entry = desk.entry(number, SECRET).await;
    let second = json!({"message_id": entry["id"], "start": 27, "passage": SECRET});
    desk.removes(number, &entry, SECRET).await;
    let was = desk.timeline(number).await;

    let path = uri(number, "removed-passages");
    let id = &entry["id"];
    let conflict = StatusCode::CONFLICT;
    for (asked, expected) in [
        // The second one, from the page as it was before the first went.
        (second.clone(), conflict),
        (
            json!({"message_id": id, "start": 4, "passage": SECRET}),
            conflict,
        ),
        (
            json!({"message_id": id, "start": 6, "passage": "emoved]"}),
            conflict,
        ),
        (
            json!({"message_id": id, "start": 99_999, "passage": "two"}),
            conflict,
        ),
        (
            json!({"message_id": id, "start": 4, "passage": MARK}),
            conflict,
        ),
        (
            json!({"message_id": id, "start": 3, "passage": " "}),
            conflict,
        ),
        (
            json!({"message_id": id, "start": 0, "passage": ""}),
            conflict,
        ),
        (
            json!({"start": 0, "passage": "One"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"message_id": id, "note_id": id, "start": 0, "passage": "One"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"note_id": id, "start": 0, "passage": "One"}),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (status, answer) = desk.marco.call("POST", &path, Some(asked.clone())).await;
        assert_eq!(status, expected, "{asked}: {answer}");
        assert!(!answer.to_string().contains(SECRET), "{answer}");
    }
    // Nor on a ticket the message is not on.
    let one = json!({"message_id": id, "start": 0, "passage": "One"});
    for elsewhere in [other, 9999] {
        let path = uri(elsewhere, "removed-passages");
        let (status, _) = desk.marco.call("POST", &path, Some(one.clone())).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    assert_eq!(desk.timeline(number).await, was);
    assert_eq!(desk.recorded().await.len(), 1);
}

/// The text of an announcement stays as it was sent, on the ticket it was sent from.
#[sqlx::test]
async fn an_announcement_stays_as_it_was_sent(db: PgPool) {
    let desk = Desk::new(&db).await;
    let own = testing::help_desk(&db).await;
    let parent = testing::ticket(&db, own, None, "outage@northgate.test").await;
    let child = desk.e_mail("one", "", "No mail.\r\n").await;
    testing::attach(&db, child, parent).await.unwrap();
    let kim = testing::requester(&db, desk.brightfield, "kim@brightfield.test").await;
    crate::key_requesters::mark(&db, kim, None).await.unwrap();
    let announced = json!({"subject": "Mail", "body": format!("It is {SECRET}.")});
    let (status, answer) = desk
        .marco
        .call("POST", &uri(parent, "announcements"), Some(announced))
        .await;
    assert!(status.is_success(), "{answer}");
    let message: Uuid =
        sqlx::query_scalar("SELECT id FROM messages WHERE announcement_id IS NOT NULL")
            .fetch_one(&db)
            .await
            .unwrap();
    let asked = json!({"message_id": message, "start": 6, "passage": SECRET});
    for number in [parent, child] {
        let path = uri(number, "removed-passages");
        let (status, _) = desk.marco.call("POST", &path, Some(asked.clone())).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}

/// Of two who remove at once, each gets the text as the other left it: the same passage goes once, and two
/// passages of one text both go or one is refused, never one lost.
#[sqlx::test]
async fn two_removals_at_once_take_turns(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk
        .e_mail("one", "", &format!("One {SECRET} two\r\n"))
        .await;
    let entry = desk.entry(number, SECRET).await;
    let lena = Client::with_role(&db, "lena@northgate.test", administrator(&db).await).await;
    // Both have read the text before either changes it.
    let mut holder = db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM tickets WHERE number = $1 FOR UPDATE")
        .bind(number)
        .execute(&mut *holder)
        .await
        .unwrap();
    let let_go = async {
        assert!(testing::statements_wait_for_locks(&db, 2).await);
        holder.commit().await.unwrap();
    };
    let (one, two, ()) = tokio::join!(
        removes(&desk.marco, number, &entry, SECRET),
        removes(&lena, number, &entry, SECRET),
        let_go
    );
    let mut answers = [one.0, two.0];
    answers.sort();
    assert_eq!(answers, [StatusCode::OK, StatusCode::CONFLICT]);
    assert_eq!(
        text(&desk.entry(number, "One").await),
        "One [removed] two\r\n"
    );
    assert_eq!(desk.recorded().await.len(), 1);
}

/// A reply on its way is waited for and stays sent as it was; one still to go is sent with the mark in the
/// portal language of who gets it.
#[sqlx::test]
async fn a_reply_not_sent_yet_goes_out_without_the_passage(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk.e_mail("one", "", "It does not start.\r\n").await;
    for (language, read) in [(None, "[removed]"), (Some("it"), "[rimosso]")] {
        sqlx::query("UPDATE requesters SET portal_language = $1")
            .bind(language)
            .execute(&db)
            .await
            .unwrap();
        desk.replies(number, &format!("Use {SECRET} ({read})."), "waiting")
            .await;
        let entry = desk.entry(number, &format!("Use {SECRET}")).await;

        // Held as by the outbox while it sends it.
        let mut sending = db.begin().await.unwrap();
        let id: Uuid = entry["id"].as_str().unwrap().parse().unwrap();
        sqlx::query("SELECT 1 FROM messages WHERE id = $1 FOR UPDATE")
            .bind(id)
            .execute(&mut *sending)
            .await
            .unwrap();
        let not_sent = async {
            assert!(testing::some_statement_waits_for_a_lock(&db).await);
            sqlx::query("UPDATE messages SET last_error = 'busy', send_attempts = 1 WHERE id = $1")
                .bind(id)
                .execute(&mut *sending)
                .await
                .unwrap();
            sending.commit().await.unwrap();
        };
        tokio::join!(desk.removes(number, &entry, SECRET), not_sent);

        let mail = AsyncStubTransport::new_ok();
        crate::outbound::deliver_due(&db, &mail, &Clock::system(), None)
            .await
            .unwrap();
        let sent = mail.messages().await;
        let sent = &sent.last().unwrap().1;
        assert!(sent.contains(&format!("Use {read} ({read}).")), "{sent}");
        assert!(!sent.contains(SECRET), "{sent}");
    }
}

/// A draft being saved is waited for, and one written on the text from before the removal is refused until
/// it is read again: else the page an agent has open would bring the passage back.
#[sqlx::test]
async fn a_draft_does_not_bring_the_passage_back(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk
        .e_mail("one", "", &format!("Hello, it is {SECRET}\r\n"))
        .await;
    let entry = desk.entry(number, SECRET).await;
    let path = uri(number, "draft");
    let draft = |body: &str| json!({"mode": "reply", "body": body});
    let saved = StatusCode::NO_CONTENT;
    let with_it = draft(&format!("I tried {SECRET}"));

    // A first draft being saved holds the ticket it is on.
    let mut saving = db.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO drafts (ticket_id, agent_id, mode, body)
         SELECT id, $2, 'reply', $3 FROM tickets WHERE number = $1",
    )
    .bind(number)
    .bind(desk.marco.agent)
    .bind(format!("I tried {SECRET}"))
    .execute(&mut *saving)
    .await
    .unwrap();
    let saved_first = async {
        assert!(testing::some_statement_waits_for_a_lock(&db).await);
        saving.commit().await.unwrap();
    };
    tokio::join!(desk.removes(number, &entry, SECRET), saved_first);
    assert_eq!(desk.marco.get(&path).await["body"], "I tried [removed]");

    let code = "passage_removed_from_draft";
    let refused = desk
        .marco
        .does("PUT", &path, with_it.clone(), StatusCode::CONFLICT)
        .await;
    assert_eq!(refused["code"], code);
    let read = desk.marco.get(&path).await;
    assert_eq!(read["removed_passages"], json!([8]));
    assert_eq!(read["removals"], 1);
    // Another one goes before what was read is written on: that text is from before too.
    let entry = desk.entry(number, "Hello").await;
    let mut again = draft("I tried [removed]. Hello");
    again["removals"] = json!(1);
    desk.marco.does("PUT", &path, again.clone(), saved).await;
    // From then on it is a text as any other.
    let read = desk.marco.get(&path).await;
    assert_eq!(read["removed_passages"], json!([]));
    desk.removes(number, &entry, "Hello").await;
    let refused = desk
        .marco
        .does("PUT", &path, again.clone(), StatusCode::CONFLICT)
        .await;
    assert_eq!(refused["code"], code);
    again["removals"] = json!(2);
    again["body"] = json!("I tried it");
    desk.marco.does("PUT", &path, again, saved).await;
    // Once it is gone the next one starts anew.
    desk.marco.does("PUT", &path, draft(""), saved).await;
    desk.marco.does("PUT", &path, draft("Thanks"), saved).await;
    assert_eq!(desk.tables_with(SECRET).await, Vec::<String>::new());
}

/// A draft reply says where its marks are, and still does once it is an agent's draft.
#[sqlx::test]
async fn a_draft_reply_keeps_its_marks_when_accepted(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk.e_mail("one", "", &format!("It is {SECRET}\r\n")).await;
    let assistant = addon(&db, &desk.marco, "assistant", &["proposals:write"]).await;
    let proposal = json!({"ticket_number": number,
        "rationale": {"en": format!("They wrote {SECRET}."), "it": format!("Ha scritto {SECRET}.")},
        "content": {"kind": "reply", "body": format!("Is it {SECRET}?")}});
    assistant
        .does(
            "POST",
            "/api/addon/proposals",
            proposal,
            StatusCode::CREATED,
        )
        .await;
    let entry = desk.entry(number, SECRET).await;
    desk.removes(number, &entry, SECRET).await;

    let proposal = &desk.ticket(number).await["proposals"][0];
    assert_eq!(proposal["content"]["body"], "Is it [removed]?");
    assert_eq!(proposal["removed_passages"], json!([6]));
    assert_eq!(
        proposal["rationale"],
        json!({"en": "They wrote [removed].", "it": "Ha scritto [rimosso]."})
    );
    let accept = format!("/api/proposals/{}/accept", proposal["id"].as_str().unwrap());
    let (status, accepted) = desk.marco.call("POST", &accept, None).await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["reply_body"], "Is it [removed]?");
    assert_eq!(accepted["removed_passages"], json!([6]));
    let draft = desk.marco.get(&uri(number, "draft")).await;
    assert_eq!(draft["body"], "Is it [removed]?");
    assert_eq!(draft["removed_passages"], json!([6]));
}

/// It takes the permission and access to all customers; nobody else changes anything, an add-on and a
/// requester included.
#[sqlx::test]
async fn only_those_who_manage_personal_data_of_every_customer_remove_passages(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk.e_mail("one", "", &format!("It is {SECRET}\r\n")).await;
    let entry = desk.entry(number, SECRET).await;
    let every_other: Vec<Permission> = Permission::ALL
        .into_iter()
        .filter(|p| *p != Permission::ManagePersonalData)
        .collect();
    let it = [Permission::ManagePersonalData];
    let theirs = CustomerAccess::Only(vec![desk.brightfield]);
    for (email, permissions, access, why) in [
        (
            "sara@northgate.test",
            &every_other[..],
            CustomerAccess::All,
            "Your role does not allow managing personal data.",
        ),
        (
            "lena@northgate.test",
            &it[..],
            theirs,
            "Only an agent with access to all customers can remove passages from messages and notes.",
        ),
    ] {
        let agent = agent_with(&db, email, permissions, &access).await;
        let (status, answer) = removes(&agent, number, &entry, SECRET).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
        assert_eq!(answer["error"], why);
    }
    let scopes = ["tickets:read", "tickets:write"];
    let watchtower = addon(&db, &desk.marco, "watchtower", &scopes).await;
    for outsider in [&desk.ada, &watchtower] {
        let (status, answer) = removes(outsider, number, &entry, SECRET).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    }
    assert_eq!(text(&desk.entry(number, "It is").await), text(&entry));
    assert_eq!(desk.recorded().await, Vec::<Value>::new());

    let marta = agent_with(&db, "marta@northgate.test", &it, &CustomerAccess::All).await;
    let (status, answer) = removes(&marta, number, &entry, SECRET).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}
