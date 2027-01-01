//! The copy of what is kept about a requester (docs/domain-rules.md, "A copy of a person's data"): what is in it
//! and what is not, for the requester and for whoever checks it first, its page, its limits, its entry in the
//! activity record, who may make it, and the command.

use std::path::PathBuf;
use std::time::Duration;

use axum::http::{StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::anonymising::{
    ADA, BO, Columns, DONE, Desk, NAME, TELLING, TELLS, answering, e_mail, history, listed, uri,
};
use super::security_record::{all_entries, refuse_entries};
use super::security_record_commands::run;
use super::{Client, Logs, addon, agent_with, ticket_id};
use crate::cli::{self, RequesterCommand};
use crate::customer_access::CustomerAccess;
use crate::http::exports::{Exports, Limits};
use crate::personal_data_export::zip;
use crate::roles::Permission;
use crate::testing;

const PAGE: &str = "personal-data.html";
const DATA: &str = "personal-data.json";
const NOTES: &str = "check-before-sending_internal-notes.html";
const CONFLICT: StatusCode = StatusCode::CONFLICT;

fn path(requester: Uuid) -> String {
    format!("/api/requesters/{requester}/export")
}

/// What is in the file.
struct Copy {
    names: Vec<String>,
    page: String,
    data: Value,
    /// The internal notes; empty when there is no file of them.
    notes: String,
}

impl Copy {
    fn of(zip: &[u8]) -> Copy {
        let files = zip::opened(zip);
        let named = |name: &str| {
            let file = files.iter().find(|(there, _)| there == name);
            file.map(|(_, content)| String::from_utf8(content.clone()).unwrap())
        };
        Copy {
            names: files.iter().map(|(name, _)| name.clone()).collect(),
            page: named(PAGE).unwrap(),
            data: serde_json::from_str(&named(DATA).unwrap()).unwrap(),
            notes: named(NOTES).unwrap_or_default(),
        }
    }

    /// Neither the page nor the JSON file has `text`.
    fn is_without(&self, text: &str) {
        assert!(!self.page.contains(text), "{text}: {}", self.page);
        let data = self.data.to_string();
        assert!(!data.contains(text), "{text}: {data}");
    }

    fn has(&self, text: &str) {
        assert!(self.page.contains(text), "{text}: {}", self.page);
        let data = self.data.to_string();
        assert!(data.contains(text), "{text}: {data}");
    }

    /// Everything in the JSON file but identifiers, instants and words of a fixed list is on the page too, as
    /// many times at least.
    fn page_says_what_the_data_says(&self) {
        fn texts<'a>(value: &'a Value, name: &str, found: &mut Vec<&'a str>) {
            const TOLD_OTHERWISE: &[&str] = &[
                "id",
                "language",
                "portal_language",
                "direction",
                "state",
                "waiting_reason",
                "agreed_date",
                "topic",
            ];
            if TOLD_OTHERWISE.contains(&name) || name.ends_with("_at") && name != "key_requester_at"
            {
                return;
            }
            match value {
                Value::String(text) => found.push(text),
                Value::Array(all) => all.iter().for_each(|one| texts(one, name, found)),
                Value::Object(all) => all
                    .iter()
                    .filter(|(name, _)| !["since", "until"].contains(&name.as_str()))
                    .for_each(|(name, one)| texts(one, name, found)),
                _ => {}
            }
        }
        let mut found = Vec::new();
        texts(&self.data, "", &mut found);
        for text in &found {
            let written = text
                .replace('\r', "")
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('\'', "&#39;")
                .replace('"', "&quot;");
            let times = found.iter().filter(|other| other.contains(text)).count();
            let told = self.page.matches(&written).count();
            assert!(told >= times, "{text}: {told}, not {times}: {}", self.page);
        }
    }

    /// The values at `place` of the JSON file, in which `*` stands for each of a list.
    fn at(&self, place: &str) -> Vec<&str> {
        let mut there = vec![&self.data];
        for step in place.split('/').skip(1) {
            there = match step {
                "*" => there.iter().flat_map(|v| v.as_array().unwrap()).collect(),
                name => there.iter().map(|value| &value[name]).collect(),
            };
        }
        there.into_iter().filter_map(Value::as_str).collect()
    }
}

impl Desk {
    async fn exported(&self, requester: Uuid) -> Copy {
        let (status, _, file) = self.marco.download(&path(requester)).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&file));
        Copy::of(&file)
    }

    /// The entries of these exports, the oldest first.
    async fn exports_recorded(&self) -> Vec<Value> {
        let mut entries = all_entries(&self.marco).await;
        entries.retain(|entry| entry["kind"] == "requester.exported");
        entries
    }
}

/// Where each column that holds something of a requester is in the file: in the JSON file, whose page says the
/// same, or among the notes.
const IN_THE_FILE: &[(&str, &str, &str)] = &[
    (
        "announcement_recipients",
        "address",
        "/announcements/*/address",
    ),
    ("announcement_recipients", "name", "/announcements/*/name"),
    ("messages", "body_text", "/tickets/*/conversation/*/body"),
    (
        "messages",
        "from_address",
        "/tickets/*/conversation/*/from_address",
    ),
    (
        "messages",
        "from_name",
        "/tickets/*/conversation/*/from_name",
    ),
    ("messages", "subject", "/tickets/*/conversation/*/subject"),
    ("notes", "body", NOTES),
    (
        "requester_address_periods",
        "address",
        "/requester/addresses/*/address",
    ),
    (
        "requester_addresses",
        "address",
        "/requester/addresses/*/address",
    ),
    (
        "requester_identities",
        "linked_by",
        "/requester/portal_identities/*/linked_by",
    ),
    (
        "requester_identities",
        "subject",
        "/requester/portal_identities/*/subject",
    ),
    ("requesters", "job_title", "/requester/job_title"),
    ("requesters", "name", "/requester/name"),
    ("requesters", "notes", NOTES),
    ("requesters", "phone_numbers", "/requester/phone_numbers/*"),
    ("tickets", "title", "/tickets/*/title"),
];

/// The columns that hold something of a requester and are not in the file, with why.
const NOT_IN_THE_FILE: &[(&str, &Columns)] = &[
    (
        "what an agent has not finished writing: once sent or saved it is a message or a note",
        &[("drafts", &["body"])],
    ),
    (
        "what add-ons propose to agents, which the portal never shows: what an agent takes of it is a message or a \
         note",
        &[("proposals", &["content", "rationale"])],
    ),
    (
        "a second copy of a message, kept only until the add-ons have had it",
        &[("events", &["data"])],
    ),
    (
        "how mail systems number a message and those it answers, which tell nothing of the person",
        &[("messages", &["rfc_message_id", "in_reply_to", "references"])],
    ),
    (
        "the e-mail as it came, which is in the mailbox, and here only until the guided step after an upgrade: it \
         can have passages that were removed from the message",
        &[("messages", &["raw"])],
    ),
    (
        "one of their addresses, which are all in the file, where the portal says nothing of it: where a reply was \
         sent, where they signed in from, and who failed to sign in",
        &[
            ("messages", &["to_address"]),
            ("requester_sessions", &["address"]),
            ("sign_in_failures", &["account"]),
        ],
    ),
    (
        "why an e-mail did not leave, in the words of a mail server",
        &[
            ("messages", &["last_error"]),
            ("portal_sign_in_mail", &["last_error"]),
        ],
    ),
    (
        "what signs somebody in to the portal, and ends within minutes or with the session",
        &[
            ("portal_sign_in_links", &["address"]),
            ("portal_sign_in_mail", &["to_address", "body_text"]),
            ("requester_sessions", &["id_token"]),
        ],
    ),
];

/// Every column said to hold something of a requester is in the file, in its own place, or is said not to be.
#[sqlx::test]
async fn every_column_of_a_requester_is_in_the_file_or_said_not_to_be(db: PgPool) {
    let said = IN_THE_FILE
        .iter()
        .map(|(table, column, _)| (*table, *column));
    let mut said: Vec<(String, String)> = said.map(|(t, c)| (t.into(), c.into())).collect();
    said.extend(listed(
        NOT_IN_THE_FILE.iter().flat_map(|(_, columns)| *columns),
    ));
    said.sort();
    let mut tells = listed(TELLS.iter());
    tells.sort();
    assert_eq!(
        said, tells,
        "a column of TELLS is missing from IN_THE_FILE and NOT_IN_THE_FILE, or is in both, or no more in TELLS: \
         `personal_data_export` puts it in the file, or NOT_IN_THE_FILE says why it does not"
    );

    let desk = Desk::new(&db).await;
    history(&desk).await;
    // What one column has no other has, so that none is found thanks to another.
    let distinct = [
        "UPDATE messages SET from_name = 'sent by ' || $1, subject = 'subject ' || $1
         WHERE direction = 'inbound' AND from_address LIKE '%' || $1 || '%'",
        "UPDATE tickets SET title = 'title ' || $1 WHERE title LIKE '%' || $1 || '%'",
    ];
    for distinct in distinct {
        sqlx::query(distinct)
            .bind(TELLING)
            .execute(&db)
            .await
            .unwrap();
    }
    let copy = desk.exported(desk.ada).await;
    copy.page_says_what_the_data_says();
    assert_eq!(copy.names, [PAGE, DATA, NOTES]);
    for (table, column, place) in IN_THE_FILE {
        let kept: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT \"{column}\"::text FROM \"{table}\" WHERE \"{column}\"::text LIKE '%{TELLING}%'"
        )))
        .fetch_all(&db)
        .await
        .unwrap();
        assert!(!kept.is_empty(), "{table}.{column}");
        if *place == NOTES {
            for note in kept {
                assert!(copy.notes.contains(&note), "{note}: {}", copy.notes);
            }
            continue;
        }
        let there = copy.at(place);
        let is_kept = |value: &str| kept.iter().any(|kept| kept.contains(value));
        let hers = there
            .iter()
            .filter(|value| value.contains(TELLING) && is_kept(value));
        assert!(
            hers.clone().count() > 0,
            "{table}.{column}: {there:?}, kept: {kept:?}"
        );
        for value in hers {
            assert!(copy.page.contains(value), "{value}: {}", copy.page);
        }
    }
    let notes_apart = [
        format!("{TELLING} is on the phone"),
        format!("Call {TELLING}"),
    ];
    for note in &notes_apart {
        copy.is_without(note);
    }
    // A draft, two proposals, and a reply that has not left.
    for no_message in ["called", "Is it you", "Hello quokka", "Well, "] {
        copy.is_without(no_message);
        assert!(!copy.notes.contains(no_message), "{}", copy.notes);
    }
}

/// Who they are is there as it is kept, with each address and when it was theirs, and what only a requester who has
/// not departed has.
#[sqlx::test]
async fn who_they_are_is_as_it_is_kept(db: PgPool) {
    let desk = Desk::new(&db).await;
    let site = testing::site(&db, desk.brightfield, "Mill Road").await;
    let details = json!({"name": "Ada Reed", "phone_numbers": ["02 5550 1234", "02 5550 5678"],
                         "job_title": "Buyer", "site_id": site});
    let ada = format!("/api/requesters/{}", desk.ada);
    desk.marco.does("PUT", &ada, details, DONE).await;
    desk.is_key(desk.ada, ADA).await;
    let addresses = format!("{ada}/addresses");
    let address = json!({"address": "reed@brightfield.test"});
    desk.marco.does("POST", &addresses, address, DONE).await;
    let gone = format!("{addresses}/reed@brightfield.test");
    assert_eq!(desk.marco.call("DELETE", &gone, None).await.0, DONE);
    Client::requester(&db, ADA)
        .await
        .does(
            "PUT",
            "/api/portal/language",
            json!({"language": "it"}),
            DONE,
        )
        .await;

    let copy = desk.exported(desk.ada).await;
    let who = &copy.data["requester"];
    assert_eq!(copy.data["language"], "it");
    for (name, value) in [
        ("id", json!(desk.ada)),
        ("name", json!("Ada Reed")),
        ("customer", json!("Brightfield")),
        ("site", json!("Mill Road")),
        ("job_title", json!("Buyer")),
        ("phone_numbers", json!(["02 5550 1234", "02 5550 5678"])),
        ("key_requester_at", json!(ADA)),
        ("departed_at", Value::Null),
        ("portal_language", json!("it")),
        ("portal_identities", json!([])),
    ] {
        assert_eq!(who[name], value, "{name}");
    }
    let addresses = who["addresses"].as_array().unwrap();
    assert_eq!(addresses.len(), 2);
    assert_eq!(addresses[0]["address"], ADA);
    assert_eq!(addresses[0]["until"], Value::Null);
    assert_eq!(addresses[1]["address"], "reed@brightfield.test");
    assert!(addresses[1]["until"].is_string() && addresses[1]["since"].is_string());
    for told in [
        "<html lang=\"it\">",
        "Ada Reed",
        "Mill Road",
        "Qualifica",
        "02 5550 5678",
        "reed@brightfield.test, dal ",
        "I tuoi ticket",
        "Nessuno.",
    ] {
        assert!(copy.page.contains(told), "{told}: {}", copy.page);
    }
    // There is no file of the notes when there are none.
    assert_eq!(copy.names, [PAGE, DATA]);
}

/// Of their tickets there is what the portal shows them, message for message, and no more; of the tickets of others
/// only what they wrote there, also for a key requester, whom the portal shows all of them.
#[sqlx::test]
async fn nothing_of_another_requester_is_there_but_what_the_portal_shows(db: PgPool) {
    let desk = Desk::new(&db).await;
    let own = desk.adas_ticket("own").await;
    let bo_answers = e_mail(
        &format!("Bo <{BO}>"),
        "bo",
        &answering("own"),
        "Mine works.\r\n",
    );
    assert_eq!(desk.receives(&bo_answers).await, Some(own));
    // Somebody of another customer, whom the portal does not show.
    let oakmont = testing::customer(&db, "Oakmont").await;
    testing::requester(&db, oakmont, "otto@oakmont.test").await;
    testing::message_from(&db, own, "otto@oakmont.test").await;
    let reply = json!({"body": "Restart it.", "then": "waiting"});
    let accepted = StatusCode::ACCEPTED;
    desk.marco
        .does("POST", &uri(own, "replies"), reply, accepted)
        .await;
    desk.sends_what_is_due().await;
    let note = json!({"body": "Otto broke it"});
    let created = StatusCode::CREATED;
    desk.marco
        .does("POST", &uri(own, "notes"), note, created)
        .await;

    let raw = e_mail(
        &format!("Bo <{BO}>"),
        "wombat-title",
        "",
        "wombat-message\r\n",
    );
    let bos = desk.receives(&raw).await.unwrap();
    let ada_answers = e_mail(
        &format!("{NAME} <{ADA}>"),
        "too",
        &answering("wombat-title"),
        "Mine too.\r\n",
    );
    assert_eq!(desk.receives(&ada_answers).await, Some(bos));
    let reply = json!({"body": "wombat-reply", "then": "waiting"});
    desk.marco
        .does("POST", &uri(bos, "replies"), reply, accepted)
        .await;
    desk.sends_what_is_due().await;
    let note = json!({"body": "wombat-note"});
    desk.marco
        .does("POST", &uri(bos, "notes"), note, created)
        .await;

    for key in [false, true] {
        if key {
            desk.is_key(desk.ada, ADA).await;
        }
        let copy = desk.exported(desk.ada).await;
        copy.is_without("wombat");
        assert!(!copy.notes.contains("wombat"), "{}", copy.notes);
        copy.is_without("otto");
        copy.is_without("Otto");
        for shown in ["Mine works.", "Restart it.", "Mine too."] {
            copy.has(shown);
        }
        assert!(copy.notes.contains("Otto broke it"));
        assert_eq!(copy.at("/tickets/*/title"), ["Printer own"]);
        let elsewhere = &copy.data["messages_elsewhere"];
        assert_eq!(elsewhere.as_array().unwrap().len(), 1);
        assert_eq!(elsewhere[0]["ticket_number"], bos);
        assert_eq!(elsewhere[0]["body"], "Mine too.\r\n");
        assert_eq!(elsewhere[0]["from_address"], ADA);

        let portal = Client::requester(&db, ADA).await;
        let shown = portal.get(&format!("/api/portal/tickets/{own}")).await;
        let mut there = copy.data["tickets"][0].clone();
        let conversation = there["conversation"].as_array_mut().unwrap();
        for message in conversation {
            let message = message.as_object_mut().unwrap();
            // What only her own messages have beside what the portal shows.
            for of_hers in ["from_name", "from_address", "subject"] {
                let has = message.remove(of_hers).is_some();
                assert_eq!(json!(has), message["yours"], "{of_hers}");
            }
        }
        assert_eq!(there, shown);
        assert_eq!(shown["conversation"].as_array().unwrap().len(), 3);
    }
}

/// A parent ticket is never shown to a requester, not even to its own: what they wrote on it is there, and nothing
/// else of it, while its notes are among those to check.
#[sqlx::test]
async fn of_a_parent_there_is_only_what_they_wrote(db: PgPool) {
    let desk = Desk::new(&db).await;
    let parent = desk.adas_ticket("outage").await;
    let bos = desk.bos_ticket("bo").await;
    let help_desk = testing::help_desk(&db).await;
    let on = json!({"parent_number": parent});
    // Only the help desk's own organization has parents.
    for (customer, is_it) in [(help_desk, false), (desk.brightfield, true)] {
        sqlx::query("UPDATE customers SET is_help_desk = $2 WHERE id = $1")
            .bind(customer)
            .bind(is_it)
            .execute(&db)
            .await
            .unwrap();
    }
    desk.marco.does("PUT", &uri(bos, "parent"), on, DONE).await;
    let note = json!({"body": "Everybody is hit"});
    let created = StatusCode::CREATED;
    desk.marco
        .does("POST", &uri(parent, "notes"), note, created)
        .await;
    let copy = desk.exported(desk.ada).await;
    assert_eq!(copy.data["tickets"], json!([]));
    assert_eq!(copy.data["messages_elsewhere"][0]["ticket_number"], parent);
    copy.has("It jams.");
    copy.is_without("Everybody is hit");
    assert!(copy.notes.contains("Everybody is hit"));
}

/// The tags of a page, each as it is written. A `<` of a text is never one, as it is written otherwise.
fn tags(page: &str) -> Vec<&str> {
    let tags = page.split('<').skip(1);
    tags.map(|from| from.split_once('>').expect("a tag that ends").0)
        .collect()
}

/// The pages load nothing and run nothing, whatever somebody wrote, and their files have names of the product's
/// own.
#[sqlx::test]
async fn the_pages_load_and_run_nothing(db: PgPool) {
    let desk = Desk::new(&db).await;
    let attack = "</title></style><script>alert(1)</script><img src=\"https://x.example.com/a.png\" \
                  onerror='alert(2)'><a href=\"javascript:alert(3)\">../../etc/passwd</a>";
    let details =
        json!({"name": attack, "job_title": attack, "phone_numbers": [attack], "notes": attack});
    let ada = format!("/api/requesters/{}", desk.ada);
    desk.marco.does("PUT", &ada, details, DONE).await;
    let raw = format!(
        "From: \"<script>\" <{ADA}>\r\nTo: helpdesk@helpdesk.test\r\nMessage-ID: <x@mail.test>\r\n\
         Subject: {attack}\r\n\r\n{attack}\r\n"
    );
    let number = desk.receives(&raw).await.unwrap();
    let note = json!({"body": attack});
    let created = StatusCode::CREATED;
    desk.marco
        .does("POST", &uri(number, "notes"), note, created)
        .await;
    let bos = desk.bos_ticket("bo").await;
    let raw = raw
        .replace("x@mail", "y@mail")
        .replace("\r\nSubject", &format!("\r\n{}Subject", answering("bo")));
    assert_eq!(desk.receives(&raw).await, Some(bos));

    let copy = desk.exported(desk.ada).await;
    assert_eq!(copy.names, [PAGE, DATA, NOTES]);
    assert_eq!(copy.data["requester"]["name"], attack);
    for page in [&copy.page, &copy.notes] {
        assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        for tag in tags(page) {
            let (name, attributes) = tag.split_once(' ').unwrap_or((tag, ""));
            let known = match name.trim_start_matches('/') {
                "!DOCTYPE" => attributes == "html",
                "html" => attributes == "lang=\"en\"" || name.starts_with('/'),
                "meta" => {
                    attributes.starts_with("charset=\"utf-8\"")
                        || attributes.starts_with("http-equiv=\"Content-Security-Policy\"")
                        || attributes.starts_with("name=\"viewport\"")
                }
                "div" => [
                    "",
                    "class=\"message\"",
                    "class=\"warning\"",
                    "class=\"text\" dir=\"auto\"",
                ]
                .contains(&attributes),
                "p" => ["", "class=\"by\""].contains(&attributes),
                "head" | "title" | "style" | "body" | "main" | "h1" | "h2" | "h3" | "bdi"
                | "dl" | "dt" | "dd" | "article" => attributes.is_empty(),
                _ => false,
            };
            assert!(known, "<{tag}>");
        }
        let style = page.split_once("<style>").unwrap().1;
        let style = style.split_once("</style>").unwrap().0;
        assert!(
            !style.contains("url") && !style.contains("@import"),
            "{style}"
        );
        assert!(page.contains("content=\"default-src 'none'; style-src 'unsafe-inline'"));
    }
}

/// A removed passage reads as removed, in the language of the page, and an anonymised ticket as one, with since
/// when.
#[sqlx::test]
async fn what_was_removed_reads_as_removed(db: PgPool) {
    let desk = Desk::new(&db).await;
    let secret = "swordfish";
    let text = format!("It says [removed]. I typed {secret}!\r\n");
    let raw = e_mail(&format!("{NAME} <{ADA}>"), "one", "", &text);
    let number = desk.receives(&raw).await.unwrap();
    let note = json!({"body": "swordfish works"});
    let created = StatusCode::CREATED;
    desk.marco
        .does("POST", &uri(number, "notes"), note, created)
        .await;
    let ticket = desk.marco.get(&format!("/api/tickets/{number}")).await;
    for entry in ticket["timeline"].as_array().unwrap() {
        let (id, text) = match entry["kind"].as_str().unwrap() {
            "note" => ("note_id", "swordfish works"),
            _ => ("message_id", &*text),
        };
        let start = text.find(secret).unwrap();
        let asked = json!({id: entry["id"], "start": start, "passage": secret});
        let (status, answer) = desk
            .marco
            .call("POST", &uri(number, "removed-passages"), Some(asked))
            .await;
        assert!(status.is_success(), "{answer}");
    }
    let old = desk.adas_ticket("old").await;
    desk.closes(old).await;
    let id = ticket_id(&db, old).await;
    let mut tx = db.begin().await.unwrap();
    let at = time::macros::datetime!(2026-03-04 10:00 UTC);
    crate::anonymising::anonymise(&mut tx, at, &[], &[id])
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let uri = format!("{}?language=it", path(desk.ada));
    let copy = Copy::of(&desk.marco.download(&uri).await.2);
    copy.is_without(secret);
    assert!(!copy.notes.contains(secret));
    assert!(
        copy.page
            .contains("It says [removed]. I typed <strong>[rimosso]</strong>!"),
        "{}",
        copy.page
    );
    assert!(copy.notes.contains("<strong>[rimosso]</strong> works"));
    let message = &copy.data["tickets"][0]["conversation"][0];
    assert_eq!(message["body"], "It says [removed]. I typed [removed]!\r\n");
    assert_eq!(message["removed_passages"], json!([27]));

    let gone = &copy.data["tickets"][1];
    assert_eq!(gone["number"], old);
    assert_eq!(gone["anonymised_at"], "2026-03-04T10:00:00Z");
    assert_eq!(gone["conversation"], json!([]));
    copy.is_without("Printer old");
    let told = format!("Ticket #{old}</bdi>");
    assert!(copy.page.contains(&told), "{}", copy.page);
    assert!(copy.page.contains("stato anonimizzato il 4 marzo 2026"));
}

/// Who departed is exported, and who is anonymised is not, nor whoever is of a customer that is being anonymised:
/// the answer says why, and there is no entry. Also when they are anonymised while the file is made.
#[sqlx::test]
async fn an_anonymised_requester_is_not_exported(db: PgPool) {
    let desk = Desk::new(&db).await;
    let refused = async |requester: Uuid| {
        let (status, answer) = desk.marco.call("GET", &path(requester), None).await;
        assert_eq!(status, CONFLICT, "{answer}");
        answer["error"].as_str().unwrap().to_owned()
    };
    desk.departs(desk.ada).await;
    let copy = desk.exported(desk.ada).await;
    assert!(copy.data["requester"]["departed_at"].is_string());

    // Held as the entry is to be written, and anonymised by then.
    let mut holder = db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM requesters WHERE id = $1 FOR UPDATE")
        .bind(desk.ada)
        .execute(&mut *holder)
        .await
        .unwrap();
    let meanwhile = async {
        assert!(testing::some_statement_waits_for_a_lock(&db).await);
        let now = time::OffsetDateTime::now_utc();
        crate::anonymising::anonymise(&mut holder, now, &[desk.ada], &[])
            .await
            .unwrap();
        holder.commit().await.unwrap();
    };
    let (why, ()) = tokio::join!(refused(desk.ada), meanwhile);
    assert_eq!(
        why,
        "The requester is anonymised: nothing that says who they were is kept, so there is nothing to export."
    );
    assert_eq!(refused(desk.ada).await, why);

    sqlx::query(
        "UPDATE customers SET offboarded_at = now(), anonymising_since = now(), anonymising_words = '{}'
         WHERE id = $1",
    )
    .bind(desk.brightfield)
    .execute(&db)
    .await
    .unwrap();
    let why = refused(desk.bo).await;
    assert!(
        why.starts_with("The requester's customer is being anonymised:"),
        "{why}"
    );
    let nobody = desk.marco.call("GET", &path(Uuid::new_v4()), None).await;
    assert_eq!(nobody.0, StatusCode::NOT_FOUND);
    assert_eq!(desk.exports_recorded().await.len(), 1);
}

/// More tickets than a list of the portal has are all there. A file that would be larger than the core makes is
/// refused, never cut, and so is one that takes too long; it waits for its turn with the other exports. None of
/// those leaves an entry.
#[sqlx::test]
async fn an_export_is_within_the_limits_of_the_others(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    let many = "WITH opened AS (
                    INSERT INTO tickets (id, customer_id, requester_id, title, origin)
                    SELECT gen_random_uuid(), $1, $2, 'Printer ' || n, 'mail' FROM generate_series(1, 450) n
                    RETURNING id)
                INSERT INTO messages (id, ticket_id, direction, from_address, body_text)
                SELECT gen_random_uuid(), id, 'inbound', $3, 'It jams.' FROM opened";
    sqlx::query(many)
        .bind(desk.brightfield)
        .bind(desk.ada)
        .bind(ADA)
        .execute(&db)
        .await
        .unwrap();
    let copy = desk.exported(desk.ada).await;
    assert_eq!(copy.at("/tickets/*/conversation/*/body").len(), 450);

    let long = Duration::from_secs(600);
    desk.marco.state.exports = Exports::with(Limits {
        at_once: 1,
        wait: Duration::ZERO,
        made: Duration::from_secs(2),
        stalled: long,
        whole: long,
    });
    let turn = desk.marco.state.exports.turn().await.ok().unwrap();
    let (status, answer) = desk.marco.call("GET", &path(desk.ada), None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer["code"], "too_many_exports");
    drop(turn);

    let mut holder = db.begin().await.unwrap();
    sqlx::query("LOCK TABLE messages IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let (status, answer) = desk.marco.call("GET", &path(desk.ada), None).await;
    holder.rollback().await.unwrap();
    assert_eq!(status, CONFLICT, "{answer}");
    let too_long = "The file took longer to make than the help desk waits for one: try again when it is less \
                    busy, or have whoever runs the help desk make it with the command hd requester export, \
                    which waits longer.";
    assert_eq!(answer, json!({"error": too_long}));

    desk.marco.state.exports = Exports::default();
    sqlx::query("UPDATE messages SET body_text = repeat('x', 40000) WHERE ticket_id IS NOT NULL")
        .execute(&db)
        .await
        .unwrap();
    let (status, answer) = desk.marco.call("GET", &path(desk.ada), None).await;
    let why = "The file would be larger than 32 MB, the most the help desk makes here: whoever runs the help \
               desk can make a larger one with the command hd requester export.";
    assert_eq!((status, answer), (CONFLICT, json!({"error": why})));
    assert_eq!(desk.exports_recorded().await.len(), 1);
    // With the command, which has room for it unless told otherwise.
    let args = ["--output", "-", "--max-megabytes", "32"];
    let (refused, file) = desk.exports_by_command(&args).await;
    assert_eq!(
        refused.unwrap_err().to_string(),
        "the file would be larger than 32 MB, the most this command makes: where there is memory for more, say \
         how much with --max-megabytes"
    );
    assert!(file.is_empty());
    assert_eq!(desk.exports_recorded().await.len(), 1);
    let (done, file) = desk.exports_by_command(&["--output", "-"]).await;
    done.unwrap();
    assert!(file.len() > 32 * 1024 * 1024);
}

/// The entry says who did it, from where and whom it concerns, by identifier, and neither it nor the core's log nor
/// the name of the file says who they are. Without the entry there is no file.
#[sqlx::test]
async fn an_export_is_in_the_record_by_identifier(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.adas_ticket("one").await;
    refuse_entries(&db, true).await;
    let (status, headers, _) = desk.marco.download(&path(desk.ada)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(headers.get(header::CONTENT_DISPOSITION).is_none());
    refuse_entries(&db, false).await;
    assert_eq!(desk.exports_recorded().await, Vec::<Value>::new());

    let logs = Logs::default();
    let capture = logs.capture();
    let (status, headers, _) = desk.marco.download(&path(desk.ada)).await;
    drop(capture);
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/zip");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        headers[header::CONTENT_DISPOSITION],
        format!("attachment; filename=\"personal-data_{}.zip\"", desk.ada)
    );
    let log = logs.text();
    assert!(log.contains("requester.exported"), "{log}");
    assert!(log.contains(&desk.ada.to_string()), "{log}");
    assert!(!log.contains(TELLING), "{log}");

    let marco = desk.marco.get("/api/session").await["id"].clone();
    let [entry] = desk.exports_recorded().await.try_into().unwrap();
    for (name, value) in [
        ("category", json!("security")),
        ("severity", json!("notice")),
        ("by_whom", json!("agent")),
        ("by_agent_id", marco),
        ("address", json!("192.0.2.1")),
        ("concerns", json!("requester")),
        ("concerns_id", json!(desk.ada)),
        ("concerns_name", Value::Null),
        ("before", Value::Null),
        ("after", Value::Null),
    ] {
        assert_eq!(entry[name], value, "{name}");
    }
}

/// It takes the permission to manage personal data, and access to all customers, as they may have written on the
/// tickets of any: an agent with a list of customers gets nothing rather than a part, and does not learn of a
/// requester outside it. It is asked again once the file is made.
#[sqlx::test]
async fn only_those_who_manage_personal_data_of_every_customer_export(db: PgPool) {
    let desk = Desk::new(&db).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let otto = testing::requester(&db, oakmont, "otto@oakmont.test").await;
    let it = [Permission::ManagePersonalData];
    let every_other: Vec<Permission> = Permission::ALL
        .into_iter()
        .filter(|p| *p != Permission::ManagePersonalData)
        .collect();
    let all = CustomerAccess::All;
    let sara = agent_with(&db, "sara@northgate.test", &every_other, &all).await;
    let asks = async |by: &Client, requester| by.call("GET", &path(requester), None).await;
    let forbidden = |why: &str| (StatusCode::FORBIDDEN, json!({"error": why}));
    let no_role = forbidden("Your role does not allow managing personal data.");
    assert_eq!(asks(&sara, desk.ada).await, no_role);
    let brightfield = CustomerAccess::Only(vec![desk.brightfield]);
    let lena = agent_with(&db, "lena@northgate.test", &it, &brightfield).await;
    assert_eq!(
        asks(&lena, desk.ada).await,
        forbidden(
            "Only an agent with access to all customers can export what is kept about a requester."
        )
    );
    let outside = asks(&lena, otto).await;
    assert_eq!(outside.0, StatusCode::NOT_FOUND);
    assert_eq!(outside, asks(&lena, Uuid::new_v4()).await);
    let watchtower = addon(&db, &desk.marco, "watchtower", &["catalog:write"]).await;
    let ada = Client::requester(&db, ADA).await;
    for outsider in [
        &watchtower,
        &ada,
        &Client::anonymous(desk.marco.state.clone()),
    ] {
        let (status, _) = asks(outsider, desk.ada).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    let marta = agent_with(&db, "marta@northgate.test", &it, &all).await;
    let mut holder = db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM requesters WHERE id = $1 FOR UPDATE")
        .bind(desk.ada)
        .execute(&mut *holder)
        .await
        .unwrap();
    let meanwhile = async {
        assert!(testing::some_statement_waits_for_a_lock(&db).await);
        sqlx::query("UPDATE roles SET permissions = '{}' WHERE id = (SELECT role_id FROM agents WHERE id = $1)")
            .bind(marta.agent)
            .execute(&db)
            .await
            .unwrap();
        holder.commit().await.unwrap();
    };
    let (answer, ()) = tokio::join!(asks(&marta, desk.ada), meanwhile);
    assert_eq!(answer, no_role);
    assert_eq!(desk.exports_recorded().await, Vec::<Value>::new());

    let paula = agent_with(&db, "paula@northgate.test", &it, &all).await;
    assert_eq!(paula.download(&path(desk.ada)).await.0, StatusCode::OK);
    assert_eq!(desk.exports_recorded().await.len(), 1);
}

impl Desk {
    /// What `hd requester export` of Ada does, with what it writes to the standard output.
    async fn exports_by_command(&self, args: &[&str]) -> (anyhow::Result<()>, Vec<u8>) {
        let args = [&["hd", "requester", "export", ADA], args].concat();
        let command = crate::tests::parse(&args).unwrap().command;
        let crate::Command::Requester(command) = command else {
            unreachable!("another command");
        };
        let mut out = Vec::new();
        let done = cli::requester(&self.db, command, &mut std::io::empty(), &mut out).await;
        (done, out)
    }
}

/// The command makes the same file as the page, in a new file that it never writes over another, and leaves none
/// when there is nothing to export.
#[sqlx::test]
async fn the_command_makes_the_same_file(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.adas_ticket("one").await;
    let dir: PathBuf = std::env::temp_dir().join(format!("hd-export-{}", Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("ada.zip");
    let output = file.to_str().unwrap();

    let (done, said) = desk.exports_by_command(&["--output", output]).await;
    done.unwrap();
    let said = String::from_utf8(said).unwrap();
    assert!(said.starts_with(&format!("written to {output}")), "{said}");
    let written = std::fs::read(&file).unwrap();
    #[cfg(unix)]
    {
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&file).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
    }
    let without_when = |mut copy: Copy| {
        copy.data.as_object_mut().unwrap().remove("made_at");
        (copy.names, copy.data)
    };
    let of_the_page = desk.exported(desk.ada).await;
    assert_eq!(without_when(Copy::of(&written)), without_when(of_the_page));
    let (done, out) = desk
        .exports_by_command(&["--output", "-", "--language", "it"])
        .await;
    done.unwrap();
    assert!(Copy::of(&out).page.contains("<html lang=\"it\">"));
    let recorded = desk.exports_recorded().await;
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[0]["by_whom"], "command_line");
    assert_eq!(recorded[0]["concerns_id"], json!(desk.ada));

    let (done, _) = desk.exports_by_command(&["--output", output]).await;
    let why = done.unwrap_err().to_string();
    assert!(why.contains("is there already"), "{why}");
    assert_eq!(std::fs::read(&file).unwrap(), written);
    desk.departs(desk.ada).await;
    let number: i64 = sqlx::query_scalar("SELECT number FROM tickets")
        .fetch_one(&db)
        .await
        .unwrap();
    desk.closes(number).await;
    desk.anonymises(desk.ada, NAME).await.unwrap();
    let other = dir.join("other.zip");
    let id = desk.ada.to_string();
    let args = [
        "requester",
        "export",
        &id,
        "--output",
        other.to_str().unwrap(),
    ];
    let why = run(&db, &args).await.unwrap_err().to_string();
    assert!(why.starts_with("the requester is anonymised"), "{why}");
    assert!(!other.exists());
    assert_eq!(desk.exports_recorded().await.len(), 3);
    std::fs::remove_file(&file).unwrap();
    std::fs::remove_dir(&dir).unwrap();
}

/// A terminal is no place for the file, and a language is one of those there are.
#[test]
fn what_the_command_cannot_do_is_said() {
    let parsed = |args: &[&str]| {
        let args = [&["hd", "requester", "export", ADA], args].concat();
        match crate::tests::parse(&args)?.command {
            crate::Command::Requester(command) => Ok::<RequesterCommand, anyhow::Error>(command),
            _ => unreachable!("another command"),
        }
    };
    let to_output = parsed(&["--output", "-"]).unwrap();
    assert!(cli::refuse_a_file_on_a_terminal(&to_output, true).is_err());
    assert!(cli::refuse_a_file_on_a_terminal(&to_output, false).is_ok());
    let to_file = parsed(&["--output", "ada.zip"]).unwrap();
    assert!(cli::refuse_a_file_on_a_terminal(&to_file, true).is_ok());
    for wrong in [
        &["--output", "-", "--language", "fr"][..],
        &["--output", "-", "--max-megabytes", "0"],
        &[],
    ] {
        assert!(parsed(wrong).is_err(), "{wrong:?}");
    }
}

/// The announcements that somebody received before they were merged into the requester are the requester's.
#[sqlx::test]
async fn what_was_theirs_before_a_merge_is_there(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.is_key(desk.bo, BO).await;
    let bos = desk.bos_ticket("bo").await;
    let help_desk = testing::help_desk(&db).await;
    let parent = testing::ticket(&db, help_desk, None, "two@northgate.test").await;
    let on = json!({"parent_number": parent});
    desk.marco.does("PUT", &uri(bos, "parent"), on, DONE).await;
    let told = json!({"body": "The printers are down."});
    let created = StatusCode::CREATED;
    desk.marco
        .does("POST", &uri(parent, "announcements"), told, created)
        .await;
    let note = json!({"body": "Bo is on holiday"});
    desk.marco
        .does("POST", &uri(bos, "notes"), note, created)
        .await;
    let merge = format!("/api/requesters/{}/merge", desk.ada);
    let merged = json!({"requester_id": desk.bo});
    desk.marco.does("POST", &merge, merged, DONE).await;

    let copy = desk.exported(desk.ada).await;
    assert_eq!(copy.at("/announcements/*/address"), [BO]);
    assert_eq!(copy.at("/announcements/*/body"), ["The printers are down."]);
    assert_eq!(copy.at("/tickets/*/title"), ["Printer bo"]);
    assert_eq!(copy.at("/tickets/*/conversation/*/from_address"), [BO]);
    assert!(copy.at("/requester/addresses/*/address").contains(&BO));
    assert_eq!(copy.data["messages_elsewhere"], json!([]));
    assert!(copy.notes.contains("Bo is on holiday"));
    copy.page_says_what_the_data_says();
}

/// Whose a message is goes by who had its address when it was written: once it passed to somebody of another
/// customer, each has what was theirs, and nothing of the other's.
#[sqlx::test]
async fn an_address_that_passed_on_gives_each_what_was_theirs(db: PgPool) {
    let desk = Desk::new(&db).await;
    let adas = desk.adas_ticket("before").await;
    let accepted = StatusCode::ACCEPTED;
    let reply = json!({"body": "Restart it.", "then": "waiting"});
    desk.marco
        .does("POST", &uri(adas, "replies"), reply, accepted)
        .await;
    desk.sends_what_is_due().await;
    let bos = desk.bos_ticket("bo").await;
    let raw = e_mail(
        &format!("{NAME} <{ADA}>"),
        "too",
        &answering("bo"),
        "Mine too.\r\n",
    );
    assert_eq!(desk.receives(&raw).await, Some(bos));
    desk.departs(desk.ada).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let new = json!({"email": ADA, "name": "Later Holder"});
    let created = StatusCode::CREATED;
    let later = desk
        .marco
        .does(
            "POST",
            &format!("/api/customers/{oakmont}/requesters"),
            new,
            created,
        )
        .await;
    let later: Uuid = later["id"].as_str().unwrap().parse().unwrap();

    let raw = e_mail(
        &format!("Later <{ADA}>"),
        "after",
        "",
        "wombat-question\r\n",
    );
    let laters = desk.receives(&raw).await.expect("a ticket");
    let reply = json!({"body": "wombat-answer", "then": "waiting"});
    desk.marco
        .does("POST", &uri(laters, "replies"), reply, accepted)
        .await;
    desk.sends_what_is_due().await;
    // On the ticket of each, a message of when the other had the address.
    for (ticket, body, of) in [(adas, "wombat-copy", laters), (laters, "walrus-copy", adas)] {
        let copied = "INSERT INTO messages (id, ticket_id, direction, from_address, from_name, subject,
                                            body_text, created_at)
                      SELECT gen_random_uuid(), (SELECT id FROM tickets WHERE number = $1), m.direction,
                             m.from_address, m.from_name, m.subject, $2, m.created_at
                      FROM messages m JOIN tickets t ON t.id = m.ticket_id
                      WHERE t.number = $3 AND m.direction = 'inbound' AND m.rfc_message_id IS NOT NULL";
        let copied = sqlx::query(copied).bind(ticket).bind(body).bind(of);
        assert_eq!(copied.execute(&db).await.unwrap().rows_affected(), 1);
    }

    let copy = desk.exported(desk.ada).await;
    assert_eq!(copy.at("/tickets/*/title"), ["Printer before"]);
    assert_eq!(
        copy.at("/tickets/*/conversation/*/body"),
        ["It jams.\r\n", "Restart it."]
    );
    assert_eq!(copy.data["tickets"][0]["conversation"][0]["yours"], true);
    // What she wrote on the ticket of the one who has the address now is hers too.
    let elsewhere = copy.at("/messages_elsewhere/*/body");
    assert_eq!(elsewhere, ["walrus-copy", "Mine too.\r\n"]);
    copy.is_without("wombat");
    copy.is_without("Later");

    let copy = desk.exported(later).await;
    assert_eq!(copy.at("/tickets/*/title"), ["Printer after"]);
    assert_eq!(
        copy.at("/tickets/*/conversation/*/body"),
        ["wombat-question\r\n", "wombat-answer"]
    );
    assert_eq!(copy.at("/messages_elsewhere/*/body"), ["wombat-copy"]);
    for hers in ["walrus", "It jams.", "Restart it.", "Mine too.", NAME] {
        copy.is_without(hers);
    }
}

/// What they wrote from an address they have no more is theirs, and so are the replies sent to it.
#[sqlx::test]
async fn an_address_that_was_removed_keeps_what_was_theirs(db: PgPool) {
    let desk = Desk::new(&db).await;
    let old = "reed.old@brightfield.test";
    let addresses = format!("/api/requesters/{}/addresses", desk.ada);
    let address = json!({"address": old});
    desk.marco.does("POST", &addresses, address, DONE).await;
    let raw = e_mail(&format!("A. Reed <{old}>"), "old", "", "It jams.\r\n");
    let number = desk.receives(&raw).await.unwrap();
    let reply = json!({"body": "Restart it.", "then": "waiting"});
    desk.marco
        .does("POST", &uri(number, "replies"), reply, StatusCode::ACCEPTED)
        .await;
    desk.sends_what_is_due().await;
    let gone = format!("{addresses}/{old}");
    assert_eq!(desk.marco.call("DELETE", &gone, None).await.0, DONE);
    sqlx::query("UPDATE tickets SET title = 'The printer on the first floor'")
        .execute(&db)
        .await
        .unwrap();

    let copy = desk.exported(desk.ada).await;
    assert_eq!(
        copy.at("/tickets/*/conversation/*/body"),
        ["It jams.\r\n", "Restart it."]
    );
    assert_eq!(copy.data["tickets"][0]["conversation"][0]["yours"], true);
    assert_eq!(copy.data["messages_elsewhere"], json!([]));
    // How she sent it is on the page too, under the message.
    let message = copy.page.split_once("class=\"message\"").unwrap().1;
    let message = message.split_once("class=\"text\"").unwrap().0;
    assert!(
        message.contains(&format!("A. Reed &lt;{old}&gt;")),
        "{message}"
    );
    assert!(message.contains("Printer old"), "{message}");
    copy.page_says_what_the_data_says();
}

/// Each column that refers to a requester, by a foreign key or by the name `requester_id`, with where what it says is in the file, or why it is not there. One
/// more is said here before it passes.
const REFERS: &[(&str, &str)] = &[
    ("announcement_recipients.requester_id", "/announcements"),
    (
        "assets.holder_id",
        "not in the file: the asset is their customer's, and their page lists those they hold, as the guide says",
    ),
    ("key_requesters.requester_id", "/requester/key_requester_at"),
    (
        "portal_sign_in_links.requester_id",
        "not in the file: it signs them in, and ends within minutes",
    ),
    (
        "requester_address_periods.requester_id",
        "/requester/addresses",
    ),
    ("requester_addresses.requester_id", "/requester/addresses"),
    (
        "requester_identities.requester_id",
        "/requester/portal_identities",
    ),
    (
        "requester_merges.kept_id",
        "not in the file: an identifier that nobody has any more, while what was of whoever had it is there",
    ),
    (
        "requester_sessions.requester_id",
        "not in the file: it keeps them signed in, and ends; when they last signed in is there",
    ),
    ("tickets.requester_id", "/tickets"),
];

#[sqlx::test]
async fn every_column_that_refers_to_a_requester_is_in_the_file_or_said_not_to_be(db: PgPool) {
    let refer: Vec<String> = sqlx::query_scalar(
        "SELECT table_name || '.' || column_name FROM information_schema.columns
         WHERE table_schema = 'public' AND column_name = 'requester_id'
         UNION
         SELECT refers.conrelid::regclass || '.' || one.attname
         FROM pg_constraint refers
         JOIN pg_attribute one ON one.attrelid = refers.conrelid AND one.attnum = refers.conkey[1]
         WHERE refers.contype = 'f' AND refers.confrelid = 'requesters'::regclass AND refers.conparentid = 0
         ORDER BY 1",
    )
    .fetch_all(&db)
    .await
    .unwrap();
    let said: Vec<&str> = REFERS.iter().map(|(column, _)| *column).collect();
    assert_eq!(refer, said);
    let desk = Desk::new(&db).await;
    let copy = desk.exported(desk.ada).await;
    for (column, place) in REFERS.iter().filter(|(_, said)| said.starts_with('/')) {
        assert!(copy.data.pointer(place).is_some(), "{column}: {place}");
    }
}

/// A ticket that waits for an intervention says for which day, as the portal does.
#[sqlx::test]
async fn an_agreed_date_reads_as_in_the_portal(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk.adas_ticket("one").await;
    let waits = json!({"state": "waiting", "waiting_reason": "agreed_intervention",
                       "agreed_date": "2099-01-15"});
    desk.marco
        .does("PUT", &uri(number, "state"), waits, DONE)
        .await;
    for (language, told) in [
        ("en", "Intervention agreed for Thursday 15 January 2099"),
        ("it", "Intervento concordato per giovedì 15 gennaio 2099"),
    ] {
        let uri = format!("{}?language={language}", path(desk.ada));
        let copy = Copy::of(&desk.marco.download(&uri).await.2);
        assert!(copy.page.contains(told), "{told}: {}", copy.page);
    }
}

/// The specification says that the file is one, not a list of numbers.
#[test]
fn the_specification_says_it_is_a_file() {
    let spec = serde_json::to_value(crate::http::openapi()).unwrap();
    let answer = &spec["paths"]["/api/requesters/{id}/export"]["get"]["responses"]["200"];
    let schema = &answer["content"]["application/zip"]["schema"];
    assert_eq!(*schema, json!({"type": "string", "format": "binary"}));
}
