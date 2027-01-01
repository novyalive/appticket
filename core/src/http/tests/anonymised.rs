//! What anonymised tickets and requesters are from then on (docs/domain-rules.md, "Anonymising"): every answer
//! that can show one says that it is and since when, what refers to one still works, and nothing is added to one
//! or changed in it, by whatever way. How they are anonymised is in anonymising.rs.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::anonymising::{ADA, BO, DONE, Desk, NAME, TELLING, answering, e_mail, uri};
use super::removed_passages::columns_with;
use super::{Client, addon, ticket_id};
use crate::addons::{TICKETS_READ, TICKETS_WRITE};
use crate::anonymising;
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::testing;

const CREATED: StatusCode = StatusCode::CREATED;
const TITLE: &str = "Anonymised ticket";
const REQUESTER: &str = "Anonymised requester";

/// Every schema of the API with the number and the title of a ticket, or with a requester who can have
/// departed, can say since when it is anonymised.
#[test]
fn whatever_shows_a_ticket_or_a_requester_can_say_it_is_anonymised() {
    // Only tickets that are not closed, which none anonymised is.
    let never = ["StatisticsOpenWithDeadline"];
    let api = serde_json::to_value(crate::http::openapi()).unwrap();
    let schemas = api["components"]["schemas"].as_object().unwrap();
    let mut shown = 0;
    for (name, schema) in schemas {
        let has = |property: &str| !schema["properties"][property].is_null();
        let ticket = has("title") && (has("number") || has("ticket_number"));
        let requester = has("departed") || has("departed_at");
        if (ticket || requester) && !never.contains(&name.as_str()) {
            assert!(has("anonymised_at"), "{name}");
            shown += 1;
        }
        if has("requester_departed") {
            assert!(has("requester_anonymised_at"), "{name}");
        }
    }
    assert!(shown >= 10, "{shown}");
}

/// The day something is anonymised on, which every answer gives as the same instant.
fn since(shown: &Value) -> String {
    let at = shown["anonymised_at"].as_str();
    at.unwrap_or_else(|| panic!("{shown}")).to_owned()
}

fn by_number(rows: &Value, number: i64) -> Value {
    let rows = rows.as_array().unwrap();
    let mut found = rows.iter().filter(|row| row["number"] == number);
    let row = found.next();
    row.unwrap_or_else(|| panic!("#{number}: {rows:?}")).clone()
}

/// Anonymises `tickets` alone, all at once.
async fn anonymise(db: &PgPool, tickets: &[i64]) {
    let mut ids = Vec::new();
    for number in tickets {
        ids.push(ticket_id(db, *number).await);
    }
    let mut tx = db.begin().await.unwrap();
    let now = Clock::system().now();
    let done = anonymising::anonymise(&mut tx, now, &[], &ids).await;
    assert!(done.unwrap());
    tx.commit().await.unwrap();
}

/// Ada's closed ticket, which Bo's follows, and Bo's with a message of hers: on every page of the agents, in the
/// portal and for add-ons they say they are anonymised, and what stayed is as it was.
#[sqlx::test]
async fn every_page_says_what_is_anonymised(db: PgPool) {
    let desk = Desk::new(&db).await;
    let marco = &desk.marco;
    let cloud = testing::asset(&db, desk.brightfield, "computer", "PC-1").await;
    desk.is_key(desk.bo, BO).await;
    let own = desk.adas_ticket("one").await;
    let (status, answer) = marco
        .call("PUT", &uri(own, &format!("assets/{cloud}")), None)
        .await;
    assert_eq!(status, DONE, "{answer}");
    let reply = json!({"body": "Restart it.", "then": "waiting"});
    let accepted = StatusCode::ACCEPTED;
    marco
        .does("POST", &uri(own, "replies"), reply, accepted)
        .await;
    let note = json!({"body": "Called."});
    marco.does("POST", &uri(own, "notes"), note, CREATED).await;
    desk.closes(own).await;
    let from_bo = format!("Bo <{BO}>");
    let raw = e_mail(&from_bo, "two", &answering("one"), "And mine?\r\n");
    let follower = desk.receives(&raw).await.expect("a ticket");
    let raw = e_mail(
        &format!("{NAME} <{ADA}>"),
        "three",
        &answering("two"),
        "Mine too.\r\n",
    );
    assert_eq!(desk.receives(&raw).await, Some(follower));
    let before = marco.get(&format!("/api/tickets/{own}")).await;
    let history = marco.get(&uri(own, "history")).await;
    desk.anonymises_ada().await;

    // The ticket itself, which keeps all but its texts.
    let ticket = marco.get(&format!("/api/tickets/{own}")).await;
    let at = since(&ticket);
    assert_eq!(ticket["title"], TITLE);
    for kept in [
        "number",
        "state",
        "priority",
        "topic",
        "customer",
        "assignee",
        "sites",
        "assets",
        "services",
        "created_at",
        "updated_at",
        "turn_since",
        "sla",
        "deadlines",
        "worked_on_by_agent",
    ] {
        assert_eq!(ticket[kept], before[kept], "{kept}");
    }
    assert_eq!(marco.get(&uri(own, "history")).await, history);
    assert_eq!(ticket["requester"]["id"], json!(desk.ada));
    assert_eq!(ticket["requester"]["name"], REQUESTER);
    assert_eq!(ticket["requester"]["email"], "");
    assert_eq!(ticket["requester"]["addresses"], json!([]));
    assert_eq!(since(&ticket["requester"]), at);
    let timeline = ticket["timeline"].as_array().unwrap();
    let written = before["timeline"].as_array().unwrap();
    assert_eq!((timeline.len(), written.len()), (4, 4), "{timeline:?}");
    for (entry, was) in timeline.iter().zip(written) {
        assert_eq!(since(entry), at);
        for kept in [
            "id",
            "kind",
            "created_at",
            "direction",
            "author_name",
            "sent_at",
        ] {
            assert_eq!(entry[kept], was[kept], "{kept}");
        }
        let body = entry.get("body_text").or_else(|| entry.get("body"));
        assert_eq!(body.unwrap(), "[anonymised]");
    }
    assert_eq!(timeline[0]["from_address"], "(anonymised)");
    assert_eq!(timeline[0]["from_name"], Value::Null);
    assert_eq!(timeline[0]["subject"], "Anonymised message");
    assert_eq!(timeline[1]["to_address"], "(anonymised)");

    // What follows it, and what it follows, still lead to each other.
    let followed = by_number(&ticket["followed_by"], follower);
    assert_eq!(
        (&followed["title"], &followed["anonymised_at"]),
        (&json!("Printer two"), &Value::Null)
    );
    let bos = marco.get(&format!("/api/tickets/{follower}")).await;
    assert_eq!(bos["anonymised_at"], Value::Null);
    assert_eq!(bos["follows"]["number"], own);
    assert_eq!(bos["follows"]["title"], TITLE);
    assert_eq!(since(&bos["follows"]), at);
    let entries = bos["timeline"].as_array().unwrap();
    assert_eq!(entries[0]["body_text"], "And mine?\r\n");
    assert_eq!(entries[0]["anonymised_at"], Value::Null);
    assert_eq!(entries[1]["body_text"], "[anonymised]");
    assert_eq!(since(&entries[1]), at);

    // The lists of tickets, also of the requester, of the asset and by the words of the title.
    for filter in [
        "state=closed".to_owned(),
        format!("state=closed&requester={}", desk.ada),
        format!("state=closed&asset={cloud}"),
        "state=closed&q=anonymised".to_owned(),
    ] {
        let listed = marco.get(&format!("/api/tickets?{filter}")).await;
        let row = by_number(&listed, own);
        assert_eq!((&row["title"], &since(&row)), (&json!(TITLE), &at));
        assert_eq!(row["requester_name"], REQUESTER);
        assert_eq!(row["requester_anonymised_at"], json!(at));
        assert_eq!(row["requester_email"], Value::Null);
    }

    // The requester: on their page, among those of their customer and when looked for.
    let page = marco.get(&format!("/api/requesters/{}", desk.ada)).await;
    assert_eq!((&page["name"], &since(&page)), (&json!(REQUESTER), &at));
    assert_eq!(page["addresses"], json!([]));
    assert_eq!(page["phone_numbers"], json!([]));
    assert_eq!(page["notes"], "");
    for gone in ["job_title", "site", "portal_signed_in_at"] {
        assert_eq!(page[gone], Value::Null, "{gone}");
    }
    let customer = marco
        .get(&format!("/api/customers/{}", desk.brightfield))
        .await;
    let of = |rows: &Value| {
        let mut rows = rows.as_array().unwrap().iter();
        rows.find(|row| row["id"] == json!(desk.ada)).cloned()
    };
    let listed = of(&customer["requester_list"]).unwrap();
    assert_eq!((&listed["name"], &since(&listed)), (&json!(REQUESTER), &at));
    assert_eq!(listed["tickets"], 1);
    let found = marco.get("/api/requesters?q=anonymised").await;
    let found = of(&found).unwrap();
    assert_eq!((&found["name"], &since(&found)), (&json!(REQUESTER), &at));
    assert_eq!(found["address"], Value::Null);
    let sought = marco.get(&format!("/api/requesters?q={TELLING}")).await;
    assert_eq!(sought, json!([]));

    // The activity record, which names whom an older entry was about.
    let recorded = marco
        .get("/api/admin/security-record?kind=requester.departed")
        .await;
    let mentioned = of(&recorded["entries"][0]["mentioned"]).unwrap();
    assert_eq!(
        (&mentioned["name"], &since(&mentioned)),
        (&json!(REQUESTER), &at)
    );

    // Bo, a key requester, in the portal.
    let bo = Client::requester(&db, BO).await;
    let listed = bo.get("/api/portal/tickets").await;
    let row = by_number(&listed["tickets"], own);
    assert_eq!((&row["title"], &since(&row)), (&json!(TITLE), &at));
    assert_eq!(
        row["requester"],
        json!({"kind": "colleague", "name": REQUESTER, "anonymised_at": at})
    );
    let open = bo.get(&format!("/api/portal/tickets/{own}")).await;
    assert_eq!((&open["title"], &since(&open)), (&json!(TITLE), &at));
    assert_eq!(open["conversation"], json!([]));
    let open = bo.get(&format!("/api/portal/tickets/{follower}")).await;
    assert_eq!(open["anonymised_at"], Value::Null);
    let conversation = open["conversation"].as_array().unwrap();
    assert_eq!(conversation.len(), 2, "{conversation:?}");
    assert_eq!(conversation[0]["body"], "And mine?\r\n");
    assert_eq!(conversation[1]["body"], "[anonymised]");
    assert_eq!(since(&conversation[1]), at);
    assert_eq!(conversation[1]["yours"], false);

    // An add-on that reads a ticket: its list has those not closed only.
    let watchtower = addon(&db, marco, "watchtower", &[TICKETS_READ]).await;
    let row = watchtower.get(&format!("/api/addon/tickets/{own}")).await;
    assert_eq!((&row["title"], &since(&row)), (&json!(TITLE), &at));
    assert_eq!(since(&row["requester"]), at);
    assert_eq!(row["requester"]["email"], "");
}

/// A parent, its children and what was sent on another of them go on, each anonymised or not.
#[sqlx::test]
async fn parents_and_children_go_on(db: PgPool) {
    let desk = Desk::new(&db).await;
    let marco = &desk.marco;
    let own = testing::help_desk(&db).await;
    let mut parents = Vec::new();
    for (parent, children) in [("one", ["two", "three"]), ("four", ["five", "six"])] {
        let parent = testing::ticket(&db, own, None, parent).await;
        let mut of_it = Vec::new();
        for child in children {
            let child = desk.adas_ticket(child).await;
            let on = json!({"parent_number": parent});
            marco.does("PUT", &uri(child, "parent"), on, DONE).await;
            of_it.push(child);
        }
        // Sent on the first of Ada's, and told on the other.
        let solved = json!({"body": "It is mended."});
        let path = uri(parent, "resolve-children");
        marco.does("POST", &path, solved, StatusCode::OK).await;
        desk.closes(of_it[0]).await;
        desk.closes(parent).await;
        parents.push((parent, of_it));
    }
    let (first, first_children) = &parents[0];
    let (second, second_children) = &parents[1];
    anonymise(&db, &[first_children[0], *second]).await;

    let parent = marco.get(&format!("/api/tickets/{first}")).await;
    assert_eq!(parent["anonymised_at"], Value::Null);
    let child = by_number(&parent["children"], first_children[0]);
    assert_eq!(child["title"], TITLE);
    since(&child);
    let child = by_number(&parent["children"], first_children[1]);
    assert_eq!(child["title"], "Printer three");
    assert_eq!(child["anonymised_at"], Value::Null);
    // The other child says where its solution was sent.
    let other = marco
        .get(&format!("/api/tickets/{}", first_children[1]))
        .await;
    let timeline = other["timeline"].as_array().unwrap();
    let solution = timeline
        .iter()
        .find(|entry| !entry["sent_on_ticket"].is_null());
    let solution = solution.unwrap_or_else(|| panic!("{timeline:?}"));
    assert_eq!(solution["body_text"], "It is mended.");
    assert_eq!(solution["sent_on_ticket"]["title"], TITLE);
    since(&solution["sent_on_ticket"]);

    // The children of an anonymised parent, also for who has no access to its customer.
    let limited = super::agent_with(
        &db,
        "lena@northgate.test",
        &[],
        &CustomerAccess::Only(vec![desk.brightfield]),
    )
    .await;
    for agent in [marco, &limited] {
        let child = agent
            .get(&format!("/api/tickets/{}", second_children[1]))
            .await;
        assert_eq!(child["title"], "Printer six");
        assert_eq!(child["parent"]["title"], TITLE);
        since(&child["parent"]);
    }
    desk.closes(second_children[1]).await;
}

/// The ways to change a ticket by its number, with what asks for it: every one that the API has is here, as
/// [`nothing_is_added_to_an_anonymised_ticket`] checks.
fn ways_to_change(
    ticket: Value,
    other: i64,
    ids: [Uuid; 4],
) -> Vec<(&'static str, &'static str, Value)> {
    let [asset, service, agent, topic] = ids;
    let message = ticket["timeline"][0]["id"].clone();
    let customer = ticket["customer"]["id"].clone();
    let _ = (asset, service);
    vec![
        (
            "DELETE",
            "/api/tickets/{number}/assets/{asset}",
            Value::Null,
        ),
        ("DELETE", "/api/tickets/{number}/parent", Value::Null),
        (
            "DELETE",
            "/api/tickets/{number}/services/{service}",
            Value::Null,
        ),
        (
            "POST",
            "/api/addon/tickets/{number}/notes",
            json!({"body": "Again."}),
        ),
        ("POST", "/api/addon/tickets/{number}/resolve", Value::Null),
        (
            "POST",
            "/api/portal/tickets/{number}/messages",
            json!({"body": "Again."}),
        ),
        (
            "POST",
            "/api/tickets/{number}/announcements",
            json!({"body": "Again."}),
        ),
        (
            "POST",
            "/api/tickets/{number}/notes",
            json!({"body": "Again."}),
        ),
        (
            "POST",
            "/api/tickets/{number}/removed-passages",
            json!({"message_id": message, "start": 1, "passage": "anonymised"}),
        ),
        (
            "POST",
            "/api/tickets/{number}/replies",
            json!({"body": "Again.", "then": "waiting"}),
        ),
        (
            "POST",
            "/api/tickets/{number}/resolve-children",
            json!({"body": "Again."}),
        ),
        ("PUT", "/api/tickets/{number}/assets/{asset}", Value::Null),
        (
            "PUT",
            "/api/tickets/{number}/assignee",
            json!({"agent_id": agent}),
        ),
        (
            "PUT",
            "/api/tickets/{number}/customer",
            json!({"customer_id": customer, "requester": "remove"}),
        ),
        (
            "PUT",
            "/api/tickets/{number}/draft",
            json!({"mode": "note", "body": "Again."}),
        ),
        (
            "PUT",
            "/api/tickets/{number}/parent",
            json!({"parent_number": other}),
        ),
        (
            "PUT",
            "/api/tickets/{number}/priority",
            json!({"priority": "high"}),
        ),
        (
            "PUT",
            "/api/tickets/{number}/services/{service}",
            Value::Null,
        ),
        (
            "PUT",
            "/api/tickets/{number}/state",
            json!({"state": "open"}),
        ),
        (
            "PUT",
            "/api/tickets/{number}/topic",
            json!({"topic_id": topic}),
        ),
    ]
}

/// What the database has, but for who is signed in and when an add-on last called.
async fn kept(desk: &Desk) -> Vec<String> {
    let mut rows = desk.everything().await;
    rows.retain(|row| {
        let of = |table: &str| row.starts_with(&format!("{table}: "));
        !(of("agent_sessions") || of("requester_sessions") || of("addon_runs"))
    });
    rows
}

/// Nothing is written on an anonymised ticket, by an agent, a requester or an add-on: each way is refused and
/// leaves everything as it was.
#[sqlx::test]
async fn nothing_is_added_to_an_anonymised_ticket(db: PgPool) {
    let desk = Desk::new(&db).await;
    let marco = &desk.marco;
    desk.is_key(desk.bo, BO).await;
    let asset = testing::asset(&db, desk.brightfield, "computer", "PC-1").await;
    let linked = testing::asset(&db, desk.brightfield, "computer", "PC-2").await;
    let posted = async |path: &str, body: Value| -> Uuid {
        let made = marco.does("POST", path, body, CREATED).await;
        serde_json::from_value(made["id"].clone()).unwrap()
    };
    let service = posted(
        "/api/services",
        json!({"name": "E-mail", "description": ""}),
    )
    .await;
    let topic = posted(
        "/api/topics",
        json!({"names": {"en": "Printers", "it": "Stampanti"}}),
    )
    .await;
    let other = testing::ticket(&db, testing::help_desk(&db).await, None, "zero").await;
    let scopes = [TICKETS_READ, TICKETS_WRITE, "proposals:write"];
    let assistant = addon(&db, marco, "assistant", &scopes).await;
    let bo = Client::requester(&db, BO).await;
    let own = desk.adas_ticket("one").await;
    let path = uri(own, &format!("assets/{linked}"));
    let (status, answer) = marco.call("PUT", &path, None).await;
    assert_eq!(status, DONE, "{answer}");
    let waiting = testing::inbox_message(&db, "otto@example.com").await;
    let proposed = json!({"ticket_number": own, "rationale": {"en": "Urgent."},
                          "content": {"kind": "reply", "body": "Hello"}});
    let made = assistant
        .does("POST", "/api/addon/proposals", proposed.clone(), CREATED)
        .await;
    let proposal = made["id"].as_str().unwrap().to_owned();
    desk.closes(own).await;
    let attached = json!({"message_id": waiting, "rationale": {"en": "The same."},
                          "content": {"kind": "triage", "action": "attach", "ticket_number": other}});
    assistant
        .does("POST", "/api/addon/proposals", attached, CREATED)
        .await;
    desk.anonymises_ada().await;

    let ticket = marco.get(&format!("/api/tickets/{own}")).await;
    let ways = ways_to_change(ticket, other, [asset, service, marco.agent, topic]);
    let api = serde_json::to_value(crate::http::openapi()).unwrap();
    let mut there: Vec<(String, String)> = Vec::new();
    for (path, methods) in api["paths"].as_object().unwrap() {
        if path.contains("tickets/{number}") {
            for method in methods.as_object().unwrap().keys() {
                if method != "get" && method != "parameters" {
                    there.push((method.to_uppercase(), path.clone()));
                }
            }
        }
    }
    there.sort();
    let known: Vec<(String, String)> = ways
        .iter()
        .map(|(method, path, _)| ((*method).to_owned(), (*path).to_owned()))
        .collect();
    assert_eq!(
        there, known,
        "a way to change a ticket that is not tried here"
    );

    let before = kept(&desk).await;
    let refused = async |by: &Client, method: &str, path: &str, body: Value| {
        let body = (!body.is_null()).then_some(body);
        let (status, answer) = by.call(method, path, body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{method} {path}: {answer}");
        assert_eq!(kept(&desk).await, before, "{method} {path}");
        answer["error"].as_str().unwrap().to_owned()
    };
    for (method, path, body) in ways {
        let by = match path {
            path if path.starts_with("/api/addon") => &assistant,
            path if path.starts_with("/api/portal") => &bo,
            _ => marco,
        };
        let asset = if method == "DELETE" { linked } else { asset };
        let path = path
            .replace("{number}", &own.to_string())
            .replace("{asset}", &asset.to_string())
            .replace("{service}", &service.to_string());
        let why = refused(by, method, &path, body).await;
        // What a closed ticket refuses already says that it is closed.
        if ["notes", "draft", "messages"]
            .iter()
            .any(|end| path.ends_with(end))
        {
            assert!(why.to_lowercase().contains("anonymised"), "{path}: {why}");
        }
    }
    // The ways that name the ticket elsewhere.
    let attach = format!("/api/inbox/{waiting}/attach");
    refused(marco, "POST", &attach, json!({"ticket_number": own})).await;
    refused(&assistant, "POST", "/api/addon/proposals", proposed).await;
    let attached = json!({"message_id": waiting, "rationale": {"en": "The same."},
                          "content": {"kind": "triage", "action": "attach", "ticket_number": own}});
    refused(&assistant, "POST", "/api/addon/proposals", attached).await;
    for what in ["accept", "discard"] {
        let path = format!("/api/proposals/{proposal}/{what}");
        refused(marco, "POST", &path, Value::Null).await;
    }
    let remote = format!("/api/assets/{linked}/remote-sessions");
    let asked = json!({"addon": "meshcentral", "view": "desktop", "ticket_number": own});
    let why = refused(marco, "POST", &remote, asked).await;
    assert!(why.to_lowercase().contains("anonymised"), "{why}");
}

/// The ways to change a requester, as [`ways_to_change`].
fn ways_to_change_a_requester(
    oakmont: Uuid,
    other: Uuid,
) -> Vec<(&'static str, &'static str, Value)> {
    vec![
        (
            "DELETE",
            "/api/requesters/{id}/addresses/{address}",
            Value::Null,
        ),
        ("DELETE", "/api/requesters/{id}/key", Value::Null),
        (
            "POST",
            "/api/requesters/{id}/addresses",
            json!({"address": "eve@brightfield.test"}),
        ),
        (
            "POST",
            "/api/requesters/{id}/anonymise",
            json!({"name": "Eve", "concerns": {
                "tickets": 0, "messages": 0, "notes": 0, "on_tickets_of_others": [],
                "waiting_in_the_inbox": 0, "not_sent": 0, "titles_that_stay": [], "unclear_on": [],
                "unclear_elsewhere": 0,
            }}),
        ),
        ("POST", "/api/requesters/{id}/bring-back", Value::Null),
        ("POST", "/api/requesters/{id}/depart", Value::Null),
        (
            "POST",
            "/api/requesters/{id}/merge",
            json!({"requester_id": other}),
        ),
        (
            "POST",
            "/api/requesters/{id}/move",
            json!({"customer_id": oakmont}),
        ),
        ("PUT", "/api/requesters/{id}", json!({"name": "Eve"})),
        (
            "PUT",
            "/api/requesters/{id}/key",
            json!({"contact_address": ADA}),
        ),
    ]
}

/// An anonymised requester never changes again, nor comes back.
#[sqlx::test]
async fn an_anonymised_requester_never_changes(db: PgPool) {
    let desk = Desk::new(&db).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let own = desk.adas_ticket("one").await;
    desk.closes(own).await;
    desk.anonymises_ada().await;
    let ways = ways_to_change_a_requester(oakmont, desk.bo);
    let api = serde_json::to_value(crate::http::openapi()).unwrap();
    let mut there: Vec<(String, String)> = Vec::new();
    for (path, methods) in api["paths"].as_object().unwrap() {
        if path.starts_with("/api/requesters/{id}") {
            for method in methods.as_object().unwrap().keys() {
                if method != "get" && method != "parameters" {
                    there.push((method.to_uppercase(), path.clone()));
                }
            }
        }
    }
    there.sort();
    let known: Vec<(String, String)> = ways
        .iter()
        .map(|(method, path, _)| ((*method).to_owned(), (*path).to_owned()))
        .collect();
    assert_eq!(
        there, known,
        "a way to change a requester that is not tried here"
    );
    let before = kept(&desk).await;
    for (method, path, body) in ways {
        let path = path
            .replace("{id}", &desk.ada.to_string())
            .replace("{address}", "eve@brightfield.test");
        let body = (!body.is_null()).then_some(body);
        let (status, answer) = desk.marco.call(method, &path, body).await;
        let refused = [StatusCode::CONFLICT, StatusCode::NOT_FOUND].contains(&status);
        // What is so already is no change: they departed, are anonymised and are no key requester.
        assert!(refused || status == DONE, "{method} {path}: {answer}");
        assert_eq!(kept(&desk).await, before, "{method} {path}: {answer}");
        if path.ends_with("bring-back") || method == "PUT" {
            let why = answer["error"].as_str().unwrap().to_lowercase();
            assert!(why.contains("anonymised"), "{method} {path}: {why}");
        }
    }
    let merged = json!({"requester_id": desk.ada});
    let path = format!("/api/requesters/{}/merge", desk.bo);
    let (status, answer) = desk.marco.call("POST", &path, Some(merged)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(kept(&desk).await, before);
}

/// The database refuses it as well, whoever asks: a text on an anonymised ticket, an address for an anonymised
/// requester, or either as it was before.
#[sqlx::test]
async fn the_database_keeps_them_anonymised(db: PgPool) {
    let desk = Desk::new(&db).await;
    let own = desk.adas_ticket("one").await;
    let note = json!({"body": "Called."});
    desk.marco
        .does("POST", &uri(own, "notes"), note, CREATED)
        .await;
    desk.closes(own).await;
    desk.anonymises_ada().await;
    let before = kept(&desk).await;
    let ticket = ticket_id(&db, own).await;
    for (statement, id) in [
        ("UPDATE tickets SET title = 'X' WHERE id = $1", ticket),
        (
            "UPDATE tickets SET anonymised_at = NULL WHERE id = $1",
            ticket,
        ),
        (
            "UPDATE tickets SET anonymised_at = NULL, title = 'X' WHERE id = $1",
            ticket,
        ),
        (
            "UPDATE messages SET body_text = 'X' WHERE ticket_id = $1",
            ticket,
        ),
        (
            "UPDATE messages SET anonymised_at = NULL WHERE ticket_id = $1",
            ticket,
        ),
        (
            "UPDATE messages SET raw = '\\x01' WHERE ticket_id = $1",
            ticket,
        ),
        ("UPDATE notes SET body = 'X' WHERE ticket_id = $1", ticket),
        (
            "INSERT INTO notes (id, ticket_id, author_id, body)
             SELECT gen_random_uuid(), $1, id, 'X' FROM agents LIMIT 1",
            ticket,
        ),
        (
            "INSERT INTO messages (id, ticket_id, direction, from_address, subject, body_text)
             VALUES (gen_random_uuid(), $1, 'inbound', 'x@example.com', 'X', 'X')",
            ticket,
        ),
        (
            "INSERT INTO drafts (ticket_id, agent_id, mode, body) SELECT $1, id, 'note', 'X'
             FROM agents LIMIT 1",
            ticket,
        ),
        ("UPDATE requesters SET name = 'X' WHERE id = $1", desk.ada),
        (
            "UPDATE requesters SET departed_at = NULL WHERE id = $1",
            desk.ada,
        ),
        (
            "UPDATE requesters SET anonymised_at = NULL WHERE id = $1",
            desk.ada,
        ),
        (
            "INSERT INTO requester_addresses (address, requester_id) VALUES ('x@example.com', $1)",
            desk.ada,
        ),
    ] {
        let done = sqlx::query(statement).bind(id).execute(&db).await;
        assert!(done.is_err(), "{statement}");
    }
    assert_eq!(kept(&desk).await, before);
}

/// Removing a passage elsewhere in a conversation passes by what is anonymised.
#[sqlx::test]
async fn a_passage_is_removed_beside_what_is_anonymised(db: PgPool) {
    let desk = Desk::new(&db).await;
    let own = desk.adas_ticket("one").await;
    desk.closes(own).await;
    let raw = e_mail(
        &format!("Bo <{BO}>"),
        "two",
        &answering("one"),
        "The word is anonymised here.\r\n",
    );
    let follower = desk.receives(&raw).await.expect("a ticket");
    desk.anonymises_ada().await;
    let ticket = desk.marco.get(&format!("/api/tickets/{follower}")).await;
    let asked =
        json!({"message_id": ticket["timeline"][0]["id"], "start": 12, "passage": "anonymised"});
    let path = uri(follower, "removed-passages");
    let answer = desk.marco.does("POST", &path, asked, StatusCode::OK).await;
    assert_eq!(answer, json!({"still_in": []}));
    let ticket = desk.marco.get(&format!("/api/tickets/{follower}")).await;
    assert_eq!(
        ticket["timeline"][0]["body_text"],
        "The word is [removed] here.\r\n"
    );
}

/// An agent limited to some customers, and a key requester, go on seeing the messages they saw, without their
/// texts, and no others.
#[sqlx::test]
async fn whoever_saw_a_message_still_sees_that_there_was_one(db: PgPool) {
    let desk = Desk::new(&db).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let own = testing::help_desk(&db).await;
    let parent = testing::ticket(&db, own, None, "zero").await;
    let bos = desk.bos_ticket("one").await;
    let on = json!({"parent_number": parent});
    desk.marco.does("PUT", &uri(bos, "parent"), on, DONE).await;
    // On the parent, which limited agents see only the messages of their customers on.
    testing::message_from(&db, parent, ADA).await;
    let agent = async |email: &str, customer: Uuid| {
        let access = CustomerAccess::Only(vec![customer, own]);
        super::agent_with(&db, email, &[], &access).await
    };
    let (lena, omar) = (
        agent("lena@northgate.test", desk.brightfield).await,
        agent("omar@northgate.test", oakmont).await,
    );
    let seen = async |agent: &Client| {
        let ticket = agent.get(&format!("/api/tickets/{parent}")).await;
        let entries = ticket["timeline"].as_array().unwrap().clone();
        let mut ids: Vec<String> = entries
            .iter()
            .map(|entry| entry["id"].to_string())
            .collect();
        ids.sort();
        ids
    };
    let before = (seen(&lena).await, seen(&omar).await);
    assert_ne!(before.0, before.1);
    desk.anonymises_ada().await;
    assert_eq!((seen(&lena).await, seen(&omar).await), before);
    assert_eq!(columns_with(&db, TELLING).await, []);
}
