//! The work on tickets in the activity record (docs/domain-rules.md, "Security record"): off until an
//! Administrator turns it on; then an entry for each act, by whichever way it is done, that agrees with the
//! history of the ticket. What the syslog server gets of it is in `syslog_server`.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::portal_messages::{e_mail, e_mail_by};
use super::security_record::{all_entries, refuse_entries};
use super::ticket_history::{history, opened};
use super::{ADA, Client, Logs, addon, agent_with, before_the_upgrade};
use crate::addons::{PROPOSALS_WRITE, TICKETS_WRITE};
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::roles::Permission;
use crate::security_record::retention::remove_past;
use crate::testing;

const DONE: StatusCode = StatusCode::NO_CONTENT;
const RECORDING: &str = "/api/ticket-work-recording";

/// `admin` has the work on tickets recorded from now on.
pub(super) async fn turn_on(admin: &Client) {
    let on = json!({"on": true, "acknowledged": true});
    admin.does("PUT", RECORDING, on, DONE).await;
}

async fn turn_off(admin: &Client) {
    admin
        .does("PUT", RECORDING, json!({"on": false}), DONE)
        .await;
}

/// The entries of the work on tickets as `admin` reads them, the oldest first.
async fn work(admin: &Client) -> Vec<Value> {
    let mut entries = all_entries(admin).await;
    entries.retain(|entry| entry["category"] == "tickets");
    entries
}

/// Those of ticket `number`, each as its kind, who did it and the values before and after.
async fn on(admin: &Client, number: i64) -> Vec<(String, String, Value, Value)> {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    let ticket = number.to_string();
    work(admin)
        .await
        .into_iter()
        .filter(|entry| entry["concerns_name"] == ticket)
        .map(|entry| {
            let who = match &entry["by_name"] {
                Value::Null => text(&entry["by_whom"]),
                name => text(name),
            };
            let values = (entry["before"].clone(), entry["after"].clone());
            (text(&entry["kind"]), who, values.0, values.1)
        })
        .collect()
}

fn entry(kind: &str, who: &str, before: Value, after: Value) -> (String, String, Value, Value) {
    (format!("ticket.{kind}"), who.to_owned(), before, after)
}

/// Fails unless the changes in the history of ticket `number` are those that its entries tell, each at the
/// same instant and by the same maker.
async fn agrees(admin: &Client, number: i64) {
    let ticket = number.to_string();
    let mut told: Vec<Value> = work(admin)
        .await
        .into_iter()
        .filter(|entry| entry["concerns_name"] == ticket)
        .filter(|entry| {
            let kind = entry["kind"].as_str().unwrap();
            // Which the history does not hold.
            !["opened", "topic_changed", "reply_sent", "note_added"]
                .iter()
                .any(|other| kind == format!("ticket.{other}"))
        })
        .map(|entry| {
            let who = json!([entry["by_whom"], entry["by_agent_id"], entry["by_name"]]);
            json!([
                entry["at"],
                entry["kind"],
                who,
                entry["before"],
                entry["after"]
            ])
        })
        .collect();
    let mut held: Vec<Value> = history(admin, number)
        .await
        .into_iter()
        .map(|item| {
            let (change, maker) = (&item["change"], &item["made_by"]);
            let who = match maker["kind"].as_str().unwrap() {
                "agent" => json!(["agent", maker["agent"]["id"], maker["agent"]["name"]]),
                "message" => json!(["message", null, null]),
                "addon" => json!(["addon", null, maker["addon"]]),
                "nobody" => json!(["command_line", null, null]),
                other => panic!("{other}"),
            };
            let waits = |of: &Value, reason: &str| {
                let mut waits = json!({"waiting_reason": of[reason]});
                if !of["agreed_date"].is_null() {
                    waits["agreed_date"] = of["agreed_date"].clone();
                }
                waits
            };
            let kind = change["kind"].as_str().unwrap();
            let (before, after) = match kind {
                "state" => {
                    let mut after = json!({});
                    if !change["waiting_reason"].is_null() {
                        after = waits(change, "waiting_reason");
                    }
                    after["state"] = change["new"].clone();
                    (json!({"state": change["old"]}), after)
                }
                "waiting_reason" => (
                    waits(&change["old"], "reason"),
                    waits(&change["new"], "reason"),
                ),
                "priority" => (
                    json!({"priority": change["old"]}),
                    json!({"priority": change["new"]}),
                ),
                "customer" => (
                    json!({"customer_id": change["old"]["id"]}),
                    json!({"customer_id": change["new"]["id"]}),
                ),
                "assignee" => {
                    let whom =
                        |of: &Value| json!({"assignee_id": of["id"], "assignee_name": of["name"]});
                    let mut after = whom(&change["new"]);
                    if !change["because"].is_null() {
                        after["because"] = change["because"].clone();
                    }
                    (whom(&change["old"]), after)
                }
                other => panic!("{other}"),
            };
            json!([
                item["at"],
                format!("ticket.{kind}_changed"),
                who,
                before,
                after
            ])
        })
        .collect();
    let in_order = |changes: &mut Vec<Value>| changes.sort_by_key(|change| change.to_string());
    in_order(&mut told);
    in_order(&mut held);
    assert_eq!(told, held, "ticket {number}");
}

/// Off in a new installation and after the upgrade, which every agent reads, whatever their role and
/// their customer access; and nothing done on a ticket is in the record then.
#[sqlx::test]
async fn it_is_off_at_first_and_work_leaves_nothing(db: PgPool) {
    let admin = Client::new(&db).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    testing::requester(&db, brightfield, ADA).await;
    let off = json!({"on": false, "since": null});
    assert_eq!(admin.get(RECORDING).await, off);
    let number = e_mail(&db, ADA, "Ada Fenwright", "Printer jams", None).await;
    admin.moves(number, "waiting").await;
    Client::requester(&db, ADA)
        .await
        .writes_in_the_portal(number)
        .await;
    let uri = format!("/api/tickets/{number}/priority");
    admin
        .does("PUT", &uri, json!({"priority": "high"}), DONE)
        .await;
    admin.moves(number, "closed").await;
    assert_eq!(work(&admin).await, Vec::<Value>::new());
    assert_eq!(history(&admin, number).await.len(), 5);
}

#[sqlx::test(migrations = false)]
async fn it_is_off_after_the_upgrade(db: PgPool) {
    let migrator = before_the_upgrade(&db, "ticket work in the record").await;
    let admin = Client::new(&db).await;
    migrator.run(&db).await.unwrap();
    assert_eq!(
        admin.get(RECORDING).await,
        json!({"on": false, "since": null})
    );
}

/// Only the Administrator role turns it on and off, and on only with the acknowledgement; each time is an
/// entry of security. Asking for what it is already changes nothing. Every agent reads that it is on and
/// since when.
#[sqlx::test]
async fn an_administrator_turns_it_on_knowingly_and_each_time_is_recorded(db: PgPool) {
    let mut admin = Client::new(&db).await;
    admin.state.clock = Clock::test();
    let brightfield = testing::customer(&db, "Brightfield").await;
    let only = CustomerAccess::Only(vec![brightfield]);
    let lena = agent_with(&db, "lena@northgate.test", &[], &only).await;
    let every = [
        Permission::ManageRoles,
        Permission::ManageAgents,
        Permission::ViewSecurityRecord,
    ];
    let ines = agent_with(&db, "ines@northgate.test", &every, &CustomerAccess::All).await;
    let ask = json!({"on": true, "acknowledged": true});
    for agent in [&lena, &ines] {
        let forbidden = StatusCode::FORBIDDEN;
        agent.does("PUT", RECORDING, ask.clone(), forbidden).await;
        agent
            .does("PUT", RECORDING, json!({"on": false}), forbidden)
            .await;
    }
    for unknowing in [
        json!({"on": true}),
        json!({"on": true, "acknowledged": false}),
    ] {
        let answer = admin
            .does("PUT", RECORDING, unknowing, StatusCode::CONFLICT)
            .await;
        let why = answer.to_string();
        assert!(why.contains("acknowledged"), "{why}");
        assert!(why.contains("rules on monitoring at work"), "{why}");
    }
    assert_eq!(admin.get(RECORDING).await["on"], false);

    turn_on(&admin).await;
    let since = json!({"on": true, "since": "2026-03-02T09:00:00Z"});
    admin.state.clock.advance(Duration::from_secs(3600));
    turn_on(&admin).await;
    for agent in [&admin, &lena, &ines] {
        assert_eq!(agent.get(RECORDING).await, since);
    }
    turn_off(&admin).await;
    turn_off(&admin).await;
    assert_eq!(
        lena.get(RECORDING).await,
        json!({"on": false, "since": null})
    );

    let entries = all_entries(&admin).await;
    let switches: Vec<Value> = entries
        .iter()
        .filter(|entry| entry["concerns"] == "ticket_work_recording")
        .map(|e| {
            json!([
                e["kind"],
                e["category"],
                e["severity"],
                e["at"],
                e["by_name"],
                e["before"],
                e["after"]
            ])
        })
        .collect();
    let (on, off) = (json!({"on": true}), json!({"on": false}));
    assert_eq!(
        switches,
        [
            json!([
                "ticket_work_recording.turned_on",
                "security",
                "warning",
                "2026-03-02T09:00:00Z",
                "marco",
                off,
                on
            ]),
            json!([
                "ticket_work_recording.turned_off",
                "security",
                "warning",
                "2026-03-02T10:00:00Z",
                "marco",
                on,
                off
            ]),
        ]
    );
}

/// Each act of an agent on a ticket has its entry, with who did it, when, on which ticket and what changed;
/// what changes nothing has none, and an entry that cannot be written undoes the act.
#[sqlx::test]
async fn each_act_of_an_agent_has_its_entry(db: PgPool) {
    let admin = Client::new(&db).await;
    let marco = admin.agent;
    let brightfield = testing::customer(&db, "Brightfield").await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    testing::requester(&db, brightfield, ADA).await;
    let names = |name: &str| json!({"names": {"en": name, "it": name}});
    let account = admin
        .does("POST", "/api/topics", names("Account"), StatusCode::CREATED)
        .await["id"]
        .clone();
    let mut unlock = names("Unlock");
    unlock["parent_id"] = account.clone();
    let unlock = admin
        .does("POST", "/api/topics", unlock, StatusCode::CREATED)
        .await["id"]
        .clone();
    turn_on(&admin).await;

    let new = json!({"customer_id": brightfield, "title": "Locked out", "requester_email": ADA,
                     "priority": "high", "topic_id": account, "note": "She called."});
    let number = opened(&admin, "/api/tickets", new).await;
    let ticket = |what: &str| format!("/api/tickets/{number}/{what}");
    let put = async |what: &str, body: Value| {
        admin.does("PUT", &ticket(what), body, DONE).await;
    };
    // Each twice: the second changes nothing.
    let agreed = json!({"state": "waiting", "waiting_reason": "agreed_intervention",
                        "agreed_date": "2099-05-04"});
    for (what, body) in [
        ("priority", json!({"priority": "urgent"})),
        ("topic", json!({"topic_id": unlock})),
        ("topic", json!({"topic_id": null})),
        ("assignee", json!({"agent_id": marco})),
        (
            "state",
            json!({"state": "waiting", "waiting_reason": "third_party"}),
        ),
        ("state", agreed),
        ("assignee", json!({"agent_id": null})),
    ] {
        put(what, body.clone()).await;
        put(what, body).await;
    }
    let reply = json!({"body": "You can sign in again.", "then": "resolved"});
    admin
        .does("POST", &ticket("replies"), reply, StatusCode::ACCEPTED)
        .await;
    put("state", json!({"state": "open"})).await;
    let moves = json!({"customer_id": oakmont, "requester": "remove"});
    admin
        .does("PUT", &ticket("customer"), moves, StatusCode::OK)
        .await;

    let topic = |id: &Value, path: Value| json!({"topic_id": id, "topic_path": path});
    let nobody = json!({"assignee_id": null, "assignee_name": null});
    let him = json!({"assignee_id": marco, "assignee_name": "marco"});
    let agreed = json!({"waiting_reason": "agreed_intervention", "agreed_date": "2099-05-04"});
    let state = |state: &str| json!({"state": state});
    let expected = vec![
        entry(
            "opened",
            "marco",
            Value::Null,
            json!({"origin": "agent", "customer_id": brightfield, "priority": "high",
                   "topic_id": account, "topic_path": "Account"}),
        ),
        entry("note_added", "marco", Value::Null, Value::Null),
        entry(
            "priority_changed",
            "marco",
            json!({"priority": "high"}),
            json!({"priority": "urgent"}),
        ),
        entry(
            "topic_changed",
            "marco",
            topic(&account, json!("Account")),
            topic(&unlock, json!("Account › Unlock")),
        ),
        entry(
            "topic_changed",
            "marco",
            topic(&unlock, json!("Account › Unlock")),
            topic(&Value::Null, Value::Null),
        ),
        entry("assignee_changed", "marco", nobody.clone(), him.clone()),
        entry(
            "state_changed",
            "marco",
            state("open"),
            json!({"state": "waiting", "waiting_reason": "third_party"}),
        ),
        entry(
            "waiting_reason_changed",
            "marco",
            json!({"waiting_reason": "third_party"}),
            agreed,
        ),
        entry("assignee_changed", "marco", him, nobody),
        entry("reply_sent", "marco", Value::Null, Value::Null),
        entry(
            "state_changed",
            "marco",
            state("waiting"),
            state("resolved"),
        ),
        entry("state_changed", "marco", state("resolved"), state("open")),
        entry(
            "customer_changed",
            "marco",
            json!({"customer_id": brightfield}),
            json!({"customer_id": oakmont}),
        ),
    ];
    // Those of one act have one instant, and the order they were written in.
    assert_eq!(on(&admin, number).await, expected);
    agrees(&admin, number).await;

    // Where an agent works from is in none, and the customers have the name they have now.
    let entries = work(&admin).await;
    assert!(entries.iter().all(|entry| entry["address"].is_null()));
    assert!(
        entries
            .iter()
            .all(|entry| entry["by_agent_id"] == json!(marco))
    );
    assert!(
        entries
            .iter()
            .all(|entry| entry["severity"] == "informational")
    );
    let moved = entries.last().unwrap();
    let named: Vec<&Value> = (0..2).map(|n| &moved["customers"][n]["name"]).collect();
    assert_eq!(named, ["Brightfield", "Oakmont"]);

    // As every change with an entry: without it, it does not happen.
    refuse_entries(&db, true).await;
    let high = json!({"priority": "high"});
    let failed = StatusCode::INTERNAL_SERVER_ERROR;
    admin.does("PUT", &ticket("priority"), high, failed).await;
    refuse_entries(&db, false).await;
    let ticket = admin.get(&format!("/api/tickets/{number}")).await;
    assert_eq!(ticket["priority"], "urgent");
    agrees(&admin, number).await;
}

/// What an add-on, a requester in the portal, an e-mail or an agent who sorts one from the inbox does has
/// its entry as well: whose the message was is not said.
#[sqlx::test]
async fn each_act_of_an_add_on_the_portal_and_an_e_mail_has_its_entry(db: PgPool) {
    let admin = Client::new(&db).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    testing::requester(&db, brightfield, ADA).await;
    let ada = Client::requester(&db, ADA).await;
    let hardware = json!({"names": {"en": "Hardware", "it": "Hardware"}});
    let topic = admin
        .does("POST", "/api/topics", hardware, StatusCode::CREATED)
        .await["id"]
        .clone();
    let visible = json!({"seen_by_requesters": true});
    let uri = format!("/api/topics/{}/seen-by-requesters", topic.as_str().unwrap());
    admin.does("PUT", &uri, visible, DONE).await;
    let watchtower = addon(&db, &admin, "watchtower", &[TICKETS_WRITE]).await;
    let assistant = addon(&db, &admin, "assistant", &[PROPOSALS_WRITE]).await;
    turn_on(&admin).await;
    let opened_from = |origin: &str, by: &str| {
        let after = json!({"origin": origin, "customer_id": brightfield, "priority": "normal"});
        entry("opened", by, Value::Null, after)
    };
    let state = |old: &str, new: &str, by: &str| {
        let mut after = json!({"state": new});
        if new == "waiting" {
            after["waiting_reason"] = json!("customer");
        }
        entry("state_changed", by, json!({"state": old}), after)
    };

    // An e-mail opens one, and answers it once it waits; so does the portal.
    let mailed = e_mail(&db, ADA, "Ada Fenwright", "Printer jams", None).await;
    let first: String = sqlx::query_scalar("SELECT rfc_message_id FROM messages")
        .fetch_one(&db)
        .await
        .unwrap();
    let first = format!("<{first}>");
    admin.moves(mailed, "waiting").await;
    e_mail(&db, ADA, "Ada Fenwright", "Re: Printer jams", Some(&first)).await;
    admin.moves(mailed, "waiting").await;
    ada.writes_in_the_portal(mailed).await;
    // On a ticket that is open nothing changes.
    ada.writes_in_the_portal(mailed).await;
    assert_eq!(
        on(&admin, mailed).await,
        [
            opened_from("mail", "message"),
            state("open", "waiting", "marco"),
            state("waiting", "open", "message"),
            state("open", "waiting", "marco"),
            state("waiting", "open", "message"),
        ]
    );
    let new = json!({"title": "Screen dark", "message": "It is dark.", "topic_id": topic});
    let in_portal = opened(&ada, "/api/portal/tickets", new).await;
    let mut from_portal = opened_from("portal", "message");
    from_portal.3["topic_id"] = topic.clone();
    from_portal.3["topic_path"] = json!("Hardware");
    assert_eq!(on(&admin, in_portal).await, [from_portal]);

    // The add-on by the name it is registered with, whatever agents read for it.
    let body = json!({"customer_id": brightfield, "title": "Disk full", "description": "97 %"});
    let disk = opened(&watchtower, "/api/addon/tickets", body).await;
    let uri = format!("/api/addon/tickets/{disk}/resolve");
    watchtower.does("POST", &uri, json!({}), DONE).await;
    assert_eq!(
        on(&admin, disk).await,
        [
            opened_from("addon", "watchtower"),
            entry("note_added", "watchtower", Value::Null, Value::Null),
            state("open", "resolved", "watchtower"),
        ]
    );

    let message = testing::inbox_message(&db, "helper@elsewhere.test").await;
    let to = json!({"ticket_number": disk});
    let uri = format!("/api/inbox/{message}/attach");
    admin.does("POST", &uri, to, DONE).await;
    assert_eq!(
        on(&admin, disk).await[3..],
        [state("resolved", "open", "marco")]
    );

    // An agent who sorts a message, by hand or by accepting a proposal, is who opens the ticket.
    let message = testing::inbox_message(&db, "guest@elsewhere.test").await;
    let to = json!({"customer_id": brightfield});
    let by_hand = opened(&admin, &format!("/api/inbox/{message}/ticket"), to).await;
    assert_eq!(on(&admin, by_hand).await, [opened_from("mail", "marco")]);
    let accepts = async |proposal: Value| {
        let made = StatusCode::CREATED;
        let made = assistant.does("POST", "/api/addon/proposals", proposal, made);
        let uri = format!(
            "/api/proposals/{}/accept",
            made.await["id"].as_str().unwrap()
        );
        admin.does("POST", &uri, json!({}), StatusCode::OK).await
    };
    let message = testing::inbox_message(&db, "visitor@elsewhere.test").await;
    let accepted = accepts(json!({
        "message_id": message,
        "content": {"kind": "triage", "action": "open_ticket", "customer_id": brightfield},
        "rationale": "It is from Brightfield.",
    }));
    let proposed = accepted.await["ticket_number"].as_i64().unwrap();
    accepts(json!({
        "ticket_number": proposed,
        "content": {"kind": "topic", "topic_id": topic},
        "rationale": "It says printer.",
    }))
    .await;
    let given = entry(
        "topic_changed",
        "marco",
        json!({"topic_id": null, "topic_path": null}),
        json!({"topic_id": topic, "topic_path": "Hardware"}),
    );
    assert_eq!(
        on(&admin, proposed).await,
        [opened_from("mail", "marco"), given]
    );
    for number in [mailed, in_portal, disk, by_hand, proposed] {
        agrees(&admin, number).await;
    }
}

/// A reply has one entry on each ticket that keeps it, however many it goes to: the key requesters of a
/// ticket without a requester, and the children of a parent, one of which keeps two messages of the reply,
/// its own to a key requester and that to its requester, who is written to on another.
#[sqlx::test]
async fn a_reply_to_several_people_has_one_entry_on_each_ticket(db: PgPool) {
    let admin = Client::new(&db).await;
    let own = testing::help_desk(&db).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    let ada = testing::requester(&db, brightfield, ADA).await;
    let both = ["kim@brightfield.test", "sara@brightfield.test"];
    for key in both {
        let key = testing::requester(&db, brightfield, key).await;
        crate::key_requesters::mark(&db, testing::cli(), key, None)
            .await
            .unwrap();
    }
    let parent = testing::ticket(&db, own, None, "<outage@northgate.test>").await;
    let nobodys = testing::ticket(&db, brightfield, None, "<1@brightfield.test>").await;
    let quiet = testing::ticket(&db, brightfield, Some(ada), "<2@brightfield.test>").await;
    let written_on = testing::ticket(&db, brightfield, Some(ada), "<3@brightfield.test>").await;
    testing::message_from(&db, written_on, ADA).await;
    turn_on(&admin).await;
    let outbound = async |number: i64| -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM messages m JOIN tickets t ON t.id = m.ticket_id
             WHERE t.number = $1 AND m.direction = 'outbound'",
        )
        .bind(number)
        .fetch_one(&db)
        .await
        .unwrap()
    };
    let kinds = async |number: i64| -> Vec<String> {
        on(&admin, number).await.into_iter().map(|e| e.0).collect()
    };

    let uri = format!("/api/tickets/{nobodys}/replies");
    let body = json!({"body": "We are looking into it."});
    admin.does("POST", &uri, body, StatusCode::ACCEPTED).await;
    assert_eq!(outbound(nobodys).await, 2);
    // The reply leaves the ticket waiting.
    assert_eq!(
        kinds(nobodys).await,
        ["ticket.reply_sent", "ticket.state_changed"]
    );

    for child in [quiet, written_on] {
        testing::attach(&db, child, parent).await.unwrap();
    }
    let uri = format!("/api/tickets/{parent}/resolve-children");
    let body = json!({"body": "It is mended."});
    admin.does("POST", &uri, body, StatusCode::OK).await;
    // To the two key requesters, and the one to Ada, who got it on the other.
    assert_eq!(outbound(quiet).await, 3);
    assert_eq!(outbound(written_on).await, 1);
    for number in [quiet, written_on] {
        assert_eq!(
            kinds(number).await,
            ["ticket.reply_sent", "ticket.state_changed"]
        );
        agrees(&admin, number).await;
    }
}

/// A change that reaches many tickets leaves on each what its history says: the children of a parent that
/// are resolved with one reply, all the tickets of a requester who moves, those that lose their assignee
/// with it, and those of an agent who is deactivated, also from the command line.
#[sqlx::test]
async fn a_change_of_many_tickets_has_an_entry_for_each(db: PgPool) {
    let admin = Client::new(&db).await;
    let own = testing::help_desk(&db).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let ada = testing::requester(&db, brightfield, ADA).await;
    let parent = testing::ticket(&db, own, None, "<outage@northgate.test>").await;
    let hers = testing::ticket(&db, brightfield, Some(ada), "<1@brightfield.test>").await;
    let also_hers = testing::ticket(&db, brightfield, Some(ada), "<2@brightfield.test>").await;
    let nobodys = testing::ticket(&db, oakmont, None, "<3@oakmont.test>").await;
    for number in [hers, also_hers] {
        testing::message_from(&db, number, ADA).await;
    }
    for child in [hers, also_hers, nobodys] {
        testing::attach(&db, child, parent).await.unwrap();
    }
    turn_on(&admin).await;
    let uri = format!("/api/tickets/{parent}/resolve-children");
    let body = json!({"body": "It is mended."});
    admin.does("POST", &uri, body, StatusCode::OK).await;
    let kinds = async |number: i64| {
        let mut kinds: Vec<String> = on(&admin, number).await.into_iter().map(|e| e.0).collect();
        kinds.sort();
        kinds
    };
    // One message went to her, which both tickets have; nobody is written to on the third, which keeps
    // the solution as a note.
    for number in [hers, also_hers] {
        assert_eq!(
            kinds(number).await,
            ["ticket.reply_sent", "ticket.state_changed"]
        );
    }
    assert_eq!(
        kinds(nobodys).await,
        ["ticket.note_added", "ticket.state_changed"]
    );
    assert_eq!(kinds(parent).await, Vec::<String>::new());

    let only = CustomerAccess::Only(vec![brightfield]);
    let lena = agent_with(
        &db,
        "lena@northgate.test",
        &[Permission::WorkTickets],
        &only,
    )
    .await;
    let assign = async |number: i64, agent: Uuid| {
        let uri = format!("/api/tickets/{number}/assignee");
        admin
            .does("PUT", &uri, json!({"agent_id": agent}), DONE)
            .await;
    };
    assign(hers, lena.agent).await;
    assign(also_hers, admin.agent).await;
    let uri = format!("/api/requesters/{ada}/move");
    let to = json!({"customer_id": oakmont});
    admin.does("POST", &uri, to, StatusCode::OK).await;
    let because = |entries: Vec<(String, String, Value, Value)>| -> Vec<(String, Value)> {
        let why = |entry: &(String, String, Value, Value)| entry.3["because"].clone();
        let lost = entries.iter().filter(|entry| !why(entry).is_null());
        lost.map(|entry| (entry.1.clone(), why(entry))).collect()
    };
    let moved = vec![("marco".to_owned(), json!("ticket_moved"))];
    assert_eq!(because(on(&admin, hers).await), moved);
    assert_eq!(because(on(&admin, also_hers).await), []);

    // The one he had already is named by the history alone, as is who did it.
    let bo = testing::agent(&db, "bo@northgate.test").await;
    let cy = testing::agent(&db, "cy@northgate.test").await;
    assign(hers, bo).await;
    assign(also_hers, cy).await;
    let uri = format!("/api/admin/agents/{bo}/deactivate");
    admin.does("POST", &uri, json!({}), StatusCode::OK).await;
    testing::deactivate(&db, cy).await.unwrap();
    let gone = |by: &str| (by.to_owned(), json!("agent_deactivated"));
    assert_eq!(because(on(&admin, hers).await)[1..], [gone("marco")]);
    assert_eq!(because(on(&admin, also_hers).await), [gone("command_line")]);

    // An agent whose customer access no longer has the customer of what is assigned to them.
    let dora = agent_with(&db, "dora@northgate.test", &[], &CustomerAccess::All).await;
    assign(hers, dora.agent).await;
    let uri = format!("/api/admin/agents/{}/customer-access", dora.agent);
    let narrower = json!({"kind": "list", "customer_ids": [brightfield]});
    let narrowed = admin.call("PUT", &uri, Some(narrower)).await;
    assert!(narrowed.0.is_success(), "{}", narrowed.1);
    let lost = because(on(&admin, hers).await);
    let narrowed = ("marco".to_owned(), json!("customer_access_changed"));
    assert_eq!(lost.last(), Some(&narrowed));
    for number in [parent, hers, also_hers, nobodys] {
        agrees(&admin, number).await;
    }
}

/// Turned off, the entries there are stay and no other is made; they end with the retention time of those
/// that are not of security, while the entries of the switch, of security, stay.
#[sqlx::test]
async fn turned_off_the_entries_there_are_stay_until_their_time_ends(db: PgPool) {
    let mut admin = Client::new(&db).await;
    let clock = Clock::test();
    // Long enough ago for the database, which goes by its own clock.
    clock.set_back(Duration::from_secs(10 * 365 * 24 * 3600));
    admin.state.clock = clock.clone();
    let brightfield = testing::customer(&db, "Brightfield").await;
    testing::requester(&db, brightfield, ADA).await;
    turn_on(&admin).await;
    let number = e_mail_by(&clock, &db, ADA, "Ada Fenwright", "Printer jams", None).await;
    turn_off(&admin).await;
    admin.moves(number, "waiting").await;
    let kinds =
        async || -> Vec<String> { on(&admin, number).await.into_iter().map(|e| e.0).collect() };
    let months = |count: u64| Duration::from_secs(count * 31 * 24 * 3600);
    clock.advance(months(2));
    remove_past(&db, &clock).await;
    assert_eq!(kinds().await, ["ticket.opened"]);
    clock.advance(months(2));
    remove_past(&db, &clock).await;
    assert_eq!(kinds().await, Vec::<String>::new());
    let entries = all_entries(&admin).await;
    let switches = entries
        .iter()
        .filter(|entry| entry["concerns"] == "ticket_work_recording");
    assert_eq!(switches.count(), 2);
}

/// Opens a ticket as an e-mail does, in a transaction that the caller ends.
async fn opening<'a>(db: &'a PgPool, subject: &str) -> sqlx::Transaction<'a, sqlx::Postgres> {
    let raw = format!(
        "From: Ada Fenwright <{ADA}>\r\nMessage-ID: <{}@mail.test>\r\nSubject: {subject}\r\n\r\n.\r\n",
        Uuid::new_v4()
    );
    let mut tx = db.begin().await.unwrap();
    let incoming = crate::mail::Incoming::parse(raw.as_bytes()).unwrap();
    crate::mail::route(&mut tx, &Clock::system(), &incoming)
        .await
        .unwrap();
    tx
}

/// Turning it on or off waits for the work under way, which is recorded or not as it was when it began:
/// what it answers is so from then on. New work waits for it in turn, and goes by what it says.
#[sqlx::test]
async fn turning_it_off_waits_for_the_work_under_way(db: PgPool) {
    let admin = Client::new(&db).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    testing::requester(&db, brightfield, ADA).await;
    turn_on(&admin).await;
    let under_way = opening(&db, "Under way").await;
    tokio::join!(turn_off(&admin), async {
        // Looked for once: the wait ends as soon as the work under way does.
        assert!(testing::some_statement_waits_for_a_lock(&db).await);
        let after = async { opening(&db, "After").await.commit().await.unwrap() };
        tokio::join!(after, async { under_way.commit().await.unwrap() });
    });
    assert_eq!(admin.get(RECORDING).await["on"], false);
    let recorded: Vec<Value> = work(&admin).await;
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0]["concerns_name"], "1");
}

/// Work that takes long is not held up for long: turning it off gives up, changes nothing and says so.
#[sqlx::test]
async fn turning_it_off_gives_up_on_work_that_takes_long(db: PgPool) {
    let admin = Client::new(&db).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    testing::requester(&db, brightfield, ADA).await;
    turn_on(&admin).await;
    let under_way = opening(&db, "Under way").await;
    let off = json!({"on": false});
    let answer = admin
        .does("PUT", RECORDING, off, StatusCode::CONFLICT)
        .await;
    assert!(answer.to_string().contains("try again"), "{answer}");
    under_way.commit().await.unwrap();
    assert_eq!(admin.get(RECORDING).await["on"], true);
    assert_eq!(work(&admin).await.len(), 1);
    turn_off(&admin).await;
}

/// Nor is it held up by a change of the settings under way, which the switch waits for as well: it gives up
/// in the same way.
#[sqlx::test]
async fn turning_it_on_gives_up_on_settings_held_for_long(db: PgPool) {
    let admin = Client::new(&db).await;
    let mut held = db.begin().await.unwrap();
    sqlx::query("SELECT FROM installation_settings FOR UPDATE")
        .execute(&mut *held)
        .await
        .unwrap();
    let on = json!({"on": true, "acknowledged": true});
    let switched = admin.does("PUT", RECORDING, on, StatusCode::CONFLICT);
    let answer = tokio::time::timeout(Duration::from_secs(20), switched)
        .await
        .expect("it gives up");
    assert!(answer.to_string().contains("try again"), "{answer}");
    held.rollback().await.unwrap();
    assert_eq!(admin.get(RECORDING).await["on"], false);
    turn_on(&admin).await;
}

/// Whoever is no Administrator any more by the time their request has its turn is refused.
#[sqlx::test]
async fn the_role_is_read_again_as_it_is_switched(db: PgPool) {
    let admin = Client::new(&db).await;
    let lena = agent_with(&db, "lena@northgate.test", &[], &CustomerAccess::All).await;
    let set_role = "UPDATE agents SET role_id = $2 WHERE id = $1";
    let role = async |of: Uuid| -> Uuid {
        sqlx::query_scalar("SELECT role_id FROM agents WHERE id = $1")
            .bind(of)
            .fetch_one(&db)
            .await
            .unwrap()
    };
    let (administrators, others) = (role(admin.agent).await, role(lena.agent).await);
    sqlx::query(set_role)
        .bind(lena.agent)
        .bind(administrators)
        .execute(&db)
        .await
        .unwrap();
    let mut demoted = db.begin().await.unwrap();
    sqlx::query(set_role)
        .bind(lena.agent)
        .bind(others)
        .execute(&mut *demoted)
        .await
        .unwrap();
    let on = json!({"on": true, "acknowledged": true});
    tokio::join!(
        lena.does("PUT", RECORDING, on, StatusCode::FORBIDDEN),
        async {
            assert!(testing::statements_wait_for_locks(&db, 1).await);
            demoted.commit().await.unwrap();
        }
    );
    assert_eq!(admin.get(RECORDING).await["on"], false);
}

/// The core's own log, which whoever runs the installation reads, does not have the work on tickets, while
/// it has the entries of the switch. The file of the record has both.
#[sqlx::test]
async fn the_work_on_tickets_is_not_in_the_core_s_log(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let admin = Client::new(&db).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    let names = json!({"names": {"en": "Mail", "it": "Posta"}});
    let topic = admin
        .does("POST", "/api/topics", names, StatusCode::CREATED)
        .await["id"]
        .clone();
    turn_on(&admin).await;
    let new = json!({"customer_id": brightfield, "title": "Printer jams", "topic_id": topic});
    let number = opened(&admin, "/api/tickets", new).await;
    let logged = logs.text();
    assert!(logged.contains("ticket_work_recording.turned_on"));
    assert!(!logged.contains("ticket.opened"), "{logged}");

    let file = "/api/admin/security-record/export?category=tickets&language=it";
    let (status, _, file) = admin.download(file).await;
    assert_eq!(status, StatusCode::OK);
    let file = String::from_utf8(file).unwrap();
    assert_eq!(file.lines().count(), 2, "{file}");
    for held in [
        "ticket.opened",
        &format!(";{number};"),
        "customer: Brightfield",
        "topic_path: Mail",
    ] {
        assert!(file.contains(held), "{held}: {file}");
    }
}
