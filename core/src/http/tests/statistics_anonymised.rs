//! The statistics of a period are the same once its tickets and requesters are anonymised (docs/domain-rules.md,
//! "Anonymising" and "Statistics"): every tab and every file, for whoever reads them, but for the titles and
//! the names that are gone.

use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::agent_with;
use super::portal_messages::e_mail_by;
use super::slas::make;
use super::statistics::Desk;
use super::statistics_export::File;
use super::statistics_sla::at_all_hours;
use super::{ADA, addon};
use crate::anonymising::{self, customers};
use crate::customer_access::CustomerAccess;
use crate::roles::Permission;
use crate::security_record::Recording;
use crate::testing;

const MARCH: &str = "from=2026-03-01&to=2026-03-31";
const AGENTS: [&str; 3] = ["marco", "lena", "omar"];

impl Desk {
    async fn sent(&self, method: &str, uri: &str, body: Value) -> Value {
        let body = (!body.is_null()).then_some(body);
        let (status, answer) = self.admin().await.call(method, uri, body).await;
        assert!(status.is_success(), "{method} {uri}: {answer}");
        answer
    }

    async fn reads(&self, uri: &str) -> Vec<Value> {
        let mut answers = Vec::new();
        for name in AGENTS {
            let agent = self.signed_in(&format!("{name}@northgate.test")).await;
            answers.push(agent.get(uri).await);
        }
        answers
    }

    async fn files(&self, query: &str) -> Vec<File> {
        let mut files = Vec::new();
        for name in AGENTS {
            let agent = self.signed_in(&format!("{name}@northgate.test")).await;
            files.push(File::of(&agent, query).await);
        }
        files
    }
}

/// The answer without the titles and the names of what can be anonymised.
fn without_names(mut answer: Value) -> Value {
    fn walk(value: &mut Value) {
        match value {
            Value::Object(fields) => {
                if fields.remove("anonymised_at").is_some() {
                    for name in ["title", "name", "address"] {
                        fields.remove(name);
                    }
                }
                fields.values_mut().for_each(walk);
            }
            Value::Array(items) => items.iter_mut().for_each(walk),
            _ => {}
        }
    }
    walk(&mut answer);
    answer
}

/// Three months of tickets, replies, deadlines missed, messages sorted and proposals decided, of a requester with
/// colleagues and another customer beside. Ada, who departed in the end, and a ticket of Otto's are anonymised.
#[sqlx::test]
async fn the_figures_of_a_past_period_stay_the_same(db: PgPool) {
    let desk = Desk::new(db.clone()).await;
    let clock = desk.state.clock.clone();
    desk.at("2026-03-02T09:00:00Z");
    make(&desk.admin().await, "Standard", at_all_hours()).await;
    let limit = json!({"limit": {"amount": 2, "unit": "hours"}});
    desk.sent("PUT", "/api/inbox-time-limit", limit).await;
    let figures = json!({"on": true, "acknowledged": true});
    desk.sent("PUT", "/api/figures-per-agent", figures).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    for (name, customer) in [("lena", desk.brightfield), ("omar", oakmont)] {
        agent_with(
            &db,
            &format!("{name}@northgate.test"),
            &[Permission::WorkTickets],
            &CustomerAccess::Only(vec![customer]),
        )
        .await;
    }
    let ada = testing::requester(&db, desk.brightfield, ADA).await;
    // She had her address from the beginning; of the other one that is known only from now on, so that what comes
    // from it is not known to be hers and stays.
    sqlx::query("UPDATE requester_address_periods SET since = '2026-03-01' WHERE address = $1")
        .bind(ADA)
        .execute(&db)
        .await
        .unwrap();
    let old = "ada.old@brightfield.test";
    sqlx::query("INSERT INTO requester_addresses (address, requester_id) VALUES ($1, $2)")
        .bind(old)
        .bind(ada)
        .execute(&db)
        .await
        .unwrap();
    testing::requester(&db, desk.brightfield, "bo@brightfield.test").await;
    testing::requester(&db, oakmont, "otto@oakmont.test").await;
    let asset = testing::asset(&db, desk.brightfield, "computer", "PC-1").await;
    let assistant = addon(&db, &desk.admin().await, "assistant", &["proposals:write"]).await;
    let proposes = async |body: Value| -> Uuid {
        let path = "/api/addon/proposals";
        let created = axum::http::StatusCode::CREATED;
        let made = assistant.does("POST", path, body, created).await;
        serde_json::from_value(made["id"].clone()).unwrap()
    };
    let decided = async |proposal: Uuid, as_: &str, at: &str| {
        sqlx::query(
            "UPDATE proposals SET state = $2, decided_at = $3::text::timestamptz,
                    decided_by = (SELECT id FROM agents WHERE name = 'marco') WHERE id = $1",
        )
        .bind(proposal)
        .bind(as_)
        .bind(at)
        .execute(&db)
        .await
        .unwrap();
    };

    let mut numbers = Vec::new();
    for (day, from, name) in [
        (2, ADA, "Ada"),
        (3, "bo@brightfield.test", "Bo"),
        (4, ADA, "Ada"),
        (5, "otto@oakmont.test", "Otto"),
        (6, ADA, "Ada"),
    ] {
        desk.at(&format!("2026-03-{day:02}T09:00:00Z"));
        let number = e_mail_by(&clock, &db, from, name, "Black screen", None).await;
        // The first response in time on even days, and late on odd ones, when the solution is late too.
        desk.at(&format!(
            "2026-03-{day:02}T{}:00:00Z",
            if day % 2 == 0 { 11 } else { 15 }
        ));
        let uri = format!("/api/tickets/{number}");
        let reply = json!({"body": "Restart it.", "then": "waiting"});
        desk.sent("POST", &format!("{uri}/replies"), reply).await;
        let link = format!("{uri}/assets/{asset}");
        if from != "otto@oakmont.test" {
            desk.sent("PUT", &link, Value::Null).await;
        }
        let proposal = proposes(json!({
            "ticket_number": number, "rationale": {"en": "It is urgent."},
            "content": {"kind": "priority", "priority": "high"},
        }))
        .await;
        decided(
            proposal,
            if day > 3 { "accepted" } else { "discarded" },
            "2026-03-09T10:00:00Z",
        )
        .await;
        let late = if day % 2 == 0 { 0 } else { 3 };
        desk.at(&format!("2026-03-{:02}T12:00:00Z", day + late + 1));
        let solved = json!({"body": "It works.", "then": "resolved"});
        desk.sent("POST", &format!("{uri}/replies"), solved).await;
        numbers.push(number);
    }
    // Ada's answer reopens one, and goes on one of Bo's too.
    desk.at("2026-03-10T09:00:00Z");
    for number in [numbers[0], numbers[1]] {
        testing::message_from(&db, number, ADA).await;
        desk.moves(number, &[("open", "2026-03-10T09:00:00Z")])
            .await;
        desk.moves(number, &[("resolved", "2026-03-10T15:00:00Z")])
            .await;
    }
    for number in &numbers {
        desk.moves(*number, &[("closed", "2026-03-11T09:00:00Z")])
            .await;
    }
    desk.at("2026-03-12T09:00:00Z");
    let path = format!("/api/requesters/{ada}/depart");
    desk.sent("POST", &path, Value::Null).await;
    // Sorted in time, sorted late, and one that still waits. What came from a domain is discarded
    // before the domain is the customer's, and so stays when it is anonymised.
    let sorted = [
        (7, "orders@shop.test", Some(19)),
        (8, old, Some(20)),
        (9, ADA, Some(10)),
        (11, ADA, Some(20)),
        (21, ADA, None),
        (22, old, None),
    ];
    for (hour, from, sorted) in sorted {
        desk.at(&format!("2026-03-13T{hour:02}:00:00Z"));
        let message = super::inbox_time_limit::waits_in_the_inbox(&clock, &db, from).await;
        let proposal = proposes(json!({
            "message_id": message, "rationale": {"en": "They left."},
            "content": {"kind": "triage", "action": "discard"},
        }))
        .await;
        decided(proposal, "discarded", "2026-03-13T12:00:00Z").await;
        if let Some(sorted) = sorted {
            desk.at(&format!("2026-03-13T{sorted}:00:00Z"));
            let path = format!("/api/inbox/{message}/discard");
            desk.sent("POST", &path, Value::Null).await;
        }
    }

    desk.at("2026-04-02T09:00:00Z");
    let domain = json!({"domain": "shop.test"});
    let path = format!("/api/customers/{}/domains", desk.brightfield);
    desk.sent("POST", &path, domain).await;
    let marco: Uuid = sqlx::query_scalar("SELECT id FROM agents WHERE name = 'marco'")
        .fetch_one(&db)
        .await
        .unwrap();
    let mut pages = Vec::new();
    for tab in ["overview", "sla", "times", "customers", "team", "agents"] {
        let of_all = format!("/api/statistics/{tab}?{MARCH}");
        pages.push(of_all.clone());
        pages.push(format!("{of_all}&customer={}", desk.brightfield));
        pages.push(format!("{of_all}&origin=mail"));
    }
    pages.push(format!("/api/statistics/overview?{MARCH}&assignee={marco}"));
    let files = [
        format!("{MARCH}&language=en"),
        format!(
            "{MARCH}&language=it&customer={}&for_customer=true",
            desk.brightfield
        ),
    ];
    let mut before = Vec::new();
    for page in &pages {
        before.push(desk.reads(page).await);
    }
    let mut files_before = Vec::new();
    for file in &files {
        files_before.push(desk.files(file).await);
    }
    // There is something of each to lose.
    let of = |page: &str, agent: usize| {
        let at = pages.iter().position(|one| one.contains(page)).unwrap();
        &before[at][agent]
    };
    assert_eq!(of("overview", 0)["opened"]["value"], 5);
    assert_ne!(of("sla", 0)["missed"], json!([]), "{}", of("sla", 0));
    for agent in [0, 1] {
        let team = of("team", agent);
        assert_ne!(
            team["proposals_by_kind"],
            of("team", 2)["proposals_by_kind"]
        );
    }

    let recording = Recording::command_line();
    let name = anonymising::extent(&db, ada).await.unwrap().name;
    anonymising::requester(
        &db,
        recording,
        ada,
        anonymising::Confirmed::ByName(&name),
        None,
    )
    .await
    .unwrap();
    let stay = "SELECT count(*) FROM messages WHERE from_address = $1 AND anonymised_at IS NULL";
    for (address, expected) in [(ADA, 0), (old, 2)] {
        let left: i64 = sqlx::query_scalar(stay)
            .bind(address)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(left, expected, "{address}");
    }
    let ottos = super::ticket_id(&db, numbers[3]).await;
    let mut tx = db.begin().await.unwrap();
    let now = clock.now();
    assert!(
        anonymising::anonymise(&mut tx, now, &[], &[ottos])
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();

    let mut says = 0;
    for (page, before) in pages.iter().zip(before) {
        let after = desk.reads(page).await;
        for ((before, after), name) in before.into_iter().zip(after).zip(AGENTS) {
            says += i32::from(after.to_string().contains("Anonymised "));
            assert_eq!(
                without_names(after),
                without_names(before),
                "{page} as {name}"
            );
        }
    }
    assert!(says > 0);
    let adas = [numbers[0], numbers[2], numbers[4]];
    for (n, (query, before)) in files.iter().zip(files_before).enumerate() {
        let said = ["Anonymised on ", "Anonimizzato il "][n];
        for (before, after) in before.iter().zip(desk.files(query).await) {
            let columns: Vec<&str> = before.columns().split(';').collect();
            assert_eq!(after.columns(), before.columns());
            for column in columns.iter().filter(|column| **column != "title") {
                assert_eq!(
                    after.column(column),
                    before.column(column),
                    "{column}: {query}"
                );
            }
            let titles = before
                .column("title")
                .into_iter()
                .zip(after.column("title"));
            for (number, (was, is)) in after.column("number").iter().zip(titles) {
                let number: i64 = number.parse().unwrap();
                if adas.contains(&number) || number == numbers[3] {
                    assert!(is.starts_with(said) && is.len() == said.len() + 10, "{is}");
                } else {
                    assert_eq!(is, was);
                }
            }
        }
    }

    the_customers_figures_stay_the_same(&desk, &pages, &files).await;
}

/// The same pages and files again once Brightfield is anonymised too, the report for it included: its name is the only
/// thing that changes, and its asset's.
async fn the_customers_figures_stay_the_same(desk: &Desk, pages: &[String], files: &[String]) {
    let Desk {
        db, brightfield, ..
    } = desk;
    // From when it is offboarded the inbox attributes to it what comes from its domain, and the figures with it.
    let offboard = format!("/api/customers/{brightfield}/offboard");
    desk.sent("POST", &offboard, Value::Null).await;
    let mut before = Vec::new();
    for page in pages {
        before.push(desk.reads(page).await);
    }
    let mut files_before = Vec::new();
    for file in files {
        files_before.push(desk.files(file).await);
    }
    let line = Recording::command_line();
    customers::begin(
        db,
        line,
        *brightfield,
        anonymising::Confirmed::ByName("Brightfield"),
        None,
    )
    .await
    .unwrap();
    customers::go_on(db, &desk.state.clock, &mut customers::UnderWay::new()).await;
    let stays = "SELECT count(*) FROM messages WHERE from_address = 'orders@shop.test' AND anonymised_at IS NULL";
    let stays: i64 = sqlx::query_scalar(stays).fetch_one(db).await.unwrap();
    assert_eq!(stays, 1);

    // `offboarded` and `departed` say what they are now, and no figure.
    let renamed = |answer: Value| {
        let text = without_names(answer).to_string();
        let text = text.replace("Anonymised customer 1", "Brightfield");
        let text = text.replace("Anonymised asset 1", "PC-1");
        let text = text.replace("\"offboarded\":true", "\"offboarded\":false");
        text.replace("\"departed\":true", "\"departed\":false")
    };
    let mut named = 0;
    for (page, before) in pages.iter().zip(before) {
        let after = desk.reads(page).await;
        for ((before, after), name) in before.into_iter().zip(after).zip(AGENTS) {
            named += i32::from(after.to_string().contains("Anonymised customer 1"));
            assert_eq!(renamed(after), renamed(before), "{page} as {name}");
        }
    }
    assert!(named > 0);
    for (n, (query, before)) in files.iter().zip(files_before).enumerate() {
        let names = [
            ["Anonymised customer 1", "Anonymised asset 1"],
            ["Cliente anonimizzato 1", "Asset anonimizzato 1"],
        ][n];
        for (before, after) in before.iter().zip(desk.files(query).await) {
            assert_eq!(after.columns(), before.columns());
            for column in before.columns().split(';') {
                // Bo's tickets lose their titles now.
                if column == "title" {
                    continue;
                }
                let was = before.column(column).into_iter().map(|cell| match &*cell {
                    "Brightfield" => names[0].to_owned(),
                    "PC-1" => names[1].to_owned(),
                    _ => cell,
                });
                assert_eq!(
                    after.column(column),
                    was.collect::<Vec<_>>(),
                    "{column}: {query}"
                );
            }
        }
    }
}
