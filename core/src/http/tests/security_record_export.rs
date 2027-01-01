//! The security record as a CSV file, and the entries that exports leave (docs/domain-rules.md,
//! "Security record"): that of the record itself and that of the statistics. The help desk is in Rome,
//! an hour ahead of UTC until 29 March 2026.

use std::time::Duration;

use axum::http::{StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::security_record::{OFFICE, RECORD, refuse_entries};
use super::security_record_search::Record;
use super::statistics::Desk;
use super::statistics_export::{EXPORT as STATISTICS, File};
use super::{Client, Logs, agent_with, before_the_upgrade};
use crate::actor::Actor;
use crate::customer_access::CustomerAccess;
use crate::http::exports::{Exports, Limits};
use crate::roles::{Grant, Permission};
use crate::security_record::{Concerned, What};
use crate::testing;

const EXPORT: &str = "/api/admin/security-record/export";
const PDF: &str = "/api/statistics/export/pdf";
const MARCH: &str = "from=2026-03-01&to=2026-03-31";
const COLUMNS: &str = "at;category;severity;kind;by_whom;by_name;by_agent_id;address;concerns;\
                       concerns_name;concerns_id;sign_in_method;refused_for;known_browser;before;\
                       after;id";

async fn exported(agent: &Client, query: &str) -> File {
    File::at(agent, &format!("{EXPORT}?{query}")).await
}

/// The entries of exports, the oldest first.
async fn exports(agent: &Client) -> Vec<Value> {
    let mut exports = Vec::new();
    for kind in ["statistics.exported", "security_record.exported"] {
        let page = agent.get(&format!("{RECORD}?kind={kind}")).await;
        exports.extend(page["entries"].as_array().unwrap().iter().rev().cloned());
    }
    exports
}

/// The file has an entry in each row, the most recent first as the page has them, with its instants by
/// the installation's clock, and is a download named by its period.
#[sqlx::test]
async fn each_entry_has_a_row_under_the_words_of_the_api(db: PgPool) {
    let record = Record::new(db).await;
    let reception = record.of_march().await.id;
    let (ada, bo) = (record.ada, record.bo);
    // What this test exports is of another month.
    record.desk.at("2026-04-01T09:00:00Z");
    let admin = record.desk.admin().await;
    let file = exported(&admin, MARCH).await;
    assert_eq!(file.columns(), COLUMNS);
    let page = admin.get(&format!("{RECORD}?{MARCH}")).await;
    let ids: Vec<&str> = page["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap())
        .collect();
    assert_eq!(file.column("id"), ids);
    let rows: Vec<&str> = file.text.split("\r\n").collect();
    let unknown = ids[2];
    assert_eq!(
        rows[1..],
        [
            format!(
                "2026-03-06T10:00:00+01:00;security;notice;role.created;command_line;;;;role;Reception;{reception};;;;;\
                 permissions: ;{}",
                ids[0]
            ),
            format!(
                "2026-03-05T10:00:00+01:00;security;notice;agent.deactivated;agent;Ada;{ada};192.0.2.1;agent;Bo;{bo};;;;\
                 deactivated: false;deactivated: true;{}",
                ids[1]
            ),
            format!(
                "2026-03-04T10:00:00+01:00;security;warning;agent.sign_in_failed;nobody;;;{OFFICE};unknown_account;;;\
                 password;;;;;{unknown}"
            ),
            format!(
                "2026-03-03T10:00:00+01:00;security;warning;agent.sign_in_failed;nobody;;;{OFFICE};agent;Bo;{bo};\
                 password;;;;;{}",
                ids[3]
            ),
            format!(
                "2026-03-02T10:00:00+01:00;security;informational;agent.signed_in;agent;Ada;{ada};192.0.2.1;agent;Ada;{ada};\
                 password;;;;;{}",
                ids[4]
            ),
            String::new(),
        ]
    );
    let headers = &file.headers;
    assert_eq!(headers[header::CONTENT_TYPE], "text/csv; charset=utf-8");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    for (query, name) in [
        (MARCH, "security-record_2026-03-01_2026-03-31.csv"),
        ("from=2026-03-01", "security-record_from-2026-03-01.csv"),
        ("to=2026-03-31", "security-record_to-2026-03-31.csv"),
        ("", "security-record.csv"),
    ] {
        assert_eq!(
            exported(&admin, query).await.headers[header::CONTENT_DISPOSITION],
            format!("attachment; filename=\"{name}\""),
        );
    }
}

/// The file has every entry that the filters leave, however many pages they make, and no other.
#[sqlx::test]
async fn the_file_has_every_entry_of_the_filters(db: PgPool) {
    let record = Record::new(db).await;
    record.of_march().await;
    let ada = Actor::for_tests(record.ada, Grant::command_line());
    let concerned = record.agent(record.ada).await;
    for _ in 0..120 {
        let at = "2026-03-10T09:00:00Z";
        record.has(at, &ada, What::SignedOut, &concerned).await;
    }
    let admin = record.desk.admin().await;
    let filters = format!("by={}&concerns={}", record.ada, record.ada);
    let file = exported(&admin, &format!("{MARCH}&{filters}")).await;
    assert_eq!(file.column("kind").len(), 121);
    let file = exported(&admin, &format!("{filters}&kind=agent.signed_out")).await;
    assert_eq!(file.column("kind"), vec!["agent.signed_out"; 120]);

    let uri = format!("{EXPORT}?kind=signed_out");
    assert_eq!(
        admin.call("GET", &uri, None).await.0,
        StatusCode::BAD_REQUEST
    );
    let uri = format!("{EXPORT}?from=2026-03-02&to=2026-03-01");
    assert_eq!(admin.call("GET", &uri, None).await.0, StatusCode::CONFLICT);
    // What was refused left no file, and so no entry: these are the two above.
    assert_eq!(exports(&admin).await.len(), 2);
}

/// The values of a change are told as names and values, with a customer by the name it has as the file
/// is made and by its identifier once it is no longer there; and no cell is read as a formula.
#[sqlx::test]
async fn the_values_are_told_in_text_with_the_customers_of_now(db: PgPool) {
    let record = Record::new(db).await;
    let db = &record.desk.db;
    let brightfield = record.desk.brightfield;
    let oakmont = testing::customer(db, "Oakmont").await;
    let gone = Uuid::new_v4();
    sqlx::query("UPDATE customers SET name = '=Harbor Lane' WHERE id = $1")
        .bind(oakmont)
        .execute(db)
        .await
        .unwrap();
    let ada = Actor::for_tests(record.ada, Grant::command_line());
    let bo = Concerned::Agent {
        id: record.bo,
        name: "=1+1".into(),
    };
    let what = What::AgentCustomerAccessChanged {
        before: &CustomerAccess::All,
        after: &CustomerAccess::Only(vec![brightfield, oakmont, gone]),
    };
    record.has("2026-03-02T09:00:00Z", &ada, what, &bo).await;
    let what = What::RolePermissionsChanged {
        before: &[],
        after: &[Permission::Reply, Permission::SortInbox],
    };
    // An entry takes the name of who acts as it is then.
    sqlx::query("UPDATE agents SET name = '=Ada' WHERE id = $1")
        .bind(record.ada)
        .execute(db)
        .await
        .unwrap();
    record.has("2026-03-03T09:00:00Z", &ada, what, &bo).await;

    let file = exported(&record.desk.admin().await, MARCH).await;
    assert_eq!(file.column("by_name"), ["'=Ada", "Ada"]);
    assert_eq!(file.column("concerns_name"), ["'=1+1", "'=1+1"]);
    assert_eq!(
        file.rows(&["before", "after"]),
        [
            "permissions:  permissions: tickets.reply, inbox.triage".to_owned(),
            format!("customer_access: all customer_access: Brightfield, '=Harbor Lane, {gone}"),
        ]
    );
}

/// A name that reads as the end of a value, or as one of the words of the API, is in quotation marks, so
/// that a cell can be read in one way only.
#[sqlx::test]
async fn no_name_passes_for_another_value(db: PgPool) {
    let record = Record::new(db).await;
    let db = &record.desk.db;
    let mut customers = Vec::new();
    for name in [
        "Oak; hours: sla",
        "Harbor, Lane",
        "The \"Mill\"",
        "all",
        "none",
        "Plain: one",
    ] {
        customers.push(testing::customer(db, name).await);
    }
    // One named as the identifier of another that is no longer there.
    let gone = Uuid::new_v4();
    customers.push(testing::customer(db, &gone.to_string()).await);
    customers.push(gone);
    let ada = Actor::for_tests(record.ada, Grant::command_line());
    let bo = record.agent(record.bo).await;
    let access = What::AgentCustomerAccessChanged {
        before: &CustomerAccess::Only(vec![customers[3]]),
        after: &CustomerAccess::Only(customers),
    };
    record.has("2026-03-02T09:00:00Z", &ada, access, &bo).await;
    let renamed = What::RoleRenamed {
        before: "Night; name: =Day",
        after: " Day",
    };
    record.has("2026-03-03T09:00:00Z", &ada, renamed, &bo).await;
    let file = exported(&record.desk.admin().await, MARCH).await;
    assert_eq!(
        file.column("before"),
        ["name: \"Night; name: =Day\"", "customer_access: \"all\""]
    );
    assert_eq!(
        file.column("after"),
        [
            "name: \" Day\"".to_owned(),
            format!(
                "customer_access: \"Oak; hours: sla\", \"Harbor, Lane\", \"The \"\"Mill\"\"\", \"all\", \
                 \"none\", Plain: one, \"{gone}\", {gone}"
            ),
        ]
    );
}

/// The file takes what reading the record does: its permission and access to all customers.
#[sqlx::test]
async fn exporting_the_record_takes_what_reading_it_does(db: PgPool) {
    let admin = Client::new(&db).await;
    let (all, read) = (CustomerAccess::All, [Permission::ViewSecurityRecord]);
    let reader = agent_with(&db, "rhea@northgate.test", &read, &all).await;
    exported(&reader, "").await;

    let others: Vec<Permission> = Permission::ALL
        .into_iter()
        .filter(|p| *p != Permission::ViewSecurityRecord)
        .collect();
    let other = agent_with(&db, "otto@northgate.test", &others, &all).await;
    let limited = CustomerAccess::Only(vec![testing::customer(&db, "Brightfield").await]);
    let limited = agent_with(&db, "lena@northgate.test", &read, &limited).await;
    for (refused, status) in [
        (other, StatusCode::FORBIDDEN),
        (limited, StatusCode::FORBIDDEN),
        (
            Client::anonymous(admin.state.clone()),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let record = refused.call("GET", RECORD, None).await;
        assert_eq!(record.0, status);
        assert_eq!(refused.call("GET", EXPORT, None).await, record);
    }
    let entries = exports(&admin).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["by_agent_id"], json!(reader.agent));
}

/// Each export of the record leaves an entry with its period and its filters, and none of what was not
/// asked for: agents and roles by their name then, as every entry has them. The file made is of the
/// record before it, and the next one has it.
#[sqlx::test]
async fn an_export_of_the_record_is_in_the_record(db: PgPool) {
    let record = Record::new(db).await;
    let reception = record.of_march().await.id;
    record.desk.at("2026-04-01T09:00:00Z");
    let admin = record.desk.admin().await;
    let marco = admin.get("/api/session").await["id"].clone();
    let (ada, nobody_s) = (record.ada, Uuid::new_v4());
    let asked = [
        (String::new(), json!({})),
        (
            format!(
                "{MARCH}&by={ada}&concerns={reception}&kind=agent.signed_in&category=security\
                 &severity=informational"
            ),
            json!({
                "from": "2026-03-01", "to": "2026-03-31", "by_agent_id": ada, "by_name": "Ada",
                "concerns_id": reception, "concerns_name": "Reception", "kind": "agent.signed_in",
                "category": "security", "severity": "informational",
            }),
        ),
        (
            "to=2026-03-31&by=command_line&concerns=unknown_account".to_owned(),
            json!({"to": "2026-03-31", "by_whom": "command_line", "concerns": "unknown_account"}),
        ),
        // Of nobody the core knows, there is no name to tell.
        (
            format!("by={nobody_s}&concerns={nobody_s}"),
            json!({"by_agent_id": nobody_s, "concerns_id": nobody_s}),
        ),
    ];
    for (n, (query, after)) in asked.iter().enumerate() {
        record.desk.state.clock.advance(Duration::from_secs(1));
        let file = exported(&admin, query).await;
        let kinds = file.column("kind");
        let before = kinds
            .iter()
            .filter(|kind| *kind == "security_record.exported");
        // The first has none; the others are filtered on what no export is.
        assert_eq!(before.count(), 0, "{query}");
        let entries = exports(&admin).await;
        assert_eq!(entries.len(), n + 1);
        assert_eq!(
            entries[n],
            json!({
                "id": entries[n]["id"], "kind": "security_record.exported", "at": entries[n]["at"],
                "category": "security", "severity": "notice",
                "by_whom": "agent", "by_agent_id": marco, "by_name": "marco", "address": "192.0.2.1",
                "concerns": "security_record", "concerns_id": null, "concerns_name": null,
                "sign_in_method": null, "refused_for": null,
                "known_browser": null, "before": null, "after": after,
                "customers": [],
                "mentioned": [],
            }),
            "{query}"
        );
    }
    let file = exported(&admin, "kind=security_record.exported").await;
    assert_eq!(file.column("kind").len(), 4);
    assert_eq!(
        file.column("after")[2],
        format!(
            "by_agent_id: {ada}; by_name: Ada; category: security; concerns_id: {reception}; concerns_name: Reception; \
             from: 2026-03-01; kind: agent.signed_in; \
             severity: informational; to: 2026-03-31"
        )
    );
}

/// Each export of the statistics leaves an entry with its period, as days also when it was asked for as
/// a ready-made one, and its filters: a customer by its identifier only, in the entry and in the core's
/// own log, named as it is called when the entry is read. It also says of which customers the agent's
/// access lets the file tell, unless it is filtered on one of them.
#[sqlx::test]
async fn an_export_of_the_statistics_is_in_the_record(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let desk = Desk::new(db).await;
    desk.is_in("Europe/Rome").await;
    let brightfield = desk.brightfield;
    let account = desk.topic(None, "Account", "Account").await;
    let unlock = desk.topic(Some(&account), "Unlock", "Sblocco").await;
    // Wednesday 1 April in Rome, still 31 March by UTC.
    desk.at("2026-03-31T22:30:00Z");
    let admin = desk.admin().await;
    let marco = admin.get("/api/session").await["id"].clone();
    let switched = json!({"on": true, "acknowledged": true});
    let (ok, figures) = (StatusCode::NO_CONTENT, "/api/figures-per-agent");
    admin.does("PUT", figures, switched, ok).await;
    let limited = CustomerAccess::Only(vec![brightfield]);
    agent_with(&desk.db, "lena@northgate.test", &[], &limited).await;
    let lena = desk.signed_in("lena@northgate.test").await;

    let everything = format!(
        "{MARCH}&customer={brightfield}&topic={unlock}&priority=high&origin=mail&hours=clock\
         &language=it&for_customer=true"
    );
    let of_marco = format!("period=7d&agent={}", marco.as_str().unwrap());
    let another = Uuid::new_v4();
    // The help desk has no SLA, so that every file counts by the clock.
    let asked = [
        (
            &admin,
            String::new(),
            json!({
                "from": "2026-03-03", "to": "2026-04-01", "customer_access": {"kind": "all"},
                "hours": "clock", "form": "csv",
            }),
        ),
        (
            &admin,
            everything,
            json!({
                "from": "2026-03-01", "to": "2026-03-31", "customer_id": brightfield,
                "topic_id": unlock,
                "topic_path": {"en": "Account › Unlock", "it": "Account › Sblocco"},
                "priority": "high", "origin": "mail", "hours": "clock", "for_customer": true,
                "form": "csv",
            }),
        ),
        (
            &admin,
            of_marco,
            json!({
                "from": "2026-03-26", "to": "2026-04-01", "customer_access": {"kind": "all"},
                "agent_id": marco, "agent_name": "marco", "hours": "clock", "form": "csv",
            }),
        ),
        (
            &lena,
            format!("period=7d&customer={brightfield}"),
            json!({
                "from": "2026-03-26", "to": "2026-04-01", "customer_id": brightfield, "hours": "clock",
                "form": "csv",
            }),
        ),
        // Of a customer outside the access there is nothing in the file.
        (
            &lena,
            format!("period=7d&customer={another}&topic={another}"),
            json!({
                "from": "2026-03-26", "to": "2026-04-01", "customer_id": another,
                "customer_access": {"kind": "list", "customer_ids": [brightfield]},
                "topic_id": another, "hours": "clock", "form": "csv",
            }),
        ),
    ];
    for (agent, query, _) in &asked {
        desk.state.clock.advance(Duration::from_secs(1));
        File::of(agent, query).await;
    }
    let entries = exports(&admin).await;
    assert_eq!(entries.len(), asked.len());
    for (entry, (_, query, after)) in entries.iter().zip(&asked) {
        assert_eq!(entry["kind"], "statistics.exported", "{query}");
        assert_eq!(entry["after"], *after, "{query}");
        assert_eq!(entry["before"], Value::Null, "{query}");
        assert_eq!(entry["concerns"], "statistics", "{query}");
        assert_eq!(entry["concerns_id"], Value::Null, "{query}");
        assert_eq!(entry["address"], "192.0.2.1", "{query}");
    }
    let by: Vec<&Value> = entries.iter().map(|entry| &entry["by_name"]).collect();
    assert_eq!(by, ["marco", "marco", "marco", "lena", "lena"]);
    let named = json!([{"id": brightfield, "name": "Brightfield", "is_help_desk": false}]);
    assert_eq!(entries[1]["customers"], named);
    assert_eq!(entries[0]["customers"], json!([]));
    assert_eq!(entries[4]["customers"], named);

    let lines = logs.text();
    let line = format!("entry={}", entries[1]["id"].as_str().unwrap());
    let line = lines.lines().find(|l| l.contains(&line)).unwrap();
    assert!(line.contains(&brightfield.to_string()), "{line}");
    assert!(!line.contains("Brightfield"), "{line}");
    sqlx::query("UPDATE customers SET name = 'Harbor Lane' WHERE id = $1")
        .bind(brightfield)
        .execute(&desk.db)
        .await
        .unwrap();
    // The most recent first.
    let query = "kind=statistics.exported&language=it";
    let after = exported(&admin, query).await.column("after");
    assert_eq!(
        after[3],
        format!(
            "customer: Harbor Lane; for_customer: true; form: csv; from: 2026-03-01; hours: clock; origin: mail; \
             priority: high; to: 2026-03-31; topic_id: {unlock}; topic_path: Account › Sblocco"
        )
    );
    let outside = format!("customer_access: Harbor Lane; customer: {another}; ");
    assert!(after[0].starts_with(&outside), "{}", after[0]);
    assert!(after[4].starts_with("customer_access: all; form: csv; "));
    // What is refused left no file and has no entry; so do the figures, which every agent reads.
    let uri = format!("{STATISTICS}?period=2d");
    let refused = admin.call("GET", &uri, None).await.0;
    assert_eq!(refused, StatusCode::BAD_REQUEST);
    admin.get("/api/statistics/overview").await;
    assert_eq!(exports(&admin).await.len(), asked.len() + 1);
}

/// The page tells of the PDF it is about to print, which leaves the entry that the CSV file for the same
/// period, filters and agent does, but for its form; what is refused of one is refused of the other, in
/// the same words, and leaves none.
#[sqlx::test]
async fn a_pdf_of_the_statistics_is_recorded_as_the_file_is(db: PgPool) {
    let desk = Desk::new(db).await;
    let (admin, brightfield) = (desk.admin().await, desk.brightfield);
    let oakmont = testing::customer(&desk.db, "Oakmont").await;
    let limited = CustomerAccess::Only(vec![brightfield]);
    agent_with(&desk.db, "lena@northgate.test", &[], &limited).await;
    let lena = desk.signed_in("lena@northgate.test").await;
    let marco = admin.get("/api/session").await["id"].clone();
    let marco = marco.as_str().unwrap();
    let last = async |by: &Client| {
        let page = admin
            .get(&format!("{RECORD}?kind=statistics.exported"))
            .await;
        let mut entry = page["entries"][0].clone();
        assert_eq!(entry["by_name"], by.get("/api/session").await["name"]);
        let form = entry["after"]["form"].take();
        entry["id"].take();
        entry["at"].take();
        (form, entry)
    };
    for agent in [&admin, &lena] {
        for query in [
            String::new(),
            format!("{MARCH}&customer={brightfield}&priority=high&origin=mail&hours=clock"),
            format!("period=12m&customer={brightfield}&for_customer=true"),
            // Not found by the one, and as any other customer for the other.
            format!("period=7d&customer={oakmont}"),
            format!("period=7d&customer={oakmont}&for_customer=true"),
        ] {
            desk.state.clock.advance(Duration::from_secs(1));
            File::of(agent, &query).await;
            let (csv, of_the_file) = last(agent).await;
            desk.state.clock.advance(Duration::from_secs(1));
            let uri = format!("{PDF}?{query}");
            agent
                .does("POST", &uri, Value::Null, StatusCode::NO_CONTENT)
                .await;
            let (pdf, of_the_pdf) = last(agent).await;
            assert_eq!((csv, pdf), (json!("csv"), json!("pdf")), "{query}");
            assert_eq!(of_the_pdf, of_the_file, "{query}");
        }
    }
    let recorded = exports(&admin).await;
    assert_eq!(recorded.len(), 20);
    let nobody = Client::anonymous(admin.state.clone());
    let refusals = async |cases: &[(&Client, String, StatusCode)]| {
        for (agent, query, status) in cases {
            let file = agent
                .call("GET", &format!("{STATISTICS}?{query}"), None)
                .await;
            assert_eq!(file.0, *status, "{query}");
            let pdf = agent.call("POST", &format!("{PDF}?{query}"), None).await;
            assert_eq!(pdf, file, "{query}");
        }
    };
    let (bad, conflict) = (StatusCode::BAD_REQUEST, StatusCode::CONFLICT);
    refusals(&[
        (&admin, "period=2d".into(), bad),
        (&admin, "from=2026-03-01".into(), bad),
        (&admin, "from=2026-03-02&to=2026-03-01".into(), conflict),
        (&admin, "customer=brightfield".into(), bad),
        (&admin, "hours=night".into(), bad),
        (&admin, "for_customer=true".into(), bad),
        (&admin, "for_customer=perhaps".into(), bad),
        // Figures per agent are off.
        (&admin, format!("agent={marco}"), conflict),
        (&nobody, String::new(), StatusCode::UNAUTHORIZED),
    ])
    .await;
    let switched = json!({"on": true, "acknowledged": true});
    let ok = StatusCode::NO_CONTENT;
    admin
        .does("PUT", "/api/figures-per-agent", switched, ok)
        .await;
    refusals(&[
        (&lena, format!("agent={marco}"), StatusCode::FORBIDDEN),
        (
            &admin,
            format!("customer={brightfield}&agent={marco}&for_customer=true"),
            bad,
        ),
    ])
    .await;
    assert_eq!(exports(&admin).await, recorded);
}

/// An export whose entry cannot be written does not go out, and the page is told of a PDF's.
#[sqlx::test]
async fn what_cannot_be_recorded_does_not_go_out(db: PgPool) {
    let api = Client::new(&db).await;
    for uri in [EXPORT, STATISTICS] {
        refuse_entries(&db, true).await;
        let (status, headers, content) = api.download(uri).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{uri}");
        assert!(headers.get(header::CONTENT_DISPOSITION).is_none(), "{uri}");
        let content = String::from_utf8(content).unwrap();
        assert!(!content.contains(';'), "{content}");
        refuse_entries(&db, false).await;
        assert_eq!(exports(&api).await, [] as [Value; 0], "{uri}");
    }
    refuse_entries(&db, true).await;
    let (status, _) = api.call("POST", PDF, None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    refuse_entries(&db, false).await;
    assert_eq!(exports(&api).await, [] as [Value; 0]);
}

/// A file of the record is held to the limits of the other exports: refused when it would be larger
/// than the core makes, never cut; given up when the database takes too long; and made in the turns
/// that they all take. None of those leaves an entry.
#[sqlx::test]
async fn a_file_of_the_record_is_within_the_limits_of_the_other_exports(db: PgPool) {
    let mut api = Client::new(&db).await;
    sqlx::query(
        "INSERT INTO security_record (id, at, category, kind, by_whom, concerns, before, after)
         SELECT gen_random_uuid(), timestamptz '2026-03-02T10:00:00Z' + n * interval '1 day',
                'security', 'security_record.retention_changed', 'command_line', 'security_record', '{}',
                jsonb_build_object('filler', repeat('x', 1024 * 1024))
         FROM generate_series(0, 32) n",
    )
    .execute(&db)
    .await
    .unwrap();
    let (status, answer) = api.call("GET", EXPORT, None).await;
    let why = "The file would be larger than 32 MB, the most the help desk makes: choose a shorter \
               period, or filter the entries.";
    assert_eq!(
        (status, answer),
        (StatusCode::CONFLICT, json!({"error": why}))
    );
    assert_eq!(exports(&api).await.len(), 0);
    assert_eq!(exported(&api, MARCH).await.column("at").len(), 30);

    let long = Duration::from_secs(600);
    api.state.exports = Exports::with(Limits {
        at_once: 1,
        wait: Duration::ZERO,
        made: Duration::from_secs(2),
        stalled: long,
        whole: long,
    });
    let turn = api.state.exports.turn().await.ok().unwrap();
    let (status, answer) = api.call("GET", EXPORT, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer["code"], "too_many_exports");
    drop(turn);

    let mut holder = db.begin().await.unwrap();
    sqlx::query("LOCK TABLE security_record IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let (status, answer) = api.call("GET", EXPORT, None).await;
    holder.rollback().await.unwrap();
    let why = "The file took longer to make than the help desk waits for one: try again, with a \
               shorter period or a filter.";
    assert_eq!(
        (status, answer),
        (StatusCode::CONFLICT, json!({"error": why}))
    );
    assert_eq!(exports(&api).await.len(), 1);
}

/// The entries there before the upgrade stay, and exports add theirs after them.
#[sqlx::test(migrations = false)]
async fn exports_are_recorded_after_the_upgrade(db: PgPool) {
    let migrator = before_the_upgrade(&db, "security record of exports").await;
    sqlx::query(
        "INSERT INTO security_record (id, at, kind, by_whom, address, concerns, sign_in_method)
         VALUES (gen_random_uuid(), now(), 'agent.sign_in_failed', 'nobody', '203.0.113.7',
                 'unknown_account', 'password')",
    )
    .execute(&db)
    .await
    .unwrap();
    migrator.run(&db).await.unwrap();
    let api = Client::new(&db).await;
    let file = exported(&api, "").await;
    assert_eq!(file.column("kind"), ["agent.sign_in_failed"]);
    assert_eq!(exports(&api).await.len(), 1);
}
