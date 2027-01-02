//! What the record tells of the installation's settings (docs/domain-rules.md, "Security record"): SLAs,
//! topics, asset kinds, the inbox time limit, the order of the add-ons for live details and their display
//! names, each with what it was before and after. These are entries of configuration: how they are told
//! apart from those of security, when read, exported and kept.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::security_record::{RECORD, all_entries, told};
use super::security_record_changes::changes;
use super::security_record_search::Record;
use super::slas::{make, office_hours};
use super::statistics_export::File;
use super::ticket_turns::instant;
use super::{Client, before_the_upgrade};
use crate::actor::Actor;
use crate::addons::NAMES_WRITE;
use crate::advisory_locks::{SECURITY_RECORD_REMOVAL, take_the_turn};
use crate::clock::Clock;
use crate::security_record::retention::remove_past;
use crate::security_record::{self, Concerned, NamedSla, Recording, SignInMethod, What};
use crate::testing;

const RETENTION: &str = "/api/admin/security-record/retention";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// `method` on `uri` with `body`, which goes well.
async fn done(api: &Client, method: &str, uri: &str, body: Value) {
    let (status, answer) = api.call(method, uri, Some(body)).await;
    assert!(status.is_success(), "{method} {uri}: {status} {answer}");
}

/// The entries there are but for those of add-ons registered by the command line, each by the agent of `api`
/// from their address, of configuration and a notice.
async fn settings_changed(api: &Client) -> Vec<Value> {
    let mut entries = all_entries(api).await;
    entries.retain(|entry| entry["kind"] != "addon.registered");
    for entry in &entries {
        assert_eq!(entry["category"], "configuration", "{entry}");
        assert_eq!(entry["severity"], "notice", "{entry}");
        assert_eq!(entry["by_whom"], "agent", "{entry}");
        assert_eq!(entry["by_agent_id"], json!(api.agent), "{entry}");
        assert_eq!(entry["by_name"], "marco", "{entry}");
        assert_eq!(entry["address"], "192.0.2.1", "{entry}");
    }
    entries
}

/// An SLA made, renamed, edited, made the default and retired: an edit says only what it changed, and one
/// that says the same, in whatever order, has no entry though it makes a version.
#[sqlx::test]
async fn changes_to_slas_say_what_they_were_before_and_after(db: PgPool) {
    let api = Client::new(&db).await;
    let mut content = office_hours();
    let standard = make(&api, "Standard", content.clone()).await;
    let premium = make(&api, "Premium", content.clone()).await;
    let uri = |id: &str, what: &str| format!("/api/slas/{id}/{what}");
    done(
        &api,
        "PUT",
        &uri(&premium, "name"),
        json!({"name": " Gold "}),
    )
    .await;
    done(&api, "PUT", &uri(&premium, "name"), json!({"name": "Gold"})).await;
    let made = content.clone();
    content["coverage"].as_array_mut().unwrap().reverse();
    done(&api, "POST", &uri(&premium, "versions"), content.clone()).await;
    content["times"]["urgent"]["solution"]["amount"] = json!(2);
    content["closed_days"] = json!(["2026-12-24"]);
    done(&api, "POST", &uri(&premium, "versions"), content.clone()).await;
    done(&api, "POST", &uri(&premium, "default"), Value::Null).await;
    done(&api, "POST", &uri(&premium, "default"), Value::Null).await;
    done(&api, "POST", &uri(&standard, "retire"), Value::Null).await;

    let entries = settings_changed(&api).await;
    let with_default = |is_default: bool| {
        let mut made = made.clone();
        made["is_default"] = json!(is_default);
        made
    };
    let hours = |amount: i32| json!({"amount": amount, "unit": "hours"});
    assert_eq!(
        changes(&entries),
        [
            ("sla.created", &Value::Null, &with_default(true)),
            ("sla.created", &Value::Null, &with_default(false)),
            (
                "sla.renamed",
                &json!({"name": "Premium"}),
                &json!({"name": "Gold"})
            ),
            (
                "sla.edited",
                &json!({"closed_days": [], "times": {"urgent": {"solution": hours(4)}}}),
                &json!({
                    "closed_days": ["2026-12-24"],
                    "times": {"urgent": {"solution": hours(2)}},
                })
            ),
            (
                "sla.made_default",
                &json!({"sla_id": standard, "sla_name": "Standard"}),
                &json!({"sla_id": premium, "sla_name": "Gold"})
            ),
            (
                "sla.retired",
                &json!({"retired": false}),
                &json!({"retired": true})
            ),
        ]
    );
    let concerned: Vec<_> = entries
        .iter()
        .map(|entry| {
            (
                &entry["concerns"],
                &entry["concerns_id"],
                &entry["concerns_name"],
            )
        })
        .collect();
    let sla = json!("sla");
    let (standard, premium) = (json!(standard), json!(premium));
    let [s, p, g] = ["Standard", "Premium", "Gold"].map(Value::from);
    assert_eq!(
        concerned,
        [
            (&sla, &standard, &s),
            (&sla, &premium, &p),
            (&sla, &premium, &p),
            (&sla, &premium, &g),
            (&sla, &premium, &g),
            (&sla, &standard, &s),
        ]
    );
}

/// What the installation says for every SLA, the time within which the inbox should be sorted and how many
/// new tickets one address opens by e-mail: only what changed of the first, and no limit before and after the
/// second.
#[sqlx::test]
async fn changes_to_the_settings_of_slas_and_of_the_inbox_say_the_values(db: PgPool) {
    let api = Client::new(&db).await;
    let mut settings = api.get("/api/sla-settings").await;
    let (zone, percent) = (
        settings["time_zone"].clone(),
        settings["at_risk_below_percent"].clone(),
    );
    settings["time_zone"] = json!("Europe/Lisbon");
    settings["at_risk_below_percent"] = json!(30);
    for _ in 0..2 {
        done(&api, "PUT", "/api/sla-settings", settings.clone()).await;
    }
    let limit = json!({"limit": {"amount": 4, "unit": "hours"}});
    let none = json!({"limit": null});
    for limit in [&none, &limit, &limit, &none, &none] {
        done(&api, "PUT", "/api/inbox-time-limit", limit.clone()).await;
    }

    for limit in [20, 50, 50] {
        let uri = "/api/admin/mail/new-ticket-limit";
        done(&api, "PUT", uri, json!({ "limit": limit })).await;
    }

    let entries = settings_changed(&api).await;
    assert_eq!(
        changes(&entries),
        [
            (
                "sla_settings.changed",
                &json!({"time_zone": zone, "at_risk_below_percent": percent}),
                &json!({"time_zone": "Europe/Lisbon", "at_risk_below_percent": 30})
            ),
            ("inbox_time_limit.changed", &none, &limit),
            ("inbox_time_limit.changed", &limit, &none),
            (
                "new_ticket_limit.changed",
                &json!({"new_tickets_an_hour": 20}),
                &json!({"new_tickets_an_hour": 50})
            ),
        ]
    );
    assert_eq!(entries[0]["concerns"], "sla_settings");
    assert_eq!(entries[1]["concerns"], "inbox_time_limit");
    assert_eq!(entries[3]["concerns"], "new_ticket_limit");
}

/// A topic is named by its place in the list as it was, and its entries say where it was and is, by the
/// names it had then.
#[sqlx::test]
async fn changes_to_topics_say_what_they_were_before_and_after(db: PgPool) {
    let api = Client::new(&db).await;
    let made = async |body: Value| {
        let made = api
            .does("POST", "/api/topics", body, StatusCode::CREATED)
            .await;
        made["id"].as_str().unwrap().to_owned()
    };
    let names = |en: &str, it: &str| json!({"en": en, "it": it});
    let account = made(json!({"names": names("Account", "Utenza")})).await;
    let mail = made(json!({"names": names("Mail", "Posta"), "parent_id": account})).await;
    let uri = |what: &str| format!("/api/topics/{mail}/{what}");
    for _ in 0..2 {
        let body = json!({"names": names("E-mail", "Posta")});
        done(&api, "PUT", &uri("names"), body).await;
        done(&api, "PUT", &uri("parent"), json!({"parent_id": null})).await;
        let hidden = json!({"seen_by_requesters": false});
        done(&api, "PUT", &uri("seen-by-requesters"), hidden).await;
    }
    done(&api, "POST", &uri("retire"), Value::Null).await;
    done(&api, "POST", &uri("bring-back"), Value::Null).await;

    let entries = settings_changed(&api).await;
    let top = json!({"parent_id": null, "parent_path": null});
    let under = json!({"parent_id": account, "parent_path": "Account"});
    let created = |names: Value, place: &Value| {
        let mut created = place.clone();
        created["names"] = names;
        created["seen_by_requesters"] = json!(true);
        created
    };
    assert_eq!(
        changes(&entries),
        [
            (
                "topic.created",
                &Value::Null,
                &created(names("Account", "Utenza"), &top)
            ),
            (
                "topic.created",
                &Value::Null,
                &created(names("Mail", "Posta"), &under)
            ),
            (
                "topic.renamed",
                &json!({"names": {"en": "Mail"}}),
                &json!({"names": {"en": "E-mail"}})
            ),
            ("topic.moved", &under, &top),
            (
                "topic.visibility_changed",
                &json!({"seen_by_requesters": true}),
                &json!({"seen_by_requesters": false})
            ),
            (
                "topic.retired",
                &json!({"retired": false}),
                &json!({"retired": true})
            ),
            (
                "topic.brought_back",
                &json!({"retired": true}),
                &json!({"retired": false})
            ),
        ]
    );
    let paths: Vec<&Value> = entries.iter().map(|e| &e["concerns_name"]).collect();
    assert_eq!(
        paths,
        [
            "Account",
            "Account › Mail",
            "Account › Mail",
            "Account › E-mail",
            "E-mail",
            "E-mail",
            "E-mail"
        ]
    );
    assert!(
        entries[1..]
            .iter()
            .all(|entry| entry["concerns_id"] == mail)
    );
}

/// The topics that retiring one retires with it are in its entry, each by its place in the list, and not one
/// under it that was retired before, nor what is under that.
#[sqlx::test]
async fn a_topic_retired_says_which_ones_it_retired_with_it(db: PgPool) {
    let api = Client::new(&db).await;
    let made = async |name: &str, parent: Option<&str>| {
        let body = json!({"names": {"en": name, "it": name}, "parent_id": parent});
        let made = api
            .does("POST", "/api/topics", body, StatusCode::CREATED)
            .await;
        made["id"].as_str().unwrap().to_owned()
    };
    let retire = async |id: &str| {
        let uri = format!("/api/topics/{id}/retire");
        done(&api, "POST", &uri, Value::Null).await;
    };
    let account = made("Account", None).await;
    let unlock = made("Unlock", Some(&account)).await;
    let phone = made("By phone", Some(&unlock)).await;
    let password = made("Password", Some(&account)).await;
    let expired = made("Expired", Some(&password)).await;
    made("Printing", None).await;
    retire(&password).await;
    retire(&account).await;

    let entries = settings_changed(&api).await;
    let with_it = |topics: &[(&str, &str)]| -> Value {
        let one = |(id, path): &(&str, &str)| json!({"topic_id": id, "topic_path": path});
        json!({
            "retired": true,
            "retired_with_it": topics.iter().map(one).collect::<Value>(),
            "retired_with_it_count": topics.len(),
        })
    };
    let active = &json!({"retired": false});
    let under_password = &with_it(&[(&expired, "Account › Password › Expired")]);
    let under_account = &with_it(&[
        (&unlock, "Account › Unlock"),
        (&phone, "Account › Unlock › By phone"),
    ]);
    assert_eq!(
        changes(&entries)[6..],
        [
            ("topic.retired", active, under_password),
            ("topic.retired", active, under_account),
        ]
    );
}

/// Of many topics retired with one, the entry has the first 20 of the list and how many they are in all.
#[sqlx::test]
async fn a_topic_retired_with_many_names_the_first_and_counts_them_all(db: PgPool) {
    let api = Client::new(&db).await;
    let top: Uuid = sqlx::query_scalar(
        r#"INSERT INTO topics (id, names)
           VALUES (gen_random_uuid(), '{"en": "Account", "it": "Account"}') RETURNING id"#,
    )
    .fetch_one(&db)
    .await
    .unwrap();
    // From the last to the first.
    sqlx::query(
        "INSERT INTO topics (id, parent_id, names)
         SELECT gen_random_uuid(), $1, jsonb_build_object('en', name, 'it', name)
         FROM (SELECT to_char(n, 'FM00') AS name FROM generate_series(23, 1, -1) n)",
    )
    .bind(top)
    .execute(&db)
    .await
    .unwrap();
    done(
        &api,
        "POST",
        &format!("/api/topics/{top}/retire"),
        Value::Null,
    )
    .await;
    let entries = settings_changed(&api).await;
    let after = &entries.last().unwrap()["after"];
    assert_eq!(after["retired_with_it_count"], 23);
    let named = after["retired_with_it"].as_array().unwrap();
    let paths: Vec<&str> = named
        .iter()
        .map(|topic| topic["topic_path"].as_str().unwrap())
        .collect();
    let first: Vec<String> = (1..=20).map(|n| format!("Account › {n:02}")).collect();
    assert_eq!(paths, first);
}

/// The path of a topic whose names are long is cut in each of them, so that its own is always there.
#[sqlx::test]
async fn a_long_path_of_a_topic_has_each_of_its_names(db: PgPool) {
    let api = Client::new(&db).await;
    let mut parent = Value::Null;
    for character in ["a", "ò", "c"] {
        let name = character.repeat(100);
        let body = json!({"names": {"en": name, "it": name}, "parent_id": parent});
        let made = api
            .does("POST", "/api/topics", body, StatusCode::CREATED)
            .await;
        parent = made["id"].clone();
    }
    let entries = settings_changed(&api).await;
    let whole = |character: &str| character.repeat(100);
    let two = format!("{} › {}", whole("a"), whole("ò"));
    assert_eq!(entries[1]["concerns_name"], two);
    let three = ["a", "ò", "c"].map(|character| format!("{}…", character.repeat(82)));
    let three = three.join(" › ");
    assert_eq!(three.chars().count(), 255);
    assert_eq!(entries[2]["concerns_name"], three);
    assert_eq!(entries[2]["after"]["parent_path"], two);
}

/// An asset kind made and edited: only what an edit changed.
#[sqlx::test]
async fn changes_to_asset_kinds_say_what_they_were_before_and_after(db: PgPool) {
    let api = Client::new(&db).await;
    let laptop = json!({"name": " Laptop ", "moves_with_holder": true});
    let made = api
        .does("POST", "/api/asset-kinds", laptop, StatusCode::CREATED)
        .await;
    let uri = format!("/api/asset-kinds/{}", made["id"].as_str().unwrap());
    for _ in 0..2 {
        let body = json!({"name": "Notebook", "moves_with_holder": true, "icon": "laptop"});
        done(&api, "PUT", &uri, body).await;
    }

    let entries = settings_changed(&api).await;
    assert_eq!(
        changes(&entries),
        [
            (
                "asset_kind.created",
                &Value::Null,
                &json!({"moves_with_holder": true, "icon": "generic"})
            ),
            (
                "asset_kind.edited",
                &json!({"name": "Laptop", "icon": "generic"}),
                &json!({"name": "Notebook", "icon": "laptop"})
            ),
        ]
    );
    for entry in &entries {
        assert_eq!(entry["concerns"], "asset_kind");
        assert_eq!(entry["concerns_id"], made["id"]);
        assert_eq!(entry["concerns_name"], "Laptop");
    }
}

/// The order of the add-ons for live details is compared with the one that agents already have, so that
/// choosing that one, also for the first time, has no entry.
#[sqlx::test]
async fn a_change_of_the_order_for_live_details_says_both_orders(db: PgPool) {
    let api = Client::new(&db).await;
    for name in ["atlas", "watchtower"] {
        testing::addon(&db, name).await;
    }
    let order = "/api/admin/addons/live-details-order";
    let there = json!({"addons": ["atlas", "watchtower"]});
    let other = json!({"addons": ["watchtower", "atlas"]});
    for addons in [&there, &other, &other, &there] {
        done(&api, "PUT", order, addons.clone()).await;
    }
    let entries = settings_changed(&api).await;
    let changed = "live_details_order.changed";
    assert_eq!(
        changes(&entries),
        [(changed, &there, &other), (changed, &other, &there)]
    );
    assert_eq!(entries[0]["concerns"], "live_details_order");
}

/// An add-on gives its display name itself: the entry is by the add-on it concerns, from the address it
/// asks from. The name it has already, which it gives each time it starts, has none.
#[sqlx::test]
async fn the_display_name_an_add_on_gives_itself_is_recorded_once(db: PgPool) {
    let api = Client::new(&db).await;
    let watchtower = super::addon(&db, &api, "watchtower", &[NAMES_WRITE]).await;
    let written = all_entries(&api).await.len();
    for name in [
        json!(null),
        json!("Watchtower"),
        json!(" Watchtower "),
        json!("Watch Tower"),
        json!(null),
        json!(null),
    ] {
        let body = json!({"display_name": name});
        done(&watchtower, "PUT", "/api/addon/display-name", body).await;
    }
    let entries = all_entries(&api).await.split_off(written);
    let kind = "addon.display_name_changed";
    let named = |name: Value| json!({"display_name": name});
    let [none, first, second] = [json!(null), json!("Watchtower"), json!("Watch Tower")].map(named);
    assert_eq!(
        changes(&entries),
        [
            (kind, &none, &first),
            (kind, &first, &second),
            (kind, &second, &none)
        ]
    );
    for entry in &entries {
        assert_eq!(entry["by_whom"], "addon");
        assert_eq!(entry["by_agent_id"], Value::Null);
        assert_eq!(entry["by_name"], Value::Null);
        assert_eq!(entry["address"], "192.0.2.1");
        assert_eq!(entry["concerns"], "addon");
        assert_eq!(entry["concerns_name"], "watchtower");
        assert_eq!(entry["category"], "configuration");
    }
}

/// An SLA that no test needs to make: only the entries that name it.
fn an_sla() -> Concerned {
    Concerned::Sla(NamedSla {
        id: Uuid::new_v4(),
        name: "Premium".into(),
    })
}

/// Category and severity narrow the record with the other filters and with each other, on the page and in
/// the file, whose entry says them; what is neither is refused with a sentence.
#[sqlx::test]
async fn category_and_severity_filter_with_the_other_filters(db: PgPool) {
    let record = Record::new(db).await;
    record.of_march().await;
    let line = Actor::command_line();
    let ada = Actor::for_tests(record.ada, crate::roles::Grant::command_line());
    let sla = an_sla();
    let (retired, renamed) = (
        What::SlaRetired,
        What::SlaRenamed {
            before: "Gold",
            after: "Premium",
        },
    );
    record
        .has("2026-03-07T09:00:00Z", &ada, retired, &sla)
        .await;
    record
        .has("2026-03-08T09:00:00Z", &line, renamed, &sla)
        .await;
    record.desk.at("2026-04-01T09:00:00Z");
    let admin = record.desk.admin().await;
    let march = "from=2026-03-01&to=2026-03-31";
    let ada = record.ada;
    for (query, days) in [
        ("category=configuration".to_owned(), vec![8, 7]),
        ("category=security".into(), vec![6, 5, 4, 3, 2]),
        ("category=tickets".into(), vec![]),
        ("category=operation".into(), vec![]),
        ("severity=notice".into(), vec![8, 7, 6, 5]),
        ("severity=warning".into(), vec![4, 3]),
        ("severity=informational".into(), vec![2]),
        ("severity=critical".into(), vec![]),
        ("severity=notice&category=security".into(), vec![6, 5]),
        ("severity=warning&category=configuration".into(), vec![]),
        (format!("severity=notice&by={ada}"), vec![7, 5]),
        (
            format!(
                "severity=notice&by={ada}&category=configuration&concerns=sla&kind=sla.retired"
            ),
            vec![7],
        ),
        ("category=&severity=%20".into(), vec![8, 7, 6, 5, 4, 3, 2]),
    ] {
        let day = |at: &str| at[8..10].parse::<u32>().unwrap();
        let page = admin.get(&format!("{RECORD}?{march}&{query}")).await;
        let entries = page["entries"].as_array().unwrap();
        let shown: Vec<u32> = entries
            .iter()
            .map(|entry| day(entry["at"].as_str().unwrap()))
            .collect();
        assert_eq!(shown, days, "{query}");
        let file = File::at(&admin, &format!("{RECORD}/export?{march}&{query}")).await;
        let exported: Vec<u32> = file.column("at").iter().map(|at| day(at)).collect();
        assert_eq!(exported, days, "{query}");
    }

    let category = "The category must be security, configuration, tickets or operation.";
    let severity = "The severity must be critical, error, warning, notice or informational.";
    for (query, why) in [
        ("category=settings", category),
        ("severity=6", severity),
        ("severity=emergency", severity),
    ] {
        for uri in [RECORD.to_owned(), format!("{RECORD}/export")] {
            let answer = admin.call("GET", &format!("{uri}?{query}"), None).await;
            let refused = (StatusCode::BAD_REQUEST, json!({"error": why}));
            assert_eq!(answer, refused, "{uri} {query}");
        }
    }
}

/// The values of a setting are read in a cell of the file as those of the other entries are.
#[sqlx::test]
async fn the_file_tells_the_values_of_a_setting_without_the_signs_of_json(db: PgPool) {
    let api = Client::new(&db).await;
    let sla = make(
        &api,
        "Standard",
        json!({
            "coverage": [{"day": "monday", "opens": "08:30", "closes": "18:00"}],
            "national_holidays_closed": false,
            "times": {"normal": {"solution": {"amount": 4, "unit": "hours"}}},
        }),
    )
    .await;
    let limit = json!({"limit": {"amount": 4, "unit": "hours"}});
    done(&api, "PUT", "/api/inbox-time-limit", limit).await;
    let names = json!({"names": {"en": "Mail (old)", "it": "Posta"}});
    done(&api, "POST", "/api/topics", names).await;
    let file = File::at(&api, &format!("{RECORD}/export")).await;
    let after = file.column("after");
    assert_eq!(
        after[0],
        "names: (en: \"Mail (old)\", it: Posta); parent_id: ; parent_path: ; seen_by_requesters: true"
    );
    assert_eq!(after[1], "limit: (amount: 4, unit: hours)");
    assert!(
        after[2].contains("coverage: (closes: 18:00, day: monday, opens: 08:30); "),
        "{}",
        after[2]
    );
    assert_eq!(file.column("concerns_id")[2], sla);
}

/// An entry of security, of a failed sign-in, and one of configuration, of an SLA retired, at the time of
/// `api`'s clock.
async fn one_of_each(api: &Client) {
    let by = &Actor::command_line();
    let clock = &api.state.clock;
    let failed = What::SignInFailed(SignInMethod::Password);
    for (what, concerned) in [(failed, Concerned::Unknown), (What::SlaRetired, an_sla())] {
        security_record::write(&api.state.db, Recording { by, clock }, what, &concerned)
            .await
            .unwrap()
            .log();
    }
}

/// The instants of the entries of `category` that `api` reads.
async fn of_category(api: &Client, category: &str) -> Vec<Value> {
    let page = api.get(&format!("{RECORD}?category={category}")).await;
    let entries = page["entries"].as_array().unwrap();
    entries
        .iter()
        .filter(|entry| entry["kind"] != "security_record.retention_changed")
        .map(|entry| entry["at"].clone())
        .collect()
}

/// A core that comes upon another's batch leaves it the entries of every category, also when the other has
/// ended its batch by the time the next category would be looked at.
#[sqlx::test]
async fn a_round_that_comes_upon_another_s_removes_nothing_of_any_category(db: PgPool) {
    let mut api = Client::new(&db).await;
    let clock = Clock::test();
    clock.set_back(400 * DAY);
    api.state.clock = clock.clone();
    one_of_each(&api).await;
    clock.advance(400 * DAY);
    let mut other = db.begin().await.unwrap();
    take_the_turn(&mut other, SECURITY_RECORD_REMOVAL)
        .await
        .unwrap();

    // The round has one connection, and gives it back after each batch to whoever asked for it first: so the
    // other's batch ends right after the round's first one.
    let one = db.options().clone().max_connections(1).min_connections(0);
    let one = one.connect_with((*db.connect_options()).clone());
    let one = one.await.unwrap();
    let held = one.acquire().await.unwrap();
    tokio::join!(
        biased;
        remove_past(&one, &clock),
        async {
            let after_the_first = one.acquire().await.unwrap();
            other.rollback().await.unwrap();
            drop(after_the_first);
        },
        async { drop(held) },
    );
    for category in ["security", "configuration"] {
        assert_eq!(of_category(&api, category).await.len(), 1, "{category}");
    }
    remove_past(&one, &clock).await;
    for category in ["security", "configuration"] {
        assert_eq!(of_category(&api, category).await.len(), 0, "{category}");
    }
}

/// Each time removes its own entries and no other: three months those of configuration, to the second, and
/// twelve those of security. A shorter time of either counts and removes only its own.
#[sqlx::test]
async fn each_retention_time_removes_its_own_entries_only(db: PgPool) {
    let mut api = Client::new(&db).await;
    let at = "2023-01-15T10:00:00Z";
    let clock = Clock::test();
    clock.set_back((clock.now() - instant(&json!(at))).unsigned_abs());
    api.state.clock = clock.clone();
    let both = json!({"months": 12, "other_entries_months": 3});
    assert_eq!(api.get(RETENTION).await, both);
    one_of_each(&api).await;

    let until = |instant: time::OffsetDateTime| (instant - clock.now()).unsigned_abs();
    clock.advance(until(instant(&json!("2023-04-15T10:00:00Z"))));
    clock.set_back(Duration::from_secs(1));
    remove_past(&db, &clock).await;
    assert_eq!(of_category(&api, "configuration").await, [json!(at)]);
    clock.advance(Duration::from_secs(1));
    remove_past(&db, &clock).await;
    assert_eq!(of_category(&api, "configuration").await, [] as [Value; 0]);
    assert_eq!(of_category(&api, "security").await, [json!(at)]);

    one_of_each(&api).await;
    clock.advance(240 * DAY);
    one_of_each(&api).await;
    clock.advance(40 * DAY);
    let removes = async |months: i32, entries: &str| {
        let uri = format!("{RETENTION}/{months}?entries={entries}");
        api.get(&uri).await["removes"].clone()
    };
    // Of January, April and December 2023; that of January of configuration is gone, and that it was
    // removed is told in April.
    assert_eq!(removes(6, "security").await, 2);
    assert_eq!(removes(6, "others").await, 2);
    assert_eq!(removes(1, "others").await, 3);
    let uri = format!("{RETENTION}/6");
    assert_eq!(api.get(&uri).await["removes"], 2, "of security unless said");
    let shorter = json!({"months": 1, "entries": "others", "removes": 1});
    let (status, refused) = api.call("PUT", RETENTION, Some(shorter)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["code"], "retention_not_confirmed");
    let why = refused["error"].as_str().unwrap();
    assert!(why.contains(" for 1 month, less than now"), "{why}");
    let shorter = json!({"months": 1, "entries": "others", "removes": 3});
    done(&api, "PUT", RETENTION, shorter).await;
    let both = json!({"months": 12, "other_entries_months": 1});
    assert_eq!(api.get(RETENTION).await, both);
    remove_past(&db, &clock).await;
    assert_eq!(of_category(&api, "configuration").await, [] as [Value; 0]);
    assert_eq!(of_category(&api, "security").await.len(), 2, "of a year");
    let mut entries = all_entries(&api).await;
    entries.retain(|entry| entry["kind"] == "security_record.retention_changed");
    let [entry] = &entries[..] else {
        panic!("one change: {entries:?}");
    };
    assert_eq!(entry["category"], "security");
    assert_eq!(
        entry["before"],
        json!({"other_entries_retention_months": 3})
    );
    assert_eq!(entry["after"], json!({"other_entries_retention_months": 1}));
}

/// The database deletes no entry before the time of its category, whoever asks: one of security older than
/// the time of the others, and one of the others that is not, stay. It keeps the limits of the time too.
#[sqlx::test]
async fn the_database_keeps_each_entry_for_the_time_of_its_category(db: PgPool) {
    let mut api = Client::new(&db).await;
    let clock = Clock::test();
    api.state.clock = clock.clone();
    // As the database's own clock has it, five months ago.
    clock.set_back(1000 * DAY);
    clock.advance((time::OffsetDateTime::now_utc() - clock.now()).unsigned_abs() - 150 * DAY);
    one_of_each(&api).await;
    clock.advance(100 * DAY);
    one_of_each(&api).await;
    let delete = async |condition: &str| {
        let deleted = format!("DELETE FROM security_record WHERE {condition}");
        let deleted = sqlx::query(sqlx::AssertSqlSafe(deleted));
        match deleted.execute(&db).await {
            Ok(deleted) => Ok(deleted.rows_affected()),
            Err(error) => Err(error.as_database_error().unwrap().message().to_owned()),
        }
    };
    for condition in [
        "category = 'security'",
        "category = 'configuration'",
        "at < now() - interval '4 months'",
    ] {
        let refused = delete(condition).await.unwrap_err();
        assert!(
            refused.contains("nor deleted before"),
            "{condition}: {refused}"
        );
    }
    let past = "category = 'configuration' AND at < now() - interval '4 months'";
    assert_eq!(delete(past).await, Ok(1));
    // Nor is an entry of security made one of the others.
    let changed = "UPDATE security_record SET category = 'configuration'";
    assert!(sqlx::query(changed).execute(&db).await.is_err());

    for months in [0, 25] {
        let sentence = "The entries that are not of security are kept for 1 to 24 months.";
        let body = json!({"months": months, "entries": "others", "removes": 100});
        let answer = api.call("PUT", RETENTION, Some(body)).await;
        assert_eq!(answer, (StatusCode::CONFLICT, json!({"error": sentence})));
        let written = "UPDATE installation_settings SET other_entries_retention_months = $1";
        assert!(
            sqlx::query(written)
                .bind(months)
                .execute(&db)
                .await
                .is_err()
        );
    }
    for months in [24, 1] {
        let body = json!({"months": months, "entries": "others", "removes": 100});
        done(&api, "PUT", RETENTION, body).await;
        assert_eq!(api.get(RETENTION).await["other_entries_months"], months);
    }
}

/// The upgrade makes security of the entries there, changes nothing else of them and does not write them
/// again; what waits for the syslog server still waits, and the server is sent the configuration too.
#[sqlx::test(migrations = false)]
async fn after_the_upgrade_the_entries_there_are_of_security_and_as_they_were(db: PgPool) {
    let migrator = before_the_upgrade(&db, "security record categories").await;
    for statement in [
        "INSERT INTO security_record (id, at, kind, by_whom, address, concerns, sign_in_method)
         SELECT gen_random_uuid(), now() - n * interval '1 day', 'agent.sign_in_failed', 'nobody',
                '203.0.113.7', 'unknown_account', 'password'
         FROM generate_series(1, 3) n",
        "INSERT INTO security_record (id, at, kind, by_whom, concerns, before, after)
         VALUES (gen_random_uuid(), now(), 'security_record.retention_changed', 'command_line',
                 'security_record', '{\"retention_months\": 12}', '{\"retention_months\": 24}')",
        "INSERT INTO syslog_server (setup_id, host, port, encrypted, lowest_severity)
         VALUES (gen_random_uuid(), 'logs.invalid', 6514, true, 6)",
        "INSERT INTO security_record_to_send (at, entry_id, setup_id)
         SELECT e.at, e.id, s.setup_id FROM security_record e, syslog_server s",
    ] {
        sqlx::query(statement).execute(&db).await.unwrap();
    }
    // Where each row is in the table's file, which writing it again would change, and all it holds but for
    // the columns that came since.
    let rows = async || -> Vec<(String, Value)> {
        sqlx::query_as(
            "SELECT pg_relation_filenode('security_record') || ' ' || ctid::text,
                    to_jsonb(e) - 'category' - 'known_browser' FROM security_record e ORDER BY at",
        )
        .fetch_all(&db)
        .await
        .unwrap()
    };
    let before = rows().await;
    migrator.run(&db).await.unwrap();
    assert_eq!(rows().await, before);

    let api = Client::new(&db).await;
    let entries = all_entries(&api).await;
    assert_eq!(entries.len(), 4);
    assert!(entries.iter().all(|entry| entry["category"] == "security"));
    assert_eq!(told(&entries)[3].0, "security_record.retention_changed");
    let sent = api.get("/api/admin/security-record/syslog-server").await;
    let usual = json!(["security", "configuration", "operation"]);
    assert_eq!(sent["syslog_server"]["categories"], usual);
    let waiting = "SELECT count(*) FROM security_record_to_send";
    let waiting: i64 = sqlx::query_scalar(waiting).fetch_one(&db).await.unwrap();
    assert_eq!(waiting, 4);

    // Those of security are still held to their kinds, and to their time.
    let as_security = "INSERT INTO security_record (id, at, category, kind, by_whom, concerns,
                                                    concerns_id, concerns_name)
                       VALUES (gen_random_uuid(), now(), $1, 'sla.retired', 'command_line', 'sla',
                               gen_random_uuid(), 'Premium')";
    for (category, taken) in [
        ("security", false),
        ("tickets", false),
        ("configuration", true),
    ] {
        let written = sqlx::query(as_security).bind(category).execute(&db).await;
        assert_eq!(written.is_ok(), taken, "{category}");
    }
    let deleted = "DELETE FROM security_record WHERE category = 'security'";
    assert!(sqlx::query(deleted).execute(&db).await.is_err());
}

/// A core of the version before, at work until this one takes its place, writes its entries, of security, and
/// sets up a syslog server, which is sent the usual categories.
#[sqlx::test]
async fn a_core_of_the_version_before_still_writes_its_entries(db: PgPool) {
    for as_it_did in [
        "INSERT INTO security_record (id, at, kind, by_whom, address, concerns, sign_in_method)
         VALUES (gen_random_uuid(), now(), 'agent.sign_in_failed', 'nobody', '203.0.113.7',
                 'unknown_account', 'password')",
        "INSERT INTO syslog_server (setup_id, host, port, encrypted, lowest_severity)
         VALUES (gen_random_uuid(), 'logs.invalid', 6514, true, 6)",
    ] {
        sqlx::query(as_it_did).execute(&db).await.unwrap();
    }
    let api = Client::new(&db).await;
    let entries = all_entries(&api).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["category"], "security");
    let sent = api.get("/api/admin/security-record/syslog-server").await;
    let usual = json!(["security", "configuration", "operation"]);
    assert_eq!(sent["syslog_server"]["categories"], usual);
}
