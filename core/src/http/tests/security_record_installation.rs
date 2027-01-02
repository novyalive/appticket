//! What the security record tells of changes to add-ons and to the settings of the installation that
//! decide how people sign in and what is shown of agents (docs/domain-rules.md, "Security record"), read
//! back through the API.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::security_record::{all_entries, go_away_while_it_waits, refuse_entries, told};
use super::security_record_changes::{access, changes};
use super::security_record_commands::{CUSTOMERS_PROVIDER, STAFF_PROVIDER, run};
use super::{Client, Logs};
use crate::actor::Actor;
use crate::auth::SessionLimits;
use crate::cli::AddonCommand;
use crate::testing;

const OK: StatusCode = StatusCode::NO_CONTENT;

async fn command(db: &PgPool, command: AddonCommand) {
    crate::cli::addon(db, command, &mut std::io::sink())
        .await
        .unwrap();
}

/// An add-on registered, given another URL, switched off and on and issued new secrets, with what it was
/// before and after: the secrets are only said to be issued, and are neither in the entries nor in the
/// core's log, and nor is what of a URL may be one.
#[sqlx::test]
async fn changes_to_an_add_on_say_what_it_was_and_hold_no_secret(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let registered = crate::addons::register(
        &db,
        crate::security_record::Recording::command_line(),
        "watchtower",
        "https://core:first-secret@watchtower.example.com/hd/?key=second-secret",
        &["message.received".into()],
        &["tickets:read".into(), "tickets:write".into()],
        None,
    )
    .await
    .unwrap();
    let uri = |what: &str| format!("/api/admin/addons/watchtower/{what}");
    let url = json!({"url": "http://192.0.2.20:8090/#third-secret"});
    api.does("PUT", &uri("url"), url, OK).await;
    api.does("PUT", &uri("enabled"), json!({"enabled": false}), OK)
        .await;
    api.does("PUT", &uri("enabled"), json!({"enabled": true}), OK)
        .await;
    let issued = crate::addons::new_token(
        &db,
        crate::security_record::Recording::command_line(),
        "watchtower",
        None,
    )
    .await
    .unwrap();

    let entries = all_entries(&api).await;
    let nothing = Value::Null;
    let switched = |on: bool| json!({"enabled": on});
    assert_eq!(
        changes(&entries),
        [
            (
                "addon.registered",
                &nothing,
                &json!({
                    "url": "https://watchtower.example.com/hd",
                    "events": ["message.received"],
                    "scopes": ["tickets:read", "tickets:write"],
                    "enabled": true,
                    "token": "issued",
                    "event_secret": "issued",
                })
            ),
            (
                "addon.url_changed",
                &json!({"url": "https://watchtower.example.com/hd"}),
                &json!({"url": "http://192.0.2.20:8090"})
            ),
            ("addon.switched_off", &switched(true), &switched(false)),
            ("addon.switched_on", &switched(false), &switched(true)),
            (
                "addon.secrets_issued",
                &nothing,
                &json!({"token": "issued", "event_secret": "issued"})
            ),
        ]
    );
    let line = "command_line";
    let who: Vec<&str> = told(&entries).iter().map(|(_, who, _)| *who).collect();
    assert_eq!(who, [line, "marco", "marco", "marco", line]);
    for entry in &entries {
        assert_eq!(entry["concerns"], "addon");
        assert_eq!(entry["concerns_id"], json!(registered.id));
        assert_eq!(entry["concerns_name"], "watchtower");
    }
    assert_eq!(entries[1]["address"], "192.0.2.1");
    let record = json!(entries).to_string();
    let log = logs.text();
    assert_eq!(log.matches("security record").count(), 5, "{log}");
    for secret in [
        "first-secret",
        "second-secret",
        "third-secret",
        "core:",
        &registered.token,
        &registered.event_secret,
        &issued.token,
        &issued.event_secret,
    ] {
        assert!(!record.contains(secret), "{secret}: {record}");
        assert!(!log.contains(secret), "{secret}: {log}");
    }
}

/// A URL that changes only in what the record does not keep has its entry all the same, and so has the
/// change of one that cannot be read, of which nothing is said. Where nothing changes there is none.
#[sqlx::test]
async fn a_url_that_changes_only_in_its_secret_is_recorded_without_it(db: PgPool) {
    let api = Client::new(&db).await;
    testing::addon_at(&db, "watchtower", "https://core:one@watchtower.example.com").await;
    let written = all_entries(&api).await.len();
    let set = async |url: &str| {
        let uri = "/api/admin/addons/watchtower/url";
        api.does("PUT", uri, json!({"url": url}), OK).await;
    };
    set("https://core:one@watchtower.example.com/").await;
    set("https://core:two@watchtower.example.com").await;
    set("https://watchtower.example.com?key=three").await;
    sqlx::query("UPDATE addons SET url = 'core:four@watchtower'")
        .execute(&db)
        .await
        .unwrap();
    set("https://watchtower.example.com").await;

    let entries = all_entries(&api).await.split_off(written);
    let kept = json!({"url": "https://watchtower.example.com"});
    let kind = "addon.url_changed";
    assert_eq!(
        changes(&entries),
        [
            (kind, &kept, &kept),
            (kind, &kept, &kept),
            (kind, &json!({"url": null}), &kept),
        ]
    );
}

/// Where a `/`, `\`, `?` or `#` of a user name or password is not written as it has to be in a URL, the rest of
/// it is after the host: such a URL is refused without being repeated, and the entry of the change of one
/// the add-on has from before holds nothing of it.
#[sqlx::test]
async fn nothing_of_a_mistyped_password_is_in_an_entry_or_a_refusal(db: PgPool) {
    let api = Client::new(&db).await;
    testing::addon_at(&db, "watchtower", "https://watchtower.example.com").await;
    let mistyped = [
        "http://watch:12/s3cret@watchtower.example.com",
        "http://s3cret/x@watchtower.example.com",
        r"http://watch:12\s3cret@watchtower.example.com",
        "http://watch:12?s3cret@watchtower.example.com",
        "http://s3cret#x@watchtower.example.com",
        "http://watch:12/s3cret%40watchtower.example.com",
        "http://watch:s3cret/x@watchtower.example.com",
    ];
    let uri = "/api/admin/addons/watchtower/url";
    for url in mistyped {
        let written = all_entries(&api).await.len();
        let (status, refused) = api.call("PUT", uri, Some(json!({"url": url}))).await;
        assert_eq!(status, StatusCode::CONFLICT, "{url}");
        assert!(!refused.to_string().contains("s3cret"), "{refused}");
        assert_eq!(all_entries(&api).await.len(), written, "{url}");

        sqlx::query("UPDATE addons SET url = $1")
            .bind(url)
            .execute(&db)
            .await
            .unwrap();
        let right = json!({"url": "https://watchtower.example.com"});
        api.does("PUT", uri, right.clone(), OK).await;
        let entries = all_entries(&api).await.split_off(written);
        assert_eq!(
            changes(&entries),
            [("addon.url_changed", &json!({"url": null}), &right)],
            "{url}"
        );
    }
    // In its place, whatever it holds is written as a URL has it.
    let escaped = json!({"url": "http://core:s3%2Fcr%40et@watchtower.example.com/hd"});
    api.does("PUT", uri, escaped, OK).await;
    let entries = all_entries(&api).await;
    let kept = json!({"url": "http://watchtower.example.com/hd"});
    assert_eq!(entries.last().unwrap()["after"], kept);
}

/// Of two changes of an add-on at once, the later one says what the earlier one left; and of two that ask
/// for the same, one changes it.
#[sqlx::test]
async fn changes_of_an_add_on_at_once_say_each_what_it_changed(db: PgPool) {
    let api = Client::new(&db).await;
    testing::addon_at(&db, "watchtower", "https://one.example.com").await;
    let written = all_entries(&api).await.len();
    let at_once = async |uri: &str, bodies: [Value; 2]| {
        let mut holder = db.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM addons FOR UPDATE")
            .execute(&mut *holder)
            .await
            .unwrap();
        let [one, other] = bodies.map(|body| api.call("PUT", uri, Some(body)));
        let release = async {
            assert!(testing::statements_wait_for_locks(&db, 2).await);
            holder.commit().await.unwrap();
        };
        let (one, other, ()) = tokio::join!(one, other, release);
        assert_eq!((one.0, other.0), (OK, OK));
    };
    let url = |url: &str| json!({"url": url});
    let (two, three) = (
        url("https://two.example.com"),
        url("https://three.example.com"),
    );
    at_once("/api/admin/addons/watchtower/url", [two, three]).await;
    let off = || json!({"enabled": false});
    at_once("/api/admin/addons/watchtower/enabled", [off(), off()]).await;

    let entries = all_entries(&api).await.split_off(written);
    assert_eq!(entries.len(), 3, "{entries:?}");
    assert_eq!(entries[0]["before"], url("https://one.example.com"));
    assert_eq!(entries[1]["before"], entries[0]["after"]);
    assert_eq!(entries[2]["kind"], "addon.switched_off");
}

/// What a change of an add-on or of figures per agent began is done to its end when whoever asked goes
/// away before the answer, and its entry has its line in the core's log.
#[sqlx::test]
async fn a_change_whose_client_goes_away_is_recorded_all_the_same(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    testing::addon(&db, "watchtower").await;
    let written = all_entries(&api).await.len();
    for (uri, body) in [
        (
            "/api/admin/addons/watchtower/url",
            json!({"url": "https://watchtower.example.com"}),
        ),
        (
            "/api/admin/addons/watchtower/enabled",
            json!({"enabled": false}),
        ),
        (
            "/api/figures-per-agent",
            json!({"on": true, "acknowledged": true}),
        ),
    ] {
        let mut holder = db.begin().await.unwrap();
        sqlx::query("LOCK TABLE security_record IN SHARE MODE")
            .execute(&mut *holder)
            .await
            .unwrap();
        go_away_while_it_waits(&api, holder, api.call("PUT", uri, Some(body))).await;
    }
    let entries = all_entries(&api).await.split_off(written);
    assert_eq!(
        told(&entries),
        [
            ("addon.url_changed", "marco", "watchtower"),
            ("addon.switched_off", "marco", "watchtower"),
            ("figures_per_agent.turned_on", "marco", "figures_per_agent"),
        ]
    );
    let log = logs.text();
    for entry in &entries {
        let id = entry["id"].as_str().unwrap();
        assert_eq!(log.matches(&format!("entry={id}")).count(), 1, "{log}");
    }
}

/// Figures per agent turned on and off are in the security record beside the record they have.
#[sqlx::test]
async fn figures_per_agent_turned_on_or_off_are_in_both_records(db: PgPool) {
    let api = Client::new(&db).await;
    let figures = "/api/figures-per-agent";
    let on = json!({"on": true, "acknowledged": true});
    let unread = json!({"on": true});
    api.does("PUT", figures, unread, StatusCode::CONFLICT).await;
    api.does("PUT", figures, on, OK).await;
    api.does("PUT", figures, json!({"on": false}), OK).await;

    let entries = all_entries(&api).await;
    let (off, on) = (json!({"on": false}), json!({"on": true}));
    assert_eq!(
        changes(&entries),
        [
            ("figures_per_agent.turned_on", &off, &on),
            ("figures_per_agent.turned_off", &on, &off),
        ]
    );
    for entry in &entries {
        assert_eq!(entry["by_agent_id"], json!(api.agent));
        assert_eq!(entry["address"], "192.0.2.1");
        assert_eq!(entry["concerns"], "figures_per_agent");
    }
    let own = api.get("/api/figures-per-agent/record").await;
    assert_eq!(own.as_array().unwrap().len(), 2);
}

/// Opens `count` portal sessions with an e-mail link at the time of `limits`.
async fn portal_sessions(db: &PgPool, limits: &SessionLimits, count: usize) {
    let brightfield = testing::customer(db, "Brightfield").await;
    let ada = testing::requester(db, brightfield, super::ADA).await;
    for _ in 0..count {
        crate::portal::open_session(db, ada, super::ADA, limits.now())
            .await
            .unwrap();
    }
}

/// The settings of how people sign in, switched off and on, with what they were; what was already off
/// ends only the sessions there still are, and says so.
#[sqlx::test]
async fn the_ways_to_sign_in_switched_off_and_on_are_recorded(db: PgPool) {
    let api = Client::new(&db).await;
    sqlx::query("UPDATE agent_sessions SET opened_with = 'openid_connect'")
        .execute(&db)
        .await
        .unwrap();
    let by = crate::security_record::Recording::command_line();
    crate::local_sign_in::switch_off(&db, by, &SessionLimits::for_tests(), true)
        .await
        .unwrap();
    crate::local_sign_in::switch_on(&db, by).await.unwrap();
    crate::email_link::switch_off(&db, by, &SessionLimits::for_tests(), true)
        .await
        .unwrap();
    // As while no identity provider for requesters is configured.
    portal_sessions(&db, &SessionLimits::for_tests(), 2).await;
    crate::email_link::switch_off(&db, by, &SessionLimits::for_tests(), true)
        .await
        .unwrap();
    crate::email_link::switch_on(&db, by).await.unwrap();

    let entries = all_entries(&api).await;
    let (off, on, nothing) = (json!({"on": false}), json!({"on": true}), Value::Null);
    assert_eq!(
        changes(&entries),
        [
            ("local_sign_in.switched_off", &on, &off),
            ("local_sign_in.switched_on", &off, &on),
            ("portal_email_link.switched_off", &on, &off),
            (
                "portal_email_link.sessions_ended",
                &nothing,
                &json!({"sessions_ended": 2})
            ),
            ("portal_email_link.switched_on", &off, &on),
        ]
    );
    for entry in &entries {
        assert_eq!(entry["by_whom"], "command_line");
        assert_eq!(entry["concerns_id"], nothing);
        assert_eq!(entry["concerns_name"], nothing);
    }
}

/// Opens a session of `agent` with a local password at `at`, also with local sign-in off once the
/// triggers of the sessions are, as in a restored database.
async fn password_session(db: &PgPool, agent: uuid::Uuid, at: time::OffsetDateTime) {
    sqlx::query(
        "INSERT INTO agent_sessions (token_hash, agent_id, opened_with, created_at, last_active_at)
         VALUES (gen_random_uuid()::text::bytea, $1, 'password', $2, $2)",
    )
    .bind(agent)
    .bind(at)
    .execute(db)
    .await
    .unwrap();
}

/// `hd sign-in … off` where that way to sign in is off already ends the sessions there still are, and
/// counts those still open by the limits the core has, which the command takes as `serve` does.
#[sqlx::test]
async fn a_command_counts_the_sessions_still_open_by_the_limits_of_the_core(db: PgPool) {
    let api = Client::new(&db).await;
    portal_sessions(&db, &SessionLimits::for_tests(), 0).await;
    let ada: uuid::Uuid = sqlx::query_scalar("SELECT requester_id FROM requester_addresses")
        .fetch_one(&db)
        .await
        .unwrap();
    sqlx::raw_sql(
        "UPDATE agent_sessions SET opened_with = 'openid_connect';
         ALTER TABLE agent_sessions DISABLE TRIGGER USER;
         UPDATE installation_settings SET local_sign_in = false, portal_email_link = false",
    )
    .execute(&db)
    .await
    .unwrap();
    let minutes_ago = |minutes| time::OffsetDateTime::now_utc() - time::Duration::minutes(minutes);
    for (way, provider, kind) in [
        ("local", STAFF_PROVIDER, "local_sign_in.sessions_ended"),
        (
            "email-link",
            CUSTOMERS_PROVIDER,
            "portal_email_link.sessions_ended",
        ),
    ] {
        for (limits, open) in [
            (&[][..], 2),
            (&["--session-idle-minutes", "15"], 1),
            (&["--session-idle-minutes", "5"], 0),
        ] {
            for minutes in [10, 20, 90] {
                let at = minutes_ago(minutes);
                if way == "local" {
                    password_session(&db, api.agent, at).await;
                } else {
                    crate::portal::open_session(&db, ada, super::ADA, at)
                        .await
                        .unwrap();
                }
            }
            let written = all_entries(&api).await.len();
            let off = [&["sign-in", way, "off"], provider, limits].concat();
            run(&db, &off).await.unwrap();
            let entries = all_entries(&api).await.split_off(written);
            let told: Vec<_> = changes(&entries)
                .into_iter()
                .map(|(kind, _, after)| (kind, after["sessions_ended"].as_i64().unwrap()))
                .collect();
            let expected: &[_] = if open > 0 { &[(kind, open)] } else { &[] };
            assert_eq!(told, expected, "{off:?}");
        }
    }
}

/// The core that starts with a way to sign in off says that it ended the sessions still open that were
/// opened that way, and how many: not those that had ended on their own. A start that ends none leaves no
/// entry, and of several cores that start together each session is counted by one. When the entry cannot
/// be written, no session ends.
#[sqlx::test]
async fn the_sessions_the_core_ends_at_its_start_are_recorded_as_ended_by_it(db: PgPool) {
    let api = Client::new(&db).await;
    let limits = SessionLimits::for_tests();
    portal_sessions(&db, &limits, 1).await;
    // Past the time without activity: that session has ended on its own.
    limits.clock().advance(Duration::from_secs(61 * 60));
    let ada: uuid::Uuid = sqlx::query_scalar("SELECT requester_id FROM requester_addresses")
        .fetch_one(&db)
        .await
        .unwrap();
    for _ in 0..3 {
        crate::portal::open_session(&db, ada, super::ADA, limits.now())
            .await
            .unwrap();
    }
    sqlx::raw_sql(
        "UPDATE agent_sessions SET opened_with = 'openid_connect';
         ALTER TABLE agent_sessions DISABLE TRIGGER USER;
         UPDATE installation_settings SET local_sign_in = false, portal_email_link = false",
    )
    .execute(&db)
    .await
    .unwrap();
    // Sessions of agents with a password that outlived the switch.
    for minutes in [1, 2, 90] {
        let at = limits.now() - time::Duration::minutes(minutes);
        password_session(&db, api.agent, at).await;
    }

    let core = Actor::core();
    let start = async || {
        let by = testing::recording(&core);
        crate::local_sign_in::at_startup(&db, by, &limits, true).await?;
        crate::email_link::at_startup(&db, by, &limits, true).await?;
        crate::error::Result::Ok(())
    };
    let sessions = async || -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM agent_sessions), (SELECT count(*) FROM requester_sessions)",
        )
        .fetch_one(&db)
        .await
        .unwrap()
    };
    let (before, there) = (access(&db).await, sessions().await);
    refuse_entries(&db, true).await;
    assert!(start().await.is_err());
    refuse_entries(&db, false).await;
    assert_eq!(access(&db).await, before);
    assert_eq!(sessions().await, there);

    let (one, other, third) = tokio::join!(start(), start(), start());
    for started in [one, other, third] {
        started.unwrap();
    }
    start().await.unwrap();
    assert_eq!(sessions().await, (1, 0), "the reader's alone");

    let mut entries = all_entries(&api).await;
    entries.sort_by_key(|entry| entry["kind"].to_string());
    assert_eq!(
        changes(&entries),
        [
            (
                "local_sign_in.sessions_ended",
                &Value::Null,
                &json!({"sessions_ended": 2})
            ),
            (
                "portal_email_link.sessions_ended",
                &Value::Null,
                &json!({"sessions_ended": 3})
            ),
        ]
    );
    for entry in &entries {
        assert_eq!(entry["by_whom"], "core");
        assert_eq!(entry["by_agent_id"], Value::Null);
        assert_eq!(entry["address"], Value::Null);
    }
}

/// The entries there before the upgrade stay, and changes add theirs after them.
#[sqlx::test(migrations = false)]
async fn the_entries_there_before_the_upgrade_stay(db: PgPool) {
    let description = "security record of add ons and settings";
    let migrator = super::before_the_upgrade(&db, description).await;
    sqlx::query(
        "INSERT INTO security_record (id, at, kind, by_whom, concerns, after)
         VALUES (gen_random_uuid(), now(), 'statistics.exported', 'command_line', 'statistics', '{}')",
    )
    .execute(&db)
    .await
    .unwrap();
    migrator.run(&db).await.unwrap();
    let api = Client::new(&db).await;
    command(
        &db,
        AddonCommand::Add {
            name: "watchtower".into(),
            url: "https://watchtower.example.com".into(),
            events: Vec::new(),
            scopes: Vec::new(),
            token_ends: None,
        },
    )
    .await;
    assert_eq!(
        told(&all_entries(&api).await),
        [
            ("statistics.exported", "command_line", "statistics"),
            ("addon.registered", "command_line", "watchtower"),
        ]
    );
}
