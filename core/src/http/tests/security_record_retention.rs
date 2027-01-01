//! How long the security record is kept (docs/domain-rules.md, "Security record"): the retention time
//! read and changed through the API, and the entries removed once it has passed.
//!
//! The database judges by its own clock, which no test moves: the entries here are of years gone by,
//! and the core's clock goes from there towards today.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::own_password::MARCO;
use super::security_record::{
    OFFICE, all_entries as entries, go_away_while_it_waits, refuse_entries,
};
use super::ticket_turns::instant;
use super::{Client, Logs, addon, agent_with, sign_in_from};
use crate::actor::Actor;
use crate::addons::{TICKETS_READ, TICKETS_WRITE};
use crate::advisory_locks::{SECURITY_RECORD_REMOVAL, take_the_turn};
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::roles::Permission;
use crate::security_record::retention::remove_past;
use crate::security_record::{self, Concerned, Recording, SignInMethod, What};

const RETENTION: &str = "/api/admin/security-record/retention";
pub(super) const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// A clock that says `at` until the test moves it.
pub(super) fn clock_at(at: &str) -> Clock {
    let clock = Clock::test();
    clock.set_back((clock.now() - instant(&json!(at))).unsigned_abs());
    clock
}

/// An Administrator while the core's clock says `at`.
async fn administrator(db: &PgPool, at: &str) -> Client {
    let mut api = Client::new(db).await;
    api.state.clock = clock_at(at);
    api
}

/// Someone fails to sign in, by the clock of `api`.
async fn fail_to_sign_in(api: &Client) {
    let answer = sign_in_from(&api.state, OFFICE, &[], MARCO, "guess").await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

/// `count` failed sign-ins, a second after each other, written without checking a password.
async fn many_failures(api: &Client, count: usize) {
    let by = &Actor::nobody(OFFICE.parse::<std::net::IpAddr>().unwrap());
    let what = What::SignInFailed(SignInMethod::Password);
    let mut tx = api.state.db.begin().await.unwrap();
    for _ in 0..count {
        api.state.clock.advance(Duration::from_secs(1));
        let clock = &api.state.clock;
        let recording = Recording { by, clock };
        security_record::write(&mut *tx, recording, what, &Concerned::Unknown)
            .await
            .unwrap()
            .log();
    }
    tx.commit().await.unwrap();
}

/// The instants of the failed sign-ins that `api` reads in the record.
async fn failures(api: &Client) -> Vec<Value> {
    entries(api)
        .await
        .into_iter()
        .filter(|entry| entry["kind"] == "agent.sign_in_failed")
        .map(|entry| entry["at"].clone())
        .collect()
}

async fn keep(api: &Client, body: Value) -> (StatusCode, Value) {
    api.call("PUT", RETENTION, Some(body)).await
}

async fn kept_for(api: &Client) -> Value {
    api.get(RETENTION).await["months"].clone()
}

/// How many entries keeping them for `months` would remove.
async fn would_remove(api: &Client, months: i32) -> i64 {
    let answer = api.get(&format!("{RETENTION}/{months}")).await;
    answer["removes"].as_i64().unwrap()
}

/// An entry is there until its retention time has passed, to the second, and gone after it: 12
/// calendar months by default. In a month without its day, the last day stands for it.
#[sqlx::test]
async fn an_entry_goes_once_its_retention_time_has_passed(db: PgPool) {
    let mut api = Client::new(&db).await;
    for (at, months, passes) in [
        ("2020-03-15T10:00:00Z", 12, "2021-03-15T10:00:00Z"),
        ("2022-08-31T10:00:00Z", 6, "2023-02-28T10:00:00Z"),
        ("2023-08-31T10:00:00Z", 6, "2024-02-29T10:00:00Z"),
        // Still the 29th by UTC, and the 28th a year later, whatever the day is elsewhere.
        ("2024-02-29T23:30:00Z", 12, "2025-02-28T23:30:00Z"),
    ] {
        api.state.clock = clock_at(at);
        let clock = &api.state.clock;
        assert_eq!(
            keep(&api, json!({"months": months, "removes": 0})).await.0,
            StatusCode::NO_CONTENT
        );
        fail_to_sign_in(&api).await;
        assert_eq!(failures(&api).await, [json!(at)]);

        clock.advance((instant(&json!(passes)) - clock.now()).unsigned_abs());
        clock.set_back(Duration::from_secs(1));
        remove_past(&db, clock).await;
        assert_eq!(
            failures(&api).await,
            [json!(at)],
            "a second before {passes}"
        );
        clock.advance(Duration::from_secs(1));
        remove_past(&db, clock).await;
        assert_eq!(failures(&api).await, [] as [Value; 0], "at {passes}");
    }
}

/// The database deletes an entry whose time has passed and refuses any other, whoever asks and
/// whatever time they say it is: one statement that names both deletes neither.
#[sqlx::test]
async fn the_database_deletes_no_entry_before_its_time(db: PgPool) {
    let mut api = administrator(&db, "2023-05-10T08:00:00Z").await;
    fail_to_sign_in(&api).await;
    let of_then = api.state.clock.clone();
    api.state.clock = Clock::shifted();
    fail_to_sign_in(&api).await;
    let both = failures(&api).await;
    assert_eq!(both.len(), 2);

    remove_past(&db, &of_then).await;
    assert_eq!(failures(&api).await, both);
    for statement in [
        "DELETE FROM security_record",
        "DELETE FROM security_record WHERE at > '2024-01-01'",
        "TRUNCATE security_record",
        "UPDATE security_record SET at = '2020-01-01'",
        "UPDATE security_record SET at = at WHERE at < '2024-01-01'",
    ] {
        let refused = sqlx::query(statement).execute(&db).await.unwrap_err();
        let refused = refused.as_database_error().unwrap().message().to_owned();
        assert!(
            refused.contains("nor deleted before"),
            "{statement}: {refused}"
        );
    }
    assert_eq!(failures(&api).await, both);
    // A core whose clock runs years ahead.
    api.state.clock.advance(10 * 366 * DAY);
    remove_past(&db, &api.state.clock).await;
    assert_eq!(failures(&api).await, both[1..]);
}

/// From 6 to 120 months, for the API, which says so, and for the database, where the time cannot be
/// left out nor its row deleted either.
#[sqlx::test]
async fn the_retention_time_stays_within_its_limits(db: PgPool) {
    let api = Client::new(&db).await;
    assert_eq!(kept_for(&api).await, 12);
    for months in [i32::MIN, -12, 0, 5, 121, i32::MAX] {
        let sentence = json!({"error": "The entries of security are kept for 6 to 120 months."});
        let asked = [
            keep(&api, json!({"months": months, "removes": 1_000_000})).await,
            api.call("GET", &format!("{RETENTION}/{months}"), None)
                .await,
        ];
        assert_eq!(
            asked,
            [(); 2].map(|()| (StatusCode::CONFLICT, sentence.clone())),
            "{months}"
        );
    }
    let limits = "installation_settings_security_record_retention";
    let stays = "the installation's settings are changed, not removed";
    for (statement, why) in [
        (
            "UPDATE installation_settings SET security_record_retention_months = 5",
            limits,
        ),
        (
            "UPDATE installation_settings SET security_record_retention_months = 121",
            limits,
        ),
        (
            "UPDATE installation_settings SET security_record_retention_months = NULL",
            "null value in column \"security_record_retention_months\"",
        ),
        ("DELETE FROM installation_settings", stays),
        ("TRUNCATE installation_settings", stays),
    ] {
        let refused = sqlx::query(statement).execute(&db).await.unwrap_err();
        let refused = refused.as_database_error().unwrap().message().to_owned();
        assert!(refused.contains(why), "{statement}: {refused}");
    }
    assert_eq!(kept_for(&api).await, 12);
    for months in [120, 6] {
        let answer = keep(&api, json!({"months": months, "removes": 0})).await;
        assert_eq!(answer.0, StatusCode::NO_CONTENT, "{}", answer.1);
        assert_eq!(kept_for(&api).await, months);
    }
}

/// Who reads the record reads its retention time and what another would remove, and only an
/// Administrator changes it, whatever else a role allows.
#[sqlx::test]
async fn who_reads_the_record_sees_its_time_and_only_an_administrator_changes_it(db: PgPool) {
    let admin = Client::new(&db).await;
    let all = &CustomerAccess::All;
    let read = [Permission::ViewSecurityRecord];
    let reader = agent_with(&db, "rhea@northgate.test", &read, all).await;
    let everything = agent_with(&db, "evan@northgate.test", &Permission::ALL, all).await;
    for agent in [&reader, &everything] {
        assert_eq!(kept_for(agent).await, 12);
        assert_eq!(would_remove(agent, 6).await, 0);
        for months in [6, 12, 24] {
            let (status, body) = keep(agent, json!({"months": months, "removes": 0})).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            let why = "Only an Administrator can change how long the activity record is kept.";
            assert_eq!(body, json!({"error": why}));
        }
    }
    let others: Vec<Permission> = Permission::ALL
        .into_iter()
        .filter(|p| *p != Permission::ViewSecurityRecord)
        .collect();
    let other = agent_with(&db, "otto@northgate.test", &others, all).await;
    let brightfield = crate::testing::customer(&db, "Brightfield").await;
    let limited = &CustomerAccess::Only(vec![brightfield]);
    let limited = agent_with(&db, "lena@northgate.test", &Permission::ALL, limited).await;
    let scopes = [TICKETS_READ, TICKETS_WRITE];
    let watchtower = addon(&db, &admin, "watchtower", &scopes).await;
    crate::testing::requester(&db, brightfield, super::ADA).await;
    let requester = Client::requester(&db, super::ADA).await;
    let nobody = Client::anonymous(admin.state.clone());
    for (agent, refused) in [
        (other, StatusCode::FORBIDDEN),
        (limited, StatusCode::FORBIDDEN),
        (watchtower, StatusCode::UNAUTHORIZED),
        (requester, StatusCode::UNAUTHORIZED),
        (nobody, StatusCode::UNAUTHORIZED),
    ] {
        for uri in [RETENTION.to_owned(), format!("{RETENTION}/6")] {
            assert_eq!(agent.call("GET", &uri, None).await.0, refused);
        }
        assert_eq!(keep(&agent, json!({"months": 24})).await.0, refused);
    }
    assert_eq!(kept_for(&admin).await, 12);
    // The other entries are of the agents and the roles made here.
    let mut entries = entries(&admin).await;
    entries.retain(|entry| entry["concerns"] == "security_record");
    assert_eq!(entries, [] as [Value; 0]);
}

/// Shortening says how many entries it removes before anything changes, and is refused until it is
/// confirmed with as many: also when more have come to their end since they were counted. What it
/// removes goes at the core's next round.
#[sqlx::test]
async fn shortening_is_confirmed_with_how_many_entries_it_removes(db: PgPool) {
    let api = administrator(&db, "2023-01-10T09:00:00Z").await;
    let clock = &api.state.clock;
    for _ in 0..4 {
        fail_to_sign_in(&api).await;
        clock.advance(20 * DAY);
    }
    // 2023-07-30: those of the 10th and the 30th of January are over six months old.
    clock.advance(121 * DAY);
    let before = entries(&api).await;
    assert_eq!(would_remove(&api, 6).await, 2);
    assert_eq!(would_remove(&api, 12).await, 0);
    for removes in [None, Some(0), Some(1)] {
        let body = match removes {
            None => json!({"months": 6}),
            Some(removes) => json!({"months": 6, "removes": removes}),
        };
        let (status, body) = keep(&api, body).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["code"], "retention_not_confirmed");
        let why = body["error"].as_str().unwrap();
        assert!(why.starts_with("Nothing was changed: "), "{why}");
        assert!(why.contains("(2 at this moment)"), "{why}");
    }
    // Counted, then confirmed three weeks later, when it is no longer two.
    clock.advance(21 * DAY);
    let two = json!({"months": 6, "removes": 2});
    let (status, body) = keep(&api, two).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("(3 at this moment)")
    );
    remove_past(&db, clock).await;
    assert_eq!(kept_for(&api).await, 12);
    assert_eq!(
        entries(&api).await,
        before,
        "nothing was changed, removed or recorded"
    );

    let three = json!({"months": 6, "removes": 3});
    assert_eq!(keep(&api, three).await.0, StatusCode::NO_CONTENT);
    assert_eq!(kept_for(&api).await, 6);
    assert_eq!(failures(&api).await.len(), 4);
    remove_past(&db, clock).await;
    assert_eq!(failures(&api).await, [before[3]["at"].clone()]);
}

/// What was a longer time when it was asked for, and is a shorter one by the time it is set, is not set
/// without its confirmation either.
#[sqlx::test]
async fn a_time_that_became_a_shortening_meanwhile_is_confirmed_too(db: PgPool) {
    let api = administrator(&db, "2023-01-10T09:00:00Z").await;
    fail_to_sign_in(&api).await;
    api.state.clock.advance(600 * DAY);
    let mut setting = db.begin().await.unwrap();
    sqlx::query("UPDATE installation_settings SET security_record_retention_months = 24")
        .execute(&mut *setting)
        .await
        .unwrap();
    let ((status, body), ()) = tokio::join!(keep(&api, json!({"months": 18})), async {
        assert!(crate::testing::some_statement_waits_for_a_lock(&db).await);
        setting.commit().await.unwrap();
    });
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "retention_not_confirmed");
    let why = body["error"].as_str().unwrap();
    assert!(why.contains("(1 at this moment)"), "{why}");
    assert_eq!(kept_for(&api).await, 24);
}

/// A change has its entry, with the time before and after, in the record and in the core's log; a
/// longer time takes no confirmation, and the time there is already changes nothing.
#[sqlx::test]
async fn a_change_of_the_retention_time_is_recorded(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    for body in [
        json!({"months": 12}),
        json!({"months": 24}),
        json!({"months": 24, "removes": 0}),
        json!({"months": 6, "removes": 0}),
    ] {
        assert_eq!(keep(&api, body).await.0, StatusCode::NO_CONTENT);
    }
    let entries = entries(&api).await;
    assert_eq!(entries.len(), 2);
    for (entry, (before, after)) in entries.iter().zip([(12, 24), (24, 6)]) {
        assert_eq!(
            *entry,
            json!({
                "id": entry["id"],
                "kind": "security_record.retention_changed",
                "category": "security",
                "severity": "warning",
                "at": entry["at"],
                "by_whom": "agent",
                "by_agent_id": api.agent,
                "by_name": "marco",
                "address": "192.0.2.1",
                "concerns": "security_record",
                "concerns_id": null,
                "concerns_name": null,
                "sign_in_method": null,
                "refused_for": null,
                "known_browser": null,
                "before": {"retention_months": before},
                "after": {"retention_months": after},
                "customers": [],
                "mentioned": [],
            })
        );
        let id = format!("entry={}", entry["id"].as_str().unwrap());
        let log = logs.text();
        let line = log.lines().find(|line| line.contains(&id)).unwrap();
        for said in [
            format!(r#"before="{{\"retention_months\":{before}}}""#),
            format!(r#"after="{{\"retention_months\":{after}}}""#),
        ] {
            assert!(line.contains(&said), "{line}");
        }
    }
}

/// A change that cannot be recorded does not happen; one whose Administrator goes away before the
/// answer happens whole, with its entry.
#[sqlx::test]
async fn the_time_and_its_entry_change_together(db: PgPool) {
    let api = Client::new(&db).await;
    refuse_entries(&db, true).await;
    let (status, _) = keep(&api, json!({"months": 24})).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    refuse_entries(&db, false).await;
    assert_eq!(kept_for(&api).await, 12);

    let mut holder = db.begin().await.unwrap();
    sqlx::query("LOCK TABLE security_record IN SHARE MODE")
        .execute(&mut *holder)
        .await
        .unwrap();
    go_away_while_it_waits(&api, holder, keep(&api, json!({"months": 24}))).await;
    assert_eq!(kept_for(&api).await, 24);
    assert_eq!(entries(&api).await.len(), 1);
}

/// Many entries go a batch at a time, the oldest first: what was removed before a batch fails stays
/// removed, the core's log says how many and why it stopped, and a core that starts goes on from there.
#[sqlx::test]
async fn many_entries_go_in_batches_and_on_after_a_restart(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = administrator(&db, "2022-02-01T00:00:00Z").await;
    many_failures(&api, 1100).await;
    api.state.clock.advance(400 * DAY);
    assert_eq!(would_remove(&api, 12).await, 1100);
    // The second batch comes upon an entry that something in the database holds back.
    for statement in [
        "CREATE FUNCTION held_back() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'held back'; END $$",
        "CREATE TRIGGER held_back BEFORE DELETE ON security_record FOR EACH ROW
         WHEN (OLD.at = '2022-02-01T00:11:40Z') EXECUTE FUNCTION held_back()",
    ] {
        sqlx::query(statement).execute(&db).await.unwrap();
    }
    remove_past(&db, &api.state.clock).await;
    assert_eq!(would_remove(&api, 12).await, 600);
    let log = logs.text();
    let removal = |line: &&str| line.contains("past their retention time");
    let lines: Vec<&str> = log.lines().filter(removal).collect();
    assert_eq!(lines.len(), 2, "{log}");
    assert!(lines[0].contains("INFO") && lines[0].contains("entries=500"));
    assert!(lines[1].contains("WARN") && lines[1].contains("held back"));

    sqlx::query("DROP TRIGGER held_back ON security_record")
        .execute(&db)
        .await
        .unwrap();
    remove_past(&db, &Clock::system()).await;
    // Only that they were removed.
    let left = entries(&api).await;
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0]["kind"], "security_record.entries_removed");
    // And the entry that told of the first ones, as old by now.
    assert!(logs.text().contains("entries=601"));
}

/// One core removes entries at a time: another that comes meanwhile leaves them to it, without waiting,
/// and removes what there is at its next round. Agents sign in meanwhile.
#[sqlx::test]
async fn one_core_removes_entries_at_a_time(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = administrator(&db, "2022-02-01T00:00:00Z").await;
    many_failures(&api, 700).await;
    api.state.clock.advance(400 * DAY);
    let clock = &api.state.clock;

    // Another core, stopped halfway through a batch.
    let mut other = db.begin().await.unwrap();
    take_the_turn(&mut other, SECURITY_RECORD_REMOVAL)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM installation_settings FOR SHARE")
        .execute(&mut *other)
        .await
        .unwrap();
    let removed = sqlx::query("DELETE FROM security_record WHERE at <= '2022-02-01T00:01:40Z'")
        .execute(&mut *other)
        .await
        .unwrap();
    assert_eq!(removed.rows_affected(), 100);
    remove_past(&db, clock).await;
    assert_eq!(would_remove(&api, 12).await, 700);
    let signed_in = sign_in_from(&api.state, OFFICE, &[], MARCO, "pw").await;
    assert_eq!(signed_in.status, StatusCode::NO_CONTENT);
    other.rollback().await.unwrap();

    tokio::join!(
        remove_past(&db, clock),
        remove_past(&db, clock),
        remove_past(&db, clock),
    );
    assert_eq!(would_remove(&api, 12).await, 0);
    let left = entries(&api).await;
    let mut left: Vec<&str> = left.iter().map(|e| e["kind"].as_str().unwrap()).collect();
    left.sort_unstable();
    // The removals of the three rounds are told of once.
    assert_eq!(left, ["agent.signed_in", "security_record.entries_removed"]);
    assert!(
        !logs.text().contains("trying again later"),
        "{}",
        logs.text()
    );
}

/// A longer time that is being set holds for the removal that comes upon it: no entry goes by the
/// time there was, and nothing fails.
#[sqlx::test]
async fn a_removal_waits_for_the_time_being_set(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = administrator(&db, "2023-02-01T00:00:00Z").await;
    fail_to_sign_in(&api).await;
    api.state.clock.advance(400 * DAY);
    let mut setting = db.begin().await.unwrap();
    sqlx::query("UPDATE installation_settings SET security_record_retention_months = 24")
        .execute(&mut *setting)
        .await
        .unwrap();
    tokio::join!(remove_past(&db, &api.state.clock), async {
        assert!(crate::testing::some_statement_waits_for_a_lock(&db).await);
        setting.commit().await.unwrap();
    });
    assert_eq!(failures(&api).await.len(), 1);
    assert!(
        !logs.text().contains("trying again later"),
        "{}",
        logs.text()
    );
}
