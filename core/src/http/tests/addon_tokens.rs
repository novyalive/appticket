//! An add-on's token (docs/domain-rules.md, "Add-ons"): when it was made and last used, which Administration
//! shows, what it points out of it, and its end, when it has one.
//!
//! The test clock starts on Monday 2 March 2026 at 09:00 in UTC.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::security_record::{all_entries, refuse_entries, told};
use super::security_record_changes::changes;
use super::security_record_commands::printed;
use super::{Client, Logs, before_the_upgrade};
use crate::addons::{Registered, token};
use crate::clock::Clock;
use crate::http::AppState;
use crate::testing;

const SECOND: Duration = Duration::from_secs(1);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);
const WHOAMI: &str = "/api/addon/whoami";

fn at(instant: &str) -> OffsetDateTime {
    OffsetDateTime::parse(instant, &Rfc3339).unwrap()
}

/// A core on a test clock, with an agent who administers it.
struct Core {
    admin: Client,
    clock: Clock,
}

impl Core {
    async fn new(db: &PgPool) -> Core {
        Core::at(db, Clock::test()).await
    }

    async fn at(db: &PgPool, clock: Clock) -> Core {
        let state = AppState {
            clock: clock.clone(),
            ..AppState::for_tests(db)
        };
        let admin = Client::new(db).await.in_state(state);
        Core { admin, clock }
    }

    fn db(&self) -> &PgPool {
        &self.admin.state.db
    }

    /// Registers the add-on watchtower, with a token that ends at `ends_at` if it has an end.
    async fn register(&self, ends_at: Option<OffsetDateTime>) -> Registered {
        let by = testing::by_cli(&self.clock);
        let url = "http://127.0.0.1:9";
        crate::addons::register(self.db(), by, "watchtower", url, &[], &[], ends_at)
            .await
            .unwrap()
    }

    async fn new_token(&self, ends_at: Option<OffsetDateTime>) -> Registered {
        let by = testing::by_cli(&self.clock);
        crate::addons::new_token(self.db(), by, "watchtower", ends_at)
            .await
            .unwrap()
    }

    /// The add-on that calls this core with `token`.
    fn addon(&self, token: &str) -> Client {
        Client::new_with_token(self.db(), token, self.admin.agent)
            .in_state(self.admin.state.clone())
    }

    /// Calls this core with `token`, and waits for what the call leaves running.
    async fn uses(&self, token: &str) -> (StatusCode, Value) {
        let answer = self.addon(token).call("GET", WHOAMI, None).await;
        self.admin.state.settle().await;
        answer
    }

    /// What Administration reads of the add-on's token.
    async fn token(&self) -> Value {
        self.admin.get("/api/admin/addons").await[0]["token"].clone()
    }

    /// What it points out of it.
    async fn notice(&self) -> Value {
        self.token().await["notice"].clone()
    }

    /// The work in the background that tells the record of the tokens that ended.
    async fn goes_on(&self) {
        token::tell_of_the_ended(self.db(), &self.clock)
            .await
            .unwrap();
    }

    async fn entries(&self) -> Vec<Value> {
        all_entries(&self.admin).await
    }
}

fn not_signed_in() -> (StatusCode, Value) {
    (StatusCode::UNAUTHORIZED, json!({"error": "Not signed in."}))
}

#[sqlx::test]
async fn administration_shows_when_a_token_was_made_and_last_used_to_the_hour(db: PgPool) {
    let core = Core::new(&db).await;
    core.clock.advance(Duration::from_secs(25 * 60));
    let addon = core.register(None).await;
    let made = json!({
        "made_at": "2026-03-02T09:25:00Z",
        "made_before_upgrade": false,
        "last_used_at": null,
        "ends_at": null,
        "notice": null,
    });
    assert_eq!(core.token().await, made);

    core.clock.advance(Duration::from_secs(2 * 3600 + 34 * 60));
    assert_eq!(core.uses(&addon.token).await.0, StatusCode::OK);
    assert_eq!(core.token().await["last_used_at"], "2026-03-02T11:00:00Z");
    core.clock.advance(SECOND * 60);
    core.uses(&addon.token).await;
    assert_eq!(core.token().await["last_used_at"], "2026-03-02T12:00:00Z");

    // A refused call is no use of it.
    core.clock.advance(HOUR);
    assert_eq!(core.uses("no token of any").await, not_signed_in());
    let uri = "/api/admin/addons/watchtower/enabled";
    core.admin
        .does(
            "PUT",
            uri,
            json!({"enabled": false}),
            StatusCode::NO_CONTENT,
        )
        .await;
    assert_eq!(core.uses(&addon.token).await, not_signed_in());
    assert_eq!(core.token().await["last_used_at"], "2026-03-02T12:00:00Z");

    let addons = core.admin.get("/api/admin/addons").await.to_string();
    let hash = hex::encode(crate::addons::token_hash(&addon.token));
    for secret in [&addon.token, &addon.event_secret, &hash] {
        assert!(!addons.contains(secret), "{addons}");
    }
}

/// The database counts here how often an add-on's row is written, which no answer tells.
async fn count_writes(db: &PgPool) {
    sqlx::raw_sql(
        "CREATE TABLE writes (at timestamptz);
         CREATE FUNCTION counts() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN INSERT INTO writes VALUES (now()); RETURN NEW; END $$;
         CREATE TRIGGER counts BEFORE UPDATE ON addons FOR EACH ROW EXECUTE FUNCTION counts();",
    )
    .execute(db)
    .await
    .unwrap();
}

async fn writes(db: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM writes")
        .fetch_one(db)
        .await
        .unwrap()
}

#[sqlx::test]
async fn the_last_use_is_written_once_an_hour_whatever_the_requests_and_the_restarts(db: PgPool) {
    let core = Core::new(&db).await;
    let addon = core.register(None).await;
    count_writes(&db).await;
    let many = async |core: &Core| {
        let client = core.addon(&addon.token);
        let calls = (0..20).map(|_| client.call("GET", WHOAMI, None));
        for (status, answer) in futures_util::future::join_all(calls).await {
            assert_eq!(status, StatusCode::OK, "{answer}");
        }
        core.admin.state.settle().await;
    };
    many(&core).await;
    many(&core).await;
    assert_eq!(writes(&db).await, 1);

    let started_again = Core {
        admin: core.admin.in_state(AppState {
            clock: core.clock.clone(),
            ..AppState::for_tests(&db)
        }),
        clock: core.clock,
    };
    many(&started_again).await;
    assert_eq!(writes(&db).await, 1, "after a restart");

    started_again.clock.advance(HOUR);
    many(&started_again).await;
    assert_eq!(writes(&db).await, 2, "in the next hour");
    assert_eq!(
        started_again.token().await["last_used_at"],
        "2026-03-02T10:00:00Z"
    );
}

/// Neither a change of the add-on under way, which holds its row, nor a write the database refuses holds
/// back a call or has it fail.
#[sqlx::test]
async fn a_use_that_cannot_be_written_changes_nothing_for_the_call(db: PgPool) {
    let core = Core::new(&db).await;
    let addon = core.register(None).await;

    let mut change = db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM addons FOR UPDATE")
        .execute(&mut *change)
        .await
        .unwrap();
    let used = tokio::time::timeout(Duration::from_secs(10), core.uses(&addon.token)).await;
    assert_eq!(
        used.expect("the call waits for the change").0,
        StatusCode::OK
    );
    change.rollback().await.unwrap();
    assert_eq!(core.token().await["last_used_at"], Value::Null);

    sqlx::raw_sql(
        "CREATE FUNCTION refuses() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'no'; END $$;
         CREATE TRIGGER refuses BEFORE UPDATE ON addons FOR EACH ROW EXECUTE FUNCTION refuses();",
    )
    .execute(&db)
    .await
    .unwrap();
    assert_eq!(core.uses(&addon.token).await.0, StatusCode::OK);
    sqlx::query("DROP TRIGGER refuses ON addons")
        .execute(&db)
        .await
        .unwrap();
    core.uses(&addon.token).await;
    assert_eq!(
        core.token().await["last_used_at"],
        "2026-03-02T09:00:00Z",
        "the next call is written"
    );
}

/// Twelve months by the calendar, to the instant.
#[sqlx::test]
async fn a_token_is_pointed_out_from_twelve_months_on_and_its_successor_is_not(db: PgPool) {
    let core = Core::new(&db).await;
    let old = core.register(None).await;
    core.clock.advance(365 * DAY - SECOND);
    assert_eq!(core.notice().await, Value::Null);
    core.clock.advance(SECOND);
    assert_eq!(core.notice().await, "old");
    assert_eq!(
        core.uses(&old.token).await.0,
        StatusCode::OK,
        "it goes on working"
    );

    core.new_token(None).await;
    assert_eq!(
        core.token().await,
        json!({
            "made_at": "2027-03-02T09:00:00Z",
            "made_before_upgrade": false,
            "last_used_at": null,
            "ends_at": null,
            "notice": null,
        })
    );
    // The year after has 29 February.
    core.clock.advance(365 * DAY);
    assert_eq!(core.notice().await, Value::Null);
    core.clock.advance(DAY);
    assert_eq!(core.notice().await, "old");
}

#[sqlx::test]
async fn a_token_ends_when_it_was_said_to_and_administration_says_so_from_14_days_before(
    db: PgPool,
) {
    let core = Core::new(&db).await;
    let addon = core.register(Some(at("2026-04-01T11:00:00+02:00"))).await;
    assert_eq!(core.token().await["ends_at"], "2026-04-01T09:00:00Z");
    core.clock.advance(16 * DAY - SECOND);
    assert_eq!(core.notice().await, Value::Null);
    core.clock.advance(SECOND);
    assert_eq!(core.notice().await, "ends_soon");
    core.clock.advance(14 * DAY - SECOND);
    assert_eq!(core.notice().await, "ends_soon");
    assert_eq!(core.uses(&addon.token).await.0, StatusCode::OK);

    core.clock.advance(SECOND);
    assert_eq!(core.notice().await, "ended");
    let (status, answer) = core.uses(&addon.token).await;
    assert_eq!(status, not_signed_in().0, "as for a wrong token");
    assert_eq!(
        answer,
        json!({
            "error": "The add-on's token ended at 2026-04-01T09:00:00Z: `hd addon \
                      new-token watchtower` makes a new one, with a new event \
                      secret, and the add-on needs both.",
            "code": "addon_token_ended",
        })
    );
    assert_eq!(
        core.token().await["last_used_at"],
        "2026-04-01T08:00:00Z",
        "a refused call is no use of it"
    );
    // Whoever has another token, or the one of an add-on that is switched off, learns nothing.
    assert_eq!(core.uses("no token of any").await, not_signed_in());
    let uri = "/api/admin/addons/watchtower/enabled";
    core.admin
        .does(
            "PUT",
            uri,
            json!({"enabled": false}),
            StatusCode::NO_CONTENT,
        )
        .await;
    assert_eq!(core.uses(&addon.token).await, not_signed_in());
}

/// An old token that ends soon, or that has ended, is told of by its end: the same new token answers both.
#[sqlx::test]
async fn of_an_old_token_with_an_end_the_end_is_pointed_out(db: PgPool) {
    let core = Core::new(&db).await;
    core.register(Some(at("2027-04-01T09:00:00Z"))).await;
    core.clock.advance(366 * DAY);
    assert_eq!(core.notice().await, "old");
    core.clock.advance(20 * DAY);
    assert_eq!(core.notice().await, "ends_soon");
    core.clock.advance(20 * DAY);
    assert_eq!(core.notice().await, "ended");
}

#[sqlx::test]
async fn a_token_that_ended_is_recorded_once(db: PgPool) {
    let core = Core::new(&db).await;
    let addon = core.register(Some(at("2026-03-02T10:00:00Z"))).await;
    core.goes_on().await;
    assert_eq!(core.entries().await.len(), 1, "it has not ended");

    core.clock.advance(HOUR);
    let client = core.addon(&addon.token);
    let calls = (0..10).map(|_| client.call("GET", WHOAMI, None));
    let round = || token::tell_of_the_ended(&db, &core.clock);
    let (calls, one, other) = tokio::join!(futures_util::future::join_all(calls), round(), round());
    assert!(calls.iter().all(|(s, _)| *s == StatusCode::UNAUTHORIZED));
    one.unwrap();
    other.unwrap();
    core.clock.advance(HOUR);
    core.goes_on().await;
    core.uses(&addon.token).await;

    let entries = core.entries().await;
    assert_eq!(
        told(&entries),
        [
            ("addon.registered", "command_line", "watchtower"),
            ("addon.token_ended", "core", "watchtower"),
        ]
    );
    let ended = &entries[1];
    assert_eq!(ended["category"], "security");
    assert_eq!(ended["severity"], "warning");
    assert_eq!(ended["concerns_id"], json!(addon.id));
    assert_eq!(ended["at"], "2026-03-02T10:00:00Z");
    assert_eq!(
        changes(&entries)[1],
        (
            "addon.token_ended",
            &Value::Null,
            &json!({"token_ends_at": "2026-03-02T10:00:00Z"})
        )
    );
}

/// The entry and the mark that says it was written are one: when the entry cannot be written, the next
/// round writes it.
#[sqlx::test]
async fn an_end_that_could_not_be_recorded_is_recorded_later(db: PgPool) {
    let core = Core::new(&db).await;
    core.register(Some(at("2026-03-02T10:00:00Z"))).await;
    core.clock.advance(HOUR);
    refuse_entries(&db, true).await;
    assert!(
        token::tell_of_the_ended(&db, &core.clock).await.is_err(),
        "the entry was written"
    );
    refuse_entries(&db, false).await;
    core.goes_on().await;
    core.goes_on().await;
    assert_eq!(core.entries().await.len(), 2);
}

/// A new token takes the place of the one before, with or without an end, and its entry says its end. The
/// end of the one before is recorded also when nobody had yet, as when the core was stopped.
#[sqlx::test]
async fn a_new_token_has_its_own_end_and_the_one_before_is_recorded_as_ended(db: PgPool) {
    let core = Core::new(&db).await;
    let first = core.register(Some(at("2026-03-02T10:00:00Z"))).await;
    core.uses(&first.token).await;
    core.clock.advance(2 * HOUR);
    let second = core.new_token(Some(at("2026-12-31T23:00:00Z"))).await;
    assert_eq!(
        core.token().await,
        json!({
            "made_at": "2026-03-02T11:00:00Z",
            "made_before_upgrade": false,
            "last_used_at": null,
            "ends_at": "2026-12-31T23:00:00Z",
            "notice": null,
        })
    );
    assert_eq!(core.uses(&first.token).await, not_signed_in());
    assert_eq!(core.uses(&second.token).await.0, StatusCode::OK);
    core.clock.advance(HOUR);
    let third = core.new_token(None).await;
    assert_eq!(core.token().await["ends_at"], Value::Null);
    core.clock.advance(365 * DAY);
    core.goes_on().await;
    assert_eq!(core.uses(&third.token).await.0, StatusCode::OK);

    let entries = core.entries().await;
    let issued = json!({"token": "issued", "event_secret": "issued"});
    let mut issued_with_an_end = issued.clone();
    issued_with_an_end["token_ends_at"] = json!("2026-12-31T23:00:00Z");
    assert_eq!(entries[0]["after"]["token_ends_at"], "2026-03-02T10:00:00Z");
    let mut after_the_first = changes(&entries)[1..].to_vec();
    // Of the same instant by the clock of the tests, and so in either order.
    after_the_first[..2].sort_by_key(|(kind, ..)| *kind);
    assert_eq!(
        after_the_first,
        [
            ("addon.secrets_issued", &Value::Null, &issued_with_an_end),
            (
                "addon.token_ended",
                &Value::Null,
                &json!({"token_ends_at": "2026-03-02T10:00:00Z"})
            ),
            ("addon.secrets_issued", &Value::Null, &issued),
        ]
    );
}

#[sqlx::test]
async fn an_end_that_is_past_is_refused_and_changes_nothing(db: PgPool) {
    let core = Core::new(&db).await;
    let by = testing::by_cli(&core.clock);
    let now = Some(core.clock.now());
    let url = "http://127.0.0.1:9";
    let register = crate::addons::register(&db, by, "watchtower", url, &[], &[], now).await;
    assert_eq!(
        testing::refusal(register),
        "a token can only end later than now: 2026-03-02T09:00:00Z is past, as it is \
         2026-03-02T09:00:00Z now"
    );
    assert_eq!(core.admin.get("/api/admin/addons").await, json!([]));
    let addon = core.register(None).await;
    let past = Some(at("2026-03-02T09:59:00+01:00"));
    let issued = crate::addons::new_token(&db, by, "watchtower", past).await;
    assert!(testing::refusal(issued).contains("2026-03-02T08:59:00Z is past"));
    assert_eq!(core.uses(&addon.token).await.0, StatusCode::OK);
    assert_eq!(core.entries().await.len(), 1);
}

/// Of a token from before the upgrade nobody knows the age: it is counted from the upgrade, and said so. It
/// works as before and never ends.
#[sqlx::test(migrations = false)]
async fn a_token_from_before_the_upgrade_has_its_age_from_then_and_no_end(db: PgPool) {
    let migrator = before_the_upgrade(&db, "add on tokens").await;
    sqlx::query(
        "INSERT INTO addons (id, name, url, event_secret, token_hash, created_at)
         VALUES (gen_random_uuid(), 'watchtower', 'http://127.0.0.1:9', 's', $1, '2024-05-02')",
    )
    .bind(crate::addons::token_hash("made long ago"))
    .execute(&db)
    .await
    .unwrap();
    let before = OffsetDateTime::now_utc();
    migrator.run(&db).await.unwrap();
    let core = Core::at(&db, Clock::shifted()).await;
    let token = core.token().await;
    let made_at = at(token["made_at"].as_str().unwrap());
    // Both clocks are this computer's or its container's: a minute apart at most.
    assert!(
        (made_at - before).abs() < time::Duration::minutes(1),
        "{token}"
    );
    assert_eq!(token["made_before_upgrade"], true);
    for nothing in ["last_used_at", "ends_at", "notice"] {
        assert_eq!(token[nothing], Value::Null, "{nothing}");
    }
    core.clock.advance(400 * DAY);
    assert_eq!(core.notice().await, "old");
    assert_eq!(core.uses("made long ago").await.0, StatusCode::OK);
    assert!(core.token().await["last_used_at"].is_string());
    core.goes_on().await;
    assert!(core.entries().await.is_empty());

    core.new_token(None).await;
    assert_eq!(core.token().await["made_before_upgrade"], false);
    assert_eq!(core.notice().await, Value::Null);
}

/// The log says that a use could not be written, without the token.
#[sqlx::test]
async fn the_log_never_has_a_token(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let core = Core::new(&db).await;
    let addon = core.register(Some(at("2026-03-02T10:00:00Z"))).await;
    core.uses(&addon.token).await;
    core.clock.advance(HOUR);
    core.uses(&addon.token).await;
    core.goes_on().await;
    let log = logs.text();
    assert!(log.contains("addon.token_ended"), "{log}");
    assert!(!log.contains(&addon.token), "{log}");
}

/// The end given to `hd addon add` and `hd addon new-token` is the token's: printed after the lines there were,
/// in the entry, and shown in Administration. Without it the token has none, and nothing more is printed.
#[sqlx::test]
async fn an_end_given_to_a_command_is_printed_recorded_and_shown(db: PgPool) {
    let core = Core::new(&db).await;
    let add = "addon add watchtower --url http://127.0.0.1:9";
    let walked = [
        (
            add,
            Some(("2099-06-30T18:00:00+02:00", "2099-06-30T16:00:00Z")),
        ),
        ("addon new-token watchtower", None),
        (
            "addon new-token watchtower",
            Some(("2099-12-31T23:59:59Z", "2099-12-31T23:59:59Z")),
        ),
    ];
    for (n, (command, end)) in walked.into_iter().enumerate() {
        let mut args: Vec<&str> = command.split(' ').collect();
        args.extend(end.iter().flat_map(|(given, _)| ["--token-ends", given]));
        let told = printed(&db, &args).await.unwrap();
        let lines: Vec<&str> = told.lines().collect();
        let ends = end.map(|(_, in_utc)| in_utc);
        let last = ends.map(|end| format!("token ends: {end}"));
        assert_eq!(lines.get(3).copied(), last.as_deref(), "{args:?}");
        assert_eq!(lines.len(), 3 + usize::from(end.is_some()), "{args:?}");

        assert_eq!(core.token().await["ends_at"], json!(ends), "{args:?}");
        let token = lines[1].strip_prefix("token: ").unwrap();
        assert_eq!(core.uses(token).await.0, StatusCode::OK, "{args:?}");
        let entries = core.entries().await;
        assert_eq!(entries.len(), n + 1, "{args:?}");
        assert_eq!(
            entries[n]["after"].get("token_ends_at"),
            ends.map(Value::from).as_ref(),
            "{args:?}"
        );
    }
    let refused = printed(
        &db,
        &[
            "addon",
            "new-token",
            "watchtower",
            "--token-ends",
            "2026-01-01T00:00:00Z",
        ],
    );
    let refused = refused.await.unwrap_err().to_string();
    assert!(
        refused.contains("2026-01-01T00:00:00Z is past"),
        "{refused}"
    );
}

/// What the core does by itself every few seconds tells of the tokens that ended.
#[sqlx::test]
async fn the_core_tells_by_itself_of_a_token_that_ended(db: PgPool) {
    let core = Core::new(&db).await;
    core.register(Some(at("2026-03-02T10:00:00Z"))).await;
    core.clock.advance(HOUR);
    let often = Duration::from_millis(20);
    let goes_on = tokio::spawn(crate::addon_runs::tell_every(
        db.clone(),
        core.clock.clone(),
        often,
    ));
    let told_of = async {
        while core.entries().await.len() < 2 {
            tokio::time::sleep(often).await;
        }
    };
    let in_time = tokio::time::timeout(Duration::from_secs(20), told_of).await;
    goes_on.abort();
    in_time.expect("nothing tells of it");
    assert_eq!(
        told(&core.entries().await)[1],
        ("addon.token_ended", "core", "watchtower")
    );
}

/// A call accepted with the token before is no use of the one that took its place meanwhile.
#[sqlx::test]
async fn a_use_of_the_token_before_is_not_one_of_the_new_one(db: PgPool) {
    let core = Core::new(&db).await;
    let before = core.register(None).await;
    core.new_token(None).await;
    let hash = crate::addons::token_hash(&before.token);
    token::used(db.clone(), before.id, hash, core.clock.now()).await;
    assert_eq!(core.token().await["last_used_at"], Value::Null);
}

/// While the whole table cannot be written, as during some maintenance of the database, the calls are
/// answered, one write at most waits for it, and not for long.
#[sqlx::test]
async fn while_the_last_use_cannot_be_written_one_write_waits_and_not_for_long(db: PgPool) {
    let core = Core::new(&db).await;
    let addon = core.register(None).await;
    let mut maintenance = db.begin().await.unwrap();
    sqlx::query("LOCK TABLE addons IN SHARE MODE")
        .execute(&mut *maintenance)
        .await
        .unwrap();
    let client = core.addon(&addon.token);
    let limit = Duration::from_secs(20);
    let calls = (0..20).map(|_| client.call("GET", WHOAMI, None));
    let calls = tokio::time::timeout(limit, futures_util::future::join_all(calls)).await;
    for (status, answer) in calls.expect("the calls wait for the writes") {
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
    let waiting: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks WHERE relation = 'addons'::regclass AND NOT granted",
    )
    .fetch_one(&mut *maintenance)
    .await
    .unwrap();
    assert!(waiting <= 1, "{waiting} writes wait");
    tokio::time::timeout(limit, core.admin.state.settle())
        .await
        .expect("a write waits for as long as the table is held");
    maintenance.rollback().await.unwrap();
    assert_eq!(core.token().await["last_used_at"], Value::Null);
    core.uses(&addon.token).await;
    assert_eq!(core.token().await["last_used_at"], "2026-03-02T09:00:00Z");
}
