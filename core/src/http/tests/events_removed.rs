//! Events are stored only for the add-ons that receive them, delivered so that no add-on holds up
//! another, and removed once delivered to all of them or 30 days after they were made
//! (docs/domain-rules.md, "Add-ons").
//!
//! The clock here is the system's moved on by the test: the database dates the events.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::Barrier;
use uuid::Uuid;

use super::{Client, Logs};
use crate::addons::removal::remove_ended;
use crate::addons::{TICKET_OPENED, TICKET_STATE_CHANGED, deliver_due, emit, http_client};
use crate::advisory_locks::{ADDON_EVENTS_REMOVAL, take_the_turn};
use crate::clock::Clock;
use crate::security_record::Recording;
use crate::testing;

const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// What a fake add-on does with an event.
#[derive(Clone, Copy, Default, PartialEq)]
pub(super) enum Does {
    #[default]
    Takes,
    Refuses,
    /// Closes the connection without an answer.
    NotAnswer,
}

/// A fake add-on that keeps what it was sent.
#[derive(Clone, Default)]
pub(super) struct Taker(Arc<Mutex<Sent>>);

#[derive(Default)]
struct Sent {
    does: Does,
    /// What it does with the events of one ticket instead.
    with_one: Option<(i64, Does)>,
    events: Vec<Value>,
    /// Where it waits before it answers.
    meets: Option<Arc<Barrier>>,
    /// Its name goes there with each event.
    turns: Option<Turns>,
    /// What it does when it is asked for its assets' states.
    reads: Does,
}

/// The add-ons sent an event, in order.
type Turns = Arc<Mutex<Vec<String>>>;

impl Taker {
    /// Registers it as `name` for the events of `kinds`.
    pub(super) async fn registered(db: &PgPool, name: &str, kinds: &[&str]) -> Taker {
        let taker = Taker::default();
        let app = axum::Router::new().route(
            "/events",
            axum::routing::post({
                let (taker, name) = (taker.clone(), name.to_owned());
                move |axum::Json(event): axum::Json<Value>| async move {
                    let (does, meets) = {
                        let mut sent = taker.0.lock().unwrap();
                        let does = match sent.with_one {
                            Some((number, does)) if event["data"]["ticket_number"] == number => {
                                does
                            }
                            _ => sent.does,
                        };
                        sent.events.push(event);
                        if let Some(turns) = &sent.turns {
                            turns.lock().unwrap().push(name);
                        }
                        (does, sent.meets.clone())
                    };
                    if let Some(meets) = meets {
                        meets.wait().await;
                    }
                    match does {
                        Does::Takes => StatusCode::NO_CONTENT,
                        Does::Refuses => StatusCode::SERVICE_UNAVAILABLE,
                        // Ends the task of the connection, without the words of a panic.
                        Does::NotAnswer => std::panic::resume_unwind(Box::new(())),
                    }
                }
            }),
        );
        let reads = taker.clone();
        let app = app.route(
            "/assets",
            axum::routing::get(move || async move {
                let does = reads.0.lock().unwrap().reads;
                match does {
                    Does::Takes => Ok(axum::Json(json!({"assets": []}))),
                    Does::Refuses => Err(StatusCode::SERVICE_UNAVAILABLE),
                    Does::NotAnswer => std::panic::resume_unwind(Box::new(())),
                }
            }),
        );
        let url = testing::serve(app).await;
        let kinds: Vec<String> = kinds.iter().map(|&kind| kind.into()).collect();
        crate::addons::register(db, Recording::command_line(), name, &url, &kinds, &[], None)
            .await
            .unwrap();
        taker
    }

    pub(super) fn reads(&self, does: Does) {
        self.0.lock().unwrap().reads = does;
    }

    pub(super) fn now(&self, does: Does) {
        self.0.lock().unwrap().does = does;
    }

    /// What it does with the events of the ticket `number`, whatever it does with the others.
    fn with_one(&self, number: i64, does: Does) {
        self.0.lock().unwrap().with_one = Some((number, does));
    }

    fn meets(&self, barrier: &Arc<Barrier>) {
        self.0.lock().unwrap().meets = Some(barrier.clone());
    }

    fn turns(&self, turns: &Turns) {
        self.0.lock().unwrap().turns = Some(turns.clone());
    }

    /// The numbers of the tickets whose events it was sent since last asked.
    fn sent(&self) -> Vec<i64> {
        std::mem::take(&mut self.0.lock().unwrap().events)
            .iter()
            .map(|event| event["data"]["ticket_number"].as_i64().unwrap())
            .collect()
    }
}

/// An Administrator and a customer to open tickets for.
pub(super) struct Desk {
    db: PgPool,
    pub(super) api: Client,
    pub(super) customer: Uuid,
    pub(super) clock: Clock,
    client: reqwest::Client,
}

impl Desk {
    pub(super) async fn new(db: &PgPool) -> Desk {
        Desk {
            db: db.clone(),
            api: Client::new(db).await,
            customer: testing::customer(db, "Brightfield").await,
            clock: Clock::shifted(),
            client: http_client().unwrap(),
        }
    }

    /// Opens a ticket, as an agent does; its number.
    pub(super) async fn opens(&self) -> i64 {
        let new = json!({"customer_id": self.customer, "title": "Printer jams"});
        let (status, opened) = self.api.call("POST", "/api/tickets", Some(new)).await;
        assert_eq!(status, StatusCode::CREATED, "{opened}");
        opened["number"].as_i64().unwrap()
    }

    /// One round of deliveries: how many arrived.
    pub(super) async fn delivers(&self) -> usize {
        deliver_due(&self.db, &self.client, &self.clock)
            .await
            .unwrap()
    }

    pub(super) async fn removes(&self) {
        remove_ended(&self.db, &self.clock).await;
    }

    pub(super) async fn switches(&self, name: &str, on: bool) {
        let uri = format!("/api/admin/addons/{name}/enabled");
        let (status, answer) = self
            .api
            .call("PUT", &uri, Some(json!({"enabled": on})))
            .await;
        assert!(status.is_success(), "{answer}");
    }

    /// The add-on as Administration reads it: events not yet delivered, how many ended undelivered
    /// and since when.
    async fn shown(&self, name: &str) -> (i64, i64, Value) {
        let addons = self.api.get("/api/admin/addons").await;
        let addons = addons.as_array().unwrap();
        let addon = addons.iter().find(|a| a["name"] == name).unwrap();
        (
            addon["pending"].as_i64().unwrap(),
            addon["ended_undelivered"].as_i64().unwrap(),
            addon["ended_undelivered_since"].clone(),
        )
    }
}

/// How many events the database keeps: nothing that the API answers says it.
async fn stored(db: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(db)
        .await
        .unwrap()
}

/// Whether two instants as the API gives them are at most a minute apart.
fn about(shown: &Value, expected: time::OffsetDateTime) -> bool {
    (super::ticket_turns::instant(shown) - expected).abs() < time::Duration::minutes(1)
}

/// An event is stored when some add-on receives its kind, also one switched off, and only then. An
/// add-on registered later gets nothing of what was before it.
#[sqlx::test]
async fn an_event_no_add_on_receives_is_not_stored(db: PgPool) {
    let desk = Desk::new(&db).await;
    let before = desk.opens().await;
    assert_eq!(stored(&db).await, 0, "no add-on at all");

    let taker = Taker::registered(&db, "watchtower", &[TICKET_OPENED]).await;
    desk.api.moves(before, "resolved").await;
    assert_eq!(stored(&db).await, 0, "another kind");

    desk.switches("watchtower", false).await;
    let number = desk.opens().await;
    assert_eq!(stored(&db).await, 1);
    desk.switches("watchtower", true).await;
    assert_eq!(desk.delivers().await, 1);
    assert_eq!(taker.sent(), [number]);
}

/// An event for two add-ons stays until both have it, then goes with the last delivery, and counts as
/// undelivered for none.
#[sqlx::test]
async fn an_event_for_two_add_ons_stays_until_both_have_it(db: PgPool) {
    let desk = Desk::new(&db).await;
    let first = Taker::registered(&db, "assistant", &[TICKET_OPENED]).await;
    let second = Taker::registered(&db, "watchtower", &[TICKET_OPENED]).await;
    second.now(Does::Refuses);
    let number = desk.opens().await;

    assert_eq!(desk.delivers().await, 1);
    desk.removes().await;
    assert_eq!(stored(&db).await, 1);
    assert_eq!(desk.shown("assistant").await, (0, 0, Value::Null));
    assert_eq!(desk.shown("watchtower").await, (1, 0, Value::Null));

    second.now(Does::Takes);
    desk.clock.advance(HOUR);
    assert_eq!(desk.delivers().await, 1);
    assert_eq!(stored(&db).await, 0);
    assert_eq!(desk.shown("watchtower").await, (0, 0, Value::Null));
    assert_eq!(
        (first.sent(), second.sent()),
        (vec![number], vec![number; 2])
    );
}

/// Two cores that deliver an event to its last two add-ons at the same moment leave nothing of it.
#[sqlx::test]
async fn an_event_delivered_to_its_last_two_add_ons_at_once_goes(db: PgPool) {
    let desk = Desk::new(&db).await;
    let both = Arc::new(Barrier::new(2));
    for name in ["assistant", "watchtower"] {
        Taker::registered(&db, name, &[TICKET_OPENED])
            .await
            .meets(&both);
    }
    for _ in 0..5 {
        desk.opens().await;
        let delivered = tokio::join!(desk.delivers(), desk.delivers());
        assert_eq!(delivered, (1, 1));
        assert_eq!(stored(&db).await, 0);
    }
}

/// An event that is not delivered is retried for 30 days: twelve times from 30 seconds to an hour
/// apart, then every hour. Then it is attempted no more, goes, and counts for its add-on, whose count
/// says since when. So does one that waits for an add-on switched off. Nothing of what an event says
/// reaches the log.
#[sqlx::test]
async fn an_undelivered_event_is_retried_for_thirty_days_then_goes_and_counts(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let desk = Desk::new(&db).await;
    let taker = Taker::registered(&db, "watchtower", &[TICKET_OPENED]).await;
    taker.now(Does::Refuses);
    Taker::registered(&db, "assistant", &[TICKET_OPENED]).await;
    desk.switches("assistant", false).await;
    let made = desk.clock.now();
    let number = desk.opens().await;

    for seconds in [
        30, 60, 120, 240, 480, 960, 1920, 3600, 3600, 3600, 3600, 3600, 3600,
    ] {
        assert_eq!(desk.delivers().await, 0);
        assert_eq!(taker.sent(), [number], "due");
        desk.clock.advance(Duration::from_secs(seconds - 10));
        desk.delivers().await;
        assert!(taker.sent().is_empty(), "before {seconds} s");
        desk.clock.advance(Duration::from_secs(10));
    }
    desk.clock
        .advance((made + 30 * DAY - desk.clock.now()).unsigned_abs() - 10 * Duration::from_secs(1));
    desk.removes().await;
    assert_eq!(desk.delivers().await, 0);
    assert_eq!(taker.sent(), [number], "seconds before its 30 days");
    assert_eq!(desk.shown("watchtower").await, (1, 0, Value::Null));

    desk.clock.advance(HOUR);
    assert_eq!(desk.delivers().await, 0);
    assert!(taker.sent().is_empty(), "past its 30 days");
    desk.removes().await;
    assert_eq!(stored(&db).await, 0);
    let first_ended = desk.clock.now();
    for name in ["watchtower", "assistant"] {
        let (pending, ended, since) = desk.shown(name).await;
        assert_eq!((pending, ended), (0, 1), "{name}");
        assert!(about(&since, first_ended), "{name}: {since}");
    }

    // The next one adds to the count, which goes on from the first. The database dates it: its 30 days
    // have passed by the clock moved on.
    desk.opens().await;
    desk.clock.advance(DAY);
    desk.removes().await;
    let (pending, ended, since) = desk.shown("watchtower").await;
    assert_eq!((pending, ended), (0, 2));
    assert!(about(&since, first_ended), "{since}");
    assert!(!logs.text().contains("Printer jams"), "{}", logs.text());
}

/// An add-on switched on again gets what waited for it, in the order it was made, but for what is
/// older than 30 days.
#[sqlx::test]
async fn an_add_on_switched_on_again_gets_what_is_younger_than_thirty_days(db: PgPool) {
    let desk = Desk::new(&db).await;
    let taker = Taker::registered(&db, "watchtower", &[TICKET_OPENED]).await;
    desk.switches("watchtower", false).await;
    let mut waiting = Vec::new();
    for days_ago in [40, 31, 29, 10, 0] {
        let number = desk.opens().await;
        sqlx::query(
            "UPDATE events SET created_at = now() - make_interval(days => $2)
             WHERE (data->>'ticket_number')::bigint = $1",
        )
        .bind(number)
        .bind(days_ago)
        .execute(&db)
        .await
        .unwrap();
        waiting.push(number);
    }
    assert_eq!(desk.delivers().await, 0);

    desk.switches("watchtower", true).await;
    assert_eq!(desk.delivers().await, 3);
    assert_eq!(taker.sent(), waiting[2..]);
    desk.removes().await;
    let (pending, ended, _) = desk.shown("watchtower").await;
    assert_eq!((pending, ended, stored(&db).await), (0, 2, 0));
}

/// An add-on that does not answer is tried with one event a round, however many wait for it, also past
/// twelve attempts: another add-on gets all of its own meanwhile, those that failed as often too, the
/// oldest first.
#[sqlx::test]
async fn an_add_on_that_does_not_answer_holds_up_no_other(db: PgPool) {
    let desk = Desk::new(&db).await;
    let silent = Taker::registered(&db, "assistant", &[TICKET_OPENED]).await;
    let other = Taker::registered(&db, "watchtower", &[TICKET_OPENED]).await;
    silent.now(Does::NotAnswer);
    from_before(&db, 1..=20, 3, Left::GivenUpFor("assistant")).await;
    from_before(&db, 101..=103, 1, Left::GivenUpFor("watchtower")).await;
    let recent = desk.opens().await;

    assert_eq!(desk.delivers().await, 4);
    let mut sent = other.sent();
    assert_eq!(sent.pop(), Some(recent));
    sent.sort();
    assert_eq!(sent, [101, 102, 103], "made before the ticket");
    assert_eq!(silent.sent().len(), 1);
    assert_eq!(desk.delivers().await, 0);
    assert!(silent.sent().is_empty(), "before 30 s");

    // For as long as it does not answer, at most every five minutes.
    let mut attempts = 0;
    for _ in 0..60 {
        desk.clock.advance(Duration::from_secs(60));
        let number = desk.opens().await;
        assert_eq!(desk.delivers().await, 1);
        assert_eq!(other.sent(), [number]);
        attempts += silent.sent().len();
    }
    assert!((12..=16).contains(&attempts), "{attempts} in an hour");
}

/// Add-ons take turns: one with many events that it refuses, however long each takes it, makes another
/// wait for one of them at a time. Past twelve attempts they have one line in the log for each round.
#[sqlx::test]
async fn add_ons_take_turns(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let desk = Desk::new(&db).await;
    let refusing = Taker::registered(&db, "assistant", &[TICKET_OPENED]).await;
    let other = Taker::registered(&db, "watchtower", &[TICKET_OPENED]).await;
    refusing.now(Does::Refuses);
    let turns = Turns::default();
    refusing.turns(&turns);
    other.turns(&turns);
    from_before(&db, 1..=6, 3, Left::GivenUpFor("assistant")).await;
    from_before(&db, 101..=103, 1, Left::GivenUpFor("watchtower")).await;

    assert_eq!(desk.delivers().await, 3);
    let turns = std::mem::take(&mut *turns.lock().unwrap());
    let places: Vec<usize> = (0..turns.len())
        .filter(|&n| turns[n] == "watchtower")
        .collect();
    assert_eq!((turns.len(), places), (9, vec![1, 3, 5]), "{turns:?}");
    let log = logs.text();
    assert_eq!(
        log.matches("could not deliver an event").count(),
        1,
        "{log}"
    );
}

/// An event that the add-on always refuses waits alone: its others go out meanwhile. When it never
/// answers for that event they go out between one attempt and the next, five minutes later at most.
#[sqlx::test]
async fn an_event_never_taken_does_not_hold_back_the_others(db: PgPool) {
    let desk = Desk::new(&db).await;
    let taker = Taker::registered(&db, "watchtower", &[TICKET_OPENED]).await;
    for does in [Does::Refuses, Does::NotAnswer] {
        let never = desk.opens().await;
        taker.with_one(never, does);
        let mut taken = Vec::new();
        for _ in 0..20 {
            let others = [desk.opens().await, desk.opens().await];
            for _ in 0..4 {
                desk.delivers().await;
                desk.clock.advance(Duration::from_secs(31));
            }
            taken.extend(taker.sent().into_iter().filter(|&number| number != never));
            assert!(taken.ends_with(&others), "{others:?} in {taken:?}");
            desk.clock.advance(Duration::from_secs(600));
        }
        assert!(taken.is_sorted(), "{taken:?}");
        assert_eq!(taken.len(), 40, "each once");
        // Also one made after many attempts with no other event to try.
        for _ in 0..12 {
            desk.clock.advance(Duration::from_secs(300));
            desk.delivers().await;
        }
        taker.sent();
        let late = desk.opens().await;
        for _ in 0..6 {
            desk.delivers().await;
            desk.clock.advance(Duration::from_secs(60));
        }
        assert!(taker.sent().contains(&late));
        // Taken in the end, so that the next one is alone.
        taker.with_one(never, Does::Takes);
        desk.clock.advance(HOUR);
        assert_eq!(desk.delivers().await, 1);
        taker.sent();
    }
}

/// What waited for an add-on that did not answer for long goes out within five minutes of its coming
/// back, the oldest first but for the one that found it back.
#[sqlx::test]
async fn an_add_on_back_after_long_gets_what_waited_oldest_first(db: PgPool) {
    let desk = Desk::new(&db).await;
    let taker = Taker::registered(&db, "watchtower", &[TICKET_OPENED]).await;
    taker.now(Does::NotAnswer);
    let mut waiting = Vec::new();
    for _ in 0..5 {
        waiting.push(desk.opens().await);
    }
    for minute in 0..20 * 60 {
        if minute % 200 == 0 {
            waiting.push(desk.opens().await);
        }
        assert_eq!(desk.delivers().await, 0);
        desk.clock.advance(Duration::from_secs(60));
    }
    taker.sent();

    taker.now(Does::Takes);
    let mut rounds = 0;
    while desk.shown("watchtower").await.0 > 0 {
        assert!(rounds < 6, "more than five minutes");
        desk.delivers().await;
        desk.clock.advance(Duration::from_secs(60));
        rounds += 1;
    }
    let mut sent = taker.sent();
    let first = sent.remove(0);
    waiting.retain(|&number| number != first);
    assert_eq!(sent, waiting);
}

/// Switched off and on again, an add-on that did not answer is tried at once, also when that is done
/// during another attempt that it does not answer.
#[sqlx::test]
async fn an_add_on_switched_on_is_tried_at_once(db: PgPool) {
    let desk = Desk::new(&db).await;
    let taker = Taker::registered(&db, "watchtower", &[TICKET_OPENED]).await;
    taker.now(Does::NotAnswer);
    desk.opens().await;
    assert_eq!(desk.delivers().await, 0);
    taker.now(Does::Takes);
    taker.sent();
    let number = desk.opens().await;
    assert_eq!(desk.delivers().await, 0, "it waits with the other");
    desk.switches("watchtower", false).await;
    desk.switches("watchtower", true).await;
    assert_eq!(desk.delivers().await, 1);
    assert_eq!(taker.sent(), [number]);

    taker.now(Does::NotAnswer);
    desk.opens().await;
    desk.clock.advance(HOUR);
    assert_eq!(desk.delivers().await, 0);
    desk.clock.advance(HOUR);
    let answers = Arc::new(Barrier::new(2));
    taker.meets(&answers);
    taker.sent();
    let meanwhile = async {
        while taker.0.lock().unwrap().events.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        desk.switches("watchtower", false).await;
        desk.switches("watchtower", true).await;
        // For the next one: this attempt still ends without an answer.
        taker.now(Does::Takes);
        taker.0.lock().unwrap().meets = None;
        answers.wait().await;
    };
    let (delivered, ()) = tokio::join!(desk.delivers(), meanwhile);
    assert_eq!(delivered, 1, "the other event");
}

/// How an earlier version left an event in the database.
enum Left {
    ForNobody,
    DeliveredTo(&'static str),
    /// After twelve failed attempts, the last a day ago.
    GivenUpFor(&'static str),
}

/// Events as an earlier version left them in the database: one for each ticket of `tickets`, made
/// `days` ago.
async fn from_before(db: &PgPool, tickets: std::ops::RangeInclusive<i32>, days: i32, left: Left) {
    let (addon, delivered) = match left {
        Left::ForNobody => (None, false),
        Left::DeliveredTo(addon) => (Some(addon), true),
        Left::GivenUpFor(addon) => (Some(addon), false),
    };
    sqlx::query(
        "WITH made AS (
             INSERT INTO events (id, kind, data, created_at)
             SELECT gen_random_uuid(), 'ticket.opened', jsonb_build_object('ticket_number', n),
                    now() - make_interval(days => $3)
             FROM generate_series($1, $2) n RETURNING id)
         INSERT INTO event_deliveries (event_id, addon_id, attempts, delivered_at, next_attempt_at)
         SELECT made.id, a.id, 12, CASE WHEN $5 THEN now() END, now() - interval '1 day'
         FROM made JOIN addons a ON a.name = $4",
    )
    .bind(tickets.start())
    .bind(tickets.end())
    .bind(days)
    .bind(addon)
    .bind(delivered)
    .execute(db)
    .await
    .unwrap();
}

/// The events of before the upgrade follow the same rule when the new version starts: those delivered
/// to all, or that no add-on receives, go; those undelivered for 30 days go and count; the others are
/// tried again, also where the earlier version had given up.
#[sqlx::test]
async fn the_events_of_before_the_upgrade_follow_the_rule(db: PgPool) {
    let desk = Desk::new(&db).await;
    let taker = Taker::registered(&db, "watchtower", &[TICKET_OPENED]).await;
    from_before(&db, 100..=102, 2, Left::ForNobody).await;
    from_before(&db, 200..=203, 2, Left::DeliveredTo("watchtower")).await;
    from_before(&db, 300..=304, 200, Left::GivenUpFor("watchtower")).await;
    from_before(&db, 400..=400, 20, Left::GivenUpFor("watchtower")).await;
    desk.removes().await;
    assert_eq!(stored(&db).await, 1);
    let (pending, ended, since) = desk.shown("watchtower").await;
    assert_eq!((pending, ended), (1, 5));
    assert!(about(&since, desk.clock.now()), "{since}");
    assert_eq!(desk.delivers().await, 1);
    assert_eq!((taker.sent(), stored(&db).await), (vec![400], 0));
}

/// Many events go a batch at a time: a batch that fails is undone whole, the count included, and what
/// was removed before it stays so. A core that starts goes on from there, and counts none twice.
#[sqlx::test]
async fn many_events_go_in_batches_and_on_after_a_restart(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let desk = Desk::new(&db).await;
    Taker::registered(&db, "watchtower", &[TICKET_OPENED]).await;
    from_before(&db, 1..=700, 200, Left::GivenUpFor("watchtower")).await;
    from_before(&db, 1001..=1500, 2, Left::DeliveredTo("watchtower")).await;
    // The second batch comes upon an event that something in the database holds back.
    for statement in [
        "CREATE TABLE held AS SELECT id FROM events ORDER BY id OFFSET 700 LIMIT 1",
        "CREATE FUNCTION hold_back() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
             IF OLD.id = (SELECT id FROM held) THEN RAISE EXCEPTION 'held back'; END IF;
             RETURN OLD; END $$",
        "CREATE TRIGGER hold_back BEFORE DELETE ON events FOR EACH ROW EXECUTE FUNCTION hold_back()",
    ] {
        sqlx::query(statement).execute(&db).await.unwrap();
    }
    desk.removes().await;
    assert_eq!(stored(&db).await, 700);
    let (pending, ended, _) = desk.shown("watchtower").await;
    assert_eq!(pending + ended, 700, "each counted once or still there");
    assert!((1..700).contains(&ended), "{ended}");
    let log = logs.text();
    let removal = |line: &&str| line.contains("events for add-ons");
    let lines: Vec<&str> = log.lines().filter(removal).collect();
    assert_eq!(lines.len(), 2, "{log}");
    assert!(lines[0].contains("INFO") && lines[0].contains("events=500"));
    assert!(lines[0].contains(&format!("undelivered={ended}")));
    assert!(lines[1].contains("WARN") && lines[1].contains("held back"));

    sqlx::query("DROP TRIGGER hold_back ON events")
        .execute(&db)
        .await
        .unwrap();
    desk.removes().await;
    let (pending, ended, _) = desk.shown("watchtower").await;
    assert_eq!((stored(&db).await, pending, ended), (0, 0, 700));
}

/// One core removes events at a time: another that comes meanwhile leaves them to it. Neither tickets
/// nor deliveries wait for a removal under way.
#[sqlx::test]
async fn a_removal_holds_up_nobody(db: PgPool) {
    let desk = Desk::new(&db).await;
    let taker = Taker::registered(&db, "watchtower", &[TICKET_OPENED]).await;
    from_before(&db, 100..=102, 200, Left::GivenUpFor("watchtower")).await;

    // Another core, stopped halfway through a batch.
    let mut other = db.begin().await.unwrap();
    take_the_turn(&mut other, ADDON_EVENTS_REMOVAL)
        .await
        .unwrap();
    for statement in [
        "SELECT 1 FROM addons FOR NO KEY UPDATE",
        "DELETE FROM event_deliveries",
        "DELETE FROM events",
    ] {
        sqlx::query(statement).execute(&mut *other).await.unwrap();
    }
    desk.removes().await;
    let number = desk.opens().await;
    assert_eq!(desk.delivers().await, 1);
    assert_eq!(taker.sent(), [number]);
    assert_eq!(desk.shown("watchtower").await, (3, 0, Value::Null));
    other.rollback().await.unwrap();
    tokio::join!(desk.removes(), desk.removes(), desk.removes());
    let (pending, ended, _) = desk.shown("watchtower").await;
    assert_eq!((pending, ended, stored(&db).await), (0, 3, 0));
}

/// An event being delivered as its 30 days pass is left as it is, without waiting for it: it goes with
/// its delivery if it arrives, and at a later round, counted, if it does not.
#[sqlx::test]
async fn a_removal_leaves_a_delivery_under_way(db: PgPool) {
    let desk = Desk::new(&db).await;
    let taker = Taker::registered(&db, "watchtower", &[TICKET_OPENED]).await;
    from_before(&db, 100..=102, 200, Left::GivenUpFor("watchtower")).await;
    let answers = Arc::new(Barrier::new(2));
    taker.now(Does::Refuses);
    let late = desk.opens().await;
    taker.meets(&answers);
    let young = Clock::shifted();
    let sending = deliver_due(&db, &desk.client, &young);
    desk.clock.advance(31 * DAY);
    let meanwhile = async {
        while taker.0.lock().unwrap().events.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        desk.removes().await;
        let (pending, ended, _) = desk.shown("watchtower").await;
        assert_eq!((pending, ended), (1, 3));
        answers.wait().await;
    };
    let (sent, ()) = tokio::join!(sending, meanwhile);
    assert_eq!((sent.unwrap(), taker.sent()), (0, vec![late]));
    desk.removes().await;
    let (pending, ended, _) = desk.shown("watchtower").await;
    assert_eq!((pending, ended, stored(&db).await), (0, 4, 0));
}

/// An event recorded while its add-on is being changed is stored for it, whole: what is stored always
/// has an add-on it waits for.
#[sqlx::test]
async fn an_event_made_as_add_ons_change_is_whole_or_not_there(db: PgPool) {
    let mut changing = db.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO addons (id, name, url, event_secret, token_hash, events)
         VALUES (gen_random_uuid(), 'watchtower', 'http://127.0.0.1:9', '', '', $1)",
    )
    .bind([TICKET_STATE_CHANGED])
    .execute(&mut *changing)
    .await
    .unwrap();
    let mut change = db.begin().await.unwrap();
    let data = json!({"ticket_number": 1, "old_state": "open", "new_state": "resolved",
        "changed_by": {"kind": "agent", "agent": {"id": Uuid::nil(), "name": "marco"}}});
    emit(&mut change, TICKET_STATE_CHANGED, data.clone())
        .await
        .unwrap();
    changing.commit().await.unwrap();
    emit(&mut change, TICKET_STATE_CHANGED, data).await.unwrap();
    change.commit().await.unwrap();
    let orphans: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events e
         WHERE NOT EXISTS (SELECT 1 FROM event_deliveries d WHERE d.event_id = e.id)",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!((stored(&db).await, orphans), (1, 0));
}
