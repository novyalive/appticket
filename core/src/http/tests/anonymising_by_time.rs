//! Closed tickets and departed requesters anonymised by themselves once their retention time has passed
//! (docs/domain-rules.md, "Anonymising"; ADR 0022): which are and when, the switch and the time read and changed
//! through the API, the run, and what the activity record says of it.
//!
//! A time has passed by the database's clock too, which no test moves: what happens here is of years gone by.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use super::anonymising::{ADA, BO, DONE, Desk, NAME, answering, e_mail};
use super::security_record::{all_entries, refuse_entries};
use super::security_record_retention::{DAY, clock_at};
use super::ticket_turns::instant;
use super::{Client, Logs, agent_with, before_the_upgrade};
use crate::advisory_locks::{ANONYMISING_BY_TIME, take_the_turn};
use crate::anonymising::by_time::{Rounds, TICKETS_AT_ONCE as BATCH, anonymise_past};
use crate::cli::{self, PersonalDataCommand};
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::roles::Permission;
use crate::testing;

pub(super) const RETENTION: &str = "/api/admin/personal-data/retention";
pub(super) const REFUSED: StatusCode = StatusCode::CONFLICT;

impl Desk {
    /// The desk while the core's clock says `at`, where nothing is anonymised by itself yet.
    pub(super) async fn at(db: &PgPool, at: &str) -> Desk {
        let mut desk = Desk::new(db).await;
        desk.marco.state.clock = clock_at(at);
        desk
    }

    pub(super) fn clock(&self) -> &Clock {
        &self.marco.state.clock
    }

    /// The clock goes on, or back, to `at`.
    pub(super) fn goes_to(&self, at: &str) {
        let by = instant(&json!(at)) - self.clock().now();
        if by.is_negative() {
            self.clock().set_back(by.unsigned_abs());
        } else {
            self.clock().advance(by.unsigned_abs());
        }
    }

    /// The e-mail arrives now; the number of the ticket it is on, if any.
    pub(super) async fn receives_now(&self, raw: &str) -> Option<i64> {
        let mut tx = self.db.begin().await.unwrap();
        crate::mail::store(&mut tx, self.clock(), 1, raw.as_bytes())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        sqlx::query_scalar(
            "SELECT t.number FROM messages m LEFT JOIN tickets t ON t.id = m.ticket_id
             WHERE m.direction = 'inbound' ORDER BY m.created_at DESC, m.id = (
                 SELECT id FROM messages WHERE rfc_message_id = $1) DESC LIMIT 1",
        )
        .bind(
            raw.split("Message-ID: <")
                .nth(1)
                .and_then(|id| id.split('>').next()),
        )
        .fetch_one(&self.db)
        .await
        .unwrap()
    }

    /// Whoever has the address `from` opens a ticket with the e-mail `id`.
    pub(super) async fn opens(&self, from: &str, id: &str) -> i64 {
        self.clock().advance(Duration::from_secs(1));
        let raw = e_mail(from, id, "", "It jams.\r\n");
        self.receives_now(&raw).await.expect("a ticket")
    }

    /// The requester departs, by the core's clock.
    pub(super) async fn departs_now(&self, requester: Uuid) {
        self.departs(requester).await;
        sqlx::query("UPDATE requesters SET departed_at = $2 WHERE id = $1")
            .bind(requester)
            .bind(self.clock().now())
            .execute(&self.db)
            .await
            .unwrap();
    }

    pub(super) async fn runs(&self) {
        anonymise_past(&self.db, self.clock(), &mut Rounds::default()).await;
    }

    /// What is anonymised by itself from now on, with the numbers it concerns confirmed.
    pub(super) async fn keeps(&self, on: bool, months: i32) {
        let confirmed = reads(&self.marco, months).await;
        let asked = json!({"on": on, "months": months, "confirmed": confirmed});
        self.marco.does("PUT", RETENTION, asked, DONE).await;
        // What comes next has an entry after this one.
        self.clock().advance(Duration::from_secs(1));
    }

    /// Whether the ticket has its title and its texts, or neither.
    pub(super) async fn has_texts(&self, number: i64) -> bool {
        let ticket = self.marco.get(&format!("/api/tickets/{number}")).await;
        let has = ticket["anonymised_at"].is_null();
        assert_eq!(ticket["title"] != "Anonymised ticket", has, "{ticket}");
        for entry in ticket["timeline"].as_array().unwrap() {
            if entry["kind"] == "message" {
                assert_eq!(entry["body_text"] != "[anonymised]", has, "{entry}");
            }
        }
        has
    }

    /// Whether the requester has their name.
    pub(super) async fn has_name(&self, requester: Uuid) -> bool {
        let path = format!("/api/requesters/{requester}");
        let requester = self.marco.get(&path).await;
        let has = requester["anonymised_at"].is_null();
        assert_eq!(requester["name"] != "Anonymised requester", has);
        has
    }

    /// The entries on anonymising by itself: what each is, and its values before and after.
    pub(super) async fn told(&self) -> Vec<(String, Value, Value)> {
        let entries = all_entries(&self.marco).await.into_iter();
        entries
            .filter(|entry| entry["concerns"] == "personal_data")
            .map(|entry| {
                assert_eq!(entry["category"], "security");
                let text = entry["kind"].as_str().unwrap().to_owned();
                (text, entry["before"].clone(), entry["after"].clone())
            })
            .collect()
    }

    /// A requester of Brightfield with the address `name@brightfield.test`.
    async fn requester(&self, name: &str) -> Uuid {
        let address = format!("{name}@brightfield.test");
        testing::requester(&self.db, self.brightfield, &address).await
    }
}

/// The entry of a run.
fn anonymised(tickets: i64, requesters: i64) -> (String, Value, Value) {
    (
        "personal_data.anonymised".to_owned(),
        Value::Null,
        json!({"tickets": tickets, "requesters": requesters}),
    )
}

/// A closed ticket keeps its texts to the second, and loses them then, counted from when it was closed and not
/// from when it was resolved; a resolved one never does, however long ago it was.
#[sqlx::test]
async fn a_closed_ticket_loses_its_texts_once_its_time_has_passed(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    desk.keeps(true, 12).await;
    let closed = desk.opens(BO, "one").await;
    let resolved = desk.opens(BO, "two").await;
    for number in [closed, resolved] {
        desk.marco.moves(number, "resolved").await;
    }
    desk.goes_to("2020-02-29T10:00:00Z");
    desk.closes(closed).await;

    for (at, has_texts) in [
        ("2021-02-28T09:59:59Z", true),
        ("2021-02-28T10:00:00Z", false),
        ("2026-02-01T10:00:00Z", false),
    ] {
        desk.goes_to(at);
        desk.runs().await;
        assert_eq!(desk.has_texts(closed).await, has_texts, "at {at}");
        assert!(desk.has_texts(resolved).await, "at {at}");
    }
    // Bo never departed.
    assert!(desk.has_name(desk.bo).await);
}

/// A requester goes once they departed that long ago and no ticket of theirs keeps its texts, in the same run as
/// their last ticket. Whoever did not depart, came back, departed again since, or has a ticket of any state with
/// its texts keeps their data, and so does one whose message waits in the inbox, until it is sorted.
#[sqlx::test]
async fn a_departed_requester_goes_with_the_last_of_their_texts(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    desk.keeps(true, 12).await;
    let mut people = Vec::new();
    for name in ["cora", "dan", "eve", "finn", "gwen", "hal"] {
        people.push(desk.requester(name).await);
    }
    let [back, again, resolved, late, waits, recent] = people[..] else {
        unreachable!("six");
    };
    let adas = desk.opens(ADA, "one").await;
    let left_resolved = desk.opens("eve@brightfield.test", "two").await;
    let closed_late = desk.opens("finn@brightfield.test", "three").await;
    desk.closes(adas).await;
    desk.marco.moves(left_resolved, "resolved").await;
    for requester in [desk.ada, back, again, resolved, late, waits] {
        desk.departs_now(requester).await;
    }
    let none = json!({});
    desk.goes_to("2020-08-01T09:00:00Z");
    desk.closes(closed_late).await;
    desk.departs_now(recent).await;
    for requester in [back, again] {
        let path = format!("/api/requesters/{requester}/bring-back");
        desk.marco.does("POST", &path, none.clone(), DONE).await;
    }
    desk.departs_now(again).await;
    let raw = e_mail("gwen@brightfield.test", "four", "", "Is it mine?\r\n");
    assert_eq!(desk.receives_now(&raw).await, None);

    // The numbers say so first.
    desk.goes_to("2021-01-10T09:30:00Z");
    let concerned = desk.marco.get(&format!("{RETENTION}/12")).await;
    assert_eq!(concerned, json!({"tickets": 1, "requesters": 1}));
    desk.runs().await;
    assert!(!desk.has_texts(adas).await);
    assert!(!desk.has_name(desk.ada).await);
    for requester in [desk.bo, back, again, resolved, late, waits, recent] {
        assert!(desk.has_name(requester).await);
    }
    assert!(desk.has_texts(left_resolved).await && desk.has_texts(closed_late).await);

    // What kept them is over, but for the one who came back and the one with a ticket never closed.
    let inbox = desk.marco.get("/api/inbox").await;
    let waiting = inbox[0]["id"].as_str().unwrap();
    let path = format!("/api/inbox/{waiting}/discard");
    desk.marco.does("POST", &path, none, DONE).await;
    desk.goes_to("2021-08-01T10:00:00Z");
    desk.runs().await;
    for (requester, has_name) in [
        (again, false),
        (late, false),
        (waits, false),
        (recent, false),
        (back, true),
        (resolved, true),
        (desk.bo, true),
    ] {
        assert_eq!(desk.has_name(requester).await, has_name);
    }
}

/// A ticket that a more recent one follows goes, and the recent one keeps what it says, its requester, and the
/// ticket it follows.
#[sqlx::test]
async fn a_ticket_that_another_follows_goes_without_harm_to_it(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    desk.keeps(true, 12).await;
    let old = desk.opens(ADA, "one").await;
    desk.closes(old).await;
    desk.goes_to("2020-12-20T09:00:00Z");
    let raw = e_mail(ADA, "two", &answering("one"), "Again.\r\n");
    let recent = desk.receives_now(&raw).await.unwrap();
    assert_ne!(recent, old);
    desk.goes_to("2021-01-20T09:00:00Z");
    let path = format!("/api/tickets/{recent}");
    let mut before = desk.marco.get(&path).await;
    assert_eq!(before["follows"]["number"], old);

    desk.runs().await;
    assert!(!desk.has_texts(old).await);
    let mut after = desk.marco.get(&path).await;
    // All but that what it follows is anonymised now, and that a draft begun before is to be read again.
    for ticket in [&mut before, &mut after] {
        ticket["follows"].take();
        ticket["removals"].take();
    }
    assert_eq!(after, before);
    assert!(desk.has_texts(recent).await);
    let old = desk.marco.get(&format!("/api/tickets/{old}")).await;
    assert_eq!(old["followed_by"][0]["number"], recent);
    // And is answered as any other.
    let reply = json!({"body": "On our way."});
    let replies = format!("/api/tickets/{recent}/replies");
    desk.marco
        .does("POST", &replies, reply, StatusCode::ACCEPTED)
        .await;
}

/// What the agent confirms, who has just read how it is set and what a retention time of `months` concerns.
async fn reads(agent: &Client, months: i32) -> Value {
    let set = agent.get(RETENTION).await["retention"].clone();
    let concerned = agent.get(&format!("{RETENTION}/{months}")).await;
    confirmed(
        set["on"] == true,
        set["months"].as_i64().unwrap(),
        [&concerned["tickets"], &concerned["requesters"]].map(|n| n.as_i64().unwrap()),
    )
}

/// What confirms the numbers, of tickets and of requesters, read while it was so.
fn confirmed(on: bool, months: i64, [tickets, requesters]: [i64; 2]) -> Value {
    json!({"on": on, "months": months, "tickets": tickets, "requesters": requesters})
}

/// How anonymising by itself is set, as the command line says it.
pub(super) async fn set(db: &PgPool) -> String {
    let mut out = Vec::new();
    cli::personal_data(
        db,
        PersonalDataCommand::Retention,
        &mut std::io::empty(),
        &mut out,
    )
    .await
    .unwrap();
    String::from_utf8(out).unwrap()
}

/// What it says of tickets and requesters, which comes first.
async fn set_of_tickets(db: &PgPool) -> String {
    let said = set(db).await;
    said.split_inclusive('\n').next().unwrap().to_owned()
}

const SET_ON: &str = "anonymising by itself is on: a ticket 12 months after it was closed, and a requester \
    12 months after they departed, once no ticket of theirs has texts left\n";
const SET_OFF: &str = "anonymising by itself is off: closed tickets and departed requesters keep their data; \
    the retention time that is set, 12 months, counts once it is turned on in Administration\n";

/// A new installation starts with it on, and a later start leaves it as the help desk made it.
#[sqlx::test(migrations = false)]
async fn a_new_installation_starts_with_it_on(db: PgPool) {
    crate::migrations::apply(&db).await.unwrap();
    assert_eq!(set_of_tickets(&db).await, SET_ON);
    let marco = Client::new(&db).await;
    let kept = marco.get(RETENTION).await;
    let on = json!({"on": true, "months": 12, "waits_to_be_confirmed": false});
    assert_eq!(kept["retention"], on);
    // It works with no action of anybody's.
    let brightfield = testing::customer(&db, "Brightfield").await;
    let bo = testing::requester(&db, brightfield, BO).await;
    testing::let_tickets_change_past_the_core(&db).await;
    let number = testing::ticket(&db, brightfield, Some(bo), "one").await;
    closed_long_ago(&db, number).await;
    anonymise_past(&db, &Clock::system(), &mut Rounds::default()).await;
    let ticket = marco.get(&format!("/api/tickets/{number}")).await;
    assert!(!ticket["anonymised_at"].is_null());

    // Another core of the same first start, a moment later, leaves since when it is on.
    let since = async || -> Option<OffsetDateTime> {
        let since = "SELECT default_since FROM personal_data_retention";
        sqlx::query_scalar(since).fetch_one(&db).await.unwrap()
    };
    let first = since().await;
    crate::anonymising::retention::on_from_the_start(&db, &Clock::system())
        .await
        .unwrap();
    assert!(first.is_some() && since().await == first);

    let off = json!({"on": false});
    marco.does("PUT", RETENTION, off, DONE).await;
    crate::migrations::apply(&db).await.unwrap();
    assert_eq!(set_of_tickets(&db).await, SET_OFF);
}

/// The ticket was closed 13 months ago.
async fn closed_long_ago(db: &PgPool, number: i64) {
    sqlx::query(
        "UPDATE tickets SET state = 'closed', turn_since = now() - interval '13 months'
         WHERE number = $1",
    )
    .bind(number)
    .execute(db)
    .await
    .unwrap();
}

/// A new installation that is given what is older than itself, as from a backup, anonymises nothing by the mere
/// default: it waits for somebody to confirm the numbers, says so where it is set, and once in the log. A longer
/// time confirms nothing.
#[sqlx::test(migrations = false)]
async fn what_is_older_than_the_installation_waits_to_be_confirmed(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let (clock, mut rounds) = (Clock::system(), Rounds::default());
    crate::migrations::apply(&db).await.unwrap();
    let marco = Client::new(&db).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    let bo = testing::requester(&db, brightfield, BO).await;
    testing::let_tickets_change_past_the_core(&db).await;
    let [old, recent] = [
        testing::ticket(&db, brightfield, Some(bo), "one").await,
        testing::ticket(&db, brightfield, Some(bo), "two").await,
    ];
    for number in [old, recent] {
        closed_long_ago(&db, number).await;
    }
    sqlx::query("UPDATE tickets SET created_at = now() - interval '3 years' WHERE number = $1")
        .bind(old)
        .execute(&db)
        .await
        .unwrap();
    let have_texts = async || -> bool {
        let kept = "SELECT bool_and(anonymised_at IS NULL) FROM tickets";
        sqlx::query_scalar(kept).fetch_one(&db).await.unwrap()
    };
    let waits = async || marco.get(RETENTION).await["retention"]["waits_to_be_confirmed"].clone();

    for _ in 0..3 {
        anonymise_past(&db, &clock, &mut rounds).await;
        assert!(have_texts().await);
    }
    let said = "somebody who manages personal data has to confirm it first";
    assert_eq!(logs.text().matches(said).count(), 1, "{}", logs.text());
    assert_eq!(waits().await, true);
    let set_now = set(&db).await;
    assert!(set_now.contains("waits to be confirmed"), "{set_now}");

    let months = json!({"months": 13});
    marco.does("PUT", RETENTION, months, DONE).await;
    assert_eq!(waits().await, true);
    let on = json!({"on": true});
    let refused = marco.does("PUT", RETENTION, on, REFUSED).await;
    let why = refused["error"].as_str().unwrap();
    assert!(why.contains("(2 and 0 at this moment)"), "{why}");
    anonymise_past(&db, &clock, &mut rounds).await;
    assert!(have_texts().await);

    let on = json!({"on": true, "confirmed": confirmed(true, 13, [2, 0])});
    marco.does("PUT", RETENTION, on.clone(), DONE).await;
    assert_eq!(waits().await, false);
    let entries = marco
        .get("/api/admin/security-record?concerns=personal_data")
        .await;
    let entry = &entries["entries"][0];
    assert_eq!(entry["before"], json!({"confirmed": false}));
    assert_eq!(entry["after"], json!({"confirmed": true}));
    // Again it changes nothing, and has no entry.
    marco.does("PUT", RETENTION, on, DONE).await;
    let same = marco.get("/api/admin/security-record?concerns=personal_data");
    assert_eq!(same.await["entries"], entries["entries"]);
    anonymise_past(&db, &clock, &mut rounds).await;
    assert!(!have_texts().await);
}

/// One that upgrades starts with it off, whatever is in it: closed tickets of any age and requesters who departed
/// long ago stay as they were, and so they do at the next starts.
#[sqlx::test(migrations = false)]
async fn an_upgraded_installation_starts_with_it_off_and_loses_nothing(db: PgPool) {
    before_the_upgrade(&db, "retention time of tickets and requesters").await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    testing::let_tickets_change_past_the_core(&db).await;
    let ada = testing::requester(&db, brightfield, ADA).await;
    for (years, id) in [(0, "one"), (2, "two"), (15, "three")] {
        let number = testing::ticket(&db, brightfield, Some(ada), id).await;
        sqlx::query(
            "UPDATE tickets SET state = 'closed', turn_since = now() - make_interval(years => $2)
             WHERE number = $1",
        )
        .bind(number)
        .bind(years)
        .execute(&db)
        .await
        .unwrap();
    }
    sqlx::query("UPDATE requesters SET departed_at = now() - interval '15 years'")
        .execute(&db)
        .await
        .unwrap();
    let texts = async || -> Vec<String> {
        sqlx::query_scalar(
            "SELECT title FROM tickets UNION ALL SELECT body_text FROM messages
             UNION ALL SELECT address FROM requester_addresses",
        )
        .fetch_all(&db)
        .await
        .unwrap()
    };
    let before = texts().await;

    for _ in 0..2 {
        crate::migrations::apply(&db).await.unwrap();
        assert!(set(&db).await.contains("nothing is removed by itself yet"));
        anonymise_past(&db, &Clock::system(), &mut Rounds::default()).await;
        assert_eq!(texts().await, before);
    }
    // Nothing of it in the record, and the numbers that whoever turns it on reads first.
    let marco = Client::new(&db).await;
    let concerned = marco.get(&format!("{RETENTION}/12")).await;
    assert_eq!(concerned, json!({"tickets": 2, "requesters": 0}));
}

/// An installation whose first start stopped before its end has it off: what is not certain anonymises nothing.
#[sqlx::test(migrations = false)]
async fn a_first_start_that_stopped_midway_leaves_it_off(db: PgPool) {
    sqlx::migrate!().run(&db).await.unwrap();
    crate::migrations::apply(&db).await.unwrap();
    assert_eq!(set_of_tickets(&db).await, SET_OFF);
}

/// A shorter time whose numbers are confirmed ends the waiting too, and a run that follows does what was confirmed.
#[sqlx::test(migrations = false)]
async fn a_shorter_time_confirms_what_waits(db: PgPool) {
    crate::migrations::apply(&db).await.unwrap();
    let marco = Client::new(&db).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    let bo = testing::requester(&db, brightfield, BO).await;
    testing::let_tickets_change_past_the_core(&db).await;
    let number = testing::ticket(&db, brightfield, Some(bo), "one").await;
    closed_long_ago(&db, number).await;
    sqlx::query("UPDATE tickets SET created_at = now() - interval '3 years'")
        .execute(&db)
        .await
        .unwrap();
    let waits = async || marco.get(RETENTION).await["retention"]["waits_to_be_confirmed"].clone();
    assert_eq!(waits().await, true);
    let shorter = json!({"months": 6, "confirmed": reads(&marco, 6).await});
    marco.does("PUT", RETENTION, shorter, DONE).await;
    assert_eq!(waits().await, false);
    anonymise_past(&db, &Clock::system(), &mut Rounds::default()).await;
    let ticket = marco.get(&format!("/api/tickets/{number}")).await;
    assert!(!ticket["anonymised_at"].is_null());
}

/// Turning it on and a shorter time take the very numbers of that moment, and are refused with them otherwise; a
/// longer time and turning it off take none.
#[sqlx::test]
async fn turning_it_on_and_shortening_are_confirmed_with_the_numbers(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    for id in ["one", "two"] {
        let number = desk.opens(ADA, id).await;
        desk.closes(number).await;
    }
    desk.departs_now(desk.ada).await;
    let bos = desk.opens(BO, "three").await;
    desk.closes(bos).await;
    desk.goes_to("2021-01-20T09:00:00Z");
    let marco = &desk.marco;
    let of_now = json!({"tickets": 3, "requesters": 1});
    assert_eq!(marco.get(&format!("{RETENTION}/12")).await, of_now);
    let refused = async |on: bool, months: i32, confirmed: Value, says: &str| {
        let before = marco.get(RETENTION).await;
        let asked = json!({"on": on, "months": months, "confirmed": confirmed});
        let answer = marco.does("PUT", RETENTION, asked, REFUSED).await;
        assert_eq!(answer["code"], "anonymising_not_confirmed");
        let why = answer["error"].as_str().unwrap();
        assert!(why.contains(says), "{why}");
        assert_eq!(marco.get(RETENTION).await, before);
    };
    for wrong in [
        Value::Null,
        confirmed(false, 12, [2, 1]),
        confirmed(false, 12, [4, 1]),
        confirmed(false, 12, [3, 0]),
    ] {
        refused(true, 12, wrong, "(3 and 1 at this moment)").await;
    }
    // Shortened while it is off too: it would concern them once it is on.
    let once_on = "once it is turned on (3 and 1 at this moment)";
    refused(false, 11, Value::Null, once_on).await;
    // Longer and on at once: with the longer time, which concerns none.
    let of_12 = confirmed(false, 12, [3, 1]);
    refused(true, 24, of_12, "(0 and 0 at this moment)").await;

    let on = json!({"on": true, "months": 24, "confirmed": confirmed(false, 12, [0, 0])});
    marco.does("PUT", RETENTION, on, DONE).await;
    refused(true, 12, Value::Null, "(3 and 1 at this moment)").await;
    for (on, months) in [(true, 36), (false, 36), (false, 120)] {
        let asked = json!({"on": on, "months": months});
        marco.does("PUT", RETENTION, asked, DONE).await;
    }
    // The limits, whoever asks.
    for months in [0, 121, -1] {
        let why = "The retention time of tickets and requesters is from 1 to 120 months.";
        let asked = json!({"on": false, "months": months});
        let answer = marco.does("PUT", RETENTION, asked, REFUSED).await;
        assert_eq!(answer["error"], why);
        let (status, answer) = marco
            .call("GET", &format!("{RETENTION}/{months}"), None)
            .await;
        assert_eq!((status, &answer["error"]), (REFUSED, &json!(why)));
    }
    desk.runs().await;
    assert!(desk.has_texts(bos).await && desk.has_name(desk.ada).await);
}

/// The desk where one closed ticket is past a retention time of 12 months, and a second agent who may change it.
async fn two_agents(db: &PgPool) -> (Desk, Client) {
    let desk = Desk::at(db, "2020-01-10T09:00:00Z").await;
    let number = desk.opens(ADA, "one").await;
    desk.closes(number).await;
    desk.goes_to("2021-06-01T09:00:00Z");
    let it = [Permission::ManagePersonalData];
    let mut tom = agent_with(db, "tom@northgate.test", &it, &CustomerAccess::All).await;
    tom.state.clock = desk.clock().clone();
    (desk, tom)
}

/// Two agents who have the page open at once change one thing each: what the other did meanwhile stays, and turning
/// it off and a longer time are never refused.
#[sqlx::test]
async fn a_change_leaves_the_rest_as_another_agent_set_it(db: PgPool) {
    let (desk, tom) = two_agents(&db).await;
    for (toms, marcos, both) in [
        // A longer time, and it is turned off by who read the shorter one.
        (json!({"months": 24}), json!({"on": false}), (false, 24)),
        // Turned on, and a longer time by who read that it was off.
        (
            json!({"on": true, "confirmed": confirmed(false, 24, [0, 0])}),
            json!({"months": 36}),
            (true, 36),
        ),
    ] {
        tom.does("PUT", RETENTION, toms, DONE).await;
        desk.marco.does("PUT", RETENTION, marcos, DONE).await;
        let kept = desk.marco.get(RETENTION).await;
        let (on, months) = both;
        assert_eq!(kept["retention"]["on"], on);
        assert_eq!(kept["retention"]["months"], months);
    }
}

/// What an agent confirms is for how it was set when they read the numbers: when another agent changed it meanwhile,
/// also with the same numbers, nothing changes, and they are told how it is now. Confirmed again so, it does.
#[sqlx::test]
async fn a_confirmation_is_for_what_was_shown(db: PgPool) {
    let (desk, tom) = two_agents(&db).await;
    let marco = &desk.marco;
    for (toms, marcos, now) in [
        // Shortened by who read that nothing is anonymised while it is off, and it was turned on.
        (
            json!({"on": true}),
            json!({"months": 6}),
            "it is on, with a retention time of 12 months",
        ),
        // Turned off, and a shorter time by who read that it was on.
        (
            json!({"on": false}),
            json!({"months": 5}),
            "it is off, with a retention time of 6 months",
        ),
        // Turned on by who read another time, which concerns as many.
        (
            json!({"months": 4}),
            json!({"on": true}),
            "it is off, with a retention time of 4 months",
        ),
        // It is on already, but for another time than the one they read.
        (
            json!({"months": 3}),
            json!({"on": true}),
            "it is on, with a retention time of 3 months",
        ),
    ] {
        let with = async |agent: &Client, asked: &Value| {
            let set = agent.get(RETENTION).await["retention"]["months"].as_i64();
            let months = asked["months"].as_i64().or(set).unwrap();
            let mut asked = asked.clone();
            asked["confirmed"] = reads(agent, i32::try_from(months).unwrap()).await;
            asked
        };
        let read_before = with(marco, &marcos).await;
        tom.does("PUT", RETENTION, with(&tom, &toms).await, DONE)
            .await;
        let set_by_tom = marco.get(RETENTION).await;
        let told = desk.told().await;
        let refused = marco.does("PUT", RETENTION, read_before, REFUSED).await;
        assert_eq!(refused["code"], "anonymising_not_confirmed");
        let why = refused["error"].as_str().unwrap();
        assert!(why.contains(now), "{why}");
        assert!(why.contains("(1 and 0 at this moment)"), "{why}");
        assert_eq!(marco.get(RETENTION).await, set_by_tom);
        assert_eq!(desk.told().await, told);
        marco
            .does("PUT", RETENTION, with(marco, &marcos).await, DONE)
            .await;
        let kept = marco.get(RETENTION).await["retention"].clone();
        for (what, value) in marcos.as_object().unwrap() {
            assert_eq!(kept[what], *value);
        }
    }
}

/// A run that follows a change has an entry of its own, however lately there was another.
#[sqlx::test]
async fn a_run_after_a_change_has_its_own_entry(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    let first = desk.opens(ADA, "one").await;
    desk.closes(first).await;
    desk.goes_to("2020-10-10T09:00:00Z");
    for id in ["two", "three"] {
        let number = desk.opens(BO, id).await;
        desk.closes(number).await;
    }
    desk.goes_to("2021-06-01T09:00:00Z");
    desk.keeps(true, 12).await;
    desk.runs().await;
    desk.clock().advance(Duration::from_secs(600));
    desk.keeps(true, 6).await;
    desk.runs().await;
    let told = desk.told().await;
    let runs: Vec<_> = told
        .into_iter()
        .filter(|(kind, _, _)| kind == "personal_data.anonymised")
        .collect();
    assert_eq!(runs, [anonymised(1, 0), anonymised(2, 0)]);
}

/// Each change has its entry, with what changed before and after, and one that changes nothing has none; without
/// its entry nothing changes.
#[sqlx::test]
async fn each_change_is_in_the_record(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    for (on, months) in [(true, 12), (true, 12), (true, 6), (false, 24)] {
        desk.keeps(on, months).await;
    }
    let changed = |before: Value, after: Value| {
        let kind = "personal_data.retention_changed".to_owned();
        (kind, before, after)
    };
    let all = [
        changed(json!({"on": false}), json!({"on": true})),
        changed(
            json!({"retention_months": 12}),
            json!({"retention_months": 6}),
        ),
        changed(
            json!({"on": true, "retention_months": 6}),
            json!({"on": false, "retention_months": 24}),
        ),
    ];
    assert_eq!(desk.told().await, all);
    let entries = desk
        .marco
        .get("/api/admin/security-record?concerns=personal_data");
    let entry = &entries.await["entries"][0];
    assert_eq!(entry["by_whom"], "agent");
    assert_eq!(entry["severity"], "warning");
    assert!(entry["concerns_id"].is_null() && entry["concerns_name"].is_null());

    refuse_entries(&db, true).await;
    let asked = json!({"on": false, "months": 36});
    let (status, _) = desk.marco.call("PUT", RETENTION, Some(asked)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    refuse_entries(&db, false).await;
    let kept = desk.marco.get(RETENTION).await;
    assert_eq!(kept["retention"]["on"], false);
    assert_eq!(kept["retention"]["months"], 24);
}

/// It takes the permission and access to all customers, to read it, to count and to change it: the numbers are of
/// the whole help desk.
#[sqlx::test]
async fn only_those_who_manage_personal_data_of_every_customer_change_it(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    let every_other: Vec<Permission> = Permission::ALL
        .into_iter()
        .filter(|p| *p != Permission::ManagePersonalData)
        .collect();
    let it = [Permission::ManagePersonalData];
    for (email, permissions, access, why) in [
        (
            "sara@northgate.test",
            &every_other[..],
            CustomerAccess::All,
            "Your role does not allow managing personal data.",
        ),
        (
            "lena@northgate.test",
            &it[..],
            CustomerAccess::Only(vec![desk.brightfield]),
            "Only an agent with access to all customers can change whether and when personal data is anonymised by \
             itself.",
        ),
    ] {
        let agent = agent_with(&db, email, permissions, &access).await;
        let counted = format!("{RETENTION}/12");
        let on = json!({"on": true, "confirmed": confirmed(false, 12, [0, 0])});
        for (method, uri, body) in [
            ("GET", RETENTION, None),
            ("GET", &counted, None),
            ("PUT", RETENTION, Some(on)),
        ] {
            let (status, answer) = agent.call(method, uri, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {answer}");
            assert_eq!(answer["error"], why);
        }
    }
    assert_eq!(set_of_tickets(&db).await, SET_OFF);
    let tom = agent_with(&db, "tom@northgate.test", &it, &CustomerAccess::All).await;
    let on = json!({"on": true, "confirmed": reads(&tom, 12).await});
    tom.does("PUT", RETENTION, on, DONE).await;
    assert_eq!(set_of_tickets(&db).await, SET_ON);
}

/// Who waits to change it is asked again whether they may: a role that lost the permission meanwhile, or a session that
/// ended, changes nothing.
#[sqlx::test]
async fn who_may_change_it_is_asked_again_after_waiting(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    desk.keeps(true, 12).await;
    let it = [Permission::ManagePersonalData];
    for (email, meanwhile, status) in [
        (
            "tom@northgate.test",
            "UPDATE roles SET permissions = '{}' WHERE id = (SELECT role_id FROM agents WHERE email = $1)",
            StatusCode::FORBIDDEN,
        ),
        (
            "sara@northgate.test",
            "DELETE FROM agent_sessions WHERE agent_id = (SELECT id FROM agents WHERE email = $1)",
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let agent = agent_with(&db, email, &it, &CustomerAccess::All).await;
        let mut holder = db.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM agents WHERE email = $1 FOR UPDATE")
            .bind(email)
            .execute(&mut *holder)
            .await
            .unwrap();
        let off = json!({"on": false});
        let ((answered, answer), ()) =
            tokio::join!(agent.call("PUT", RETENTION, Some(off)), async {
                assert!(testing::some_statement_waits_for_a_lock(&db).await);
                sqlx::query(meanwhile)
                    .bind(email)
                    .execute(&mut *holder)
                    .await
                    .unwrap();
                holder.commit().await.unwrap();
            });
        assert_eq!(answered, status, "{answer}");
        assert_eq!(set_of_tickets(&db).await, SET_ON);
    }
}

/// The resolved tickets never closed for longer than the retention time are counted, whether it is on or off, and
/// listed, within the customer access of who reads the list.
#[sqlx::test]
async fn the_resolved_tickets_never_closed_are_counted_and_listed(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    testing::requester(&db, oakmont, "kit@oakmont.test").await;
    let old = desk.opens(BO, "one").await;
    let oakmonts = desk.opens("kit@oakmont.test", "two").await;
    let closed = desk.opens(BO, "three").await;
    let open = desk.opens(BO, "four").await;
    for number in [old, oakmonts, closed] {
        desk.marco.moves(number, "resolved").await;
    }
    desk.closes(closed).await;
    desk.goes_to("2020-07-01T09:00:00Z");
    let recent = desk.opens(BO, "five").await;
    desk.marco.moves(recent, "resolved").await;
    let counted = async || desk.marco.get(RETENTION).await["resolved_past_retention"].clone();
    let listed = async |agent: &Client, more: &str| -> Vec<i64> {
        let uri = format!("/api/tickets?resolved_past_retention=true{more}");
        let mut numbers: Vec<i64> = agent
            .get(&uri)
            .await
            .as_array()
            .unwrap()
            .iter()
            .map(|ticket| ticket["number"].as_i64().unwrap())
            .collect();
        numbers.sort_unstable();
        numbers
    };
    desk.goes_to("2021-01-10T08:59:00Z");
    assert_eq!(counted().await, 0);
    assert_eq!(listed(&desk.marco, "").await, [] as [i64; 0]);
    desk.goes_to("2021-01-10T09:30:00Z");
    assert_eq!(counted().await, 2);
    assert_eq!(listed(&desk.marco, "").await, [old, oakmonts]);
    assert_eq!(listed(&desk.marco, "&state=open").await, [] as [i64; 0]);
    let uri = format!("&customer={oakmont}&order=bench");
    assert_eq!(listed(&desk.marco, &uri).await, [oakmonts]);
    assert_eq!(listed(&desk.marco, "&order=bench&limit=1").await, [old]);

    let theirs = CustomerAccess::Only(vec![desk.brightfield]);
    let mut lena = agent_with(&db, "lena@northgate.test", &[], &theirs).await;
    lena.state.clock = desk.clock().clone();
    assert_eq!(listed(&lena, "").await, [old]);

    // By the time that is set, and no more once it is closed.
    desk.keeps(false, 6).await;
    assert_eq!(listed(&desk.marco, "").await, [old, oakmonts, recent]);
    desk.closes(old).await;
    assert_eq!(counted().await, 2);
    assert_eq!(listed(&desk.marco, "").await, [oakmonts, recent]);
    let all = desk.marco.get("/api/tickets?resolved_past_retention=false");
    assert_eq!(all.await.as_array().unwrap().len(), 5);
    assert!(desk.has_texts(open).await);
    let uri = "/api/tickets?resolved_past_retention=yes";
    let (status, answer) = desk.marco.call("GET", uri, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        answer["error"],
        "The filter resolved_past_retention must be true or false."
    );
}

/// `count` tickets of Bo's with a message each, closed one second after the other from now on, written without
/// passing by the core. They are the numbers from the first one on.
pub(super) async fn many_closed(desk: &Desk, count: i64) {
    sqlx::query(
        "WITH made AS (
             INSERT INTO tickets (id, origin, customer_id, requester_id, title, created_at, state, turn_since)
             SELECT gen_random_uuid(), 'mail', $1, $2, 'Printer jams', $3, 'closed',
                    $3::timestamptz + make_interval(secs => n)
             FROM generate_series(1, $4) AS n RETURNING id)
         INSERT INTO messages (id, ticket_id, direction, rfc_message_id, from_address, subject, body_text, created_at)
         SELECT gen_random_uuid(), id, 'inbound', id || '@mail.test', $5, 'Printer jams', 'It jams.', $3 FROM made",
    )
    .bind(desk.brightfield)
    .bind(desk.bo)
    .bind(desk.clock().now())
    .bind(count)
    .bind(BO)
    .execute(&desk.db)
    .await
    .unwrap();
}

/// How many closed tickets are past their time and keep their texts.
async fn still_to_go(desk: &Desk) -> i64 {
    let concerned = desk.marco.get(&format!("{RETENTION}/12")).await;
    concerned["tickets"].as_i64().unwrap()
}

/// A core that stops in the middle of a long run leaves what it did done and the rest as it was, and the one that
/// starts after goes on from there. Meanwhile agents and requesters work, for the same customer too. The whole
/// run has one entry.
#[sqlx::test]
async fn a_long_run_goes_in_batches_and_on_after_a_restart(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    let all = 2 * BATCH + 50;
    many_closed(&desk, all).await;
    desk.goes_to("2021-06-01T09:00:00Z");
    assert_eq!(still_to_go(&desk).await, all);
    desk.keeps(true, 12).await;

    // The second batch comes upon a ticket that somebody holds, and the core ends there.
    let mut holder = db.begin().await.unwrap();
    sqlx::query(
        "SELECT 1 FROM tickets
         WHERE id = (SELECT id FROM tickets ORDER BY turn_since OFFSET $1 LIMIT 1) FOR UPDATE",
    )
    .bind(BATCH + 100)
    .execute(&mut *holder)
    .await
    .unwrap();
    let (core, clock) = (db.clone(), desk.clock().clone());
    let run =
        tokio::spawn(async move { anonymise_past(&core, &clock, &mut Rounds::default()).await });
    assert!(testing::some_statement_waits_for_a_lock(&db).await);
    assert_eq!(still_to_go(&desk).await, all - BATCH);
    let number = desk.opens(BO, "one").await;
    desk.marco.moves(number, "waiting").await;
    desk.marco.get("/api/tickets").await;
    desk.marco.get(RETENTION).await;
    run.abort();
    assert!(run.await.unwrap_err().is_cancelled());
    holder.rollback().await.unwrap();
    assert_eq!(still_to_go(&desk).await, all - BATCH);
    let changes = desk.told().await;
    assert_eq!(changes.len(), 1, "nothing is told of a run under way");

    desk.runs().await;
    assert_eq!(still_to_go(&desk).await, 0);
    assert_eq!(desk.told().await[1..], [anonymised(all, 0)]);
    assert!(desk.has_texts(number).await);
}

/// The ticket closed first is refused by the database with the SQLSTATE `code`, whenever it is to be emptied; its
/// number.
async fn the_first_is_refused(db: &PgPool, code: &str) -> i64 {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE OR REPLACE FUNCTION held_back() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'about %', OLD.title USING ERRCODE = '{code}'; END $$;
         DROP TRIGGER IF EXISTS held_back ON tickets;
         UPDATE tickets SET title = 'held'
         WHERE id = (SELECT id FROM tickets ORDER BY turn_since LIMIT 1);
         CREATE TRIGGER held_back BEFORE UPDATE ON tickets FOR EACH ROW
         WHEN (OLD.title = 'held') EXECUTE FUNCTION held_back()"
    )))
    .execute(db)
    .await
    .unwrap();
    sqlx::query_scalar("SELECT number FROM tickets WHERE title = 'held'")
        .fetch_one(db)
        .await
        .unwrap()
}

/// A ticket that the database refuses to empty holds up neither the others, however many come after it, nor the
/// requesters. The log says its number once, and nothing of its texts; it is tried again a day later, and what goes
/// then is told a day after the entry of the others. A round that finds nothing tells of nothing.
#[sqlx::test]
async fn a_ticket_that_is_refused_holds_up_no_other(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let mut rounds = Rounds::default();
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    desk.keeps(true, 12).await;
    desk.runs().await;
    many_closed(&desk, BATCH + 50).await;
    for requester in [desk.ada, desk.bo] {
        desk.departs_now(requester).await;
    }
    desk.goes_to("2021-06-01T09:00:00Z");
    let refused = the_first_is_refused(&db, "23514").await;
    let said = format!("ticket={refused} code=\"23514\"");
    for _ in 0..3 {
        anonymise_past(&db, desk.clock(), &mut rounds).await;
        assert_eq!(still_to_go(&desk).await, 1);
        assert_eq!(desk.told().await[1..], [anonymised(BATCH + 49, 1)]);
        let log = logs.text();
        assert_eq!(log.matches("the database refused").count(), 1, "{log}");
        assert!(log.contains(&said) && !log.contains("about"), "{log}");
    }
    // Its requester has a ticket with texts, the other has none.
    assert!(!desk.has_name(desk.ada).await && desk.has_name(desk.bo).await);

    desk.clock().advance(DAY + Duration::from_secs(1));
    anonymise_past(&db, desk.clock(), &mut rounds).await;
    assert_eq!(still_to_go(&desk).await, 1);
    assert_eq!(logs.text().matches(&said).count(), 2);
    sqlx::query("DROP TRIGGER held_back ON tickets")
        .execute(&db)
        .await
        .unwrap();
    desk.clock().advance(DAY + Duration::from_secs(1));
    for _ in 0..2 {
        anonymise_past(&db, desk.clock(), &mut rounds).await;
        let told = [anonymised(BATCH + 49, 1), anonymised(1, 1)];
        assert_eq!(desk.told().await[1..], told);
    }
    let entries = desk
        .marco
        .get("/api/admin/security-record?kind=personal_data.anonymised");
    let entry = &entries.await["entries"][0];
    assert_eq!(entry["by_whom"], "core");
    assert_eq!(entry["severity"], "notice");
}

/// A database that refuses every ticket keeps neither the requesters from their turn nor the log busy: after twenty the
/// round goes on with the requesters, and the next one is an hour later, with other tickets.
#[sqlx::test]
async fn a_database_that_refuses_every_ticket_is_tried_once_an_hour(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let mut rounds = Rounds::default();
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    desk.keeps(true, 12).await;
    many_closed(&desk, 25).await;
    for requester in [desk.ada, desk.bo] {
        desk.departs_now(requester).await;
    }
    desk.goes_to("2021-06-01T09:00:00Z");
    sqlx::raw_sql(
        "CREATE FUNCTION refused() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'no' USING ERRCODE = '23514'; END $$;
         CREATE TRIGGER refused BEFORE UPDATE ON tickets FOR EACH ROW EXECUTE FUNCTION refused()",
    )
    .execute(&db)
    .await
    .unwrap();
    let minute = Duration::from_secs(60);
    for (minutes, refused) in [(50, 20), (70, 25)] {
        for _ in 0..minutes / 10 {
            anonymise_past(&db, desk.clock(), &mut rounds).await;
            desk.clock().advance(10 * minute);
        }
        let log = logs.text();
        let said = |what: &str| log.matches(what).count();
        assert_eq!(said("the database refused"), refused, "{log}");
        assert_eq!(said("trying again in an hour"), 1, "{log}");
        // Who has a ticket that keeps its texts keeps their data.
        assert!(!desk.has_name(desk.ada).await && desk.has_name(desk.bo).await);
    }
    assert_eq!(still_to_go(&desk).await, 25);

    sqlx::query("DROP TRIGGER refused ON tickets")
        .execute(&db)
        .await
        .unwrap();
    desk.clock().advance(DAY);
    anonymise_past(&db, desk.clock(), &mut rounds).await;
    assert_eq!(still_to_go(&desk).await, 0);
    assert!(!desk.has_name(desk.bo).await);
}

/// An e-mail being sent from a ticket, which the outbox holds, keeps a batch for a few seconds, and no longer: it lets
/// go of the ticket, and of the switch, and a later round does it. When it is held round after round the log says so,
/// once.
#[sqlx::test]
async fn an_e_mail_being_sent_holds_a_batch_for_a_few_seconds(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    let number = desk.opens(ADA, "one").await;
    desk.closes(number).await;
    desk.goes_to("2021-06-01T09:00:00Z");
    desk.keeps(true, 12).await;
    let mut sending = db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM messages FOR UPDATE")
        .execute(&mut *sending)
        .await
        .unwrap();
    let mut rounds = Rounds::default();
    let began = std::time::Instant::now();
    for (round, said) in [0, 0, 0, 0, 1, 1].into_iter().enumerate() {
        anonymise_past(&db, desk.clock(), &mut rounds).await;
        let log = logs.text();
        assert_eq!(
            log.matches("held by something else").count(),
            said,
            "{round}"
        );
    }
    assert!(began.elapsed() < Duration::from_secs(60));
    assert!(desk.has_texts(number).await);
    let off = json!({"on": false});
    desk.marco.does("PUT", RETENTION, off, DONE).await;
    sending.rollback().await.unwrap();
    desk.keeps(true, 12).await;
    desk.runs().await;
    assert!(!desk.has_texts(number).await);
    let log = logs.text();
    assert!(!log.contains("refused") && !log.contains("failed"), "{log}");
}

/// What is no fault of a ticket, such as a full disk or a connection that is lost, ends the round: no ticket is left
/// aside for it, and the next round anonymises them all.
#[sqlx::test]
async fn a_failure_of_the_database_ends_the_round(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let mut rounds = Rounds::default();
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    desk.keeps(true, 12).await;
    many_closed(&desk, 3).await;
    desk.goes_to("2021-06-01T09:00:00Z");
    for code in ["53100", "57014", "08006"] {
        the_first_is_refused(&db, code).await;
        anonymise_past(&db, desk.clock(), &mut rounds).await;
        assert_eq!(still_to_go(&desk).await, 3, "{code}");
    }
    let log = logs.text();
    assert_eq!(log.matches("failed: trying again later").count(), 3);
    assert!(!log.contains("the database refused"), "{log}");
    sqlx::query("DROP TRIGGER held_back ON tickets")
        .execute(&db)
        .await
        .unwrap();
    anonymise_past(&db, desk.clock(), &mut rounds).await;
    assert_eq!(still_to_go(&desk).await, 0);
}

/// One core anonymises at a time: another that comes meanwhile leaves it to that one, without waiting, and the
/// entry too. Several at once do it once, with one entry.
#[sqlx::test]
async fn one_core_anonymises_at_a_time(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    let all = 2 * BATCH + 50;
    many_closed(&desk, all).await;
    desk.departs_now(desk.bo).await;
    desk.goes_to("2021-06-01T09:00:00Z");
    desk.keeps(true, 12).await;
    let mut other = db.begin().await.unwrap();
    take_the_turn(&mut other, ANONYMISING_BY_TIME)
        .await
        .unwrap();
    desk.runs().await;
    assert_eq!(still_to_go(&desk).await, all);
    other.rollback().await.unwrap();

    tokio::join!(desk.runs(), desk.runs(), desk.runs());
    assert_eq!(still_to_go(&desk).await, 0);
    assert!(!desk.has_name(desk.bo).await);
    assert_eq!(desk.told().await[1..], [anonymised(all, 1)]);
    let log = logs.text();
    assert!(!log.contains("trying again later"), "{log}");
}

/// A switch being turned off, or a longer time being set, as a run begins comes before it: nothing goes.
#[sqlx::test]
async fn a_run_waits_for_the_switch_and_the_time_being_changed(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    let number = desk.opens(ADA, "one").await;
    desk.closes(number).await;
    desk.keeps(true, 12).await;
    desk.goes_to("2021-06-01T09:00:00Z");
    for change in [
        "UPDATE personal_data_retention SET anonymises = false",
        "UPDATE personal_data_retention SET anonymises = true, months = 24",
    ] {
        let mut setting = db.begin().await.unwrap();
        sqlx::query(change).execute(&mut *setting).await.unwrap();
        tokio::join!(desk.runs(), async {
            assert!(testing::some_statement_waits_for_a_lock(&db).await);
            setting.commit().await.unwrap();
        });
        assert!(desk.has_texts(number).await, "{change}");
    }
}

/// A change that the run finds under way comes first: a requester brought back meanwhile, who departed again since
/// or whose message arrives meanwhile keeps their data, and goes by a later round if they are to.
#[sqlx::test]
async fn a_requester_who_changes_meanwhile_keeps_their_data(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-10T09:00:00Z").await;
    desk.keeps(true, 12).await;
    desk.departs_now(desk.ada).await;
    desk.goes_to("2021-06-01T09:00:00Z");
    for change in [
        "UPDATE requesters SET departed_at = NULL WHERE id = $1",
        "UPDATE requesters SET departed_at = '2021-05-31T09:00:00Z' WHERE id = $1",
        "INSERT INTO messages (id, direction, from_address, subject, body_text, created_at)
         SELECT gen_random_uuid(), 'inbound', address, 'Printer', 'It jams.', '2021-06-01T08:59:00Z'
         FROM requester_addresses WHERE requester_id = $1 FOR UPDATE",
    ] {
        let mut meanwhile = db.begin().await.unwrap();
        sqlx::query(change)
            .bind(desk.ada)
            .execute(&mut *meanwhile)
            .await
            .unwrap();
        tokio::join!(desk.runs(), async {
            assert!(testing::some_statement_waits_for_a_lock(&db).await);
            meanwhile.commit().await.unwrap();
        });
        assert!(desk.has_name(desk.ada).await, "{change}");
        let path = format!("/api/requesters/{}", desk.ada);
        assert_eq!(desk.marco.get(&path).await["name"], NAME);
        sqlx::query("UPDATE requesters SET departed_at = '2020-01-10T09:00:00Z' WHERE id = $1")
            .bind(desk.ada)
            .execute(&db)
            .await
            .unwrap();
    }
    // The message waits still, unread.
    assert_eq!(desk.marco.get("/api/inbox").await[0]["subject"], "Printer");
    desk.runs().await;
    assert!(desk.has_name(desk.ada).await);
    sqlx::query(
        "UPDATE messages SET discarded_at = now(), sorted_at = now(), sorted_as = 'discarded'",
    )
    .execute(&db)
    .await
    .unwrap();
    desk.runs().await;
    assert!(!desk.has_name(desk.ada).await);
}
