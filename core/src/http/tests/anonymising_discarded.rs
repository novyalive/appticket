//! Discarded messages anonymised by themselves once a time of their own has passed (docs/domain-rules.md, "Anonymising";
//! ADR 0022): which are and when, what stays of them, and their switch and time, which go by the rules of those for
//! tickets and requesters (anonymising_by_time.rs). Nothing in the product shows a discarded message, so what is
//! left of one is read in the database.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::anonymising::{ADA, BO, DONE, Desk, TELLING, answering, e_mail};
use super::anonymising_by_time::{REFUSED, RETENTION, set};
use super::removed_passages::columns_with;
use super::security_record_retention::DAY;
use super::slas::make;
use super::statistics_sla::at_all_hours;
use super::{Client, Logs, addon, agent_with};
use crate::addons::PROPOSALS_WRITE;
use crate::anonymising::by_time::{Rounds, anonymise_past};
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::roles::Permission;
use crate::testing;

const DISCARDED: &str = "/api/admin/personal-data/discarded-messages";

/// Of nobody the help desk knows.
const STRANGER: &str = "Zoe quokka4471zephyr <zoe.quokka4471zephyr@elsewhere.test>";

impl Desk {
    /// The e-mail arrives now and waits in the inbox.
    pub(super) async fn waits_now(&self, from: &str, id: &str) -> Uuid {
        self.clock().advance(Duration::from_secs(1));
        let raw = e_mail(from, id, "", &format!("It is {TELLING}.\r\n"));
        assert_eq!(self.receives_now(&raw).await, None);
        sqlx::query_scalar("SELECT id FROM messages WHERE rfc_message_id = $1")
            .bind(format!("{id}@mail.test"))
            .fetch_one(&self.db)
            .await
            .unwrap()
    }

    /// How a time of `days` is confirmed by who has just read how it is set and what it concerns.
    async fn reads_discarded(&self, days: i32) -> Value {
        let set = &self.marco.get(RETENTION).await["discarded_messages"];
        let concerned = self.marco.get(&format!("{DISCARDED}/{days}")).await;
        json!({"on": set["on"], "days": set["days"], "messages": concerned["messages"]})
    }

    /// Discarded messages are anonymised by themselves from now on, or not, with the number confirmed.
    async fn keeps_discarded(&self, on: bool, days: i32) {
        let confirmed = self.reads_discarded(days).await;
        let asked = json!({"on": on, "days": days, "confirmed": confirmed});
        self.marco.does("PUT", DISCARDED, asked, DONE).await;
        self.clock().advance(Duration::from_secs(1));
    }

    /// An add-on proposes to discard the message, and Marco does not do it from there.
    async fn declines_a_proposal_on(&self, message: Uuid) {
        let assistant = addon(&self.db, &self.marco, "assistant", &[PROPOSALS_WRITE]).await;
        let proposal = json!({
            "message_id": message, "rationale": {"en": "It is about nothing."},
            "content": {"kind": "triage", "action": "discard"},
        });
        let path = "/api/addon/proposals";
        assistant
            .does("POST", path, proposal, StatusCode::CREATED)
            .await;
        sqlx::query(
            "UPDATE proposals SET state = 'discarded', decided_at = $1,
                    decided_by = (SELECT id FROM agents WHERE name = 'marco')",
        )
        .bind(self.clock().now())
        .execute(&self.db)
        .await
        .unwrap();
    }

    /// Whether the message has its sender, its subject and its text, or nothing of them.
    pub(super) async fn is_whole(&self, message: Uuid) -> bool {
        let (from, subject, text, anonymised): (String, String, String, bool) = sqlx::query_as(
            "SELECT from_address, subject, body_text, anonymised_at IS NOT NULL
             FROM messages WHERE id = $1",
        )
        .bind(message)
        .fetch_one(&self.db)
        .await
        .unwrap();
        let anonymised_words = ["(anonymised)", "Anonymised message", "[anonymised]"];
        assert_eq!([&*from, &*subject, &*text] == anonymised_words, anonymised);
        !anonymised
    }
}

/// The entry of a run that anonymised so many messages and nothing else.
fn anonymised(messages: i64) -> (String, Value, Value) {
    let counts = json!({"tickets": 0, "requesters": 0, "discarded_messages": messages});
    ("personal_data.anonymised".to_owned(), Value::Null, counts)
}

/// A discarded message is whole to the second and anonymised then, 30 days after it was discarded and not after it
/// arrived; one that waits, or is on a ticket, never goes. The statistics of the inbox stay the same, for every agent.
#[sqlx::test]
async fn a_discarded_message_is_anonymised_once_its_time_has_passed(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-02T09:00:00Z").await;
    make(&desk.marco, "Standard", at_all_hours()).await;
    let limit = json!({"limit": {"amount": 2, "unit": "hours"}});
    desk.marco
        .does("PUT", "/api/inbox-time-limit", limit, DONE)
        .await;
    desk.keeps_discarded(true, 30).await;
    // Bo departed: what he writes waits, attributed to his customer.
    desk.departs(desk.bo).await;
    let mut lena = agent_with(
        &db,
        "lena@northgate.test",
        &[Permission::WorkTickets],
        &CustomerAccess::Only(vec![desk.brightfield]),
    )
    .await;
    lena.state.clock = desk.clock().clone();
    let in_time = desk.waits_now(BO, "one").await;
    let late = desk.waits_now(STRANGER, "two").await;
    let opened = desk.waits_now(STRANGER, "three").await;
    let waiting = desk.waits_now(STRANGER, "four").await;
    // It counts with the customer that Bo is of.
    desk.declines_a_proposal_on(in_time).await;
    desk.discards(in_time).await;
    desk.goes_to("2020-01-05T12:00:00Z");
    desk.discards(late).await;
    let path = format!("/api/inbox/{opened}/ticket");
    let of = json!({"customer_id": desk.brightfield});
    desk.marco
        .does("POST", &path, of, StatusCode::CREATED)
        .await;

    let figures = async || {
        let mut pages = Vec::new();
        for tab in ["overview", "sla", "times", "customers", "team"] {
            let page = format!("/api/statistics/{tab}?from=2020-01-01&to=2020-01-31");
            pages.push(desk.marco.get(&page).await);
            pages.push(lena.get(&page).await);
            let of = format!("{page}&customer={}", desk.brightfield);
            pages.push(desk.marco.get(&of).await);
        }
        pages
    };
    desk.goes_to("2020-02-01T09:00:00Z");
    let before = figures().await;
    let said = Value::from(before.clone()).to_string();
    assert!(said.contains(r#""of":3,"percent":33"#), "{said}");
    // On the last page, of the team, the proposal counts for both agents and for the customer.
    for page in &before[12..] {
        assert_eq!(page["proposals"]["of"], 1, "{page}");
    }

    for (at, whole) in [
        ("2020-02-01T09:00:03Z", [true, true]),
        ("2020-02-01T09:00:05Z", [false, true]),
        ("2020-02-04T11:59:59Z", [false, true]),
        ("2020-02-04T12:00:00Z", [false, false]),
    ] {
        desk.goes_to(at);
        desk.runs().await;
        for (message, whole) in [in_time, late].into_iter().zip(whole) {
            assert_eq!(desk.is_whole(message).await, whole, "at {at}");
        }
        for message in [opened, waiting] {
            assert!(desk.is_whole(message).await, "at {at}");
        }
    }
    desk.goes_to("2020-02-01T09:00:00Z");
    assert_eq!(figures().await, before);
    desk.goes_to("2026-02-01T09:00:00Z");
    desk.runs().await;
    assert!(desk.is_whole(opened).await && desk.is_whole(waiting).await);
}

/// A discarded message goes once, by its own time or with the customer it was sorted for, whichever comes first, and
/// counts for that customer as before. One that was nobody's stays when the customer goes, and goes by its time too.
#[sqlx::test]
async fn a_discarded_message_goes_once_and_counts_for_its_customer(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-02T09:00:00Z").await;
    make(&desk.marco, "Standard", at_all_hours()).await;
    let limit = json!({"limit": {"amount": 2, "unit": "hours"}});
    desk.marco
        .does("PUT", "/api/inbox-time-limit", limit, DONE)
        .await;
    desk.keeps_discarded(true, 30).await;
    desk.offboards(desk.brightfield).await;
    let by_its_time = desk.waits_now("eve@brightfield.test", "one").await;
    desk.declines_a_proposal_on(by_its_time).await;
    desk.discards(by_its_time).await;
    desk.goes_to("2020-01-20T09:00:00Z");
    let nobodys = desk.waits_now(STRANGER, "two").await;
    desk.discards(nobodys).await;
    let with_it = desk.waits_now("eve@brightfield.test", "three").await;
    desk.goes_to("2020-01-20T12:00:00Z");
    desk.discards(with_it).await;

    let figures = async || {
        desk.goes_to("2020-02-01T09:00:00Z");
        let mut pages = Vec::new();
        for tab in ["overview", "sla", "times", "team"] {
            let page = format!("/api/statistics/{tab}?from=2020-01-01&to=2020-01-31");
            pages.push(desk.marco.get(&page).await);
            let of = format!("{page}&customer={}", desk.brightfield);
            pages.push(desk.marco.get(&of).await);
        }
        pages
    };
    let before = figures().await;
    let said = Value::from(before.clone()).to_string();
    for figure in [r#""of":3,"percent":66"#, r#""of":2,"percent":50"#] {
        assert!(said.contains(figure), "{figure} in {said}");
    }
    assert_eq!(before[7]["proposals"]["of"], 1, "{}", before[7]);

    desk.goes_to("2020-02-05T09:00:00Z");
    desk.runs().await;
    let whole = async || {
        let mut whole = Vec::new();
        for message in [by_its_time, with_it, nobodys] {
            whole.push(desk.is_whole(message).await);
        }
        whole
    };
    assert_eq!(whole().await, [false, true, true]);
    assert_eq!(figures().await, before);

    desk.goes_to("2020-02-05T09:00:00Z");
    let shown = desk.shown(desk.brightfield).await;
    assert_eq!(shown["concerns"]["messages"], 1, "{shown}");
    desk.confirms(desk.brightfield).await;
    desk.goes_on().await;
    assert_eq!(whole().await, [false, false, true]);
    assert_eq!(figures().await, before);

    desk.goes_to("2020-02-25T09:00:00Z");
    assert_eq!(desk.reads_discarded(30).await["messages"], 1);
    desk.runs().await;
    assert_eq!(whole().await, [false, false, false]);
    assert_eq!(figures().await, before);
    let told = desk.told().await;
    assert_eq!(told[told.len() - 2..], [anonymised(1), anonymised(1)]);
}

/// Nothing of who wrote it or of what it said is left anywhere: in what an add-on proposed on it or still had to be
/// told, in the identifiers of what answers it, and that somebody who is anonymised had its address.
#[sqlx::test]
async fn nothing_is_left_of_a_discarded_message(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-02T09:00:00Z").await;
    desk.keeps_discarded(true, 1).await;
    testing::listener(&db).await;
    let telling = format!("{TELLING}-one");
    let message = desk.waits_now(STRANGER, &telling).await;
    let assistant = addon(&db, &desk.marco, "assistant", &[PROPOSALS_WRITE]).await;
    let proposal = json!({
        "message_id": message, "rationale": {"en": format!("{TELLING} writes again.")},
        "content": {"kind": "triage", "action": "discard"},
    });
    let path = "/api/addon/proposals";
    assistant
        .does("POST", path, proposal, StatusCode::CREATED)
        .await;
    // Bo answers it, as somebody it was sent to as well.
    let raw = e_mail(BO, "answer", &answering(&telling), "I saw it too.\r\n");
    let answer = desk.receives_now(&raw).await.unwrap();
    // Its address is known as of somebody who is anonymised, and of whom it was not known to be.
    sqlx::query(
        "INSERT INTO requester_address_periods (address, requester_id, since, until)
         VALUES ('zoe.quokka4471zephyr@elsewhere.test', NULL, '2020-02-01', '2020-02-02')",
    )
    .execute(&db)
    .await
    .unwrap();
    desk.discards(message).await;
    let has = columns_with(&db, TELLING).await;
    for of in [
        ("events", "data"),
        ("messages", "in_reply_to"),
        ("messages", "references"),
        ("messages", "body_text"),
        ("proposals", "rationale"),
        ("requester_address_periods", "address"),
    ] {
        assert!(has.contains(&(of.0.into(), of.1.into())), "{of:?}: {has:?}");
    }

    desk.clock().advance(2 * DAY);
    desk.runs().await;
    assert!(!desk.is_whole(message).await);
    // What is left is Ada's, who is a requester still.
    let left: Vec<_> = columns_with(&db, TELLING).await;
    let of_ada = [
        ("requester_address_periods", "address"),
        ("requester_addresses", "address"),
        ("requesters", "name"),
    ];
    assert_eq!(left, of_ada.map(|(t, c)| (t.to_owned(), c.to_owned())));
    assert!(desk.has_texts(answer).await);
}

/// Turning it on and a shorter time take the number of that moment, as for tickets and requesters, and are refused
/// with it otherwise; a longer time and turning it off take none. The other switch stays as it is, either way.
#[sqlx::test]
async fn turning_it_on_and_shortening_are_confirmed_with_the_number(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-02T09:00:00Z").await;
    for id in ["one", "two"] {
        let message = desk.waits_now(STRANGER, id).await;
        desk.discards(message).await;
        desk.clock().advance(10 * DAY);
    }
    let number = desk.opens(ADA, "three").await;
    desk.closes(number).await;
    desk.goes_to("2022-01-01T09:00:00Z");
    let kept = desk.marco.get(RETENTION).await;
    let off = json!({"on": false, "days": 30, "waits_to_be_confirmed": false});
    assert_eq!(kept["discarded_messages"], off);
    let confirmed =
        |on: bool, days: i32, messages: i64| json!({"on": on, "days": days, "messages": messages});

    for asked in [
        json!({"on": true}),
        json!({"on": true, "confirmed": confirmed(false, 30, 1)}),
        json!({"on": true, "confirmed": confirmed(false, 30, 3)}),
        json!({"on": true, "confirmed": confirmed(true, 30, 2)}),
        json!({"days": 10}),
        json!({"days": 40, "confirmed": confirmed(false, 20, 2)}),
    ] {
        let refused = desk.marco.does("PUT", DISCARDED, asked, REFUSED).await;
        assert_eq!(refused["code"], "anonymising_not_confirmed");
        let why = refused["error"].as_str().unwrap();
        assert!(why.contains("(2 at this moment)"), "{why}");
    }
    for days in [0, 366, -1] {
        let asked = json!({"days": days});
        let refused = desk.marco.does("PUT", DISCARDED, asked, REFUSED).await;
        let why = refused["error"].as_str().unwrap();
        assert!(why.contains("from 1 to 365 days"), "{why}");
        let path = format!("{DISCARDED}/{days}");
        assert_eq!(desk.marco.call("GET", &path, None).await.0, REFUSED);
    }
    assert_eq!(desk.marco.get(RETENTION).await, kept);
    desk.runs().await;
    assert_eq!(
        desk.reads_discarded(1).await["messages"],
        2,
        "nothing was anonymised"
    );

    let on = json!({"on": true, "confirmed": confirmed(false, 30, 2)});
    desk.marco.does("PUT", DISCARDED, on, DONE).await;
    let longer = json!({"days": 365});
    desk.marco.does("PUT", DISCARDED, longer, DONE).await;
    let now = desk.marco.get(RETENTION).await;
    let is = json!({"on": true, "days": 365, "waits_to_be_confirmed": false});
    assert_eq!(now["discarded_messages"], is);
    assert_eq!(now["retention"], kept["retention"]);
    desk.runs().await;
    assert!(desk.has_texts(number).await, "the other one is off");
    assert_eq!(desk.reads_discarded(1).await["messages"], 0);

    desk.keeps(true, 12).await;
    let off = json!({"on": false});
    desk.marco.does("PUT", DISCARDED, off, DONE).await;
    let message = desk.waits_now(STRANGER, "four").await;
    desk.discards(message).await;
    desk.goes_to("2024-01-01T09:00:00Z");
    desk.runs().await;
    assert!(desk.is_whole(message).await && !desk.has_texts(number).await);
}

/// Each change has an entry with the values before and after, and a run one with how many it anonymised, never which.
#[sqlx::test]
async fn the_record_tells_of_each_change_and_of_how_many(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-02T09:00:00Z").await;
    for (on, days) in [(true, 30), (true, 30), (true, 7), (false, 90), (true, 90)] {
        desk.keeps_discarded(on, days).await;
    }
    for id in ["one", "two"] {
        let message = desk.waits_now(STRANGER, id).await;
        desk.discards(message).await;
    }
    desk.goes_to("2021-01-01T09:00:00Z");
    for _ in 0..2 {
        desk.runs().await;
    }
    let changed = |before: Value, after: Value| {
        let kind = "personal_data.retention_changed".to_owned();
        (kind, before, after)
    };
    let all = [
        changed(
            json!({"discarded_on": false}),
            json!({"discarded_on": true}),
        ),
        changed(
            json!({"discarded_retention_days": 30}),
            json!({"discarded_retention_days": 7}),
        ),
        changed(
            json!({"discarded_on": true, "discarded_retention_days": 7}),
            json!({"discarded_on": false, "discarded_retention_days": 90}),
        ),
        changed(
            json!({"discarded_on": false}),
            json!({"discarded_on": true}),
        ),
        anonymised(2),
    ];
    assert_eq!(desk.told().await, all);
}

/// It takes the permission and access to all customers, to count and to change it.
#[sqlx::test]
async fn only_those_who_manage_personal_data_of_every_customer_change_it(db: PgPool) {
    let desk = Desk::at(&db, "2020-01-02T09:00:00Z").await;
    let every_other: Vec<Permission> = Permission::ALL
        .into_iter()
        .filter(|p| *p != Permission::ManagePersonalData)
        .collect();
    let it = [Permission::ManagePersonalData];
    for (email, permissions, access) in [
        ("sara@northgate.test", &every_other[..], CustomerAccess::All),
        (
            "lena@northgate.test",
            &it[..],
            CustomerAccess::Only(vec![desk.brightfield]),
        ),
    ] {
        let agent = agent_with(&db, email, permissions, &access).await;
        let on = json!({"on": true, "confirmed": {"on": false, "days": 30, "messages": 0}});
        for (method, uri, body) in [
            ("GET", format!("{DISCARDED}/30"), None),
            ("PUT", DISCARDED.to_owned(), Some(on)),
        ] {
            let (status, answer) = agent.call(method, &uri, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {answer}");
        }
    }
    let kept = desk.marco.get(RETENTION).await;
    assert_eq!(kept["discarded_messages"]["on"], false);
}

/// A message that the database refuses to anonymise holds up no other, and the log has its identifier and nothing of it.
#[sqlx::test]
async fn a_message_that_is_refused_holds_up_no_other(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let desk = Desk::at(&db, "2020-01-02T09:00:00Z").await;
    desk.keeps_discarded(true, 30).await;
    let mut messages = Vec::new();
    for id in ["one", "two", "three"] {
        let message = desk.waits_now(STRANGER, id).await;
        desk.discards(message).await;
        messages.push(message);
    }
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION refused() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'about %', OLD.body_text USING ERRCODE = '23514'; END $$;
         CREATE TRIGGER refused BEFORE UPDATE ON messages FOR EACH ROW
         WHEN (OLD.id = '{}') EXECUTE FUNCTION refused()",
        messages[1]
    )))
    .execute(&db)
    .await
    .unwrap();
    desk.goes_to("2021-01-01T09:00:00Z");
    let mut rounds = Rounds::default();
    for _ in 0..2 {
        anonymise_past(&db, desk.clock(), &mut rounds).await;
    }
    let mut whole = Vec::new();
    for message in &messages {
        whole.push(desk.is_whole(*message).await);
    }
    assert_eq!(whole, [false, true, false]);
    let log = logs.text();
    let said = format!("message_id={} code=\"23514\"", messages[1]);
    assert_eq!(log.matches(&said).count(), 1, "{log}");
    assert!(!log.contains(TELLING), "{log}");
}

/// A new installation starts with it on, with 30 days, and it works with no action of anybody's. Messages discarded
/// before the installation was made, as when those of another are loaded into it, wait for somebody to confirm them,
/// and hold up neither the tickets nor are held up by them.
#[sqlx::test(migrations = false)]
async fn a_new_installation_starts_with_it_on(db: PgPool) {
    crate::migrations::apply(&db).await.unwrap();
    let marco = Client::new(&db).await;
    let discarded = async |days_ago: i32| -> Uuid {
        let message = testing::inbox_message(&db, "zoe@elsewhere.test").await;
        sqlx::query(
            "UPDATE messages SET discarded_at = at, sorted_at = at, sorted_as = 'discarded'
             FROM (SELECT now() - make_interval(days => $2) AS at) made WHERE id = $1",
        )
        .bind(message)
        .bind(days_ago)
        .execute(&db)
        .await
        .unwrap();
        message
    };
    let made = async |days_ago: i32| {
        sqlx::query(
            "UPDATE personal_data_retention
             SET discarded_default_since = now() - make_interval(days => $1)",
        )
        .bind(days_ago)
        .execute(&db)
        .await
        .unwrap();
    };
    let is_whole = async |message: Uuid| -> bool {
        let whole = "SELECT anonymised_at IS NULL FROM messages WHERE id = $1";
        let whole = sqlx::query_scalar(whole).bind(message);
        whole.fetch_one(&db).await.unwrap()
    };
    let runs = async || anonymise_past(&db, &Clock::system(), &mut Rounds::default()).await;
    let is = async || marco.get(RETENTION).await["discarded_messages"].clone();
    let on = json!({"on": true, "days": 30, "waits_to_be_confirmed": false});
    assert_eq!(is().await, on);
    let said = set(&db).await;
    assert!(
        said.contains("a discarded message is anonymised 30 days after"),
        "{said}"
    );

    made(40).await;
    let own = discarded(31).await;
    let recent = discarded(29).await;
    runs().await;
    assert!(!is_whole(own).await && is_whole(recent).await);

    let loaded = discarded(400).await;
    let waits = json!({"on": true, "days": 30, "waits_to_be_confirmed": true});
    assert_eq!(is().await, waits);
    runs().await;
    assert!(is_whole(loaded).await);
    let confirmed = json!({"on": true, "days": 30, "messages": 1});
    let asked = json!({"on": true, "confirmed": confirmed});
    marco.does("PUT", DISCARDED, asked, DONE).await;
    assert_eq!(is().await, on);
    runs().await;
    assert!(!is_whole(loaded).await && is_whole(recent).await);
    // A later start leaves it as the help desk made it.
    marco
        .does("PUT", DISCARDED, json!({"on": false}), DONE)
        .await;
    crate::migrations::apply(&db).await.unwrap();
    assert_eq!(is().await["on"], false);
    let said = set(&db).await;
    assert!(
        said.contains("discarded messages are not anonymised"),
        "{said}"
    );
}
