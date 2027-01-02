//! The guided step after an upgrade (docs/domain-rules.md, "Anonymising"; ADR 0022): until it is confirmed nothing is
//! removed by itself, whatever is set; it says what it concerns, and once confirmed the switches take effect and the
//! originals of e-mails still stored are removed, in batches.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::anonymising::{ADA, BO, DONE, Desk};
use super::anonymising_by_time::{REFUSED, RETENTION, set};
use super::security_record_retention::{DAY, clock_at};
use super::{Client, Logs, agent_with, before_the_upgrade};
use crate::anonymising::by_time::{ORIGINALS_AT_ONCE as BATCH, Rounds, anonymise_past};
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::roles::Permission;
use crate::testing;

const STEP: &str = "/api/admin/personal-data/upgrade-step";
const DISCARDED: &str = "/api/admin/personal-data/discarded-messages";

/// Today's core reads and sorts the mail of before the upgrade, and needs the columns that later migrations add: they
/// are `there` only while it does.
async fn todays_columns(db: &PgPool, there: bool) {
    let change = if there {
        "ALTER TABLE installation_settings ADD COLUMN new_tickets_per_address integer DEFAULT 20;
         ALTER TABLE messages ADD COLUMN opened_ticket_by_itself boolean, ADD COLUMN held_for_customer_id uuid;"
    } else {
        "ALTER TABLE installation_settings DROP COLUMN new_tickets_per_address;
         ALTER TABLE messages DROP COLUMN opened_ticket_by_itself, DROP COLUMN held_for_customer_id;"
    };
    sqlx::raw_sql(change).execute(db).await.unwrap();
}

/// An installation of before the upgrade: a closed ticket of Ada's, who departed, a ticket of Bo's still open and a
/// message discarded, all from 2020 and with the originals of their e-mails.
async fn of_before(db: &PgPool) -> (Desk, i64, Uuid) {
    before_the_upgrade(db, "guided step after an upgrade").await;
    todays_columns(db, true).await;
    let mut desk = Desk::new(db).await;
    desk.marco.state.clock = clock_at("2020-01-02T09:00:00Z");
    let closed = desk.opens(ADA, "one").await;
    desk.closes(closed).await;
    desk.departs_now(desk.ada).await;
    desk.opens(BO, "two").await;
    let message = desk.waits_now("zoe@elsewhere.test", "three").await;
    desk.discards(message).await;
    let stored =
        "UPDATE messages SET raw = convert_to(body_text, 'UTF8') WHERE direction = 'inbound'";
    sqlx::query(stored).execute(db).await.unwrap();
    todays_columns(db, false).await;
    desk.goes_to("2022-01-01T09:00:00Z");
    (desk, closed, message)
}

async fn upgrades(db: &PgPool) {
    crate::migrations::apply(db).await.unwrap();
}

async fn originals(db: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM messages WHERE raw IS NOT NULL")
        .fetch_one(db)
        .await
        .unwrap()
}

/// The step as an agent confirms it: the times chosen, null for a switch that stays off, and the numbers shown.
fn chosen(months: Option<i32>, days: Option<i32>, shown: [i64; 4]) -> Value {
    let [tickets, requesters, messages, originals] = shown;
    json!({"months": months, "days": days, "confirmed": {
        "tickets": tickets, "requesters": requesters, "messages": messages, "originals": originals,
    }})
}

/// Whether the step is to be done, as the page and the notice in Administration read it.
async fn is_due(agent: &Client) -> bool {
    agent.get(RETENTION).await["upgrade_step_due"] == true
}

/// However long it takes, nothing goes before the step is confirmed: also where the tickets were anonymised by
/// themselves already, and whatever is asked of the two switches meanwhile. The log says once that it waits. Reading
/// the numbers, as who leaves the step halfway does, changes nothing. Once confirmed, all of it goes.
#[sqlx::test(migrations = false)]
async fn nothing_is_removed_until_the_step_is_confirmed(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let (desk, closed, message) = of_before(&db).await;
    sqlx::query("UPDATE personal_data_retention SET anonymises = true, months = 24")
        .execute(&db)
        .await
        .unwrap();
    let before: Value = {
        upgrades(&db).await;
        desk.everything().await.into()
    };
    let mut rounds = Rounds::default();
    for at in [
        "2022-01-01T09:00:00Z",
        "2024-01-01T09:00:00Z",
        "2026-01-01T09:00:00Z",
    ] {
        desk.goes_to(at);
        anonymise_past(&db, desk.clock(), &mut rounds).await;
        upgrades(&db).await;
    }
    let said = "chooses in Administration";
    assert_eq!(logs.text().matches(said).count(), 1, "{}", logs.text());
    assert!(set(&db).await.contains("nothing is removed by itself yet"));

    // It is taken, left halfway and taken again.
    for _ in 0..2 {
        assert!(is_due(&desk.marco).await);
        let concerned = desk.marco.get(&format!("{RETENTION}/12")).await;
        assert_eq!(concerned, json!({"tickets": 1, "requesters": 1}));
        let concerned = desk.marco.get(&format!("{DISCARDED}/30")).await;
        assert_eq!(concerned, json!({"messages": 1}));
        let step = desk.marco.get(STEP).await;
        assert_eq!(
            (&step["due"], &step["originals"]),
            (&json!(true), &json!(3))
        );
    }
    let confirmed = json!({"on": true, "months": 24, "tickets": 1, "requesters": 1});
    for (path, asked) in [
        (RETENTION, json!({"on": false})),
        (RETENTION, json!({"months": 12, "confirmed": confirmed})),
        (DISCARDED, json!({"days": 100})),
    ] {
        let refused = desk.marco.does("PUT", path, asked, REFUSED).await;
        assert_eq!(refused["code"], "upgrade_step_due");
    }
    assert_eq!(Value::from(desk.everything().await), before);

    let asked = chosen(Some(12), Some(30), [1, 1, 1, 3]);
    desk.marco.does("POST", STEP, asked, DONE).await;
    assert!(!is_due(&desk.marco).await);
    anonymise_past(&db, desk.clock(), &mut rounds).await;
    assert!(!desk.has_texts(closed).await && !desk.has_name(desk.ada).await);
    assert!(!desk.is_whole(message).await && desk.has_name(desk.bo).await);
    assert_eq!(originals(&db).await, 0);
    assert!(!is_due(&desk.marco).await);
}

/// What somebody anonymises by hand does not wait for the step, also when the core goes on with it: a customer goes with
/// its tickets, its requesters and its messages, discarded ones too, and with their originals. The step counts what is
/// left, and is to be done as before.
#[sqlx::test(migrations = false)]
async fn a_customer_goes_by_hand_while_the_step_is_to_be_done(db: PgPool) {
    let (desk, closed, message) = of_before(&db).await;
    desk.closes(closed + 1).await;
    desk.offboards(desk.brightfield).await;
    todays_columns(&db, true).await;
    let its = desk.waits_now("eve@brightfield.test", "four").await;
    desk.discards(its).await;
    todays_columns(&db, false).await;
    sqlx::query("UPDATE messages SET raw = convert_to(body_text, 'UTF8') WHERE id = $1")
        .bind(its)
        .execute(&db)
        .await
        .unwrap();
    upgrades(&db).await;
    desk.goes_to("2022-06-01T09:00:00Z");
    let concerned = async || {
        let of_tickets = desk.marco.get(&format!("{RETENTION}/1")).await;
        let of_messages = desk.marco.get(&format!("{DISCARDED}/30")).await;
        let step = desk.marco.get(STEP).await;
        assert_eq!(step["due"], true);
        let all = [
            &of_tickets["tickets"],
            &of_messages["messages"],
            &step["originals"],
        ];
        all.map(|count| count.as_i64().unwrap())
    };
    assert_eq!(concerned().await, [2, 2, 4]);

    desk.confirms(desk.brightfield).await;
    assert!(!desk.is_whole(its).await);
    desk.goes_on().await;
    let page = desk.page(desk.brightfield).await;
    assert!(page["anonymised_at"].is_string(), "{page}");
    for number in [closed, closed + 1] {
        assert!(!desk.has_texts(number).await);
    }
    desk.runs().await;
    assert!(desk.is_whole(message).await);
    assert_eq!(concerned().await, [0, 1, 1]);

    let asked = chosen(Some(1), Some(30), [0, 0, 1, 1]);
    desk.marco.does("POST", STEP, asked, DONE).await;
    desk.runs().await;
    assert!(!desk.is_whole(message).await && !is_due(&desk.marco).await);
    assert_eq!(originals(&db).await, 0);
}

/// With both switches left off the originals go all the same, and nothing else does; the notice ends, and the page
/// says when the last was removed. The record says what was chosen, by whom, and how many went.
#[sqlx::test(migrations = false)]
async fn with_both_left_off_the_originals_are_removed(db: PgPool) {
    let (desk, closed, message) = of_before(&db).await;
    upgrades(&db).await;
    // The other numbers are of nothing that happens.
    let asked = chosen(None, None, [7, 7, 7, 3]);
    desk.marco.does("POST", STEP, asked, DONE).await;
    let kept = desk.marco.get(RETENTION).await;
    assert_eq!(kept["upgrade_step_due"], false);
    assert_eq!(kept["originals_left"], 3);
    assert_eq!(kept["originals_removed_at"], Value::Null);
    desk.goes_to("2022-01-01T09:01:00Z");
    desk.runs().await;
    desk.goes_to("2023-01-01T09:00:00Z");
    desk.runs().await;

    let kept = desk.marco.get(RETENTION).await;
    assert_eq!(kept["upgrade_step_due"], false);
    assert_eq!(kept["originals_left"], 0);
    assert_eq!(kept["originals_removed_at"], "2022-01-01T09:01:00Z");
    let off = json!({"on": false, "months": 12, "waits_to_be_confirmed": false});
    assert_eq!(kept["retention"], off);
    let off = json!({"on": false, "days": 30, "waits_to_be_confirmed": false});
    assert_eq!(kept["discarded_messages"], off);
    assert!(desk.has_texts(closed).await && desk.has_name(desk.ada).await);
    assert!(desk.is_whole(message).await);
    let was = json!({"on": false, "retention_months": 12,
                     "discarded_on": false, "discarded_retention_days": 30});
    let mut is = was.clone();
    is["originals"] = json!(3);
    let removed = json!({"tickets": 0, "requesters": 0, "originals": 3});
    let told = desk.told().await;
    let run = "personal_data.anonymised".to_owned();
    assert_eq!(
        told,
        [
            ("personal_data.upgrade_step_confirmed".to_owned(), was, is),
            (run, Value::Null, removed),
        ]
    );
    let entries = "/api/admin/security-record?kind=personal_data.upgrade_step_confirmed";
    let entry = &desk.marco.get(entries).await["entries"][0];
    assert_eq!(entry["by_whom"], "agent");
    assert_eq!(entry["severity"], "warning");
}

/// What is confirmed is what was shown: with any other number of what goes, or none, nothing changes and the step
/// stays to be done. So it does with a time out of the limits, or when the entry cannot be written.
#[sqlx::test(migrations = false)]
async fn the_step_is_confirmed_with_the_numbers_shown(db: PgPool) {
    let (desk, ..) = of_before(&db).await;
    upgrades(&db).await;
    let before = desk.everything().await;
    for asked in [
        chosen(Some(12), Some(30), [0, 1, 1, 3]),
        chosen(Some(12), Some(30), [1, 0, 1, 3]),
        chosen(Some(12), Some(30), [1, 1, 2, 3]),
        chosen(Some(12), Some(30), [1, 1, 1, 2]),
        chosen(None, None, [0, 0, 0, 4]),
    ] {
        let refused = desk.marco.does("POST", STEP, asked, REFUSED).await;
        assert_eq!(refused["code"], "anonymising_not_confirmed");
        assert!(refused["error"].as_str().unwrap().contains("3 stored"));
    }
    for asked in [
        chosen(Some(0), None, [1, 1, 0, 3]),
        chosen(Some(121), None, [0, 0, 0, 3]),
        chosen(None, Some(0), [0, 0, 1, 3]),
        chosen(None, Some(366), [0, 0, 1, 3]),
    ] {
        let refused = desk.marco.does("POST", STEP, asked, REFUSED).await;
        assert!(refused["error"].as_str().unwrap().contains("is from 1 to"));
    }
    let (status, _) = desk
        .marco
        .call("POST", STEP, Some(json!({"months": 12, "days": 30})))
        .await;
    assert!(status.is_client_error());
    super::security_record::refuse_entries(&db, true).await;
    let asked = chosen(Some(12), Some(30), [1, 1, 1, 3]);
    let (status, _) = desk.marco.call("POST", STEP, Some(asked)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    super::security_record::refuse_entries(&db, false).await;
    desk.runs().await;
    assert_eq!(desk.everything().await, before);
    assert!(is_due(&desk.marco).await);
}

/// Of two agents who confirm it at once the first does it, and the other is told that it was done, whatever they
/// chose.
#[sqlx::test(migrations = false)]
async fn the_step_is_done_once(db: PgPool) {
    let (desk, ..) = of_before(&db).await;
    upgrades(&db).await;
    let it = [Permission::ManagePersonalData];
    let mut tom = agent_with(&db, "tom@northgate.test", &it, &CustomerAccess::All).await;
    tom.state.clock = desk.clock().clone();
    let row = "SELECT 1 FROM personal_data_retention WHERE $1::uuid IS NOT NULL FOR UPDATE";
    let (one, other) = super::crossed(
        &db,
        (row, Uuid::new_v4()),
        true,
        desk.marco
            .call("POST", STEP, Some(chosen(None, None, [0, 0, 0, 3]))),
        tom.call("POST", STEP, Some(chosen(Some(1), Some(1), [1, 1, 1, 3]))),
    )
    .await;
    assert_eq!(one.0, DONE);
    assert_eq!(other.0, REFUSED);
    assert_eq!(other.1["code"], "upgrade_step_done");
    let kept = tom.get(RETENTION).await;
    assert_eq!(kept["retention"]["on"], false);
    assert_eq!(kept["discarded_messages"]["on"], false);
    assert_eq!(desk.told().await.len(), 1);
}

/// `count` e-mails with their originals, of `size` bytes each, which cannot be made smaller.
async fn many_originals(db: &PgPool, count: i64, size: i32) {
    sqlx::query(
        "INSERT INTO messages (id, direction, from_address, subject, body_text, created_at, raw)
         SELECT gen_random_uuid(), 'inbound', 'zoe@elsewhere.test', 'Toner', 'On sale.', '2020-01-02',
                (SELECT string_agg(sha256((n * 100000 + part)::text::bytea), '')
                 FROM generate_series(1, $2 / 32) part)
         FROM generate_series(1, $1) n",
    )
    .bind(count)
    .bind(size)
    .execute(db)
    .await
    .unwrap();
}

/// Many originals go in batches: a core that stops midway leaves the rest, and the next goes on from there, with one
/// entry for all. Administration says how many are left and then that it is done. What somebody else holds is not
/// waited for, and goes later.
#[sqlx::test]
async fn many_originals_go_in_batches_and_on_after_a_restart(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    desk.marco.state.clock = clock_at("2022-01-01T09:00:00Z");
    let all = 2 * BATCH + 10;
    many_originals(&db, all, 64).await;
    desk.marco
        .does("POST", STEP, chosen(None, None, [0, 0, 0, all]), DONE)
        .await;
    let left = async || desk.marco.get(RETENTION).await["originals_left"].clone();
    assert_eq!(left().await, all);
    desk.goes_to("2022-01-01T09:01:00Z");

    // The second batch is stopped at a message, and the core ends there.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION stopped() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN PERFORM pg_advisory_xact_lock(99, 99); RETURN NEW; END $$;
         CREATE TRIGGER stopped BEFORE UPDATE ON messages FOR EACH ROW
         WHEN (OLD.subject = 'stop') EXECUTE FUNCTION stopped();
         ALTER TABLE messages DISABLE TRIGGER stopped;
         UPDATE messages SET subject = 'stop'
         WHERE id = (SELECT id FROM messages ORDER BY id OFFSET {} LIMIT 1);
         ALTER TABLE messages ENABLE TRIGGER stopped",
        BATCH + 5
    )))
    .execute(&db)
    .await
    .unwrap();
    let mut holder = db.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(99, 99)")
        .execute(&mut *holder)
        .await
        .unwrap();
    let (core, clock) = (db.clone(), desk.clock().clone());
    let run =
        tokio::spawn(async move { anonymise_past(&core, &clock, &mut Rounds::default()).await });
    assert!(testing::some_statement_waits_for_a_lock(&db).await);
    assert_eq!(left().await, all - BATCH);
    run.abort();
    assert!(run.await.unwrap_err().is_cancelled());
    holder.rollback().await.unwrap();
    assert_eq!(left().await, all - BATCH);
    assert_eq!(
        desk.told().await.len(),
        1,
        "nothing is told of a run under way"
    );

    // An agent holds one of them, as they sort it.
    let mut holder = db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM messages WHERE subject = 'stop' FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();
    desk.runs().await;
    assert_eq!(left().await, 1);
    assert!(!is_due(&desk.marco).await);
    let removed_at = async || desk.marco.get(RETENTION).await["originals_removed_at"].clone();
    assert_eq!(removed_at().await, Value::Null);
    holder.rollback().await.unwrap();
    desk.clock().advance(DAY + Duration::from_secs(1));
    desk.runs().await;
    assert_eq!(left().await, 0);
    assert_eq!(removed_at().await, "2022-01-02T09:01:01Z");
    let told: Vec<Value> = desk
        .told()
        .await
        .into_iter()
        .map(|(.., after)| after)
        .collect();
    let counts = |originals: i64| json!({"tickets": 0, "requesters": 0, "originals": originals});
    assert_eq!(told[1..], [counts(all - 1), counts(1)]);
}

/// An original that the database does not let go is left aside, with its message's identifier in the log, and the
/// others go.
#[sqlx::test]
async fn an_original_that_is_refused_holds_up_no_other(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let desk = Desk::new(&db).await;
    many_originals(&db, 9, 64).await;
    sqlx::raw_sql(
        "CREATE FUNCTION refused() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'no' USING ERRCODE = '23514'; END $$;
         UPDATE messages SET subject = 'refused' WHERE id = (SELECT id FROM messages ORDER BY id OFFSET 4 LIMIT 1);
         CREATE TRIGGER refused BEFORE UPDATE ON messages FOR EACH ROW
         WHEN (OLD.subject = 'refused') EXECUTE FUNCTION refused()",
    )
    .execute(&db)
    .await
    .unwrap();
    let asked = chosen(None, None, [0, 0, 0, 9]);
    desk.marco.does("POST", STEP, asked, DONE).await;
    desk.runs().await;
    assert_eq!(desk.marco.get(RETENTION).await["originals_left"], 1);
    let log = logs.text();
    assert_eq!(log.matches("the database refused").count(), 1, "{log}");
}

/// Few large originals make a batch too: it ends with the one that brings it to 64 MiB. Each batch is a transaction
/// of its own, which its rows say.
#[sqlx::test]
async fn a_batch_of_large_originals_ends_sooner(db: PgPool) {
    let desk = Desk::new(&db).await;
    many_originals(&db, 3, 32).await;
    sqlx::raw_sql(
        "ALTER TABLE messages ALTER COLUMN raw SET STORAGE EXTERNAL;
         UPDATE messages SET raw = convert_to(repeat('x', 33 * 1024 * 1024), 'UTF8')",
    )
    .execute(&db)
    .await
    .unwrap();
    let asked = chosen(None, None, [0, 0, 0, 3]);
    desk.marco.does("POST", STEP, asked, DONE).await;
    desk.runs().await;
    assert_eq!(originals(&db).await, 0);
    let batches: Vec<i64> = sqlx::query_scalar(
        "SELECT count(*) AS of FROM messages GROUP BY xmin::text ORDER BY of DESC",
    )
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(batches, [2, 1]);
}

/// The room is that of the originals as they are stored, and no more than about; those of messages that could not be
/// read are counted apart.
#[sqlx::test]
async fn the_step_says_how_much_there_is_of_the_originals(db: PgPool) {
    let marco = Client::new(&db).await;
    let none = json!({
        "due": false, "originals": 0, "originals_bytes": 0, "originals_unreadable": 0,
    });
    assert_eq!(marco.get(STEP).await, none);
    many_originals(&db, 20, 320_000).await;
    // Of these only the original has what they say, but for the last, which has none.
    sqlx::query(
        r#"UPDATE messages SET body_text = '', text_not_kept = of.why, raw = CASE WHEN of.n < 4 THEN raw END
         FROM (SELECT id, row_number() OVER (ORDER BY id) AS n,
                      CASE row_number() OVER (ORDER BY id)
                          WHEN 1 THEN '{"why": "not_given"}'::jsonb
                          ELSE '{"why": "unreadable"}' END AS why
               FROM messages ORDER BY id LIMIT 4) of
         WHERE messages.id = of.id"#,
    )
    .execute(&db)
    .await
    .unwrap();
    let step = marco.get(STEP).await;
    assert_eq!(step["due"], true);
    assert_eq!(step["originals"], 19);
    assert_eq!(step["originals_unreadable"], 2);
    let bytes = step["originals_bytes"].as_i64().unwrap();
    assert!((6_080_000..6_175_000).contains(&bytes), "{bytes}");
}

/// A new installation has no step, at its first start and at the next ones, and its switches are on. When e-mails
/// with their originals are loaded into it, as from an older one, it has the step like one that is upgraded.
#[sqlx::test(migrations = false)]
async fn a_new_installation_has_no_step(db: PgPool) {
    upgrades(&db).await;
    let marco = Client::new(&db).await;
    for _ in 0..2 {
        assert!(!is_due(&marco).await);
        assert_eq!(marco.get(STEP).await["due"], false);
        upgrades(&db).await;
    }
    let asked = chosen(None, None, [0, 0, 0, 0]);
    let refused = marco.does("POST", STEP, asked, REFUSED).await;
    assert_eq!(refused["code"], "upgrade_step_done");

    many_originals(&db, 3, 64).await;
    assert!(is_due(&marco).await);
    anonymise_past(&db, &Clock::system(), &mut Rounds::default()).await;
    assert_eq!(originals(&db).await, 3);
    let asked = chosen(Some(12), Some(30), [0, 0, 0, 3]);
    marco.does("POST", STEP, asked, DONE).await;
    anonymise_past(&db, &Clock::system(), &mut Rounds::default()).await;
    assert_eq!(originals(&db).await, 0);
    assert!(!is_due(&marco).await);
}

/// A new installation whose first start stopped after the migrations has no step either: it was never upgraded.
#[sqlx::test]
async fn a_first_start_that_stopped_midway_leaves_no_step(db: PgPool) {
    upgrades(&db).await;
    let marco = Client::new(&db).await;
    assert!(!is_due(&marco).await);
    assert!(!set(&db).await.contains("upgraded"));
}

/// It takes the permission and access to all customers, to read it and to confirm it, asked again once nothing else
/// is changing it.
#[sqlx::test]
async fn only_those_who_manage_personal_data_of_every_customer_do_it(db: PgPool) {
    let desk = Desk::new(&db).await;
    many_originals(&db, 1, 64).await;
    let every_other: Vec<Permission> = Permission::ALL
        .into_iter()
        .filter(|p| *p != Permission::ManagePersonalData)
        .collect();
    let it = [Permission::ManagePersonalData];
    let limited = CustomerAccess::Only(vec![desk.brightfield]);
    for (email, permissions, access) in [
        ("sara@northgate.test", &every_other[..], CustomerAccess::All),
        ("lena@northgate.test", &it[..], limited),
    ] {
        let agent = agent_with(&db, email, permissions, &access).await;
        let asked = chosen(None, None, [0, 0, 0, 0]);
        for (method, body) in [("GET", None), ("POST", Some(asked))] {
            let (status, answer) = agent.call(method, STEP, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method}: {answer}");
        }
    }
    assert!(is_due(&desk.marco).await);

    let tom = agent_with(&db, "tom@northgate.test", &it, &CustomerAccess::All).await;
    let mut holder = db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM agents WHERE email = 'tom@northgate.test' FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let asked = chosen(None, None, [0, 0, 0, 0]);
    let confirm = tom.call("POST", STEP, Some(asked));
    let let_go = async {
        assert!(testing::some_statement_waits_for_a_lock(&db).await);
        sqlx::query(
            "UPDATE roles SET permissions = '{}' WHERE name = 'Role of tom@northgate.test'",
        )
        .execute(&mut *holder)
        .await
        .unwrap();
        holder.commit().await.unwrap();
    };
    let ((status, _), ()) = tokio::join!(confirm, let_go);
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(is_due(&desk.marco).await);
}
