//! The inbox read in pages, narrowed to a sender, and all the messages of a sender discarded at once
//! (docs/domain-rules.md, "Incoming messages"): each page, the search, the number shown and the discarding
//! are of the messages the agent sees there (ADR 0012), and a message that came after the number was shown
//! stays, whatever the clocks say and however late it was saved.

use std::collections::HashSet;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::Duration;
use time::macros::datetime;
use uuid::Uuid;

use super::inbox_time_limit::{count, waits_in_the_inbox};
use super::{Client, addon, agent_with};
use crate::addons::PROPOSALS_WRITE;
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::http::NEXT_CURSOR_HEADER;
use crate::roles::Permission;
use crate::testing;

const DONE: StatusCode = StatusCode::NO_CONTENT;
const DISCARD_ALL: &str = "/api/inbox/from-address/discard";
const SORTS: &[Permission] = &[Permission::SortInbox];
/// Who writes again and again.
const DEVICE: &str = "device@plant.test";

/// `text` as a value in an address.
fn encoded(text: &str) -> String {
    percent_encoding::utf8_percent_encode(text, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// What the inbox answers `agent` asking for `query`: its messages, and the cursor of the next page if any.
async fn page(agent: &Client, query: &str) -> (Vec<Value>, Option<String>) {
    let uri = format!("/api/inbox?{query}");
    let (status, headers, body) = agent.call_with_headers("GET", &uri, None).await;
    assert_eq!(status, StatusCode::OK, "{query}: {body}");
    let next = headers.get(NEXT_CURSOR_HEADER);
    let next = next.map(|cursor| cursor.to_str().unwrap().to_owned());
    (body.as_array().unwrap().clone(), next)
}

fn ids(messages: &[Value]) -> Vec<Uuid> {
    let id = |m: &Value| m["id"].as_str().unwrap().parse().unwrap();
    messages.iter().map(id).collect()
}

/// The messages of every page for `query`, read by following the cursor to the end.
async fn every_page(agent: &Client, query: &str) -> Vec<Uuid> {
    let (mut messages, mut next) = page(agent, query).await;
    while let Some(cursor) = next {
        let (more, after) = page(agent, &format!("{query}&cursor={cursor}")).await;
        assert!(
            !more.is_empty() && after.as_ref() != Some(&cursor),
            "{query}"
        );
        messages.extend(more);
        next = after;
    }
    ids(&messages)
}

/// The senders of the messages the inbox lists to `agent` for the search `text`, in their order.
async fn found(agent: &Client, text: &str) -> Vec<String> {
    let text = encoded(text);
    let (messages, _) = page(agent, &format!("sender={text}")).await;
    let sender = |m: &Value| m["from_address"].as_str().unwrap().to_owned();
    messages.iter().map(sender).collect()
}

/// Writes `many` messages from `sender` at once, each a second after the one before but for every third,
/// which has the instant of that; their ids.
async fn many(db: &PgPool, sender: &str, many: i32) -> Vec<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO messages (id, direction, from_address, subject, body_text, created_at)
         SELECT gen_random_uuid(), 'inbound', $1, 'Status ' || n, 'All is well.',
                $3::timestamptz + make_interval(secs => n - n % 3 / 2)
         FROM generate_series(1, $2) n
         RETURNING id",
    )
    .bind(sender)
    .bind(many)
    .bind(datetime!(2026-03-02 08:00 UTC))
    .fetch_all(db)
    .await
    .unwrap()
}

/// How many messages from `address` `agent` is shown, and what the confirmation sends back.
async fn shown(agent: &Client, address: &str) -> (i64, Value) {
    let address = encoded(address);
    let uri = format!("/api/inbox/from-address?address={address}");
    let shown = agent.get(&uri).await;
    (shown["messages"].as_i64().unwrap(), shown["as_of"].clone())
}

/// `agent` discards the messages from `address` there were `as_of` then; how many the answer says.
async fn discard_all(agent: &Client, address: &str, as_of: &Value) -> i64 {
    let asked = json!({"address": address, "as_of": as_of});
    let answer = agent.does("POST", DISCARD_ALL, asked, StatusCode::OK).await;
    assert_eq!(answer["finished"], true, "{answer}");
    answer["discarded"].as_i64().unwrap()
}

/// Every message that waits all along is on one page and no other, though messages of the same instant are on
/// two pages, others are sorted, read already or not, and others arrive.
#[sqlx::test]
async fn each_message_is_reached_once_while_others_arrive_and_are_sorted(db: PgPool) {
    let agent = Client::new(&db).await;
    let clock = Clock::system();
    let waiting: HashSet<Uuid> = many(&db, DEVICE, 450).await.into_iter().collect();
    let (everything, next) = page(&agent, "").await;
    assert_eq!((everything.len(), next.is_some()), (200, true));

    let (mut read, mut sorted) = (Vec::new(), HashSet::new());
    let (mut messages, mut next) = page(&agent, "limit=31").await;
    loop {
        read.extend(ids(&messages));
        let Some(cursor) = next else { break };
        // The last of the page, where the next one starts, one in the middle, and one not read yet.
        let unread = waiting
            .iter()
            .find(|id| !read.contains(id) && !sorted.contains(*id));
        for id in [read.last(), read.iter().rev().nth(10), unread]
            .into_iter()
            .flatten()
        {
            if sorted.insert(*id) {
                let uri = format!("/api/inbox/{id}/discard");
                agent.does("POST", &uri, json!({}), DONE).await;
            }
        }
        if read.len() < 400 {
            waits_in_the_inbox(&clock, &db, "guest@elsewhere.test").await;
        }
        (messages, next) = page(&agent, &format!("limit=31&cursor={cursor}")).await;
    }
    let once: HashSet<Uuid> = read.iter().copied().collect();
    assert_eq!(once.len(), read.len(), "a message came twice");
    let missed: Vec<_> = waiting
        .iter()
        .filter(|id| !once.contains(*id) && !sorted.contains(*id))
        .collect();
    assert!(missed.is_empty(), "{missed:?}");
    // Those that arrived meanwhile come after.
    let arrived = once.iter().filter(|id| !waiting.contains(id)).count();
    assert!(arrived >= 10, "{arrived}");
}

/// A limited agent's pages and search hold their messages only, on every page; the cursor another agent was
/// given tells them nothing more.
#[sqlx::test]
async fn every_page_and_search_is_within_the_access(db: PgPool) {
    let brightfield = testing::customer(&db, "Brightfield").await;
    let bea = testing::requester(&db, brightfield, "bea@brightfield.test").await;
    crate::requesters::depart(&db, testing::cli(), bea)
        .await
        .unwrap();
    let (mut hers, mut all) = (Vec::new(), Vec::new());
    for n in 0..12 {
        let guest = testing::inbox_message(&db, &format!("guest{n}@brightfield.test")).await;
        let from_bea = testing::inbox_message(&db, "bea@brightfield.test").await;
        hers.push(from_bea);
        all.extend([guest, from_bea]);
    }
    let only = CustomerAccess::Only(vec![brightfield]);
    let lena = agent_with(&db, "lena@northgate.test", &[], &only).await;
    let omar = agent_with(&db, "omar@northgate.test", &[], &CustomerAccess::All).await;
    for (query, lena_s, omar_s) in [
        ("limit=5", &hers, &all),
        ("limit=5&sender=brightfield.test", &hers, &all),
        ("limit=5&sender=bea@brightfield.test", &hers, &hers),
        (
            "limit=5&sender=guest1@brightfield.test",
            &vec![],
            &all[2..3].to_vec(),
        ),
    ] {
        assert_eq!(&every_page(&lena, query).await, lena_s, "{query}");
        assert_eq!(&every_page(&omar, query).await, omar_s, "{query}");
    }
    let (_, cursor) = page(&omar, "limit=5").await;
    let after = format!("limit=200&cursor={}", cursor.unwrap());
    assert_eq!(every_page(&lena, &after).await, hers[2..]);
}

/// What is no page is refused, with what to do.
#[sqlx::test]
async fn a_page_that_cannot_be_is_refused(db: PgPool) {
    let agent = Client::new(&db).await;
    testing::inbox_message(&db, DEVICE).await;
    for (query, why) in [
        ("limit=0", "from 1 to 200"),
        ("limit=201", "from 1 to 200"),
        ("limit=all", "from 1 to 200"),
        ("cursor=abc", "from its first page"),
        ("cursor=1_2", "from its first page"),
        (
            "cursor=99999999999999999999_00000000-0000-0000-0000-000000000000",
            "from its first page",
        ),
    ] {
        let (status, answer) = agent
            .call("GET", &format!("/api/inbox?{query}"), None)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        assert!(
            answer["error"].as_str().unwrap().contains(why),
            "{query}: {answer}"
        );
    }
    // Empty is as left out.
    assert_eq!(page(&agent, "limit=&cursor=&sender=").await.0.len(), 1);
}

/// A search is a whole address or a whole domain, in any case, and not a part of one nor a subdomain.
#[sqlx::test]
async fn the_inbox_is_searched_by_a_whole_address_or_domain(db: PgPool) {
    let agent = Client::new(&db).await;
    for sender in [
        "ada@mail.brightfield.test",
        "badabing@brightfield.test",
        "ada@brightfield.test.example.com",
        "o'hara+50%_off@oakmont.test",
        "\"front desk@door\"@oakmont.test",
        "josé@café.test",
        "root@printer",
    ] {
        testing::inbox_message(&db, sender).await;
    }
    waits_in_the_inbox(&Clock::system(), &db, "Ada@Brightfield.test").await;
    testing::inbox_message(&db, "(unreadable)").await;
    let none: &[&str] = &[];
    for (text, expected) in [
        ("ada@brightfield.test", &["ada@brightfield.test"][..]),
        (" ADA@Brightfield.TEST ", &["ada@brightfield.test"]),
        (
            "brightfield.test",
            &["badabing@brightfield.test", "ada@brightfield.test"],
        ),
        (
            "@BRIGHTFIELD.test",
            &["badabing@brightfield.test", "ada@brightfield.test"],
        ),
        ("mail.brightfield.test", &["ada@mail.brightfield.test"]),
        (
            "O'Hara+50%_off@oakmont.test",
            &["o'hara+50%_off@oakmont.test"],
        ),
        (
            "\"front desk@door\"@oakmont.test",
            &["\"front desk@door\"@oakmont.test"],
        ),
        ("JOSÉ@CAFÉ.test", &["josé@café.test"]),
        ("café.test", &["josé@café.test"]),
        ("@printer", &["root@printer"]),
        ("%@oakmont.test", none),
        ("field.test", none),
        ("nobody@elsewhere.test", none),
    ] {
        assert_eq!(found(&agent, text).await, expected, "{text:?}");
    }
    assert_eq!(found(&agent, "oakmont.test").await.len(), 2);
    for neither in [
        "ada",
        "ada@",
        "@",
        "ada brightfield.test",
        "(unreadable)",
        "a\0b@oakmont.test",
    ] {
        let text = encoded(neither);
        let uri = format!("/api/inbox?sender={text}");
        let (status, answer) = agent.call("GET", &uri, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{neither:?}: {answer}");
        assert_eq!(answer["code"], "sender_not_whole", "{neither:?}");
    }
    // The search narrows the list, not the count.
    assert_eq!(count(&agent).await, [9, 0, 0]);
}

/// All the messages of an address are discarded, those of no other, and not those that came after the number
/// was shown: not even one that a core whose clock is behind received, nor one that was being saved as the
/// number was read. One sorted meanwhile stays as it was sorted, and the answer says how many were discarded.
#[sqlx::test]
async fn only_what_was_there_when_the_number_was_shown_is_discarded(db: PgPool) {
    let agent = Client::new(&db).await;
    let there = many(&db, DEVICE, 12).await;
    let others = [
        testing::inbox_message(&db, "other@plant.test").await,
        testing::inbox_message(&db, "device@mail.plant.test").await,
    ];
    // Received before the last of the others, and saved only after the number is shown.
    let early = Clock::test();
    let raw =
        format!("From: {DEVICE}\r\nMessage-ID: <late@mail.test>\r\nSubject: Late\r\n\r\nLate.\r\n");
    let late = crate::mail::Incoming::parse(raw.as_bytes()).unwrap();
    let mut being_saved = db.begin().await.unwrap();
    crate::mail::route(&mut being_saved, &early, &late)
        .await
        .unwrap();
    // Work that begins and ends meanwhile is between that one and the number.
    testing::inbox_message(&db, "other@plant.test").await;

    let (messages, as_of) = shown(&agent, "Device@Plant.test").await;
    assert_eq!(messages, 12);
    being_saved.commit().await.unwrap();
    let after = waits_in_the_inbox(&early, &db, DEVICE).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    let number = testing::ticket(&db, brightfield, None, "<a@brightfield.test>").await;
    let uri = format!("/api/inbox/{}/attach", there[3]);
    agent
        .does("POST", &uri, json!({"ticket_number": number}), DONE)
        .await;
    let uri = format!("/api/inbox/{}/discard", there[4]);
    agent.does("POST", &uri, json!({}), DONE).await;

    assert_eq!(discard_all(&agent, "Device@Plant.test", &as_of).await, 10);
    let left = every_page(&agent, "sender=device@plant.test").await;
    assert_eq!(left.len(), 2, "the two that came after stay");
    assert!(left.contains(&after));
    assert_eq!(count(&agent).await, [5, 0, 0]);
    let waiting = every_page(&agent, "").await;
    assert!(others.iter().all(|other| waiting.contains(other)));
    let ticket = agent.get(&format!("/api/tickets/{number}")).await;
    assert!(
        ticket["timeline"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == json!(there[3]))
    );
    // Asked again, as after an answer that never came, it has nothing left to do.
    assert_eq!(discard_all(&agent, DEVICE, &as_of).await, 0);

    // The number shown now has them, and so has what it confirms.
    let (messages, as_of) = shown(&agent, DEVICE).await;
    assert_eq!(messages, 2);
    assert_eq!(discard_all(&agent, DEVICE, &as_of).await, 2);
    assert_eq!(shown(&agent, DEVICE).await.0, 0);
}

/// A message that changed after the number was shown, as when a passage is removed from it, stays though nobody
/// sorted it: what the agent confirmed is no longer what it is. The next number has it, and so what that confirms.
#[sqlx::test]
async fn one_that_changed_meanwhile_waits_for_the_next_confirmation(db: PgPool) {
    let agent = Client::new(&db).await;
    let there = many(&db, DEVICE, 3).await;
    let (_, as_of) = shown(&agent, DEVICE).await;
    sqlx::query("UPDATE messages SET body_text = '[removed]' WHERE id = $1")
        .bind(there[1])
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(discard_all(&agent, DEVICE, &as_of).await, 2);
    assert_eq!(every_page(&agent, "").await, [there[1]]);
    let (messages, as_of) = shown(&agent, DEVICE).await;
    assert_eq!(messages, 1);
    assert_eq!(discard_all(&agent, DEVICE, &as_of).await, 1);
}

/// A number shown by a database that has since gone back, as when a backup is restored, tells nothing of what
/// came after: it is refused, with what to do.
#[sqlx::test]
async fn a_number_from_ahead_of_the_database_is_counted_again(db: PgPool) {
    let agent = Client::new(&db).await;
    many(&db, DEVICE, 3).await;
    let next: i64 = sqlx::query_scalar(
        "SELECT pg_snapshot_xmax(pg_current_snapshot())::text::bigint + 1000000",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    let asked = json!({"address": DEVICE, "as_of": format!("{next}:{next}:")});
    let answer = agent
        .does("POST", DISCARD_ALL, asked, StatusCode::CONFLICT)
        .await;
    assert_eq!(answer["code"], "count_again", "{answer}");
    let why = answer["error"].as_str().unwrap();
    assert!(why.contains("count the messages again"), "{why}");
    assert_eq!(count(&agent).await, [3, 0, 0]);
}

/// The number and the discarding need the permission that discarding one message needs, and are of the
/// messages the agent is shown.
#[sqlx::test]
async fn discarding_all_is_for_who_sorts_and_of_what_they_see(db: PgPool) {
    let (brightfield, oakmont) = (
        testing::customer(&db, "Brightfield").await,
        testing::customer(&db, "Oakmont").await,
    );
    let ada = testing::requester(&db, brightfield, "ada@brightfield.test").await;
    crate::requesters::depart(&db, testing::cli(), ada)
        .await
        .unwrap();
    for sender in ["ada@brightfield.test", "ada@brightfield.test", DEVICE] {
        testing::inbox_message(&db, sender).await;
    }
    let of = |customer| CustomerAccess::Only(vec![customer]);
    let rita = agent_with(&db, "rita@northgate.test", &[], &CustomerAccess::All).await;
    let lena = agent_with(&db, "lena@northgate.test", SORTS, &of(brightfield)).await;
    let carla = agent_with(&db, "carla@northgate.test", SORTS, &of(oakmont)).await;
    let omar = agent_with(&db, "omar@northgate.test", SORTS, &CustomerAccess::All).await;

    let (messages, as_of) = shown(&omar, "ada@brightfield.test").await;
    assert_eq!(messages, 2);
    let asked = json!({"address": "ada@brightfield.test", "as_of": as_of});
    let uri = "/api/inbox/from-address?address=ada@brightfield.test";
    for (method, uri, body) in [("GET", uri, None), ("POST", DISCARD_ALL, Some(asked))] {
        let (status, answer) = rita.call(method, uri, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method}: {answer}");
    }
    // What one agent was shown is not for another to reach what they are not shown.
    assert_eq!(shown(&carla, "ada@brightfield.test").await.0, 0);
    assert_eq!(discard_all(&carla, "ada@brightfield.test", &as_of).await, 0);
    assert_eq!(shown(&lena, DEVICE).await.0, 0);
    assert_eq!(discard_all(&lena, DEVICE, &as_of).await, 0);
    assert_eq!(count(&omar).await, [3, 0, 0]);

    assert_eq!(shown(&lena, "ada@brightfield.test").await.0, 2);
    assert_eq!(discard_all(&lena, "ada@brightfield.test", &as_of).await, 2);
    assert_eq!(count(&omar).await, [1, 0, 0]);
}

/// A domain, a part of an address and a confirmation that no number was shown with are refused, and discard
/// nothing.
#[sqlx::test]
async fn all_is_discarded_of_an_address_and_as_it_was_shown(db: PgPool) {
    let agent = Client::new(&db).await;
    testing::inbox_message(&db, DEVICE).await;
    let (_, as_of) = shown(&agent, DEVICE).await;
    for address in ["plant.test", "@plant.test", "device", "", "(unreadable)"] {
        let uri = format!("/api/inbox/from-address?address={address}");
        let asked = json!({"address": address, "as_of": as_of});
        for (method, uri, body) in [("GET", &*uri, None), ("POST", DISCARD_ALL, Some(asked))] {
            let (status, answer) = agent.call(method, uri, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {address:?}");
            assert!(
                answer["error"].as_str().unwrap().contains("whole address"),
                "{answer}"
            );
        }
    }
    for as_of in ["", "now", "2026-03-02T09:00:00Z", "5:1:", "0:9:", "1:9:12"] {
        let asked = json!({"address": DEVICE, "as_of": as_of});
        let bad = StatusCode::BAD_REQUEST;
        let answer = agent.does("POST", DISCARD_ALL, asked, bad).await;
        assert!(
            answer["error"]
                .as_str()
                .unwrap()
                .contains("read the number again"),
            "{answer}"
        );
    }
    assert_eq!(count(&agent).await, [1, 0, 0]);
}

/// Each message leaves as one discarded by hand does: the statistics count them alike, for the customer they
/// were of and by the limit there was, their retention time begins, and the record has no entry of either. What
/// the Assistant proposed on one can no longer be accepted, with the same refusal.
#[sqlx::test]
async fn each_is_discarded_as_by_hand(db: PgPool) {
    let clock = Clock::test();
    let admin = Client::new(&db).await;
    let state = crate::http::AppState {
        clock: clock.clone(),
        ..admin.state.clone()
    };
    let admin = admin.in_state(state.clone());
    let limit = json!({"limit": {"amount": 1, "unit": "hours"}});
    admin
        .does("PUT", "/api/inbox-time-limit", limit, DONE)
        .await;
    let assistant = addon(&db, &admin, "assistant", &[PROPOSALS_WRITE]).await;

    // Of one customer one is discarded by hand, and of another one with all from its sender; each has one
    // within the limit and one past it.
    let mut told = Vec::new();
    for (name, all_at_once) in [("Brightfield", false), ("Oakmont", true)] {
        let customer = testing::customer(&db, name).await;
        let name = name.to_lowercase();
        let sender = format!("ada@{name}.test");
        let ada = testing::requester(&db, customer, &sender).await;
        crate::requesters::depart(&db, testing::cli(), ada)
            .await
            .unwrap();
        let lena = format!("lena.{name}@northgate.test");
        let only = CustomerAccess::Only(vec![customer]);
        let lena = agent_with(&db, &lena, SORTS, &only)
            .await
            .in_state(state.clone());
        let entries = admin.get("/api/admin/security-record").await["entries"].clone();

        let old = waits_in_the_inbox(&clock, &db, &sender).await;
        clock.advance(std::time::Duration::from_secs(50 * 60));
        let new = waits_in_the_inbox(&clock, &db, &sender).await;
        clock.advance(std::time::Duration::from_secs(20 * 60));
        let proposal = json!({"message_id": old, "rationale": "Advertising.",
                              "content": {"kind": "triage", "action": "discard"}});
        let proposal = assistant
            .does(
                "POST",
                "/api/addon/proposals",
                proposal,
                StatusCode::CREATED,
            )
            .await;
        if all_at_once {
            let (messages, as_of) = shown(&lena, &sender).await;
            assert_eq!(messages, 2);
            assert_eq!(discard_all(&lena, &sender, &as_of).await, 2);
        } else {
            for id in [old, new] {
                let uri = format!("/api/inbox/{id}/discard");
                lena.does("POST", &uri, json!({}), DONE).await;
            }
        }
        let uri = format!("/api/proposals/{}/accept", proposal["id"].as_str().unwrap());
        let accepted = lena.call("POST", &uri, None).await;
        let statistics = lena.get("/api/statistics/sla?period=7d").await["inbox_sorted"].clone();
        for (figure, expected) in [("within", 1), ("of", 2), ("still_waiting", 0)] {
            assert_eq!(statistics[figure], expected, "{statistics}");
        }
        assert_eq!(
            admin.get("/api/admin/security-record").await["entries"],
            entries
        );
        told.push((
            accepted,
            statistics,
            lena.call("GET", &format!("/api/inbox/{old}"), None).await,
        ));
    }
    assert_eq!(told[0], told[1]);
    assert_eq!(told[0].0.0, StatusCode::CONFLICT, "{:?}", told[0].0);
    clock.advance((Duration::days(31)).try_into().unwrap());
    let concerned = admin
        .get("/api/admin/personal-data/discarded-messages/30")
        .await;
    assert_eq!(concerned["messages"], 4, "{concerned}");
}

/// Thousands are discarded a few at a time: while an agent holds one of them, those before it have gone for
/// good, mail from the same sender comes in, and another agent sorts a message further on. The one held is
/// waited for, and stays on its ticket.
#[sqlx::test]
async fn thousands_hold_up_neither_the_mail_nor_the_other_agents(db: PgPool) {
    let agent = Client::new(&db).await;
    let omar = agent_with(&db, "omar@northgate.test", SORTS, &CustomerAccess::All).await;
    many(&db, DEVICE, 3000).await;
    let in_order = every_page(&agent, "").await;
    let (messages, as_of) = shown(&agent, DEVICE).await;
    assert_eq!(messages, 3000);

    let mut holder = db.begin().await.unwrap();
    sqlx::query("SELECT FROM messages WHERE id = $1 FOR UPDATE")
        .bind(in_order[1500])
        .execute(&mut *holder)
        .await
        .unwrap();
    let meanwhile = async {
        assert!(testing::some_statement_waits_for_a_lock(&db).await);
        let [waiting, ..] = count(&omar).await;
        assert!((1500..1600).contains(&waiting), "{waiting}");
        waits_in_the_inbox(&Clock::system(), &db, DEVICE).await;
        let uri = format!("/api/inbox/{}/discard", in_order[2900]);
        omar.does("POST", &uri, json!({}), DONE).await;
        holder.rollback().await.unwrap();
    };
    let (discarded, ()) = tokio::join!(discard_all(&agent, DEVICE, &as_of), meanwhile);
    assert_eq!(discarded, 2999);
    assert_eq!(count(&agent).await, [1, 0, 0]);
}

/// Stopped halfway, by the database here, it leaves each message discarded or waiting and says how many it
/// discarded, and the same confirmation sent again does the rest and nothing more. Stopped before any, it fails.
#[sqlx::test]
async fn stopped_halfway_it_is_completed_by_asking_again(db: PgPool) {
    let agent = Client::new(&db).await;
    many(&db, DEVICE, 1000).await;
    let in_order = every_page(&agent, "").await;
    let (_, as_of) = shown(&agent, DEVICE).await;
    let stops = format!(
        "CREATE FUNCTION stops() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'no' USING ERRCODE = 'P0001'; END $$;
         CREATE TRIGGER stops BEFORE UPDATE ON messages
         FOR EACH ROW WHEN (OLD.id = '{}') EXECUTE FUNCTION stops();",
        in_order[550]
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(stops))
        .execute(&db)
        .await
        .unwrap();
    let asked = json!({"address": DEVICE, "as_of": as_of});
    let answer = agent
        .does("POST", DISCARD_ALL, asked.clone(), StatusCode::OK)
        .await;
    let [left, ..] = count(&agent).await;
    assert!((450..1000).contains(&left), "{left}");
    assert_eq!(answer, json!({"discarded": 1000 - left, "finished": false}));
    let fails = StatusCode::INTERNAL_SERVER_ERROR;
    agent.does("POST", DISCARD_ALL, asked, fails).await;
    assert_eq!(count(&agent).await[0], left);
    assert_eq!(every_page(&agent, "").await.len() as u64, left);

    sqlx::query("DROP TRIGGER stops ON messages")
        .execute(&db)
        .await
        .unwrap();
    waits_in_the_inbox(&Clock::system(), &db, DEVICE).await;
    assert_eq!(discard_all(&agent, DEVICE, &as_of).await as u64, left);
    assert_eq!(count(&agent).await, [1, 0, 0]);
}

/// Two agents who discard all from the same sender at the same moment each do a part, and no message twice.
#[sqlx::test]
async fn two_agents_discarding_the_same_share_the_work(db: PgPool) {
    let agent = Client::new(&db).await;
    let omar = agent_with(&db, "omar@northgate.test", SORTS, &CustomerAccess::All).await;
    many(&db, DEVICE, 1000).await;
    let (_, as_of) = shown(&agent, DEVICE).await;
    let (one, other) = tokio::join!(
        discard_all(&agent, DEVICE, &as_of),
        discard_all(&omar, DEVICE, &as_of)
    );
    assert_eq!(one + other, 1000);
    assert_eq!(count(&agent).await, [0, 0, 0]);
}
