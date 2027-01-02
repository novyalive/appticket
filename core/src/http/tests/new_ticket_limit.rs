//! How many new tickets one address opens by mail within an hour (docs/domain-rules.md, "Incoming messages"):
//! its further messages that would open one are held back in the inbox, which says why, for the agents who would
//! see the tickets. Replies never are, and no message is lost or read twice.
//!
//! The test clock starts on Monday 2 March 2026 at 09:00 in UTC.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::Duration;
use uuid::Uuid;

use super::inbound_mail_limits::{ScriptedServer, read_once_at};
use super::ticket_origin::{opened, proposed};
use super::{Client, addon, agent_with};
use crate::addons::{PROPOSALS_WRITE, TICKETS_WRITE};
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::http::AppState;
use crate::mail::{Incoming, Routed};
use crate::roles::Permission;
use crate::testing;

const DONE: StatusCode = StatusCode::NO_CONTENT;
const LIMIT: &str = "/api/admin/mail/new-ticket-limit";
/// Who writes again and again, at the mail domain of Brightfield.
const DEVICE: &str = "device@brightfield.test";
const ADA: &str = super::ADA;

/// A core with an Administrator signed in to it, and two customers with their mail domains.
struct Desk {
    db: PgPool,
    clock: Clock,
    admin: Client,
    brightfield: Uuid,
    oakmont: Uuid,
}

/// The e-mail `id` of `sender`, with the further `headers`, each ended by a line break.
fn e_mail(sender: &str, id: &str, headers: &str) -> String {
    format!(
        "From: Press 4 <{sender}>\r\nTo: helpdesk@helpdesk.test\r\nMessage-ID: <{id}@mail.test>\r\n\
         {headers}Subject: Out of ink {id}\r\n\r\nInk is low.\r\n"
    )
}

fn answering(id: &str) -> String {
    format!("In-Reply-To: <{id}@mail.test>\r\n")
}

/// Reads `raw` as the mail reader does, in a transaction of its own.
async fn read(db: &PgPool, clock: &Clock, raw: &str) -> Routed {
    let incoming = Incoming::parse(raw.as_bytes()).unwrap();
    let mut tx = db.begin().await.unwrap();
    let (routed, _) = crate::mail::route(&mut tx, clock, &incoming).await.unwrap();
    tx.commit().await.unwrap();
    routed
}

impl Desk {
    /// On the test clock.
    async fn new(db: &PgPool) -> Desk {
        Desk::by(db, Clock::test()).await
    }

    async fn by(db: &PgPool, clock: Clock) -> Desk {
        let state = AppState {
            clock: clock.clone(),
            ..AppState::for_tests(db)
        };
        let brightfield = testing::customer(db, "Brightfield").await;
        let oakmont = testing::customer(db, "Oakmont").await;
        let all = CustomerAccess::All;
        for (customer, domain) in [(brightfield, "brightfield.test"), (oakmont, "oakmont.test")] {
            crate::customers::add_domain(db, testing::cli(), customer, domain, &all)
                .await
                .unwrap();
        }
        Desk {
            admin: Client::new(db).await.in_state(state),
            db: db.clone(),
            clock,
            brightfield,
            oakmont,
        }
    }

    fn goes_on(&self, by: Duration) {
        self.clock.advance(by.try_into().unwrap());
    }

    async fn limits(&self, limit: i32) {
        let limit = json!({"limit": limit});
        self.admin.does("PUT", LIMIT, limit, DONE).await;
    }

    async fn receives(&self, sender: &str, headers: &str) -> Routed {
        let id = Uuid::new_v4().to_string();
        read(&self.db, &self.clock, &e_mail(sender, &id, headers)).await
    }

    /// `many` e-mails from `sender` are read, and each opens a ticket.
    async fn opens(&self, many: usize, sender: &str) {
        for n in 1..=many {
            let routed = self.receives(sender, "").await;
            assert!(
                matches!(routed, Routed::NewTicket { .. }),
                "{n}: {routed:?}"
            );
        }
    }

    /// An e-mail from `sender` is read, and waits in the inbox; how the inbox shows it to the Administrator.
    async fn waits(&self, sender: &str, headers: &str) -> Value {
        let id = Uuid::new_v4().to_string();
        let routed = read(&self.db, &self.clock, &e_mail(sender, &id, headers)).await;
        assert_eq!(routed, Routed::Inbox, "{sender} {headers}");
        let waiting = inbox(&self.admin).await;
        let mut waiting = waiting.into_iter();
        let subject = format!("Out of ink {id}");
        waiting.find(|m| m["subject"] == subject).unwrap()
    }

    /// An agent limited to `customer`, who sorts the inbox.
    async fn limited_to(&self, name: &str, customer: Uuid) -> Client {
        let (email, access) = (
            format!("{name}@northgate.test"),
            CustomerAccess::Only(vec![customer]),
        );
        let agent = agent_with(&self.db, &email, &[Permission::SortInbox], &access).await;
        agent.in_state(self.admin.state.clone())
    }

    async fn requester(&self, address: &str) -> Uuid {
        let page = self
            .admin
            .get(&format!("/api/customers/{}", self.brightfield))
            .await;
        let list = page["requester_list"].as_array().unwrap();
        let has = |r: &&Value| r["addresses"].as_array().unwrap().contains(&json!(address));
        let requester = list.iter().find(has).expect(address);
        requester["id"].as_str().unwrap().parse().unwrap()
    }
}

/// What the inbox says of a message that would have opened a ticket of the customer `name`.
fn held_for(customer: Uuid, name: &str) -> Value {
    let customer = json!({"id": customer, "name": name, "is_help_desk": false});
    json!({"reason": "many_from_address", "customer": customer})
}

async fn inbox(agent: &Client) -> Vec<Value> {
    agent.get("/api/inbox").await.as_array().unwrap().clone()
}

/// The senders of the messages in `agent`'s inbox, in its order.
async fn senders(agent: &Client) -> Vec<String> {
    let sender = |m: &Value| m["from_address"].as_str().unwrap().to_owned();
    inbox(agent).await.iter().map(sender).collect()
}

fn at(message: &Value, what: &str) -> String {
    format!("/api/inbox/{}{what}", message["id"].as_str().unwrap())
}

/// Past 20 tickets in the hour the next message waits and says why, also read alone, until exactly an hour after
/// the first one: then the next opens a ticket again, and the one after it waits. Those that waited stay there.
#[sqlx::test]
async fn the_21st_new_message_within_an_hour_waits_and_says_why(db: PgPool) {
    let desk = Desk::new(&db).await;
    assert_eq!(desk.admin.get(LIMIT).await, json!({"limit": 20}));
    for _ in 1..=20 {
        desk.opens(1, DEVICE).await;
        desk.goes_on(Duration::MINUTE);
    }
    assert!(inbox(&desk.admin).await.is_empty());

    let held = desk.waits(DEVICE, "").await;
    assert_eq!(held["held_back"], held_for(desk.brightfield, "Brightfield"));
    let alone = desk.admin.get(&at(&held, "")).await;
    assert_eq!(alone["held_back"], held["held_back"]);

    desk.goes_on(Duration::minutes(40) - Duration::SECOND);
    desk.waits(DEVICE, "").await;
    desk.goes_on(Duration::SECOND);
    desk.opens(1, DEVICE).await;
    desk.waits(DEVICE, "").await;
    desk.goes_on(Duration::hours(2));
    desk.opens(1, DEVICE).await;
    assert_eq!(inbox(&desk.admin).await.len(), 3);
}

/// An address is the same whatever the case of its letters, and two addresses of one person are two.
#[sqlx::test]
async fn an_address_counts_in_any_case_and_each_of_a_person_s_apart(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.limits(2).await;
    desk.opens(1, ADA).await;
    desk.opens(1, "Ada@BrightField.TEST").await;
    desk.waits("ADA@brightfield.test", "").await;

    let ada = desk.requester(ADA).await;
    let hers = json!({"address": "ada.f@brightfield.test"});
    let uri = format!("/api/requesters/{ada}/addresses");
    desk.admin.does("POST", &uri, hers, DONE).await;
    desk.opens(2, "ada.f@brightfield.test").await;
    desk.waits("ada.f@brightfield.test", "").await;
    assert_eq!(inbox(&desk.admin).await.len(), 2);
}

/// However many they are, answers to a ticket join it, one resolved opens again, and each answer to a closed one
/// opens a ticket that follows it. Those tickets count as any other the address opens: a new message waits.
#[sqlx::test]
async fn replies_are_never_held_back(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.limits(1).await;
    let first = read(&db, &desk.clock, &e_mail(DEVICE, "first", "")).await;
    let Routed::NewTicket { ticket_id } = first else {
        panic!("{first:?}");
    };
    desk.waits(DEVICE, "").await;
    let answer = answering("first");
    let number = desk.admin.get("/api/tickets").await[0]["number"].clone();
    let number = number.as_i64().unwrap();
    for state in ["open", "resolved"] {
        desk.admin.moves(number, state).await;
        for _ in 0..25 {
            let routed = desk.receives(DEVICE, &answer).await;
            assert_eq!(routed, Routed::Reply { ticket_id });
        }
        let ticket = desk.admin.get(&format!("/api/tickets/{number}")).await;
        assert_eq!(ticket["state"], "open", "{state}");
    }

    desk.goes_on(Duration::HOUR);
    desk.admin.moves(number, "closed").await;
    for _ in 0..25 {
        let routed = desk.receives(DEVICE, &answer).await;
        assert!(matches!(routed, Routed::NewTicket { .. }), "{routed:?}");
    }
    let closed = desk.admin.get(&format!("/api/tickets/{number}")).await;
    assert_eq!(closed["followed_by"].as_array().unwrap().len(), 25);
    desk.waits(DEVICE, "").await;
    assert_eq!(inbox(&desk.admin).await.len(), 2);
}

/// Tickets opened for Ada by an agent, by herself in the portal, by an add-on and from a message of hers in the
/// inbox leave her address all that it may open by mail, and so does one opened from a message held back.
#[sqlx::test]
async fn only_tickets_that_messages_open_by_themselves_count(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.limits(1).await;
    let ada = testing::requester(&db, desk.brightfield, ADA).await;
    let names = json!({"names": {"en": "Printer", "it": "Stampante"}});
    let topic = opened_topic(&desk.admin, names).await;
    let of_ada = json!({"customer_id": desk.brightfield, "requester_id": ada, "title": "Ink"});
    opened(&desk.admin, "/api/tickets", of_ada).await;
    let portal = Client::requester(&db, ADA)
        .await
        .in_state(desk.admin.state.clone());
    let hers = json!({"title": "Ink", "message": "It is low.", "topic_id": topic});
    opened(&portal, "/api/portal/tickets", hers).await;
    let watchtower = addon(&db, &desk.admin, "watchtower", &[TICKETS_WRITE]).await;
    let of_ada = json!({"customer_id": desk.brightfield, "title": "Ink"});
    opened(&watchtower, "/api/addon/tickets", of_ada).await;
    let automatic = desk.waits(ADA, "Auto-Submitted: auto-replied\r\n").await;
    let customer = json!({"customer_id": desk.brightfield});
    opened(&desk.admin, &at(&automatic, "/ticket"), customer.clone()).await;

    desk.opens(1, ADA).await;
    let held = desk.waits(ADA, "").await;
    desk.goes_on(Duration::HOUR);
    opened(&desk.admin, &at(&held, "/ticket"), customer).await;
    desk.opens(1, ADA).await;
}

async fn opened_topic(admin: &Client, names: Value) -> Value {
    let made = StatusCode::CREATED;
    admin.does("POST", "/api/topics", names, made).await["id"].clone()
}

/// The count stays what the address opened, whatever becomes of the tickets and of who they are of.
#[sqlx::test]
async fn what_becomes_of_the_tickets_changes_no_count(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.limits(2).await;
    desk.opens(2, DEVICE).await;
    let numbers: Vec<i64> = {
        let tickets = desk.admin.get("/api/tickets").await;
        let tickets = tickets.as_array().unwrap().iter();
        tickets.map(|t| t["number"].as_i64().unwrap()).collect()
    };
    let to = json!({"customer_id": desk.oakmont, "requester": "remove"});
    let uri = format!("/api/tickets/{}/customer", numbers[0]);
    desk.admin.does("PUT", &uri, to, StatusCode::OK).await;
    desk.admin.moves(numbers[1], "closed").await;
    let device = desk.requester(DEVICE).await;
    let press = testing::requester(&db, desk.brightfield, "press@brightfield.test").await;
    crate::requesters::merge(&db, testing::cli(), press, device)
        .await
        .unwrap();
    let held = desk.waits(DEVICE, "").await;
    assert_eq!(held["held_back"], held_for(desk.brightfield, "Brightfield"));
}

/// Over the limit too, what waits in the inbox for a reason of its own says nothing else: an automatic message,
/// one from somebody unknown and one from a requester who departed.
#[sqlx::test]
async fn a_message_that_waits_for_another_reason_keeps_it(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.limits(1).await;
    desk.opens(1, DEVICE).await;
    let automatic = desk.waits(DEVICE, "Precedence: bulk\r\n").await;
    assert_eq!(automatic["automatic"], true);
    let mut waiting = vec![automatic];
    for _ in 0..2 {
        waiting.push(desk.waits("someone@elsewhere.test", "").await);
    }
    let device = desk.requester(DEVICE).await;
    crate::requesters::depart(&db, testing::cli(), device)
        .await
        .unwrap();
    let departed = desk.waits(DEVICE, "").await;
    assert_eq!(departed["departed_from"], "Brightfield");
    waiting.push(departed);
    for message in waiting {
        assert_eq!(message["held_back"], Value::Null, "{message}");
    }
}

/// Lena, limited to Brightfield, is shown a message held back in place of a ticket of Brightfield wherever the
/// inbox is read, as she would be the ticket, and sorts it; Omar, limited to Oakmont, is not, and finds nothing
/// there to read or sort. A message from somebody unknown is for neither.
#[sqlx::test]
async fn held_back_messages_are_seen_as_the_tickets_would_be(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.limits(1).await;
    let lena = desk.limited_to("lena", desk.brightfield).await;
    let omar = desk.limited_to("omar", desk.oakmont).await;
    desk.opens(1, DEVICE).await;
    desk.opens(1, "otto@oakmont.test").await;
    desk.waits("someone@elsewhere.test", "").await;
    for _ in 0..3 {
        desk.waits(DEVICE, "").await;
    }
    desk.waits("otto@oakmont.test", "").await;

    assert_eq!(senders(&lena).await, [DEVICE; 3]);
    assert_eq!(senders(&omar).await, ["otto@oakmont.test"]);
    assert_eq!(inbox(&desk.admin).await.len(), 5);
    let held = inbox(&lena).await;
    assert_eq!(
        held[0]["held_back"],
        held_for(desk.brightfield, "Brightfield")
    );
    assert_eq!(held[0]["opening_needs_all_customers"], false);
    for (agent, shown) in [(&lena, 3), (&omar, 0)] {
        let found = agent.get("/api/inbox?sender=brightfield.test").await;
        assert_eq!(found.as_array().unwrap().len(), shown);
        let uri = format!("/api/inbox/from-address?address={DEVICE}");
        assert_eq!(agent.get(&uri).await["messages"], shown);
    }
    for (agent, waiting) in [(&lena, 3), (&omar, 1)] {
        assert_eq!(agent.get("/api/inbox/count").await["waiting"], waiting);
    }
    let (_, headers, first) = lena
        .call_with_headers("GET", "/api/inbox?limit=2", None)
        .await;
    assert_eq!(first.as_array().unwrap().len(), 2);
    let next = headers[crate::http::NEXT_CURSOR_HEADER].to_str().unwrap();
    let last = lena.get(&format!("/api/inbox?limit=2&cursor={next}")).await;
    assert_eq!(last, json!([held[2]]));

    let to_brightfield = json!({"customer_id": desk.brightfield});
    for (method, uri, body) in [
        ("GET", at(&held[0], ""), None),
        ("POST", at(&held[0], "/discard"), None),
        (
            "POST",
            at(&held[0], "/ticket"),
            Some(to_brightfield.clone()),
        ),
        (
            "POST",
            at(&held[0], "/attach"),
            Some(json!({"ticket_number": 1})),
        ),
    ] {
        let (status, answer) = omar.call(method, &uri, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {uri}: {answer}");
    }

    let assistant = addon(&db, &desk.admin, "assistant", &[PROPOSALS_WRITE]).await;
    let first = held[0]["id"].as_str().unwrap().parse().unwrap();
    proposed(&lena, &assistant, first, desk.brightfield).await;
    let opened_by_hand = opened(&lena, &at(&held[1], "/ticket"), to_brightfield).await;
    let ticket = lena.get(&format!("/api/tickets/{opened_by_hand}")).await;
    assert_eq!(ticket["requester"]["addresses"], json!([DEVICE]));
    assert_eq!(ticket["requester"]["name"], "Press 4");
    assert_eq!(ticket["origin"], "mail");

    let uri = format!("/api/inbox/from-address?address={DEVICE}");
    let as_of = lena.get(&uri).await["as_of"].clone();
    let all = json!({"address": DEVICE, "as_of": as_of});
    let uri = "/api/inbox/from-address/discard";
    let discarded = omar.does("POST", uri, all.clone(), StatusCode::OK).await;
    assert_eq!(discarded["discarded"], 0);
    let discarded = lena.does("POST", uri, all, StatusCode::OK).await;
    assert_eq!(discarded["discarded"], 1);
    assert!(inbox(&lena).await.is_empty());
}

/// A requester moved to another customer, as one identified with the wrong one, takes the messages held back along
/// with the tickets. One whose address passes to somebody of another customer leaves them where they were.
#[sqlx::test]
async fn held_back_messages_go_where_the_tickets_go(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.limits(1).await;
    let lena = desk.limited_to("lena", desk.brightfield).await;
    let omar = desk.limited_to("omar", desk.oakmont).await;
    for address in [DEVICE, ADA] {
        desk.opens(1, address).await;
        desk.waits(address, "").await;
    }
    let (device, ada) = (desk.requester(DEVICE).await, desk.requester(ADA).await);
    let to = json!({"customer_id": desk.oakmont});
    let uri = format!("/api/requesters/{device}/move");
    desk.admin.does("POST", &uri, to, StatusCode::OK).await;
    assert_eq!(senders(&lena).await, [ADA]);
    assert_eq!(senders(&omar).await, [DEVICE]);
    let held = &inbox(&omar).await[0]["held_back"];
    assert_eq!(*held, held_for(desk.oakmont, "Oakmont"));

    crate::requesters::depart(&db, testing::cli(), ada)
        .await
        .unwrap();
    assert_eq!(senders(&lena).await, [ADA], "departed");
    let again = json!({"email": ADA});
    let uri = format!("/api/customers/{}/requesters", desk.oakmont);
    desk.admin
        .does("POST", &uri, again, StatusCode::CREATED)
        .await;
    assert_eq!(senders(&lena).await, [ADA], "the address passed");
    assert_eq!(senders(&omar).await, [DEVICE]);
}

/// Once the requester is anonymised the message held back leaves the inbox emptied, as any other of theirs, and who
/// writes from the address next is somebody new, with nothing counted.
#[sqlx::test]
async fn nothing_is_counted_for_an_anonymised_requester(db: PgPool) {
    let desk = Desk::by(&db, Clock::system()).await;
    desk.limits(1).await;
    let lena = desk.limited_to("lena", desk.brightfield).await;
    desk.opens(1, DEVICE).await;
    let held = desk.waits(DEVICE, "").await;
    let number = lena.get("/api/tickets").await[0]["number"]
        .as_i64()
        .unwrap();
    desk.admin.moves(number, "closed").await;
    let device = desk.requester(DEVICE).await;
    crate::requesters::depart(&db, testing::cli(), device)
        .await
        .unwrap();
    let mut tx = db.begin().await.unwrap();
    crate::anonymising::anonymise(&mut tx, desk.clock.now(), &[device], &[])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(inbox(&desk.admin).await.is_empty());
    let (status, _) = lena.call("GET", &at(&held, ""), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    desk.opens(1, DEVICE).await;
}

/// Held back in place of a ticket of Brightfield, a message from an address that is nobody's any more registers no
/// requester, and goes with the customer once it is anonymised, though its mail domain was removed before.
#[sqlx::test]
async fn an_anonymised_customer_takes_its_held_back_messages_along(db: PgPool) {
    use crate::anonymising::customers::{UnderWay, go_on};
    let desk = Desk::by(&db, Clock::system()).await;
    desk.limits(1).await;
    desk.opens(1, DEVICE).await;
    let device = desk.requester(DEVICE).await;
    let uri = format!("/api/requesters/{device}/addresses");
    let other = json!({"address": "press@brightfield.test"});
    desk.admin.does("POST", &uri, other, DONE).await;
    let customer = format!("/api/customers/{}", desk.brightfield);
    let removed = format!("{uri}/{DEVICE}");
    let (status, answer) = desk.admin.call("DELETE", &removed, None).await;
    assert_eq!(status, DONE, "{answer}");
    let held = desk.waits(DEVICE, "").await;
    assert_eq!(held["held_back"], held_for(desk.brightfield, "Brightfield"));
    let page = desk.admin.get(&customer).await;
    assert_eq!(page["requester_list"].as_array().unwrap().len(), 1);

    let tickets = desk.admin.get("/api/tickets").await;
    let ticket = tickets[0]["number"].as_i64().unwrap();
    desk.admin.moves(ticket, "closed").await;
    let removed = format!("{customer}/domains/brightfield.test");
    let (status, answer) = desk.admin.call("DELETE", &removed, None).await;
    assert_eq!(status, DONE, "{answer}");
    let uri = format!("{customer}/offboard");
    let (status, answer) = desk.admin.call("POST", &uri, None).await;
    assert_eq!(status, DONE, "{answer}");
    let shown = desk
        .admin
        .get(&format!("{customer}/anonymising-preview"))
        .await;
    let confirmed = json!({"name": shown["name"], "concerns": shown["concerns"]});
    let uri = format!("{customer}/anonymise");
    let accepted = StatusCode::ACCEPTED;
    desk.admin.does("POST", &uri, confirmed, accepted).await;
    go_on(&db, &Clock::system(), &mut UnderWay::new()).await;
    assert!(inbox(&desk.admin).await.is_empty());
    let page = desk.admin.get(&customer).await;
    assert!(page["anonymised_at"].is_string(), "{page}");
}

/// Add-ons hear of a message held back as of any other that waits in the inbox: on no ticket.
#[sqlx::test]
async fn add_ons_hear_of_a_held_back_message_as_of_the_others(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.limits(1).await;
    testing::listener(&db).await;
    desk.opens(1, DEVICE).await;
    let held = desk.waits(DEVICE, "").await;
    let events = "SELECT data FROM events WHERE kind = 'message.received' ORDER BY created_at";
    let heard: Vec<Value> = sqlx::query_scalar(events).fetch_all(&db).await.unwrap();
    assert_eq!(heard.len(), 2);
    assert!(heard[0]["ticket_number"].is_i64(), "{}", heard[0]);
    assert_eq!(heard[1]["ticket_number"], Value::Null);
    assert_eq!(heard[1]["message_id"], held["id"]);
}

/// The statistics count a message held back for the customer whose ticket it would have opened: for Lena, limited to
/// it, and not for Omar, limited to another.
#[sqlx::test]
async fn the_statistics_count_a_held_back_message_for_its_customer(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.limits(1).await;
    let lena = desk.limited_to("lena", desk.brightfield).await;
    let omar = desk.limited_to("omar", desk.oakmont).await;
    let hour = json!({"limit": {"amount": 1, "unit": "hours"}});
    desk.admin
        .does("PUT", "/api/inbox-time-limit", hour, DONE)
        .await;
    desk.opens(1, DEVICE).await;
    desk.waits(DEVICE, "").await;
    let held = desk.waits(DEVICE, "").await;
    desk.goes_on(Duration::minutes(50));
    lena.does("POST", &at(&held, "/discard"), json!({}), DONE)
        .await;
    desk.goes_on(Duration::minutes(20));
    for (agent, within, of) in [(&lena, 1, 2), (&omar, 0, 0), (&desk.admin, 1, 2)] {
        let sla = agent.get("/api/statistics/sla?period=7d").await;
        let sorted = &sla["inbox_sorted"];
        assert_eq!(
            (&sorted["within"], &sorted["of"]),
            (&json!(within), &json!(of))
        );
    }
}

/// Of two messages read at the same moment, as by two cores, the second waits for the first and counts its ticket;
/// of many from one address no more open tickets than it may.
#[sqlx::test]
async fn messages_read_at_once_do_not_pass_the_limit(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.limits(1).await;
    let mut first = db.begin().await.unwrap();
    let incoming = Incoming::parse(e_mail(DEVICE, "first", "").as_bytes()).unwrap();
    let (routed, _) = crate::mail::route(&mut first, &desk.clock, &incoming)
        .await
        .unwrap();
    assert!(matches!(routed, Routed::NewTicket { .. }), "{routed:?}");
    let second = e_mail(DEVICE, "second", "");
    let (routed, ()) = tokio::join!(read(&db, &desk.clock, &second), async {
        assert!(testing::some_statement_waits_for_a_lock(&db).await);
        // Another address waits for nobody.
        desk.opens(1, "otto@oakmont.test").await;
        first.commit().await.unwrap();
    });
    assert_eq!(routed, Routed::Inbox);

    desk.limits(4).await;
    let many = (0..8).map(|n| {
        let (db, clock) = (db.clone(), desk.clock.clone());
        tokio::spawn(async move { read(&db, &clock, &e_mail(DEVICE, &n.to_string(), "")).await })
    });
    let mut opened = 0;
    for reading in many.collect::<Vec<_>>() {
        opened += u32::from(matches!(reading.await.unwrap(), Routed::NewTicket { .. }));
    }
    assert_eq!(opened, 3);
    assert_eq!(inbox(&desk.admin).await.len(), 1 + 5);
}

/// A core that stops while it stores a message that is held back leaves nothing of it, and reads it again after:
/// each message is in the help desk once.
#[sqlx::test]
async fn a_message_held_back_is_neither_lost_nor_read_twice(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.limits(1).await;
    let mail = (1..=3)
        .map(|n| e_mail(DEVICE, &n.to_string(), ""))
        .collect();
    let server = ScriptedServer::start(mail, None).await;
    sqlx::raw_sql(
        "CREATE FUNCTION stops() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'stops' USING ERRCODE = '57P01'; END $$;
         CREATE TRIGGER stops BEFORE INSERT OR UPDATE ON mailbox_cursors
         FOR EACH ROW WHEN (NEW.last_uid = 2) EXECUTE FUNCTION stops();",
    )
    .execute(&db)
    .await
    .unwrap();
    let activity = read_once_at(&desk.clock, &db, server.mailbox()).await;
    assert!(activity.last_error.is_some());
    let tickets = async || {
        desk.admin
            .get("/api/tickets")
            .await
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(tickets().await, 1);
    assert!(inbox(&desk.admin).await.is_empty());

    sqlx::query("DROP TRIGGER stops ON mailbox_cursors")
        .execute(&db)
        .await
        .unwrap();
    for _ in 0..2 {
        let activity = read_once_at(&desk.clock, &db, server.mailbox()).await;
        assert_eq!(activity.last_error, None);
        let held = inbox(&desk.admin).await;
        let mut subjects: Vec<&str> = held.iter().filter_map(|m| m["subject"].as_str()).collect();
        // Both came at the same instant of the test clock.
        subjects.sort_unstable();
        assert_eq!(subjects, ["Out of ink 2", "Out of ink 3"]);
        assert!(held.iter().all(|m| m["held_back"].is_object()));
        assert_eq!(tickets().await, 1);
    }
}

/// The limit holds from the next message, with no restart, and what waited stays. Only an Administrator changes it,
/// from 1 to 1000; who views the state of the mail reads it, and nobody else.
#[sqlx::test]
async fn an_administrator_changes_the_limit_from_the_next_message(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.limits(1).await;
    desk.opens(1, DEVICE).await;
    desk.waits(DEVICE, "").await;
    desk.limits(2).await;
    desk.opens(1, DEVICE).await;
    desk.waits(DEVICE, "").await;
    desk.limits(1000).await;
    desk.opens(1, DEVICE).await;
    assert_eq!(inbox(&desk.admin).await.len(), 2);
    for limit in [0, 1001, -1] {
        let refused = json!({"limit": limit});
        let why = desk
            .admin
            .does("PUT", LIMIT, refused, StatusCode::CONFLICT)
            .await;
        let said = "One address opens from 1 to 1000 new tickets by mail within an hour.";
        assert_eq!(why["error"], said);
    }

    let views = [Permission::ViewMail, Permission::ManageSlas];
    let viewer = agent_with(&db, "ines@northgate.test", &views, &CustomerAccess::All).await;
    assert_eq!(viewer.get(LIMIT).await, json!({"limit": 1000}));
    let other = json!({"limit": 5});
    let refused = viewer
        .does("PUT", LIMIT, other, StatusCode::FORBIDDEN)
        .await;
    let why = "Only an Administrator can change how many new tickets one address opens by mail within an hour.";
    assert_eq!(refused["error"], why);
    let sorts = [Permission::SortInbox];
    let sorter = agent_with(&db, "rita@northgate.test", &sorts, &CustomerAccess::All).await;
    let (status, _) = sorter.call("GET", LIMIT, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(viewer.get(LIMIT).await, json!({"limit": 1000}));
}
