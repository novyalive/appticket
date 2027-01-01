//! The syslog server the security record is sent to (docs/domain-rules.md, "Security record"): set up,
//! changed and removed through the API, and what a server then receives.

pub(super) mod receiver;

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use self::receiver::{Authority, Behaviour, GREETING, Message, Receiver, entries_in};
use super::own_password::MARCO;
use super::portal_messages::e_mail;
use super::security_record::{OFFICE, RECORD, all_entries, go_away_while_it_waits, refuse_entries};
use super::statistics::Desk;
use super::statistics_export::{EXPORT as STATISTICS, File};
use super::ticket_history::opened;
use super::ticket_turns::instant;
use super::ticket_work_in_the_record::turn_on;
use super::{Client, Logs, addon, agent_with, role_with, sign_in_from};
use crate::actor::Actor;
use crate::addons::{TICKETS_READ, TICKETS_WRITE};
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::roles::{Grant, Permission};
use crate::security_record::forwarding::{Forwarder, STOPPING};
use crate::security_record::retention::remove_past;
use crate::security_record::syslog_server;
use crate::security_record::{self, Concerned, Recording, SignInMethod, What};
use crate::testing;

const SERVER: &str = "/api/admin/security-record/syslog-server";
const TRY: &str = "/api/admin/security-record/syslog-server/try";
/// What the tests' server is reached at, and has its certificate for unless a test says otherwise.
pub(super) const HERE: &[&str] = &["127.0.0.1", "localhost"];
const PUBLIC_URL: &str = "https://helpdesk.example.com/desk";

/// A core that sends the entries of `api`'s record.
pub(super) fn a_core(api: &Client) -> Forwarder {
    let (db, clock) = (api.state.db.clone(), api.state.clock.clone());
    Forwarder::new(db, clock, Some(PUBLIC_URL))
}

/// What sets `receiver` up, its certificate checked against `authority`.
pub(super) fn server(receiver: &Receiver, authority: &Authority) -> Value {
    json!({"host": "127.0.0.1", "port": receiver.port, "certificate_authority": authority.pem()})
}

/// What sets `receiver` up without encryption, by an Administrator who knows what that means.
fn unencrypted(receiver: &Receiver) -> Value {
    json!({"host": "127.0.0.1", "port": receiver.port, "encrypted": false,
           "unencrypted_acknowledged": true})
}

/// Why the server that `body` sets up does not take a test message; null when it does.
async fn tried(api: &Client, body: Value) -> Value {
    let (status, answer) = api.call("POST", TRY, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer.as_object().unwrap().len(),
        1,
        "nothing else: {answer}"
    );
    answer["reason"].clone()
}

/// What Administration says of the entries that do not arrive.
async fn not_arriving(api: &Client) -> Value {
    api.get(SERVER).await["not_arriving"].clone()
}

/// Whether `entry` says that the server before did not confirm that it received it.
fn unconfirmed(entry: &Value) -> bool {
    match &entry["before"]["confirmed_this_entry"] {
        Value::Null => false,
        Value::Bool(false) => true,
        other => panic!("{other}"),
    }
}

/// `body` with the lowest severity sent.
fn from(severity: &str, mut body: Value) -> Value {
    body["lowest_severity"] = json!(severity);
    body
}

/// `body` with the categories sent.
pub(super) fn only(categories: &[&str], mut body: Value) -> Value {
    body["categories"] = json!(categories);
    body
}

pub(super) async fn set(api: &Client, body: Value) {
    let answer = api.call("PUT", SERVER, Some(body)).await;
    assert_eq!(answer.0, StatusCode::NO_CONTENT, "{}", answer.1);
}

async fn remove(api: &Client) {
    let answer = api.call("DELETE", SERVER, None).await;
    assert_eq!(answer.0, StatusCode::NO_CONTENT, "{}", answer.1);
}

/// An Administrator, and a server that takes what it is sent, set up by them.
pub(super) async fn set_up(db: &PgPool) -> (Client, Authority, Receiver) {
    let api = Client::new(db).await;
    let authority = Authority::new();
    let receiver = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    set(&api, server(&receiver, &authority)).await;
    (api, authority, receiver)
}

/// Someone fails to sign in: a warning.
async fn fail_to_sign_in(api: &Client) {
    let answer = sign_in_from(&api.state, OFFICE, &[], MARCO, "guess").await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

/// The inbox time limit becomes of so many hours: an entry of configuration.
async fn change_a_setting(api: &Client, hours: i32) {
    let limit = json!({"limit": {"amount": hours, "unit": "hours"}});
    let answer = api.call("PUT", "/api/inbox-time-limit", Some(limit)).await;
    assert_eq!(answer.0, StatusCode::NO_CONTENT, "{}", answer.1);
}

/// An Administrator signs in: informational.
async fn sign_in(api: &Client) {
    let answer = sign_in_from(&api.state, OFFICE, &[], MARCO, "pw").await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT);
}

/// The record as `api` reads it, the oldest first, without the names that what it tells of has now, which
/// no message has.
async fn record(api: &Client) -> Vec<Value> {
    let mut entries = all_entries(api).await;
    for entry in &mut entries {
        let entry = entry.as_object_mut().unwrap();
        entry.retain(|name, _| name != "customers" && name != "mentioned");
    }
    entries
}

fn kinds(entries: &[Value]) -> Vec<&str> {
    entries
        .iter()
        .map(|entry| entry["kind"].as_str().unwrap())
        .collect()
}

/// Every entry made after the server was set up reaches it, the set-up first, in the order of the
/// record, once, and says what the record says; those from before do not.
#[sqlx::test]
async fn each_entry_reaches_the_server_in_order_and_says_what_the_record_says(db: PgPool) {
    let api = Client::new(&db).await;
    fail_to_sign_in(&api).await;
    let before = record(&api).await.len();
    let authority = Authority::new();
    let receiver = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    set(&api, server(&receiver, &authority)).await;

    let mut core = a_core(&api);
    core.send_waiting().await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    let reply = [Permission::Reply];
    let ada = agent_with(&db, "ada@northgate.test", &reply, &CustomerAccess::All).await;
    let agent = |what: &str| format!("/api/admin/agents/{}{what}", ada.agent);
    let list = json!({"kind": "list", "customer_ids": [brightfield]});
    let answer = api
        .call("PUT", &agent("/customer-access"), Some(list))
        .await;
    assert!(answer.0.is_success(), "{}", answer.1);
    assert!(
        api.call("POST", &agent("/deactivate"), None)
            .await
            .0
            .is_success()
    );
    let mut failures = 0;
    while sign_in_from(&api.state, OFFICE, &[], MARCO, "guess")
        .await
        .status
        == StatusCode::UNAUTHORIZED
    {
        failures += 1;
    }
    core.send_waiting().await;
    core.send_waiting().await;

    let messages = receiver.take();
    let received = entries_in(&messages);
    assert_eq!(received, record(&api).await[before..]);
    let told = kinds(&received);
    assert_eq!(told[0], "syslog_server.set_up");
    assert_eq!(told[2], "agent.customer_access_changed");
    assert_eq!(told.last(), Some(&"agent.sign_in_refused"));

    let Message {
        facility,
        severity,
        hostname,
        app_name,
        procid,
        msgid,
        sd_id,
        text,
        ..
    } = messages.last().unwrap().clone();
    // The second "security/authorization messages" of RFC 5424, and its Error.
    assert_eq!((facility, severity), (10, 3));
    assert_eq!(hostname, "helpdesk.example.com");
    assert_eq!(
        [app_name, procid, msgid],
        ["hd-core", "-", "security_record"]
    );
    assert_eq!(sd_id, "hd-security-record@32473");
    assert_eq!(text, "security record: agent.sign_in_refused");
    let severities: Vec<u8> = messages.iter().map(|message| message.severity).collect();
    // The role made for Ada is there too.
    assert_eq!(severities[..4], [5, 5, 4, 5]);
    assert_eq!(severities[4..], [vec![4; failures], vec![3]].concat());
}

/// Of two transactions that cross, the one with the earlier entry ends last: its entry is sent all the
/// same, though a later one was sent before it could be seen.
#[sqlx::test]
async fn an_entry_committed_after_a_later_one_is_still_sent(db: PgPool) {
    let (api, _, receiver) = set_up(&db).await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    receiver.take();

    let by = &Actor::nobody(OFFICE.parse::<std::net::IpAddr>().unwrap());
    let clock = &api.state.clock;
    let what = What::SignInFailed(SignInMethod::Password);
    let mut slow = db.begin().await.unwrap();
    security_record::write(
        &mut *slow,
        Recording { by, clock },
        what,
        &Concerned::Unknown,
    )
    .await
    .unwrap()
    .log();
    clock.advance(Duration::from_secs(1));
    fail_to_sign_in(&api).await;
    core.send_waiting().await;
    let first = entries_in(&receiver.take());
    slow.commit().await.unwrap();
    core.send_waiting().await;
    let second = entries_in(&receiver.take());

    let record = record(&api).await;
    let (earlier, later) = (record.len() - 2, record.len() - 1);
    assert!(instant(&record[earlier]["at"]) < instant(&record[later]["at"]));
    assert_eq!(first, record[later..]);
    assert_eq!(second, record[earlier..later]);
}

/// Entries that wait together go by their time, whatever order they were committed in: also the first of
/// them, which goes alone after a failure.
#[sqlx::test]
async fn entries_that_wait_go_by_their_time_and_not_as_they_were_committed(db: PgPool) {
    let (api, _, mut receiver) = set_up(&db).await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    receiver.stop().await;
    let by = &Actor::nobody(OFFICE.parse::<std::net::IpAddr>().unwrap());
    // As when one core's transaction ends after another's that began later.
    for seconds in [30, 10, 20] {
        let clock = &Clock::shifted();
        clock.advance(Duration::from_secs(seconds));
        let what = What::SignInFailed(SignInMethod::Password);
        let recording = Recording { by, clock };
        let written = security_record::write(&db, recording, what, &Concerned::Unknown);
        written.await.unwrap().log();
    }
    core.send_waiting().await;
    receiver.come_back(Behaviour::Takes).await;
    api.state.clock.advance(Duration::from_secs(300));
    core.send_waiting().await;
    let record = record(&api).await;
    assert_eq!(record.len(), 4);
    assert!(record.is_sorted_by_key(|entry| instant(&entry["at"])));
    assert_eq!(entries_in(&receiver.take()), record);
}

/// A server that closes the connection of its own accord, or refuses it once the handshake is done here,
/// has read nothing: the entries wait, and arrive once it takes them.
#[sqlx::test]
async fn a_server_that_closes_before_it_is_asked_to_has_nothing(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let (api, _, mut receiver) = set_up(&db).await;
    fail_to_sign_in(&api).await;
    let mut core = a_core(&api);
    for (behaviour, why) in [
        (Behaviour::ClosesAtOnce, "closed the connection"),
        (Behaviour::HangsUpAtOnce, "closed the connection"),
        (Behaviour::WantsACertificate, "CertificateRequired"),
    ] {
        // More than once, as what is known when the entries are written is a matter of moments.
        for _ in 0..3 {
            receiver.come_back(behaviour).await;
            api.state.clock.advance(Duration::from_secs(300));
            let connections = receiver.connections();
            core.send_waiting().await;
            assert_eq!(receiver.connections(), connections + 1, "{behaviour:?}");
        }
        let log = logs.text();
        let last = log.lines().rfind(|line| line.contains("WARN")).unwrap();
        assert!(last.contains(why), "{behaviour:?}: {last}");
    }
    assert_eq!(receiver.take(), []);
    receiver.come_back(Behaviour::Takes).await;
    api.state.clock.advance(Duration::from_secs(300));
    core.send_waiting().await;
    assert_eq!(entries_in(&receiver.take()), record(&api).await);
}

/// A server that goes on talking in the place of closing is given up on, whatever the clock says.
#[sqlx::test]
async fn a_server_that_goes_on_talking_is_given_up_on(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let (api, _, mut receiver) = set_up(&db).await;
    receiver.come_back(Behaviour::TalksOnAndOn).await;
    let mut core = a_core(&api);
    tokio::time::timeout(Duration::from_secs(20), core.send_waiting())
        .await
        .expect("it does not listen for ever");
    assert!(logs.text().contains("goes on talking"), "{}", logs.text());
    let record = record(&api).await;
    assert_eq!(entries_in(&receiver.take()), record);
    receiver.come_back(Behaviour::Takes).await;
    api.state.clock.advance(Duration::from_secs(300));
    core.send_waiting().await;
    assert_eq!(entries_in(&receiver.take()), record, "it did not count");
}

/// Entries wait while the server is down and all arrive, in order, once it is back: also those of before
/// a restart of the core, and more than one connection carries.
#[sqlx::test]
async fn entries_wait_while_the_server_is_down_and_all_arrive_once_it_is_back(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let (api, _, mut receiver) = set_up(&db).await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    receiver.stop().await;
    let already = record(&api).await.len();

    fail_to_sign_in(&api).await;
    core.send_waiting().await;
    let by = &Actor::nobody(OFFICE.parse::<std::net::IpAddr>().unwrap());
    let mut tx = db.begin().await.unwrap();
    for _ in 0..130 {
        api.state.clock.advance(Duration::from_secs(1));
        let what = What::SignInFailed(SignInMethod::Password);
        let recording = Recording {
            by,
            clock: &api.state.clock,
        };
        let written = security_record::write(&mut *tx, recording, what, &Concerned::Unknown);
        written.await.unwrap().log();
    }
    tx.commit().await.unwrap();
    core.send_waiting().await;
    drop(core);

    let mut core = a_core(&api);
    core.send_waiting().await;
    receiver.come_back(Behaviour::Takes).await;
    api.state.clock.advance(Duration::from_secs(300));
    core.send_waiting().await;
    let received = entries_in(&receiver.take());
    let first = received[0].clone();
    assert_eq!(first["kind"], "syslog_server.set_up");
    let mut pages = api.get("/api/admin/security-record").await;
    let mut written = pages["entries"].as_array().unwrap().clone();
    while let Some(next) = pages["next"].as_str().map(str::to_owned) {
        let next = format!("/api/admin/security-record?before={next}");
        pages = api.get(&next).await;
        written.extend(pages["entries"].as_array().unwrap().clone());
    }
    written.reverse();
    let ids = |entries: &[Value]| -> Vec<Value> {
        entries.iter().map(|entry| entry["id"].clone()).collect()
    };
    // With when the server began to fail and when it no longer did.
    assert_eq!(written.len(), 134);
    assert_eq!(already, 1);
    assert_eq!(ids(&received), ids(&written));
    assert!(logs.text().contains("again"), "{}", logs.text());
}

/// What was written to a connection that broke, or that the server never closed, may have arrived or
/// not: it is sent again, so that none is missing, and has the same identifier. After a failure one
/// entry goes before the others. A server that closes without saying so in TLS has it all.
#[sqlx::test]
async fn what_a_broken_connection_carried_is_sent_again(db: PgPool) {
    let (api, _, mut receiver) = set_up(&db).await;
    for _ in 0..3 {
        fail_to_sign_in(&api).await;
    }
    let record = record(&api).await;
    let mut core = a_core(&api);
    for (behaviour, entries) in [
        (Behaviour::BreaksAfter(2), 2),
        (Behaviour::BreaksAfter(1), 1),
        (Behaviour::NeverCloses, 1),
    ] {
        receiver.come_back(behaviour).await;
        api.state.clock.advance(Duration::from_secs(300));
        let connections = receiver.connections();
        tokio::join!(core.send_waiting(), async {
            receiver.connected(connections + 1).await;
            if behaviour == Behaviour::NeverCloses {
                // Read, and not answered.
                while receiver.messages() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                api.state.clock.advance(Duration::from_secs(11));
            }
        });
        let received = entries_in(&receiver.take());
        assert_eq!(received, record[..entries], "{behaviour:?}");
    }
    receiver.come_back(Behaviour::TakesAndHangsUp).await;
    api.state.clock.advance(Duration::from_secs(300));
    core.send_waiting().await;
    let received = entries_in(&receiver.take());
    assert_eq!(received[..record.len()], record);
    assert_eq!(received, self::record(&api).await);
}

/// The server's certificate is checked: against the authority given, no other one, or against the public
/// ones, and for the name the server was given by.
#[sqlx::test]
async fn only_a_certificate_of_the_authority_given_and_for_the_server_is_taken(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let (ours, another) = (Authority::new(), Authority::new());
    let of_ours = Receiver::start(&ours, HERE, Behaviour::Takes).await;
    let of_another = Receiver::start(&another, HERE, Behaviour::Takes).await;
    let elsewhere = Receiver::start(&ours, &["logs.example.com"], Behaviour::Takes).await;
    let mut core = a_core(&api);
    let mut public = server(&of_ours, &ours);
    public["certificate_authority"] = Value::Null;
    for (server, receiver, why) in [
        (public, &of_ours, "UnknownIssuer"),
        (server(&of_another, &ours), &of_another, "UnknownIssuer"),
        (server(&elsewhere, &ours), &elsewhere, "not valid for name"),
    ] {
        set(&api, server).await;
        core.send_waiting().await;
        assert_eq!(receiver.connections(), 1);
        assert_eq!(receiver.take(), []);
        let log = logs.text();
        let last = log.lines().rfind(|line| line.contains("WARN")).unwrap();
        assert!(last.contains(why), "{last}");
    }

    let both = format!("{}\n{}", another.pem(), ours.pem());
    let mut by_name = server(&of_ours, &ours);
    by_name["host"] = json!("LocalHost");
    by_name["certificate_authority"] = json!(both);
    set(&api, by_name).await;
    core.send_waiting().await;
    assert_eq!(entries_in(&of_ours.take()), record(&api).await);
}

/// An entry under the lowest severity chosen is not sent and does not wait: a lower one chosen later is
/// for the entries made from then on. It stays in the record.
#[sqlx::test]
async fn entries_under_the_lowest_severity_are_neither_sent_nor_kept_waiting(db: PgPool) {
    let api = Client::new(&db).await;
    let authority = Authority::new();
    let receiver = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    let server = server(&receiver, &authority);
    set(&api, from("warning", server.clone())).await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    assert_eq!(receiver.connections(), 0, "its own entry is a notice");

    sign_in(&api).await;
    fail_to_sign_in(&api).await;
    set(&api, from("informational", server.clone())).await;
    sign_in(&api).await;
    set(&api, from("critical", server.clone())).await;
    fail_to_sign_in(&api).await;
    let first = entries_in(&receiver.take());
    core.send_waiting().await;
    let received = entries_in(&receiver.take());
    let record = record(&api).await;
    assert_eq!(
        kinds(&record),
        [
            "syslog_server.set_up",
            "agent.signed_in",
            "agent.sign_in_failed",
            "syslog_server.changed",
            "agent.signed_in",
            "syslog_server.changed",
            "agent.sign_in_failed",
        ]
    );
    assert_eq!(first, record[5..6], "that of being sent less");
    assert_eq!(received, record[2..5]);
    assert_eq!(record[3]["before"], json!({"lowest_severity": "warning"}));
    assert_eq!(
        record[3]["after"],
        json!({"lowest_severity": "informational"})
    );
}

/// A change of the lowest severity that has the server sent less is told to it before it holds, whatever
/// severities it was sent and is, so that it does not go quiet without a word; and once. One that has it
/// sent more goes with the other entries, when the new one lets it.
#[sqlx::test]
async fn a_server_is_told_first_that_it_will_be_sent_less(db: PgPool) {
    let api = Client::new(&db).await;
    let authority = Authority::new();
    let receiver = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    let server = server(&receiver, &authority);
    set(&api, from("error", server.clone())).await;
    let mut core = a_core(&api);
    for (lowest, first, later) in [
        ("critical", 1, 0),
        ("warning", 0, 1),
        ("error", 1, 0),
        ("informational", 0, 1),
        ("warning", 1, 0),
        ("critical", 1, 0),
        ("error", 0, 0),
    ] {
        set(&api, from(lowest, server.clone())).await;
        let told_first = receiver.messages();
        core.send_waiting().await;
        let received = entries_in(&receiver.take());
        assert_eq!(
            (told_first, received.len() - told_first),
            (first, later),
            "to {lowest}"
        );
        for entry in &received {
            assert_eq!(entry["after"], json!({"lowest_severity": lowest}));
            assert!(!unconfirmed(entry));
        }
        fail_to_sign_in(&api).await;
        core.send_waiting().await;
        let sent = matches!(lowest, "warning" | "informational");
        assert_eq!(receiver.take().len(), usize::from(sent), "from {lowest}");
    }
}

/// An entry of a category that is not chosen is not sent and does not wait, as one under the lowest severity:
/// the category chosen later is for the entries made from then on. Without a choice all are sent but those of
/// tickets, and the choice is in the entry of the change.
#[sqlx::test]
async fn entries_of_a_category_that_is_not_chosen_are_neither_sent_nor_kept_waiting(db: PgPool) {
    let api = Client::new(&db).await;
    let authority = Authority::new();
    let receiver = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    let server = server(&receiver, &authority);
    set(&api, only(&["security"], server.clone())).await;
    change_a_setting(&api, 1).await;
    // The same ones, in another order and one twice, are no change.
    let all = ["operation", "security", "configuration", "security"];
    set(&api, only(&all, server.clone())).await;
    set(&api, server.clone()).await;
    change_a_setting(&api, 2).await;
    fail_to_sign_in(&api).await;
    a_core(&api).send_waiting().await;
    let received = entries_in(&receiver.take());
    let record = record(&api).await;
    let [set_up, unsent, changed, setting, failed] = &record[..] else {
        panic!("{record:?}");
    };
    assert_eq!(set_up["after"]["categories"], json!(["security"]));
    assert_eq!(unsent["kind"], "inbox_time_limit.changed");
    assert_eq!(changed["before"], json!({"categories": ["security"]}));
    let usual = json!({"categories": ["security", "configuration", "operation"]});
    assert_eq!(changed["after"], usual);
    assert_eq!(setting["category"], "configuration");
    assert_eq!(
        received,
        [set_up, changed, setting, failed].map(Clone::clone)
    );
}

/// The work on tickets reaches the server only while it is recorded and the server's settings say so; what
/// the server gets has nothing of what the ticket says or of whose it is, and nor has the record.
#[sqlx::test]
async fn the_work_on_tickets_is_sent_once_chosen_and_says_nothing_of_whom_it_is_for(db: PgPool) {
    let admin = Client::new(&db).await;
    let authority = Authority::new();
    let receiver = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    let recognisable = [
        "Zanzibar",
        "Quetzal",
        "zq-address",
        "Xylophone",
        "Yttrium",
        "Wolfram",
        "Vermilion",
    ];
    let [title, person, address, message, note, solution, posted] = recognisable;
    let address = format!("{address}@brightfield.test");
    testing::requester(&db, brightfield, &address).await;
    let all = ["security", "configuration", "tickets", "operation"];
    set(&admin, only(&all, server(&receiver, &authority))).await;
    let mut core = a_core(&admin);

    // On a ticket opened with a note, one opened by the requester's e-mail and one of the portal.
    let work = async || {
        let new = json!({"customer_id": brightfield, "title": title, "requester_email": address,
                         "note": note});
        let by_hand = opened(&admin, "/api/tickets", new).await;
        let mailed = e_mail(&db, &address, person, title, None).await;
        let requester = Client::requester(&db, &address).await;
        let uri = format!("/api/portal/tickets/{mailed}/messages");
        for number in [by_hand, mailed] {
            let priority = json!({"priority": "high"});
            let uri = format!("/api/tickets/{number}/priority");
            admin
                .does("PUT", &uri, priority, StatusCode::NO_CONTENT)
                .await;
            admin.solves(number, solution).await;
        }
        let body = json!({"body": posted});
        requester
            .does("POST", &uri, body, StatusCode::CREATED)
            .await;
        let body = json!({"body": message});
        let uri = format!("/api/tickets/{mailed}/notes");
        admin.does("POST", &uri, body, StatusCode::CREATED).await;
    };
    let of_tickets = |entries: &[Value]| -> Vec<Value> {
        let tickets = entries
            .iter()
            .filter(|entry| entry["category"] == "tickets");
        tickets.cloned().collect()
    };

    // Off, nothing is in the record, waits or is sent.
    core.send_waiting().await;
    receiver.take();
    work().await;
    let waiting = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM security_record_to_send")
            .fetch_one(&db)
            .await
            .unwrap()
    };
    assert_eq!(waiting().await, 0);
    core.send_waiting().await;
    assert_eq!(receiver.messages(), 0);
    assert_eq!(of_tickets(&record(&admin).await), Vec::<Value>::new());

    // On, everything is, as the record has it.
    turn_on(&admin).await;
    work().await;
    core.send_waiting().await;
    let messages = receiver.take();
    let sent = of_tickets(&entries_in(&messages));
    let mut told = of_tickets(&record(&admin).await);
    assert_eq!(told.len(), 11, "{told:?}");
    let in_order = |entries: &mut Vec<Value>| entries.sort_by_key(|entry| entry["id"].to_string());
    let mut sorted = sent.clone();
    in_order(&mut sorted);
    in_order(&mut told);
    assert_eq!(sorted, told);
    let file = "/api/admin/security-record/export";
    let (_, _, file) = admin.download(file).await;
    let everything = [
        format!("{:?}", all_entries(&admin).await),
        format!("{sent:?}"),
        String::from_utf8(file).unwrap(),
    ];
    for text in everything {
        assert!(text.contains("ticket.reply_sent"), "{text}");
        for word in recognisable {
            assert!(!text.contains(word), "{word}: {text}");
        }
    }

    // On, but not among the categories that the server is sent, as when nothing is said of them.
    set(&admin, server(&receiver, &authority)).await;
    core.send_waiting().await;
    receiver.take();
    work().await;
    assert_eq!(waiting().await, 0);
    core.send_waiting().await;
    assert_eq!(receiver.messages(), 0);
    assert_eq!(of_tickets(&record(&admin).await).len(), 22);
}

/// A server that will be sent no more of a category is told first, and what waits of that category is not
/// sent and is not counted among what waits; what waits of the others still goes.
#[sqlx::test]
async fn what_waits_of_a_category_that_is_left_out_is_not_sent(db: PgPool) {
    let (api, authority, mut receiver) = set_up(&db).await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    receiver.take();
    receiver.stop().await;
    change_a_setting(&api, 1).await;
    fail_to_sign_in(&api).await;
    for _ in 0..3 {
        core.send_waiting().await;
        api.state.clock.advance(Duration::from_secs(300));
    }
    // The third is that the server fails.
    assert_eq!(not_arriving(&api).await["waiting"], 3);

    // Its change is not confirmed, and waits for it with the failed sign-in.
    set(&api, only(&["security"], server(&receiver, &authority))).await;
    assert_eq!(not_arriving(&api).await["waiting"], 2);
    receiver.come_back(Behaviour::Takes).await;
    api.state.clock.advance(Duration::from_secs(300));
    core.send_waiting().await;
    core.send_waiting().await;
    let entries = record(&api).await;
    assert_eq!(
        kinds(&entries[1..]),
        [
            "inbox_time_limit.changed",
            "agent.sign_in_failed",
            "syslog_server.fault_began",
            "syslog_server.changed",
            "syslog_server.fault_ended"
        ]
    );
    assert!(unconfirmed(&entries[4]));
    let left_out = &entries[4]["after"]["waiting_left_out"];
    assert_eq!(*left_out, json!({"configuration": 1, "operation": 1}));
    assert_eq!(
        entries_in(&receiver.take()),
        [entries[2].clone(), entries[4].clone()]
    );

    // One that is there is told at once, also that it is sent nothing more of the record itself.
    set(&api, only(&["operation"], server(&receiver, &authority))).await;
    let told = record(&api).await.pop().unwrap();
    assert!(!unconfirmed(&told));
    assert_eq!(told["after"], json!({"categories": ["operation"]}));
    assert_eq!(entries_in(&receiver.take()), [told]);
    fail_to_sign_in(&api).await;
    change_a_setting(&api, 2).await;
    core.send_waiting().await;
    assert_eq!(receiver.messages(), 0);
}

/// A server that stays is told how many entries of a category left out wait at that moment. Should another be
/// written while it is told, it is sent the entry again, the same one with the count of the record, and once.
#[sqlx::test]
async fn a_server_told_of_fewer_entries_left_out_than_there_were_is_sent_the_count(db: PgPool) {
    let (api, authority, mut receiver) = set_up(&db).await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    receiver.take();
    change_a_setting(&api, 1).await;
    receiver.come_back(Behaviour::TakesWhenLet).await;
    let less = set(&api, only(&["security"], server(&receiver, &authority)));
    tokio::join!(less, async {
        while receiver.messages() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        change_a_setting(&api, 2).await;
        receiver.let_close();
    });
    let entries = record(&api).await;
    let changed = entries
        .iter()
        .find(|entry| entry["kind"] == "syslog_server.changed")
        .unwrap();
    assert!(!unconfirmed(changed));
    assert_eq!(
        changed["after"]["waiting_left_out"],
        json!({"configuration": 2})
    );
    let mut told = changed.clone();
    told["after"]["waiting_left_out"] = json!({"configuration": 1});
    assert_eq!(entries_in(&receiver.take()), [told]);

    receiver.come_back(Behaviour::Takes).await;
    core.send_waiting().await;
    core.send_waiting().await;
    assert_eq!(entries_in(&receiver.take()), std::slice::from_ref(changed));
    assert_eq!(not_arriving(&api).await, Value::Null);
}

/// When only entries of a category that is left out wait, nothing waits any more, and nothing is said of a
/// server that does not answer.
#[sqlx::test]
async fn a_server_that_nothing_waits_for_is_not_said_to_fail(db: PgPool) {
    let (api, authority, mut receiver) = set_up(&db).await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    receiver.stop().await;
    change_a_setting(&api, 1).await;
    for _ in 0..3 {
        core.send_waiting().await;
        api.state.clock.advance(Duration::from_secs(300));
    }
    assert_eq!(not_arriving(&api).await["waiting"], 2);
    receiver.come_back(Behaviour::Takes).await;
    set(&api, only(&["security"], server(&receiver, &authority))).await;
    assert_eq!(not_arriving(&api).await, Value::Null);
}

/// A server that does not answer is said to fail as long as anything waits for it, since the same moment: also
/// when all that waited is left out and only the entry of that change waits now.
#[sqlx::test]
async fn a_server_left_with_the_entry_of_its_change_still_fails_since_it_did(db: PgPool) {
    let (api, authority, mut receiver) = set_up(&db).await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    receiver.stop().await;
    change_a_setting(&api, 1).await;
    for _ in 0..3 {
        core.send_waiting().await;
        api.state.clock.advance(Duration::from_secs(300));
    }
    let mut before = not_arriving(&api).await;
    assert_eq!(before["waiting"], 2);
    before["waiting"] = json!(1);
    set(&api, only(&["security"], server(&receiver, &authority))).await;
    assert!(unconfirmed(&record(&api).await.pop().unwrap()));
    assert_eq!(not_arriving(&api).await, before);
}

/// An entry written while its category was being left out, by a core that read the choice before, is not
/// sent and waits no more; the entry of a change of the server that it did not confirm goes all the same.
#[sqlx::test]
async fn an_entry_that_crosses_the_change_that_leaves_its_category_out_is_not_sent(db: PgPool) {
    let (api, authority, mut receiver) = set_up(&db).await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    receiver.stop().await;
    set(&api, only(&["operation"], server(&receiver, &authority))).await;
    receiver.come_back(Behaviour::Takes).await;
    fail_to_sign_in(&api).await;
    change_a_setting(&api, 1).await;
    let crossing = "INSERT INTO security_record_to_send (at, entry_id, setup_id)
                    SELECT e.at, e.id, s.setup_id FROM security_record e, syslog_server s
                    ON CONFLICT DO NOTHING";
    sqlx::query(crossing).execute(&db).await.unwrap();
    receiver.take();
    core.send_waiting().await;
    core.send_waiting().await;
    let entries = record(&api).await;
    let changed = &entries[1];
    assert!(unconfirmed(changed));
    assert_eq!(entries_in(&receiver.take()), entries[1..2]);
    let waiting = "SELECT count(*) FROM security_record_to_send";
    let waiting: i64 = sqlx::query_scalar(waiting).fetch_one(&db).await.unwrap();
    assert_eq!(waiting, 0);
    assert_eq!(api.get(SERVER).await["ended_unsent"], 0);
}

/// A server is sent one category at least, of those there are.
#[sqlx::test]
async fn a_server_is_sent_one_category_at_least(db: PgPool) {
    let api = Client::new(&db).await;
    let body = json!({"host": "logs.invalid"});
    let none = api.call("PUT", SERVER, Some(only(&[], body.clone()))).await;
    let why = "Choose at least one category of entries to send, or remove the syslog server.";
    assert_eq!(none, (StatusCode::CONFLICT, json!({"error": why})));
    let unknown = api
        .call("PUT", SERVER, Some(only(&["settings"], body)))
        .await;
    assert_eq!(unknown.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(api.get(SERVER).await["syslog_server"], Value::Null);
}

/// While the core waits for a server that says nothing, agents sign in and changes are made, that of the
/// server included, without waiting for it; and the core gives up on it after a while.
#[sqlx::test]
async fn a_server_that_says_nothing_delays_neither_sign_ins_nor_changes(db: PgPool) {
    let (api, authority, mut receiver) = set_up(&db).await;
    receiver.come_back(Behaviour::Silent).await;
    let better = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    let mut core = a_core(&api);
    let mut other_core = a_core(&api);
    let sending = tokio::spawn(async move {
        core.send_waiting().await;
        core
    });
    receiver.connected(1).await;

    sign_in(&api).await;
    fail_to_sign_in(&api).await;
    let retention = "/api/admin/security-record/retention";
    let longer = api.call("PUT", retention, Some(json!({"months": 24})));
    assert_eq!(longer.await.0, StatusCode::NO_CONTENT);
    remove_past(&db, &api.state.clock).await;
    set(&api, server(&better, &authority)).await;
    assert!(!sending.is_finished());
    other_core.send_waiting().await;
    assert_eq!(better.connections(), 0, "one core sends at a time");

    api.state.clock.advance(Duration::from_secs(11));
    let mut core = sending.await.unwrap();
    // Those that waited for the server before go to the new one, at once.
    core.send_waiting().await;
    assert_eq!(entries_in(&better.take()), record(&api).await);
    assert_eq!(receiver.take(), []);
}

/// A core that ends without giving its turn back holds the others up for three minutes.
#[sqlx::test]
async fn another_core_goes_on_for_one_that_ended_at_it(db: PgPool) {
    let (api, _, mut receiver) = set_up(&db).await;
    receiver.come_back(Behaviour::Silent).await;
    let mut ending = a_core(&api);
    tokio::select! {
        () = ending.send_waiting() => panic!("it waits for the server"),
        () = receiver.connected(1) => {}
    }
    receiver.come_back(Behaviour::Takes).await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    assert_eq!(receiver.take(), []);
    api.state.clock.advance(Duration::from_secs(181));
    core.send_waiting().await;
    assert_eq!(entries_in(&receiver.take()), record(&api).await);
}

/// The clocks of two cores are never quite the same: neither takes the other's turn for that.
#[sqlx::test]
async fn a_core_whose_clock_differs_a_little_has_the_same_turns(db: PgPool) {
    let (api, _, mut receiver) = set_up(&db).await;
    receiver.come_back(Behaviour::Silent).await;
    let [ahead, behind] = [Clock::test(), Clock::test()];
    ahead.advance(Duration::from_secs(50));
    for (one, other, later) in [(&ahead, &behind, 0), (&behind, &ahead, 101)] {
        let core = |clock: &Clock| Forwarder::new(db.clone(), clock.clone(), None);
        let (mut sending, mut other_core) = (core(one), core(other));
        let connections = receiver.connections();
        tokio::select! {
            () = sending.send_waiting() => panic!("it waits for the server"),
            () = receiver.connected(connections + 1) => {}
        }
        // As long after as sending may take.
        other.advance(Duration::from_secs(later));
        tokio::select! {
            () = other_core.send_waiting() => {}
            () = receiver.connected(connections + 2) => panic!("the turn is the first one's"),
        }
        for clock in [&ahead, &behind] {
            clock.advance(Duration::from_secs(1000));
        }
    }
    drop(api);
}

/// The core tries a server that fails less and less often, up to every five minutes, and its log says why
/// once, until it changes.
#[sqlx::test]
async fn a_server_that_fails_is_tried_less_and_less_often(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let receiver = Receiver::start(&Authority::new(), HERE, Behaviour::Takes).await;
    set(&api, server(&receiver, &Authority::new())).await;
    let mut core = a_core(&api);
    for (attempt, wait) in [5, 10, 20, 40, 80, 160, 300, 300].into_iter().enumerate() {
        core.send_waiting().await;
        api.state.clock.advance(Duration::from_secs(wait - 1));
        core.send_waiting().await;
        assert_eq!(receiver.connections(), attempt + 1, "before {wait} seconds");
        api.state.clock.advance(Duration::from_secs(1));
        core.send_waiting().await;
        assert_eq!(receiver.connections(), attempt + 2, "after {wait} seconds");
    }
    let said = logs.text().matches("did not take the entries").count();
    assert_eq!(said, 1, "{}", logs.text());
}

/// A certificate that is out of date is said once, though each attempt finds it so at another time.
#[sqlx::test]
async fn an_expired_certificate_is_said_once_with_when_it_ended(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let authority = Authority::new();
    let ended = instant(&json!("2026-03-01T12:30:00Z"));
    let receiver = Receiver::start_until(ended, &authority, HERE, Behaviour::Takes).await;
    set(&api, server(&receiver, &authority)).await;
    let mut core = a_core(&api);
    for attempt in 1..=2 {
        core.send_waiting().await;
        assert_eq!(receiver.connections(), attempt);
        api.state.clock.advance(Duration::from_secs(300));
        // The library reads the system's clock, in seconds.
        tokio::time::sleep(Duration::from_millis(1100)).await;
    }
    let log = logs.text();
    let said: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("did not take"))
        .collect();
    assert_eq!(said.len(), 1, "{log}");
    assert!(said[0].contains("2026-03-01T12:30:00Z"), "{log}");
}

/// Names with quotes, line breaks, brackets, backslashes, other control characters, frames and headers of
/// their own, or outside ASCII, stay values of their one message.
#[sqlx::test]
async fn no_text_of_an_entry_breaks_a_message_or_adds_one(db: PgPool) {
    let (api, _, receiver) = set_up(&db).await;
    let names = [
        "Quote \" bracket ] backslash \\ and \\\" \\] all",
        "One\r\nTwo\n14 <14>1 - - - - - -",
        "\" forged=\"yes\"] <8>1 - - - - - -",
        "Zoë Ångström 日本語 \u{1F512}",
        "Tab\tbell\u{7} next\u{85} line\u{2028} paragraph\u{2029} delete\u{7f}",
    ];
    for name in names {
        let role = json!({"name": name, "permissions": []});
        let answer = api.call("POST", "/api/admin/roles", Some(role)).await;
        assert!(answer.0.is_success(), "{}", answer.1);
    }
    let role = role_with(&db, "Plain", &[]).await;
    let renamed = json!({"name": format!("{} {}", names[1], names[2]), "permissions": []});
    let uri = format!("/api/admin/roles/{role}");
    let answer = api.call("PUT", &uri, Some(renamed)).await;
    assert!(answer.0.is_success(), "{}", answer.1);
    a_core(&api).send_waiting().await;

    let messages = receiver.take();
    let mut received = entries_in(&messages);
    let mut record = record(&api).await;
    assert_eq!(received.len(), record.len());
    // In a name of its own, a control character is written as JSON writes it.
    let written = [
        (names[1], "One\\r\\nTwo\\n14 <14>1 - - - - - -"),
        (
            names[4],
            "Tab\\tbell\\u0007 next\\u0085 line\\u2028 paragraph\\u2029 delete\\u007f",
        ),
    ];
    for entry in &mut record {
        for (name, as_sent) in written {
            if entry["concerns_name"] == name {
                entry["concerns_name"] = json!(as_sent);
            }
        }
    }
    assert_eq!(received, record);
    // While in the values before and after, in JSON, it is itself.
    let last = received.pop().unwrap();
    assert_eq!(last["kind"], "role.renamed");
    assert_eq!(
        last["after"]["name"],
        json!(format!("{} {}", names[1], names[2]))
    );
}

/// An entry longer than the messages every server should take goes in several, which together have all of
/// it, in order with the others.
#[sqlx::test]
async fn a_long_entry_goes_in_several_messages_that_have_all_of_it(db: PgPool) {
    let (api, _, receiver) = set_up(&db).await;
    let customers: Vec<Uuid> = sqlx::query_scalar(
        "INSERT INTO customers (id, name)
         SELECT gen_random_uuid(), 'Customer ' || n FROM generate_series(1, 2000) n RETURNING id",
    )
    .fetch_all(&db)
    .await
    .unwrap();
    let access = CustomerAccess::Only(customers[..1000].to_vec());
    let agent = agent_with(&db, "lena@northgate.test", &[Permission::Reply], &access).await;
    let other = json!({"kind": "list", "customer_ids": customers[1000..]});
    let uri = format!("/api/admin/agents/{}/customer-access", agent.agent);
    let answer = api.call("PUT", &uri, Some(other)).await;
    assert!(answer.0.is_success(), "{}", answer.1);
    fail_to_sign_in(&api).await;
    a_core(&api).send_waiting().await;

    let messages = receiver.take();
    let longest = messages.iter().map(|message| message.length).max().unwrap();
    assert!((7900..=8000).contains(&longest), "{longest}");
    assert!((11..=14).contains(&messages.len()), "{}", messages.len());
    let texts: Vec<&str> = messages.iter().map(|message| &*message.text).collect();
    // The setting up, the role made for the agent and the failed sign-in are in one message each.
    let second = format!(
        "security record: agent.customer_access_changed (part 2 of {})",
        messages.len() - 3
    );
    assert!(texts.contains(&&*second), "{texts:?}");
    assert_eq!(entries_in(&messages), record(&api).await);
}

/// Once removed nothing is sent, not what waited either; a server set up again gets the entries from
/// then on.
#[sqlx::test]
async fn after_a_removal_nothing_is_sent_until_a_server_is_set_up_again(db: PgPool) {
    let (api, authority, mut receiver) = set_up(&db).await;
    let mut core = a_core(&api);
    receiver.stop().await;
    fail_to_sign_in(&api).await;
    core.send_waiting().await;
    // Written while there is a server, and committed once there is none.
    let by = &Actor::nobody(OFFICE.parse::<std::net::IpAddr>().unwrap());
    let recording = Recording {
        by,
        clock: &api.state.clock,
    };
    let mut slow = db.begin().await.unwrap();
    let what = What::SignInFailed(SignInMethod::Password);
    let written = security_record::write(&mut *slow, recording, what, &Concerned::Unknown);
    written.await.unwrap().log();
    remove(&api).await;
    slow.commit().await.unwrap();
    let nothing = json!({"syslog_server": null, "not_arriving": null, "ended_unsent": 0});
    assert_eq!(api.get(SERVER).await, nothing);

    receiver.come_back(Behaviour::Takes).await;
    api.state.clock.advance(Duration::from_secs(300));
    fail_to_sign_in(&api).await;
    core.send_waiting().await;
    assert_eq!(receiver.connections(), 0);
    let before = record(&api).await.len();
    set(&api, server(&receiver, &authority)).await;
    fail_to_sign_in(&api).await;
    core.send_waiting().await;
    let received = entries_in(&receiver.take());
    assert_eq!(
        kinds(&received),
        ["syslog_server.set_up", "agent.sign_in_failed"]
    );
    assert_eq!(received, record(&api).await[before..]);
}

/// An entry whose retention time ends before its turn came is no longer there to be sent, and holds
/// nothing up.
#[sqlx::test]
async fn an_entry_removed_before_it_was_sent_holds_nothing_up(db: PgPool) {
    let (mut api, _, receiver) = set_up(&db).await;
    let of_today = std::mem::replace(&mut api.state.clock, Clock::test());
    api.state
        .clock
        .set_back(Duration::from_secs(3 * 366 * 24 * 60 * 60));
    fail_to_sign_in(&api).await;
    api.state.clock = of_today;
    fail_to_sign_in(&api).await;
    remove_past(&db, &api.state.clock).await;
    a_core(&api).send_waiting().await;
    let received = entries_in(&receiver.take());
    assert_eq!(
        kinds(&received),
        [
            "syslog_server.set_up",
            "agent.sign_in_failed",
            "security_record.entries_removed"
        ]
    );
    assert_eq!(received, record(&api).await);
}

/// After a long outage, what waits and is no longer in the record is cleared in one go, before the server
/// is tried again; so is what a setting up that is over left.
#[sqlx::test]
async fn what_can_no_longer_be_sent_is_cleared_without_the_server(db: PgPool) {
    let (api, authority, mut receiver) = set_up(&db).await;
    receiver.stop().await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    let there_are = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM security_record_to_send")
            .fetch_one(&db)
            .await
            .unwrap()
    };
    assert_eq!(there_are().await, 1);
    // Older than the entry that waits, and newer: entries gone, then a setting up that is over.
    for (from, days, setup) in [
        ("(SELECT setup_id FROM syslog_server)", -1, 250),
        ("(SELECT setup_id FROM syslog_server)", 1, 50),
        ("gen_random_uuid()", -2, 150),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO security_record_to_send (at, entry_id, setup_id)
             SELECT $1 + n * interval '1 second', gen_random_uuid(), {from}
             FROM generate_series(1, $2) n"
        )))
        .bind(api.state.clock.now() + time::Duration::days(days))
        .bind(setup)
        .execute(&db)
        .await
        .unwrap();
    }
    receiver.come_back(Behaviour::Silent).await;
    api.state.clock.advance(Duration::from_secs(300));
    tokio::select! {
        () = core.send_waiting() => panic!("it waits for the server"),
        () = receiver.connected(1) => {}
    }
    assert_eq!(there_are().await, 1, "all that can still be sent");

    // One written while there was a server and committed once it was removed: it stays until another is
    // set up, whose entries it is not among.
    receiver.come_back(Behaviour::Takes).await;
    let left = Uuid::new_v4();
    remove(&api).await;
    sqlx::query("INSERT INTO security_record_to_send VALUES ($1, $2, $2)")
        .bind(api.state.clock.now())
        .bind(left)
        .execute(&db)
        .await
        .unwrap();
    // The entry of the removal.
    receiver.take();
    set(&api, server(&receiver, &authority)).await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    api.state.clock.advance(Duration::from_secs(200));
    core.send_waiting().await;
    assert_eq!(there_are().await, 0);
    assert_eq!(
        kinds(&entries_in(&receiver.take())),
        ["syslog_server.set_up"]
    );
}

/// Setting up, changing and removing the server each have their entry, with what it was before and after,
/// and a certificate by its fingerprint; what changes nothing has none.
#[sqlx::test]
async fn setting_up_changing_and_removing_the_server_are_recorded(db: PgPool) {
    let api = Client::new(&db).await;
    let authority = Authority::new();
    let pem = authority.pem();
    let given = json!({"host": " Logs.Invalid ", "certificate_authority": format!("CA\n{pem}\n")});
    remove(&api).await;
    set(&api, given.clone()).await;
    let shown = api.get(SERVER).await["syslog_server"].clone();
    let fingerprint = shown["authority_fingerprints"][0].as_str().unwrap();
    assert_eq!(fingerprint.len(), "sha-256:".len() + 32 * 3 - 1);
    let whole = json!({
        "host": "logs.invalid",
        "port": 6514,
        "encrypted": true,
        "authority_fingerprints": [fingerprint],
        "lowest_severity": "informational",
        "categories": ["security", "configuration", "operation"],
    });
    let mut with_certificate = whole.clone();
    with_certificate["certificate_authority"] = json!(pem.replace("\r\n", "\n"));
    assert_eq!(shown, with_certificate);
    set(&api, given).await;
    let closed = a_closed_port().await;
    let public = json!({"host": "127.0.0.1", "port": closed, "lowest_severity": "error"});
    set(&api, public.clone()).await;
    set(&api, public).await;
    remove(&api).await;
    remove(&api).await;

    let entries = all_entries(&api).await;
    assert_eq!(
        kinds(&entries),
        [
            "syslog_server.set_up",
            "syslog_server.changed",
            "syslog_server.removed"
        ]
    );
    let now = json!({
        "host": "127.0.0.1",
        "port": closed,
        "encrypted": true,
        "authority_fingerprints": [],
        "lowest_severity": "error",
        "categories": ["security", "configuration", "operation"],
    });
    // Neither server was there to be told.
    let missing = |mut server: Value| {
        server["confirmed_this_entry"] = json!(false);
        server
    };
    let mut other = whole.clone();
    other.as_object_mut().unwrap().remove("encrypted");
    let mut another = now.clone();
    another.as_object_mut().unwrap().remove("encrypted");
    for same in [&mut other, &mut another] {
        same.as_object_mut().unwrap().remove("categories");
    }
    for (entry, (severity, before, after)) in entries.iter().zip([
        ("notice", Value::Null, whole),
        ("warning", missing(other), another),
        ("critical", missing(now), Value::Null),
    ]) {
        assert_eq!(
            *entry,
            json!({
                "id": entry["id"],
                "kind": entry["kind"],
                "category": "security",
                "severity": severity,
                "at": entry["at"],
                "by_whom": "agent",
                "by_agent_id": api.agent,
                "by_name": "marco",
                "address": "192.0.2.1",
                "concerns": "syslog_server",
                "concerns_id": null,
                "concerns_name": null,
                "sign_in_method": null,
                "refused_for": null,
                "known_browser": null,
                "before": before,
                "after": after,
                "customers": [],
                "mentioned": [],
            })
        );
    }
}

/// A port of this machine that nothing listens on.
async fn a_closed_port() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

/// Who reads the record reads where it is sent, and only an Administrator tries a server, sets
/// one up, changes or removes it, whatever else a role allows.
#[sqlx::test]
async fn who_reads_the_record_sees_the_server_and_only_an_administrator_sets_it(db: PgPool) {
    let admin = Client::new(&db).await;
    let body = json!({"host": "logs.example.com"});
    set(&admin, body.clone()).await;
    let shown = admin.get(SERVER).await;
    let receiver = Receiver::start_unencrypted(Behaviour::Takes).await;
    let changes = async |agent: &Client| {
        let other = Some(unencrypted(&receiver));
        [
            agent.call("POST", TRY, other.clone()).await,
            agent.call("PUT", SERVER, other).await,
            agent.call("DELETE", SERVER, None).await,
        ]
    };
    let all = &CustomerAccess::All;
    let read = [Permission::ViewSecurityRecord];
    let reader = agent_with(&db, "rhea@northgate.test", &read, all).await;
    let everything = agent_with(&db, "evan@northgate.test", &Permission::ALL, all).await;
    for agent in [&reader, &everything] {
        assert_eq!(agent.get(SERVER).await, shown);
        let why = "Only an Administrator can set up, change or remove the syslog server.";
        for refused in changes(agent).await {
            assert_eq!(refused, (StatusCode::FORBIDDEN, json!({"error": why})));
        }
    }
    let others: Vec<Permission> = Permission::ALL
        .into_iter()
        .filter(|p| *p != Permission::ViewSecurityRecord)
        .collect();
    let other = agent_with(&db, "otto@northgate.test", &others, all).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    let limited = &CustomerAccess::Only(vec![brightfield]);
    let limited = agent_with(&db, "lena@northgate.test", &Permission::ALL, limited).await;
    let watchtower = addon(&db, &admin, "watchtower", &[TICKETS_READ, TICKETS_WRITE]).await;
    testing::requester(&db, brightfield, super::ADA).await;
    let requester = Client::requester(&db, super::ADA).await;
    let nobody = Client::anonymous(admin.state.clone());
    for (agent, refused) in [
        (other, StatusCode::FORBIDDEN),
        (limited, StatusCode::FORBIDDEN),
        (watchtower, StatusCode::UNAUTHORIZED),
        (requester, StatusCode::UNAUTHORIZED),
        (nobody, StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(agent.call("GET", SERVER, None).await.0, refused);
        for (status, _) in changes(&agent).await {
            assert_eq!(status, refused);
        }
    }
    assert_eq!(receiver.connections(), 0);
    assert_eq!(admin.get(SERVER).await, shown);
}

/// What cannot be a server, or an authority, is refused with what to give instead, and nothing changes;
/// a private key given by mistake is kept nowhere and said nowhere.
#[sqlx::test]
async fn what_cannot_be_a_server_is_refused_with_what_to_give(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let authority = Authority::new();
    let (pem, key) = (authority.pem(), authority.key());
    let host = "The syslog server is given by its name, ";
    let authority = |text: &str| json!({"host": "logs.example.com", "certificate_authority": text});
    let mut cases = vec![
        (
            json!({"host": "logs.example.com", "port": 0}),
            "The syslog server's port is from 1 to 65535",
        ),
        (
            authority(""),
            "The certificate of the authority is given in PEM",
        ),
        (
            authority("logs"),
            "The certificate of the authority is given in PEM",
        ),
        (
            authority(&pem.replace("END", "BEGIN")),
            "The text of the authority's certificate holds something else",
        ),
        (
            authority(&pem[..pem.len() / 2]),
            "A certificate of the authority cannot be read",
        ),
        (
            authority(&pem.replacen("MII", "MIJ", 1)),
            "A certificate of the authority cannot be read",
        ),
        (
            authority("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"),
            "The text of the authority's certificate holds something else",
        ),
        (
            authority(&pem.repeat(200)),
            "The certificates of the authorities take at most 64 kB",
        ),
        (
            authority(&format!("{pem}{key}")),
            "Nothing was saved: the text holds a private key",
        ),
        (
            authority(&key),
            "Nothing was saved: the text holds a private key",
        ),
    ];
    let long = format!("{}.example.com", ["a"; 130].join("."));
    for name in [
        "",
        "  ",
        "https://logs.example.com",
        "logs.example.com:6514",
        "logs example",
        "logs.example.com/tls",
        "marco@logs.example.com",
        "[2001:db8::7",
        "logs..example.com",
        "192.0.2.300",
        &long,
    ] {
        cases.push((json!({"host": name}), host));
    }
    for (body, why) in cases {
        let (status, answer) = api.call("PUT", SERVER, Some(body.clone())).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}: {answer}");
        let error = answer["error"].as_str().unwrap();
        assert!(error.starts_with(why), "{body}: {error}");
        assert!(!answer.to_string().contains(&key[60..100]));
    }
    assert_eq!(api.get(SERVER).await["syslog_server"], Value::Null);
    assert_eq!(record(&api).await, [] as [Value; 0]);
    assert!(!logs.text().contains(&key[60..100]));

    for (given, kept) in [
        ("[2001:DB8::7]", "2001:db8::7"),
        ("192.0.2.7", "192.0.2.7"),
        ("bücher.example", "xn--bcher-kva.example"),
    ] {
        // Set up anew each time: a server that is replaced is told first, and none of these is there.
        let db = &api.state.db;
        sqlx::query("DELETE FROM syslog_server")
            .execute(db)
            .await
            .unwrap();
        set(&api, json!({"host": given})).await;
        assert_eq!(api.get(SERVER).await["syslog_server"]["host"], kept);
    }
}

/// A change that cannot be recorded does not happen; one whose Administrator goes away before the answer
/// happens whole, with its entry.
#[sqlx::test]
async fn the_server_and_its_entry_change_together(db: PgPool) {
    let api = Client::new(&db).await;
    let body = json!({"host": "logs.invalid"});
    let internal = StatusCode::INTERNAL_SERVER_ERROR;
    refuse_entries(&db, true).await;
    let refused = api.call("PUT", SERVER, Some(body.clone())).await;
    assert_eq!(refused.0, internal);
    refuse_entries(&db, false).await;
    assert_eq!(api.get(SERVER).await["syslog_server"], Value::Null);

    let holding = async || {
        let mut holder = db.begin().await.unwrap();
        sqlx::query("LOCK TABLE security_record IN SHARE MODE")
            .execute(&mut *holder)
            .await
            .unwrap();
        holder
    };
    go_away_while_it_waits(&api, holding().await, api.call("PUT", SERVER, Some(body))).await;
    let shown = api.get(SERVER).await;
    assert_eq!(shown["syslog_server"]["host"], "logs.invalid");
    refuse_entries(&db, true).await;
    assert_eq!(api.call("DELETE", SERVER, None).await.0, internal);
    refuse_entries(&db, false).await;
    assert_eq!(api.get(SERVER).await, shown);
    go_away_while_it_waits(&api, holding().await, api.call("DELETE", SERVER, None)).await;
    assert_eq!(api.get(SERVER).await["syslog_server"], Value::Null);
    assert_eq!(
        kinds(&record(&api).await),
        ["syslog_server.set_up", "syslog_server.removed"]
    );
}

/// An export reaches the server as a notice, with what it was asked for and the customers the agent had
/// access to: agents and topics by name, customers by their identifier alone.
#[sqlx::test]
async fn an_export_reaches_the_server_with_what_it_covers(db: PgPool) {
    let desk = Desk::new(db).await;
    let admin = desk.admin().await;
    let access = desk.topic(None, "Access; \"keys\"", "Accesso").await;
    let marco = admin.get("/api/session").await["id"].clone();
    let switched = json!({"on": true, "acknowledged": true});
    let ok = StatusCode::NO_CONTENT;
    admin
        .does("PUT", "/api/figures-per-agent", switched, ok)
        .await;
    let limited = CustomerAccess::Only(vec![desk.brightfield]);
    agent_with(&desk.db, "lena@northgate.test", &[], &limited).await;
    let lena = desk.signed_in("lena@northgate.test").await;
    let authority = Authority::new();
    let receiver = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    set(&admin, server(&receiver, &authority)).await;
    let mut core = a_core(&admin);
    core.send_waiting().await;
    receiver.take();

    let days = "from=2026-03-01&to=2026-03-31";
    let statistics = format!("{STATISTICS}?{days}");
    let of_marco = format!(
        "{statistics}&topic={access}&agent={}",
        marco.as_str().unwrap()
    );
    let of_one = format!("{statistics}&customer={}&hours=clock", desk.brightfield);
    let of_the_record = format!("{RECORD}/export?{days}&concerns=syslog_server&by=agent");
    for (agent, uri) in [
        (&admin, &of_marco),
        (&lena, &statistics),
        (&lena, &of_one),
        (&admin, &of_the_record),
    ] {
        // One after the other also by the record's clock.
        desk.state.clock.advance(Duration::from_secs(1));
        File::at(agent, uri).await;
    }
    core.send_waiting().await;
    let messages = receiver.take();
    assert!(messages.iter().all(|message| message.severity == 5));
    assert!(messages.iter().all(|message| {
        let said = format!("{:?}", message.values);
        said.contains("2026-03-31") && !said.contains("Brightfield")
    }));
    let received = entries_in(&messages);
    let mut record = record(&admin).await;
    record.retain(|entry| entry["kind"].as_str().unwrap().ends_with(".exported"));
    assert_eq!(received, record);
    let exported = "statistics.exported";
    assert_eq!(
        kinds(&received),
        [exported, exported, exported, "security_record.exported"]
    );
    let of = |n: usize, name: &str| received[n]["after"][name].clone();
    let path = json!({"en": "Access; \"keys\"", "it": "Accesso"});
    assert_eq!(of(0, "topic_path"), path);
    assert_eq!(of(0, "agent_id"), marco);
    assert_eq!(of(0, "customer_access"), json!({"kind": "all"}));
    let one = json!({"kind": "list", "customer_ids": [desk.brightfield]});
    assert_eq!(of(1, "customer_access"), one);
    assert_eq!(of(2, "customer_id"), json!(desk.brightfield));
    assert_eq!(of(3, "concerns"), "syslog_server");
}

/// The entries of the server are found by their kind and by what they concern, and the file of the record
/// tells what was before and after.
#[sqlx::test]
async fn the_entries_of_the_server_are_filtered_and_exported(db: PgPool) {
    let api = Client::new(&db).await;
    let authority = Authority::new();
    let body = json!({"host": "logs.invalid", "certificate_authority": authority.pem()});
    set(&api, body).await;
    let shown = api.get(SERVER).await["syslog_server"].clone();
    let fingerprint = shown["authority_fingerprints"][0].as_str().unwrap();
    let receiver = Receiver::start_unencrypted(Behaviour::Takes).await;
    set(&api, from("warning", unencrypted(&receiver))).await;
    remove(&api).await;
    sign_in(&api).await;

    let removed = "syslog_server.removed";
    let changed = "syslog_server.changed";
    let set_up = "syslog_server.set_up";
    for (query, found) in [
        ("concerns=syslog_server", vec![removed, changed, set_up]),
        ("kind=syslog_server.set_up", vec![set_up]),
        ("kind=syslog_server.changed", vec![changed]),
        ("kind=syslog_server.removed&by=agent", vec![removed]),
    ] {
        let page = api.get(&format!("{RECORD}?{query}")).await;
        assert_eq!(kinds(page["entries"].as_array().unwrap()), found, "{query}");
    }
    let file = File::at(&api, &format!("{RECORD}/export?concerns=syslog_server")).await;
    assert_eq!(file.column("kind"), [removed, changed, set_up]);
    let first = format!(
        "authority_fingerprints: {fingerprint}; \
         categories: security, configuration, operation; encrypted: true; host: logs.invalid; \
         lowest_severity: informational; port: 6514"
    );
    let last = "authority_fingerprints: ; categories: security, configuration, operation; \
                encrypted: false; host: 127.0.0.1; lowest_severity: warning; port: ";
    let last = &format!("{last}{}", receiver.port);
    // The change says nothing of the categories, which stayed the same.
    let categories = "categories: security, configuration, operation; ";
    let (before, after) = (first.replace(categories, ""), last.replace(categories, ""));
    let not_there = before.replace(
        "encrypted: true",
        "confirmed_this_entry: false; encrypted: true",
    );
    assert_eq!(file.column("before"), [last, &not_there, ""]);
    assert_eq!(file.column("after"), ["", &after, &first]);
}

/// A server that is tried receives one test message, which is no entry, over TLS or not, and the answer
/// says that it took it. Nothing is saved: not the server, nor an entry, and the server that is set up gets
/// nothing for it.
#[sqlx::test]
async fn trying_a_server_sends_one_test_message_and_saves_nothing(db: PgPool) {
    let (api, authority, set_up) = set_up(&db).await;
    let (shown, entries) = (api.get(SERVER).await, record(&api).await);
    let over_tls = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    let in_clear = Receiver::start_unencrypted(Behaviour::Takes).await;
    for (body, receiver) in [
        (from("critical", server(&over_tls, &authority)), &over_tls),
        (unencrypted(&in_clear), &in_clear),
    ] {
        assert_eq!(tried(&api, body).await, Value::Null);
        assert_eq!(receiver.connections(), 1);
        let messages = receiver.take();
        let [message] = &messages[..] else {
            panic!("one message: {messages:?}");
        };
        assert_eq!((message.facility, message.severity), (10, 6));
        assert_eq!(message.hostname, "helpdesk.example.com");
        assert_eq!(message.app_name, "hd-core");
        assert_eq!(message.msgid, "security_record_test");
        assert_eq!(message.sd_id, "-");
        assert_eq!(
            message.text,
            "security record: test message, no entry of the record"
        );
    }
    assert_eq!(set_up.connections(), 0);
    assert_eq!(api.get(SERVER).await, shown);
    assert_eq!(record(&api).await, entries);
}

/// A server that does not take the test message is told by one of the reasons there are, over TLS or not,
/// and by nothing that it sent: neither the answer nor the log has a name of its certificate or its
/// greeting.
#[sqlx::test]
async fn trying_a_server_says_why_it_does_not_take_the_message(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let ours = Authority::new();
    let private = "rack-seven.example.com";
    let another = Receiver::start(&Authority::new(), HERE, Behaviour::Takes).await;
    let elsewhere = Receiver::start(&ours, &[private], Behaviour::Takes).await;
    let ended = instant(&json!("2026-03-01T12:30:00Z"));
    let out_of_date = Receiver::start_until(ended, &ours, HERE, Behaviour::Takes).await;
    let of_a_client = Receiver::start_as_a_client(&ours, HERE, Behaviour::Takes).await;
    let asking = Receiver::start(&ours, HERE, Behaviour::WantsACertificate).await;
    let closing = Receiver::start(&ours, HERE, Behaviour::ClosesAtOnce).await;
    let breaking = Receiver::start(&ours, HERE, Behaviour::BreaksAfter(1)).await;
    let talking = Receiver::start(&ours, HERE, Behaviour::TalksOnAndOn).await;
    let greeting = Receiver::start_unencrypted(Behaviour::Greets).await;
    let closing_in_clear = Receiver::start_unencrypted(Behaviour::ClosesAtOnce).await;
    let nobody = |mut body: Value, port: u16| {
        body["port"] = json!(port);
        body
    };
    let closed = a_closed_port().await;
    let mut public = server(&elsewhere, &ours);
    public["certificate_authority"] = Value::Null;
    for (body, reason) in [
        (json!({"host": "logs.invalid"}), "name_not_found"),
        (nobody(server(&another, &ours), closed), "refused"),
        (nobody(unencrypted(&greeting), closed), "refused"),
        (server(&another, &ours), "certificate_of_another_authority"),
        (public, "certificate_of_another_authority"),
        (server(&elsewhere, &ours), "certificate_for_another_name"),
        (server(&out_of_date, &ours), "certificate_out_of_date"),
        (server(&of_a_client, &ours), "certificate_not_accepted"),
        (server(&asking, &ours), "certificate_asked_for"),
        (server(&greeting, &ours), "no_tls"),
        (server(&closing_in_clear, &ours), "no_tls"),
        (server(&closing, &ours), "closed"),
        (server(&breaking, &ours), "closed"),
        (unencrypted(&closing_in_clear), "closed"),
        (server(&talking, &ours), "never_closed"),
    ] {
        assert_eq!(tried(&api, body.clone()).await, reason, "{body}");
    }
    assert_eq!(tried(&api, unencrypted(&greeting)).await, Value::Null);
    let log = logs.text();
    assert!(!log.contains(private) && !log.contains(GREETING), "{log}");
    assert_eq!(record(&api).await, [] as [Value; 0]);
}

/// A server that says nothing is given up on within 15 seconds, whichever step it is silent at.
#[sqlx::test]
async fn trying_a_server_that_does_not_answer_comes_to_an_end(db: PgPool) {
    let api = Client::new(&db).await;
    let ours = Authority::new();
    let silent = Receiver::start(&ours, HERE, Behaviour::Silent).await;
    let never = Receiver::start(&ours, HERE, Behaviour::NeverCloses).await;
    let never_in_clear = Receiver::start_unencrypted(Behaviour::NeverCloses).await;
    for (body, receiver, reason) in [
        (server(&silent, &ours), &silent, "no_answer"),
        (server(&never, &ours), &never, "never_closed"),
        (
            unencrypted(&never_in_clear),
            &never_in_clear,
            "never_closed",
        ),
    ] {
        let started = api.state.clock.now();
        let (answer, ()) = tokio::join!(tried(&api, body), async {
            receiver.connected(1).await;
            while reason == "never_closed" && receiver.messages() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            api.state.clock.advance(Duration::from_secs(15));
        });
        assert_eq!(answer, reason);
        // Each step has 10 seconds of its own, if there are any left.
        let took = api.state.clock.now() - started;
        assert!(took < time::Duration::seconds(22), "{reason}: {took}");
    }
}

/// Two servers are tried at once: whoever asks for another is told to try again, and can once one ends.
#[sqlx::test]
async fn few_servers_are_tried_at_once(db: PgPool) {
    let api = Client::new(&db).await;
    let silent = Receiver::start_unencrypted(Behaviour::NeverCloses).await;
    let body = || Some(unencrypted(&silent));
    tokio::join!(
        async { assert_eq!(tried(&api, body().unwrap()).await, "never_closed") },
        async { assert_eq!(tried(&api, body().unwrap()).await, "never_closed") },
        async {
            silent.connected(2).await;
            let (status, answer) = api.call("POST", TRY, body()).await;
            while silent.messages() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(answer["code"], "too_many_syslog_tries");
            api.state.clock.advance(Duration::from_secs(15));
        }
    );
    assert_eq!(silent.connections(), 2);
    let nobody = json!({"host": "127.0.0.1", "port": a_closed_port().await});
    assert_eq!(tried(&api, nobody).await, "refused");
}

/// Without encryption the API wants to be told that whoever asks knows what that means, to try a server as
/// to set it up. Then the entries go in clear, that of the change included, which says so. No certificate is
/// checked, so none is taken, and the port is the one that such servers have by custom.
#[sqlx::test]
async fn an_unencrypted_server_needs_the_warning_acknowledged(db: PgPool) {
    let api = Client::new(&db).await;
    let authority = Authority::new();
    let receiver = Receiver::start_unencrypted(Behaviour::Takes).await;
    let mut unsaid = unencrypted(&receiver);
    unsaid
        .as_object_mut()
        .unwrap()
        .remove("unencrypted_acknowledged");
    let mut denied = unsaid.clone();
    denied["unencrypted_acknowledged"] = json!(false);
    let mut with_authority = unencrypted(&receiver);
    with_authority["certificate_authority"] = json!(authority.pem());
    for (method, uri) in [("PUT", SERVER), ("POST", TRY)] {
        for body in [&unsaid, &denied] {
            let (status, answer) = api.call(method, uri, Some(body.clone())).await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(answer["code"], "unencrypted_not_acknowledged");
        }
        let (status, answer) = api.call(method, uri, Some(with_authority.clone())).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let why = "Without encryption no certificate is checked";
        assert!(
            answer["error"].as_str().unwrap().starts_with(why),
            "{answer}"
        );
    }
    assert_eq!(receiver.connections(), 0);
    assert_eq!(api.get(SERVER).await["syslog_server"], Value::Null);
    assert_eq!(record(&api).await, [] as [Value; 0]);

    set(&api, unencrypted(&receiver)).await;
    assert_eq!(api.get(SERVER).await["syslog_server"]["encrypted"], false);
    fail_to_sign_in(&api).await;
    a_core(&api).send_waiting().await;
    let entries = record(&api).await;
    assert_eq!(entries_in(&receiver.take()), entries);
    assert_eq!(entries[0]["after"]["encrypted"], false);

    // From then on encrypted, on the same port: the change says that too.
    let mut encrypted = server(&receiver, &authority);
    set(&api, encrypted.clone()).await;
    let changed = record(&api).await.pop().unwrap();
    assert_eq!(changed["before"]["encrypted"], false);
    assert_eq!(changed["after"]["encrypted"], true);
    encrypted["encrypted"] = json!(false);
    encrypted["certificate_authority"] = Value::Null;
    let (status, _) = api.call("PUT", SERVER, Some(encrypted)).await;
    assert_eq!(status, StatusCode::CONFLICT, "nor is it taken away unsaid");

    remove(&api).await;
    let by_custom = json!({"host": "logs.invalid", "encrypted": false,
                           "unencrypted_acknowledged": true});
    set(&api, by_custom).await;
    assert_eq!(api.get(SERVER).await["syslog_server"]["port"], 514);
}

/// Without encryption an entry counts as sent as it does over TLS: once the server has closed the connection
/// after the core did.
#[sqlx::test]
async fn an_unencrypted_server_has_what_it_closed_the_connection_after(db: PgPool) {
    let api = Client::new(&db).await;
    let mut receiver = Receiver::start_unencrypted(Behaviour::Takes).await;
    set(&api, unencrypted(&receiver)).await;
    fail_to_sign_in(&api).await;
    let entries = record(&api).await;
    let mut core = a_core(&api);
    for behaviour in [
        Behaviour::ClosesAtOnce,
        Behaviour::BreaksAfter(1),
        Behaviour::TalksOnAndOn,
    ] {
        receiver.come_back(behaviour).await;
        api.state.clock.advance(Duration::from_secs(300));
        core.send_waiting().await;
        receiver.take();
    }
    receiver.come_back(Behaviour::Takes).await;
    api.state.clock.advance(Duration::from_secs(300));
    core.send_waiting().await;
    let received = entries_in(&receiver.take());
    assert_eq!(received[..entries.len()], entries);
    assert_eq!(received, record(&api).await);
}

/// From the third attempt that fails, whoever reads the record is told that entries are not arriving, since
/// the first of them, how many wait and why, by whichever core: a core that starts again goes on counting.
/// It is said until all have arrived, also once the server takes some again or is another one.
#[sqlx::test]
async fn entries_that_do_not_arrive_are_said_until_all_have_arrived(db: PgPool) {
    let (api, authority, mut receiver) = set_up(&db).await;
    let read = [Permission::ViewSecurityRecord];
    let mut reader = agent_with(&db, "rhea@northgate.test", &read, &CustomerAccess::All).await;
    reader.state.clock = api.state.clock.clone();
    a_core(&api).send_waiting().await;
    receiver.take();
    receiver.stop().await;
    fail_to_sign_in(&api).await;
    let first_attempt = api.state.clock.now();
    for attempt in 1..=3 {
        assert_eq!(not_arriving(&api).await, Value::Null, "before {attempt}");
        a_core(&api).send_waiting().await;
        api.state.clock.advance(Duration::from_secs(60));
    }
    fail_to_sign_in(&api).await;
    let said = not_arriving(&reader).await;
    // With the entry that the server fails.
    assert_eq!(said["waiting"], 3);
    assert_eq!(said["reason"], "refused");
    let since = instant(&said["since"]) - first_attempt;
    assert!(since < time::Duration::seconds(30), "{since}");

    receiver.come_back(Behaviour::ClosesAtOnce).await;
    a_core(&api).send_waiting().await;
    let mut now = said.clone();
    now["reason"] = json!("closed");
    assert_eq!(not_arriving(&api).await, now);

    // Another server takes over: whether it takes them is not known yet.
    receiver.come_back(Behaviour::BreaksAfter(1)).await;
    let other = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    set(&api, server(&other, &authority)).await;
    now["reason"] = Value::Null;
    now["waiting"] = json!(4);
    assert_eq!(not_arriving(&api).await, now);
    a_core(&api).send_waiting().await;
    assert_eq!(not_arriving(&api).await, Value::Null);
    // Those, and then that it no longer fails.
    assert_eq!(other.messages(), 5);

    // What failed before counts no more.
    fail_to_sign_in(&api).await;
    drop(other);
    a_core(&api).send_waiting().await;
    assert_eq!(not_arriving(&api).await, Value::Null);
}

/// Three attempts that fail within a moment, as when several cores each make theirs, are not said yet: the
/// server may only be starting again.
#[sqlx::test]
async fn entries_that_do_not_arrive_are_said_after_a_while(db: PgPool) {
    let (api, _, mut receiver) = set_up(&db).await;
    receiver.stop().await;
    for _ in 0..3 {
        a_core(&api).send_waiting().await;
    }
    assert_eq!(not_arriving(&api).await, Value::Null);
    api.state.clock.advance(Duration::from_secs(15));
    // The page says it from the same moment as the record.
    let told = async || {
        let entries = record(&api).await;
        kinds(&entries).contains(&"syslog_server.fault_began")
    };
    assert_eq!(not_arriving(&api).await, Value::Null);
    assert!(!told().await);
    a_core(&api).send_waiting().await;
    assert_eq!(not_arriving(&api).await["reason"], "refused");
    assert!(told().await);
}

/// Once the server takes entries again, those that still wait are said until they have arrived too.
#[sqlx::test]
async fn entries_that_still_wait_are_said_while_others_arrive(db: PgPool) {
    let (api, _, mut receiver) = set_up(&db).await;
    receiver.stop().await;
    fail_to_sign_in(&api).await;
    let mut core = a_core(&api);
    for _ in 0..3 {
        core.send_waiting().await;
        api.state.clock.advance(Duration::from_secs(300));
    }
    assert_eq!(not_arriving(&api).await["waiting"], 3);
    // It takes the first entry, which goes alone after a failure, and says nothing to the next.
    receiver.come_back(Behaviour::Takes).await;
    tokio::select! {
        () = core.send_waiting() => panic!("it was to be stopped in between"),
        () = async {
            receiver.connected(2).await;
        } => {}
    }
    let said = not_arriving(&api).await;
    assert_eq!(
        (&said["waiting"], &said["reason"]),
        (&json!(2), &Value::Null)
    );
    api.state.clock.advance(Duration::from_secs(300));
    a_core(&api).send_waiting().await;
    assert_eq!(not_arriving(&api).await, Value::Null);
}

/// The server until now receives the entry of its replacement, and then of its removal, before another takes
/// over or none does: as the record has it, whatever the lowest severity it is sent, and over the connection
/// it had. Entries that wait for it do not hold it back, and go to the new one.
#[sqlx::test]
async fn the_server_until_now_receives_the_entry_of_its_replacement_and_of_its_removal(db: PgPool) {
    let (api, authority, old) = set_up(&db).await;
    a_core(&api).send_waiting().await;
    old.take();
    fail_to_sign_in(&api).await;
    set(&api, from("critical", server(&old, &authority))).await;
    let new = Receiver::start_unencrypted(Behaviour::Silent).await;
    set(&api, unencrypted(&new)).await;
    let entries = record(&api).await;
    let [_, _, quieter, replaced] = &entries[..] else {
        panic!("{entries:?}");
    };
    assert_eq!(replaced["kind"], "syslog_server.changed");
    assert_eq!(replaced["after"]["encrypted"], false);
    assert!(!unconfirmed(replaced) && !unconfirmed(quieter));
    assert_eq!(entries_in(&old.take()), entries[2..]);
    assert_eq!(new.connections(), 0);

    let mut new = new;
    new.come_back(Behaviour::Takes).await;
    remove(&api).await;
    let removed = record(&api).await.pop().unwrap();
    assert_eq!(removed["kind"], "syslog_server.removed");
    assert!(!unconfirmed(&removed));
    let messages = new.take();
    assert_eq!(messages[0].severity, 2);
    // What waited for it is no longer sent.
    assert_eq!(entries_in(&messages), [removed]);
}

/// Whatever is changed of how the server is reached or checked, by itself, the one until then is told.
#[sqlx::test]
async fn a_server_is_another_one_when_anything_but_the_severity_changes(db: PgPool) {
    let api = Client::new(&db).await;
    let (ours, another) = (Authority::new(), Authority::new());
    let over_tls = Receiver::start(&ours, HERE, Behaviour::Takes).await;
    let in_clear = Receiver::start_unencrypted(Behaviour::Takes).await;
    let changed = |body: &Value, name: &str, value: Value| {
        let mut body = body.clone();
        body[name] = value;
        body
    };
    let encrypted = server(&over_tls, &ours);
    let both = format!("{}{}", ours.pem(), another.pem());
    let elsewhere = json!(a_closed_port().await);
    let clear = unencrypted(&in_clear);
    for (name, value, before, old) in [
        ("host", json!("localhost"), &encrypted, &over_tls),
        ("port", elsewhere, &encrypted, &over_tls),
        ("certificate_authority", json!(both), &encrypted, &over_tls),
        ("encrypted", json!(true), &clear, &in_clear),
    ] {
        set(&api, before.clone()).await;
        old.take();
        set(&api, changed(before, name, value)).await;
        let entry = record(&api).await.pop().unwrap();
        assert_eq!(entry["kind"], "syslog_server.changed", "{name}");
        assert!(!unconfirmed(&entry), "{name}");
        assert_eq!(entries_in(&old.take()), [entry], "{name}");
        remove(&api).await;
    }
}

/// A server that stays and does not confirm that it will be sent less has the entry that says so once it
/// takes entries again, whatever severities it is still sent, and once.
#[sqlx::test]
async fn a_server_that_stays_has_the_entry_it_did_not_confirm_later(db: PgPool) {
    let (api, authority, mut receiver) = set_up(&db).await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    receiver.take();
    for lowest in ["warning", "error", "critical"] {
        receiver.stop().await;
        set(&api, from(lowest, server(&receiver, &authority))).await;
        let less = record(&api).await.pop().unwrap();
        assert!(unconfirmed(&less), "{lowest}");
        receiver.come_back(Behaviour::Takes).await;
        core.send_waiting().await;
        core.send_waiting().await;
        assert_eq!(entries_in(&receiver.take()), [less], "{lowest}");
    }
}

/// No connection is begun to the server before from the moment it is being told of the change: what waits
/// goes to the new one.
#[sqlx::test]
async fn nothing_else_is_sent_to_a_server_that_is_being_told_of_its_change(db: PgPool) {
    let (api, authority, mut old) = set_up(&db).await;
    old.come_back(Behaviour::Silent).await;
    let new = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    let mut core = a_core(&api);
    tokio::join!(set(&api, server(&new, &authority)), async {
        old.connected(1).await;
        tokio::select! {
            () = core.send_waiting() => {}
            () = old.connected(2) => panic!("it is sent what waits"),
        }
        api.state.clock.advance(Duration::from_secs(5));
    });
    core.send_waiting().await;
    assert_eq!(entries_in(&new.take()), record(&api).await);
}

/// A core that was about to send what waits when the server was replaced sends it to the new one.
#[sqlx::test]
async fn what_waits_goes_to_the_server_there_is_when_it_is_sent(db: PgPool) {
    let (api, _, old) = set_up(&db).await;
    let new = Receiver::start_unencrypted(Behaviour::Takes).await;
    let mut core = a_core(&api);
    // The end of a change of the server, whose row it holds.
    let mut changing = db.begin().await.unwrap();
    sqlx::query(
        "UPDATE syslog_server SET port = $1, encrypted = false, certificate_authority = NULL",
    )
    .bind(i32::from(new.port))
    .execute(&mut *changing)
    .await
    .unwrap();
    tokio::join!(core.send_waiting(), async {
        assert!(testing::some_statement_waits_for_a_lock(&db).await);
        changing.commit().await.unwrap();
    });
    core.send_waiting().await;
    assert_eq!(old.connections(), 0);
    assert_eq!(entries_in(&new.take()), record(&api).await);
}

/// An agent who is no longer an Administrator once the server was told does not change it.
#[sqlx::test]
async fn an_administrator_no_more_does_not_end_the_change(db: PgPool) {
    let (api, authority, mut old) = set_up(&db).await;
    let administrator = sqlx::query_scalar("SELECT role_id FROM agents WHERE id = $1");
    let administrator: Uuid = administrator.bind(api.agent).fetch_one(&db).await.unwrap();
    let ada = Client::with_role(&db, "ada@northgate.test", administrator).await;
    let agent = role_with(&db, "Replies", &[Permission::Reply]).await;
    let shown = api.get(SERVER).await;
    for replaced in [true, false] {
        old.come_back(Behaviour::NeverCloses).await;
        let connections = old.connections();
        let (method, body) = match replaced {
            true => ("PUT", Some(json!({"host": "logs.invalid"}))),
            false => ("DELETE", None),
        };
        let change = api.call(method, SERVER, body);
        let role = format!("/api/admin/agents/{}/role", api.agent);
        let ((status, answer), ()) = tokio::join!(change, async {
            old.connected(connections + 1).await;
            let demoted = ada.call("PUT", &role, Some(json!({"role_id": agent})));
            assert!(demoted.await.0.is_success());
            api.state.clock.advance(Duration::from_secs(5));
        });
        assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
        assert_eq!(ada.get(SERVER).await, shown);
        let given = ada.call("PUT", &role, Some(json!({"role_id": administrator})));
        assert!(given.await.0.is_success());
    }
    // The server is there to be changed at once.
    old.come_back(Behaviour::Takes).await;
    set(&ada, from("error", server(&old, &authority))).await;
}

/// A server that does not answer holds its replacement or removal up for 5 seconds. Meanwhile agents sign in
/// and make changes, while another change of the server is refused. The entry then says that the server did
/// not confirm that it received it, also to the new one.
#[sqlx::test]
async fn a_server_that_does_not_answer_is_left_all_the_same_and_the_entry_says_so(db: PgPool) {
    let (api, authority, mut old) = set_up(&db).await;
    a_core(&api).send_waiting().await;
    let new = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    let everyone = CustomerAccess::All;
    let ada = agent_with(&db, "ada@northgate.test", &[Permission::Reply], &everyone).await;
    old.come_back(Behaviour::Silent).await;
    let connections = old.connections();
    tokio::join!(set(&api, server(&new, &authority)), async {
        old.connected(connections + 1).await;
        sign_in(&api).await;
        let agent = format!("/api/admin/agents/{}/deactivate", ada.agent);
        assert!(api.call("POST", &agent, None).await.0.is_success());
        for (method, body) in [
            ("PUT", Some(from("error", server(&old, &authority)))),
            ("PUT", Some(server(&new, &authority))),
            ("DELETE", None),
        ] {
            let (status, answer) = api.call(method, SERVER, body).await;
            assert_eq!(status, StatusCode::CONFLICT);
            let why = answer["error"].as_str().unwrap();
            assert!(why.contains("being changed by someone else"), "{why}");
        }
        let there = &api.get(SERVER).await["syslog_server"]["port"];
        assert_eq!(*there, old.port, "until it is told");
        api.state.clock.advance(Duration::from_secs(5));
    });
    a_core(&api).send_waiting().await;
    let entries = record(&api).await;
    let changed: Vec<&Value> = entries
        .iter()
        .filter(|entry| entry["kind"] == "syslog_server.changed")
        .collect();
    assert_eq!(changed.len(), 1);
    assert!(unconfirmed(changed[0]));
    assert!(entries_in(&new.take()).contains(changed[0]));

    drop(new);
    remove(&api).await;
    let removed = record(&api).await.pop().unwrap();
    assert_eq!(removed["kind"], "syslog_server.removed");
    assert!(unconfirmed(&removed));
}

/// A change that cannot be recorded is refused before the server is told of it; one that can no longer be
/// once it was leaves the server as it was, to be changed again at once.
#[sqlx::test]
async fn a_server_is_not_told_of_a_change_that_cannot_be_made(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let (api, _, mut receiver) = set_up(&db).await;
    let shown = api.get(SERVER).await;
    refuse_entries(&db, true).await;
    let internal = StatusCode::INTERNAL_SERVER_ERROR;
    assert_eq!(api.call("DELETE", SERVER, None).await.0, internal);
    assert_eq!(receiver.connections(), 0);
    refuse_entries(&db, false).await;

    receiver.come_back(Behaviour::NeverCloses).await;
    let (answer, ()) = tokio::join!(api.call("DELETE", SERVER, None), async {
        receiver.connected(1).await;
        refuse_entries(&db, true).await;
        api.state.clock.advance(Duration::from_secs(5));
    });
    assert_eq!(answer.0, internal);
    refuse_entries(&db, false).await;
    assert_eq!(api.get(SERVER).await, shown);
    receiver.take();
    receiver.come_back(Behaviour::Takes).await;
    remove(&api).await;
    assert_eq!(entries_in(&receiver.take()), record(&api).await[1..]);
}

/// A core that ends while it tells the server leaves it as it was, and keeps the others from changing it for
/// a minute and a half.
#[sqlx::test]
async fn a_change_whose_core_ended_leaves_the_server_to_the_next_one(db: PgPool) {
    let (api, _, mut receiver) = set_up(&db).await;
    receiver.come_back(Behaviour::Silent).await;
    let clock = &api.state.clock;
    let by = &Actor::for_tests(api.agent, Grant::command_line());
    tokio::select! {
        _ = syslog_server::remove(&db, Recording { by, clock }, "-") => panic!("it waits for the server"),
        () = receiver.connected(1) => {}
    }
    assert_eq!(kinds(&record(&api).await), ["syslog_server.set_up"]);
    receiver.come_back(Behaviour::Takes).await;
    assert_eq!(
        api.call("DELETE", SERVER, None).await.0,
        StatusCode::CONFLICT
    );
    clock.advance(Duration::from_secs(91));
    remove(&api).await;
    assert_eq!(api.get(SERVER).await["syslog_server"], Value::Null);
}

/// Entries whose retention time ends before they could be sent are counted from that moment, whether the core
/// has tried the server since or not, and stay counted, also when the server is changed; those that were
/// sent are not. One set up anew starts from none.
#[sqlx::test]
async fn entries_that_ended_before_they_were_sent_are_counted(db: PgPool) {
    let (mut api, authority, mut receiver) = set_up(&db).await;
    let of_today = std::mem::replace(&mut api.state.clock, Clock::test());
    let years = Duration::from_secs(3 * 366 * 24 * 60 * 60);
    api.state.clock.set_back(years);
    fail_to_sign_in(&api).await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    receiver.stop().await;
    for _ in 0..3 {
        fail_to_sign_in(&api).await;
    }
    for _ in 0..3 {
        core.send_waiting().await;
        api.state.clock.advance(Duration::from_secs(300));
    }
    api.state.clock = of_today;
    let count = async || api.get(SERVER).await["ended_unsent"].clone();
    assert_eq!(count().await, 0);
    // With the entry that the server fails.
    assert_eq!(not_arriving(&api).await["waiting"], 4);

    remove_past(&db, &api.state.clock).await;
    assert_eq!(count().await, 4);
    // Only the entry that they were removed.
    assert_eq!(not_arriving(&api).await["waiting"], 1);
    a_core(&api).send_waiting().await;
    assert_eq!(count().await, 4);
    fail_to_sign_in(&api).await;
    let other = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    set(&api, server(&other, &authority)).await;
    a_core(&api).send_waiting().await;
    assert_eq!(count().await, 4);
    remove(&api).await;
    assert_eq!(count().await, 0);
    set(&api, server(&other, &authority)).await;
    assert_eq!(count().await, 0);
}

/// What the entries of the server's fault say, the oldest first.
fn of_the_fault(entries: &[Value]) -> Vec<(&str, &Value)> {
    let of_the_fault = entries.iter().filter_map(|entry| {
        let kind = entry["kind"].as_str().unwrap();
        kind.starts_with("syslog_server.fault_")
            .then_some((kind, &entry["after"]))
    });
    of_the_fault.collect()
}

/// The server's own fault has one entry when it begins and one when it ends, whatever the attempts in
/// between and the restarts of the core, and both reach the server once it is back: with nothing more to
/// send after them.
#[sqlx::test]
async fn the_fault_of_the_server_is_recorded_and_reaches_it_once_it_is_back(db: PgPool) {
    let (api, _, mut receiver) = set_up(&db).await;
    // One failure that passes.
    receiver.stop().await;
    a_core(&api).send_waiting().await;
    receiver.come_back(Behaviour::Takes).await;
    a_core(&api).send_waiting().await;
    receiver.take();

    receiver.stop().await;
    fail_to_sign_in(&api).await;
    let first = api.state.clock.now();
    for _ in 0..10 {
        a_core(&api).send_waiting().await;
        api.state.clock.advance(Duration::from_secs(60));
    }
    let entries = record(&api).await;
    let since = not_arriving(&api).await["since"].clone();
    assert_eq!(
        of_the_fault(&entries),
        [(
            "syslog_server.fault_began",
            &json!({"failing_since": since, "reason": "refused"})
        )]
    );
    let began = entries.last().unwrap();
    assert_eq!(began["severity"], "error");
    assert_eq!(began["category"], "operation");

    receiver.come_back(Behaviour::Takes).await;
    let mut core = a_core(&api);
    core.send_waiting().await;
    let lasted = (api.state.clock.now() - first).whole_seconds();
    core.send_waiting().await;
    let entries = record(&api).await;
    let ended = of_the_fault(&entries)[1];
    assert_eq!(ended.0, "syslog_server.fault_ended");
    assert_eq!(ended.1["failing_since"], since);
    assert_eq!(ended.1["ended_by"], "works_again");
    let said = ended.1["lasted_seconds"].as_i64().unwrap();
    assert!((lasted - 30..=lasted).contains(&said), "{said}, {lasted}");
    let arrived = entries_in(&receiver.take());
    assert_eq!(of_the_fault(&arrived), of_the_fault(&entries));
    assert_eq!(not_arriving(&api).await, Value::Null);
    api.state.clock.advance(Duration::from_secs(300));
    core.send_waiting().await;
    assert_eq!(receiver.messages(), 0);
}

/// The fault of a server that is removed ends with it, and so it does when nothing waits for it any more.
#[sqlx::test]
async fn the_fault_of_a_server_that_is_removed_ends(db: PgPool) {
    let (api, authority, mut receiver) = set_up(&db).await;
    a_core(&api).send_waiting().await;
    let fail = async |receiver: &mut Receiver, hours: i32| {
        receiver.stop().await;
        change_a_setting(&api, hours).await;
        for _ in 0..3 {
            a_core(&api).send_waiting().await;
            api.state.clock.advance(Duration::from_secs(60));
        }
    };
    let ended_by = async || {
        let entries = record(&api).await;
        let ended = of_the_fault(&entries).last().unwrap().1;
        ended["ended_by"].clone()
    };
    fail(&mut receiver, 1).await;
    assert_eq!(ended_by().await, Value::Null, "it goes on");
    remove(&api).await;
    assert_eq!(ended_by().await, "removed");

    receiver.come_back(Behaviour::Takes).await;
    set(&api, server(&receiver, &authority)).await;
    a_core(&api).send_waiting().await;
    fail(&mut receiver, 2).await;
    receiver.come_back(Behaviour::Takes).await;
    set(&api, only(&["security"], server(&receiver, &authority))).await;
    assert_eq!(ended_by().await, "nothing_waits");
    assert_eq!(of_the_fault(&record(&api).await).len(), 4);
}

/// A core that is told to stop still sends what waits then, such as the entry of its stop.
#[sqlx::test]
async fn the_entry_of_the_stop_reaches_the_server(db: PgPool) {
    let (api, _, receiver) = set_up(&db).await;
    let stop = tokio_util::sync::CancellationToken::new();
    let core = a_core(&api).forward_every(Duration::from_secs(3600), stop.clone());
    let run = crate::core_runs::Run::start(db.clone(), api.state.clock.clone(), "1.2.3").await;
    let run = run.unwrap();
    tokio::join!(core, async {
        receiver.connected(1).await;
        run.stop().await;
        stop.cancel();
    });
    let arrived = entries_in(&receiver.take());
    assert_eq!(kinds(&arrived).last(), Some(&"core.stopped"));
}

/// A core that stops gives a server that does not answer one time, from when it is told to stop, whether it
/// is sending then or has yet to begin; at its end it gives the turn back.
#[sqlx::test]
async fn a_core_that_stops_gives_the_server_one_time_for_all(db: PgPool) {
    let (api, _, mut receiver) = set_up(&db).await;
    a_core(&api).send_waiting().await;
    receiver.come_back(Behaviour::Silent).await;
    let clock = &api.state.clock;
    for sending in [true, false] {
        let stop = tokio_util::sync::CancellationToken::new();
        let connections = receiver.connections();
        if sending {
            fail_to_sign_in(&api).await;
        }
        let core = a_core(&api).forward_every(Duration::from_secs(3600), stop.clone());
        let core = tokio::spawn(core);
        if sending {
            receiver.connected(connections + 1).await;
            stop.cancel();
        } else {
            stop.cancel();
            receiver.connected(connections + 1).await;
        }
        // It listens for the end of its time by now.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!core.is_finished());
        clock.advance(STOPPING);
        let ended = tokio::time::timeout(Duration::from_secs(1), core).await;
        ended.expect("it ends at the end of its time").unwrap();
        let turn = "SELECT sending_core IS NULL FROM syslog_server";
        let given_back: bool = sqlx::query_scalar(turn).fetch_one(&db).await.unwrap();
        assert!(given_back);
    }
}
