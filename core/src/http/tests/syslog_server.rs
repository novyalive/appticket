//! The syslog server the security record is sent to (docs/domain-rules.md, "Security record"): set up,
//! changed and removed through the API, and what a server then receives.

mod receiver;

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use self::receiver::{Authority, Behaviour, Message, Receiver, entries_in};
use super::own_password::MARCO;
use super::security_record::{OFFICE, RECORD, all_entries, go_away_while_it_waits, refuse_entries};
use super::statistics::Desk;
use super::statistics_export::{EXPORT as STATISTICS, File};
use super::ticket_turns::instant;
use super::{Client, Logs, addon, agent_with, role_with, sign_in_from};
use crate::actor::Actor;
use crate::addons::{TICKETS_READ, TICKETS_WRITE};
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::roles::Permission;
use crate::security_record::forwarding::Forwarder;
use crate::security_record::retention::remove_past;
use crate::security_record::{self, Concerned, Recording, SignInMethod, What};
use crate::testing;

const SERVER: &str = "/api/admin/security-record/syslog-server";
/// What the tests' server is reached at, and has its certificate for unless a test says otherwise.
const HERE: &[&str] = &["127.0.0.1", "localhost"];
const PUBLIC_URL: &str = "https://helpdesk.example.com/desk";

/// A core that sends the entries of `api`'s record.
fn a_core(api: &Client) -> Forwarder {
    let (db, clock) = (api.state.db.clone(), api.state.clock.clone());
    Forwarder::new(db, clock, Some(PUBLIC_URL))
}

/// What sets `receiver` up, its certificate checked against `authority`.
fn server(receiver: &Receiver, authority: &Authority) -> Value {
    json!({"host": "127.0.0.1", "port": receiver.port, "certificate_authority": authority.pem()})
}

/// `body` with the lowest severity sent.
fn from(severity: &str, mut body: Value) -> Value {
    body["lowest_severity"] = json!(severity);
    body
}

async fn set(api: &Client, body: Value) {
    let answer = api.call("PUT", SERVER, Some(body)).await;
    assert_eq!(answer.0, StatusCode::NO_CONTENT, "{}", answer.1);
}

async fn remove(api: &Client) {
    let answer = api.call("DELETE", SERVER, None).await;
    assert_eq!(answer.0, StatusCode::NO_CONTENT, "{}", answer.1);
}

/// An Administrator, and a server that takes what it is sent, set up by them.
async fn set_up(db: &PgPool) -> (Client, Authority, Receiver) {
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

/// An Administrator signs in: informational.
async fn sign_in(api: &Client) {
    let answer = sign_in_from(&api.state, OFFICE, &[], MARCO, "pw").await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT);
}

/// The record as `api` reads it, the oldest first, without the names that customers have now, which no
/// message has.
async fn record(api: &Client) -> Vec<Value> {
    let mut entries = all_entries(api).await;
    for entry in &mut entries {
        entry.as_object_mut().unwrap().remove("customers");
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
    assert_eq!(written.len(), 132);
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
    assert_eq!(entries_in(&receiver.take()), record);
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
    assert_eq!(received, record[2..6]);
    assert_eq!(record[3]["before"], json!({"lowest_severity": "warning"}));
    assert_eq!(
        record[3]["after"],
        json!({"lowest_severity": "informational"})
    );
}

/// The entry of a change of the server is sent when the lowest severity until then or the new one lets it:
/// whoever watches the server is told before it goes quiet.
#[sqlx::test]
async fn a_change_of_the_lowest_severity_is_told_to_the_server_before_it_holds(db: PgPool) {
    let api = Client::new(&db).await;
    let authority = Authority::new();
    let receiver = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    let server = server(&receiver, &authority);
    set(&api, from("error", server.clone())).await;
    let mut core = a_core(&api);
    for (lowest, told) in [
        ("critical", false),
        ("warning", true),
        ("error", true),
        ("informational", true),
        ("critical", true),
        ("error", false),
    ] {
        set(&api, from(lowest, server.clone())).await;
        core.send_waiting().await;
        let received = entries_in(&receiver.take());
        assert_eq!(received.len(), usize::from(told), "to {lowest}");
        if told {
            assert_eq!(received[0]["after"], json!({"lowest_severity": lowest}));
        }
        fail_to_sign_in(&api).await;
        core.send_waiting().await;
        let sent = matches!(lowest, "warning" | "informational");
        assert_eq!(receiver.take().len(), usize::from(sent), "from {lowest}");
    }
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
    assert_eq!(api.get(SERVER).await, json!({"syslog_server": null}));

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
        ["syslog_server.set_up", "agent.sign_in_failed"]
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
    let given =
        json!({"host": " Logs.Example.com ", "certificate_authority": format!("CA\n{pem}\n")});
    remove(&api).await;
    set(&api, given.clone()).await;
    let shown = api.get(SERVER).await["syslog_server"].clone();
    let fingerprint = shown["authority_fingerprints"][0].as_str().unwrap();
    assert_eq!(fingerprint.len(), "sha-256:".len() + 32 * 3 - 1);
    let whole = json!({
        "host": "logs.example.com",
        "port": 6514,
        "authority_fingerprints": [fingerprint],
        "lowest_severity": "informational",
    });
    let mut with_certificate = whole.clone();
    with_certificate["certificate_authority"] = json!(pem.replace("\r\n", "\n"));
    assert_eq!(shown, with_certificate);
    set(&api, given).await;
    let public = json!({"host": "192.0.2.14", "port": 6515, "lowest_severity": "error"});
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
        "host": "192.0.2.14",
        "port": 6515,
        "authority_fingerprints": [],
        "lowest_severity": "error",
    });
    for (entry, (before, after)) in entries.iter().zip([
        (Value::Null, whole.clone()),
        (whole, now.clone()),
        (now, Value::Null),
    ]) {
        assert_eq!(
            *entry,
            json!({
                "id": entry["id"],
                "kind": entry["kind"],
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
                "before": before,
                "after": after,
                "customers": [],
            })
        );
    }
}

/// Who reads the record reads where it is sent, and only an Administrator sets that up, changes or
/// removes it, whatever else a role allows.
#[sqlx::test]
async fn who_reads_the_record_sees_the_server_and_only_an_administrator_sets_it(db: PgPool) {
    let admin = Client::new(&db).await;
    let body = json!({"host": "logs.example.com"});
    set(&admin, body.clone()).await;
    let shown = admin.get(SERVER).await;
    let changes = async |agent: &Client| {
        let other = Some(json!({"host": "elsewhere.example.com"}));
        [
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
        set(&api, json!({"host": given})).await;
        assert_eq!(api.get(SERVER).await["syslog_server"]["host"], kept);
    }
}

/// A change that cannot be recorded does not happen; one whose Administrator goes away before the answer
/// happens whole, with its entry.
#[sqlx::test]
async fn the_server_and_its_entry_change_together(db: PgPool) {
    let api = Client::new(&db).await;
    let body = json!({"host": "logs.example.com"});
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
    assert_eq!(shown["syslog_server"]["host"], "logs.example.com");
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
    let body = json!({"host": "logs.example.com", "certificate_authority": authority.pem()});
    set(&api, body).await;
    let shown = api.get(SERVER).await["syslog_server"].clone();
    let fingerprint = shown["authority_fingerprints"][0].as_str().unwrap();
    set(
        &api,
        from("warning", json!({"host": "192.0.2.14", "port": 6515})),
    )
    .await;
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
        "authority_fingerprints: {fingerprint}; host: logs.example.com; \
         lowest_severity: informational; port: 6514"
    );
    let last = "authority_fingerprints: ; host: 192.0.2.14; lowest_severity: warning; port: 6515";
    assert_eq!(file.column("before"), [last, &first, ""]);
    assert_eq!(file.column("after"), ["", last, &first]);
}
