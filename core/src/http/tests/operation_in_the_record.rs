//! What the activity record tells of how the product runs (docs/domain-rules.md, "Security record"): the
//! core's starts, stops and versions; what stops working and works again, with one entry when a fault begins
//! and one when it ends; what is removed at the end of its time; and the settings that are missing. The
//! syslog server's own fault is among the tests of the syslog server.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use super::events_removed::{Desk, Does, Taker};
use super::inbound_mail_limits::{ScriptedServer, read_once_at};
use super::portal_sign_in::ask_link;
use super::security_record::all_entries;
use super::ticket_turns::instant;
use super::{AppState, Client, Logs};
use crate::addons::TICKET_OPENED;
use crate::clock::Clock;
use crate::core_runs::{LOST_AFTER, Run, upgraded};
use crate::faults::{self, Setting};
use crate::imap::MailboxConfig;
use crate::outbound;
use crate::security_record::Recording;
use crate::testing::{self, Answer, addon_at, fake_bulk_addon, supplied_asset};
use crate::tickets::{self, TicketState};

const SECOND: Duration = Duration::from_secs(1);
const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// A way to a server on this machine, that a test cuts and opens again: while it is cut, every connection
/// is closed at once.
pub(super) struct Way {
    pub(super) port: u16,
    open: Arc<AtomicBool>,
    connections: Arc<Mutex<tokio::task::JoinSet<()>>>,
}

impl Way {
    pub(super) async fn to(host: &str, port: u16) -> Way {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let way = Way {
            port: listener.local_addr().unwrap().port(),
            open: Arc::new(AtomicBool::new(true)),
            connections: Arc::default(),
        };
        let (open, connections) = (way.open.clone(), way.connections.clone());
        let server = (host.to_owned(), port);
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                if !open.load(Ordering::SeqCst) {
                    continue;
                }
                let server = server.clone();
                connections.lock().unwrap().spawn(async move {
                    if let Ok(mut server) = TcpStream::connect(server).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    }
                });
            }
        });
        way
    }

    pub(super) fn cut(&self) {
        self.open.store(false, Ordering::SeqCst);
        self.connections.lock().unwrap().abort_all();
    }

    pub(super) fn open(&self) {
        self.open.store(true, Ordering::SeqCst);
    }
}

/// The entries of operation, the oldest first.
async fn operation(api: &Client) -> Vec<Value> {
    let mut entries = all_entries(api).await;
    entries.retain(|entry| entry["category"] == "operation");
    entries
}

fn kinds(entries: &[Value]) -> Vec<&str> {
    let kinds = entries.iter().map(|entry| entry["kind"].as_str().unwrap());
    kinds.collect()
}

/// Checks that `entries` are a fault of `what` that began for `reason` and ended after `lasted`, `ended_by`
/// what it says, both from the same first attempt; and gives the instant of that.
fn a_fault(entries: &[Value], what: &str, reason: &str, lasted: Duration, by: &str) -> Value {
    let [began, ended] = entries else {
        panic!("one entry when it begins and one when it ends: {entries:?}");
    };
    assert_eq!(began["kind"], format!("{what}.fault_began"));
    assert_eq!(ended["kind"], format!("{what}.fault_ended"));
    let since = began["after"]["failing_since"].clone();
    assert_eq!(
        began["after"],
        json!({"failing_since": since, "reason": reason})
    );
    assert_eq!(ended["after"]["failing_since"], since);
    assert_eq!(ended["after"]["ended_by"], by);
    let seconds = ended["after"]["lasted_seconds"].as_u64().unwrap();
    let expected = lasted.as_secs();
    // The clocks that go on with the system's take some moments.
    assert!(
        (expected..expected + 30).contains(&seconds),
        "{seconds} seconds, not {expected}"
    );
    for entry in entries {
        assert_eq!(entry["by_whom"], "core");
        assert_eq!(entry["before"], Value::Null);
    }
    assert_eq!(ended["severity"], "informational");
    since
}

/// What Administration says of the mail.
async fn mail(api: &Client) -> Value {
    api.get("/api/admin/mail").await
}

async fn addon(api: &Client, name: &str) -> Value {
    let addons = api.get("/api/admin/addons").await;
    let addons = addons.as_array().unwrap();
    addons.iter().find(|a| a["name"] == name).unwrap().clone()
}

/// With the mail server stopped there is one entry when reading begins to fail and one when it works again,
/// whatever the attempts in between, also with a restart of the core among them; and Administration says the
/// same meanwhile. A failure that passes leaves none.
#[sqlx::test]
async fn reading_mail_that_fails_and_works_again_has_two_entries(db: PgPool) {
    let api = Client::new(&db).await;
    let clock = Clock::test();
    let server = ScriptedServer::start(vec![], None).await;
    let mut mailbox = server.mailbox();
    let way = Way::to("127.0.0.1", mailbox.port).await;
    mailbox.port = way.port;
    // Each a core that has just started: nothing of a fault is only in the memory of one.
    let reads = async || {
        read_once_at(&clock, &db, mailbox.clone()).await;
        clock.advance(30 * SECOND);
    };
    reads().await;
    for _ in 0..2 {
        way.cut();
        reads().await;
        reads().await;
        way.open();
        reads().await;
    }
    assert_eq!(operation(&api).await, Vec::<Value>::new());

    way.cut();
    let first = clock.now();
    reads().await;
    reads().await;
    assert_eq!(mail(&api).await["reading_failing_since"], Value::Null);
    for _ in 0..8 {
        reads().await;
    }
    let entries = operation(&api).await;
    assert_eq!(kinds(&entries), ["mail_reading.fault_began"]);
    assert_eq!(entries[0]["severity"], "error");
    assert_eq!(entries[0]["concerns"], "mail_reading");
    assert_eq!(instant(&entries[0]["at"]), first + 60 * SECOND);
    let since = mail(&api).await["reading_failing_since"].clone();
    assert_eq!(instant(&since), first);

    way.open();
    reads().await;
    reads().await;
    let entries = operation(&api).await;
    let lasted = 300 * SECOND;
    let told = a_fault(&entries, "mail_reading", "closed", lasted, "works_again");
    assert_eq!(instant(&told), first);
    assert_eq!(mail(&api).await["reading_failing_since"], Value::Null);
}

/// Three attempts one right after the other, as of several cores or messages, are not yet a fault.
#[sqlx::test]
async fn attempts_that_fail_in_one_moment_are_no_fault_yet(db: PgPool) {
    let api = Client::new(&db).await;
    let clock = Clock::test();
    let way = Way::to("127.0.0.1", 9).await;
    way.cut();
    let mut mailbox = ScriptedServer::start(vec![], None).await.mailbox();
    mailbox.port = way.port;
    for _ in 0..5 {
        read_once_at(&clock, &db, mailbox.clone()).await;
    }
    assert_eq!(operation(&api).await, Vec::<Value>::new());
    clock.advance(15 * SECOND);
    read_once_at(&clock, &db, mailbox).await;
    assert_eq!(kinds(&operation(&api).await), ["mail_reading.fault_began"]);
}

/// A mail server that refuses the password in words that hold it, and the address of a person.
async fn refuses_the_password() -> MailboxConfig {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut client = BufReader::new(client);
                client.write_all(b"* OK ready\r\n").await?;
                let mut line = String::new();
                while client.read_line(&mut line).await? > 0 {
                    let tag = line.split(' ').next().unwrap();
                    let no = format!("{tag} NO {}\r\n", SAID.join(" "));
                    client.write_all(no.as_bytes()).await?;
                    line.clear();
                }
                std::io::Result::Ok(())
            });
        }
    });
    let url = format!("imap://helpdesk:Tr0ub4dor@127.0.0.1:{port}/INBOX");
    MailboxConfig::from_url(&url, None).unwrap()
}

/// What the servers of these tests say when they refuse, none of which is for the record.
const SAID: [&str; 4] = [
    "Tr0ub4dor",
    "ada@brightfield.test",
    "Ada",
    "https://mail.example.com/?token=k3y",
];

/// The reasons are words of a fixed list: nothing of what a server says is in the record nor in the core's
/// lines of it.
#[sqlx::test]
async fn a_reason_holds_nothing_of_what_a_server_says(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let clock = Clock::test();
    let mailbox = refuses_the_password().await;
    for _ in 0..3 {
        read_once_at(&clock, &db, mailbox.clone()).await;
        clock.advance(30 * SECOND);
    }
    let smtp = Smtp::start().await;
    smtp.refuses_the_password(true);
    let outbox = Outbox::new(&db).await;
    for _ in 0..3 {
        outbox.sends(&smtp).await;
        outbox.clock.advance(30 * SECOND);
    }

    let mut entries = operation(&api).await;
    entries.sort_by_key(|entry| entry["kind"].to_string());
    assert_eq!(
        kinds(&entries),
        ["mail_reading.fault_began", "mail_sending.fault_began"]
    );
    for entry in &entries {
        assert_eq!(entry["after"]["reason"], "credentials_refused");
    }
    let text = logs.text();
    let lines = text.lines().filter(|line| line.contains("security record"));
    let lines: Vec<&str> = lines.collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    let told = format!("{entries:?} {lines:?}");
    for said in SAID {
        assert!(!told.contains(said), "{said}: {told}");
    }
}

/// A mail server that takes messages, or answers each with what a test says.
pub(super) struct Smtp {
    pub port: u16,
    answer: Arc<Mutex<Option<&'static str>>>,
    login: Arc<Login>,
    /// Whether it refuses whoever connects, in place of its greeting.
    refuses_all: Arc<AtomicBool>,
}

/// How a mail server takes the password, which is given with every connection.
#[derive(Default)]
struct Login {
    refuses: AtomicBool,
    tries: AtomicUsize,
}

/// An answer that is none: the connection is closed at each recipient.
const CLOSES: &str = "closes";

impl Smtp {
    pub async fn start() -> Smtp {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp = Smtp {
            port: listener.local_addr().unwrap().port(),
            answer: Arc::default(),
            login: Arc::default(),
            refuses_all: Arc::default(),
        };
        let (answer, login) = (smtp.answer.clone(), smtp.login.clone());
        let refuses_all = smtp.refuses_all.clone();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                if refuses_all.load(Ordering::SeqCst) {
                    client.write_all(b"554 5.3.2 no service\r\n").await.unwrap();
                    continue;
                }
                tokio::spawn(Smtp::talk(client, answer.clone(), login.clone()));
            }
        });
        smtp
    }

    async fn talk(
        client: TcpStream,
        answer: Arc<Mutex<Option<&'static str>>>,
        login: Arc<Login>,
    ) -> std::io::Result<()> {
        let mut client = BufReader::new(client);
        client.write_all(b"220 mail.example.com\r\n").await?;
        let mut line = String::new();
        while client.read_line(&mut line).await? > 0 {
            let refusal = *answer.lock().unwrap();
            let said = match (line.get(..4), refusal) {
                (Some("EHLO"), _) => "250-mail.example.com\r\n250 AUTH PLAIN".to_owned(),
                (Some("AUTH"), _) => {
                    login.tries.fetch_add(1, Ordering::SeqCst);
                    match login.refuses.load(Ordering::SeqCst) {
                        true => format!("535 5.7.8 {}", SAID.join(" ")),
                        false => "235 fine".to_owned(),
                    }
                }
                (Some("RCPT"), Some(CLOSES)) => return Ok(()),
                (Some("RCPT"), Some(code)) => format!("{code} {}", SAID.join(" ")),
                (Some("DATA"), _) => {
                    client.write_all(b"354 go on\r\n").await?;
                    while !line.ends_with("\r\n.\r\n") {
                        client.read_line(&mut line).await?;
                    }
                    "250 taken".to_owned()
                }
                _ => "250 fine".to_owned(),
            };
            client.write_all(format!("{said}\r\n").as_bytes()).await?;
            line.clear();
        }
        Ok(())
    }

    fn refuses_the_password(&self, refuses: bool) {
        self.login.refuses.store(refuses, Ordering::SeqCst);
    }

    /// How many times it was given a password.
    fn logins(&self) -> usize {
        self.login.tries.load(Ordering::SeqCst)
    }

    /// The code it answers to each recipient, with [`SAID`], or [`CLOSES`]; it takes them again with "".
    pub fn answers(&self, code: &'static str) {
        *self.answer.lock().unwrap() = Some(code).filter(|code| !code.is_empty());
    }
}

/// A ticket whose requester agents answer. The core's clock is the test's; the database dates the replies.
struct Outbox {
    db: PgPool,
    clock: Clock,
    /// What the core remembers of its looks at the server.
    look: Mutex<outbound::Look>,
    agent: Uuid,
    ticket: i64,
}

impl Outbox {
    async fn new(db: &PgPool) -> Outbox {
        let customer = testing::customer(db, "Brightfield").await;
        let ada = testing::requester(db, customer, "ada@brightfield.test").await;
        Outbox {
            db: db.clone(),
            clock: Clock::test(),
            look: Mutex::default(),
            agent: testing::agent(db, "lena@northgate.test").await,
            ticket: testing::ticket(db, customer, Some(ada), "first@brightfield.test").await,
        }
    }

    async fn reply(&self) {
        let reply = tickets::Reply {
            author: self.agent,
            body: "Restart it.",
            then: TicketState::Waiting,
            works: true,
            removals: None,
        };
        let (clock, sender) = (Clock::system(), testing::sender());
        tickets::reply(&self.db, &clock, &sender, self.ticket, &reply, None)
            .await
            .unwrap();
    }

    fn transport(port: u16) -> outbound::Transport {
        outbound::transport(&format!("smtp://helpdesk:Tr0ub4dor@127.0.0.1:{port}"), None).unwrap()
    }

    /// Sends what is due: how many went.
    async fn round(&self, port: u16) -> usize {
        let transport = Outbox::transport(port);
        outbound::deliver_due(&self.db, &transport, &self.clock, None)
            .await
            .unwrap()
    }

    /// A reply is written and sent, if `smtp` takes it.
    async fn sends(&self, smtp: &Smtp) -> usize {
        self.reply().await;
        self.round(smtp.port).await
    }

    /// Has the replies that wait tried again now: the database, which dates them, has no clock of the test.
    async fn has_all_due(&self) {
        let due = "UPDATE messages SET next_attempt_at = NULL WHERE direction = 'outbound'";
        sqlx::query(due).execute(&self.db).await.unwrap();
    }

    async fn looks(&self, port: u16) {
        let mut look = std::mem::take(&mut *self.look.lock().unwrap());
        look.whether_back(&self.db, &Outbox::transport(port), &self.clock)
            .await;
        *self.look.lock().unwrap() = look;
    }
}

/// With the mail server stopped there is one entry when sending begins to fail and one when it works again:
/// also when no message is due then, as the core looks whether the server is back.
#[sqlx::test]
async fn sending_mail_that_fails_and_works_again_has_two_entries(db: PgPool) {
    let api = Client::new(&db).await;
    let outbox = Outbox::new(&db).await;
    let smtp = Smtp::start().await;
    let way = Way::to("127.0.0.1", smtp.port).await;
    outbox.reply().await;
    assert_eq!(outbox.round(way.port).await, 1);
    way.cut();
    outbox.reply().await;
    assert_eq!(outbox.round(way.port).await, 0);
    way.open();
    outbox.reply().await;
    assert_eq!(outbox.round(way.port).await, 1);
    outbox.looks(way.port).await;
    assert_eq!(operation(&api).await, Vec::<Value>::new());

    way.cut();
    let first = outbox.clock.now();
    for _ in 0..6 {
        outbox.reply().await;
        assert_eq!(outbox.round(way.port).await, 0);
        outbox.looks(way.port).await;
        outbox.clock.advance(10 * SECOND);
    }
    let entries = operation(&api).await;
    assert_eq!(kinds(&entries), ["mail_sending.fault_began"]);
    assert_eq!(entries[0]["severity"], "error");
    assert_eq!(instant(&entries[0]["at"]), first + 20 * SECOND);
    let since = mail(&api).await["sending_failing_since"].clone();
    assert_eq!(instant(&since), first);

    way.open();
    assert_eq!(outbox.round(way.port).await, 0, "none is due yet");
    outbox.looks(way.port).await;
    outbox.looks(way.port).await;
    let entries = operation(&api).await;
    let lasted = 60 * SECOND;
    a_fault(&entries, "mail_sending", "closed", lasted, "works_again");
    assert_eq!(mail(&api).await["sending_failing_since"], Value::Null);
}

/// An address that the server does not take is no fault, however often it is tried; a server that refuses
/// one message after the other is, until it takes one.
#[sqlx::test]
async fn a_message_refused_is_no_fault_and_all_of_them_are(db: PgPool) {
    let api = Client::new(&db).await;
    let outbox = Outbox::new(&db).await;
    let smtp = Smtp::start().await;
    smtp.answers("550 5.1.1");
    outbox.sends(&smtp).await;
    for _ in 0..6 {
        outbox.clock.advance(HOUR);
        outbox.has_all_due().await;
        assert_eq!(outbox.round(smtp.port).await, 0);
    }
    assert_eq!(operation(&api).await, Vec::<Value>::new());

    outbox.sends(&smtp).await;
    outbox.sends(&smtp).await;
    // It answers the core, which is not enough.
    outbox.looks(smtp.port).await;
    let entries = operation(&api).await;
    assert_eq!(kinds(&entries), ["mail_sending.fault_began"]);
    assert_eq!(entries[0]["after"]["reason"], "messages_refused");
    smtp.answers("");
    outbox.clock.advance(SECOND);
    assert_eq!(outbox.sends(&smtp).await, 1);
    assert_eq!(
        kinds(&operation(&api).await),
        ["mail_sending.fault_began", "mail_sending.fault_ended"]
    );
}

/// Two attempts that fail and nobody makes another after are no beginning of a fault that comes days later:
/// the core looks by itself whether the server is back, and an answer of the server to a message says it is,
/// also when it is a refusal.
#[sqlx::test]
async fn attempts_that_failed_days_ago_do_not_count_once_the_server_has_answered(db: PgPool) {
    let api = Client::new(&db).await;
    let outbox = Outbox::new(&db).await;
    let smtp = Smtp::start().await;
    let way = Way::to("127.0.0.1", smtp.port).await;
    outbox.reply().await;
    for answers in ["", "550 5.1.1"] {
        way.cut();
        for _ in 0..2 {
            outbox.has_all_due().await;
            assert_eq!(outbox.round(way.port).await, 0);
            outbox.clock.advance(30 * SECOND);
        }
        way.open();
        smtp.answers(answers);
        if answers.is_empty() {
            outbox.looks(way.port).await;
        } else {
            outbox.has_all_due().await;
            assert_eq!(outbox.round(way.port).await, 0);
        }
        outbox.clock.advance(3 * DAY);
        way.cut();
        outbox.has_all_due().await;
        assert_eq!(outbox.round(way.port).await, 0);
        assert_eq!(operation(&api).await, Vec::<Value>::new(), "{answers}");
        way.open();
        outbox.looks(way.port).await;
    }

    // What it looks at counts as any other attempt.
    way.cut();
    outbox.has_all_due().await;
    assert_eq!(outbox.round(way.port).await, 0);
    for _ in 0..2 {
        outbox.clock.advance(60 * SECOND);
        outbox.looks(way.port).await;
    }
    assert_eq!(kinds(&operation(&api).await), ["mail_sending.fault_began"]);
}

/// A server that takes the connection and the password, and then drops each message or puts it off, does not
/// work: that it answers ends no such fault, only a message sent does.
#[sqlx::test]
async fn a_server_that_answers_and_takes_no_message_has_one_fault_until_it_takes_one(db: PgPool) {
    let api = Client::new(&db).await;
    let outbox = Outbox::new(&db).await;
    let smtp = Smtp::start().await;
    let mut told = 0;
    for (answers, reason) in [
        (CLOSES, "closed"),
        ("421 4.3.2", "server_refused"),
        ("454 4.7.0", "server_refused"),
        ("530 5.7.0", "credentials_refused"),
    ] {
        smtp.answers(answers);
        for _ in 0..6 {
            outbox.sends(&smtp).await;
            outbox.looks(smtp.port).await;
            outbox.clock.advance(30 * SECOND);
        }
        let entries = operation(&api).await;
        assert_eq!(kinds(&entries[told..]), ["mail_sending.fault_began"]);
        smtp.answers("");
        outbox.looks(smtp.port).await;
        assert_eq!(operation(&api).await.len(), told + 1);
        assert_eq!(outbox.sends(&smtp).await, 1);
        let entries = operation(&api).await;
        let lasted = 180 * SECOND;
        a_fault(
            &entries[told..],
            "mail_sending",
            reason,
            lasted,
            "works_again",
        );
        outbox.has_all_due().await;
        outbox.round(smtp.port).await;
        told = entries.len();
    }
}

/// A server that refuses whoever connects has answered no message: its fault begins, also with one message
/// that waits, and does not end while it answers so.
#[sqlx::test]
async fn a_server_that_refuses_the_connection_has_not_answered_a_message(db: PgPool) {
    let api = Client::new(&db).await;
    let outbox = Outbox::new(&db).await;
    let smtp = Smtp::start().await;
    smtp.refuses_all.store(true, Ordering::SeqCst);
    outbox.sends(&smtp).await;
    for _ in 0..3 {
        outbox.clock.advance(60 * SECOND);
        outbox.looks(smtp.port).await;
    }
    for _ in 0..3 {
        outbox.has_all_due().await;
        outbox.sends(&smtp).await;
        outbox.clock.advance(60 * SECOND);
    }
    let entries = operation(&api).await;
    assert_eq!(kinds(&entries), ["mail_sending.fault_began"]);
    smtp.refuses_all.store(false, Ordering::SeqCst);
    outbox.looks(smtp.port).await;
    let entries = operation(&api).await;
    let lasted = 360 * SECOND;
    a_fault(
        &entries,
        "mail_sending",
        "server_refused",
        lasted,
        "works_again",
    );
}

/// A server that takes no message without a password it was not given is told of also when only sign-in links
/// are sent; that it refuses the addresses of some is not, as anybody can ask for a link to any.
#[sqlx::test]
async fn a_server_that_wants_a_password_is_told_of_by_sign_in_links_too(db: PgPool) {
    let api = Client::new(&db).await;
    let mut outbox = Outbox::new(&db).await;
    let portal = Client::anonymous(AppState::for_tests(&db));
    outbox.clock = portal.state.session_limits.clock().clone();
    let customer = testing::customer(&db, "Oakmont").await;
    let smtp = Smtp::start().await;
    for answers in ["550 5.1.1", "530 5.7.0"] {
        assert_eq!(operation(&api).await, Vec::<Value>::new());
        smtp.answers(answers);
        for of in 0..4 {
            let address = format!("{of}-{}@oakmont.test", &answers[..3]);
            testing::requester(&db, customer, &address).await;
            ask_link(&portal, &address, "en").await;
            assert_eq!(outbox.round(smtp.port).await, 0);
            outbox.clock.advance(10 * SECOND);
        }
    }
    let entries = operation(&api).await;
    assert_eq!(kinds(&entries), ["mail_sending.fault_began"]);
    assert_eq!(entries[0]["after"]["reason"], "credentials_refused");
}

/// A password that the server refuses is tried again seldom, as many tries can lock the account; but at once
/// by a core that starts, which may have been given another.
#[sqlx::test]
async fn a_password_refused_is_seldom_tried_again(db: PgPool) {
    let api = Client::new(&db).await;
    let mut outbox = Outbox::new(&db).await;
    let smtp = Smtp::start().await;
    outbox.looks(smtp.port).await;
    assert_eq!(smtp.logins(), 0, "nothing has failed");
    smtp.refuses_the_password(true);
    for _ in 0..3 {
        outbox.sends(&smtp).await;
        outbox.clock.advance(30 * SECOND);
    }
    assert_eq!(kinds(&operation(&api).await), ["mail_sending.fault_began"]);
    let tried = smtp.logins();
    for _ in 0..60 {
        outbox.looks(smtp.port).await;
        outbox.clock.advance(60 * SECOND);
    }
    assert_eq!(smtp.logins(), tried + 2, "in an hour");

    outbox.look = Mutex::default();
    smtp.refuses_the_password(false);
    outbox.looks(smtp.port).await;
    let entries = operation(&api).await;
    let lasted = (90 + 60 * 60) * SECOND;
    let reason = "credentials_refused";
    a_fault(&entries, "mail_sending", reason, lasted, "works_again");
}

/// An add-on that takes no connection, or ends it without an answer, has one entry when that begins and one
/// when it answers again; one that refuses an event answers.
#[sqlx::test]
async fn an_add_on_that_does_not_answer_and_answers_again_has_two_entries(db: PgPool) {
    let desk = Desk::new(&db).await;
    let taker = Taker::registered(&db, "probe-monitor", &[TICKET_OPENED]).await;
    let rounds = async |of: i32| {
        for _ in 0..of {
            desk.delivers().await;
            desk.clock.advance(5 * 60 * SECOND);
        }
    };
    taker.now(Does::Refuses);
    desk.opens().await;
    rounds(6).await;
    taker.now(Does::NotAnswer);
    rounds(2).await;
    taker.now(Does::Takes);
    desk.clock.advance(HOUR);
    assert_eq!(desk.delivers().await, 1);
    assert_eq!(operation(&desk.api).await, Vec::<Value>::new());

    taker.now(Does::NotAnswer);
    desk.opens().await;
    desk.opens().await;
    rounds(2).await;
    let shown = addon(&desk.api, "probe-monitor").await;
    assert_eq!(shown["not_answering_since"], Value::Null);
    rounds(6).await;
    let entries = operation(&desk.api).await;
    assert_eq!(kinds(&entries), ["addon.fault_began"]);
    assert_eq!(entries[0]["severity"], "error");
    assert_eq!(entries[0]["concerns_name"], "probe-monitor");
    let shown = addon(&desk.api, "probe-monitor").await;
    assert_eq!(
        shown["not_answering_since"],
        entries[0]["after"]["failing_since"]
    );

    taker.now(Does::Takes);
    assert_eq!(desk.delivers().await, 2);
    let entries = operation(&desk.api).await;
    let lasted = 8 * 5 * 60 * SECOND;
    a_fault(&entries, "addon", "closed", lasted, "works_again");
    let shown = addon(&desk.api, "probe-monitor").await;
    assert_eq!(shown["not_answering_since"], Value::Null);
}

/// An add-on that is switched off has no fault: the one it had ends with the switching off, which nothing
/// says it works again for, and no other begins.
#[sqlx::test]
async fn an_add_on_that_is_switched_off_is_no_fault(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    desk.api.state.clock = desk.clock.clone();
    let taker = Taker::registered(&db, "probe-monitor", &[TICKET_OPENED]).await;
    taker.now(Does::NotAnswer);
    desk.opens().await;
    for _ in 0..4 {
        desk.delivers().await;
        desk.clock.advance(5 * 60 * SECOND);
    }
    desk.switches("probe-monitor", false).await;
    // One that was on its way when it was switched off.
    let id = "SELECT id FROM addons WHERE name = 'probe-monitor'";
    let id: Uuid = sqlx::query_scalar(id).fetch_one(&db).await.unwrap();
    for _ in 0..4 {
        desk.opens().await;
        desk.delivers().await;
        desk.clock.advance(5 * 60 * SECOND);
        let why = crate::connection_failure::ConnectionFailure::NoAnswer;
        faults::failed(&db, &desk.clock, faults::Attempted::Deliveries(id), why).await;
    }
    let entries = operation(&desk.api).await;
    let lasted = 4 * 5 * 60 * SECOND;
    a_fault(&entries, "addon", "closed", lasted, "switched_off");
    let shown = addon(&desk.api, "probe-monitor").await;
    assert_eq!(shown["not_answering_since"], Value::Null);
}

/// An add-on that receives no events is told of by the reads of its assets' states, and by the core looking
/// whether it is back once it has a fault, whoever opens the pages.
#[sqlx::test]
async fn an_add_on_without_events_is_told_of_by_the_reads_of_its_assets(db: PgPool) {
    let mut api = Client::new(&db).await;
    api.state.clock = Clock::test();
    let (url, ..) = fake_bulk_addon(|| Answer::Json(json!({"assets": []}))).await;
    let port = url::Url::parse(&url).unwrap().port().unwrap();
    let way = Way::to("127.0.0.1", port).await;
    addon_at(&db, "watchtower", &format!("http://127.0.0.1:{}", way.port)).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    supplied_asset(&db, brightfield, "SRV-01", "watchtower", "host-1").await;
    let looks = async || {
        api.get("/api/assets").await;
        api.state.clock.advance(31 * SECOND);
    };
    looks().await;
    way.cut();
    looks().await;
    way.open();
    looks().await;
    assert_eq!(operation(&api).await, Vec::<Value>::new());

    way.cut();
    for _ in 0..5 {
        looks().await;
    }
    let (client, clock) = (&api.state.addon_client, &api.state.clock);
    let look = async || crate::asset_states::look_whether_back(&db, client, clock).await;
    look().await.unwrap();
    assert_eq!(kinds(&operation(&api).await), ["addon.fault_began"]);
    way.open();
    look().await.unwrap();
    let entries = operation(&api).await;
    let lasted = 5 * 31 * SECOND;
    a_fault(&entries, "addon", "closed", lasted, "works_again");
}

/// Two reads that nobody makes another after are no beginning of a fault that comes days later: the core
/// asks by itself, and what it finds counts.
#[sqlx::test]
async fn reads_that_failed_days_ago_do_not_count_once_the_add_on_has_answered(db: PgPool) {
    let watched = Watched::new(&db, &[]).await;
    watched.taker.reads(Does::NotAnswer);
    watched.reads(2).await;
    watched.taker.reads(Does::Refuses);
    watched.looks().await;
    watched.desk.clock.advance(3 * DAY);
    watched.taker.reads(Does::NotAnswer);
    watched.reads(1).await;
    assert_eq!(watched.operation().await, Vec::<Value>::new());
    watched.looks().await;
    watched.looks().await;
    let entries = watched.operation().await;
    assert_eq!(kinds(&entries), ["addon.fault_began"]);
}

/// An add-on that receives events and has assets, `probe-monitor`.
struct Watched {
    desk: Desk,
    taker: Taker,
}

impl Watched {
    async fn new(db: &PgPool, events: &[&str]) -> Watched {
        let mut desk = Desk::new(db).await;
        desk.api.state.clock = desk.clock.clone();
        let taker = Taker::registered(db, "probe-monitor", events).await;
        let customer = testing::customer(db, "Oakmont").await;
        supplied_asset(db, customer, "SRV-01", "probe-monitor", "host-1").await;
        Watched { desk, taker }
    }

    /// An agent opens the assets so many times, each past what the core keeps of the one before.
    async fn reads(&self, times: usize) {
        for _ in 0..times {
            self.desk.api.get("/api/assets").await;
            self.desk.clock.advance(31 * SECOND);
        }
    }

    /// The core looks whether it is back.
    async fn looks(&self) {
        let state = &self.desk.api.state;
        let (db, client) = (&state.db, &state.addon_client);
        crate::asset_states::look_whether_back(db, client, &self.desk.clock)
            .await
            .unwrap();
        self.desk.clock.advance(60 * SECOND);
    }

    async fn operation(&self) -> Vec<Value> {
        operation(&self.desk.api).await
    }
}

/// An add-on that receives events and is dead has its fault also when nothing happens on any ticket: a read
/// without an answer says it.
#[sqlx::test]
async fn an_add_on_with_events_is_told_of_by_the_reads_too(db: PgPool) {
    let watched = Watched::new(&db, &[TICKET_OPENED]).await;
    watched.taker.now(Does::NotAnswer);
    watched.taker.reads(Does::NotAnswer);
    watched.reads(4).await;
    assert_eq!(kinds(&watched.operation().await), ["addon.fault_began"]);
    watched.taker.now(Does::Takes);
    watched.taker.reads(Does::Takes);
    watched.looks().await;
    let entries = watched.operation().await;
    let lasted = 4 * 31 * SECOND;
    a_fault(&entries, "addon", "closed", lasted, "works_again");
}

/// An add-on that answers the one and not the other has one fault, from when the first is not answered to when
/// both are: the answers in between do not end it and have it begin again.
#[sqlx::test]
async fn events_and_reads_that_differ_are_one_fault(db: PgPool) {
    let watched = Watched::new(&db, &[TICKET_OPENED]).await;
    let (desk, taker) = (&watched.desk, &watched.taker);
    let by_turns = async || {
        for _ in 0..5 {
            desk.opens().await;
            desk.delivers().await;
            watched.reads(1).await;
            watched.looks().await;
            // Past the wait after an event without an answer.
            desk.clock.advance(5 * 60 * SECOND);
        }
    };
    // An answer with an error is one.
    taker.now(Does::Refuses);
    taker.reads(Does::Refuses);
    by_turns().await;
    assert_eq!(watched.operation().await, Vec::<Value>::new());

    taker.now(Does::NotAnswer);
    by_turns().await;
    taker.reads(Does::NotAnswer);
    by_turns().await;
    taker.now(Does::Takes);
    by_turns().await;
    let entries = watched.operation().await;
    assert_eq!(kinds(&entries), ["addon.fault_began"]);
    let shown = addon(&desk.api, "probe-monitor").await;
    let since = &entries[0]["after"]["failing_since"];
    assert_eq!(&shown["not_answering_since"], since);

    taker.reads(Does::Takes);
    watched.looks().await;
    let entries = watched.operation().await;
    assert_eq!(kinds(&entries), ["addon.fault_began", "addon.fault_ended"]);
    assert_eq!(&entries[1]["after"]["failing_since"], since);
    by_turns().await;
    assert_eq!(watched.operation().await.len(), 2);
}

/// The fault of an add-on whose waiting events have all ended is over when it answers the core that asks it,
/// though there is nothing to deliver; while one waits, that one says it.
#[sqlx::test]
async fn the_fault_of_an_add_on_ends_also_when_no_event_waits(db: PgPool) {
    let watched = Watched::new(&db, &[TICKET_OPENED]).await;
    let (desk, taker) = (&watched.desk, &watched.taker);
    taker.now(Does::NotAnswer);
    desk.opens().await;
    for _ in 0..4 {
        desk.delivers().await;
        desk.clock.advance(5 * 60 * SECOND);
    }
    watched.looks().await;
    assert_eq!(kinds(&watched.operation().await), ["addon.fault_began"]);
    desk.clock.advance(30 * DAY);
    desk.removes().await;
    watched.looks().await;
    let mut entries = watched.operation().await;
    entries.retain(|entry| entry["kind"] != "addon.events_undelivered");
    assert_eq!(kinds(&entries), ["addon.fault_began", "addon.fault_ended"]);
}

/// The core that starts tells of a clean stop and of one that was none apart: the first has its entry, the
/// second is told by the next start, with when the core was last at work.
#[sqlx::test]
async fn a_clean_stop_and_one_that_was_not_are_told_apart(db: PgPool) {
    let api = Client::new(&db).await;
    let clock = Clock::test();
    let start = async |version| {
        Run::start(db.clone(), clock.clone(), version)
            .await
            .unwrap()
    };
    let first = start("1.2.3").await;
    clock.advance(HOUR);
    first.stop().await;
    clock.advance(HOUR);
    let mut second = start("1.2.3").await;
    clock.advance(HOUR);
    second.beat().await;
    // It is killed.
    drop(second);
    passes(&db, &clock, LOST_AFTER + SECOND).await;
    let third = start("1.3.0").await;

    let mut entries = operation(&api).await;
    // The last two are of the same instant by the tests' clock.
    entries[3..].sort_by_key(|entry| entry["kind"] == "core.started");
    assert_eq!(
        kinds(&entries),
        [
            "core.started",
            "core.stopped",
            "core.started",
            "core.stopped_unexpectedly",
            "core.started"
        ]
    );
    let severities: Vec<&str> = entries
        .iter()
        .map(|entry| entry["severity"].as_str().unwrap())
        .collect();
    assert_eq!(severities[2..4], ["informational", "warning"]);
    assert_eq!(entries[0]["after"], entries[1]["after"], "the same core");
    assert_eq!(entries[0]["after"]["version"], "1.2.3");
    let lost = &entries[3]["after"];
    assert_eq!(lost["core_id"], entries[2]["after"]["core_id"]);
    // By the database's clock.
    let last_seen = time::OffsetDateTime::now_utc() - (LOST_AFTER + SECOND);
    let told = instant(&lost["last_seen_at"]) - last_seen;
    assert!(told.abs() < 30 * SECOND, "{told}");
    assert_eq!(entries[4]["after"]["version"], "1.3.0");
    third.stop().await;
}

/// One that starts right after another was killed cannot tell yet: it does within two minutes, once.
#[sqlx::test]
async fn a_core_killed_a_moment_ago_is_told_of_a_little_later(db: PgPool) {
    let api = Client::new(&db).await;
    let clock = Clock::test();
    let start = async || {
        Run::start(db.clone(), clock.clone(), "1.2.3")
            .await
            .unwrap()
    };
    drop(start().await);
    clock.advance(SECOND);
    let mut next = start().await;
    next.beat().await;
    assert_eq!(kinds(&operation(&api).await), ["core.started"; 2]);
    for _ in 0..3 {
        passes(&db, &clock, LOST_AFTER).await;
        next.beat().await;
    }
    assert_eq!(
        kinds(&operation(&api).await)[2..],
        ["core.stopped_unexpectedly"]
    );
}

/// `by` passes for the clock of the cores and for the database's, which says when each was last seen.
async fn passes(db: &PgPool, clock: &Clock, by: Duration) {
    clock.advance(by);
    sqlx::query("UPDATE core_runs SET last_seen_at = last_seen_at - make_interval(secs => $1)")
        .bind(by.as_secs_f64())
        .execute(db)
        .await
        .unwrap();
}

/// Cores whose clocks are far apart do not take each other for lost: when each was last at work goes by one
/// clock, the database's.
#[sqlx::test]
async fn cores_whose_clocks_differ_do_not_take_each_other_for_lost(db: PgPool) {
    let api = Client::new(&db).await;
    let (one, ahead) = (Clock::test(), Clock::test());
    ahead.advance(HOUR);
    let start = async |clock: &Clock| Run::start(db.clone(), clock.clone(), "1.2.3").await;
    let (mut one, mut other) = (start(&one).await.unwrap(), start(&ahead).await.unwrap());
    for _ in 0..3 {
        one.beat().await;
        other.beat().await;
    }
    assert_eq!(kinds(&operation(&api).await), ["core.started"; 2]);
}

/// A core that was held still for minutes is told of as lost, and once: not again after it has gone on.
#[sqlx::test]
async fn a_core_is_told_of_as_lost_once(db: PgPool) {
    let api = Client::new(&db).await;
    let clock = Clock::test();
    let start = async || Run::start(db.clone(), clock.clone(), "1.2.3").await;
    let (mut held, mut other) = (start().await.unwrap(), start().await.unwrap());
    for _ in 0..3 {
        passes(&db, &clock, LOST_AFTER + SECOND).await;
        other.beat().await;
        held.beat().await;
    }
    let entries = operation(&api).await;
    let told = entries
        .iter()
        .filter(|entry| entry["kind"] == "core.stopped_unexpectedly");
    assert_eq!(told.count(), 1);
    held.stop().await;
    let entries = operation(&api).await;
    assert_eq!(kinds(&entries).last(), Some(&"core.stopped"));
}

/// Two cores at once, as when one takes the other's place: the start and the stop of each say nothing of
/// the other.
#[sqlx::test]
async fn two_cores_at_once_do_not_take_each_other_for_lost(db: PgPool) {
    let api = Client::new(&db).await;
    let clock = Clock::test();
    let mut old = Run::start(db.clone(), clock.clone(), "1.2.3")
        .await
        .unwrap();
    let mut new = Run::start(db.clone(), clock.clone(), "1.3.0")
        .await
        .unwrap();
    for _ in 0..20 {
        passes(&db, &clock, 15 * SECOND).await;
        old.beat().await;
        new.beat().await;
    }
    old.stop().await;
    passes(&db, &clock, 15 * SECOND).await;
    new.beat().await;
    let entries = operation(&api).await;
    assert_eq!(
        kinds(&entries),
        ["core.started", "core.started", "core.stopped"]
    );
    assert_eq!(entries[2]["after"]["version"], "1.2.3");
    new.stop().await;
}

/// `db` by a way that can be cut.
async fn by_a_way(db: &PgPool) -> (PgPool, Way) {
    let options = db.connect_options();
    let way = Way::to(options.get_host(), options.get_port()).await;
    let options = (*options).clone().host("127.0.0.1").port(way.port);
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(2);
    (pool.connect_with(options).await.unwrap(), way)
}

/// While the database is out of reach the core's log says so, and nothing is recorded; once it is back the
/// two entries follow, the first with the time when it began. Of two cores that found it so, one writes them,
/// and neither takes the other for lost.
#[sqlx::test]
async fn a_database_out_of_reach_is_told_of_once_it_is_back(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let api = Client::new(&db).await;
    let clock = Clock::test();
    let (reached, way) = by_a_way(&db).await;
    let mut one = Run::start(reached.clone(), clock.clone(), "1.2.3")
        .await
        .unwrap();
    let mut other = Run::start(reached, clock.clone(), "1.2.3").await.unwrap();

    way.cut();
    one.beat().await;
    way.open();
    clock.advance(15 * SECOND);
    one.beat().await;
    other.beat().await;
    way.cut();
    let first = clock.now();
    for _ in 0..40 {
        one.beat().await;
        other.beat().await;
        passes(&db, &clock, 15 * SECOND).await;
    }
    let started = ["core.started", "core.started"];
    assert_eq!(kinds(&operation(&api).await), started);
    assert!(
        logs.text().contains("the database cannot be reached"),
        "{}",
        logs.text()
    );

    way.open();
    one.beat().await;
    clock.advance(SECOND);
    one.beat().await;
    other.beat().await;
    let entries = operation(&api).await;
    assert_eq!(entries.len(), 4, "{:?}", kinds(&entries));
    let told = a_fault(
        &entries[2..],
        "database",
        "closed",
        600 * SECOND,
        "works_again",
    );
    assert_eq!(instant(&told), first);
    assert_eq!(entries[2]["severity"], "critical");
    assert_eq!(instant(&entries[2]["at"]), first + 30 * SECOND);
    one.stop().await;
    other.stop().await;
}

/// A core that stops while the database is out of reach says in its log that nobody has taken that down.
#[sqlx::test]
async fn a_stop_that_the_database_does_not_take_is_in_the_log(db: PgPool) {
    let logs = Logs::default();
    let _capture = logs.capture();
    let (reached, way) = by_a_way(&db).await;
    let run = Run::start(reached, Clock::test(), "1.2.3").await.unwrap();
    way.cut();
    run.stop().await;
    let text = logs.text();
    assert!(text.contains("recording that the core stops"), "{text}");
}

/// Another version of the core, and the migrations applied to the database, are told once, whoever applied
/// them; a new help desk is no upgrade.
#[sqlx::test(migrations = false)]
async fn an_upgrade_says_the_versions_and_the_migrations(db: PgPool) {
    let migrator = sqlx::migrate!();
    let all: Vec<i64> = migrator.iter().map(|migration| migration.version).collect();
    let last = *all.last().unwrap();
    // The last one before the migration from which a database keeps what was told of its upgrades.
    let before = 100;
    let applied = all.iter().filter(|version| **version > before).count();
    migrator.run_to(before, &db).await.unwrap();
    let clock = Clock::test();
    let core = Recording::core(&clock);

    let had = crate::migrations::apply(&db).await.unwrap();
    assert_eq!(had, Some(before));
    upgraded(&db, Recording::command_line(), "1.3.0", had, false)
        .await
        .unwrap();
    let had = crate::migrations::apply(&db).await.unwrap();
    for _ in 0..2 {
        upgraded(&db, core, "1.3.0", had, true).await.unwrap();
    }
    // A core that applied them at the same moment.
    upgraded(&db, core, "1.3.0", Some(before), true)
        .await
        .unwrap();
    // A command of another version changes nothing, and a core of it does.
    upgraded(&db, Recording::command_line(), "1.3.1", had, false)
        .await
        .unwrap();
    upgraded(&db, core, "1.3.1", had, true).await.unwrap();

    let api = Client::new(&db).await;
    let mut entries = operation(&api).await;
    entries.sort_by_key(|entry| entry["before"]["version"].is_string());
    assert_eq!(kinds(&entries), ["core.upgraded"; 2]);
    assert_eq!(entries[0]["by_whom"], "command_line");
    assert_eq!(entries[0]["before"], json!({"version": null}));
    assert_eq!(
        entries[0]["after"],
        json!({"version": "1.3.0",
               "migrations": {"first": before + 1, "last": last, "count": applied}})
    );
    assert_eq!(entries[1]["before"], json!({"version": "1.3.0"}));
    assert_eq!(entries[1]["after"], json!({"version": "1.3.1"}));
}

#[sqlx::test(migrations = false)]
async fn a_new_help_desk_is_no_upgrade(db: PgPool) {
    let clock = Clock::test();
    let had = crate::migrations::apply(&db).await.unwrap();
    assert_eq!(had, None);
    let core = Recording::core(&clock);
    upgraded(&db, core, "1.3.0", had, true).await.unwrap();
    let had = crate::migrations::apply(&db).await.unwrap();
    upgraded(&db, core, "1.3.0", had, true).await.unwrap();
    let api = Client::new(&db).await;
    assert_eq!(operation(&api).await, Vec::<Value>::new());
}

/// A setting that is missing is told of once, at the first start without it, and once when it is given; the
/// fault of what is no longer set ends.
#[sqlx::test]
async fn a_missing_setting_is_told_of_once_and_so_when_it_is_given(db: PgPool) {
    let api = Client::new(&db).await;
    let clock = Clock::test();
    let way = Way::to("127.0.0.1", 9).await;
    way.cut();
    let mut mailbox = ScriptedServer::start(vec![], None).await.mailbox();
    mailbox.port = way.port;
    for _ in 0..3 {
        read_once_at(&clock, &db, mailbox.clone()).await;
        clock.advance(30 * SECOND);
    }
    let starts = async |reads_mail: bool, no_address: bool| {
        let set = faults::Set {
            reads_mail,
            sends_mail: true,
            settings: &[
                ("HD_IMAP_URL", Setting::needed(reads_mail)),
                ("HD_MAIL_FROM", Setting::needed(!no_address)),
                ("HD_PUBLIC_URL", Setting::Given),
            ],
        };
        faults::at_startup(&db, &clock, &set).await.unwrap();
        clock.advance(SECOND);
    };
    starts(true, false).await;
    starts(false, true).await;
    starts(false, true).await;
    starts(false, false).await;
    let entries = operation(&api).await;
    let (of_mail, of_settings): (Vec<Value>, Vec<Value>) = entries
        .into_iter()
        .partition(|entry| entry["concerns"] == "mail_reading");
    a_fault(&of_mail, "mail_reading", "closed", 91 * SECOND, "not_set");
    let settings: Vec<(&str, &Value, &Value)> = of_settings
        .iter()
        .map(|entry| {
            let kind = entry["kind"].as_str().unwrap();
            (kind, &entry["after"], &entry["severity"])
        })
        .collect();
    let setting = |name: &str| json!({"setting": name});
    assert_eq!(settings.len(), 3);
    let (warning, informational) = (&json!("warning"), &json!("informational"));
    for missing in ["HD_IMAP_URL", "HD_MAIL_FROM"] {
        assert!(settings.contains(&("setting.missing", &setting(missing), warning)));
    }
    assert_eq!(
        settings[2],
        ("setting.given", &setting("HD_MAIL_FROM"), informational)
    );
}

/// A setting that nothing needs any more was not given: that has no entry, and it is told of again when it is
/// needed and missing.
#[sqlx::test]
async fn a_missing_setting_that_is_no_longer_needed_was_not_given(db: PgPool) {
    let api = Client::new(&db).await;
    let clock = Clock::test();
    let told = async |setting: Setting| {
        let set = faults::Set {
            reads_mail: true,
            sends_mail: true,
            settings: &[("HD_TRUSTED_PROXIES", setting)],
        };
        faults::at_startup(&db, &clock, &set).await.unwrap();
        clock.advance(SECOND);
        kinds(&operation(&api).await).len()
    };
    assert_eq!(told(Setting::NotNeeded).await, 0);
    assert_eq!(told(Setting::Missing).await, 1);
    assert_eq!(told(Setting::NotNeeded).await, 1);
    assert_eq!(told(Setting::Missing).await, 2);
    assert_eq!(told(Setting::Given).await, 3);
    let entries = operation(&api).await;
    assert_eq!(
        kinds(&entries),
        ["setting.missing", "setting.missing", "setting.given"]
    );
}

/// Events that end undelivered are told of for each add-on, with how many, as Administration counts them:
/// at most once a day for each, however many rounds remove some.
#[sqlx::test]
async fn events_that_ended_undelivered_are_told_of_once_a_day(db: PgPool) {
    let desk = Desk::new(&db).await;
    let taker = Taker::registered(&db, "probe-monitor", &[TICKET_OPENED]).await;
    taker.now(Does::Refuses);
    for _ in 0..3 {
        desk.opens().await;
    }
    desk.removes().await;
    assert_eq!(operation(&desk.api).await, Vec::<Value>::new());
    desk.clock.advance(30 * DAY + HOUR);
    desk.removes().await;
    desk.removes().await;
    let told = async || {
        let entries = operation(&desk.api).await;
        let kind = "addon.events_undelivered";
        let entries = entries.into_iter().filter(|entry| entry["kind"] == kind);
        entries.collect::<Vec<Value>>()
    };
    let entries = told().await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["after"], json!({"events": 3, "in_all": 3}));
    assert_eq!(entries[0]["concerns_name"], "probe-monitor");
    assert_eq!(entries[0]["severity"], "warning");

    // Made as many days ago as the clock was moved on by.
    desk.opens().await;
    desk.opens().await;
    desk.removes().await;
    let shown = addon(&desk.api, "probe-monitor").await;
    assert_eq!(shown["ended_undelivered"], 5);
    assert_eq!(told().await.len(), 1, "not twice in a day");
    desk.clock.advance(DAY);
    desk.removes().await;
    desk.removes().await;
    let entries = told().await;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1]["after"], json!({"events": 2, "in_all": 5}));
}
