//! A mailbox that its mail server numbers anew, by a new UIDVALIDITY: the core reads it from the start again,
//! and skips what arrived before the latest message it had read. Of that instant, and after it, the
//! identifiers tell. All it keeps of its reading is how far it went and that one instant.

use serde_json::Value;
use sqlx::PgPool;

use super::inbound_mail_limits::{Fault, SHORT, ScriptedServer, Served, read_once, read_once_at};
use super::{Client, Logs, before_the_upgrade};
use crate::testing;

const NOON: &str = "17-Jul-2026 12:00:00 +0000";
const ONE_O_CLOCK: &str = "17-Jul-2026 13:00:00 +0000";
const TWO_O_CLOCK: &str = "17-Jul-2026 14:00:00 +0000";
const THREE_O_CLOCK: &str = "17-Jul-2026 15:00:00 +0000";

/// An e-mail from nobody the help desk knows, which waits in the inbox, with the identifier `subject`.
fn mail(subject: &str) -> String {
    format!(
        "Message-ID: <{subject}@example.com>\r\n{}",
        nameless(subject)
    )
}

/// One without an identifier.
fn nameless(subject: &str) -> String {
    format!("From: Otto <otto@example.com>\r\nSubject: {subject}\r\n\r\nIt jams.\r\n")
}

/// The help desk and its mailbox.
struct Desk {
    db: PgPool,
    agent: Client,
    mailbox: Served,
}

impl Desk {
    async fn new(db: &PgPool) -> Desk {
        Desk {
            db: db.clone(),
            agent: Client::new(db).await,
            mailbox: Served {
                uid_validity: 7,
                messages: Vec::new(),
            },
        }
    }

    fn arrives(&mut self, at: &str, raw: String) {
        self.mailbox.messages.push((at.to_owned(), raw));
    }

    /// The server numbers the mailbox anew, with these messages, in this order.
    fn numbered_anew(&mut self, messages: &[(&str, String)]) {
        self.mailbox.uid_validity += 1;
        self.mailbox.messages = messages
            .iter()
            .map(|(at, raw)| ((*at).to_owned(), raw.clone()))
            .collect();
    }

    /// Reads the mailbox once: what the server was asked for, and why it failed.
    async fn reads_with(&self, fault: Option<Fault>) -> (Vec<String>, Option<String>) {
        let server = ScriptedServer::serving(self.mailbox.clone(), fault).await;
        let activity = read_once(&self.db, server.mailbox()).await;
        (server.fetches(), activity.last_error)
    }

    async fn reads(&self) -> Vec<String> {
        let (fetches, error) = self.reads_with(None).await;
        assert_eq!(error, None);
        fetches
    }

    /// The subjects of the messages in the inbox, by name.
    async fn inbox(&self) -> Vec<String> {
        let inbox = self.agent.get("/api/inbox").await;
        let subject = |message: &Value| message["subject"].as_str().unwrap().to_owned();
        let mut subjects: Vec<String> = inbox.as_array().unwrap().iter().map(subject).collect();
        subjects.sort_unstable();
        subjects
    }

    /// Reads the mailbox once: what the log says of messages skipped, one line for each time it does. It
    /// never says who wrote.
    async fn reads_saying(&self, fault: Option<Fault>) -> Vec<String> {
        let logs = Logs::default();
        let guard = logs.capture();
        let (_, error) = self.reads_with(fault).await;
        drop(guard);
        assert_eq!(error.is_some(), fault.is_some(), "{error:?}");
        let text = logs.text();
        assert!(!text.contains("example.com"), "{text}");
        let skipped = |line: &&str| line.contains("messages skipped");
        text.lines().filter(skipped).map(str::to_owned).collect()
    }

    /// The messages with these subjects lose their identifiers, as anonymised ones do.
    async fn forgets_the_identifiers_of(&self, subjects: &[&str]) {
        sqlx::query("UPDATE messages SET rfc_message_id = NULL WHERE subject = ANY($1)")
            .bind(subjects)
            .execute(&self.db)
            .await
            .unwrap();
    }
}

/// Those that arrived before the latest one read are skipped, whether their identifiers are known, no longer
/// here, or never were; those that arrived since are stored, and the next read goes on after them. The log
/// says once how many were skipped by that alone, and nothing else of them.
#[sqlx::test]
async fn a_message_read_before_is_not_stored_again_and_a_later_one_is(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    desk.arrives(NOON, mail("a"));
    desk.arrives(NOON, nameless("b"));
    desk.arrives(NOON, mail("known"));
    desk.arrives(ONE_O_CLOCK, mail("c"));
    desk.reads().await;
    desk.forgets_the_identifiers_of(&["a"]).await;

    let there = [
        (TWO_O_CLOCK, mail("d")),
        (ONE_O_CLOCK, mail("c")),
        (NOON, mail("known")),
        (NOON, mail("a")),
        (NOON, nameless("b")),
    ];
    desk.numbered_anew(&there);
    let said = desk.reads_saying(None).await;
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("messages=2"), "{said:?}");
    assert_eq!(desk.inbox().await, ["a", "b", "c", "d", "known"]);

    // With nothing new there is nothing to say, and what comes then is read as ever, whatever its date.
    assert_eq!(desk.reads_saying(None).await, Vec::<String>::new());
    desk.arrives(NOON, mail("moved later"));
    assert_eq!(
        desk.reads().await,
        [
            "6:* (UID RFC822.SIZE)",
            "6:6 (UID INTERNALDATE)",
            "6 (UID BODY.PEEK[])",
        ]
    );
    assert_eq!(
        desk.inbox().await,
        ["a", "b", "c", "d", "known", "moved later"]
    );
}

/// At the very instant of the latest message read, which has whole seconds, another may have arrived after
/// the reading: the identifiers tell, and one that is not known here is stored.
#[sqlx::test]
async fn messages_of_the_instant_of_the_last_reading_are_told_by_their_identifiers(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    desk.arrives(NOON, mail("a"));
    desk.arrives(NOON, mail("b"));
    desk.reads().await;
    desk.numbered_anew(&[
        (NOON, mail("c")),
        (NOON, mail("b")),
        (NOON, nameless("d")),
        (NOON, mail("a")),
    ]);
    assert_eq!(desk.reads_saying(None).await, Vec::<String>::new());
    assert_eq!(desk.inbox().await, ["a", "b", "c", "d"]);

    // One read before that is gone from the mailbox makes no other look read.
    desk.numbered_anew(&[(NOON, mail("e")), (NOON, mail("a"))]);
    desk.reads().await;
    assert_eq!(desk.inbox().await, ["a", "b", "c", "d", "e"]);

    // One whose identifier is no longer here cannot be told from a new one: stored again, rather than the
    // new one never.
    desk.forgets_the_identifiers_of(&["a", "b", "c", "d"]).await;
    desk.numbered_anew(&[(NOON, mail("a"))]);
    desk.reads().await;
    assert_eq!(desk.inbox().await, ["a", "a", "b", "c", "d", "e"]);
}

/// A message moved into the mailbox with an old date while the server numbered it anew is taken for one read
/// before: the log says that there was one. One whose instant the server does not say is told by its
/// identifier.
#[sqlx::test]
async fn a_message_moved_there_meanwhile_with_an_old_date_is_told_of(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    desk.arrives(ONE_O_CLOCK, mail("a"));
    desk.reads().await;
    desk.numbered_anew(&[
        (ONE_O_CLOCK, mail("a")),
        (NOON, mail("moved")),
        ("some day", mail("undated")),
    ]);
    let said = desk.reads_saying(None).await;
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("messages=1"), "{said:?}");
    assert_eq!(desk.inbox().await, ["a", "undated"]);
}

/// What comes after the mailbox was found numbered anew is new, whatever its date: also when there was
/// nothing in it then.
#[sqlx::test]
async fn what_comes_into_a_mailbox_numbered_anew_while_empty_is_read(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    desk.arrives(ONE_O_CLOCK, mail("a"));
    desk.reads().await;
    desk.numbered_anew(&[]);
    desk.reads().await;
    desk.arrives(NOON, mail("b"));
    desk.reads().await;
    assert_eq!(desk.inbox().await, ["a", "b"]);
}

/// The core stops while it reads the mailbox again, after a message later than those it had read: the next
/// read goes on from there with the same instant, and so does one after the server numbered it anew again.
#[sqlx::test]
async fn reading_again_goes_on_after_an_interruption(db: PgPool) {
    let later = Fault::Refuses {
        uid: 3,
        items: "BODY.PEEK[]",
        why: "[UNAVAILABLE] later",
    };
    let mut desk = Desk::new(&db).await;
    desk.arrives(NOON, mail("a"));
    desk.arrives(NOON, mail("a2"));
    desk.arrives(ONE_O_CLOCK, mail("b"));
    desk.reads().await;
    desk.forgets_the_identifiers_of(&["a", "a2"]).await;
    let there = [
        (NOON, mail("a")),
        (THREE_O_CLOCK, mail("d")),
        (TWO_O_CLOCK, mail("c")),
        (NOON, mail("a2")),
        (ONE_O_CLOCK, mail("b")),
    ];
    for _ in 0..2 {
        desk.numbered_anew(&there);
        assert!(desk.reads_with(Some(later)).await.1.is_some());
        assert_eq!(desk.inbox().await, ["a", "a2", "b", "d"]);
    }
    desk.reads().await;
    assert_eq!(desk.inbox().await, ["a", "a2", "b", "c", "d"]);
    // It is all read: from now on the instant is that of the latest.
    desk.forgets_the_identifiers_of(&["a", "a2", "b", "c"])
        .await;
    desk.numbered_anew(&there);
    desk.reads().await;
    assert_eq!(desk.inbox().await, ["a", "a2", "b", "c", "d"]);
}

/// A message dated in the future does not make those that arrive before that date look read.
#[sqlx::test]
async fn a_date_in_the_future_does_not_cut_later_mail(db: PgPool) {
    let clock = crate::clock::Clock::test();
    let arrival = |at: time::OffsetDateTime| {
        let month = &at.month().to_string()[..3];
        let (hour, minute, second) = at.to_hms();
        format!(
            "{:02}-{month}-{} {hour:02}:{minute:02}:{second:02} +0000",
            at.day(),
            at.year()
        )
    };
    let hour = std::time::Duration::from_secs(3600);
    let mut desk = Desk::new(&db).await;
    let now = clock.now();
    let there = [
        (arrival(now + 100_000 * hour), mail("future")),
        (arrival(now - hour), mail("a")),
        (arrival(now), mail("same instant")),
        (arrival(now + hour), mail("later")),
    ];
    let reads = async |desk: &Desk| {
        let server = ScriptedServer::serving(desk.mailbox.clone(), None).await;
        let activity = read_once_at(&clock, &desk.db, server.mailbox()).await;
        assert_eq!(activity.last_error, None);
    };
    desk.mailbox.messages = there[..2].to_vec();
    reads(&desk).await;
    desk.mailbox.messages = there.to_vec();
    desk.mailbox.uid_validity += 1;
    clock.advance(2 * hour);
    reads(&desk).await;
    assert_eq!(desk.inbox().await, ["a", "future", "later", "same instant"]);
}

/// A server that refuses to say when messages arrived, or says NIL, which the IMAP client does not expect,
/// still has them read, once each while their identifiers are here: also when it is asked for the latest one
/// read, and when it numbered the mailbox anew.
#[sqlx::test]
async fn a_server_that_does_not_say_when_messages_arrived_is_read(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    for fault in [Fault::NoArrivals, Fault::RefusesArrivals] {
        sqlx::raw_sql("DELETE FROM messages; DELETE FROM mailbox_cursors")
            .execute(&db)
            .await
            .unwrap();
        desk.numbered_anew(&[(NOON, mail("a"))]);
        assert_eq!(desk.reads_with(Some(fault)).await.1, None);
        desk.arrives(ONE_O_CLOCK, mail("b"));
        assert_eq!(desk.reads_with(Some(fault)).await.1, None);
        desk.mailbox.uid_validity += 1;
        desk.arrives(TWO_O_CLOCK, mail("c"));
        assert_eq!(desk.reads_with(Some(fault)).await.1, None);
        assert_eq!(desk.inbox().await, ["a", "b", "c"]);
        // Asked once of a mailbox read before the upgrade, and no more.
        sqlx::query("UPDATE mailbox_cursors SET account = NULL")
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(desk.reads_with(Some(fault)).await.1, None);
        assert_eq!(desk.reads().await, ["4:* (UID RFC822.SIZE)"]);
    }
}

/// While messages read before are looked for, a server that breaks off or refuses is asked again at the next
/// read: without their instants, those whose identifiers are gone would be stored again.
#[sqlx::test]
async fn a_server_that_breaks_off_while_it_is_read_again_is_asked_again(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    desk.arrives(NOON, mail("a"));
    desk.arrives(ONE_O_CLOCK, mail("b"));
    desk.reads().await;
    desk.forgets_the_identifiers_of(&["a"]).await;
    desk.mailbox.uid_validity += 1;
    for fault in [Fault::BreaksOffAtArrivals, Fault::RefusesArrivals] {
        assert!(desk.reads_with(Some(fault)).await.1.is_some());
    }
    desk.reads().await;
    assert_eq!(desk.inbox().await, ["a", "b"]);
}

/// It is asked so for an hour, whether it refuses, breaks off or says nothing, also when the core starts again
/// or the mailbox is numbered anew once more meanwhile. Then the mail is read by the identifiers.
#[sqlx::test]
async fn a_server_that_goes_on_without_the_instants_holds_the_mail_for_an_hour(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    for fault in [
        Fault::RefusesArrivals,
        Fault::BreaksOffAtArrivals,
        Fault::SilentAt("UID FETCH 1:3 (UID INTERNALDATE"),
    ] {
        sqlx::raw_sql("DELETE FROM messages; DELETE FROM mailbox_cursors")
            .execute(&db)
            .await
            .unwrap();
        let clock = crate::clock::Clock::test();
        let reads = async |desk: &Desk| {
            let server = ScriptedServer::serving(desk.mailbox.clone(), Some(fault)).await;
            let mut config = server.mailbox();
            config.timeouts.silence = SHORT;
            read_once_at(&clock, &desk.db, config).await.last_error
        };
        desk.numbered_anew(&[(NOON, mail("a")), (ONE_O_CLOCK, mail("b"))]);
        desk.reads().await;
        desk.forgets_the_identifiers_of(&["a"]).await;
        desk.arrives(TWO_O_CLOCK, mail("c"));
        for _ in 0..2 {
            desk.mailbox.uid_validity += 1;
            let error = reads(&desk).await;
            let said = error.as_deref().unwrap_or_default();
            assert!(said.contains("when the messages arrived"), "{error:?}");
            assert_eq!(desk.inbox().await, ["a", "b"]);
            clock.advance(std::time::Duration::from_secs(30 * 60));
        }
        assert_eq!(reads(&desk).await, None);
        assert_eq!(desk.inbox().await, ["a", "a", "b", "c"]);
        // The next time it is numbered anew, the hour is a new one.
        desk.mailbox.uid_validity += 1;
        assert!(reads(&desk).await.is_some());
    }
}

/// An answer that cannot be read is no reason to wait, and the log does not quote it, as it says who wrote.
#[sqlx::test]
async fn an_answer_about_the_instants_that_cannot_be_read_is_not_quoted(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    desk.arrives(NOON, mail("a"));
    desk.reads().await;
    desk.mailbox.uid_validity += 1;
    desk.arrives(ONE_O_CLOCK, mail("b"));
    let logs = Logs::default();
    let guard = logs.capture();
    let (_, error) = desk.reads_with(Some(Fault::GarblesArrivals)).await;
    drop(guard);
    assert_eq!(error, None);
    assert_eq!(desk.inbox().await, ["a", "b"]);
    let text = logs.text();
    assert!(
        text.contains("did not say when the messages arrived"),
        "{text}"
    );
    assert!(!text.contains("example.com"), "{text}");
}

/// A message skipped is counted once, also when the reading was interrupted after it.
#[sqlx::test]
async fn messages_skipped_are_counted_once(db: PgPool) {
    let later = Fault::Refuses {
        uid: 3,
        items: "BODY.PEEK[]",
        why: "[UNAVAILABLE] later",
    };
    let mut desk = Desk::new(&db).await;
    desk.arrives(NOON, nameless("a"));
    desk.arrives(NOON, nameless("a2"));
    desk.arrives(ONE_O_CLOCK, mail("b"));
    desk.reads().await;
    desk.numbered_anew(&[
        (NOON, nameless("a")),
        (TWO_O_CLOCK, mail("c")),
        (TWO_O_CLOCK, mail("d")),
        (NOON, nameless("a2")),
    ]);
    for fault in [Some(later), None] {
        let said = desk.reads_saying(fault).await;
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].contains("messages=1 ") || said[0].ends_with("messages=1"),
            "{said:?}"
        );
    }
    assert_eq!(desk.reads_saying(None).await, Vec::<String>::new());
}

/// The mail that a first read left alone stays so once the mailbox is numbered anew, as does a discarded
/// message, and one whose text was not kept.
#[sqlx::test]
async fn what_was_left_alone_or_discarded_stays_so(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    desk.arrives(NOON, mail("before the help desk"));
    desk.arrives(ONE_O_CLOCK, mail("the last before it"));
    let reads = async |desk: &Desk| {
        let server = ScriptedServer::serving(desk.mailbox.clone(), None).await;
        let mut config = server.mailbox();
        config.import_existing = false;
        config.max_message_bytes = 1024;
        assert_eq!(read_once(&desk.db, config).await.last_error, None);
    };
    reads(&desk).await;
    desk.arrives(TWO_O_CLOCK, mail("discarded"));
    desk.arrives(
        TWO_O_CLOCK,
        format!("{}{}", mail("large"), "x".repeat(1024)),
    );
    desk.arrives(TWO_O_CLOCK, "Subject: no sender\r\n\r\nIt jams.\r\n".into());
    desk.arrives(THREE_O_CLOCK, mail("last"));
    reads(&desk).await;
    let inbox = desk.agent.get("/api/inbox").await;
    let discard = format!("/api/inbox/{}/discard", inbox[0]["id"].as_str().unwrap());
    let (status, _) = desk.agent.call("POST", &discard, None).await;
    assert_eq!(status, axum::http::StatusCode::NO_CONTENT);
    let left = ["(unreadable message)", "large", "last"];
    assert_eq!(desk.inbox().await, left);

    desk.forgets_the_identifiers_of(&["discarded", "large"])
        .await;
    desk.mailbox.uid_validity += 1;
    reads(&desk).await;
    assert_eq!(desk.inbox().await, left);
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM messages")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(stored, 4);
}

/// The first read, which leaves alone the mail already there, learns from the last of it when it arrived:
/// also when nothing came before the mailbox was numbered anew. What arrived in that very second is stored
/// then, as its identifier is not known.
#[sqlx::test]
async fn a_mailbox_numbered_anew_right_after_its_first_read_is_left_alone_but_for_its_last_second(
    db: PgPool,
) {
    let mut desk = Desk::new(&db).await;
    desk.arrives(NOON, mail("old"));
    desk.arrives(NOON, mail("old too"));
    desk.arrives(ONE_O_CLOCK, mail("the last"));
    let server = ScriptedServer::serving(desk.mailbox.clone(), None).await;
    let mut config = server.mailbox();
    config.import_existing = false;
    read_once(&db, config).await;
    assert_eq!(server.fetches(), ["1:3 (UID INTERNALDATE)"]);
    desk.arrives(TWO_O_CLOCK, mail("new"));
    desk.mailbox.uid_validity += 1;
    desk.reads().await;
    assert_eq!(desk.inbox().await, ["new", "the last"]);
}

/// A database as an installation of before the upgrade leaves it, having read "a" and "b".
async fn upgraded(db: &PgPool) -> Desk {
    let migrator = before_the_upgrade(db, "original not stored").await;
    sqlx::query("INSERT INTO mailbox_cursors VALUES ('INBOX', 7, 2)")
        .execute(db)
        .await
        .unwrap();
    for subject in ["a", "b"] {
        let id = testing::inbox_message(db, "otto@example.com").await;
        sqlx::query(
            "UPDATE messages SET subject = $2, rfc_message_id = $2 || '@example.com' WHERE id = $1",
        )
        .bind(id)
        .bind(subject)
        .execute(db)
        .await
        .unwrap();
    }
    migrator.run(db).await.unwrap();
    let mut desk = Desk::new(db).await;
    desk.arrives(NOON, mail("a"));
    desk.arrives(ONE_O_CLOCK, mail("b"));
    desk
}

/// At its first read an upgraded installation asks once when the latest message it had read arrived.
#[sqlx::test(migrations = false)]
async fn an_upgraded_installation_learns_when_the_latest_message_arrived(db: PgPool) {
    let mut desk = upgraded(&db).await;
    assert_eq!(
        desk.reads().await,
        ["3:* (UID RFC822.SIZE)", "1:2 (UID INTERNALDATE)"]
    );
    assert_eq!(desk.reads().await, ["3:* (UID RFC822.SIZE)"]);
    desk.forgets_the_identifiers_of(&["a"]).await;
    desk.mailbox.uid_validity = 8;
    desk.arrives(TWO_O_CLOCK, mail("c"));
    desk.reads().await;
    assert_eq!(desk.inbox().await, ["a", "b", "c"]);
}

/// Numbered anew before that read, the mailbox is told by the identifiers, which are all there still: also
/// one that came with an old date.
#[sqlx::test(migrations = false)]
async fn a_mailbox_numbered_anew_before_the_first_read_after_the_upgrade_loses_nothing(db: PgPool) {
    let mut desk = upgraded(&db).await;
    desk.mailbox.uid_validity = 8;
    desk.arrives(NOON, mail("c"));
    desk.reads().await;
    assert_eq!(desk.inbox().await, ["a", "b", "c"]);
    // From then on the instant is known.
    desk.forgets_the_identifiers_of(&["a", "c"]).await;
    desk.mailbox.uid_validity = 9;
    desk.reads().await;
    assert_eq!(desk.inbox().await, ["a", "b", "c"]);
}

/// Another account's mailbox is not one read before: what arrived there earlier is read. The same mailbox,
/// with the numbers it had, whose user name is written in another way goes on where it was.
#[sqlx::test]
async fn another_account_s_mailbox_is_read_whole(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    desk.arrives(NOON, mail("a"));
    desk.arrives(TWO_O_CLOCK, mail("b"));
    desk.reads().await;
    let reads_as = async |desk: &Desk, user: &str| {
        let server = ScriptedServer::serving(desk.mailbox.clone(), None).await;
        let mut config = server.mailbox();
        config.user = user.into();
        assert_eq!(read_once(&desk.db, config).await.last_error, None);
    };
    // Nothing came since: only the name changes.
    reads_as(&desk, "helpdesk@example.com").await;
    desk.forgets_the_identifiers_of(&["a"]).await;
    desk.mailbox.uid_validity += 1;
    reads_as(&desk, "helpdesk@example.com").await;
    assert_eq!(desk.inbox().await, ["a", "b"]);

    desk.numbered_anew(&[(NOON, mail("c")), (ONE_O_CLOCK, nameless("d"))]);
    reads_as(&desk, "support").await;
    assert_eq!(desk.inbox().await, ["a", "b", "c", "d"]);
}

/// Of its reading the core keeps how far it went, instants and the user name of its own account: nothing of
/// who wrote.
#[sqlx::test]
async fn what_is_kept_of_the_reading_says_nothing_of_who_wrote(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    desk.arrives(NOON, mail("a"));
    desk.reads().await;
    let kept: Value = sqlx::query_scalar("SELECT to_jsonb(c) FROM mailbox_cursors c")
        .fetch_one(&db)
        .await
        .unwrap();
    let mut names: Vec<_> = kept.as_object().unwrap().keys().cloned().collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "account",
            "arrival_so_far",
            "arrivals_awaited_since",
            "last_uid",
            "latest_arrival",
            "mailbox",
            "numbered_anew_to",
            "uidvalidity"
        ]
    );
    assert!(!kept.to_string().contains("example.com"), "{kept}");
}
