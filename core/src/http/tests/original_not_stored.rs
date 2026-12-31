//! An e-mail leaves in the database what agents see of it, and not its original, which is only in the
//! mailbox. One kept without its text says why, for the reader's language, and one stored with its original
//! before the upgrade keeps it.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::inbound_mail_limits::{Fault, ScriptedServer, read_once};
use super::{Client, before_the_upgrade};
use crate::testing;

const ADA: &str = "ada@brightfield.test";

/// Reads a mailbox that has `messages` only.
async fn reads(db: &PgPool, messages: Vec<String>, max_message_bytes: u64, fault: Option<Fault>) {
    let server = ScriptedServer::start(messages, fault).await;
    let mut config = server.mailbox();
    config.max_message_bytes = max_message_bytes;
    assert_eq!(read_once(db, config).await.last_error, None);
}

/// The e-mail opens its ticket with its sender, subject and text, and what comes with it, the attachment and
/// the HTML, is nowhere in the database.
#[sqlx::test]
async fn an_e_mail_with_an_attachment_leaves_no_original(db: PgPool) {
    let agent = Client::new(&db).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    testing::requester(&db, brightfield, ADA).await;
    let raw = format!(
        "From: Ada Ferrini <{ADA}>\r\nMessage-ID: <1@brightfield.test>\r\nSubject: Printer jams\r\n\
         X-Origin: a-header\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
         --b\r\nContent-Type: text/plain\r\n\r\nSee the picture.\r\n\
         --b\r\nContent-Type: text/html\r\n\r\n<p class=in-the-html>See the picture.</p>\r\n\
         --b\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=pages.csv\r\n\r\n\
         in-the-attachment\r\n--b--\r\n"
    );
    reads(&db, vec![raw], 1024 * 1024, None).await;

    let number: i64 = sqlx::query_scalar("SELECT number FROM tickets")
        .fetch_one(&db)
        .await
        .unwrap();
    let ticket = agent.get(&format!("/api/tickets/{number}")).await;
    assert_eq!(ticket["title"], "Printer jams");
    let message = &ticket["timeline"][0];
    for (field, value) in [
        ("from_address", json!(ADA)),
        ("from_name", json!("Ada Ferrini")),
        ("subject", json!("Printer jams")),
        ("automatic", json!(false)),
        ("text_not_kept", Value::Null),
    ] {
        assert_eq!(message[field], value, "{field}");
    }
    let text = message["body_text"].as_str().unwrap();
    assert!(text.starts_with("See the picture."), "{text}");

    let original: Option<Vec<u8>> = sqlx::query_scalar("SELECT raw FROM messages")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(original, None);
    let stored: String = sqlx::query_scalar(
        "SELECT (SELECT string_agg(to_jsonb(m)::text, '') FROM messages m)
                || coalesce((SELECT string_agg(to_jsonb(e)::text, '') FROM events e), '')",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    for gone in ["a-header", "in-the-html", "in-the-attachment", "pages.csv"] {
        assert!(!stored.contains(gone), "{gone}");
    }
}

/// Why the text is not there comes apart from the text, for the page to say it in the agent's language: in
/// the inbox, in its list and on the message alone, and on a ticket. The text itself says it in English.
#[sqlx::test]
async fn a_message_kept_without_its_text_says_why(db: PgPool) {
    let agent = Client::new(&db).await;
    let from = |sender: &str, id: &str, body: &str| {
        format!("{sender}Message-ID: <{id}@example.com>\r\nSubject: {id}\r\n\r\n{body}")
    };
    let otto = "From: otto@example.com\r\n";
    let large = from(otto, "large", "");
    let large = format!("{large}{}", "x".repeat(3072 - large.len()));
    let messages = vec![
        large,
        from(otto, "refused", "It jams."),
        from("", "no sender", "It jams."),
        from(otto, "read", "It jams."),
    ];
    let refused = Fault::Refuses {
        uid: 2,
        items: "BODY.PEEK[]",
        why: "[EXPUNGEISSUED] no",
    };
    reads(&db, messages, 2048, Some(refused)).await;

    let inbox = agent.get("/api/inbox").await;
    let expected = [
        (
            json!({"why": "too_large", "size": 3072}),
            "[This message was too large to read (3.0 KiB).]",
        ),
        (
            json!({"why": "not_given"}),
            "[This message could not be read: the mail server did not give it.]",
        ),
        (
            json!({"why": "unreadable"}),
            "[This message could not be read.]",
        ),
        (Value::Null, "It jams."),
    ];
    assert_eq!(inbox.as_array().unwrap().len(), expected.len());
    for (listed, (why, text)) in inbox.as_array().unwrap().iter().zip(&expected) {
        assert_eq!(
            (&listed["text_not_kept"], &listed["preview"]),
            (why, &json!(text))
        );
        let alone = format!("/api/inbox/{}", listed["id"].as_str().unwrap());
        let alone = agent.get(&alone).await;
        assert_eq!(
            (&alone["text_not_kept"], &alone["body_text"]),
            (why, &json!(text))
        );
    }

    // Attached to a ticket, it says so there.
    let brightfield = testing::customer(&db, "Brightfield").await;
    let number = testing::ticket(&db, brightfield, None, "1@brightfield.test").await;
    let attach = format!("/api/inbox/{}/attach", inbox[0]["id"].as_str().unwrap());
    let (status, answer) = agent
        .call("POST", &attach, Some(json!({"ticket_number": number})))
        .await;
    assert!(status.is_success(), "{answer}");
    let ticket = agent.get(&format!("/api/tickets/{number}")).await;
    let on_ticket = ticket["timeline"].as_array().unwrap();
    let on_ticket = on_ticket.iter().find(|m| m["subject"] == "large").unwrap();
    assert_eq!(on_ticket["text_not_kept"], expected[0].0);
}

/// The upgrade leaves the originals there are as they are, and the messages kept without their text before
/// it say why as the later ones do. A message whose sender wrote the same words among others is left alone.
#[sqlx::test(migrations = false)]
async fn the_upgrade_leaves_the_originals_stored(db: PgPool) {
    let migrator = before_the_upgrade(&db, "original not stored").await;
    let only_headers = "Only its headers were kept.";
    let texts = [
        (
            format!("[This message was too large to read (31.4 MiB). {only_headers}]"),
            "otto@example.com",
            json!({"why": "too_large", "size": 32_925_286}),
        ),
        (
            "[This message was too large to read (900 bytes).]".into(),
            "(unreadable)",
            json!({"why": "too_large", "size": 900}),
        ),
        (
            format!(
                "[This message could not be read: the mail server did not give it. {only_headers}]"
            ),
            "otto@example.com",
            json!({"why": "not_given"}),
        ),
        (String::new(), "(unreadable)", json!({"why": "unreadable"})),
        (String::new(), "otto@example.com", Value::Null),
        (
            "> [This message was too large to read (900 bytes).]".into(),
            "otto@example.com",
            Value::Null,
        ),
    ];
    for (text, from, _) in &texts {
        let id = testing::inbox_message(&db, from).await;
        sqlx::query("UPDATE messages SET body_text = $2, raw = convert_to($2 || 'original', 'UTF8') WHERE id = $1")
            .bind(id)
            .bind(text)
            .execute(&db)
            .await
            .unwrap();
    }
    let originals = "SELECT convert_from(raw, 'UTF8') FROM messages ORDER BY created_at";
    let before: Vec<String> = sqlx::query_scalar(originals).fetch_all(&db).await.unwrap();
    let table = "SELECT pg_relation_filenode('messages')::bigint";
    let written: i64 = sqlx::query_scalar(table).fetch_one(&db).await.unwrap();

    migrator.run(&db).await.unwrap();
    let after: Vec<String> = sqlx::query_scalar(originals).fetch_all(&db).await.unwrap();
    assert_eq!(before.len(), texts.len());
    assert_eq!(after, before);
    let same: i64 = sqlx::query_scalar(table).fetch_one(&db).await.unwrap();
    assert_eq!(same, written, "the table was written anew");
    let agent = Client::new(&db).await;
    let inbox = agent.get("/api/inbox").await;
    let inbox = inbox.as_array().unwrap();
    assert_eq!(inbox.len(), texts.len());
    for (listed, (text, _, why)) in inbox.iter().zip(&texts) {
        assert_eq!(
            (&listed["text_not_kept"], &listed["preview"]),
            (why, &json!(text))
        );
    }
}

/// The database takes no reason of another form: without the reason, or with a size where there is none.
#[sqlx::test]
async fn why_a_text_was_not_kept_is_complete(db: PgPool) {
    let id = testing::inbox_message(&db, "otto@example.com").await;
    let set = async |why: Value| {
        sqlx::query("UPDATE messages SET text_not_kept = $2 WHERE id = $1")
            .bind(id)
            .bind(why)
            .execute(&db)
            .await
            .is_ok()
    };
    for wrong in [
        json!({}),
        json!({"size": 3}),
        json!({"why": null}),
        json!({"why": "too_large"}),
        json!({"why": "unreadable", "size": 3}),
        json!({"why": "other"}),
    ] {
        assert!(!set(wrong.clone()).await, "{wrong}");
    }
    assert!(set(json!({"why": "too_large", "size": 3})).await);
}
