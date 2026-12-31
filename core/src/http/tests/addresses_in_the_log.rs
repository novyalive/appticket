//! The core's log has no address of who an e-mail was for when the mail server's refusal quotes it: agents
//! read the refusal whole, on the ticket and in Administration.

use sqlx::PgPool;

use super::operation_in_the_record::Smtp;
use super::{Client, Logs, portal_sign_in::ask_link};
use crate::clock::Clock;
use crate::testing;
use crate::tickets::{self, TicketState};

const ADA: &str = "ada@brightfield.test";
const REFUSAL: &str = "550 5.1.1 <ada@brightfield.test>: ADA@Brightfield.test unknown,";

/// The core sends what is due through `smtp`, which refuses it: what the log says.
async fn refused(api: &mut Client, smtp: &Smtp) -> String {
    smtp.answers(REFUSAL);
    let url = format!("smtp://helpdesk:Tr0ub4dor@127.0.0.1:{}", smtp.port);
    let transport = crate::outbound::transport(&url, None).unwrap();
    let status = crate::outbound::tracker(&url).unwrap();
    api.state.mail.sending = Some(status.clone());
    let logs = Logs::default();
    let guard = logs.capture();
    let sent = crate::outbound::deliver_due(
        &api.state.db,
        &transport,
        api.state.session_limits.clock(),
        Some(&status),
    )
    .await
    .unwrap();
    drop(guard);
    assert_eq!(sent, 0);
    logs.text()
}

fn assert_masked(log: &str) {
    assert!(log.contains("5.1.1 <***>: *** unknown,"), "{log}");
    assert!(!log.to_lowercase().contains("brightfield.test"), "{log}");
}

#[sqlx::test]
async fn a_refused_reply_is_whole_for_agents_only(db: PgPool) {
    let brightfield = testing::customer(&db, "Brightfield").await;
    let ada = testing::requester(&db, brightfield, ADA).await;
    let author = testing::agent(&db, "lena@northgate.test").await;
    let number = testing::ticket(&db, brightfield, Some(ada), "1@brightfield.test").await;
    let reply = tickets::Reply {
        author,
        body: "Restart it.",
        then: TicketState::Waiting,
        works: true,
        removals: None,
    };
    let (clock, sender) = (Clock::system(), testing::sender());
    tickets::reply(&db, &clock, &sender, number, &reply, None)
        .await
        .unwrap();
    let mut api = Client::new(&db).await;
    let log = refused(&mut api, &Smtp::start().await).await;
    assert!(log.contains("could not send a message"), "{log}");
    assert_masked(&log);

    let whole = REFUSAL.trim_start_matches("550 ");
    let ticket = api.get(&format!("/api/tickets/{number}")).await;
    let timeline = ticket["timeline"].as_array().unwrap();
    let reply = timeline.iter().find(|m| m["direction"] == "outbound");
    let mail = api.get("/api/admin/mail").await;
    for shown in [
        &reply.unwrap()["last_error"],
        &mail["outbox"]["failing"][0]["last_error"],
        &mail["sending"]["last_error"],
    ] {
        assert!(shown.as_str().unwrap().contains(whole), "{shown}");
    }
}

#[sqlx::test]
async fn a_refused_link_to_the_portal_is_whole_for_agents_only(db: PgPool) {
    let brightfield = testing::customer(&db, "Brightfield").await;
    testing::requester(&db, brightfield, ADA).await;
    let mut api = Client::new(&db).await;
    ask_link(&Client::anonymous(api.state.clone()), ADA, "en").await;
    let log = refused(&mut api, &Smtp::start().await).await;
    assert!(log.contains("could not send a sign-in link"), "{log}");
    assert_masked(&log);
    let mail = api.get("/api/admin/mail").await;
    let shown = mail["sending"]["last_error"].as_str().unwrap();
    assert!(
        shown.contains(REFUSAL.trim_start_matches("550 ")),
        "{shown}"
    );
}
