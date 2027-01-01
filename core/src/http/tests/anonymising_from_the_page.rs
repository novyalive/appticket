//! Anonymising a requester through the API, as from their page (docs/domain-rules.md, "Anonymising"): what is
//! shown first, what confirms it, who may, and what it leaves. What goes and what stays is in anonymising.rs and
//! anonymising_whose.rs, which ask for it from the command line.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::anonymising::{ADA, BO, DONE, Desk, NAME, answering, e_mail, history, uri};
use super::anonymising_meanwhile::{HOLD_CUSTOMER, HOLD_TICKET, Slow};
use super::anonymising_whose::{HOME, Messages};
use super::{Client, addon, agent_with, crossed, ticket_id};
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::roles::Permission;
use crate::testing;

const CONFLICT: StatusCode = StatusCode::CONFLICT;

fn preview_of(requester: Uuid) -> String {
    format!("/api/requesters/{requester}/anonymising-preview")
}

/// The path that anonymises `requester`.
fn path(requester: Uuid) -> String {
    format!("/api/requesters/{requester}/anonymise")
}

/// What confirms it, for who was shown `preview`.
fn confirming(preview: &Value, name: &str) -> Value {
    json!({"name": name, "concerns": preview["concerns"]})
}

/// That `answer` refuses to anonymise who is already.
fn refused_as_done((status, answer): (StatusCode, Value)) {
    assert_eq!(status, CONFLICT, "{answer}");
    assert_eq!(answer["code"], "already_anonymised");
    assert_eq!(
        answer["error"],
        "The requester is anonymised already: nothing was changed."
    );
}

impl Desk {
    async fn preview(&self, requester: Uuid) -> Value {
        self.marco.get(&preview_of(requester)).await
    }

    /// The entries `kind` of the ticket that say they are anonymised.
    async fn anonymised_on(&self, number: i64, kind: &str) -> usize {
        let ticket = self.marco.get(&format!("/api/tickets/{number}")).await;
        let timeline = ticket["timeline"].as_array().unwrap();
        let gone = |entry: &&Value| entry["kind"] == kind && entry["anonymised_at"].is_string();
        timeline.iter().filter(gone).count()
    }
}

/// What the preview counts is what is found anonymised afterwards, and the page then reads as an anonymised
/// requester's. Asked again it is refused and changes nothing, and it concerns nothing any more.
#[sqlx::test]
async fn the_numbers_shown_are_those_of_what_happens(db: PgPool) {
    let desk = Desk::new(&db).await;
    let [own, second, bos] = history(&desk).await;
    let preview = desk.preview(desk.ada).await;
    assert_eq!(
        preview["concerns"],
        json!({
            "tickets": 2, "messages": 10, "notes": 1, "on_tickets_of_others": [bos],
            "waiting_in_the_inbox": 1, "not_sent": 2, "titles_that_stay": [], "unclear_on": [],
            "unclear_elsewhere": 0,
        })
    );
    assert_eq!(
        (&preview["name"], &preview["not_closed"]),
        (&json!(NAME), &json!([]))
    );
    assert!(preview["departed_at"].is_string(), "{preview}");
    assert_eq!(preview["anonymised_at"], Value::Null);

    let ada = path(desk.ada);
    let confirmed = confirming(&preview, NAME);
    desk.marco.does("POST", &ada, confirmed.clone(), DONE).await;
    let mut on_tickets = 0;
    for number in [own, second, bos] {
        on_tickets += desk.anonymised_on(number, "message").await;
    }
    // And one waiting in the inbox, with one discarded before.
    assert_eq!(on_tickets + 2, 10);
    assert_eq!(desk.anonymised_on(own, "note").await, 1);
    assert_eq!(desk.marco.get("/api/inbox").await, json!([]));

    let requester = format!("/api/requesters/{}", desk.ada);
    let page = desk.marco.get(&requester).await;
    let since = &page["anonymised_at"];
    assert!(since.is_string(), "{page}");
    assert_eq!(page["addresses"], json!([]));
    let preview = desk.preview(desk.ada).await;
    assert_eq!(&preview["anonymised_at"], since);
    assert_eq!(preview["concerns"]["messages"], 0);
    refused_as_done(desk.marco.call("POST", &ada, Some(confirmed)).await);
    assert_eq!(&desk.marco.get(&requester).await["anonymised_at"], since);
    assert_eq!(desk.recorded().await.len(), 1);
}

/// Every ticket of others with a message of theirs is named, closed or not and whoever's customer it is of, and
/// so are those where something stays that may say who they are, as the command line names them.
#[sqlx::test]
async fn every_ticket_to_look_at_is_named(db: PgPool) {
    let desk = Desk::new(&db).await;
    let messages = &mut Messages::new();
    let oakmont = testing::customer(&db, "Oakmont").await;
    let [first, second, moved] = [
        desk.bos_ticket("first").await,
        desk.bos_ticket("second").await,
        desk.adas_ticket("moved").await,
    ];
    for answered in ["first", "second"] {
        let id = format!("to-{answered}");
        let raw = e_mail(ADA, &id, &answering(answered), "Mine too.\r\n");
        assert!(desk.receives(&raw).await.is_some());
    }
    desk.closes(second).await;
    let to = json!({"customer_id": oakmont, "requester": "remove"});
    desk.marco
        .does("PUT", &uri(moved, "customer"), to, StatusCode::OK)
        .await;
    desk.gives(desk.ada, HOME).await;
    desk.removes(desk.ada, HOME).await;
    for id in ["later-on-bos", "later"] {
        desk.writes(messages, (HOME, id), None).await;
    }
    desk.attaches(messages, "later-on-bos", first).await;
    // It follows a ticket of hers.
    let old = desk.adas_ticket("old").await;
    desk.closes(old).await;
    let key = "cleo@brightfield.test";
    let cleo = testing::requester(&db, desk.brightfield, key).await;
    desk.is_key(cleo, key).await;
    let cleo = Client::requester(&db, key).await;
    let messages = format!("/api/portal/tickets/{old}/messages");
    let body = json!({"body": "It jams again."});
    let opened = cleo
        .does("POST", &messages, body, StatusCode::CREATED)
        .await;
    desk.departs(desk.ada).await;

    let concerns = desk.preview(desk.ada).await["concerns"].clone();
    assert_eq!(
        concerns["on_tickets_of_others"],
        json!([first, second, moved])
    );
    assert_eq!(
        concerns["titles_that_stay"],
        json!([moved, opened["number"]])
    );
    assert_eq!(concerns["unclear_on"], json!([first]));
    assert_eq!(concerns["unclear_elsewhere"], 1);
}

/// What changed since it was shown is shown again, and nothing happens until that is confirmed: also what was
/// being written as it was confirmed.
#[sqlx::test]
async fn what_changed_meanwhile_is_confirmed_again(db: PgPool) {
    let desk = Desk::new(&db).await;
    let own = desk.adas_ticket("one").await;
    desk.closes(own).await;
    desk.departs(desk.ada).await;
    let ada = path(desk.ada);
    let note = json!({"body": "She called."});
    let changed = "Nothing was changed: what it concerns is no longer what was confirmed, but 1 ticket of \
                   theirs, 2 messages, {} and 0 tickets of others with messages of theirs; read it again, and \
                   confirm that.";

    let seen = desk.preview(desk.ada).await;
    desk.marco
        .does(
            "POST",
            &uri(own, "notes"),
            note.clone(),
            StatusCode::CREATED,
        )
        .await;
    let before = desk.everything().await;
    let (status, answer) = desk
        .marco
        .call("POST", &ada, Some(confirming(&seen, NAME)))
        .await;
    assert_eq!(status, CONFLICT, "{answer}");
    assert_eq!(answer["code"], "anonymising_changed");
    assert_eq!(answer["error"], changed.replace("{}", "1 note"));
    assert_eq!(desk.everything().await, before);

    let seen = desk.preview(desk.ada).await;
    let hold = (HOLD_TICKET, ticket_id(&db, own).await);
    let notes = uri(own, "notes");
    let written = desk.marco.call("POST", &notes, Some(note));
    let confirmed = Some(confirming(&seen, NAME));
    let confirmed = desk.marco.call("POST", &ada, confirmed);
    let (_, (status, answer)) = crossed(&db, hold, true, written, confirmed).await;
    assert_eq!(status, CONFLICT, "{answer}");
    assert_eq!(answer["error"], changed.replace("{}", "2 notes"));

    let seen = desk.preview(desk.ada).await;
    assert_eq!(seen["concerns"]["notes"], 2);
    desk.marco
        .does("POST", &ada, confirming(&seen, NAME), DONE)
        .await;
}

/// The name is asked for by the API itself, as it is shown, by the rule of the command line.
#[sqlx::test]
async fn without_the_right_name_nothing_happens(db: PgPool) {
    let desk = Desk::new(&db).await;
    history(&desk).await;
    let seen = desk.preview(desk.ada).await;
    let before = desk.everything().await;
    let ada = path(desk.ada);
    for name in ["", "Ada", "ada QUOKKA4471ZEPHYR", ADA] {
        let (status, answer) = desk
            .marco
            .call("POST", &ada, Some(confirming(&seen, name)))
            .await;
        assert_eq!(status, CONFLICT, "{name:?}: {answer}");
        assert_eq!(
            answer["error"],
            "That is not the requester's name, which is to be typed as shown: nothing was changed."
        );
    }
    for unsaid in ["name", "concerns"] {
        let mut asked = confirming(&seen, NAME);
        asked.as_object_mut().unwrap().remove(unsaid);
        let (status, answer) = desk.marco.call("POST", &ada, Some(asked)).await;
        assert!(status.is_client_error(), "{unsaid}: {answer}");
    }
    assert_eq!(desk.everything().await, before);
    // Spaces that do not show do not count.
    let typed = confirming(&seen, &format!(" {} ", NAME.replace(' ', "  ")));
    desk.marco.does("POST", &ada, typed, DONE).await;
}

/// A wrong name is refused without waiting for what changes meanwhile, and the right one is compared again after
/// it.
#[sqlx::test]
async fn the_name_is_compared_before_waiting_and_after(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.departs(desk.ada).await;
    let seen = desk.preview(desk.ada).await;
    let ada = path(desk.ada);
    let wrong =
        "That is not the requester's name, which is to be typed as shown: nothing was changed.";
    let mut renames = db.begin().await.unwrap();
    sqlx::query("UPDATE requesters SET name = 'Ada Renshaw' WHERE id = $1")
        .bind(desk.ada)
        .execute(&mut *renames)
        .await
        .unwrap();

    let asked = desk
        .marco
        .call("POST", &ada, Some(confirming(&seen, "Ada")));
    let at_once = tokio::time::timeout(std::time::Duration::from_secs(20), asked).await;
    let (status, answer) = at_once.expect("it waits for the change");
    assert_eq!((status, &answer["error"]), (CONFLICT, &json!(wrong)));

    let asked = desk.marco.call("POST", &ada, Some(confirming(&seen, NAME)));
    let renamed = async {
        assert!(testing::some_statement_waits_for_a_lock(&db).await);
        renames.commit().await.unwrap();
    };
    let ((status, answer), ()) = tokio::join!(asked, renamed);
    assert_eq!((status, &answer["error"]), (CONFLICT, &json!(wrong)));
    assert_eq!(desk.recorded().await, Vec::<Value>::new());
}

/// What is missing before it can be done is in the preview, and the reason in the refusal.
#[sqlx::test]
async fn what_is_missing_is_said(db: PgPool) {
    let desk = Desk::new(&db).await;
    let [closed, open] = [desk.adas_ticket("one").await, desk.adas_ticket("two").await];
    desk.closes(closed).await;
    let ada = path(desk.ada);
    let refused = async |why: &str| {
        let seen = desk.preview(desk.ada).await;
        let before = desk.everything().await;
        let asked = Some(confirming(&seen, NAME));
        let (status, answer) = desk.marco.call("POST", &ada, asked).await;
        assert_eq!(
            (status, &answer["error"]),
            (CONFLICT, &json!(why)),
            "{answer}"
        );
        assert_eq!(desk.everything().await, before);
        seen
    };
    let seen =
        refused("The requester has not departed: mark them as departed from their customer first.")
            .await;
    assert_eq!(seen["departed_at"], Value::Null);
    assert_eq!(seen["not_closed"], json!([open]));
    desk.departs(desk.ada).await;
    let seen = refused(&format!(
        "Only closed tickets are anonymised, and 1 is not closed: #{open}; close them first."
    ))
    .await;
    assert!(seen["departed_at"].is_string(), "{seen}");
    assert_eq!(seen["not_closed"], json!([open]));
}

/// It takes the permission and access to all customers, to see what it concerns as to do it: the tickets named
/// may be of any customer. Who has a list of customers is told nothing of a requester outside it. The entry of
/// the activity record is the command line's, with the agent.
#[sqlx::test]
async fn only_those_who_manage_personal_data_of_every_customer_anonymise(db: PgPool) {
    let desk = Desk::new(&db).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let otto = testing::requester(&db, oakmont, "otto@oakmont.test").await;
    desk.departs(desk.ada).await;
    desk.departs(desk.bo).await;
    let seen = desk.preview(desk.ada).await;
    let it = [Permission::ManagePersonalData];
    let every_other: Vec<Permission> = Permission::ALL
        .into_iter()
        .filter(|p| *p != Permission::ManagePersonalData)
        .collect();
    let brightfield = CustomerAccess::Only(vec![desk.brightfield]);
    let asks = async |by: &Client, requester: Uuid| {
        let confirmed = Some(confirming(&seen, NAME));
        let preview = by.call("GET", &preview_of(requester), None).await;
        let done = by.call("POST", &path(requester), confirmed).await;
        assert_eq!(preview, done);
        done
    };
    let sara = agent_with(
        &db,
        "sara@northgate.test",
        &every_other,
        &CustomerAccess::All,
    )
    .await;
    let (status, answer) = asks(&sara, desk.ada).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        answer["error"],
        "Your role does not allow managing personal data."
    );
    let lena = agent_with(&db, "lena@northgate.test", &it, &brightfield).await;
    let (status, answer) = asks(&lena, desk.ada).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        answer["error"],
        "Only an agent with access to all customers can anonymise requesters."
    );
    let outside = asks(&lena, otto).await;
    assert_eq!(outside.0, StatusCode::NOT_FOUND);
    assert_eq!(outside, asks(&lena, Uuid::new_v4()).await);
    let watchtower = addon(&db, &desk.marco, "watchtower", &["catalog:write"]).await;
    let bea = testing::requester(&db, desk.brightfield, "bea@brightfield.test").await;
    desk.is_key(bea, "bea@brightfield.test").await;
    let bea = Client::requester(&db, "bea@brightfield.test").await;
    for outsider in [&watchtower, &bea] {
        let (status, _) = asks(outsider, desk.ada).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let page = desk
        .marco
        .get(&format!("/api/requesters/{}", desk.ada))
        .await;
    assert_eq!(page["anonymised_at"], Value::Null);
    assert_eq!(desk.recorded().await, Vec::<Value>::new());

    let marta = agent_with(&db, "marta@northgate.test", &it, &CustomerAccess::All).await;
    marta
        .does("POST", &path(desk.ada), confirming(&seen, NAME), DONE)
        .await;
    desk.anonymises(desk.bo, "Bo").await.unwrap();
    let [of_the_command, of_marta] = desk.recorded().await.try_into().unwrap();
    assert_eq!(of_marta["by_whom"], "agent");
    assert_eq!(of_marta["concerns_id"], json!(desk.ada));
    // But for who did it, when, from where and to whom.
    let else_of = |entry: &Value| {
        let mut entry = entry.as_object().unwrap().clone();
        for its_own in [
            "id",
            "at",
            "by_whom",
            "by_agent_id",
            "by_name",
            "address",
            "concerns_id",
            "mentioned",
        ] {
            assert!(entry.remove(its_own).is_some(), "{its_own}");
        }
        entry
    };
    assert_eq!(else_of(&of_marta), else_of(&of_the_command));
}

/// An e-mail to others, sent from a ticket of theirs as an announcement, still leaves: it is not counted.
#[sqlx::test]
async fn an_announcement_to_others_is_still_sent(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.is_key(desk.bo, BO).await;
    let help_desk = testing::help_desk(&db).await;
    let colleague = testing::requester(&db, help_desk, "nora@northgate.test").await;
    let parent = testing::ticket(&db, help_desk, Some(colleague), "nora@northgate.test").await;
    let child = desk.bos_ticket("one").await;
    let on = json!({"parent_number": parent});
    desk.marco
        .does("PUT", &uri(child, "parent"), on, DONE)
        .await;
    let told = json!({"body": "The printers are down."});
    desk.marco
        .does(
            "POST",
            &uri(parent, "announcements"),
            told,
            StatusCode::CREATED,
        )
        .await;
    assert_eq!(desk.preview(colleague).await["concerns"]["not_sent"], 0);
    desk.closes(parent).await;
    desk.departs(colleague).await;
    // The one that tells the colleague that the ticket is closed.
    let seen = desk.preview(colleague).await;
    assert_eq!(seen["concerns"]["not_sent"], 1);
    let confirmed = confirming(&seen, seen["name"].as_str().unwrap());
    desk.marco
        .does("POST", &path(colleague), confirmed, DONE)
        .await;
    let sent = desk.sends_what_is_due().await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].0.to()[0].to_string(), BO);
    assert!(sent[0].1.contains("The printers are down."), "{sent:?}");
}

/// Two agents confirm it at once: one does it, with one entry, and the other is told that it is done.
#[sqlx::test]
async fn confirmed_twice_at_once_it_is_done_once(db: PgPool) {
    let desk = Desk::new(&db).await;
    history(&desk).await;
    let marta = agent_with(
        &db,
        "marta@northgate.test",
        &[Permission::ManagePersonalData],
        &CustomerAccess::All,
    )
    .await;
    let confirmed = Some(confirming(&desk.preview(desk.ada).await, NAME));
    let ada = path(desk.ada);
    let one = desk.marco.call("POST", &ada, confirmed.clone());
    let other = marta.call("POST", &ada, confirmed);
    let hold = (HOLD_CUSTOMER, desk.brightfield);
    let ((status, answer), other) = crossed(&db, hold, true, one, other).await;
    assert_eq!(status, DONE, "{answer}");
    refused_as_done(other);
    assert_eq!(desk.recorded().await.len(), 1);
}

/// Who is merged into another, or comes back, as it is confirmed is not anonymised.
#[sqlx::test]
async fn who_changes_meanwhile_is_not_anonymised(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk.adas_ticket("one").await;
    desk.closes(number).await;
    let back = format!("/api/requesters/{}/bring-back", desk.ada);
    let merge = format!("/api/requesters/{}/merge", desk.bo);
    let into_bo = json!({"requester_id": desk.ada});
    for (change, body, status, why) in [
        (
            back,
            None,
            CONFLICT,
            "The requester has not departed: mark them as departed from their customer first.",
        ),
        (
            merge,
            Some(into_bo),
            StatusCode::NOT_FOUND,
            "Requester not found.",
        ),
    ] {
        desk.departs(desk.ada).await;
        let ada = path(desk.ada);
        let confirmed = Some(confirming(&desk.preview(desk.ada).await, NAME));
        let changes = desk.marco.call("POST", &change, body);
        let confirms = desk.marco.call("POST", &ada, confirmed);
        let hold = (HOLD_CUSTOMER, desk.brightfield);
        let (changed, refused) = crossed(&db, hold, true, changes, confirms).await;
        assert!(changed.0.is_success(), "{}", changed.1);
        assert_eq!((refused.0, &refused.1["error"]), (status, &json!(why)));
        let ticket = desk.marco.get(&format!("/api/tickets/{number}")).await;
        assert_eq!(ticket["title"], "Printer one");
        assert_eq!(desk.recorded().await, Vec::<Value>::new());
    }
}

/// An e-mail that is being sent as it is confirmed is waited for. It has left, which is not what was confirmed:
/// it is shown again, and nothing was changed.
#[sqlx::test]
async fn an_e_mail_that_leaves_meanwhile_is_confirmed_again(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk.adas_ticket("one").await;
    // Which tells her so.
    desk.closes(number).await;
    desk.departs(desk.ada).await;
    let seen = desk.preview(desk.ada).await;
    assert_eq!(seen["concerns"]["not_sent"], 1);
    let ada = path(desk.ada);
    let server = Slow::new();
    let clock = Clock::shifted();
    let sends = crate::outbound::deliver_due(&db, &server, &clock, None);
    let confirms = async {
        server.taken.notified().await;
        let lets_go = async {
            assert!(testing::some_statement_waits_for_a_lock(&db).await);
            server.answers.notify_one();
        };
        let confirmed = Some(confirming(&seen, NAME));
        tokio::join!(desk.marco.call("POST", &ada, confirmed), lets_go).0
    };
    let (sent, (status, answer)) = tokio::join!(sends, confirms);
    assert_eq!(sent.unwrap(), 1);
    assert_eq!(status, CONFLICT, "{answer}");
    assert_eq!(answer["code"], "anonymising_changed");
    let ticket = desk.marco.get(&format!("/api/tickets/{number}")).await;
    assert_eq!(ticket["title"], "Printer one");
    assert_eq!(desk.recorded().await, Vec::<Value>::new());

    let seen = desk.preview(desk.ada).await;
    assert_eq!(seen["concerns"]["not_sent"], 0);
    desk.marco
        .does("POST", &ada, confirming(&seen, NAME), DONE)
        .await;
}

/// Who may do it is asked again once what it waited for has ended: an agent deactivated, signed out, limited to
/// some customers or without the permission by then changes nothing.
#[sqlx::test]
async fn an_agent_who_may_no_longer_is_refused(db: PgPool) {
    let desk = Desk::new(&db).await;
    history(&desk).await;
    let confirmed = confirming(&desk.preview(desk.ada).await, NAME);
    let signed_out = (StatusCode::UNAUTHORIZED, None);
    let refused = |why| (StatusCode::FORBIDDEN, Some(why));
    for (change, (status, why)) in [
        (
            "UPDATE agents SET deactivated_at = now() WHERE id = $1",
            signed_out,
        ),
        ("DELETE FROM agent_sessions WHERE agent_id = $1", signed_out),
        (
            "UPDATE agents SET all_customers = false WHERE id = $1",
            refused("Only an agent with access to all customers can anonymise requesters."),
        ),
        (
            "UPDATE roles SET permissions = '{}'
             WHERE id = (SELECT role_id FROM agents WHERE id = $1)",
            refused("Your role does not allow managing personal data."),
        ),
    ] {
        let email = format!("{}@northgate.test", Uuid::new_v4());
        let it = [Permission::ManagePersonalData];
        let marta = agent_with(&db, &email, &it, &CustomerAccess::All).await;
        let mut holder = db.begin().await.unwrap();
        sqlx::query(HOLD_CUSTOMER)
            .bind(desk.brightfield)
            .execute(&mut *holder)
            .await
            .unwrap();
        let changes = async {
            assert!(testing::some_statement_waits_for_a_lock(&db).await);
            sqlx::query(change)
                .bind(marta.agent)
                .execute(&db)
                .await
                .unwrap();
            let before = desk.everything().await;
            holder.commit().await.unwrap();
            before
        };
        let ada = path(desk.ada);
        let confirms = marta.call("POST", &ada, Some(confirmed.clone()));
        let (answered, before) = tokio::join!(confirms, changes);
        assert_eq!(answered.0, status, "{change}: {}", answered.1);
        if let Some(why) = why {
            assert_eq!(answered.1["error"], why, "{change}");
        }
        assert_eq!(desk.everything().await, before, "{change}");
    }
}
