//! Whose a message is when a requester is anonymised (docs/domain-rules.md, "Anonymising"): of whoever had its
//! address at its instant. What cannot be undone is done only to what is known to be theirs; what is not stays,
//! and the command names it.

use serde_json::json;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::anonymising::{ADA, BO, DONE, Desk, NAME, TELLING, answering, e_mail, uri};
use super::removed_passages::columns_with;
use super::{Client, before_the_upgrade, ticket_id};
use crate::anonymising;
use crate::clock::Clock;
use crate::testing;

/// An address at no mail domain of a customer: what comes from it waits in the inbox until somebody has it.
pub(super) const HOME: &str = "casey@home.test";

/// Messages by the name a test gives them.
pub(super) type Messages = Vec<(&'static str, Uuid)>;

impl Desk {
    /// The e-mail `id` arrives from `address`, answering the message `answered` when there is one; the number
    /// of the ticket it is on, if any.
    pub(super) async fn writes(
        &self,
        messages: &mut Messages,
        (address, id): (&str, &'static str),
        answered: Option<&str>,
    ) -> Option<i64> {
        let headers = answered.map(answering).unwrap_or_default();
        let raw = e_mail(address, id, &headers, "Hello.\r\n");
        let number = self.receives(&raw).await;
        let stored = sqlx::query_scalar("SELECT id FROM messages WHERE rfc_message_id = $1")
            .bind(format!("{id}@mail.test"))
            .fetch_one(&self.db)
            .await
            .unwrap();
        messages.push((id, stored));
        number
    }

    pub(super) async fn attaches(&self, messages: &Messages, id: &str, number: i64) {
        let (_, message) = messages.iter().find(|(name, _)| *name == id).unwrap();
        let path = format!("/api/inbox/{message}/attach");
        let to = json!({"ticket_number": number});
        self.marco.does("POST", &path, to, DONE).await;
    }

    pub(super) async fn gives(&self, requester: Uuid, address: &str) {
        let path = format!("/api/requesters/{requester}/addresses");
        let address = json!({"address": address});
        self.marco.does("POST", &path, address, DONE).await;
    }

    pub(super) async fn removes(&self, requester: Uuid, address: &str) {
        let path = format!("/api/requesters/{requester}/addresses/{address}");
        let (status, answer) = self.marco.call("DELETE", &path, None).await;
        assert_eq!(status, DONE, "{answer}");
    }

    /// Which of `messages` lose their texts when `requesters` are anonymised together; they stay as they are.
    async fn would_go(&self, messages: &Messages, requesters: &[Uuid]) -> Vec<&'static str> {
        let mut tx = self.db.begin().await.unwrap();
        let now = Clock::system().now();
        let done = anonymising::anonymise(&mut tx, now, requesters, &[]).await;
        assert!(done.unwrap());
        let ids: Vec<Uuid> = messages.iter().map(|&(_, id)| id).collect();
        let gone: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM messages
             WHERE id = ANY($1) AND anonymised_at = $2 AND body_text = '[anonymised]'",
        )
        .bind(ids)
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        tx.rollback().await.unwrap();
        let named = messages.iter().filter(|(_, id)| gone.contains(id));
        named.map(|&(name, _)| name).collect()
    }

    /// What the command says of `requester` before it asks for the name.
    pub(super) async fn is_told(&self, requester: Uuid) -> String {
        self.command(&requester.to_string(), "\n").await.1
    }
}

/// A message attached to a ticket is not what opened it, however old it is: who wrote it is nobody Ada was, and
/// what they wrote anywhere else stays. What did open it was from Ada, and goes with all she wrote from there.
#[sqlx::test]
async fn an_older_message_attached_to_a_ticket_is_not_its_requester_s(db: PgPool) {
    let desk = Desk::new(&db).await;
    let zoe = "zoe@elsewhere.test";
    let messages = &mut Messages::new();
    desk.writes(messages, (zoe, "older"), None).await;
    desk.gives(desk.ada, HOME).await;
    let opened = desk.writes(messages, (HOME, "opened"), None).await;
    desk.attaches(messages, "older", opened.unwrap()).await;
    let bos = desk.bos_ticket("bo").await;
    let answered = desk.writes(messages, (HOME, "ada"), Some("bo")).await;
    assert_eq!(answered, Some(bos));
    desk.writes(messages, (zoe, "elsewhere"), None).await;
    desk.attaches(messages, "elsewhere", bos).await;
    desk.writes(messages, (zoe, "waits"), None).await;
    desk.removes(desk.ada, HOME).await;
    desk.closes(opened.unwrap()).await;
    desk.departs(desk.ada).await;
    assert_eq!(
        desk.would_go(messages, &[desk.ada]).await,
        ["older", "opened", "ada"]
    );
    let said = desk.is_told(desk.ada).await;
    let hers = format!(
        "\n- what they wrote on 1 ticket of others: #{bos}\n- 1 e-mail not sent yet, which will not be\n\
         What stays, and may say who they are:\n\
         - what others wrote on those tickets: read them first\n\
         This cannot"
    );
    assert!(said.contains(&hers), "{said}");
}

/// What the command says of the messages that stay as it is not known whose they are.
fn unclear(where_they_are: &str) -> String {
    format!(
        "\n- messages from or to an address they had, which may be somebody else's: {where_they_are}\n"
    )
}

/// An address that passes from one requester to another is of each while they have it, on tickets and in the
/// inbox. What came before the first had it, or between the two, stays, and is named for both, also once one of
/// them is anonymised. Two requesters go together as each does alone.
#[sqlx::test]
async fn an_address_that_passed_is_of_each_for_their_time(db: PgPool) {
    let desk = Desk::new(&db).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let cy = testing::requester(&db, oakmont, "cy@oakmont.test").await;
    let messages = &mut Messages::new();
    let bos = desk.bos_ticket("bo").await;
    desk.writes(messages, (HOME, "before"), None).await;
    desk.gives(desk.ada, HOME).await;
    let adas = desk.writes(messages, (HOME, "adas"), None).await.unwrap();
    desk.writes(messages, (HOME, "ada-on-bos"), Some("bo"))
        .await;
    desk.closes(adas).await;
    desk.departs(desk.ada).await;
    desk.writes(messages, (HOME, "between"), None).await;
    desk.attaches(messages, "between", bos).await;
    desk.writes(messages, (HOME, "between-waiting"), None).await;
    desk.gives(cy, HOME).await;
    let cys = desk.writes(messages, (HOME, "cys"), None).await.unwrap();
    let ticket = desk.marco.get(&format!("/api/tickets/{cys}")).await;
    assert_eq!(ticket["customer"]["name"], "Oakmont");
    desk.closes(cys).await;
    desk.departs(cy).await;

    let adas = ["adas", "ada-on-bos"];
    assert_eq!(desk.would_go(messages, &[desk.ada]).await, adas);
    assert_eq!(desk.would_go(messages, &[cy]).await, ["cys"]);
    let both = desk.would_go(messages, &[desk.ada, cy]).await;
    assert_eq!(both, ["adas", "ada-on-bos", "cys"]);
    let stay = unclear(&format!(
        "on 1 ticket of others: #{bos}, and 2 on no ticket"
    ));
    for requester in [desk.ada, cy] {
        let said = desk.is_told(requester).await;
        assert!(said.contains(&stay), "{said}");
    }

    // The one who goes first takes nothing of the other's, nor that somebody else had the address.
    desk.anonymises(desk.ada, NAME).await.unwrap();
    assert_eq!(desk.would_go(messages, &[cy]).await, ["cys"]);
    let said = desk.is_told(cy).await;
    assert!(said.contains(&stay), "{said}");
}

/// An address removed stays known as theirs for the time they had it, though it opened no ticket. What comes
/// from it afterwards stays and is named, unless it is given back to them and nobody else ever had it. Once
/// somebody else gets it, it is of neither, also when the first was anonymised before that.
#[sqlx::test]
async fn an_address_removed_is_theirs_for_their_time(db: PgPool) {
    let desk = Desk::new(&db).await;
    let messages = &mut Messages::new();
    let bos = desk.bos_ticket("bo").await;
    desk.gives(desk.ada, HOME).await;
    let on = desk.writes(messages, (HOME, "hers"), Some("bo")).await;
    assert_eq!(on, Some(bos));
    desk.removes(desk.ada, HOME).await;
    desk.writes(messages, (HOME, "meanwhile"), None).await;
    desk.gives(desk.ada, HOME).await;
    desk.removes(desk.ada, HOME).await;
    desk.writes(messages, (HOME, "later-on-bos"), None).await;
    desk.attaches(messages, "later-on-bos", bos).await;
    desk.writes(messages, (HOME, "later"), None).await;
    desk.departs(desk.ada).await;
    let stay = unclear(&format!(
        "on 1 ticket of others: #{bos}, and 1 on no ticket"
    ));
    assert_eq!(
        desk.would_go(messages, &[desk.ada]).await,
        ["hers", "meanwhile"]
    );
    let said = desk.is_told(desk.ada).await;
    assert!(said.contains(&stay), "{said}");

    let oakmont = testing::customer(&db, "Oakmont").await;
    let cy = testing::requester(&db, oakmont, "cy@oakmont.test").await;
    desk.gives(cy, HOME).await;
    desk.departs(cy).await;
    let stay = unclear(&format!(
        "on 1 ticket of others: #{bos}, and 2 on no ticket"
    ));
    assert_eq!(desk.would_go(messages, &[desk.ada]).await, ["hers"]);
    for requester in [desk.ada, cy] {
        let said = desk.is_told(requester).await;
        assert!(said.contains(&stay), "{said}");
    }
    let nothing: [&str; 0] = [];
    assert_eq!(desk.would_go(messages, &[cy]).await, nothing);
    desk.anonymises(desk.ada, NAME).await.unwrap();
    assert_eq!(desk.would_go(messages, &[cy]).await, nothing);
    let said = desk.is_told(cy).await;
    assert!(said.contains(&stay), "{said}");
}

/// Whoever gets an address after the one who had it was anonymised is not taken for who wrote from it meanwhile.
#[sqlx::test]
async fn an_address_given_after_its_requester_was_anonymised_is_not_of_before(db: PgPool) {
    let desk = Desk::new(&db).await;
    let messages = &mut Messages::new();
    desk.gives(desk.ada, HOME).await;
    desk.removes(desk.ada, HOME).await;
    desk.writes(messages, (HOME, "meanwhile"), None).await;
    desk.departs(desk.ada).await;
    desk.anonymises(desk.ada, NAME).await.unwrap();
    desk.gives(desk.bo, HOME).await;
    desk.departs(desk.bo).await;
    let nothing: [&str; 0] = [];
    assert_eq!(desk.would_go(messages, &[desk.bo]).await, nothing);
    let said = desk.is_told(desk.bo).await;
    assert!(said.contains(&unclear("1 on no ticket")), "{said}");
}

/// The ticket that an address no longer theirs opened may be anonymised long before its requester: what they
/// wrote from there on the tickets of others is still known to be theirs.
#[sqlx::test]
async fn a_ticket_anonymised_alone_leaves_its_requester_s_addresses_known(db: PgPool) {
    let desk = Desk::new(&db).await;
    let messages = &mut Messages::new();
    desk.bos_ticket("bo").await;
    let home = &format!("{TELLING}@home.test");
    desk.gives(desk.ada, home).await;
    let adas = desk.writes(messages, (home, "opened"), None).await.unwrap();
    desk.writes(messages, (home, "on-bos"), Some("bo")).await;
    desk.removes(desk.ada, home).await;
    desk.closes(adas).await;
    let mut tx = db.begin().await.unwrap();
    let id = ticket_id(&db, adas).await;
    let alone = anonymising::anonymise(&mut tx, Clock::system().now(), &[], &[id]).await;
    assert!(alone.unwrap());
    tx.commit().await.unwrap();

    desk.departs(desk.ada).await;
    desk.anonymises(desk.ada, NAME).await.unwrap();
    assert_eq!(columns_with(&db, TELLING).await, []);
}

/// What a requester merged into another had goes on being known as the other's, the addresses they had no more
/// too.
#[sqlx::test]
async fn the_addresses_of_a_merged_requester_are_of_the_one_who_stays(db: PgPool) {
    let desk = Desk::new(&db).await;
    let messages = &mut Messages::new();
    desk.bos_ticket("bo").await;
    let eve = testing::requester(&db, desk.brightfield, "eve@brightfield.test").await;
    desk.gives(eve, HOME).await;
    desk.writes(messages, (HOME, "from-home"), Some("bo")).await;
    desk.removes(eve, HOME).await;
    desk.writes(messages, ("eve@brightfield.test", "before"), Some("bo"))
        .await;
    let merge = format!("/api/requesters/{}/merge", desk.ada);
    let merged = json!({"requester_id": eve});
    desk.marco.does("POST", &merge, merged, DONE).await;
    desk.writes(messages, ("eve@brightfield.test", "after"), Some("bo"))
        .await;
    desk.departs(desk.ada).await;
    assert_eq!(
        desk.would_go(messages, &[desk.ada]).await,
        ["from-home", "before", "after"]
    );
}

/// A sender becomes a requester when an agent opens a ticket from their message: what they had written before is
/// theirs too.
#[sqlx::test]
async fn the_messages_of_a_sender_are_of_the_requester_they_become(db: PgPool) {
    let desk = Desk::new(&db).await;
    let messages = &mut Messages::new();
    desk.writes(messages, (HOME, "first"), None).await;
    desk.writes(messages, (HOME, "second"), None).await;
    desk.writes(messages, ("zoe@elsewhere.test", "zoes"), None)
        .await;
    let (_, second) = messages[1];
    let path = format!("/api/inbox/{second}/ticket");
    let customer = json!({"customer_id": desk.brightfield});
    let created = axum::http::StatusCode::CREATED;
    let opened = desk.marco.does("POST", &path, customer, created).await;
    let number = opened["number"].as_i64().unwrap();
    desk.closes(number).await;
    let ticket = desk.marco.get(&format!("/api/tickets/{number}")).await;
    let casey = ticket["requester"]["id"].as_str().unwrap().parse().unwrap();
    desk.departs(casey).await;
    assert_eq!(desk.would_go(messages, &[casey]).await, ["first", "second"]);
}

/// A ticket moved away from its requester keeps the title their message gave it: the command names it among what
/// stays.
#[sqlx::test]
async fn the_command_names_a_ticket_they_opened_that_is_no_longer_theirs(db: PgPool) {
    let desk = Desk::new(&db).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let number = desk.adas_ticket("one").await;
    let to = json!({"customer_id": oakmont, "requester": "remove"});
    let ok = axum::http::StatusCode::OK;
    desk.marco
        .does("PUT", &uri(number, "customer"), to, ok)
        .await;
    desk.departs(desk.ada).await;
    let said = desk.is_told(desk.ada).await;
    let stays = format!(
        "\n- what they wrote on 1 ticket of others: #{number}\n\
         What stays, and may say who they are:\n\
         - what others wrote on those tickets: read them first\n\
         - the title of 1 ticket of others, opened from an address of theirs or following a ticket of theirs: #{number}\n"
    );
    assert!(said.contains(&stays), "{said}");
}

/// A name can come from an e-mail: the command shows it on one line, without what a terminal obeys or does not
/// show, and takes it as shown.
#[sqlx::test]
async fn a_name_is_typed_as_it_is_shown(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.departs(desk.ada).await;
    desk.departs(desk.bo).await;
    let named = async |requester: Uuid, name: &str| {
        sqlx::query("UPDATE requesters SET name = $2 WHERE id = $1")
            .bind(requester)
            .bind(name)
            .execute(&db)
            .await
            .unwrap();
    };
    named(desk.ada, "Ada\r\nFen\u{1b}[2Kwright\u{202e} \u{200b}Reed").await;
    let (done, said) = desk.command(ADA, "Ada Fen [2Kwright Reed\n").await;
    assert!(
        said.starts_with("Ada Fen [2Kwright Reed, a requester of Brightfield\n"),
        "{said}"
    );
    done.unwrap();

    // One of which nothing shows is told by the identifier.
    named(desk.bo, "\u{200b}\u{202e}").await;
    let (_, said) = desk.command(BO, "\n").await;
    let id = desk.bo;
    assert!(
        said.starts_with(&format!("{id}, a requester of Brightfield\n")),
        "{said}"
    );
    assert!(desk.anonymises(desk.bo, "").await.is_err());
    desk.anonymises(desk.bo, &id.to_string()).await.unwrap();
}

/// Of the time before the upgrade only what is proved counts: since when each requester has the addresses they
/// have, and the instants of a message that opened a ticket of theirs and of a reply to them. Nothing older is
/// taken for theirs: it stays, and is named for whoever is known to have had the address.
#[sqlx::test(migrations = false)]
async fn nothing_from_before_the_upgrade_is_guessed(db: PgPool) {
    let migrator = before_the_upgrade(&db, "anonymised requesters and tickets").await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let ada = testing::requester(&db, brightfield, ADA).await;
    let bo = testing::requester(&db, brightfield, BO).await;
    let cy = testing::requester(&db, oakmont, "cy@oakmont.test").await;
    let day = |day: i64| OffsetDateTime::UNIX_EPOCH + Duration::days(20_000 + day);
    let registered = async |requester: Uuid, address: &str, at: OffsetDateTime| {
        sqlx::query(
            "INSERT INTO requester_addresses (address, requester_id, created_at) VALUES ($1, $2, $3)",
        )
        .bind(address)
        .bind(requester)
        .bind(at)
        .execute(&db)
        .await
        .unwrap();
    };
    let ticket = async |requester: Uuid, opened: i64| -> i64 {
        sqlx::query_scalar(
            "INSERT INTO tickets (id, customer_id, requester_id, title, state, origin, created_at, updated_at)
             SELECT gen_random_uuid(), customer_id, id, 'Printer', 'closed', 'mail', $2, $2
             FROM requesters WHERE id = $1 RETURNING number",
        )
        .bind(requester)
        .bind(day(opened))
        .fetch_one(&db)
        .await
        .unwrap()
    };
    let messages = &mut Messages::new();
    let mut received = async |name: &'static str,
                              number: i64,
                              from: &str,
                              on: i64,
                              sorted: Option<&str>| {
        let id: Uuid = sqlx::query_scalar(
                "INSERT INTO messages (id, ticket_id, direction, from_address, subject, body_text, created_at,
                                       sorted_as, sorted_at)
                 SELECT gen_random_uuid(), id, 'inbound', $2, 'Printer', 'It jams.', $3, $4,
                        CASE WHEN $4 IS NOT NULL THEN $3 END FROM tickets WHERE number = $1 RETURNING id",
            )
            .bind(number)
            .bind(from)
            .bind(day(on))
            .bind(sorted)
            .fetch_one(&db)
            .await
            .unwrap();
        messages.push((name, id));
    };
    let bos = ticket(bo, 2).await;

    // A ticket Ada opened, before her address is known to be hers, that was moved away from her.
    let moved: i64 = sqlx::query_scalar(
        "INSERT INTO tickets (id, customer_id, title, state, origin, created_at, updated_at)
         VALUES (gen_random_uuid(), $1, 'Printer', 'closed', 'mail', $2, $2) RETURNING number",
    )
    .bind(oakmont)
    .bind(day(3))
    .fetch_one(&db)
    .await
    .unwrap();
    received("moved", moved, ADA, 3, None).await;

    // Ada had `old`, which opened a ticket of hers, and wrote from it on Bo's too.
    let old = "old@home.test";
    let adas = ticket(ada, 10).await;
    received("opened", adas, old, 10, None).await;
    received("old-on-bos", bos, old, 15, Some("attached")).await;
    // An agent opened another ticket of hers, where she was answered at an address that is Cy's now, and wrote
    // from it herself.
    let by_hand = ticket(ada, 11).await;
    registered(ada, HOME, day(5)).await;
    sqlx::query(
        "INSERT INTO messages (id, ticket_id, direction, from_address, to_address, subject, body_text, created_at,
                               author_id)
         SELECT gen_random_uuid(), id, 'outbound', 'helpdesk@helpdesk.test', $2, 'Printer', 'Hello.', $3, $4
         FROM tickets WHERE number = $1",
    )
    .bind(by_hand)
    .bind(HOME)
    .bind(day(12))
    .bind(testing::agent(&db, "omar@northgate.test").await)
    .execute(&db)
    .await
    .unwrap();
    received("answer", by_hand, HOME, 13, None).await;
    sqlx::query("UPDATE requesters SET departed_at = $2 WHERE id = $1")
        .bind(ada)
        .bind(day(20))
        .execute(&db)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE requester_addresses SET requester_id = $2, created_at = $3 WHERE address = $1",
    )
    .bind(HOME)
    .bind(cy)
    .bind(day(30))
    .execute(&db)
    .await
    .unwrap();
    let cys = ticket(cy, 31).await;
    received("cys", cys, HOME, 31, None).await;
    received("cy-on-bos", bos, HOME, 32, Some("attached")).await;
    // Cy has an address too that was somebody's nobody knows of.
    let info = "info@oakmont.test";
    received("info-on-bos", bos, info, 14, Some("attached")).await;
    registered(cy, info, day(30)).await;
    // One more that nobody has, and that nothing tells of but what was written from it.
    let shared = "shared@home.test";
    received("shared-on-bos", bos, shared, 14, Some("attached")).await;
    // What was sorted by hand before the core kept how proves nothing.
    received("zoes", adas, "zoe@elsewhere.test", 9, Some("attached")).await;
    received("sams", adas, "sam@elsewhere.test", 9, None).await;
    // A merge dates the addresses it passes by how long after the first each was registered: it can be later
    // than now.
    let merged = "eve@brightfield.test";
    registered(bo, merged, Clock::system().now() + Duration::days(700)).await;

    migrator.run(&db).await.unwrap();
    let desk = Desk {
        marco: Client::new(&db).await,
        db,
        brightfield,
        ada,
        bo,
    };
    // Whoever wrote from the shared one before writes again, and then it is Cy's.
    desk.writes(messages, (shared, "shared-again"), None).await;
    desk.gives(cy, shared).await;
    desk.departs(cy).await;
    assert_eq!(desk.would_go(messages, &[cy]).await, ["cys", "cy-on-bos"]);
    let said = desk.is_told(cy).await;
    let on = format!("on 2 tickets of others: #{bos}, #{by_hand}, and 1 on no ticket");
    assert!(said.contains(&unclear(&on)), "{said}");
    assert_eq!(
        desk.would_go(messages, &[ada]).await,
        ["opened", "answer", "zoes", "sams"]
    );
    let said = desk.is_told(ada).await;
    let on = format!("on 2 tickets of others: #{bos}, #{moved}");
    assert!(said.contains(&unclear(&on)), "{said}");
    let title = format!(
        "\n- the title of 1 ticket of others, opened from an address of theirs or following a ticket of \
         theirs: #{moved}\n"
    );
    assert!(said.contains(&title), "{said}");

    // What came from the merged one's address since is Bo's, also once it is removed.
    let since = &mut Messages::new();
    desk.writes(since, (merged, "since"), None).await;
    desk.removes(bo, merged).await;
    let whose: Option<Uuid> =
        sqlx::query_scalar("SELECT had_address($1, created_at) FROM messages WHERE id = $2")
            .bind(merged)
            .bind(since[0].1)
            .fetch_one(&desk.db)
            .await
            .unwrap();
    assert_eq!(whose, Some(bo));
}
