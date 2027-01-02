//! Anonymising a requester with their tickets (docs/domain-rules.md, "Anonymising"; ADR 0022): what goes, from
//! everywhere the core keeps it, when it is refused, that it is all or nothing, and the command that asks for it.
//! What anonymised tickets and requesters are afterwards is in anonymised.rs, whose a message is in
//! anonymising_whose.rs, and the statistics in statistics_anonymised.rs.

use std::collections::BTreeSet;

use axum::http::StatusCode;
use lettre::transport::stub::AsyncStubTransport;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::removed_passages::{columns_with, stored_with_its_original};
use super::security_record::refuse_entries;
use super::security_record_commands::run;
use super::{Client, addon, agent_with, ticket_id};
use crate::anonymising;
use crate::cli::{self, RequesterCommand};
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::roles::Permission;
use crate::security_record::Recording;
use crate::testing;

/// In everything that tells who Ada is, and in every text of her tickets.
pub(super) const TELLING: &str = "quokka4471zephyr";
pub(super) const ADA: &str = "ada.quokka4471zephyr@brightfield.test";
/// Ada's name, which whoever anonymises her types.
pub(super) const NAME: &str = "Ada quokka4471zephyr";
pub(super) const BO: &str = "bo@brightfield.test";

const CREATED: StatusCode = StatusCode::CREATED;
pub(super) const DONE: StatusCode = StatusCode::NO_CONTENT;

/// Ada and Bo, requesters of Brightfield, whose mail domain is registered, and Marco, an Administrator.
pub(super) struct Desk {
    pub(super) db: PgPool,
    pub(super) marco: Client,
    pub(super) brightfield: Uuid,
    pub(super) ada: Uuid,
    pub(super) bo: Uuid,
}

pub(super) fn uri(number: i64, what: &str) -> String {
    format!("/api/tickets/{number}/{what}")
}

/// An e-mail from `from` (`Name <address>`), whose Message-ID is `<id@mail.test>`, with more headers.
pub(super) fn e_mail(from: &str, id: &str, headers: &str, body: &str) -> String {
    format!(
        "From: {from}\r\nTo: helpdesk@helpdesk.test\r\nMessage-ID: <{id}@mail.test>\r\n\
         Subject: Printer {id}\r\n{headers}\r\n{body}"
    )
}

/// The announcement in the ticket's timeline.
fn announcement(ticket: &Value) -> &Value {
    let timeline = ticket["timeline"].as_array().unwrap();
    let mut found = timeline.iter().filter(|one| one["recipients"].is_array());
    found.next().expect("an announcement")
}

pub(super) fn answering(id: &str) -> String {
    format!("In-Reply-To: <{id}@mail.test>\r\nReferences: <{id}@mail.test>\r\n")
}

impl Desk {
    pub(super) async fn new(db: &PgPool) -> Desk {
        let brightfield = testing::customer(db, "Brightfield").await;
        let marco = Client::new(db).await;
        let domains = format!("/api/customers/{brightfield}/domains");
        let domain = json!({"domain": "brightfield.test"});
        marco.does("POST", &domains, domain, DONE).await;
        let ada = testing::requester(db, brightfield, ADA).await;
        let desk = Desk {
            db: db.clone(),
            marco,
            brightfield,
            ada,
            bo: testing::requester(db, brightfield, BO).await,
        };
        desk.named(ada, NAME).await;
        desk.named(desk.bo, "Bo").await;
        desk
    }

    pub(super) async fn named(&self, requester: Uuid, name: &str) {
        let details = json!({"name": name});
        let path = format!("/api/requesters/{requester}");
        self.marco.does("PUT", &path, details, DONE).await;
    }

    /// The e-mail arrives; the number of the ticket it is on, if any.
    pub(super) async fn receives(&self, raw: &str) -> Option<i64> {
        stored_with_its_original(&self.db, raw).await;
        sqlx::query_scalar(
            "SELECT t.number FROM messages m LEFT JOIN tickets t ON t.id = m.ticket_id
             WHERE m.raw = $1 ORDER BY m.created_at DESC LIMIT 1",
        )
        .bind(raw.as_bytes())
        .fetch_one(&self.db)
        .await
        .unwrap()
    }

    /// Ada writes the e-mail `id`, which opens a ticket; its number.
    pub(super) async fn adas_ticket(&self, id: &str) -> i64 {
        let raw = e_mail(&format!("{NAME} <{ADA}>"), id, "", "It jams.\r\n");
        self.receives(&raw).await.expect("a ticket")
    }

    /// As [`Desk::adas_ticket`], by Bo.
    pub(super) async fn bos_ticket(&self, id: &str) -> i64 {
        let raw = e_mail(&format!("Bo <{BO}>"), id, "", "It jams.\r\n");
        self.receives(&raw).await.expect("a ticket")
    }

    /// The requester gets the announcements and the solutions of their customer's tickets, at `address`.
    pub(super) async fn is_key(&self, requester: Uuid, address: &str) {
        let path = format!("/api/requesters/{requester}/key");
        let key = json!({"contact_address": address});
        self.marco.does("PUT", &path, key, DONE).await;
    }

    pub(super) async fn closes(&self, number: i64) {
        self.marco.moves(number, "closed").await;
    }

    pub(super) async fn departs(&self, requester: Uuid) {
        let path = format!("/api/requesters/{requester}/depart");
        let (status, answer) = self.marco.call("POST", &path, None).await;
        assert_eq!(status, DONE, "{answer}");
    }

    /// Ada departs and is anonymised, with the command; every ticket of hers is closed.
    pub(super) async fn anonymises_ada(&self) {
        self.departs(self.ada).await;
        self.anonymises(self.ada, NAME).await.unwrap();
    }

    pub(super) async fn anonymises(&self, requester: Uuid, name: &str) -> anyhow::Result<()> {
        let id = requester.to_string();
        run(&self.db, &["requester", "anonymise", &id, "--name", name]).await
    }

    pub(super) async fn sends_what_is_due(&self) -> Vec<(lettre::address::Envelope, String)> {
        let transport = AsyncStubTransport::new_ok();
        crate::outbound::deliver_due(&self.db, &transport, &Clock::shifted(), None)
            .await
            .unwrap();
        transport.messages().await
    }

    /// Everything the database has, a line for each row, but for the statistics of its own.
    pub(super) async fn everything(&self) -> Vec<String> {
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT table_name::text FROM information_schema.tables
             WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1",
        )
        .fetch_all(&self.db)
        .await
        .unwrap();
        let mut rows = Vec::new();
        for table in tables {
            let sql = format!("SELECT '{table}: ' || one::text FROM \"{table}\" one ORDER BY 1");
            let found: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .fetch_all(&self.db)
                .await
                .unwrap();
            rows.extend(found);
        }
        rows
    }
}

/// Columns by table.
pub(super) type Columns = [(&'static str, &'static [&'static str])];

/// The columns that can tell who a requester was, or what was written on their tickets. Each is filled by
/// [`nothing_is_left_of_a_requester`], which fails for one it leaves without.
pub(super) const TELLS: &Columns = &[
    ("announcement_recipients", &["name", "address"]),
    ("drafts", &["body"]),
    ("events", &["data"]),
    (
        "messages",
        &[
            "rfc_message_id",
            "in_reply_to",
            "references",
            "from_address",
            "from_name",
            "subject",
            "body_text",
            "raw",
            "to_address",
            "last_error",
        ],
    ),
    ("notes", &["body"]),
    ("portal_sign_in_links", &["address"]),
    (
        "portal_sign_in_mail",
        &["to_address", "body_text", "last_error"],
    ),
    ("proposals", &["content", "rationale"]),
    ("requester_address_periods", &["address"]),
    ("requester_addresses", &["address"]),
    ("requester_identities", &["subject", "linked_by"]),
    ("requester_sessions", &["address", "id_token"]),
    (
        "requesters",
        &["name", "phone_numbers", "job_title", "notes"],
    ),
    ("sign_in_failures", &["account"]),
    ("tickets", &["title"]),
];

/// The columns that can tell which customer one was, or its sites and assets, and nothing of a requester who departed.
/// Each is filled, with those of [`TELLS`], by `anonymising_customers::nothing_is_left_of_a_customer`.
pub(super) const TELLS_OF_A_CUSTOMER: &Columns = &[
    (
        "asset_link_proposals",
        &["reference", "name", "serial_number"],
    ),
    ("asset_linked_addons", &["reference"]),
    ("assets", &["name", "source_ref", "serial_number"]),
    ("customer_domains", &["domain"]),
    (
        "customers",
        &[
            "name",
            "legal_name",
            "tax_id",
            "address",
            "phone",
            "website",
            "notes",
        ],
    ),
    ("external_references", &["name"]),
    // The address of a key requester, who departs first when it is they who are anonymised.
    ("key_requesters", &["contact_address"]),
    ("listed_names", &["name"]),
    ("portal_links_by_domain", &["domain"]),
    ("reported_conflicts", &["sentence"]),
    ("sites", &["name", "address"]),
];

/// The other columns that can hold a text, with why they tell nothing of a requester or of what was written on
/// their tickets, nor of a customer. A column that is in none of the lists fails [`every_column_is_known`]: whoever
/// adds one says here, or in [`TELLS`] or [`TELLS_OF_A_CUSTOMER`], what it holds.
const TELLS_NOTHING: &[(&str, &Columns)] = &[
    (
        "words of a fixed list, which the product writes",
        &[
            ("agent_sessions", &["opened_with"]),
            ("asset_link_proposals", &["matched_by", "state"]),
            ("customers", &["sla_choice"]),
            ("drafts", &["mode"]),
            ("entries_removed", &["category"]),
            ("events", &["kind"]),
            ("faults", &["of", "which", "way", "reason"]),
            ("identity_provider_sign_ins", &["side"]),
            ("installation_settings", &["inbox_time_limit_unit"]),
            ("messages", &["direction", "sorted_as", "text_not_kept"]),
            ("proposals", &["kind", "state"]),
            ("remote_sessions", &["view", "refused"]),
            ("requester_sessions", &["opened_with"]),
            ("requesters", &["portal_language"]),
            ("sign_in_failures", &["counted_as"]),
            (
                "sla_version_times",
                &["priority", "first_response_unit", "solution_unit"],
            ),
            ("ticket_deadlines", &["kind", "outcome"]),
            (
                "ticket_history",
                &[
                    "old_state",
                    "new_state",
                    "old_priority",
                    "new_priority",
                    "old_waiting_reason",
                    "new_waiting_reason",
                    "unassigned_because",
                ],
            ),
            (
                "tickets",
                &["state", "priority", "origin", "waiting_reason"],
            ),
        ],
    ),
    (
        "hashes and secrets made at random, and network addresses that ten minutes or a day remove",
        &[
            ("addon_runs", &["address"]),
            (
                "agent_app_setups",
                &[
                    "session_token_hash",
                    "app_key",
                    "recovery_code_hashes",
                    "given_code_hash",
                ],
            ),
            ("agent_known_browsers", &["mark_hash"]),
            (
                "agent_new_recovery_codes",
                &["session_token_hash", "code_hashes", "given_code_hash"],
            ),
            ("agent_password_links", &["token_hash"]),
            ("agent_password_mail", &["link_token_hash"]),
            ("agent_recovery_codes", &["code_hash"]),
            ("agent_sign_in_methods", &["method", "app_key"]),
            ("agent_sign_ins_under_way", &["token_hash"]),
            (
                "identity_provider_sign_ins",
                &["state_hash", "nonce", "pkce_verifier", "address"],
            ),
            ("portal_sign_in_links", &["token_hash"]),
            ("portal_sign_in_mail", &["link_token_hash"]),
            ("requester_sessions", &["token_hash"]),
            ("sign_in_failures", &["address"]),
        ],
    ),
    (
        "what the help desk calls itself in the e-mails it sends, and the subject of those with a link, which \
         the product writes",
        &[
            (
                "agent_password_mail",
                &["from_address", "from_name", "subject"],
            ),
            (
                "portal_sign_in_mail",
                &["from_address", "from_name", "subject"],
            ),
        ],
    ),
    (
        "the text of an announcement, which stays as it was sent to everybody",
        &[("announcements", &["subject", "body"])],
    ),
    (
        "a value derived from the installation's key, and the help desk's own agents, with the e-mail that takes a \
         link to one of them, roles, settings and lists",
        &[
            ("agent_identities", &["issuer", "subject"]),
            (
                "agent_password_mail",
                &["to_address", "body_text", "last_error"],
            ),
            ("agent_sessions", &["token_hash", "id_token"]),
            ("agents", &["email", "name", "password_hash"]),
            ("asset_kinds", &["name", "icon"]),
            ("installation_key", &["check_value"]),
            (
                "installation_settings",
                &["live_details_order", "country", "time_zone"],
            ),
            ("roles", &["name", "permissions"]),
            ("services", &["name", "description"]),
            ("slas", &["name"]),
            (
                "syslog_server",
                &["host", "certificate_authority", "failing_for", "categories"],
            ),
            ("topics", &["names"]),
        ],
    ),
    (
        "of a customer and its assets, which add-on and which country: what a customer loses too, as its own test sees",
        &[
            ("asset_link_proposals", &["addon"]),
            ("asset_linked_addons", &["addon"]),
            ("assets", &["source_addon"]),
            ("customers", &["tax_country"]),
        ],
    ),
    (
        "the external references and mail domains of a customer being anonymised, null once it is anonymised",
        &[("customers", &["anonymising_words"])],
    ),
    (
        "add-ons, and how they refer to assets, customers and the tickets they opened",
        &[
            (
                "addons",
                &[
                    "name",
                    "url",
                    "event_secret",
                    "token_hash",
                    "events",
                    "scopes",
                    "display_name",
                ],
            ),
            ("conflict_lists", &["addon"]),
            ("event_deliveries", &["last_error"]),
            ("external_references", &["system"]),
            ("listed_names", &["addon"]),
            ("name_lists", &["addon", "system"]),
            ("remote_sessions", &["addon", "addon_session_id"]),
            ("reported_conflicts", &["addon"]),
            ("tickets", &["addon_reference"]),
        ],
    ),
    (
        "the issuer, which is the identity provider's",
        &[("requester_identities", &["issuer"])],
    ),
    (
        "the activity record, which tells of requesters and tickets by their identifiers alone",
        &[(
            "security_record",
            &[
                "kind",
                "by_whom",
                "by_name",
                "address",
                "concerns",
                "concerns_name",
                "sign_in_method",
                "refused_for",
                "before",
                "after",
                "category",
            ],
        )],
    ),
    (
        "versions of the product and the mailbox it reads",
        &[
            ("core_runs", &["version"]),
            ("installed_version", &["version"]),
            ("mailbox_cursors", &["mailbox", "account"]),
        ],
    ),
];

/// The columns of `lists`, each after its table.
pub(super) fn listed<'a>(
    lists: impl Iterator<Item = &'a (&'a str, &'a [&'a str])>,
) -> Vec<(String, String)> {
    lists
        .flat_map(|(table, columns)| {
            columns
                .iter()
                .map(|column| ((*table).to_owned(), (*column).to_owned()))
        })
        .collect()
}

/// Every column whose type can hold a text, or is not known here, is said to tell of a requester or not to.
#[sqlx::test]
async fn every_column_is_known(db: PgPool) {
    let there: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.table_name::text, c.column_name::text
         FROM information_schema.columns c
         JOIN information_schema.tables t USING (table_schema, table_name)
         WHERE c.table_schema = 'public' AND t.table_type = 'BASE TABLE'
           AND c.table_name <> '_sqlx_migrations'
           -- The type of an array is that of its elements after a low line.
           AND ltrim(c.udt_name, '_') <> ALL('{uuid,bool,int2,int4,int8,numeric,float4,float8,
                                               date,time,timestamp,timestamptz,interval}')
         ORDER BY 1, 2",
    )
    .fetch_all(&db)
    .await
    .unwrap();
    let mut known = listed(TELLS.iter().chain(TELLS_OF_A_CUSTOMER));
    known.extend(listed(TELLS_NOTHING.iter().flat_map(|(_, tables)| *tables)));
    known.sort();
    let once: BTreeSet<&(String, String)> = known.iter().collect();
    assert_eq!(known.len(), once.len(), "a column is in two lists");
    assert_eq!(
        there, known,
        "a column that can hold a text is missing from TELLS, TELLS_OF_A_CUSTOMER and TELLS_NOTHING, or is no more: \
         when it can tell of a requester, have a text of a ticket or tell of a customer, `anonymising` empties it \
         too, and the test that nothing is left of a requester, or of a customer, fills it"
    );
}

/// Ada's history with the help desk, with [`TELLING`] in all that tells of her and in every text of her
/// tickets, and nowhere else; and she departed, every ticket of hers closed. Gives her two tickets and
/// Bo's.
pub(super) async fn history(desk: &Desk) -> [i64; 3] {
    let Desk { db, marco, .. } = desk;
    let kinds = [crate::addons::MESSAGE_RECEIVED.to_owned()];
    let line = Recording::command_line();
    let nowhere = "http://127.0.0.1:9";
    crate::addons::register(db, line, "watchtower", nowhere, &kinds, &[], None)
        .await
        .unwrap();
    let assistant = addon(db, marco, "assistant", &["proposals:write"]).await;
    let recording = json!({"on": true, "acknowledged": true});
    let path = "/api/ticket-work-recording";
    marco.does("PUT", path, recording, DONE).await;
    // What the record says waits for a syslog server too, which nobody answers for.
    let server = json!({"host": "127.0.0.1", "port": 9, "encrypted": false,
                        "unencrypted_acknowledged": true});
    let path = "/api/admin/security-record/syslog-server";
    marco.does("PUT", path, server, DONE).await;
    let details = json!({
        "name": NAME, "phone_numbers": [format!("02 5550 {TELLING}")],
        "job_title": format!("{TELLING} buyer"), "notes": format!("Call {TELLING} before nine"),
    });
    let ada = format!("/api/requesters/{}", desk.ada);
    marco.does("PUT", &ada, details, DONE).await;
    desk.is_key(desk.ada, ADA).await;

    // Written from an address she has no more, with the text in base64 and in HTML.
    let old = format!("{TELLING}.old@brightfield.test");
    let addresses = format!("{ada}/addresses");
    let address = json!({"address": old});
    marco.does("POST", &addresses, address, DONE).await;
    let words = format!("Good morning, I am {TELLING} and my screen is black.");
    let encoded: String = sqlx::query_scalar("SELECT encode(convert_to($1, 'UTF8'), 'base64')")
        .bind(&words)
        .fetch_one(db)
        .await
        .unwrap();
    let parts = format!(
        "--b\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n\
         {encoded}\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>{words}</p>\r\n--b--\r\n"
    );
    let multipart = "MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n";
    let first = format!("one.{TELLING}");
    let raw = e_mail(&format!("{NAME} <{old}>"), &first, multipart, &parts);
    let own = desk.receives(&raw).await.expect("a ticket");
    let (status, answer) = marco
        .call("DELETE", &format!("{addresses}/{old}"), None)
        .await;
    assert_eq!(status, DONE, "{answer}");

    // What agents and add-ons write on it, and what Ada does in the portal.
    let portal = Client::requester(db, ADA).await;
    let body = json!({"body": format!("Perché? {TELLING}")});
    let messages = format!("/api/portal/tickets/{own}/messages");
    portal.does("POST", &messages, body, CREATED).await;
    let reply = json!({"body": format!("Dear {TELLING}, restart it."), "then": "waiting"});
    let accepted = StatusCode::ACCEPTED;
    marco
        .does("POST", &uri(own, "replies"), reply, accepted)
        .await;
    let note = json!({"body": format!("{TELLING} is on the phone")});
    marco.does("POST", &uri(own, "notes"), note, CREATED).await;
    let sara = agent_with(
        db,
        "sara@northgate.test",
        &[Permission::WorkTickets],
        &CustomerAccess::All,
    )
    .await;
    let draft = json!({"mode": "note", "body": format!("{TELLING} called")});
    sara.does("PUT", &uri(own, "draft"), draft, DONE).await;
    for body in ["Is it you, {}?", "Hello {}"] {
        let proposal = json!({"ticket_number": own,
            "rationale": {"en": format!("{TELLING} asks"), "it": format!("{TELLING} chiede")},
            "content": {"kind": "reply", "body": body.replace("{}", TELLING)}});
        let path = "/api/addon/proposals";
        assistant.does("POST", path, proposal, CREATED).await;
    }

    // Another ticket of hers, and one of Bo's that she answers, of which she gets the solution as the key
    // requester, all children of one parent. They are told of it, and only then solved.
    let second = desk.adas_ticket(&format!("two.{TELLING}")).await;
    let bos = desk.bos_ticket("three").await;
    let raw = e_mail(
        &format!("{NAME} <{ADA}>"),
        &format!("four.{TELLING}"),
        &answering("three"),
        &format!("Mine too. {TELLING}\r\n"),
    );
    assert_eq!(desk.receives(&raw).await, Some(bos));
    let parent = testing::ticket(
        db,
        testing::help_desk(db).await,
        None,
        "five@northgate.test",
    )
    .await;
    for child in [second, bos] {
        let on = json!({"parent_number": parent});
        marco.does("PUT", &uri(child, "parent"), on, DONE).await;
    }
    let told = json!({"body": "The printers are down."});
    let path = uri(parent, "announcements");
    marco.does("POST", &path, told, CREATED).await;
    let solved = json!({"body": "The printers work again."});
    let path = uri(parent, "resolve-children");
    marco.does("POST", &path, solved, StatusCode::OK).await;
    desk.sends_what_is_due().await;
    // Bo answers her message.
    let quotes_nothing = e_mail(
        &format!("Bo <{BO}>"),
        "six",
        &answering(&format!("four.{TELLING}")),
        "Thanks!\r\n",
    );
    assert_eq!(desk.receives(&quotes_nothing).await, Some(bos));
    // One to Ada that the mail server refuses.
    let reply = json!({"body": format!("Well, {TELLING}?"), "then": "waiting"});
    marco
        .does("POST", &uri(own, "replies"), reply, accepted)
        .await;
    sqlx::query("UPDATE messages SET last_error = $1, send_attempts = 1 WHERE sent_at IS NULL AND direction = 'outbound'")
        .bind(format!("550 no such user <{ADA}>"))
        .execute(db)
        .await
        .unwrap();
    let why = crate::faults::Answered::MessagesRefused;
    let what = crate::faults::Attempted::Messages;
    crate::faults::failed_for_good(db, &Clock::system(), what, why).await;
    for number in [own, second] {
        desk.closes(number).await;
    }

    // What she writes once she departed waits in the inbox, where an add-on proposes what to do.
    desk.departs(desk.ada).await;
    for (id, discarded) in [("seven", true), ("eight", false)] {
        let id = format!("{id}.{TELLING}");
        let raw = e_mail(&format!("{NAME} <{ADA}>"), &id, "", "It is {TELLING}.\r\n");
        assert_eq!(desk.receives(&raw).await, None);
        let inbox = marco.get("/api/inbox").await;
        let message = inbox[0]["id"].as_str().unwrap();
        let proposal = json!({"message_id": message,
            "rationale": {"en": format!("{TELLING} left"), "it": format!("{TELLING} è via")},
            "content": {"kind": "triage", "action": "discard"}});
        let path = "/api/addon/proposals";
        assistant.does("POST", path, proposal, CREATED).await;
        if discarded {
            let path = format!("/api/inbox/{message}/discard");
            let (status, answer) = marco.call("POST", &path, None).await;
            assert_eq!(status, DONE, "{answer}");
        }
    }
    // Her sign-ins end as she departs: what one under way would leave.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO requester_sessions (token_hash, requester_id, address, created_at, last_active_at, opened_with,
                                         id_token)
         VALUES ('\\x01', '{ada}', '{ADA}', now(), now(), 'openid_connect', 'a.{TELLING}.b');
         INSERT INTO requester_identities (issuer, subject, requester_id, linked_by)
         VALUES ('https://login.example.com', '{TELLING}', '{ada}', '{ADA}');
         INSERT INTO portal_sign_in_links (token_hash, requester_id, address, created_at, ends_at)
         VALUES ('\\x02', '{ada}', '{ADA}', now(), now() + interval '15 minutes');
         INSERT INTO portal_sign_in_mail (link_token_hash, from_address, to_address, subject, body_text,
                                          created_at, last_error)
         VALUES ('\\x02', 'helpdesk@helpdesk.test', '{ADA}', 'Sign in', 'Dear {TELLING}', now(), 'no {ADA}');
         INSERT INTO sign_in_failures (id, account, address, failed_at)
         VALUES (gen_random_uuid(), '{ADA}', '203.0.113.9', now())",
        ada = desk.ada,
    )))
    .execute(db)
    .await
    .unwrap();
    [own, second, bos]
}

/// Everything that tells who Ada was, and every text of her tickets, goes from wherever the core keeps it, in
/// whatever form: every column of every table is looked in, and each that can have it did.
#[sqlx::test]
async fn nothing_is_left_of_a_requester(db: PgPool) {
    let desk = Desk::new(&db).await;
    let [own, _, bos] = history(&desk).await;
    let mut tells = listed(TELLS.iter());
    tells.sort();
    let mut filled = columns_with(&db, TELLING).await;
    filled.sort();
    assert_eq!(
        filled, tells,
        "the test fills every column of TELLS, and no other has it"
    );

    desk.anonymises(desk.ada, NAME).await.unwrap();
    assert_eq!(columns_with(&db, TELLING).await, []);

    // What others wrote on Bo's ticket stays, and no e-mail leaves for Ada.
    let ticket = desk.marco.get(&format!("/api/tickets/{bos}")).await;
    let texts: Vec<&str> = ticket["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["body_text"].as_str())
        .collect();
    for (text, times) in [
        ("It jams.\r\n", 1),
        ("[anonymised]", 1),
        ("The printers work again.", 1),
        ("Thanks!\r\n", 1),
    ] {
        let there = texts.iter().filter(|one| **one == text).count();
        assert_eq!(there, times, "{text:?}: {texts:?}");
    }
    assert_eq!(desk.sends_what_is_due().await, []);
    let outbox = desk.marco.get("/api/admin/mail").await["outbox"].clone();
    assert_eq!(
        (&outbox["waiting"], &outbox["failing"]),
        (&json!(0), &json!([])),
        "{outbox}"
    );

    // The record says it once: who, when and whom, by identifier.
    let recorded = desk.recorded().await;
    assert_eq!(recorded.len(), 1);
    let entry = &recorded[0];
    assert_eq!(entry["by_whom"], "command_line");
    assert_eq!(entry["category"], "security");
    assert_eq!(entry["concerns"], "requester");
    assert_eq!(entry["concerns_id"], json!(desk.ada));
    assert_eq!(entry["concerns_name"], Value::Null);
    assert_eq!(
        (&entry["before"], &entry["after"]),
        (&Value::Null, &Value::Null)
    );
    let removals: i32 = sqlx::query_scalar("SELECT removals FROM tickets WHERE number = $1")
        .bind(own)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(removals, 1);
}

impl Desk {
    /// The entries of the activity record of requesters anonymised.
    pub(super) async fn recorded(&self) -> Vec<Value> {
        let page = "/api/admin/security-record?kind=requester.anonymised";
        self.marco.get(page).await["entries"]
            .as_array()
            .unwrap()
            .clone()
    }

    /// What the command says, given `typed` on its input when it asks for the name.
    pub(super) async fn command(
        &self,
        requester: &str,
        typed: &str,
    ) -> (anyhow::Result<()>, String) {
        let mut out = Vec::new();
        let command = RequesterCommand::Anonymise {
            requester: requester.to_owned(),
            name: None,
        };
        let done = cli::requester(&self.db, command, &mut typed.as_bytes(), &mut out).await;
        (done, String::from_utf8(out).unwrap())
    }
}

/// Whoever did not depart, or has a ticket not closed, is not anonymised: the reason is told, before the
/// name is asked for too, and nothing changes.
#[sqlx::test]
async fn a_requester_still_there_or_with_a_ticket_open_is_refused(db: PgPool) {
    let desk = Desk::new(&db).await;
    let numbers = [desk.adas_ticket("one").await, desk.adas_ticket("two").await];
    desk.closes(numbers[0]).await;
    let refused = async |why: &str| {
        let before = desk.everything().await;
        let error = desk.anonymises(desk.ada, NAME).await.unwrap_err();
        assert_eq!(error.to_string(), why);
        let (asked, said) = desk.command(ADA, NAME).await;
        assert_eq!(asked.unwrap_err().to_string(), why);
        assert_eq!(said, "");
        // By whoever asks the core for it, without the command.
        let mut tx = db.begin().await.unwrap();
        let now = Clock::system().now();
        let refused = anonymising::anonymise(&mut tx, now, &[desk.ada], &[]).await;
        assert_eq!(testing::refusal(refused), why);
        tx.rollback().await.unwrap();
        assert_eq!(desk.everything().await, before);
    };
    refused("the requester has not departed: mark them as departed from their customer first")
        .await;
    desk.departs(desk.ada).await;
    refused(&format!(
        "only closed tickets are anonymised, and 1 is not closed: #{}; close them first",
        numbers[1]
    ))
    .await;
    desk.closes(numbers[1]).await;
    desk.anonymises(desk.ada, NAME).await.unwrap();

    // A ticket alone too.
    let bos = desk.bos_ticket("three").await;
    let mut tx = db.begin().await.unwrap();
    let id = ticket_id(&db, bos).await;
    let refused = anonymising::anonymise(&mut tx, Clock::system().now(), &[], &[id]).await;
    assert_eq!(
        testing::refusal(refused),
        format!(
            "only closed tickets are anonymised, and 1 is not closed: #{bos}; close them first"
        )
    );
}

/// Without its entry in the record nothing is anonymised, the last thing written; done again, nothing more
/// changes, and the record has one entry.
#[sqlx::test]
async fn it_is_all_or_nothing_and_once(db: PgPool) {
    let desk = Desk::new(&db).await;
    history(&desk).await;
    let before = desk.everything().await;
    refuse_entries(&db, true).await;
    assert!(desk.anonymises(desk.ada, NAME).await.is_err());
    refuse_entries(&db, false).await;
    assert_eq!(desk.everything().await, before);

    desk.anonymises(desk.ada, NAME).await.unwrap();
    let after = desk.everything().await;
    assert_ne!(after, before);
    // The name is no more, and none is asked for.
    desk.anonymises(desk.ada, NAME).await.unwrap();
    let (done, said) = desk.command(&desk.ada.to_string(), "").await;
    done.unwrap();
    assert!(said.starts_with("already anonymised, on "), "{said}");
    let mut tx = db.begin().await.unwrap();
    let now = Clock::system().now();
    let tickets: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM tickets WHERE requester_id = $1")
        .bind(desk.ada)
        .fetch_all(&db)
        .await
        .unwrap();
    let again = anonymising::anonymise(&mut tx, now, &[desk.ada], &tickets).await;
    assert!(!again.unwrap());
    tx.commit().await.unwrap();
    assert_eq!(desk.everything().await, after);
    assert_eq!(desk.recorded().await.len(), 1);
}

/// A core that stops midway leaves everything as it was: its connection ends with the work half done.
#[sqlx::test]
async fn a_core_that_stops_midway_changes_nothing(db: PgPool) {
    let desk = Desk::new(&db).await;
    history(&desk).await;
    let before = desk.everything().await;
    // The entry waits for this, after all the rest is done.
    let mut holder = db.begin().await.unwrap();
    sqlx::query("LOCK TABLE security_record IN EXCLUSIVE MODE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let stopped = async {
        assert!(testing::some_statement_waits_for_a_lock(&db).await);
        let ended: i64 = sqlx::query_scalar(
            "SELECT count(pg_terminate_backend(a.pid)) FROM pg_stat_activity a
             WHERE a.datname = current_database() AND a.wait_event_type = 'Lock'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(ended, 1);
    };
    let (done, ()) = tokio::join!(desk.anonymises(desk.ada, NAME), stopped);
    assert!(done.is_err());
    holder.rollback().await.unwrap();
    assert_eq!(desk.everything().await, before);
    desk.anonymises(desk.ada, NAME).await.unwrap();
    assert_eq!(columns_with(&db, TELLING).await, []);
}

/// The command says whom and what it concerns and that it cannot be undone, and goes on once their name is
/// typed as it is: anything else changes nothing.
#[sqlx::test]
async fn the_command_says_what_it_does_and_wants_the_name(db: PgPool) {
    let desk = Desk::new(&db).await;
    let [.., bos] = history(&desk).await;
    let before = desk.everything().await;
    for typed in ["", "\n", "y\n", "Ada\n", "ada QUOKKA4471ZEPHYR\n"] {
        let (done, said) = desk.command(ADA, typed).await;
        assert_eq!(
            done.unwrap_err().to_string(),
            if typed.is_empty() {
                "nobody can type the name here: run the command in a terminal, or give the name with \
                 --name; nothing was changed"
            } else {
                "that is not the requester's name, which is to be typed as shown: nothing was changed"
            },
            "{typed:?}"
        );
        assert_eq!(
            said,
            format!(
                "{NAME}, a requester of Brightfield\n\
                 What goes for good:\n\
                 - their name, addresses and details, and how they sign in to the portal\n\
                 - the title, the messages and the notes of 2 tickets of theirs\n\
                 - what they wrote on 1 ticket of others: #{bos}\n\
                 - 1 message of theirs waiting in the inbox, discarded\n\
                 - 2 e-mails not sent yet, which will not be\n\
                 What stays, and may say who they are:\n\
                 - what others wrote on those tickets: read them first\n\
                 This cannot be undone. To go on, type their name: "
            )
        );
    }
    assert!(desk.anonymises(desk.ada, "Ada").await.is_err());
    assert_eq!(desk.everything().await, before);

    for nobody in [&Uuid::nil().to_string(), "nobody@brightfield.test"] {
        let (done, _) = desk.command(nobody, NAME).await;
        assert_eq!(
            done.unwrap_err().to_string(),
            "requester not found: give one of their addresses or their identifier"
        );
    }
    let (done, said) = desk
        .command(&ADA.to_uppercase(), &format!("{NAME}\r\n"))
        .await;
    done.unwrap();
    assert!(said.ends_with("type their name: anonymised\n"), "{said}");
    assert_eq!(columns_with(&db, TELLING).await, []);

    // Cleo, a key requester, writes on Bo's closed ticket: hers follows it, with its title.
    desk.departs(desk.bo).await;
    desk.closes(bos).await;
    let cleo = "cleo@brightfield.test";
    let key = testing::requester(&db, desk.brightfield, cleo).await;
    desk.is_key(key, cleo).await;
    let messages = format!("/api/portal/tickets/{bos}/messages");
    let body = json!({"body": "It jams again."});
    let cleo = Client::requester(&db, cleo).await;
    let opened = cleo.does("POST", &messages, body, CREATED).await;
    let (_, said) = desk.command(BO, "").await;
    assert!(
        said.starts_with("Bo, a requester of Brightfield\n"),
        "{said}"
    );
    let follower = &opened["number"];
    let stays = format!(
        "\nWhat stays, and may say who they are:\n\
         - the title of 1 ticket of others, opened from an address of theirs or following a ticket of theirs: #{follower}\n"
    );
    assert!(said.contains(&stays), "{said}");

    // A requester nobody gave a name to is told by their address, and then by their identifier.
    desk.named(desk.bo, "").await;
    let (_, said) = desk.command(BO, "").await;
    assert!(
        said.starts_with(&format!("{BO}, a requester of Brightfield\n")),
        "{said}"
    );
    desk.anonymises(desk.bo, BO).await.unwrap();
}

/// The one function takes tickets alone as well, and many at once: each ticket loses its texts, whoever
/// wrote them, and nothing else, and its requester stays as they are.
#[sqlx::test]
async fn tickets_are_anonymised_alone_and_many_at_once(db: PgPool) {
    let desk = Desk::new(&db).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let first = desk.adas_ticket("one").await;
    let second = desk.bos_ticket("two").await;
    let nobodys = testing::ticket(&db, oakmont, None, "three@oakmont.test").await;
    let left = desk.adas_ticket("four").await;
    for number in [first, second, nobodys, left] {
        desk.closes(number).await;
    }
    let ada = format!("/api/requesters/{}", desk.ada);
    let before = desk.marco.get(&ada).await;
    let mut ids = Vec::new();
    for number in [first, second, nobodys] {
        ids.push(ticket_id(&db, number).await);
    }
    let mut tx = db.begin().await.unwrap();
    let now = Clock::system().now();
    assert!(
        anonymising::anonymise(&mut tx, now, &[], &ids)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();

    for (number, requester) in [(first, Some(NAME)), (second, Some("Bo")), (nobodys, None)] {
        let ticket = desk.marco.get(&format!("/api/tickets/{number}")).await;
        assert_eq!(ticket["title"], "Anonymised ticket");
        assert!(ticket["anonymised_at"].is_string());
        assert_eq!(ticket["requester"]["name"], json!(requester));
        for entry in ticket["timeline"].as_array().unwrap() {
            if entry["kind"] == "message" {
                assert_eq!(entry["body_text"], "[anonymised]");
                assert_eq!(entry["subject"], "Anonymised message");
            }
        }
    }
    let ticket = desk.marco.get(&format!("/api/tickets/{left}")).await;
    assert_eq!(ticket["title"], "Printer four");
    assert_eq!(ticket["anonymised_at"], Value::Null);
    assert_eq!(desk.marco.get(&ada).await, before);

    // A requester with a ticket anonymised before goes with the rest.
    desk.departs(desk.ada).await;
    desk.anonymises(desk.ada, NAME).await.unwrap();
    assert_eq!(columns_with(&db, TELLING).await, []);
}

/// The data of a requester merged into another goes with that one's: also the address they were told of an
/// announcement at, and the name they had then.
#[sqlx::test]
async fn a_merged_requester_goes_with_the_one_who_stays(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.is_key(desk.ada, ADA).await;
    let number = desk.adas_ticket("one").await;
    let own = testing::help_desk(&db).await;
    let parent = testing::ticket(&db, own, None, "two@northgate.test").await;
    let on = json!({"parent_number": parent});
    desk.marco
        .does("PUT", &uri(number, "parent"), on, DONE)
        .await;
    let told = json!({"body": "The printers are down."});
    let path = uri(parent, "announcements");
    desk.marco.does("POST", &path, told, CREATED).await;
    desk.closes(number).await;
    let merge = format!("/api/requesters/{}/merge", desk.bo);
    let merged = json!({"requester_id": desk.ada});
    desk.marco.does("POST", &merge, merged, DONE).await;
    desk.departs(desk.bo).await;
    desk.anonymises(desk.bo, "Bo").await.unwrap();
    assert_eq!(columns_with(&db, TELLING).await, []);
    let ticket = desk.marco.get(&format!("/api/tickets/{parent}")).await;
    let recipient = &announcement(&ticket)["recipients"][0];
    assert_eq!(recipient["name"], Value::Null);
    assert_eq!(recipient["address"], "(anonymised)");
    assert!(recipient["anonymised_at"].is_string(), "{recipient}");

    // Nobody is merged into them, nor are they into anybody.
    let eve = testing::requester(&db, desk.brightfield, "eve@brightfield.test").await;
    for (kept, merged) in [(desk.bo, eve), (eve, desk.bo)] {
        let merge = format!("/api/requesters/{kept}/merge");
        let body = json!({"requester_id": merged});
        let (status, answer) = desk.marco.call("POST", &merge, Some(body)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    }
}

/// An e-mail from the address of somebody anonymised is from somebody new: of the customer whose mail domain
/// it has, or unknown, in the inbox, even when it answers what they wrote then.
#[sqlx::test]
async fn a_later_e_mail_is_from_somebody_new(db: PgPool) {
    let desk = Desk::new(&db).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let pat = testing::requester(&db, oakmont, "pat.quokka4471zephyr@example.com").await;
    desk.named(pat, "Pat").await;
    let first = desk.adas_ticket("one").await;
    let from_pat = "Pat <pat.quokka4471zephyr@example.com>";
    let pats = desk.receives(&e_mail(from_pat, "two", "", "Hi\r\n")).await;
    for number in [first, pats.unwrap()] {
        desk.closes(number).await;
    }
    desk.anonymises_ada().await;
    desk.departs(pat).await;
    desk.anonymises(pat, "Pat").await.unwrap();
    assert_eq!(columns_with(&db, TELLING).await, []);

    for (id, headers) in [("three", String::new()), ("four", answering("one"))] {
        let raw = e_mail(&format!("Ada <{ADA}>"), id, &headers, "Me again.\r\n");
        let number = desk.receives(&raw).await.expect("a ticket");
        let ticket = desk.marco.get(&format!("/api/tickets/{number}")).await;
        assert_eq!(ticket["title"], format!("Printer {id}"));
        assert_eq!(ticket["requester"]["name"], "Ada");
        assert_ne!(ticket["requester"]["id"], json!(desk.ada));
        assert_eq!(ticket["requester"]["departed"], false);
        assert_eq!(ticket["follows"], Value::Null);
    }
    let raw = e_mail(from_pat, "five", &answering("two"), "Hi again\r\n");
    assert_eq!(desk.receives(&raw).await, None);
    let inbox = desk.marco.get("/api/inbox").await;
    assert_eq!(inbox.as_array().unwrap().len(), 1);
    assert_eq!(inbox[0]["from_address"], "pat.quokka4471zephyr@example.com");
    assert_eq!(inbox[0]["sender"], Value::Null, "{}", inbox[0]);
}

/// The database lets an announcement and whom it went to change in no other way: not for a requester who is not
/// anonymised, nor into anything else, nor back.
#[sqlx::test]
async fn an_announcement_changes_in_no_other_way(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.is_key(desk.ada, ADA).await;
    desk.is_key(desk.bo, BO).await;
    let own = testing::help_desk(&db).await;
    let parent = testing::ticket(&db, own, None, "one@northgate.test").await;
    let adas = desk.adas_ticket("two").await;
    let bos = desk.bos_ticket("three").await;
    for child in [adas, bos] {
        let on = json!({"parent_number": parent});
        desk.marco
            .does("PUT", &uri(child, "parent"), on, DONE)
            .await;
    }
    let told = json!({"body": "The printers are down."});
    let path = uri(parent, "announcements");
    desk.marco.does("POST", &path, told, CREATED).await;
    desk.closes(adas).await;
    let ticket = format!("/api/tickets/{parent}");
    let before = announcement(&desk.marco.get(&ticket).await).clone();

    let refused = async |statement: &'static str, requester: Uuid| {
        let done = sqlx::query(statement).bind(requester).execute(&db).await;
        assert!(done.is_err(), "{statement}");
    };
    let all = [
        "UPDATE announcement_recipients SET name = 'X' WHERE requester_id = $1",
        "UPDATE announcement_recipients SET address = 'x@example.com' WHERE requester_id = $1",
        "UPDATE announcement_recipients SET name = NULL, anonymised_at = now(),
                address = '(anonymised ' || requester_id || ')' WHERE requester_id = $1",
        "UPDATE announcement_recipients SET customer_id = gen_random_uuid() WHERE requester_id = $1",
        "DELETE FROM announcement_recipients WHERE requester_id = $1",
        "UPDATE announcements SET body = 'X' WHERE $1::uuid IS NOT NULL",
        "UPDATE announcements SET subject = 'X' WHERE $1::uuid IS NOT NULL",
        "DELETE FROM announcements WHERE $1::uuid IS NOT NULL",
    ];
    for statement in all {
        refused(statement, desk.ada).await;
    }
    desk.anonymises_ada().await;
    for statement in all {
        refused(statement, desk.ada).await;
        refused(statement, desk.bo).await;
    }
    refused(
        "UPDATE announcement_recipients SET anonymised_at = NULL WHERE requester_id = $1",
        desk.ada,
    )
    .await;

    let after = announcement(&desk.marco.get(&ticket).await).clone();
    for said in ["id", "body", "subject", "created_at", "author_name"] {
        assert_eq!(after[said], before[said], "{said}");
    }
    let of = |announcement: &Value, name: &str| {
        let recipients = announcement["recipients"].as_array().unwrap();
        let mut found = recipients.iter().filter(|one| one["name"] == json!(name));
        found.next().cloned()
    };
    assert_eq!(of(&after, "Bo"), of(&before, "Bo"));
    assert!(of(&before, NAME).is_some() && of(&after, NAME).is_none());
    assert_eq!(after["recipients"].as_array().unwrap().len(), 2);
}

/// What was counted when somebody typed a requester's address on the agents' page goes with the rest, though only
/// a hash of it was kept.
#[sqlx::test]
async fn a_link_asked_for_with_their_address_is_forgotten(db: PgPool) {
    let desk = Desk::new(&db).await;
    for email in [ADA, BO] {
        let asked = json!({"email": email, "language": "en"});
        let accepted = StatusCode::ACCEPTED;
        desk.marco
            .does("POST", "/api/session/password-link", asked, accepted)
            .await;
    }
    let counted = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM sign_in_failures WHERE account LIKE 'sha256:%'")
            .fetch_one(&db)
            .await
            .unwrap()
    };
    assert_eq!(counted().await, 2);
    desk.anonymises_ada().await;
    assert_eq!(counted().await, 1, "Bo's stays");
}
