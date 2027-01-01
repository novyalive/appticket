//! Anonymising an offboarded customer with its requesters, its tickets, its sites and its assets
//! (docs/domain-rules.md, "Anonymising"; ADR 0022): what goes, from everywhere the core keeps it, when it is
//! refused, that it goes on from where it stopped with nothing added meanwhile, and that nothing brings it back.
//! The statistics are in statistics_anonymised.rs.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::anonymising::{
    ADA, BO, DONE, Desk, TELLING, TELLS, TELLS_OF_A_CUSTOMER, answering, e_mail, history, listed,
    uri,
};
use super::anonymising_meanwhile::HOLD_CUSTOMER;
use super::removed_passages::columns_with;
use super::security_record::refuse_entries;
use super::security_record_commands::run;
use super::{agent_with, crossed};
use crate::anonymising::customers::{self, Begun, UnderWay};
use crate::cli::{self, CustomerCommand};
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::roles::Permission;
use crate::security_record::Recording;
use crate::testing;

const CONFLICT: StatusCode = StatusCode::CONFLICT;
const CREATED: StatusCode = StatusCode::CREATED;
const OK: StatusCode = StatusCode::OK;
/// In everything that tells which customer Brightfield is, and its sites and assets.
const ITS: &str = "wombat7730tangle";
/// What refuses a change to a customer from when it is under way.
const REFUSED: &str =
    "The customer is anonymised, or is being anonymised: nothing of it can be changed.";

fn of(customer: Uuid, what: &str) -> String {
    format!("/api/customers/{customer}/{what}")
}

/// What confirms it, for who was shown `preview`.
fn confirming(preview: &Value) -> Value {
    json!({"name": preview["name"], "concerns": preview["concerns"]})
}

impl Desk {
    async fn offboards(&self, customer: Uuid) {
        let (status, answer) = self
            .marco
            .call("POST", &of(customer, "offboard"), None)
            .await;
        assert_eq!(status, DONE, "{answer}");
    }

    async fn shown(&self, customer: Uuid) -> Value {
        self.marco.get(&of(customer, "anonymising-preview")).await
    }

    /// Marco confirms what he is shown.
    async fn confirms(&self, customer: Uuid) {
        let confirmed = confirming(&self.shown(customer).await);
        let path = of(customer, "anonymise");
        let accepted = StatusCode::ACCEPTED;
        self.marco.does("POST", &path, confirmed, accepted).await;
    }

    /// A core that has just started goes on with what is under way.
    async fn goes_on(&self) {
        customers::go_on(&self.db, &Clock::system(), &mut UnderWay::new()).await;
    }

    /// Brightfield is offboarded and anonymised, through the API and by the core.
    async fn anonymises_brightfield(&self) {
        self.offboards(self.brightfield).await;
        self.confirms(self.brightfield).await;
        self.goes_on().await;
        let page = self.page(self.brightfield).await;
        assert!(page["anonymised_at"].is_string(), "{page}");
    }

    async fn page(&self, customer: Uuid) -> Value {
        self.marco.get(&format!("/api/customers/{customer}")).await
    }

    /// The entries of the activity record of kind `kind`.
    async fn entries(&self, kind: &str) -> Vec<Value> {
        let page = format!("/api/admin/security-record?kind={kind}");
        let page = self.marco.get(&page).await;
        page["entries"].as_array().unwrap().clone()
    }

    async fn is_refused(&self, method: &str, path: &str, body: Option<Value>, why: &str) {
        let (status, answer) = self.marco.call(method, path, body).await;
        assert_eq!(
            (status, answer["error"].as_str()),
            (CONFLICT, Some(why)),
            "{method} {path}: {answer}"
        );
    }

    /// Some statement of a test, which passes by the core.
    async fn sql(&self, statement: &str) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(statement.to_owned()))
            .execute(&self.db)
            .await
            .unwrap();
    }
}

/// Ada's history ([`history`]), and with [`ITS`] in it all that Brightfield has: details, domain, external
/// reference, a site, an asset of an add-on's that another is linked to, a link proposal still open, the names and a
/// conflict that the add-on lists, links asked for from its domain, and a message from there in the inbox. It is
/// offboarded in the end, with every ticket closed. Gives its site, its asset and the last message's sender.
async fn its_history(desk: &Desk) -> (Uuid, Uuid, String) {
    let Desk {
        db,
        marco,
        brightfield,
        ..
    } = desk;
    let [_, _, bos] = history(desk).await;
    desk.marco.moves(bos, "closed").await;
    let details = json!({
        "name": format!("Brightfield {ITS}"), "legal_name": format!("Brightfield {ITS} Ltd"),
        "tax_id": ITS, "tax_country": "IT", "address": format!("1 {ITS} Street"),
        "phone": format!("02 5550 {ITS}"), "website": format!("https://{ITS}.test"),
        "notes": format!("{ITS} pays late"),
    });
    let path = format!("/api/customers/{brightfield}");
    marco.does("PUT", &path, details, DONE).await;
    let domain = json!({"domain": format!("{ITS}.test")});
    marco
        .does("POST", &of(*brightfield, "domains"), domain, DONE)
        .await;
    let site = json!({"name": format!("{ITS} tower"), "address": format!("2 {ITS} Street")});
    let site = marco
        .does("POST", &of(*brightfield, "sites"), site, CREATED)
        .await;
    let site: Uuid = site["id"].as_str().unwrap().parse().unwrap();
    let key = format!("key@{ITS}.test");
    let requester = testing::requester(db, *brightfield, &key).await;
    desk.is_key(requester, &key).await;

    // Assets by hand and of an add-on's, with its link and a proposal nobody decided on.
    testing::addon_at(db, "netscan", "http://127.0.0.1:9").await;
    let asset = testing::asset(db, *brightfield, "Server", &format!("SRV {ITS}")).await;
    let fields = sqlx::query(
        "UPDATE assets SET serial_number = 'SN ' || $2, hardware_uuid = gen_random_uuid(), site_id = $3 WHERE id = $1",
    );
    fields
        .bind(asset)
        .bind(ITS)
        .bind(site)
        .execute(db)
        .await
        .unwrap();
    testing::link_addon(db, asset, "netscan", &format!("linked {ITS}")).await;
    let supplied = format!("PC {ITS}");
    let held = testing::supplied_asset(
        db,
        *brightfield,
        &supplied,
        "netscan",
        &format!("ref {ITS}"),
    )
    .await;
    sqlx::query("UPDATE assets SET holder_id = $2 WHERE id = $1")
        .bind(held)
        .bind(requester)
        .execute(db)
        .await
        .unwrap();
    testing::addon_at(db, "stockroom", "http://127.0.0.1:9").await;
    sqlx::query(
        "INSERT INTO asset_link_proposals (id, addon, reference, customer_id, asset_id, matched_by, name, serial_number)
         VALUES (gen_random_uuid(), 'stockroom', 'open ' || $3, $1, $2, 'name', 'SRV ' || $3, 'SN ' || $3)",
    )
    .bind(brightfield)
    .bind(asset)
    .bind(ITS)
    .execute(db)
    .await
    .unwrap();

    // What an add-on says of its system.
    let names = [
        crate::name_lists::named(ITS, None),
        crate::name_lists::named(&format!("{ITS}/lab"), Some(ITS)),
        crate::name_lists::named("Oakmont", None),
    ];
    crate::name_lists::replace(db, "netscan", "Netscan", &names)
        .await
        .unwrap();
    let reference = json!({"system": "Netscan", "name": ITS});
    marco
        .does(
            "POST",
            &of(*brightfield, "external-references"),
            reference,
            CREATED,
        )
        .await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO conflict_lists (addon) VALUES ('netscan');
         INSERT INTO reported_conflicts (addon, position, sentence) VALUES
             ('netscan', 0, '{{\"en\": \"srv {ITS} is in two groups\", \"it\": \"Due gruppi\"}}'),
             ('netscan', 1, '{{\"en\": \"Another host is in two groups\"}}');
         INSERT INTO portal_links_by_domain (domain, sent_at) VALUES ('{ITS}.test', now()), ('oakmont.test', now());
         INSERT INTO portal_sign_in_links (token_hash, address, created_at, ends_at)
         VALUES ('\\x03', 'new@{ITS}.test', now(), now() + interval '15 minutes')"
    )))
    .execute(db)
    .await
    .unwrap();

    desk.offboards(*brightfield).await;
    let stranger = format!("stranger@{ITS}.test");
    for id in ["waits", "was-discarded"] {
        let raw = e_mail(&stranger, id, "", &format!("It is {ITS}.\r\n"));
        assert_eq!(desk.receives(&raw).await, None);
    }
    desk.sql(
        "UPDATE messages SET discarded_at = now(), sorted_at = now(), sorted_as = 'discarded'
              WHERE subject = 'Printer was-discarded'",
    )
    .await;
    (site, asset, stranger)
}

/// Everything that tells which customer it was, who its requesters were, and every text of its tickets goes from
/// wherever the core keeps it, in whatever form: every column of every table is looked in, and each that can have it
/// did. What is of others stays.
#[sqlx::test]
async fn nothing_is_left_of_a_customer(db: PgPool) {
    let desk = Desk::new(&db).await;
    let brightfield = desk.brightfield;
    let (site, asset, _) = its_history(&desk).await;
    let mut tells = listed(TELLS.iter().chain(TELLS_OF_A_CUSTOMER));
    // Offboarding it ended the sessions in the portal.
    tells.retain(|(table, _)| *table != "requester_sessions");
    tells.sort();
    let mut filled = columns_with(&db, TELLING).await;
    filled.extend(columns_with(&db, ITS).await);
    filled.sort();
    filled.dedup();
    assert_eq!(
        filled, tells,
        "the test fills every column of TELLS and TELLS_OF_A_CUSTOMER, and no other has it"
    );
    let hardware =
        "SELECT count(hardware_uuid) + count(source_addon) + count(linked_into) FROM assets";
    assert!(
        sqlx::query_scalar::<_, i64>(hardware)
            .fetch_one(&db)
            .await
            .unwrap()
            > 1
    );

    desk.confirms(brightfield).await;
    desk.goes_on().await;
    for words in [TELLING, ITS] {
        assert_eq!(columns_with(&db, words).await, [], "{words}");
    }
    for address in [ADA, BO] {
        assert_eq!(columns_with(&db, address).await, [], "{address}");
    }
    // Who wrote from its domain on a ticket of another customer, and was no requester of its own, is told of and stays.
    assert_eq!(
        columns_with(&db, "brightfield.test").await,
        [("messages".to_owned(), "from_address".to_owned())]
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(hardware)
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    let kept: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM listed_names UNION SELECT sentence ->> 'en' FROM reported_conflicts
         UNION SELECT domain FROM portal_links_by_domain ORDER BY 1",
    )
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(
        kept,
        ["Another host is in two groups", "Oakmont", "oakmont.test"]
    );

    let page = desk.page(brightfield).await;
    assert_eq!(page["name"], "Anonymised customer 1");
    for gone in [
        "legal_name",
        "tax_id",
        "tax_country",
        "address",
        "phone",
        "website",
    ] {
        assert_eq!(page[gone], Value::Null, "{gone}");
    }
    assert_eq!(page["notes"], "");
    for none in ["domains", "external_references"] {
        assert_eq!(page[none], json!([]), "{none}");
    }
    assert_eq!(page["sites"][0]["id"], json!(site));
    assert_eq!(page["sites"][0]["name"], "Anonymised site 1");
    for requester in page["requester_list"].as_array().unwrap() {
        assert!(requester["anonymised_at"].is_string(), "{requester}");
    }
    let asset = desk.marco.get(&format!("/api/assets/{asset}")).await;
    assert_eq!(asset["name"], "Anonymised asset 1");
    assert_eq!(desk.marco.get("/api/inbox").await, json!([]));
    assert_eq!(desk.sends_what_is_due().await, []);

    // The record says who asked for it and that the core ended it, by the identifier alone, once each.
    for (kind, by) in [
        ("customer.anonymising_began", "agent"),
        ("customer.anonymised", "core"),
    ] {
        let entries = desk.entries(kind).await;
        assert_eq!(entries.len(), 1, "{kind}");
        let entry = &entries[0];
        assert_eq!(entry["by_whom"], by);
        assert_eq!(entry["category"], "security");
        assert_eq!(entry["concerns_id"], json!(brightfield));
        for none in ["concerns_name", "before", "after"] {
            assert_eq!(entry[none], Value::Null, "{none}");
        }
        assert_eq!(entry["mentioned"][0]["name"], "Anonymised customer 1");
    }
    desk.goes_on().await;
    assert_eq!(desk.entries("customer.anonymised").await.len(), 1);
}

/// The customers after the first get the numbers that follow, whatever it had.
#[sqlx::test]
async fn each_has_a_number_of_its_own(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.anonymises_brightfield().await;
    for (name, expected) in [("Oakmont", 2), ("Harbor Lane", 3)] {
        let customer = testing::customer(&db, name).await;
        desk.offboards(customer).await;
        desk.confirms(customer).await;
        desk.goes_on().await;
        assert_eq!(
            desk.page(customer).await["name"],
            format!("Anonymised customer {expected}")
        );
    }
    // Nobody else is called so.
    let taken = json!({"name": "Anonymised customer 7", "domains": []});
    let why = "The name reads as that of an anonymised customer: give another one.";
    desk.is_refused("POST", "/api/customers/all", Some(taken), why)
        .await;
}

/// The preview counts what goes and names what stays: the message of somebody at its domain on another customer's
/// ticket, who was never a requester, is named and stays, and what a requester of another customer wrote from there,
/// waiting in the inbox, is not touched.
#[sqlx::test]
async fn what_it_concerns_is_shown_and_no_more_goes(db: PgPool) {
    let desk = Desk::new(&db).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    testing::requester(&db, oakmont, "otto@brightfield.test").await;
    testing::site(&db, desk.brightfield, "Tower").await;
    testing::asset(&db, desk.brightfield, "Server", "SRV-1").await;
    let adas = desk.adas_ticket("one").await;
    desk.closes(adas).await;
    let raw = e_mail("otto@brightfield.test", "otto", "", "Mine.\r\n");
    let ottos = desk.receives(&raw).await.expect("a ticket");
    let raw = e_mail(ADA, "on-ottos", &answering("otto"), "Mine too.\r\n");
    assert_eq!(desk.receives(&raw).await, Some(ottos));
    desk.offboards(desk.brightfield).await;
    testing::message_from(&db, ottos, "stranger@brightfield.test").await;
    desk.departs_otto(oakmont).await;
    for (from, id) in [
        ("otto@brightfield.test", "ottos-waits"),
        ("new@brightfield.test", "waits"),
    ] {
        let raw = e_mail(from, id, "", "Hello.\r\n");
        assert_eq!(desk.receives(&raw).await, None);
    }

    let shown = desk.shown(desk.brightfield).await;
    assert_eq!(
        shown["concerns"],
        json!({
            "requesters": 2, "not_departed": 2, "sites": 1, "assets": 1, "domains": 1, "external_references": 0,
            "tickets": 1, "messages": 4, "notes": 0, "on_tickets_of_others": [ottos], "waiting_in_the_inbox": 1,
            "not_sent": 1, "titles_that_stay": [], "unclear_on": [ottos], "unclear_elsewhere": 0,
        })
    );
    assert_eq!(shown["name"], "Brightfield");
    assert_eq!(shown["nested_in_others"], json!([]));
    desk.confirms(desk.brightfield).await;
    desk.goes_on().await;
    let emptied = "SELECT count(*) FROM messages WHERE anonymised_at IS NOT NULL";
    assert_eq!(
        sqlx::query_scalar::<_, i64>(emptied)
            .fetch_one(&db)
            .await
            .unwrap(),
        4
    );
    let inbox = desk.marco.get("/api/inbox").await;
    assert_eq!(inbox.as_array().unwrap().len(), 1, "{inbox}");
    assert_eq!(inbox[0]["from_address"], "otto@brightfield.test");
    let ticket = desk.marco.get(&format!("/api/tickets/{ottos}")).await;
    assert_eq!(ticket["title"], "Printer otto");
    assert_eq!(ticket["customer"]["name"], "Oakmont");
}

impl Desk {
    /// Otto leaves Oakmont, so that his next message waits in the inbox.
    async fn departs_otto(&self, oakmont: Uuid) {
        let otto: Uuid = sqlx::query_scalar("SELECT id FROM requesters WHERE customer_id = $1")
            .bind(oakmont)
            .fetch_one(&self.db)
            .await
            .unwrap();
        self.departs(otto).await;
    }
}

/// A customer that is active, has a ticket not closed or is the help desk's own is refused with the reason, and so is
/// one whose name an add-on lists inside that of an active customer, for which it would import what is in there.
/// Nothing changes, and the command line says it before it asks for the name.
#[sqlx::test]
async fn what_it_is_refused_for_is_told(db: PgPool) {
    let desk = Desk::new(&db).await;
    let own = testing::help_desk(&db).await;
    let number = desk.adas_ticket("one").await;
    let refused = async |customer: Uuid, why: &str| {
        let before = desk.everything().await;
        let confirmed = confirming(&desk.shown(customer).await);
        let path = of(customer, "anonymise");
        let sentence = format!("{}{}.", why[..1].to_uppercase(), &why[1..]);
        desk.is_refused("POST", &path, Some(confirmed), &sentence)
            .await;
        let (asked, said) = desk.commands(&customer.to_string(), "Brightfield").await;
        assert_eq!(asked.unwrap_err().to_string(), why);
        assert_eq!(said, "");
        assert_eq!(desk.everything().await, before);
    };
    refused(own, "the help desk's own organization cannot be anonymised").await;
    refused(
        desk.brightfield,
        "the customer is active: offboard it first",
    )
    .await;
    desk.offboards(desk.brightfield).await;
    refused(
        desk.brightfield,
        &format!(
            "only closed tickets are anonymised, and 1 is not closed: #{number}; close them first"
        ),
    )
    .await;
    desk.closes(number).await;

    let oakmont = testing::customer(&db, "Oakmont").await;
    testing::addon_at(&db, "netscan", "http://127.0.0.1:9").await;
    let listed = async |parent: Option<&str>| {
        let names = [
            crate::name_lists::named("Oakmont", None),
            crate::name_lists::named("Shared", Some("Oakmont")),
            crate::name_lists::named("Brightfield", parent),
        ];
        crate::name_lists::replace(&db, "netscan", "Netscan", &names)
            .await
            .unwrap();
    };
    listed(Some("Shared")).await;
    desk.sql(&format!(
        "INSERT INTO external_references (id, customer_id, system, name) VALUES
             (gen_random_uuid(), '{oakmont}', 'Netscan', 'Oakmont'),
             (gen_random_uuid(), '{}', 'netscan', 'brightfield')",
        desk.brightfield
    ))
    .await;
    refused(
        desk.brightfield,
        "an add-on lists the external reference \"Brightfield\" of this customer nested in a name of an active \
         customer: once this one is anonymised, it would import what is in it for that one; take it out of there in \
         the add-on's system first, and wait until the add-on has sent its names again",
    )
    .await;
    listed(None).await;
    desk.confirms(desk.brightfield).await;
}

impl Desk {
    /// What the command says, given `typed` on its input when it asks for the name.
    async fn commands(&self, customer: &str, typed: &str) -> (anyhow::Result<()>, String) {
        let mut out = Vec::new();
        let command = CustomerCommand::Anonymise {
            customer: customer.to_owned(),
            name: None,
        };
        let done = cli::customer(&self.db, command, &mut typed.as_bytes(), &mut out).await;
        (done, String::from_utf8(out).unwrap())
    }
}

/// It takes the permission and access to all customers, the right name, and what was shown; without its entry in the
/// record nothing changes. Asked twice at once, one of the two is told that it is under way.
#[sqlx::test]
async fn who_may_confirms_what_was_shown(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.offboards(desk.brightfield).await;
    let path = of(desk.brightfield, "anonymise");
    let shown = desk.shown(desk.brightfield).await;
    let only = CustomerAccess::Only(vec![desk.brightfield]);
    let mut others = Vec::new();
    for (name, permissions, access) in [
        ("lena", vec![Permission::ManagePersonalData], only),
        (
            "omar",
            vec![Permission::ManageCustomers],
            CustomerAccess::All,
        ),
    ] {
        let agent = agent_with(
            &db,
            &format!("{name}@northgate.test"),
            &permissions,
            &access,
        )
        .await;
        others.push((name, agent));
    }
    let before = desk.everything().await;
    for (name, agent) in &others {
        for (method, path, body) in [
            ("GET", of(desk.brightfield, "anonymising-preview"), None),
            ("POST", path.clone(), Some(confirming(&shown))),
        ] {
            let (status, answer) = agent.call(method, &path, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {answer}");
        }
    }
    let wrong = json!({"name": "brightfield", "concerns": shown["concerns"]});
    let why =
        "That is not the customer's name, which is to be typed as shown: nothing was changed.";
    desk.is_refused("POST", &path, Some(wrong), why).await;
    refuse_entries(&db, true).await;
    let (status, _) = desk
        .marco
        .call("POST", &path, Some(confirming(&shown)))
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let untouched = |rows: Vec<String>| -> Vec<String> {
        let of_others = |row: &String| {
            !row.starts_with("agent") && !row.starts_with("roles") && !row.starts_with("faults")
        };
        rows.into_iter().filter(of_others).collect()
    };
    assert_eq!(untouched(desk.everything().await), untouched(before));
    refuse_entries(&db, false).await;

    testing::site(&db, desk.brightfield, "Tower").await;
    let (status, answer) = desk
        .marco
        .call("POST", &path, Some(confirming(&shown)))
        .await;
    assert_eq!(
        (status, &answer["code"]),
        (CONFLICT, &json!("anonymising_changed")),
        "{answer}"
    );

    let confirmed = confirming(&desk.shown(desk.brightfield).await);
    let hold = (HOLD_CUSTOMER, desk.brightfield);
    let one = desk.marco.call("POST", &path, Some(confirmed.clone()));
    let other = desk.marco.call("POST", &path, Some(confirmed.clone()));
    let ((first, _), (second, answer)) = crossed(&db, hold, true, one, other).await;
    assert_eq!(
        (first, second),
        (StatusCode::ACCEPTED, CONFLICT),
        "{answer}"
    );
    assert_eq!(answer["code"], "already_anonymised");
    assert_eq!(
        answer["error"],
        "The customer is being anonymised already: nothing was changed."
    );
    desk.goes_on().await;
    let (_, answer) = desk.marco.call("POST", &path, Some(confirmed)).await;
    assert_eq!(
        answer["error"],
        "The customer is anonymised already: nothing was changed."
    );
    let shown = desk.shown(desk.brightfield).await;
    assert!(shown["anonymised_at"].is_string(), "{shown}");
    assert_eq!(shown["concerns"]["sites"], 0);
}

/// Everything an agent, a requester, an add-on, an import or an e-mail could add to the customer, or change of it.
async fn nothing_can_be_added(desk: &Desk, number: i64, site: Uuid, asset: Uuid) {
    let Desk {
        db, brightfield, ..
    } = desk;
    let before = desk.everything().await;
    let kind = testing::asset_kind(db, "Server").await;
    for (method, path, body) in [
        ("POST", of(*brightfield, "bring-back"), Value::Null),
        (
            "PUT",
            format!("/api/customers/{brightfield}"),
            json!({"name": "Brightfield"}),
        ),
        (
            "POST",
            of(*brightfield, "domains"),
            json!({"domain": "brightfield.test"}),
        ),
        (
            "POST",
            of(*brightfield, "requesters"),
            json!({"email": "new@brightfield.test"}),
        ),
        (
            "POST",
            of(*brightfield, "sites"),
            json!({"name": "Tower", "address": "1 High Street"}),
        ),
        (
            "PUT",
            format!("/api/sites/{site}"),
            json!({"name": "Tower", "address": "1 High Street"}),
        ),
        (
            "POST",
            of(*brightfield, "external-references"),
            json!({"system": "Ledgerly", "name": "BRF"}),
        ),
        (
            "POST",
            of(*brightfield, "assets"),
            json!({"name": "SRV-2", "kind_id": kind}),
        ),
        (
            "PUT",
            format!("/api/assets/{asset}"),
            json!({"name": "SRV-2", "kind_id": kind}),
        ),
        (
            "POST",
            format!("/api/requesters/{}/bring-back", desk.ada),
            Value::Null,
        ),
        (
            "PUT",
            format!("/api/requesters/{}", desk.ada),
            json!({"name": "Ada"}),
        ),
    ] {
        let body = (!body.is_null()).then_some(body);
        desk.is_refused(method, &path, body, REFUSED).await;
    }
    let note = json!({"body": "She called."});
    let why = "The ticket is anonymised: nothing can be added to it.";
    desk.is_refused("POST", &uri(number, "notes"), Some(note), why)
        .await;
    let draft = json!({"mode": "note", "body": "She called."});
    desk.is_refused("PUT", &uri(number, "draft"), Some(draft), why)
        .await;
    // And neither does what would reach it otherwise.
    let opened = json!({"customer_id": brightfield, "title": "Printer"});
    let (status, answer) = desk.marco.call("POST", "/api/tickets", Some(opened)).await;
    assert_eq!(status, CONFLICT, "{answer}");
    for statement in [
        format!(
            "INSERT INTO requesters (id, customer_id) VALUES (gen_random_uuid(), '{brightfield}')"
        ),
        format!(
            "INSERT INTO sites (id, customer_id, name, address) VALUES (gen_random_uuid(), '{brightfield}', 'a', 'b')"
        ),
        format!(
            "INSERT INTO assets (id, customer_id, name, kind_id) VALUES (gen_random_uuid(), '{brightfield}', 'a', '{kind}')"
        ),
        format!(
            "INSERT INTO customer_domains (customer_id, domain) VALUES ('{brightfield}', 'a.test')"
        ),
        format!(
            "INSERT INTO external_references (id, customer_id, system, name) VALUES (gen_random_uuid(), '{brightfield}', 'a', 'b')"
        ),
        format!(
            "INSERT INTO tickets (id, origin, customer_id, title) VALUES (gen_random_uuid(), 'agent', '{brightfield}', 'a')"
        ),
        format!(
            "UPDATE tickets SET customer_id = '{brightfield}' WHERE customer_id <> '{brightfield}'"
        ),
        format!(
            "UPDATE requesters SET customer_id = '{brightfield}' WHERE customer_id <> '{brightfield}'"
        ),
        format!("UPDATE customers SET offboarded_at = NULL WHERE id = '{brightfield}'"),
        format!("UPDATE customers SET anonymising_since = NULL WHERE id = '{brightfield}'"),
    ] {
        let refused = sqlx::raw_sql(sqlx::AssertSqlSafe(statement.clone()))
            .execute(db)
            .await;
        let code = refused.unwrap_err();
        let code = code
            .as_database_error()
            .and_then(|e| e.code())
            .unwrap_or_default();
        assert_eq!(code, "23514", "{statement}");
    }
    assert_eq!(desk.everything().await, before);
}

/// Stopped between any two of its steps, a core that starts goes on from there. Until it ends the page says that it
/// is under way, under the name it had, and nothing can be added to it, nor after.
#[sqlx::test]
async fn it_goes_on_after_a_restart_with_nothing_added(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk.adas_ticket("one").await;
    desk.closes(number).await;
    let site = testing::site(&db, desk.brightfield, "Tower").await;
    let asset = testing::asset(&db, desk.brightfield, "Server", "SRV-1").await;
    // Somebody else's, which could move there.
    let oakmont = testing::customer(&db, "Oakmont").await;
    let otto = testing::requester(&db, oakmont, "otto@oakmont.test").await;
    testing::ticket(&db, oakmont, Some(otto), "two@oakmont.test").await;
    desk.offboards(desk.brightfield).await;
    desk.confirms(desk.brightfield).await;
    nothing_can_be_added(&desk, number, site, asset).await;

    // Each step fails until what stops it is taken away, as a core that stops there leaves it.
    desk.sql(
        "CREATE FUNCTION stops_here() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'stopped' USING ERRCODE = '57014'; END; $$;
         CREATE TRIGGER stops_here BEFORE UPDATE OF anonymised_at ON tickets
             FOR EACH ROW EXECUTE FUNCTION stops_here();
         CREATE TRIGGER stops_here BEFORE UPDATE OF anonymised_at ON requesters
             FOR EACH ROW EXECUTE FUNCTION stops_here();
         CREATE TRIGGER stops_here BEFORE UPDATE OF anonymised_at ON customers
             FOR EACH ROW EXECUTE FUNCTION stops_here();",
    )
    .await;
    let left = async || -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM tickets WHERE customer_id = $1 AND anonymised_at IS NULL),
                    (SELECT count(*) FROM requesters WHERE customer_id = $1 AND anonymised_at IS NULL)",
        )
        .bind(desk.brightfield)
        .fetch_one(&db)
        .await
        .unwrap()
    };
    for (stopped_at, expected) in [
        ("tickets", (1, 2)),
        ("requesters", (0, 2)),
        ("customers", (0, 0)),
    ] {
        desk.goes_on().await;
        assert_eq!(left().await, expected, "stopped at the {stopped_at}");
        let page = desk.page(desk.brightfield).await;
        assert!(page["anonymising_since"].is_string(), "{page}");
        assert_eq!(page["anonymised_at"], Value::Null);
        assert_eq!(page["name"], "Brightfield");
        assert_eq!(page["sites"][0]["name"], "Tower");
        assert_eq!(desk.entries("customer.anonymised").await.len(), 0);
        desk.sql(&format!("DROP TRIGGER stops_here ON {stopped_at}"))
            .await;
    }
    desk.goes_on().await;
    let page = desk.page(desk.brightfield).await;
    assert!(page["anonymised_at"].is_string(), "{page}");
    assert_eq!(desk.entries("customer.anonymised").await.len(), 1);
    nothing_can_be_added(&desk, number, site, asset).await;
    for statement in [
        format!("UPDATE sites SET name = 'Tower' WHERE id = '{site}'"),
        format!("UPDATE assets SET name = 'SRV-1' WHERE id = '{asset}'"),
        format!(
            "UPDATE customers SET name = 'Brightfield' WHERE id = '{}'",
            desk.brightfield
        ),
    ] {
        let refused = sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
            .execute(&db)
            .await;
        assert!(refused.unwrap_err().to_string().contains("stays so"));
    }
    let retire = format!("/api/assets/{asset}/retire");
    desk.is_refused("POST", &retire, None, REFUSED).await;
}

/// What is added as it begins comes before all of it, and is then shown to be confirmed again, or after it, and is
/// refused.
#[sqlx::test]
async fn what_is_added_as_it_begins_is_seen_or_refused(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.offboards(desk.brightfield).await;
    let path = of(desk.brightfield, "anonymise");
    let back = of(desk.brightfield, "bring-back");
    let hold = (HOLD_CUSTOMER, desk.brightfield);
    let confirmed = confirming(&desk.shown(desk.brightfield).await);

    // It is brought back first: then it is active.
    let one = desk.marco.call("POST", &back, None);
    let other = desk.marco.call("POST", &path, Some(confirmed.clone()));
    let ((status, _), (refused, answer)) = crossed(&db, hold, true, one, other).await;
    assert_eq!((status, refused), (DONE, CONFLICT), "{answer}");
    assert_eq!(
        answer["error"],
        "The customer is active: offboard it first."
    );
    desk.offboards(desk.brightfield).await;

    // And second, when it is too late.
    let one = desk.marco.call("POST", &path, Some(confirmed));
    let other = desk.marco.call("POST", &back, None);
    let ((status, _), (refused, answer)) = crossed(&db, hold, true, one, other).await;
    assert_eq!(
        (status, refused),
        (StatusCode::ACCEPTED, CONFLICT),
        "{answer}"
    );
    assert_eq!(answer["error"], REFUSED);

    // A row written for it without the core's knowledge waits too, and is refused.
    let harbor = testing::customer(&db, "Harbor Lane").await;
    desk.offboards(harbor).await;
    let mut tx = db.begin().await.unwrap();
    sqlx::query("INSERT INTO sites (id, customer_id, name, address) VALUES (gen_random_uuid(), $1, 'Pier', '1 Quay')")
        .bind(harbor)
        .execute(&mut *tx)
        .await
        .unwrap();
    let confirmed = confirming(&desk.shown(harbor).await);
    let path = of(harbor, "anonymise");
    let begins = desk.marco.call("POST", &path, Some(confirmed));
    let writes = async {
        assert!(testing::some_statement_waits_for_a_lock(&db).await);
        tx.commit().await.unwrap();
    };
    let ((status, answer), ()) = tokio::join!(begins, writes);
    assert_eq!(
        (status, &answer["code"]),
        (CONFLICT, &json!("anonymising_changed")),
        "{answer}"
    );
}

/// An add-on that sends the same assets, names and conflicts again brings nothing back, neither for the customer nor
/// for another.
#[sqlx::test]
async fn an_addon_brings_nothing_back(db: PgPool) {
    let desk = Desk::new(&db).await;
    let netscan = super::addon(
        &db,
        &desk.marco,
        "netscan",
        &[
            "catalog:write",
            "names:write",
            "conflicts:write",
            "directory:read",
        ],
    )
    .await;
    testing::asset_kind(&db, "Server").await;
    let names =
        json!({"system": "Netscan", "names": [{"name": "Brightfield"}, {"name": "Oakmont"}]});
    netscan
        .does("PUT", "/api/addon/names", names.clone(), DONE)
        .await;
    let reference = json!({"system": "Netscan", "name": "Brightfield"});
    let path = of(desk.brightfield, "external-references");
    desk.marco.does("POST", &path, reference, CREATED).await;
    let asset = json!({"customer_id": desk.brightfield, "reference": "host-1", "kind": "Server", "name": "SRV-1",
                       "serial_number": "SN-1"});
    let supplied = netscan
        .does("POST", "/api/addon/assets", asset.clone(), CREATED)
        .await;
    let id = supplied["id"].as_str().unwrap().to_owned();
    desk.offboards(desk.brightfield).await;
    desk.confirms(desk.brightfield).await;

    let update = json!({"kind": "Server", "name": "SRV-1", "serial_number": "SN-2"});
    for done in [false, true] {
        if done {
            desk.goes_on().await;
        }
        let before = desk.everything().await;
        for (method, path, body) in [
            ("POST", "/api/addon/assets".to_owned(), Some(asset.clone())),
            (
                "PUT",
                format!("/api/addon/assets/{id}"),
                Some(update.clone()),
            ),
            ("POST", format!("/api/addon/assets/{id}/retire"), None),
        ] {
            let (status, answer) = netscan.call(method, &path, body).await;
            assert_eq!(status, CONFLICT, "{done} {method} {path}: {answer}");
        }
        let unrelated = |row: &String| !row.starts_with("addon") && !row.starts_with("faults");
        let kept =
            |rows: Vec<String>| -> Vec<String> { rows.into_iter().filter(unrelated).collect() };
        assert_eq!(kept(desk.everything().await), kept(before));
    }
    netscan.does("PUT", "/api/addon/names", names, DONE).await;
    let page = desk.page(desk.brightfield).await;
    assert_eq!(page["external_references"], json!([]));
    assert_eq!(page["name"], "Anonymised customer 1");
    assert_eq!(
        netscan
            .get("/api/addon/external-references/offboarded")
            .await,
        json!([])
    );
    assert_eq!(
        netscan
            .get("/api/addon/customers")
            .await
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

/// An e-mail from what was its domain is from nobody known: it waits in the inbox of those with access to all
/// customers, of no customer, and a customer that registers the domain then gets what comes after.
#[sqlx::test]
async fn a_later_e_mail_is_from_an_unknown_domain(db: PgPool) {
    let desk = Desk::new(&db).await;
    let only = CustomerAccess::Only(vec![desk.brightfield]);
    let lena = agent_with(
        &db,
        "lena@northgate.test",
        &[Permission::WorkTickets],
        &only,
    )
    .await;
    desk.anonymises_brightfield().await;
    for (from, id) in [(ADA, "one"), ("new@brightfield.test", "two")] {
        let raw = e_mail(from, id, "", "Hello.\r\n");
        assert_eq!(desk.receives(&raw).await, None, "{from}");
    }
    assert_eq!(
        desk.marco.get("/api/inbox").await.as_array().unwrap().len(),
        2
    );
    assert_eq!(lena.get("/api/inbox").await, json!([]));
    let again = json!({"name": "Brightfield", "domains": ["brightfield.test"]});
    let made = desk
        .marco
        .does("POST", "/api/customers/all", again, CREATED)
        .await;
    assert_ne!(made["id"], json!(desk.brightfield));
    let raw = e_mail(ADA, "three", "", "Hello.\r\n");
    let number = desk.receives(&raw).await.expect("a ticket");
    let ticket = desk.marco.get(&format!("/api/tickets/{number}")).await;
    assert_eq!(ticket["customer"]["id"], made["id"]);
}

/// An import that names the customer again makes a new one, once it is anonymised; until then it is left out.
#[sqlx::test]
async fn an_import_that_names_it_again_makes_a_new_one(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.offboards(desk.brightfield).await;
    desk.confirms(desk.brightfield).await;
    let imports = async || {
        let body = json!({"files": [{"kind": "customers", "content": "name,phone\nBrightfield,02 5550 0199\n"}]});
        desk.marco.call("POST", "/api/imports", Some(body)).await
    };
    let called = async |name: &str| -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM customers WHERE name = $1")
            .bind(name)
            .fetch_one(&db)
            .await
            .unwrap()
    };
    let (_, answer) = imports().await;
    assert!(
        answer.to_string().contains("is being anonymised"),
        "{answer}"
    );
    desk.goes_on().await;
    assert_eq!(called("Brightfield").await, 0);
    let (status, answer) = imports().await;
    assert_eq!(status, OK, "{answer}");
    assert_eq!(
        (
            called("Brightfield").await,
            called("Anonymised customer 1").await
        ),
        (1, 1)
    );
    assert_eq!(desk.page(desk.brightfield).await["phone"], Value::Null);
}

/// The record of remote sessions stays as it is, row by row, and it and the activity record read with the names there
/// are now: of the customer, its sites, its assets and its requesters.
#[sqlx::test]
async fn the_records_stay_and_read_with_the_names_of_now(db: PgPool) {
    let desk = Desk::new(&db).await;
    let site = json!({"name": "Tower", "address": "1 High Street"});
    desk.marco
        .does("POST", &of(desk.brightfield, "sites"), site, CREATED)
        .await;
    let kind = testing::asset_kind(&db, "Server").await;
    let asset = json!({"name": "SRV-1", "kind_id": kind});
    let asset = desk
        .marco
        .does("POST", &of(desk.brightfield, "assets"), asset, CREATED)
        .await;
    let asset: Uuid = asset["id"].as_str().unwrap().parse().unwrap();
    testing::addon_at(&db, "farview", "http://127.0.0.1:9").await;
    sqlx::query(
        "INSERT INTO remote_sessions (id, agent_id, asset_id, customer_id, view, addon, started_at, addon_session_id, link_ends_at)
         SELECT gen_random_uuid(), (SELECT id FROM agents LIMIT 1), $1, $2, 'desktop', 'farview', now(), 's-1', now()",
    )
    .bind(asset)
    .bind(desk.brightfield)
    .execute(&db)
    .await
    .unwrap();
    let rows = "SELECT one::text FROM remote_sessions one ORDER BY id";
    let before: Vec<String> = sqlx::query_scalar(rows).fetch_all(&db).await.unwrap();
    desk.anonymises_brightfield().await;
    let after: Vec<String> = sqlx::query_scalar(rows).fetch_all(&db).await.unwrap();
    assert_eq!(after, before);

    let record = desk
        .marco
        .get("/api/admin/remote-sessions")
        .await
        .to_string();
    for name in ["Anonymised customer 1", "Anonymised asset 1"] {
        assert!(record.contains(name), "{name}: {record}");
    }
    assert!(!record.contains("Brightfield") && !record.contains("SRV-1"));
    for (kind, name) in [
        ("customer.offboarded", "Anonymised customer 1"),
        ("site.created", "Anonymised site 1"),
        ("asset.created", "Anonymised asset 1"),
    ] {
        let entry = desk.entries(kind).await[0]["mentioned"][0].clone();
        assert_eq!(entry["name"], name, "{kind}");
    }
    let everything = desk
        .marco
        .get("/api/admin/security-record")
        .await
        .to_string();
    assert!(
        !everything.to_lowercase().contains("brightfield"),
        "{everything}"
    );
}

/// The command shows what goes, asks for the name, and ends it all by itself; where it was interrupted it goes on
/// without asking, and once it is done it says so.
#[sqlx::test]
async fn the_command_line_does_the_same(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk.adas_ticket("one").await;
    desk.closes(number).await;
    desk.offboards(desk.brightfield).await;
    let (asked, said) = desk.commands("Nobody", "").await;
    assert_eq!(
        asked.unwrap_err().to_string(),
        "customer not found: give its name or its identifier"
    );
    assert_eq!(said, "");
    let before = desk.everything().await;
    let (asked, said) = desk.commands("brightfield", "Oakmont\n").await;
    assert_eq!(
        asked.unwrap_err().to_string(),
        "that is not the customer's name, which is to be typed as shown: nothing was changed"
    );
    assert_eq!(
        said,
        "Brightfield\nWhat goes for good:\n- its name, details and notes, 1 mail domain and 0 external references\n\
         - who 2 requesters of its own are, with 2 not marked as departed\n\
         - the name and the address of 0 sites, and the name, the serial number, the identifiers and the sources of 0 assets\n\
         - the title, the messages and the notes of 1 ticket of its own\n\
         - 1 e-mail not sent yet, which will not be\n\
         This cannot be undone. To go on, type its name: "
    );
    assert_eq!(desk.everything().await, before);

    let (done, said) = desk.commands("brightfield", "Brightfield\n").await;
    done.unwrap();
    assert!(
        said.ends_with(
            "type its name: under way: nothing can be added to it any more\nanonymised\n"
        ),
        "{said}"
    );
    assert_eq!(
        desk.entries("customer.anonymising_began").await[0]["by_whom"],
        "command_line"
    );
    let id = desk.brightfield.to_string();
    let (done, said) = desk.commands(&id, "").await;
    done.unwrap();
    assert!(said.starts_with("already anonymised, on "), "{said}");

    // Begun from the page, and ended by the command.
    let oakmont = testing::customer(&db, "Oakmont").await;
    desk.offboards(oakmont).await;
    desk.confirms(oakmont).await;
    run(&db, &["customer", "anonymise", "Oakmont"])
        .await
        .unwrap();
    assert_eq!(desk.page(oakmont).await["name"], "Anonymised customer 2");
    assert_eq!(desk.entries("customer.anonymising_began").await.len(), 2);

    // Nobody else is called so, nor can be by hand.
    let refused = run(&db, &["customer", "add", " Anonymised customer 3"]).await;
    assert_eq!(
        refused.unwrap_err().to_string(),
        "the name reads as that of an anonymised customer: give another one"
    );
    run(&db, &["customer", "add", "Anonymised customer care"])
        .await
        .unwrap();
}

/// What is past its retention time and the customer being anonymised go by the same turns, whichever comes first, and
/// each once.
#[sqlx::test]
async fn it_goes_with_what_is_past_its_time(db: PgPool) {
    let desk = Desk::new(&db).await;
    for id in ["one", "two", "three"] {
        let number = desk.adas_ticket(id).await;
        desk.closes(number).await;
    }
    desk.offboards(desk.brightfield).await;
    desk.confirms(desk.brightfield).await;
    desk.sql(
        "UPDATE personal_data_retention SET anonymises = true;
         ALTER TABLE tickets DISABLE TRIGGER USER;
         UPDATE tickets SET turn_since = now() - interval '2 years', created_at = now() - interval '2 years';
         ALTER TABLE tickets ENABLE TRIGGER USER;",
    )
    .await;
    let clock = Clock::system();
    let (mut of_time, mut of_customers) = (Default::default(), UnderWay::new());
    tokio::join!(
        crate::anonymising::retention::anonymise_past(&db, &clock, &mut of_time),
        customers::go_on(&db, &clock, &mut of_customers),
    );
    desk.goes_on().await;
    let removals: Vec<i32> = sqlx::query_scalar("SELECT removals FROM tickets")
        .fetch_all(&db)
        .await
        .unwrap();
    assert_eq!(removals, [1, 1, 1]);
    assert!(desk.page(desk.brightfield).await["anonymised_at"].is_string());
    let began = customers::begin(
        &db,
        Recording::command_line(),
        desk.brightfield,
        "Anonymised customer 1",
        None,
    );
    assert_eq!(began.await.unwrap(), Begun::Already);
}
