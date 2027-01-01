//! What the activity record tells of changes to customers, requesters, sites, assets and services
//! (docs/domain-rules.md, "Security record"), whoever makes them: agents, the core, an add-on or an
//! import. The routes that agents change them with are walked by `security_record_changes`.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::security_record::{all_entries, go_away_while_it_waits};
use super::security_record_changes::{Change, change, changes, once, since};
use super::security_record_commands::run;
use super::syslog_server::receiver::entries_in;
use super::syslog_server::{a_core, only, server, set, set_up};
use super::ticket_work_in_the_record::turn_on;
use super::{Client, Logs, addon};
use crate::addon_runs::{LONGEST, QUIET, tell_of_those_over};
use crate::addons::{CATALOG_WRITE, PROPOSALS_WRITE};
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::http::AppState;
use crate::identities::{AuthorizedGroup, Identity};
use crate::portal::Language;
use crate::supplied_assets::{Supplied, SuppliedDetails};
use crate::testing;

/// Is in every name, address, note and serial number that [`walked`] gives to anything, and in nothing
/// else.
const QUENBY: &str = "quenby";
const PHONE: &str = "+39 010 555 0142";
const TAX_ID: &str = "10550142012";

/// An asset as an add-on sends it.
fn supplied(name: &str) -> SuppliedDetails {
    SuppliedDetails {
        kind: "Server".to_owned(),
        name: name.to_owned(),
        serial_number: None,
        hardware_uuid: None,
        site: None,
    }
}

/// The routes by which agents change customers, requesters, sites, assets and services, each on some of
/// its own, all with recognisable values.
pub(super) async fn walked(api: &Client) -> Vec<Change<'static>> {
    let db = &api.state.db;
    let cli = testing::cli;
    let all = &CustomerAccess::All;
    let mill = testing::customer(db, "Quenby Mill").await;
    let yard = testing::customer(db, "Quenby Yard").await;
    let leaving = testing::customer(db, "Quenby Wharf").await;
    let back = testing::customer(db, "Quenby Quay").await;
    crate::customers::offboard(db, cli(), back).await.unwrap();
    let gone = testing::customer(db, "Quenby Tower").await;
    crate::customers::offboard(db, cli(), gone).await.unwrap();
    let seen = api
        .get(&format!("/api/customers/{gone}/anonymising-preview"))
        .await;
    crate::customers::add_domain(db, cli(), mill, "old.quenby.test", all)
        .await
        .unwrap();
    let requester = async |name: &str| {
        let address = format!("{name}@quenby.example.com");
        testing::requester(db, mill, &address).await
    };
    let ada = requester("ada").await;
    let two = requester("two").await;
    crate::requesters::add_address(db, cli(), two, "two.old@quenby.example.com", all)
        .await
        .unwrap();
    let key = requester("key").await;
    crate::key_requesters::mark(db, cli(), key, None)
        .await
        .unwrap();
    let twin = requester("twin").await;
    let mover = requester("mover").await;
    let leaver = requester("leaver").await;
    let returning = requester("returning").await;
    crate::requesters::depart(db, cli(), returning)
        .await
        .unwrap();
    let site = async |name: &str| {
        crate::sites::create(db, cli(), mill, name, "Quenby Lane 1")
            .await
            .unwrap()
    };
    let office = site("Quenby office").await;
    let closing = site("Quenby annex").await;
    testing::addon(db, "scanner").await;
    let asset = async |name: &str| testing::asset(db, mill, "Server", name).await;
    let server = asset("quenby-01").await;
    let retiring = asset("quenby-02").await;
    let into = asset("quenby-03").await;
    let doubled = testing::supplied_asset(db, mill, "quenby-04", "scanner", "quenby-4").await;
    let proposed = async |name: &str| {
        asset(name).await;
        let (by, details) = (testing::by_addon(), supplied(name));
        match crate::supplied_assets::supply(db, by, "scanner", mill, name, &details).await {
            Ok(Supplied::LinkProposed(proposal)) => proposal.id,
            other => panic!("no link was proposed: {:?}", other.err()),
        }
    };
    let accepted = proposed("quenby-05").await;
    let discarded = proposed("quenby-06").await;
    let kind = testing::asset_kind(db, "Server").await;
    let service = async |name: &str| {
        crate::catalog::create_service(db, cli(), name, "Quenby's own")
            .await
            .unwrap()
    };
    let backup = service("Quenby backup").await;
    let used = service("Quenby mail").await;
    crate::catalog::use_service(db, cli(), used, mill)
        .await
        .unwrap();
    crate::catalog::runs_on(db, cli(), used, server, true)
        .await
        .unwrap();
    let ending = service("Quenby fax").await;
    let reference = crate::external_references::add(db, cli(), mill, "Ledgerly", "Quenby 7", all)
        .await
        .unwrap();
    let file = |kind: &str, content: &str| json!({"kind": kind, "content": content});
    let customer = |id: Uuid, what: &str| format!("/api/customers/{id}{what}");
    let of = |id: Uuid, what: &str| format!("/api/requesters/{id}{what}");
    vec![
        once(change(
            "POST /api/customers/all",
            "/api/customers/all".to_owned(),
            Some(json!({"name": "Quenby Forge", "domains": ["forge.quenby.test"]})),
            &["customer.created"],
        )),
        change(
            "PUT /api/customers/{id}",
            customer(mill, ""),
            Some(
                json!({"name": "Quenby Mills", "legal_name": "Quenby Mills Ltd", "tax_id": TAX_ID,
                "tax_country": "IT", "address": "Quenby Lane 1", "phone": PHONE,
                "website": "https://quenby.example.com", "notes": "Quenby pays late."}),
            ),
            &["customer.edited"],
        ),
        change(
            "PUT /api/customers/{id}/sla",
            customer(mill, "/sla"),
            Some(json!({"choice": "none"})),
            &["customer.edited"],
        ),
        change(
            "PUT /api/customers/{id}/sla-values",
            customer(mill, "/sla-values"),
            Some(json!({"deadlines_to_respect_percent": 95, "at_risk_below_percent": null})),
            &["customer.edited"],
        ),
        once(change(
            "POST /api/customers/{id}/domains",
            customer(mill, "/domains"),
            Some(json!({"domain": "new.quenby.test"})),
            &["customer.domain_added"],
        )),
        once(change(
            "DELETE /api/customers/{id}/domains/{domain}",
            customer(mill, "/domains/old.quenby.test"),
            None,
            &["customer.domain_removed"],
        )),
        once(change(
            "POST /api/customers/{id}/external-references",
            customer(mill, "/external-references"),
            Some(json!({"system": "Ledgerly", "name": "Quenby 8"})),
            &["customer.reference_added"],
        )),
        once(change(
            "DELETE /api/external-references/{id}",
            format!("/api/external-references/{reference}"),
            None,
            &["customer.reference_removed"],
        )),
        once(change(
            "POST /api/customers/{id}/offboard",
            customer(leaving, "/offboard"),
            None,
            &["customer.offboarded"],
        )),
        once(change(
            "POST /api/customers/{id}/bring-back",
            customer(back, "/bring-back"),
            None,
            &["customer.brought_back"],
        )),
        once(change(
            "POST /api/customers/{id}/anonymise",
            customer(gone, "/anonymise"),
            Some(json!({"name": seen["name"], "concerns": seen["concerns"]})),
            &["customer.anonymising_began"],
        )),
        once(change(
            "POST /api/customers/{id}/requesters",
            customer(mill, "/requesters"),
            Some(json!({"email": "eve@quenby.example.com", "name": "Eve Quenby"})),
            &["requester.created"],
        )),
        change(
            "PUT /api/requesters/{id}",
            of(ada, ""),
            Some(json!({"name": "Ada Quenby", "phone_numbers": [PHONE],
                "job_title": "Head of Quenby", "notes": "A quenby.", "site_id": office})),
            &["requester.edited"],
        ),
        once(change(
            "POST /api/requesters/{id}/addresses",
            of(ada, "/addresses"),
            Some(json!({"address": "ada@home.quenby.example.com"})),
            &["requester.address_added"],
        )),
        once(change(
            "DELETE /api/requesters/{id}/addresses/{address}",
            of(two, "/addresses/two.old@quenby.example.com"),
            None,
            &["requester.address_removed"],
        )),
        change(
            "PUT /api/requesters/{id}/key",
            of(two, "/key"),
            Some(json!({"contact_address": "two@quenby.example.com"})),
            &["requester.made_key_requester"],
        ),
        once(change(
            "DELETE /api/requesters/{id}/key",
            of(key, "/key"),
            None,
            &["requester.no_longer_key_requester"],
        )),
        once(change(
            "POST /api/requesters/{id}/merge",
            of(ada, "/merge"),
            Some(json!({"requester_id": twin})),
            &["requester.merged"],
        )),
        once(change(
            "POST /api/requesters/{id}/move",
            of(mover, "/move"),
            Some(json!({"customer_id": yard})),
            &["requester.moved"],
        )),
        once(change(
            "POST /api/requesters/{id}/depart",
            of(leaver, "/depart"),
            None,
            &["requester.departed"],
        )),
        once(change(
            "POST /api/requesters/{id}/bring-back",
            of(returning, "/bring-back"),
            None,
            &["requester.brought_back"],
        )),
        once(change(
            "POST /api/customers/{id}/sites",
            customer(mill, "/sites"),
            Some(json!({"name": "Quenby shed", "address": "Quenby Lane 2"})),
            &["site.created"],
        )),
        change(
            "PUT /api/sites/{id}",
            format!("/api/sites/{office}"),
            Some(json!({"name": "Quenby offices", "address": "Quenby Lane 3"})),
            &["site.edited"],
        ),
        once(change(
            "POST /api/sites/{id}/retire",
            format!("/api/sites/{closing}/retire"),
            None,
            &["site.retired"],
        )),
        once(change(
            "POST /api/customers/{id}/assets",
            customer(mill, "/assets"),
            Some(json!({"kind_id": kind, "name": "quenby-10", "serial_number": "QUENBY-SN-10"})),
            &["asset.created"],
        )),
        change(
            "PUT /api/assets/{id}",
            format!("/api/assets/{server}"),
            Some(
                json!({"kind_id": kind, "name": "quenby-11", "serial_number": "QUENBY-SN-11",
                "holder_id": ada}),
            ),
            &["asset.edited"],
        ),
        once(change(
            "POST /api/assets/{id}/retire",
            format!("/api/assets/{retiring}/retire"),
            None,
            &["asset.retired"],
        )),
        once(change(
            "POST /api/assets/{id}/link-into",
            format!("/api/assets/{doubled}/link-into"),
            Some(json!({"asset_id": into})),
            &["asset.linked_into"],
        )),
        once(change(
            "POST /api/asset-link-proposals/{id}/accept",
            format!("/api/asset-link-proposals/{accepted}/accept"),
            None,
            &["asset.addon_linked"],
        )),
        once(change(
            "POST /api/asset-link-proposals/{id}/discard",
            format!("/api/asset-link-proposals/{discarded}/discard"),
            None,
            &["asset.link_proposal_discarded"],
        )),
        once(change(
            "POST /api/services",
            "/api/services".to_owned(),
            Some(json!({"name": "Quenby cloud", "description": "All of Quenby."})),
            &["service.created"],
        )),
        change(
            "PUT /api/services/{id}",
            format!("/api/services/{backup}"),
            Some(json!({"name": "Quenby backups", "description": "Every quenby."})),
            &["service.edited"],
        ),
        change(
            "PUT /api/services/{id}/customers/{customer}",
            format!("/api/services/{backup}/customers/{mill}"),
            None,
            &["service.customer_added"],
        ),
        once(change(
            "DELETE /api/services/{id}/customers/{customer}",
            format!("/api/services/{used}/customers/{mill}"),
            None,
            &["service.customer_removed"],
        )),
        change(
            "PUT /api/services/{id}/assets/{asset}",
            format!("/api/services/{backup}/assets/{server}"),
            None,
            &["service.asset_added"],
        ),
        change(
            "DELETE /api/services/{id}/assets/{asset}",
            format!("/api/services/{used}/assets/{server}"),
            None,
            &["service.asset_removed"],
        ),
        once(change(
            "POST /api/services/{id}/retire",
            format!("/api/services/{ending}/retire"),
            None,
            &["service.retired"],
        )),
        change(
            "POST /api/imports",
            "/api/imports".to_owned(),
            Some(json!({"files": [
                file("customers", "name,phone\nQuenby Dock,+39 010 555 0142\n"),
                file("sites", "customer,name,address\nQuenby Dock,Quenby pier,Quenby Lane 9\n"),
                file("requesters",
                     "customer,email_addresses,name\nQuenby Dock,dora@quenby.example.com,Dora Quenby\n"),
                file("assets", "customer,kind,name,serial_number\nQuenby Dock,Server,quenby-20,QUENBY-SN-20\n"),
            ]})),
            &["import.applied"],
        ),
    ]
}

/// The entry that `entries` ends with, without what each entry has: its instant, its category and so on.
fn last(entries: &[Value]) -> Value {
    let entry = entries.last().unwrap();
    let mut told = json!({});
    for field in [
        "kind",
        "concerns",
        "concerns_id",
        "concerns_name",
        "before",
        "after",
    ] {
        told[field] = entry[field].clone();
    }
    told
}

/// How the page names what each entry has by its identifier: its name, the customer it is of and what
/// became of it, sorted.
fn mentioned(entry: &Value) -> Vec<(&str, &str, &str)> {
    entry["mentioned"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| {
            let word = |field: &str| it[field].as_str().unwrap_or("-");
            (word("name"), word("customer_name"), word("became"))
        })
        .collect()
}

/// Stores `raw` as the core does with what it reads from the mailbox.
async fn receive(db: &PgPool, clock: &Clock, raw: &str) {
    let mut tx = db.begin().await.unwrap();
    let made = crate::mail::store(&mut tx, clock, 1, raw.as_bytes())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    if let Some(made) = made {
        made.log();
    }
}

/// Signs in to the portal as an identity provider says.
async fn enter_the_portal(db: &PgPool, clock: &Clock, email: &str, name: &str) {
    let identity = Identity {
        issuer: "https://login.example.com/realms/customers".to_owned(),
        subject: format!("sub-{email}"),
        email: Some(email.to_owned()),
        email_verified: true,
        name: Some(name.to_owned()),
        authorized_group: AuthorizedGroup::NotConfigured,
        id_token: None,
    };
    crate::portal::sign_in_through_provider(db, &identity, Language::En, clock)
        .await
        .unwrap()
        .unwrap();
}

/// Does each kind of work on tickets that can make a requester or move one, of `customer`: a ticket opened
/// for the address `opened`, one from a message of `sorted`, one as the add-on `assistant` proposes for a
/// message of `proposed`, and the first one moved to the customer `to` with its requester.
async fn work_on_tickets(
    api: &Client,
    assistant: &Client,
    (customer, to): (Uuid, Uuid),
    [opened, sorted, proposed]: [&str; 3],
) {
    let db = &api.state.db;
    let ticket = json!({"customer_id": customer, "title": "Quenby printer jams",
                        "requester_email": opened, "note": "Quenby will call back."});
    let ticket = api
        .does("POST", "/api/tickets", ticket, StatusCode::CREATED)
        .await;

    let message = testing::inbox_message(db, sorted).await;
    let uri = format!("/api/inbox/{message}/ticket");
    let of = json!({"customer_id": customer});
    api.does("POST", &uri, of, StatusCode::CREATED).await;

    let message = testing::inbox_message(db, proposed).await;
    let content = json!({"kind": "triage", "action": "open_ticket", "customer_id": customer});
    let proposal = json!({"message_id": message, "content": content, "rationale": "Seen."});
    let uri = "/api/addon/proposals";
    let proposal = assistant
        .does("POST", uri, proposal, StatusCode::CREATED)
        .await;
    let uri = format!("/api/proposals/{}/accept", proposal["id"].as_str().unwrap());
    let (status, answer) = api.call("POST", &uri, None).await;
    assert!(status.is_success(), "{status} {answer}");

    let to = json!({"customer_id": to, "requester": "move"});
    let uri = format!("/api/tickets/{}/customer", ticket["number"]);
    api.does("PUT", &uri, to, StatusCode::OK).await;
}

/// Nothing that customers, requesters, sites, assets and services have of their own is in the record, in
/// the core's log or in what the syslog server receives, whichever way it is changed: by every route of
/// the agents, those of tickets included, a command, an add-on, an incoming e-mail or the portal. Nor is
/// what a ticket says, or whose it is, while the work on tickets is recorded and sent too.
#[sqlx::test]
async fn no_value_of_a_field_is_in_the_record_the_log_or_what_is_sent(db: PgPool) {
    let (api, authority, receiver) = set_up(&db).await;
    let all = ["security", "configuration", "tickets", "operation"];
    set(&api, only(&all, server(&receiver, &authority))).await;
    turn_on(&api).await;
    let tracker = addon(&db, &api, "tracker", &[CATALOG_WRITE]).await;
    let assistant = addon(&db, &api, "assistant", &[PROPOSALS_WRITE]).await;
    let walked = walked(&api).await;
    let logs = Logs::default();
    let _capture = logs.capture();
    for change in &walked {
        let (status, answer) = change.ask(&api).await;
        assert!(status.is_success(), "{}: {status} {answer}", change.route);
    }

    let port = testing::customer(&db, "Quenby Port").await;
    let pier = testing::customer(&db, "Quenby Pier").await;
    let addresses = ["amy@quenby.test", "ben@quenby.test", "cat@quenby.test"];
    work_on_tickets(&api, &assistant, (port, pier), addresses).await;
    let add = [
        "customer",
        "add",
        "Quenby Bridge",
        "--domain",
        "bridge.quenby.test",
    ];
    run(&db, &add).await.unwrap();
    let file = std::env::temp_dir().join(format!("hd-customers-{}.csv", Uuid::new_v4()));
    std::fs::write(&file, format!("name,phone\nQuenby Lock,{PHONE}\n")).unwrap();
    let import = ["import", "--customers", file.to_str().unwrap(), "--apply"];
    let imported = run(&db, &import).await;
    std::fs::remove_file(&file).unwrap();
    imported.unwrap();
    let domain = json!({"domain": "port.quenby.test"});
    let domains = format!("/api/customers/{port}/domains");
    api.does("POST", &domains, domain, StatusCode::NO_CONTENT)
        .await;
    let clock = &api.state.clock;
    receive(
        &db,
        clock,
        "From: Quenby Reed <reed@port.quenby.test>\r\nMessage-ID: <q1@port.quenby.test>\r\n\
         Subject: Quenby\r\n\r\nIt jams.\r\n",
    )
    .await;
    enter_the_portal(&db, clock, "vale@port.quenby.test", "Quenby Vale").await;
    let host = json!({"reference": "quenby-30", "customer_id": port, "kind": "Server",
        "name": "quenby-30", "serial_number": "QUENBY-SN-30"});
    tracker
        .does("POST", "/api/addon/assets", host, StatusCode::CREATED)
        .await;
    clock.advance(QUIET.unsigned_abs() * 2);
    tell_of_those_over(&db, clock).await.unwrap();
    a_core(&api).send_waiting().await;

    let received = entries_in(&receiver.take());
    let told = |kind: &str| {
        received
            .iter()
            .filter(|entry| entry["kind"] == kind)
            .count()
    };
    for change in &walked {
        for kind in change.leaves {
            assert!(told(kind) > 0, "{kind}");
        }
    }
    assert_eq!(told("addon.assets_changed"), 1);
    // Three by an agent, and one by the e-mail.
    assert_eq!(told("ticket.opened"), 4);
    assert_eq!(told("ticket.note_added"), 1);
    assert!(told("ticket.customer_changed") > 0);
    for kind in ["customer.created", "import.applied"] {
        let by_command =
            |entry: &&Value| entry["kind"] == kind && entry["by_whom"] == "command_line";
        assert_eq!(received.iter().filter(by_command).count(), 1, "{kind}");
    }
    // As the database holds them: the API adds the names of now.
    let stored: String =
        sqlx::query_scalar("SELECT string_agg(to_jsonb(r)::text, E'\\n') FROM security_record r")
            .fetch_one(&db)
            .await
            .unwrap();
    let sent = json!(received).to_string();
    for (place, text) in [("record", stored), ("log", logs.text()), ("syslog", sent)] {
        assert!(text.contains("asset.edited"), "{place}: {text}");
        let text = text.to_lowercase();
        for value in [QUENBY, PHONE, TAX_ID, "555 0142"] {
            assert!(!text.contains(value), "{value} is in the {place}: {text}");
        }
    }
}

/// An entry holds what was changed by its identifier, and of what changed the names of the fields; what
/// is by its identifier in the values too, such as the customer of a requester, is named when read.
#[sqlx::test]
async fn an_entry_holds_identifiers_and_the_names_of_the_fields(db: PgPool) {
    let api = Client::new(&db).await;
    let mill = testing::customer(&db, "Brightfield").await;
    let yard = testing::customer(&db, "Oakmont").await;
    let kind = testing::asset_kind(&db, "Server").await;
    let entry = async || last(&all_entries(&api).await);
    let expected = |kind: &str, concerns: &str, id: Value, before: Value, after: Value| {
        json!({"kind": kind, "concerns": concerns, "concerns_id": id, "concerns_name": null,
               "before": before, "after": after})
    };
    let post = async |uri: &str, body: Value| {
        api.does("POST", uri, body, StatusCode::CREATED).await["id"].clone()
    };

    let details = json!({"name": "Brightfield", "phone": PHONE, "notes": "Pays late."});
    let uri = format!("/api/customers/{mill}");
    api.does("PUT", &uri, details, StatusCode::NO_CONTENT).await;
    let fields = json!({"fields": ["phone", "notes"]});
    let edited = expected(
        "customer.edited",
        "customer",
        json!(mill),
        Value::Null,
        fields,
    );
    assert_eq!(entry().await, edited);

    let ada = json!({"email": super::ADA, "name": "Ada Fenwright"});
    let ada = post(&format!("{uri}/requesters"), ada).await;
    let of = json!({"customer_id": mill});
    let made = expected(
        "requester.created",
        "requester",
        ada.clone(),
        Value::Null,
        of.clone(),
    );
    assert_eq!(entry().await, made);

    let server = json!({"kind_id": kind, "name": "SRV-01", "holder_id": ada});
    let server = post(&format!("{uri}/assets"), server).await;
    let made = expected("asset.created", "asset", server.clone(), Value::Null, of);
    assert_eq!(entry().await, made);
    let change = json!({"kind_id": kind, "name": "SRV-02"});
    let server_uri = format!("/api/assets/{}", server.as_str().unwrap());
    api.does("PUT", &server_uri, change, StatusCode::NO_CONTENT)
        .await;
    let fields = json!({"fields": ["name", "holder"]});
    let edited = expected("asset.edited", "asset", server, Value::Null, fields);
    assert_eq!(entry().await, edited);

    let twin = testing::requester(&db, mill, "twin@brightfield.test").await;
    let requester = format!("/api/requesters/{}", ada.as_str().unwrap());
    let merge = json!({"requester_id": twin});
    api.does(
        "POST",
        &format!("{requester}/merge"),
        merge,
        StatusCode::NO_CONTENT,
    )
    .await;
    let twin = json!({"merged_requester_id": twin});
    let merged = expected(
        "requester.merged",
        "requester",
        ada.clone(),
        Value::Null,
        twin,
    );
    assert_eq!(entry().await, merged);

    let to = json!({"customer_id": yard});
    api.does(
        "POST",
        &format!("{requester}/move"),
        to.clone(),
        StatusCode::OK,
    )
    .await;
    let from = json!({"customer_id": mill});
    let moved = expected("requester.moved", "requester", ada, from, to);
    assert_eq!(entry().await, moved);
    let entries = all_entries(&api).await;
    let moved = entries.last().unwrap();
    assert_eq!(mentioned(moved), [("Ada Fenwright", "Oakmont", "-")]);
    let customers = moved["customers"].as_array().unwrap();
    let names: Vec<&Value> = customers.iter().map(|customer| &customer["name"]).collect();
    assert_eq!(names, ["Brightfield", "Oakmont"]);
}

/// The page names what an entry concerns as it is now, whatever became of it: a customer offboarded, a
/// requester who departed, one merged away, one moved and one without a name, a site, an asset and a
/// service retired.
#[sqlx::test]
async fn what_an_entry_concerns_is_named_as_it_is_now(db: PgPool) {
    let api = Client::new(&db).await;
    let made = async |uri: String, body: Value| {
        let made = api.does("POST", &uri, body, StatusCode::CREATED).await;
        made["id"].as_str().unwrap().to_owned()
    };
    let done = async |uri: String, body: Value| {
        let (status, answer) = api.call("POST", &uri, Some(body)).await;
        assert!(status.is_success(), "{uri}: {status} {answer}");
    };
    let customer =
        async |name: &str| made("/api/customers/all".to_owned(), json!({"name": name})).await;
    let mill = customer("Brightfield").await;
    let yard = customer("Oakmont").await;
    let requester = async |email: &str, name: Option<&str>| {
        let body = json!({"email": email, "name": name});
        made(format!("/api/customers/{mill}/requesters"), body).await
    };
    let ada = requester(super::ADA, Some("Ada Fenwright")).await;
    let twin = requester("twin@brightfield.test", Some("Ada F.")).await;
    requester("cleo@brightfield.test", None).await;
    let otto = requester("otto@brightfield.test", Some("Otto Marsh")).await;
    let site = json!({"name": "Head office", "address": "Via dei Tigli 1"});
    let site = made(format!("/api/customers/{mill}/sites"), site).await;
    let kind = testing::asset_kind(&db, "Server").await;
    let server = json!({"kind_id": kind, "name": "SRV-01"});
    let server = made(format!("/api/customers/{mill}/assets"), server).await;
    let backup = made("/api/services".to_owned(), json!({"name": "Backup"})).await;
    let first = all_entries(&api).await;
    let named = |entries: &[Value]| -> Vec<(String, String, String)> {
        let owned = |entry| {
            let [(name, of, became)] = mentioned(entry)[..] else {
                panic!("{entry}");
            };
            (name.to_owned(), of.to_owned(), became.to_owned())
        };
        entries[..first.len()].iter().map(owned).collect()
    };
    let word =
        |name: &str, of: &str, became: &str| (name.to_owned(), of.to_owned(), became.to_owned());
    assert_eq!(
        named(&first),
        [
            word("Brightfield", "-", "-"),
            word("Oakmont", "-", "-"),
            word("Ada Fenwright", "Brightfield", "-"),
            word("Ada F.", "Brightfield", "-"),
            word("cleo@brightfield.test", "Brightfield", "-"),
            word("Otto Marsh", "Brightfield", "-"),
            word("Head office", "Brightfield", "-"),
            word("SRV-01", "Brightfield", "-"),
            word("Backup", "-", "-"),
        ]
    );

    done(
        format!("/api/requesters/{ada}/merge"),
        json!({"requester_id": twin}),
    )
    .await;
    done(
        format!("/api/requesters/{ada}/move"),
        json!({"customer_id": yard}),
    )
    .await;
    done(format!("/api/requesters/{otto}/depart"), json!({})).await;
    done(format!("/api/sites/{site}/retire"), json!({})).await;
    done(format!("/api/assets/{server}/retire"), json!({})).await;
    done(format!("/api/services/{backup}/retire"), json!({})).await;
    done(format!("/api/customers/{mill}/offboard"), json!({})).await;
    let later = all_entries(&api).await;
    assert_eq!(
        named(&later),
        [
            word("Brightfield", "-", "offboarded"),
            word("Oakmont", "-", "-"),
            word("Ada Fenwright", "Oakmont", "-"),
            word("Ada Fenwright", "Oakmont", "merged"),
            word("cleo@brightfield.test", "Brightfield", "-"),
            word("Otto Marsh", "Brightfield", "departed"),
            word("Head office", "Brightfield", "retired"),
            word("SRV-01", "Brightfield", "retired"),
            word("Backup", "-", "retired"),
        ]
    );
    // What the entry holds stays as it was.
    let held = |entries: &[Value]| -> Vec<Value> {
        let of = |entry: &Value| json!([entry["concerns_id"], entry["before"], entry["after"]]);
        entries[..first.len()].iter().map(of).collect()
    };
    assert_eq!(held(&later), held(&first));
}

const CUSTOMERS: &str = "name,phone\nBrightfield,+39 010 555 0142\nOakmont,\n";
const REQUESTERS: &str = "customer,email_addresses,name\n\
    Brightfield,ada@brightfield.test,Ada Fenwright\n\
    Brightfield,bea@brightfield.test,Bea Lund\nOakmont,otto@oakmont.test,Otto Marsh\n";

/// An import is one entry however many rows it has, with how many of each it created and changed; the
/// preview, an import that changes nothing and one that is refused leave none.
#[sqlx::test]
async fn an_import_is_one_entry_that_counts(db: PgPool) {
    let api = Client::new(&db).await;
    testing::customer(&db, "Brightfield").await;
    let files = |customers: &str| {
        json!({"files": [{"kind": "customers", "content": customers},
                         {"kind": "requesters", "content": REQUESTERS}]})
    };
    let sent = async |uri: &str, body: Value| {
        let (status, answer) = api.call("POST", uri, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer
    };
    sent("/api/imports/preview", files(CUSTOMERS)).await;
    let refused = json!({"files": [{"kind": "customers", "content": "name,tax_id\n,1\n"}]});
    sent("/api/imports", refused).await;
    assert_eq!(all_entries(&api).await, [] as [Value; 0]);

    sent("/api/imports", files(CUSTOMERS)).await;
    let entries = all_entries(&api).await;
    assert_eq!(entries.len(), 1, "{entries:?}");
    let counts = json!({"customers": {"created": 1, "edited": 1},
                        "requesters": {"created": 3, "edited": 0}});
    assert_eq!(
        last(&entries),
        json!({"kind": "import.applied", "concerns": "import", "concerns_id": null,
               "concerns_name": null, "before": null, "after": counts})
    );
    assert_eq!(entries[0]["by_agent_id"], json!(api.agent));
    assert_eq!(entries[0]["mentioned"], json!([]));

    sent("/api/imports", files(CUSTOMERS)).await;
    assert_eq!(all_entries(&api).await.len(), 1, "nothing changed");
}

/// What was begun is recorded when whoever asked for it goes away before the answer.
#[sqlx::test]
async fn a_change_whose_client_goes_away_has_its_entry(db: PgPool) {
    let api = Client::new(&db).await;
    let mill = testing::customer(&db, "Brightfield").await;
    let import = json!({"files": [{"kind": "customers", "content": "name\nOakmont\n"}]});
    for (uri, body) in [
        (format!("/api/customers/{mill}/offboard"), None),
        ("/api/imports".to_owned(), Some(import)),
    ] {
        let mut holder = db.begin().await.unwrap();
        sqlx::query("LOCK TABLE security_record IN SHARE MODE")
            .execute(&mut *holder)
            .await
            .unwrap();
        go_away_while_it_waits(&api, holder, api.call("POST", &uri, body)).await;
    }
    let entries = all_entries(&api).await;
    let kinds: Vec<&Value> = entries.iter().map(|entry| &entry["kind"]).collect();
    assert_eq!(kinds, ["customer.offboarded", "import.applied"]);
}

/// A preview changes nothing: one that nobody waits for any more ends there, with the locks it holds.
#[sqlx::test]
async fn a_preview_whose_client_goes_away_ends(db: PgPool) {
    let api = Client::new(&db).await;
    let files = json!({"files": [{"kind": "customers", "content": "name\nOakmont\n"}]});
    let mut holder = db.begin().await.unwrap();
    sqlx::query("LOCK TABLE customers IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *holder)
        .await
        .unwrap();
    tokio::select! {
        _ = api.call("POST", "/api/imports/preview", Some(files)) => panic!("it waits for nothing"),
        waits = testing::some_statement_waits_for_a_lock(&db) => assert!(waits),
    }
    assert_eq!(api.state.after_answer.len(), 0, "it goes on");
    holder.commit().await.unwrap();
}

/// A core on the test clock, an Administrator and an add-on that supplies assets.
async fn with_an_add_on(db: &PgPool) -> (Client, Client) {
    let state = AppState {
        clock: Clock::test(),
        ..AppState::for_tests(db)
    };
    let api = Client::new(db).await.in_state(state.clone());
    let scanner = addon(db, &api, "scanner", &[CATALOG_WRITE]).await;
    testing::asset_kind(db, "Server").await;
    (api, scanner.in_state(state))
}

/// The entries of what the add-on changed of its assets.
async fn runs(api: &Client) -> Vec<Value> {
    let mut entries = all_entries(api).await;
    entries.retain(|entry| entry["kind"] == "addon.assets_changed");
    entries
}

/// The add-on sends the asset it knows as `reference`, called `name`; its identifier in the core.
async fn send(scanner: &Client, customer: Uuid, reference: &str, name: &str) -> String {
    let host = json!({"reference": reference, "customer_id": customer, "kind": "Server",
                      "name": name});
    let (status, answer) = scanner.call("POST", "/api/addon/assets", Some(host)).await;
    assert!(status.is_success(), "{status} {answer}");
    answer["id"].as_str().unwrap().to_owned()
}

/// What an add-on does to its assets is one entry for as long as it goes on without a pause, with how
/// many it created, changed, retired and brought back; the same assets sent again leave none.
#[sqlx::test]
async fn what_an_add_on_changes_of_its_assets_is_one_entry_a_run(db: PgPool) {
    let (api, scanner) = with_an_add_on(&db).await;
    let mill = testing::customer(&db, "Brightfield").await;
    let clock = &api.state.clock;
    let pause = QUIET.unsigned_abs() + std::time::Duration::from_secs(1);
    let tell = async || {
        tell_of_those_over(&db, clock).await.unwrap();
        runs(&api).await
    };
    let began = clock.now();
    let one = send(&scanner, mill, "h-1", "SRV-01").await;
    send(&scanner, mill, "h-2", "SRV-02").await;
    assert!(tell().await.is_empty(), "the run goes on");
    clock.advance(pause / 2);
    send(&scanner, mill, "h-1", "SRV-01").await;
    clock.advance(pause / 2);
    assert!(tell().await.is_empty(), "sent as it was, but still at work");
    send(&scanner, mill, "h-1", "SRV-01 rack 2").await;
    let ended = clock.now();
    clock.advance(pause);
    let entries = tell().await;
    assert_eq!(entries.len(), 1, "{entries:?}");
    let entry = &entries[0];
    let written = |at: time::OffsetDateTime| {
        let at = at.replace_nanosecond(at.microsecond() * 1000).unwrap();
        json!(
            at.format(&time::format_description::well_known::Rfc3339)
                .unwrap()
        )
    };
    assert_eq!(
        entry["after"],
        json!({"assets": {"created": 2, "edited": 1}, "from": written(began),
               "until": written(ended)})
    );
    assert_eq!(entry["by_whom"], "addon");
    assert_eq!(entry["concerns"], "addon");
    assert_eq!(entry["concerns_name"], "scanner");
    assert_eq!(entry["address"], "192.0.2.1");

    // Round after round of the same, and the name with spaces around it that are no part of it.
    for name in ["SRV-01 rack 2", " SRV-01 rack 2 "] {
        send(&scanner, mill, "h-1", name).await;
        send(&scanner, mill, "h-2", "SRV-02").await;
        clock.advance(pause);
        assert_eq!(tell().await.len(), 1, "nothing changed");
    }

    let mut told = 1;
    let mut counted = async |counts: Value| {
        clock.advance(pause);
        let entries = tell().await;
        told += 1;
        assert_eq!(entries.len(), told);
        assert_eq!(last(&entries)["after"]["assets"], counts);
    };
    let asks = async |method: &str, uri: String, body: Option<Value>| {
        let (status, answer) = scanner.call(method, &uri, body).await;
        assert!(status.is_success(), "{method} {uri}: {status} {answer}");
    };
    let of_one = |what: &str| format!("/api/addon/assets/{one}{what}");
    asks("POST", of_one("/retire"), None).await;
    counted(json!({"retired": 1})).await;
    // Under another name too: one asset sent is counted once.
    send(&scanner, mill, "h-1", "SRV-01").await;
    counted(json!({"brought_back": 1})).await;
    // By its identifier, what it is already and then something else.
    for name in ["SRV-01", "SRV-01 rack 3"] {
        let details = json!({"kind": "Server", "name": name});
        asks("PUT", of_one(""), Some(details)).await;
    }
    counted(json!({"edited": 1})).await;

    let own = testing::asset(&db, mill, "Server", "SRV-09").await;
    testing::link_addon(&db, own, "scanner", "h-9").await;
    let unlink = format!("/api/addon/assets/{own}/unlink");
    asks("POST", unlink, None).await;
    let entry = last(&all_entries(&api).await);
    assert_eq!(entry["kind"], "asset.addon_linked", "by the agent, at once");
    counted(json!({"unlinked": 1})).await;
}

/// An add-on that never pauses has its entry all the same, once an hour.
#[sqlx::test]
async fn a_run_that_never_pauses_is_told_every_hour(db: PgPool) {
    let (api, scanner) = with_an_add_on(&db).await;
    let mill = testing::customer(&db, "Brightfield").await;
    let clock = &api.state.clock;
    let step = QUIET.unsigned_abs() / 2;
    let steps = u32::try_from(LONGEST.whole_seconds() / 15).unwrap();
    for round in 0..steps {
        tell_of_those_over(&db, clock).await.unwrap();
        assert!(runs(&api).await.is_empty(), "{round}");
        send(&scanner, mill, "h-1", &format!("SRV-01 {}", round % 2)).await;
        clock.advance(step);
    }
    tell_of_those_over(&db, clock).await.unwrap();
    let entries = runs(&api).await;
    let assets = json!({"created": 1, "edited": steps - 1});
    assert_eq!(entries.len(), 1);
    assert_eq!(last(&entries)["after"]["assets"], assets);
}

/// A change of an add-on that cannot be counted is not made.
#[sqlx::test]
async fn an_asset_that_cannot_be_counted_is_not_changed(db: PgPool) {
    let (_, scanner) = with_an_add_on(&db).await;
    let mill = testing::customer(&db, "Brightfield").await;
    let one = send(&scanner, mill, "h-1", "SRV-01").await;
    sqlx::query("ALTER TABLE addon_runs ADD CONSTRAINT no_runs CHECK (false) NOT VALID")
        .execute(&db)
        .await
        .unwrap();
    let host = json!({"reference": "h-1", "customer_id": mill, "kind": "Server", "name": "SRV-02"});
    let (status, _) = scanner.call("POST", "/api/addon/assets", Some(host)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let one = crate::catalog::asset(&db, one.parse().unwrap()).await;
    assert_eq!(one.unwrap().name, "SRV-01");
}

/// A requester whom an incoming e-mail makes is made by the core, from no address; an e-mail of one there
/// is, or of nobody the help desk knows, leaves no entry.
#[sqlx::test]
async fn a_requester_made_by_an_incoming_e_mail_is_made_by_the_core(db: PgPool) {
    let api = Client::new(&db).await;
    let mill = testing::customer(&db, "Brightfield").await;
    let domains = format!("/api/customers/{mill}/domains");
    let domain = json!({"domain": "brightfield.test"});
    api.does("POST", &domains, domain, StatusCode::NO_CONTENT)
        .await;
    let written = all_entries(&api).await.len();
    let sent = async |from: &str, id: u32| {
        let raw = format!(
            "From: {from}\r\nMessage-ID: <{id}@brightfield.test>\r\nSubject: Printer\r\n\r\nHi.\r\n"
        );
        receive(&db, &api.state.clock, &raw).await;
        since(&api, written).await
    };
    let entries = sent("bea@brightfield.test", 1).await;
    let of = json!({"customer_id": mill, "made_for": "incoming_mail"});
    assert_eq!(
        changes(&entries),
        [("requester.created", &Value::Null, &of)]
    );
    sent("Bea Lund <bea@brightfield.test>", 2).await;
    let entries = sent("stranger@example.com", 3).await;
    assert_eq!(entries.len(), 1);
    for entry in &entries {
        assert_eq!(entry["by_whom"], "core");
        assert_eq!(entry["address"], Value::Null);
        assert_eq!(entry["by_agent_id"], Value::Null);
    }
}

/// A message that cannot be routed waits in the inbox and makes no requester, so it leaves no entry, and one
/// that is read again, as the database could not take it, leaves one in all.
#[sqlx::test]
async fn a_message_that_makes_no_requester_leaves_no_entry(db: PgPool) {
    let api = Client::new(&db).await;
    let mill = testing::customer(&db, "Brightfield").await;
    let domains = format!("/api/customers/{mill}/domains");
    let domain = json!({"domain": "brightfield.test"});
    api.does("POST", &domains, domain, StatusCode::NO_CONTENT)
        .await;
    let written = all_entries(&api).await.len();
    let clock = &api.state.clock;
    let raw = |id: u32| {
        format!(
            "From: bea@brightfield.test\r\nMessage-ID: <{id}@brightfield.test>\r\n\
             Subject: Printer\r\n\r\nHi.\r\n"
        )
    };
    testing::fails_to_open_tickets(&db, "22000").await;
    receive(&db, clock, &raw(1)).await;
    assert_eq!(api.get("/api/inbox").await.as_array().unwrap().len(), 1);
    testing::fails_to_open_tickets(&db, "53100").await;
    let mut tx = db.begin().await.unwrap();
    let stored = crate::mail::store(&mut tx, clock, 2, raw(2).as_bytes()).await;
    assert!(stored.is_err(), "it is read again");
    tx.rollback().await.unwrap();
    assert_eq!(since(&api, written).await, [] as [Value; 0]);

    sqlx::query("DROP TRIGGER refuses ON tickets")
        .execute(&db)
        .await
        .unwrap();
    receive(&db, clock, &raw(2)).await;
    let entries = since(&api, written).await;
    let of = json!({"customer_id": mill, "made_for": "incoming_mail"});
    assert_eq!(
        changes(&entries),
        [("requester.created", &Value::Null, &of)]
    );
}

/// A requester whom their first sign-in to the portal makes is made by the core, from no address: the
/// one they came from is theirs. Later ones, and those of requesters there are, leave none.
#[sqlx::test]
async fn a_requester_made_by_the_portal_is_made_by_the_core(db: PgPool) {
    let api = Client::new(&db).await;
    let mill = testing::customer(&db, "Brightfield").await;
    let domains = format!("/api/customers/{mill}/domains");
    let domain = json!({"domain": "brightfield.test"});
    api.does("POST", &domains, domain, StatusCode::NO_CONTENT)
        .await;
    testing::requester(&db, mill, super::ADA).await;
    let written = all_entries(&api).await.len();
    let clock = &api.state.clock;
    for _ in 0..2 {
        enter_the_portal(&db, clock, "bea@brightfield.test", "Bea Lund").await;
        enter_the_portal(&db, clock, super::ADA, "Ada Fenwright").await;
    }
    let entries = since(&api, written).await;
    let of = json!({"customer_id": mill, "made_for": "portal"});
    assert_eq!(
        changes(&entries),
        [("requester.created", &Value::Null, &of)]
    );
    assert_eq!(entries[0]["by_whom"], "core");
    assert_eq!(entries[0]["address"], Value::Null);

    // The same with a link sent by e-mail.
    let cleo = "cleo@brightfield.test";
    super::portal_sign_in::enter_by_link(&api.state, cleo).await;
    let entries = since(&api, written).await;
    assert_eq!(
        changes(&entries)[1..],
        [("requester.created", &Value::Null, &of)]
    );
    assert_eq!(entries[1]["address"], Value::Null);
}

/// Work on tickets leaves the entry of what it does to a requester, made by the agent who does it: a
/// ticket opened for a new address, or from a message by hand or as a proposal says, and one moved with
/// its requester. What it does to the ticket is no part of it.
#[sqlx::test]
async fn a_ticket_that_makes_or_moves_a_requester_leaves_the_entry_of_that(db: PgPool) {
    let api = Client::new(&db).await;
    let mill = testing::customer(&db, "Brightfield").await;
    let yard = testing::customer(&db, "Oakmont").await;
    let assistant = addon(&db, &api, "assistant", &[PROPOSALS_WRITE]).await;
    let written = all_entries(&api).await.len();
    let addresses = [super::ADA, "bea@brightfield.test", "cleo@brightfield.test"];
    work_on_tickets(&api, &assistant, (mill, yard), addresses).await;
    let again = json!({"customer_id": yard, "title": "Printer jams",
                       "requester_email": super::ADA});
    api.does("POST", "/api/tickets", again, StatusCode::CREATED)
        .await;

    let entries = since(&api, written).await;
    let mill = json!({"customer_id": mill});
    let yard = json!({"customer_id": yard});
    let made = ("requester.created", &Value::Null, &mill);
    assert_eq!(
        changes(&entries),
        [made, made, made, ("requester.moved", &mill, &yard)]
    );
    for entry in &entries {
        assert_eq!(entry["by_agent_id"], json!(api.agent));
        assert_eq!(entry["address"], "192.0.2.1");
    }
}

/// While the work on tickets is recorded, what makes or moves a requester with a ticket has the entry of the
/// requester, the same as while it is not, and beside it that of each ticket: one of each, both or neither.
#[sqlx::test]
async fn a_requester_and_the_ticket_worked_on_have_an_entry_each(db: PgPool) {
    let api = Client::new(&db).await;
    let mill = testing::customer(&db, "Brightfield").await;
    let yard = testing::customer(&db, "Oakmont").await;
    let assistant = addon(&db, &api, "assistant", &[PROPOSALS_WRITE]).await;
    let domains = format!("/api/customers/{mill}/domains");
    let domain = json!({"domain": "brightfield.test"});
    api.does("POST", &domains, domain, StatusCode::NO_CONTENT)
        .await;
    turn_on(&api).await;
    let mut told = all_entries(&api).await.len();
    // The kinds of the entries written since the last time, with who made what each tells of, sorted.
    let mut new_ones = async || {
        let entries = since(&api, told).await;
        told += entries.len();
        let word = |entry: &Value, field: &str| entry[field].as_str().unwrap().to_owned();
        let mut kinds: Vec<_> = entries
            .iter()
            .map(|entry| (word(entry, "kind"), word(entry, "by_whom")))
            .collect();
        kinds.sort();
        kinds
    };
    let by = |whom: &str, kinds: &[&str]| -> Vec<(String, String)> {
        let one = |kind: &&str| ((*kind).to_owned(), whom.to_owned());
        kinds.iter().map(one).collect()
    };

    let addresses = [super::ADA, "bea@brightfield.test", "cleo@brightfield.test"];
    work_on_tickets(&api, &assistant, (mill, yard), addresses).await;
    let kinds = [
        "requester.created",
        "requester.created",
        "requester.created",
        "requester.moved",
        "ticket.customer_changed",
        "ticket.note_added",
        "ticket.opened",
        "ticket.opened",
        "ticket.opened",
    ];
    assert_eq!(new_ones().await, by("agent", &kinds));

    // The requester whom an e-mail makes is made by the core, and the ticket is opened by the e-mail.
    receive(
        &db,
        &api.state.clock,
        "From: dina@brightfield.test\r\nMessage-ID: <1@brightfield.test>\r\n\
         Subject: Printer\r\n\r\nHi.\r\n",
    )
    .await;
    let mut both = by("core", &["requester.created"]);
    both.extend(by("message", &["ticket.opened"]));
    assert_eq!(new_ones().await, both);

    // A requester moved with two tickets.
    let ada: Uuid =
        sqlx::query_scalar("SELECT requester_id FROM requester_addresses WHERE address = $1")
            .bind(super::ADA)
            .fetch_one(&db)
            .await
            .unwrap();
    testing::ticket(&db, yard, Some(ada), "<2@brightfield.test>").await;
    let uri = format!("/api/requesters/{ada}/move");
    let to = json!({"customer_id": mill});
    api.does("POST", &uri, to, StatusCode::OK).await;
    let kinds = [
        "requester.moved",
        "ticket.customer_changed",
        "ticket.customer_changed",
    ];
    assert_eq!(new_ones().await, by("agent", &kinds));

    // When the entry of either cannot be written, there is neither the requester nor the ticket.
    let there = async || -> (i64, i64) {
        sqlx::query_as("SELECT (SELECT count(*) FROM requesters), (SELECT count(*) FROM tickets)")
            .fetch_one(&db)
            .await
            .unwrap()
    };
    let before = there().await;
    for refused in ["configuration", "tickets"] {
        let refuse = format!(
            "ALTER TABLE security_record ADD CONSTRAINT refused CHECK (category <> '{refused}') NOT VALID"
        );
        sqlx::query(sqlx::AssertSqlSafe(refuse))
            .execute(&db)
            .await
            .unwrap();
        let new = json!({"customer_id": mill, "title": "Printer jams",
                         "requester_email": "enid@brightfield.test"});
        let (status, _) = api.call("POST", "/api/tickets", Some(new)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{refused}");
        // An e-mail that cannot open its ticket waits in the inbox instead.
        let raw = format!(
            "From: enid@brightfield.test\r\nMessage-ID: <{refused}@brightfield.test>\r\n\
             Subject: Printer\r\n\r\nHi.\r\n"
        );
        receive(&db, &api.state.clock, &raw).await;
        assert_eq!(there().await, before, "{refused}");
        assert_eq!(new_ones().await, [], "{refused}");
        sqlx::query("ALTER TABLE security_record DROP CONSTRAINT refused")
            .execute(&db)
            .await
            .unwrap();
    }
}

/// A ticket from a message that says the name of a requester who had none leaves the entry of that; the
/// next one, whatever name it says, leaves none.
#[sqlx::test]
async fn a_message_that_names_a_requester_leaves_the_entry_of_that(db: PgPool) {
    let api = Client::new(&db).await;
    let mill = testing::customer(&db, "Brightfield").await;
    // Nobody the help desk knows yet: the messages wait in the inbox.
    for (n, name) in ["Dina Reed", "Dina Marsh"].into_iter().enumerate() {
        let raw = format!(
            "From: {name} <dina@example.com>\r\nMessage-ID: <{n}@example.com>\r\n\
             Subject: Printer\r\n\r\nHi.\r\n"
        );
        receive(&db, &api.state.clock, &raw).await;
    }
    let dina = testing::requester(&db, mill, "dina@example.com").await;
    let written = all_entries(&api).await.len();
    let inbox = api.get("/api/inbox").await;
    let inbox = inbox.as_array().unwrap();
    assert_eq!(inbox.len(), 2);
    for message in inbox {
        let uri = format!("/api/inbox/{}/ticket", message["id"].as_str().unwrap());
        let of = json!({"customer_id": mill});
        api.does("POST", &uri, of, StatusCode::CREATED).await;
    }
    let entries = since(&api, written).await;
    let named = json!({"fields": ["name"]});
    assert_eq!(
        changes(&entries),
        [("requester.edited", &Value::Null, &named)]
    );
    assert_eq!(entries[0]["concerns_id"], json!(dina));
    assert_eq!(entries[0]["by_agent_id"], json!(api.agent));
}

/// When an address passes from a departed requester, to one who is added with it or to one there is, the
/// entry says from whom, and the page names them as they are now.
#[sqlx::test]
async fn an_address_that_was_of_a_departed_requester_says_of_whom(db: PgPool) {
    let api = Client::new(&db).await;
    let mill = testing::customer(&db, "Brightfield").await;
    let yard = testing::customer(&db, "Oakmont").await;
    let left = async |address: &str| {
        let requester = testing::requester(&db, yard, address).await;
        crate::requesters::depart(&db, testing::cli(), requester)
            .await
            .unwrap();
        requester
    };
    let one = left("cleo@example.com").await;
    crate::requesters::update(
        &db,
        testing::cli(),
        one,
        &crate::requesters::RequesterDetails {
            name: Some("Cleo Marsh".to_owned()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    // Without a name, and without an address once it has passed.
    let two = left("otto@example.com").await;
    let written = all_entries(&api).await.len();

    let uri = format!("/api/customers/{mill}/requesters");
    let ada = json!({"email": "cleo@example.com", "name": "Ada Fenwright"});
    let ada = api.does("POST", &uri, ada, StatusCode::CREATED).await["id"].clone();
    let uri = format!("/api/requesters/{}/addresses", ada.as_str().unwrap());
    let address = json!({"address": "otto@example.com"});
    let (status, answer) = api.call("POST", &uri, Some(address)).await;
    assert!(status.is_success(), "{status} {answer}");

    let entries = since(&api, written).await;
    let made = json!({"customer_id": mill, "address_from_requester_id": one});
    let added = json!({"address_from_requester_id": two});
    assert_eq!(
        changes(&entries),
        [
            ("requester.created", &Value::Null, &made),
            ("requester.address_added", &Value::Null, &added),
        ]
    );
    let ada = ("Ada Fenwright", "Brightfield", "-");
    assert_eq!(
        mentioned(&entries[0]),
        [ada, ("Cleo Marsh", "Oakmont", "departed")]
    );
    assert_eq!(mentioned(&entries[1]), [ada, ("-", "Oakmont", "departed")]);
}
