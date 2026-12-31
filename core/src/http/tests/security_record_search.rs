//! The security record filtered (docs/domain-rules.md, "Security record"): by period, by who acted, by
//! whom or what an entry concerns and by kind, read in pages. The help desk is in Rome, an hour ahead
//! of UTC until 29 March 2026.

use std::net::IpAddr;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::customer_access::agent_named;
use super::security_record::{OFFICE, RECORD};
use super::statistics::Desk;
use super::{Client, agent_with, role_with};
use crate::actor::Actor;
use crate::customer_access::CustomerAccess;
use crate::roles::{Grant, Permission};
use crate::security_record::{self, Concerned, NamedRole, Recording, SignInMethod, What};
use crate::testing;

pub(super) const CHOICES: &str = "/api/admin/security-record/choices";

/// A help desk in Rome with Ada and Bo, whose entries a test writes itself: those of making them are of
/// the day the tests run.
pub(super) struct Record {
    pub(super) desk: Desk,
    pub(super) ada: Uuid,
    pub(super) bo: Uuid,
}

impl Record {
    pub(super) async fn new(db: PgPool) -> Record {
        let desk = Desk::new(db).await;
        desk.is_in("Europe/Rome").await;
        Record {
            ada: agent_named(&desk.db, "ada@northgate.test", "Ada").await,
            bo: agent_named(&desk.db, "bo@northgate.test", "Bo").await,
            desk,
        }
    }

    /// At `instant`, `by` does `what` to `concerned`.
    pub(super) async fn has(
        &self,
        instant: &str,
        by: &Actor,
        what: What<'_>,
        concerned: &Concerned,
    ) {
        self.desk.at(instant);
        let clock = &self.desk.state.clock;
        security_record::write(&self.desk.db, Recording { by, clock }, what, concerned)
            .await
            .unwrap()
            .log();
    }

    pub(super) async fn agent(&self, id: Uuid) -> Concerned {
        Concerned::of_agent(&self.desk.db, id).await.unwrap()
    }

    /// Five entries of March 2026, each unlike the others: Ada signs in on the 2nd, someone fails to
    /// as Bo on the 3rd and as nobody known on the 4th, Ada deactivates Bo on the 5th, and the command
    /// line creates the role Reception on the 6th.
    pub(super) async fn of_march(&self) -> NamedRole {
        let ada = Actor::for_tests(self.ada, Grant::command_line());
        let nobody = Actor::nobody(OFFICE.parse::<IpAddr>().unwrap());
        let line = Actor::command_line();
        let reception = NamedRole {
            id: role_with(&self.desk.db, "Reception", &[]).await,
            name: "Reception".into(),
        };
        let failed = What::SignInFailed(SignInMethod::Password);
        let signed_in = What::SignedIn(SignInMethod::Password);
        let (concerns_ada, concerns_bo) = (self.agent(self.ada).await, self.agent(self.bo).await);
        let role = Concerned::Role(reception.clone());
        for (day, by, what, concerned) in [
            (2, &ada, signed_in, &concerns_ada),
            (3, &nobody, failed, &concerns_bo),
            (4, &nobody, failed, &Concerned::Unknown),
            (5, &ada, What::AgentDeactivated, &concerns_bo),
            (6, &line, What::RoleCreated(&[]), &role),
        ] {
            let instant = format!("2026-03-0{day}T09:00:00Z");
            self.has(&instant, by, what, concerned).await;
        }
        reception
    }

    /// The days of the entries of March 2026 that `query` leaves, the most recent first: those of making
    /// the agents and the role are of the day the tests run.
    async fn days(&self, query: &str) -> Vec<u32> {
        let page = self
            .desk
            .admin()
            .await
            .get(&format!("{RECORD}?{query}"))
            .await;
        assert_eq!(page["next"], Value::Null, "{query}");
        let entries = page["entries"].as_array().unwrap();
        entries
            .iter()
            .filter_map(|entry| entry["at"].as_str().unwrap().strip_prefix("2026-03-"))
            .map(|rest| rest[..2].parse().unwrap())
            .collect()
    }
}

/// Each filter narrows the record, and together they all apply. Who acted is an agent or a word, which
/// for an agent means any; so is what an entry concerns, and a role is found by its id as an agent is.
#[sqlx::test]
async fn the_filters_narrow_the_record_together(db: PgPool) {
    let record = Record::new(db).await;
    let reception = record.of_march().await.id;
    let (ada, bo) = (record.ada, record.bo);
    let nobody_s = Uuid::new_v4();
    for (query, days) in [
        (String::new(), vec![6, 5, 4, 3, 2]),
        ("from=2026-03-03&to=2026-03-05".into(), vec![5, 4, 3]),
        ("from=2026-03-05".into(), vec![6, 5]),
        ("to=2026-03-03".into(), vec![3, 2]),
        (format!("by={ada}"), vec![5, 2]),
        ("by=agent".into(), vec![5, 2]),
        ("by=nobody".into(), vec![4, 3]),
        ("by=command_line".into(), vec![6]),
        ("by=core".into(), vec![]),
        (format!("by={bo}"), vec![]),
        (format!("concerns={bo}"), vec![5, 3]),
        ("concerns=agent".into(), vec![5, 3, 2]),
        ("concerns=unknown_account".into(), vec![4]),
        (format!("concerns={reception}"), vec![6]),
        ("concerns=role".into(), vec![6]),
        ("concerns=new_agents".into(), vec![]),
        (format!("concerns={nobody_s}"), vec![]),
        ("kind=agent.sign_in_failed".into(), vec![4, 3]),
        (format!("kind=agent.sign_in_failed&concerns={bo}"), vec![3]),
        (format!("by=nobody&concerns={bo}&from=2026-03-04"), vec![]),
        (
            format!("by={ada}&concerns={bo}&kind=agent.deactivated&from=2026-03-05&to=2026-03-05"),
            vec![5],
        ),
        // An empty filter does not narrow, as in the other lists.
        (
            "from=&to=&by=&concerns=&kind=%20".into(),
            vec![6, 5, 4, 3, 2],
        ),
    ] {
        assert_eq!(record.days(&query).await, days, "{query}");
    }
}

/// A period is of whole days of the installation's time zone, both its ends included, as in the
/// statistics: in Rome 28 and 29 March 2026 are 47 hours.
#[sqlx::test]
async fn a_period_is_of_whole_days_of_the_installation_s_time_zone(db: PgPool) {
    let record = Record::new(db).await;
    let nobody = Actor::nobody(OFFICE.parse::<IpAddr>().unwrap());
    let failed = What::SignInFailed(SignInMethod::Password);
    let instants = [
        "2026-03-27T22:59:59Z",
        "2026-03-27T23:00:00Z",
        "2026-03-29T21:59:59Z",
        "2026-03-29T22:00:00Z",
    ];
    for instant in instants {
        record
            .has(instant, &nobody, failed, &Concerned::Unknown)
            .await;
    }
    let admin = record.desk.admin().await;
    let uri = format!("{RECORD}?from=2026-03-28&to=2026-03-29");
    let page = admin.get(&uri).await;
    let entries = page["entries"].as_array().unwrap();
    let at: Vec<&str> = entries.iter().map(|e| e["at"].as_str().unwrap()).collect();
    assert_eq!(at, [instants[2], instants[1]]);
}

/// What is no filter is refused with a sentence, as in the statistics, and never read as none.
#[sqlx::test]
async fn a_filter_that_is_none_is_refused_with_a_sentence(db: PgPool) {
    let admin = Client::new(&db).await;
    let day = "The days of a period are written as year, month and day, such as 2026-11-27, and are \
               days of the calendar.";
    let by = "By must be an agent's id, or agent, command_line, core, addon or nobody.";
    let concerns = "Concerns must be the id of an agent or of a role, or a word for what an entry can \
                    concern, such as agent, role or unknown_account.";
    let kind = "The kind must be one that an entry can have, such as agent.signed_in.";
    let (bad, conflict) = (StatusCode::BAD_REQUEST, StatusCode::CONFLICT);
    for (query, status, why) in [
        ("from=yesterday", bad, day),
        ("to=2026-02-30", bad, day),
        ("by=Ada", bad, by),
        ("concerns=customers", bad, concerns),
        ("kind=signed_in", bad, kind),
        (
            "from=2026-03-02&to=2026-03-01",
            conflict,
            "A period ends on the day it starts or after it.",
        ),
        (
            "from=1999-12-31",
            conflict,
            "A period is within the years 2000 to 2999.",
        ),
        (
            "to=3000-01-01",
            conflict,
            "A period is within the years 2000 to 2999.",
        ),
    ] {
        let answer = admin.call("GET", &format!("{RECORD}?{query}"), None).await;
        assert_eq!(answer, (status, json!({"error": why})), "{query}");
    }
}

/// The pages of a filtered record go on under the same filters, and neither repeat nor skip an entry.
#[sqlx::test]
async fn the_pages_keep_the_filters(db: PgPool) {
    let record = Record::new(db).await;
    let nobody = Actor::nobody(OFFICE.parse::<IpAddr>().unwrap());
    let ada = Actor::for_tests(record.ada, Grant::command_line());
    let concerned = record.agent(record.ada).await;
    for _ in 0..60 {
        // Of one instant, one of each.
        let failed = What::SignInFailed(SignInMethod::Password);
        let at = "2026-03-02T09:00:00Z";
        record.has(at, &nobody, failed, &concerned).await;
        record.has(at, &ada, What::SignedOut, &concerned).await;
    }
    let admin = record.desk.admin().await;
    let filtered = format!("{RECORD}?kind=agent.signed_out&concerns={}", record.ada);
    let first = admin.get(&filtered).await;
    let next = first["next"].as_str().unwrap();
    let second = admin.get(&format!("{filtered}&before={next}")).await;
    assert_eq!(second["next"], Value::Null);
    let pages = [&first, &second].map(|page| page["entries"].as_array().unwrap());
    assert_eq!(pages.map(Vec::len), [50, 10]);
    let ids: std::collections::HashSet<&str> = pages
        .into_iter()
        .flatten()
        .inspect(|entry| assert_eq!(entry["kind"], "agent.signed_out"))
        .map(|entry| entry["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 60);
}

/// The agents and the roles to filter on, by the name they have now, for who reads the record without
/// managing either: deactivated agents and removed roles too, as the record goes on telling of them.
#[sqlx::test]
async fn who_reads_the_record_is_given_the_agents_and_roles_to_filter_on(db: PgPool) {
    let admin = Client::new(&db).await;
    let ada = agent_named(&db, "ada@northgate.test", "Ada").await;
    let removed = role_with(&db, "Reception", &[]).await;
    let deactivated = admin
        .call("POST", &format!("/api/admin/agents/{ada}/deactivate"), None)
        .await;
    assert!(deactivated.0.is_success());
    let uri = format!("/api/admin/roles/{removed}");
    assert!(admin.call("DELETE", &uri, None).await.0.is_success());

    let read = [Permission::ViewSecurityRecord];
    let reader = agent_with(&db, "rhea@northgate.test", &read, &CustomerAccess::All).await;
    let choices = reader.get(CHOICES).await;
    assert_eq!(
        choices["agents"],
        json!([
            {"id": ada, "name": "Ada", "deactivated": true},
            {"id": admin.agent, "name": "marco", "deactivated": false},
            {"id": reader.agent, "name": "rhea", "deactivated": false},
        ])
    );
    let roles = choices["roles"].as_array().unwrap();
    let named: Vec<(&str, &Value)> = roles
        .iter()
        .map(|role| (role["name"].as_str().unwrap(), &role["removed"]))
        .collect();
    assert_eq!(
        named,
        [
            ("Administrator", &json!(false)),
            ("Agent", &json!(false)),
            ("Privacy and security", &json!(false)),
            ("Reception", &json!(true)),
            ("Role of rhea@northgate.test", &json!(false)),
            ("Supervisor", &json!(false)),
        ]
    );
    assert_eq!(roles[3]["id"], json!(removed));

    let brightfield = testing::customer(&db, "Brightfield").await;
    let limited = CustomerAccess::Only(vec![brightfield]);
    let limited = agent_with(&db, "lena@northgate.test", &read, &limited).await;
    let other = agent_with(&db, "otto@northgate.test", &[], &CustomerAccess::All).await;
    for refused in [limited, other] {
        let (status, _) = refused.call("GET", CHOICES, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}
