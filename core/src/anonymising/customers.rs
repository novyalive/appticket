//! Anonymising an offboarded customer (docs/domain-rules.md, "Anonymising"; ADR 0022): whoever confirms it begins it
//! in one transaction, from which nothing can be added to the customer and nothing leads to it from outside; its
//! tickets and requesters then go a batch at a time, as those past their retention time do ([`super::by_time`]),
//! and last, in one transaction, what it is called with its sites and assets. Only then it counts as anonymised. What
//! is done stays so: [`go_on`] goes on from there, in any core and after a restart.

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::by_time::{Rounds, Whose, anonymise_all, told};
use super::{
    ADDRESS, Concerns, Confirmed, Held, Missing, Theirs, by_number, concerns_of, counted,
    refuse_the_first, shown, to_type,
};
use crate::advisory_locks::{ANONYMISING_BY_TIME, take_the_turn};
use crate::clock::Clock;
use crate::error::{Error, Result, rule};
use crate::roles::Permission;
use crate::security_record::{self, Concerned, Recording, What};

/// Completes "only an agent with access to all customers can …".
pub(crate) const ANONYMISE: &str = "anonymise customers";

/// What anonymising a customer concerns, to be read before it is done.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
#[schema(as = CustomerAnonymisingPreview)]
pub struct Extent {
    /// The name to type to confirm it, on one line and without the characters that do not show.
    pub name: String,
    /// Whether it is the help desk's own organization, for which it is refused.
    is_help_desk: bool,
    /// When it was offboarded; null while it is active, and it is refused.
    #[serde(with = "time::serde::rfc3339::option")]
    offboarded_at: Option<OffsetDateTime>,
    /// Since when it is under way or, with `anonymised_at`, when it began: it concerns nothing more then.
    #[serde(with = "time::serde::rfc3339::option")]
    pub anonymising_since: Option<OffsetDateTime>,
    /// Since when it is anonymised already, and nothing is left to do.
    #[serde(with = "time::serde::rfc3339::option")]
    pub anonymised_at: Option<OffsetDateTime>,
    /// Its tickets that are not closed, for which it is refused, by number.
    not_closed: Vec<i64>,
    /// Its external references that an add-on lists nested in a name of an active customer, for which it is refused:
    /// without them, the add-on would import what is in them for that customer.
    #[sqlx(skip)]
    nested_in_others: Vec<String>,
    /// The name of its SLA, which stays as it is, being the help desk's: whoever anonymises renames it first if it
    /// says which customer this was. Null when it has none.
    sla: Option<String>,
    /// The names of the services it uses, which stay as they are for the same reason.
    services: Vec<String>,
    #[sqlx(skip)]
    pub concerns: CustomerConcerns,
}

/// What goes for good when a customer is anonymised, and what stays and may say who its requesters are.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
#[schema(as = CustomerAnonymisingConcerns)]
pub struct CustomerConcerns {
    /// How many requesters of its own lose all that tells who they are.
    requesters: i64,
    /// How many of these have not departed, and are marked as departed.
    not_departed: i64,
    /// How many sites lose their name and address.
    sites: i64,
    /// How many assets lose their name, serial number, identifiers and sources.
    assets: i64,
    /// How many mail domains it loses: what comes from there is then from a domain nobody knows.
    domains: i64,
    /// How many external references.
    external_references: i64,
    /// The tickets that were its own once and were moved to another customer, by number: nothing of them goes, and
    /// what is written there may say which customer this was.
    moved_to_others: Vec<i64>,
    /// Of its tickets and its requesters, as of one requester. The messages on no ticket that the inbox attributes to
    /// it, or did when they were sorted, are theirs.
    #[serde(flatten)]
    #[sqlx(skip)]
    pub(super) of_requesters: Concerns,
}

/// What anonymising the customer concerns now.
pub async fn extent(db: &PgPool, customer: Uuid) -> Result<Extent> {
    let mut tx = db.begin().await?;
    let theirs = all_of(&mut tx, customer).await?;
    extent_in(&mut tx, customer, &theirs).await
}

/// The customer's requesters that are not anonymised yet, with the addresses they have or had, and its domains.
async fn all_of(tx: &mut Transaction<'_, Postgres>, customer: Uuid) -> Result<Theirs> {
    let requesters: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM requesters WHERE customer_id = $1 AND anonymised_at IS NULL",
    )
    .bind(customer)
    .fetch_all(&mut **tx)
    .await?;
    let Theirs { addresses, .. } = Theirs::of(tx, &requesters).await?;
    Ok(Theirs {
        addresses,
        requesters,
        ..of_itself(tx, customer).await?
    })
}

/// The customer with its domains and its messages on no ticket, without its requesters.
async fn of_itself(tx: &mut Transaction<'_, Postgres>, customer: Uuid) -> Result<Theirs> {
    let domains = domains_of(tx, customer).await?;
    Ok(Theirs {
        customer: Some(customer),
        on_no_ticket: super::on_no_ticket_of(tx, customer, &domains).await?,
        domains,
        ..Theirs::default()
    })
}

async fn domains_of(tx: &mut Transaction<'_, Postgres>, customer: Uuid) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT domain FROM customer_domains WHERE customer_id = $1 ORDER BY domain",
    )
    .bind(customer)
    .fetch_all(&mut **tx)
    .await?)
}

async fn extent_in(
    tx: &mut Transaction<'_, Postgres>,
    customer: Uuid,
    theirs: &Theirs,
) -> Result<Extent> {
    let mut extent: Extent = sqlx::query_as(concat!(
        "SELECT c.name, c.is_help_desk, c.offboarded_at, c.anonymising_since, c.anonymised_at,
                ARRAY(SELECT t.number FROM tickets t
                      WHERE t.customer_id = c.id AND t.state <> 'closed' ORDER BY t.number) AS not_closed,
                (SELECT s.name FROM slas s WHERE ",
        crate::customers::is_sla_of_customer!(),
        ") AS sla,
                ARRAY(SELECT s.name FROM services s JOIN customer_services u ON u.service_id = s.id
                      WHERE u.customer_id = c.id ORDER BY s.name) AS services
         FROM customers c WHERE c.id = $1"
    ))
    .bind(customer)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound("customer"))?;
    extent.name = to_type(&extent.name, customer);
    if extent.anonymising_since.is_some() {
        return Ok(extent);
    }
    extent.nested_in_others =
        crate::name_lists::nested_in_an_active_customers(tx, customer).await?;
    extent.concerns = sqlx::query_as(
        "SELECT (SELECT count(*) FROM requesters WHERE customer_id = $1 AND anonymised_at IS NULL) AS requesters,
                (SELECT count(*) FROM requesters WHERE customer_id = $1 AND departed_at IS NULL) AS not_departed,
                (SELECT count(*) FROM sites WHERE customer_id = $1) AS sites,
                (SELECT count(*) FROM assets WHERE customer_id = $1) AS assets,
                (SELECT count(*) FROM customer_domains WHERE customer_id = $1) AS domains,
                (SELECT count(*) FROM external_references WHERE customer_id = $1) AS external_references,
                ARRAY(SELECT t.number FROM tickets t
                      WHERE t.customer_id <> $1 AND t.anonymised_at IS NULL
                        AND EXISTS (SELECT 1 FROM ticket_history h
                                    WHERE h.ticket_id = t.id AND h.old_customer_id = $1)
                      ORDER BY t.number) AS moved_to_others",
    )
    .bind(customer)
    .fetch_one(&mut **tx)
    .await?;
    let own = tickets_to_anonymise(tx, customer).await?;
    extent.concerns.of_requesters = concerns_of(tx, theirs, &own).await?;
    Ok(extent)
}

async fn tickets_to_anonymise(
    tx: &mut Transaction<'_, Postgres>,
    customer: Uuid,
) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM tickets WHERE customer_id = $1 AND anonymised_at IS NULL",
    )
    .bind(customer)
    .fetch_all(&mut **tx)
    .await?)
}

impl Extent {
    pub(super) fn offboarded(&self) -> bool {
        self.offboarded_at.is_some()
    }

    pub(super) fn not_closed(&self) -> &[i64] {
        &self.not_closed
    }

    /// What keeps it from being anonymised as it is now, in the order it is said.
    pub(super) fn missing(&self) -> Vec<Missing<'_>> {
        let own = self.is_help_desk.then_some(Missing::IsTheHelpDesk);
        let active = (!self.offboarded()).then_some(Missing::Active);
        let nested = self.nested_in_others.first();
        own.into_iter()
            .chain(active)
            .chain(Missing::not_closed(&self.not_closed))
            .chain(nested.map(|reference| Missing::Nested(reference)))
            .collect()
    }

    /// Fails with why the customer is not anonymised as it is now, if it is not.
    pub fn require_ready(&self) -> Result<()> {
        refuse_the_first(&self.missing())
    }

    /// How much goes with it that is of somebody: whoever was at it then, and not only when it was anonymised before.
    pub(super) fn with_it(&self) -> String {
        let concerns = &self.concerns;
        format!(
            "{} and {}",
            counted(concerns.requesters, "requester", "requesters"),
            concerns.of_requesters.own_tickets()
        )
    }

    /// What stays and may say which customer it was, a line each; `change` is what to do with a name of the help desk's.
    pub(super) fn stays(&self, change: &str) -> Vec<String> {
        let mut stays = Vec::new();
        let moved = &self.concerns.moved_to_others;
        if !moved.is_empty() {
            let many = moved.len() as i64;
            let tickets = counted(
                many,
                "ticket moved to another customer",
                "tickets moved to other customers",
            );
            stays.push(format!("all of {tickets}: {}", by_number(moved)));
        }
        // Names can come from anywhere a name is typed.
        if let Some(sla) = &self.sla {
            stays.push(format!(
                "the name of its SLA, {change} if it does: {}",
                shown(sla)
            ));
        }
        if !self.services.is_empty() {
            let services: Vec<String> = self.services.iter().map(|name| shown(name)).collect();
            stays.push(format!(
                "the names of the services it uses, {change} if they do: {}",
                services.join(", ")
            ));
        }
        stays
    }
}

/// As the command line shows it before it is done.
impl std::fmt::Display for Extent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let concerns = &self.concerns;
        let of = &concerns.of_requesters;
        writeln!(f, "{}", self.name)?;
        writeln!(f, "What goes for good:")?;
        writeln!(
            f,
            "- its name, details and notes, {} and {}",
            counted(concerns.domains, "mail domain", "mail domains"),
            counted(
                concerns.external_references,
                "external reference",
                "external references"
            )
        )?;
        write!(
            f,
            "- who {} are",
            counted(
                concerns.requesters,
                "requester of its own",
                "requesters of its own"
            )
        )?;
        if concerns.not_departed > 0 {
            write!(f, ", with {} not marked as departed", concerns.not_departed)?;
        }
        write!(
            f,
            "\n- the name and the address of {}, and the name, the serial number, the identifiers and the sources of {}",
            counted(concerns.sites, "site", "sites"),
            counted(concerns.assets, "asset", "assets")
        )?;
        write!(
            f,
            "\n- the title, the messages and the notes of {}",
            counted(of.tickets, "ticket of its own", "tickets of its own")
        )?;
        of.and_elsewhere(f)?;
        let stays = self.stays("to change first");
        if !stays.is_empty() {
            write!(f, "\nWhat stays, and may say which customer it was:")?;
        }
        for line in stays {
            write!(f, "\n- {line}")?;
        }
        Ok(())
    }
}

/// In short, for whoever confirmed something else.
impl std::fmt::Display for CustomerConcerns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}, {}, {}, {}",
            counted(self.requesters, "requester", "requesters"),
            counted(self.sites, "site", "sites"),
            counted(self.assets, "asset", "assets"),
            self.of_requesters
        )
    }
}

/// What came of asking for a customer to be anonymised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Begun {
    /// From now on it is under way.
    Now,
    /// It was under way already: nothing changed.
    UnderWay,
    /// It is anonymised already: nothing changed.
    Already,
}

/// Begins to anonymise the customer, as whoever `confirmed` it asks: refused, with nothing changed, when the name typed
/// is not the customer's ([`Extent::name`]), and when it concerns something else than `seen`, if they confirm what they saw:
/// then the error says what it is now. The entry of the record has the customer's identifier only.
///
/// From then on nothing can be added to it and it does not come back. What leads to it from outside goes here: its
/// mail domains, its requesters' addresses, its external references, the add-ons' names and conflicts that have them,
/// what add-ons proposed about it elsewhere, and its messages on no ticket, which nobody would find once these are
/// gone. An e-mail that comes later is from somebody unknown, and nothing of it goes.
pub async fn begin(
    db: &PgPool,
    recording: Recording<'_>,
    id: Uuid,
    confirmed: Confirmed<'_>,
    seen: Option<&CustomerConcerns>,
) -> Result<Begun> {
    let mut tx = db.begin().await?;
    let kept: (String, Option<OffsetDateTime>) =
        sqlx::query_as("SELECT name, anonymising_since FROM customers WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(Error::NotFound("customer"))?;
    // A wrong name is refused before anything is waited for, and compared again once all of it is held.
    if kept.1.is_none() {
        confirmed.require(&to_type(&kept.0, id), "customer")?;
    }
    // In the order of `advisory_locks`.
    let itself = of_itself(&mut tx, id).await?;
    super::lock_in_the_inbox(&mut tx, &itself, &[]).await?;
    let (since, anonymised): (Option<OffsetDateTime>, bool) = sqlx::query_as(
        "SELECT anonymising_since, anonymised_at IS NOT NULL FROM customers WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if since.is_some() {
        return Ok(if anonymised {
            Begun::Already
        } else {
            Begun::UnderWay
        });
    }
    if domains_of(&mut tx, id).await? != itself.domains {
        return rule("the customer's mail domains have just changed; reload and try again");
    }
    for query in [
        "SELECT 1 FROM external_references WHERE customer_id = $1 ORDER BY id FOR UPDATE",
        "SELECT 1 FROM customer_domains WHERE customer_id = $1 ORDER BY domain FOR UPDATE",
        "SELECT 1 FROM requester_addresses
         WHERE requester_id IN (SELECT id FROM requesters WHERE customer_id = $1) ORDER BY address FOR UPDATE",
        "SELECT 1 FROM requesters WHERE customer_id = $1 ORDER BY id FOR UPDATE",
        "SELECT 1 FROM assets WHERE customer_id = $1 AND holder_id IS NOT NULL ORDER BY id FOR UPDATE",
    ] {
        sqlx::query(query).bind(id).execute(&mut *tx).await?;
    }
    crate::agents::require_still(
        &mut tx,
        recording.by,
        Permission::ManagePersonalData,
        ANONYMISE,
    )
    .await?;
    // Before what it concerns is read: what comes after that is not among it, and is from somebody unknown.
    let last = super::last_messages(&mut tx, id).await?;
    let all = all_of(&mut tx, id).await?;
    let now = extent_in(&mut tx, id, &all).await?;
    now.require_ready()?;
    confirmed.require(&now.name, "customer")?;
    if seen.is_some_and(|seen| now.concerns != *seen) {
        return Err(Error::AnonymisingChanged(now.concerns.to_string()));
    }
    let at = recording.clock.now();
    let held = Held {
        theirs: Theirs {
            addresses: Vec::new(),
            requesters: Vec::new(),
            ..all
        },
        own: Vec::new(),
        of_others: Vec::new(),
    };
    super::empty(&mut tx, at, held).await?;
    // The names go with what says which they are.
    crate::name_lists::forget_those_of(&mut tx, id).await?;
    forget_conflicts(&mut tx, id).await?;
    let proposals = proposals_about(&mut tx, id).await?;
    super::empty_proposals(&mut tx, at, &proposals).await?;
    sqlx::query(
        "UPDATE customers SET anonymising_since = $2, anonymising_words = ARRAY(
             SELECT name FROM external_references WHERE customer_id = $1
             UNION SELECT domain FROM customer_domains WHERE customer_id = $1)
         WHERE id = $1",
    )
    .bind(id)
    .bind(at)
    .execute(&mut *tx)
    .await?;
    super::keep_attributed(&mut tx, id, &itself.domains).await?;
    for query in [
        "DELETE FROM external_references WHERE customer_id = $1",
        "DELETE FROM customer_domains WHERE customer_id = $1",
        "DELETE FROM key_requesters WHERE customer_id = $1",
        "UPDATE assets SET holder_id = NULL WHERE customer_id = $1 AND holder_id IS NOT NULL",
        "UPDATE requesters SET departed_at = now() WHERE customer_id = $1 AND departed_at IS NULL",
    ] {
        sqlx::query(query).bind(id).execute(&mut *tx).await?;
    }
    super::end_addresses(&mut tx, id, last).await?;
    forget_sign_ins_at(&mut tx, &itself.domains).await?;
    let what = What::CustomerAnonymisingBegan {
        repeated: confirmed.repeats(),
    };
    security_record::record_and_commit(tx, recording, what, &Concerned::Customer(id)).await?;
    Ok(Begun::Now)
}

/// The proposals made anywhere that name the customer, one of its tickets or one of its assets, and give a reason for it
/// or are open. None is made once it is offboarded and its tickets are closed.
async fn proposals_about(tx: &mut Transaction<'_, Postgres>, customer: Uuid) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM proposals
         WHERE (rationale <> '{}' OR state = 'open')
           AND (content ->> 'customer_id' = $1::text
                OR content ->> 'ticket_number'
                       IN (SELECT number::text FROM tickets WHERE customer_id = $1)
                OR content -> 'asset_ids' ?| ARRAY(SELECT id::text FROM assets WHERE customer_id = $1))
         ORDER BY id",
    )
    .bind(customer)
    .fetch_all(&mut **tx)
    .await?)
}

/// Removes the sign-in links to addresses of `domains`, those counted for each domain and the failed sign-ins: whoever
/// asked for one may have been no requester yet. What was counted for the hash of an address of nobody, typed to have
/// a link to choose an agent's password, does not tell its domain: it goes when its time has passed, as every count.
async fn forget_sign_ins_at(tx: &mut Transaction<'_, Postgres>, domains: &[String]) -> Result<()> {
    for query in [
        "DELETE FROM portal_sign_in_links
         WHERE requester_id IS NULL AND substring(address FROM '@([^@]+)$') = ANY($1)",
        "DELETE FROM portal_links_by_domain WHERE domain = ANY($1)",
        "DELETE FROM sign_in_failures
         WHERE counted_as = 'link_request' AND substring(account FROM '@([^@]+)$') = ANY($1)",
    ] {
        sqlx::query(query).bind(domains).execute(&mut **tx).await?;
    }
    Ok(())
}

/// Removes the conflicts that add-ons reported and that name the customer, one of its external references or one of
/// its assets. Where a name is a common word others go too: the add-on reports again those there still are. Once its
/// anonymising began `anonymising_words` has what of these is gone already.
async fn forget_conflicts(tx: &mut Transaction<'_, Postgres>, customer: Uuid) -> Result<()> {
    let words: Vec<String> = sqlx::query_scalar(
        "SELECT word FROM (
             SELECT unnest(ARRAY[name, legal_name]) FROM customers WHERE id = $1
             UNION SELECT unnest(anonymising_words) FROM customers WHERE id = $1
             UNION SELECT name FROM external_references WHERE customer_id = $1
             UNION SELECT domain FROM customer_domains WHERE customer_id = $1
             UNION SELECT unnest(ARRAY[name, serial_number, hardware_uuid::text, source_ref])
                   FROM assets WHERE customer_id = $1
             UNION SELECT l.reference FROM asset_linked_addons l JOIN assets a ON a.id = l.asset_id
                   WHERE a.customer_id = $1
             UNION SELECT unnest(ARRAY[name, serial_number, hardware_uuid::text, reference])
                   FROM asset_link_proposals WHERE customer_id = $1) of_it (word)
         WHERE word IS NOT NULL",
    )
    .bind(customer)
    .fetch_all(&mut **tx)
    .await?;
    crate::conflicts::forget_those_with(tx, &words).await
}

/// Goes on with the customers being anonymised, again and again, `every` so often.
pub async fn go_on_every(db: PgPool, clock: Clock, every: Duration) {
    let mut under_way = UnderWay::default();
    loop {
        go_on(&db, &clock, &mut under_way).await;
        tokio::time::sleep(every).await;
    }
}

/// What a core remembers, from one round to the next, of each customer being anonymised.
pub type UnderWay = HashMap<Uuid, Rounds>;

/// Goes on with every customer being anonymised, the first that began first, until nothing of it is left or something
/// of it has to wait for the next round. A failure is only logged.
pub async fn go_on(db: &PgPool, clock: &Clock, under_way: &mut UnderWay) {
    let customers: Result<Vec<Uuid>> = being_anonymised(db).await;
    match customers {
        Ok(customers) => {
            under_way.retain(|id, _| customers.contains(id));
            for id in customers {
                finish_or_tell(db, clock, id, under_way.entry(id).or_default()).await;
            }
        }
        Err(error) => {
            tracing::warn!(%error, "looking for the customers being anonymised failed: trying again later");
        }
    }
}

async fn being_anonymised(db: &PgPool) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM customers WHERE anonymising_since IS NOT NULL AND anonymised_at IS NULL
         ORDER BY anonymising_since, id",
    )
    .fetch_all(db)
    .await?)
}

/// Goes on with the customer `id`: whether it is anonymised now.
pub async fn finish_or_tell(db: &PgPool, clock: &Clock, id: Uuid, rounds: &mut Rounds) -> bool {
    anonymise_all(db, clock, rounds, Whose::Customer(id)).await;
    match finish(db, clock, id).await {
        Ok(done) => done,
        Err(error) => {
            let customer = tracing::field::display(id);
            let error = told(&error);
            tracing::warn!(
                customer,
                error,
                "anonymising a customer failed: trying again later"
            );
            false
        }
    }
}

/// Takes from the customer, once nothing is left of its tickets and its requesters, what it and its sites and assets
/// are called, with all that tells which they were: whether it is anonymised now. The database holds that nothing is
/// left. The entry of the record is the core's, whoever began it.
async fn finish(db: &PgPool, clock: &Clock, id: Uuid) -> Result<bool> {
    let mut tx = db.begin().await?;
    // So that two do not take the same number.
    take_the_turn(&mut tx, ANONYMISING_BY_TIME).await?;
    let (under_way, anonymised): (bool, bool) = sqlx::query_as(
        "SELECT anonymising_since IS NOT NULL, anonymised_at IS NOT NULL FROM customers
         WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(Error::NotFound("customer"))?;
    if anonymised || !under_way {
        return Ok(anonymised);
    }
    let left: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM tickets WHERE customer_id = $1 AND anonymised_at IS NULL)
             OR EXISTS (SELECT 1 FROM requesters WHERE customer_id = $1 AND anonymised_at IS NULL)",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if left {
        return Ok(false);
    }
    // What an add-on reported since it began.
    forget_conflicts(&mut tx, id).await?;
    for query in [
        "DELETE FROM asset_linked_addons WHERE asset_id IN (SELECT id FROM assets WHERE customer_id = $1)",
        "DELETE FROM asset_link_proposals WHERE customer_id = $1",
        // No two active sites of a customer have the same name, not even while they get theirs.
        "UPDATE sites SET name = id::text WHERE customer_id = $1",
    ] {
        sqlx::query(query).bind(id).execute(&mut *tx).await?;
    }
    sqlx::query(
        "UPDATE assets SET name = $2 || numbered.number, serial_number = NULL, hardware_uuid = NULL,
                source_addon = NULL, source_ref = NULL, linked_into = NULL, linked_by = NULL, holder_id = NULL
         FROM (SELECT id, row_number() OVER (ORDER BY created_at, id) AS number
               FROM assets WHERE customer_id = $1) numbered
         WHERE assets.id = numbered.id",
    )
    .bind(id)
    .bind(Numbered::Asset.prefix())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE sites SET name = $3 || numbered.number, address = $2
         FROM (SELECT id, row_number() OVER (ORDER BY created_at, id) AS number
               FROM sites WHERE customer_id = $1) numbered
         WHERE sites.id = numbered.id",
    )
    .bind(id)
    .bind(ADDRESS)
    .bind(Numbered::Site.prefix())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE customers SET name = $3 || next.number, legal_name = NULL, tax_id = NULL,
                tax_country = NULL, address = NULL, phone = NULL, website = NULL, notes = '',
                anonymising_words = NULL, anonymised_at = $2, anonymised_number = next.number
         FROM (SELECT coalesce(max(anonymised_number), 0) + 1 AS number FROM customers) next
         WHERE id = $1",
    )
    .bind(id)
    .bind(clock.now())
    .bind(Numbered::Customer.prefix())
    .execute(&mut *tx)
    .await?;
    let what = What::CustomerAnonymised;
    let recording = Recording::core(clock);
    security_record::record_and_commit(tx, recording, what, &Concerned::Customer(id)).await?;
    Ok(true)
}

/// What is called by a number once its customer is anonymised. The database has the same words (migration 0112).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Numbered {
    Customer,
    Site,
    Asset,
}

impl Numbered {
    /// What its number comes after, in English.
    const fn prefix(self) -> &'static str {
        match self {
            Numbered::Customer => "Anonymised customer ",
            Numbered::Site => "Anonymised site ",
            Numbered::Asset => "Anonymised asset ",
        }
    }

    /// What `name` is the name of, with its number, when it reads as one of these.
    pub(crate) fn of(name: &str) -> Option<(Numbered, &str)> {
        [Numbered::Customer, Numbered::Site, Numbered::Asset]
            .into_iter()
            .find_map(|what| Some((what, name.strip_prefix(what.prefix())?)))
            .filter(|(_, number)| !number.is_empty() && number.chars().all(|c| c.is_ascii_digit()))
    }
}

/// Whether `name` reads as that of an anonymised customer, which no other customer is given.
pub(crate) fn is_of_an_anonymised(name: &str) -> bool {
    matches!(Numbered::of(name), Some((Numbered::Customer, _)))
}

/// Refuses what would add to, or change, a customer from when its anonymising began, or to what is of it.
pub(crate) fn nothing_changes<T>() -> Result<T> {
    rule("the customer is anonymised, or is being anonymised: nothing of it can be changed")
}

/// Holds the customer so that its anonymising does not begin meanwhile, before a change to something of it, and refuses
/// the change when it has begun.
pub(crate) async fn hold_unless_anonymising(
    tx: &mut Transaction<'_, Postgres>,
    customer: Uuid,
) -> Result<()> {
    let since: Option<Option<OffsetDateTime>> =
        sqlx::query_scalar("SELECT anonymising_since FROM customers WHERE id = $1 FOR KEY SHARE")
            .bind(customer)
            .fetch_optional(&mut **tx)
            .await?;
    match since.flatten() {
        None => Ok(()),
        Some(_) => nothing_changes(),
    }
}

/// As [`hold_unless_anonymising`], for the customer of `asset`, which never changes: before the asset is held.
pub(crate) async fn hold_unless_anonymising_its_customer(
    tx: &mut Transaction<'_, Postgres>,
    asset: Uuid,
) -> Result<()> {
    let customer: Option<Uuid> = sqlx::query_scalar("SELECT customer_id FROM assets WHERE id = $1")
        .bind(asset)
        .fetch_optional(&mut **tx)
        .await?;
    match customer {
        None => Ok(()),
        Some(customer) => hold_unless_anonymising(tx, customer).await,
    }
}

/// The customer that `named` tells by its identifier or by its name, ignoring case: refused when several have it.
pub async fn named(db: &PgPool, named: &str) -> Result<Uuid> {
    if let Ok(id) = named.trim().parse() {
        return Ok(id);
    }
    let found: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM customers WHERE lower(name) = lower($1) ORDER BY id")
            .bind(named.trim())
            .fetch_all(db)
            .await?;
    match found[..] {
        [] => Err(Error::NotFound("customer")),
        [id] => Ok(id),
        _ => rule("several customers have this name: give the identifier of one of them"),
    }
}
