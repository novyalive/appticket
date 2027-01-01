//! Anonymising an offboarded customer (docs/domain-rules.md, "Anonymising"; ADR 0022): whoever confirms it begins it
//! in one transaction, from which nothing can be added to the customer and nothing leads to it from outside; its
//! tickets and requesters then go a batch at a time, as those past their retention time do ([`super::retention`]),
//! and last, in one transaction, what it is called with its sites and assets. Only then it counts as anonymised. What
//! is done stays so: [`go_on`] goes on from there, in any core and after a restart.

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::retention::{Rounds, Whose, anonymise_all};
use super::{
    ADDRESS, Concerns, Held, Theirs, concerns_of, counted, require_closed, require_name, to_type,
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
    /// Of its tickets and its requesters, as of one requester. The messages on no ticket from its domains, which the
    /// inbox attributes to it, are theirs.
    #[serde(flatten)]
    #[sqlx(skip)]
    of_requesters: Concerns,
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
    Ok(Theirs {
        customer: Some(customer),
        domains: domains_of(tx, customer).await?,
        ..Theirs::of(tx, &requesters).await?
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
    let mut extent: Extent = sqlx::query_as(
        "SELECT c.name, c.is_help_desk, c.offboarded_at, c.anonymising_since, c.anonymised_at,
                ARRAY(SELECT t.number FROM tickets t
                      WHERE t.customer_id = c.id AND t.state <> 'closed' ORDER BY t.number) AS not_closed
         FROM customers c WHERE c.id = $1",
    )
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
                (SELECT count(*) FROM external_references WHERE customer_id = $1) AS external_references",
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
    /// Fails with why the customer is not anonymised as it is now, if it is not.
    pub fn require_ready(&self) -> Result<()> {
        if self.is_help_desk {
            return rule("the help desk's own organization cannot be anonymised");
        }
        if self.offboarded_at.is_none() {
            return rule("the customer is active: offboard it first");
        }
        require_closed(&self.not_closed)?;
        let Some(first) = self.nested_in_others.first() else {
            return Ok(());
        };
        rule(format!(
            "an add-on lists the external reference {first:?} of this customer nested in a name of an active customer: \
             once this one is anonymised, it would import what is in it for that one; take it out of there in the \
             add-on's system first, and wait until the add-on has sent its names again"
        ))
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
        of.and_elsewhere(f)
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

/// Begins to anonymise the customer, as whoever typed `name` asks: refused, with nothing changed, when it is not the
/// customer's ([`Extent::name`]), and when it concerns something else than `seen`, if they confirm what they saw:
/// then the error says what it is now. The entry of the record has the customer's identifier only.
///
/// From then on nothing can be added to it and it does not come back. What leads to it from outside goes here: its
/// mail domains, its external references, the add-ons' names and conflicts that have them, and the messages of the
/// inbox from its domains, which nobody would find once these are gone.
pub async fn begin(
    db: &PgPool,
    recording: Recording<'_>,
    id: Uuid,
    name: &str,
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
        require_name(name, &to_type(&kept.0, id), "customer")?;
    }
    // In the order of `advisory_locks`.
    let at_its_domains = Theirs {
        customer: Some(id),
        domains: domains_of(&mut tx, id).await?,
        ..Theirs::default()
    };
    super::lock_in_the_inbox(&mut tx, &at_its_domains, &[]).await?;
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
    if domains_of(&mut tx, id).await? != at_its_domains.domains {
        return rule("the customer's mail domains have just changed; reload and try again");
    }
    for query in [
        "SELECT 1 FROM external_references WHERE customer_id = $1 ORDER BY id FOR UPDATE",
        "SELECT 1 FROM customer_domains WHERE customer_id = $1 ORDER BY domain FOR UPDATE",
        "SELECT 1 FROM requesters WHERE customer_id = $1 AND departed_at IS NULL ORDER BY id FOR UPDATE",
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
    let all = all_of(&mut tx, id).await?;
    let now = extent_in(&mut tx, id, &all).await?;
    now.require_ready()?;
    require_name(name, &now.name, "customer")?;
    if seen.is_some_and(|seen| now.concerns != *seen) {
        return Err(Error::AnonymisingChanged(now.concerns.to_string()));
    }
    let at = recording.clock.now();
    let held = Held {
        theirs: at_its_domains,
        own: Vec::new(),
        of_others: Vec::new(),
    };
    let domains = held.theirs.domains.clone();
    super::empty(&mut tx, at, held).await?;
    // The names go with what says which they are.
    crate::name_lists::forget_those_of(&mut tx, id).await?;
    forget_conflicts(&mut tx, id).await?;
    for query in [
        "DELETE FROM external_references WHERE customer_id = $1",
        "DELETE FROM customer_domains WHERE customer_id = $1",
        "DELETE FROM key_requesters WHERE customer_id = $1",
        "UPDATE assets SET holder_id = NULL WHERE customer_id = $1 AND holder_id IS NOT NULL",
        "UPDATE requesters SET departed_at = now() WHERE customer_id = $1 AND departed_at IS NULL",
    ] {
        sqlx::query(query).bind(id).execute(&mut *tx).await?;
    }
    forget_sign_ins_at(&mut tx, &domains).await?;
    sqlx::query("UPDATE customers SET anonymising_since = $2 WHERE id = $1")
        .bind(id)
        .bind(at)
        .execute(&mut *tx)
        .await?;
    let what = What::CustomerAnonymisingBegan;
    security_record::record_and_commit(tx, recording, what, &Concerned::Customer(id)).await?;
    Ok(Begun::Now)
}

/// Removes the sign-in links to addresses of `domains`, those counted for each domain and the failed sign-ins: whoever
/// asked for one may have been no requester yet.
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
/// its assets. Where a name is a common word others go too: the add-on reports again those there still are.
async fn forget_conflicts(tx: &mut Transaction<'_, Postgres>, customer: Uuid) -> Result<()> {
    let words: Vec<String> = sqlx::query_scalar(
        "SELECT word FROM (
             SELECT unnest(ARRAY[name, legal_name]) FROM customers WHERE id = $1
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
            tracing::warn!(customer, %error, "anonymising a customer failed: trying again later");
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
        "UPDATE assets SET name = 'Anonymised asset ' || numbered.number, serial_number = NULL,
                hardware_uuid = NULL, source_addon = NULL, source_ref = NULL, linked_into = NULL,
                linked_by = NULL, holder_id = NULL
         FROM (SELECT id, row_number() OVER (ORDER BY created_at, id) AS number
               FROM assets WHERE customer_id = $1) numbered
         WHERE assets.id = numbered.id",
        // No two active sites of a customer have the same name, not even while they get theirs.
        "UPDATE sites SET name = id::text WHERE customer_id = $1",
    ] {
        sqlx::query(query).bind(id).execute(&mut *tx).await?;
    }
    sqlx::query(
        "UPDATE sites SET name = 'Anonymised site ' || numbered.number, address = $2
         FROM (SELECT id, row_number() OVER (ORDER BY created_at, id) AS number
               FROM sites WHERE customer_id = $1) numbered
         WHERE sites.id = numbered.id",
    )
    .bind(id)
    .bind(ADDRESS)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE customers SET name = 'Anonymised customer ' || next.number, legal_name = NULL, tax_id = NULL,
                tax_country = NULL, address = NULL, phone = NULL, website = NULL, notes = '',
                anonymised_at = $2, anonymised_number = next.number
         FROM (SELECT coalesce(max(anonymised_number), 0) + 1 AS number FROM customers) next
         WHERE id = $1",
    )
    .bind(id)
    .bind(clock.now())
    .execute(&mut *tx)
    .await?;
    let what = What::CustomerAnonymised;
    let recording = Recording::core(clock);
    security_record::record_and_commit(tx, recording, what, &Concerned::Customer(id)).await?;
    Ok(true)
}

/// Whether `name` reads as that of an anonymised customer, which no other customer is given.
pub(crate) fn is_of_an_anonymised(name: &str) -> bool {
    name.strip_prefix("Anonymised customer ")
        .is_some_and(|number| !number.is_empty() && number.chars().all(|c| c.is_ascii_digit()))
}

/// Refuses what would add to, or change, a customer from when its anonymising began, or to what is of it.
pub(crate) fn nothing_changes<T>() -> Result<T> {
    rule("the customer is anonymised, or is being anonymised: nothing of it can be changed")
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
