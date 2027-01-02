//! Anonymising requesters and tickets (docs/domain-rules.md, "Anonymising"; ADR 0022): for good, what tells
//! who a person was and every text of their tickets goes from everywhere the core keeps it, and the rows stay
//! for what the statistics count. [`empty`] is the one way to do it, for a ticket as for many requesters; a
//! customer goes with all of its own, a few at a time ([`customers`]).

use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::actor::Actor;
use crate::error::{Error, Result, rule};
use crate::roles::Permission;
use crate::security_record::{self, Concerned, Recording, What};
use crate::triage::attributed_customer;

pub mod by_time;
pub mod customers;
pub mod repeated;
pub mod retention;
pub mod upgrade_step;

/// What an anonymised requester is called, for whoever reads no `anonymised_at`. The database refuses any
/// other, as it does for the texts of [`empty`] (migration 0108).
pub const REQUESTER: &str = "Anonymised requester";
/// What stands for an address that is gone.
pub const ADDRESS: &str = "(anonymised)";

/// Completes "only an agent with access to all customers can …": what goes, and what stays and has to be looked
/// at, is on other customers' tickets too.
pub(crate) const ANONYMISE: &str = "anonymise requesters";

/// Refuses what would be added to an anonymised ticket.
pub(crate) fn nothing_is_added<T>() -> Result<T> {
    rule("the ticket is anonymised: nothing can be added to it")
}

/// Refuses what would change an anonymised requester.
pub(crate) fn nothing_is_changed<T>() -> Result<T> {
    rule("the requester is anonymised: nothing of theirs can be changed")
}

/// The SQL condition that the message `m` is as it was written, with whom it was sent to: one that has lost
/// either, and has not been sent yet, never is. Expands to a literal, to put into `concat!`.
macro_rules! nothing_anonymised {
    ($m:literal) => {
        concat!(
            "(",
            $m,
            ".anonymised_at IS NULL AND ",
            $m,
            ".to_anonymised_at IS NULL)"
        )
    };
}
pub(crate) use nothing_anonymised;

/// The SQL expression for the address the message `m` is from, or was sent to. Expands to a literal, to put into
/// `concat!`.
macro_rules! their_address {
    () => {
        "CASE m.direction WHEN 'inbound' THEN m.from_address ELSE m.to_address END"
    };
}
pub(crate) use their_address;

/// The SQL condition that the message `m` is from, or was sent to, one of the requesters of [`Theirs`], bound
/// as `$1` and `$2`: whose an address was at an instant, `had_address` tells. Expands to a literal, to put into
/// `concat!`.
macro_rules! from_or_to_them {
    () => {
        concat!(
            "(",
            their_address!(),
            " = ANY($1) AND had_address(",
            their_address!(),
            ", m.created_at) = ANY($2))"
        )
    };
}

/// The SQL condition that the message `m` is from, or was sent to, one of the mail domains `$domains`. Expands to a
/// literal, to put into `concat!`.
macro_rules! at_the_domains {
    ($domains:literal) => {
        concat!(
            "substring(",
            their_address!(),
            " FROM '@([^@]+)$') = ANY(",
            $domains,
            ")"
        )
    };
}

/// The SQL condition that nobody the message `m` is from, or was sent to, was ever a requester of another customer than
/// `$customer`. Expands to a literal, to put into `concat!`.
macro_rules! of_no_other_customer {
    ($customer:literal) => {
        concat!(
            "NOT EXISTS (SELECT 1 FROM requester_address_periods had
                         JOIN requesters who ON who.id = had.requester_id
                         WHERE had.address = ",
            their_address!(),
            " AND who.customer_id <> ",
            $customer,
            ")"
        )
    };
}

/// The SQL condition that the message `m` is from, or was sent to, one of the mail domains `$domains`, by nobody
/// who was ever a requester of another customer than `$customer`. Expands to a literal, to put into `concat!`.
macro_rules! at_their_domains {
    ($customer:literal, $domains:literal) => {
        concat!(
            "(",
            at_the_domains!($domains),
            " AND ",
            of_no_other_customer!($customer),
            ")"
        )
    };
}

/// The SQL condition that the message `m` opened its ticket `t`, rather than being attached to it, also when it
/// is older than what opened it. Expands to a literal, to put into `concat!`.
macro_rules! opened_the_ticket {
    () => {
        "(m.direction = 'inbound'
          AND (m.sorted_as = 'opened' OR (m.sorted_as IS NULL AND m.created_at = t.created_at)))"
    };
}

/// What anonymising a requester concerns, to be read before it is done.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
#[schema(as = AnonymisingPreview)]
pub struct Extent {
    /// The name to type to confirm it, on one line and without the characters that do not show: theirs or,
    /// without one, their first address and, with neither, their identifier.
    pub name: String,
    #[serde(skip)]
    customer: String,
    /// When they departed from their customer; null while they have not, and it is refused.
    #[serde(with = "time::serde::rfc3339::option")]
    departed_at: Option<OffsetDateTime>,
    /// Since when they are anonymised already, and nothing is left to do.
    #[serde(with = "time::serde::rfc3339::option")]
    pub anonymised_at: Option<OffsetDateTime>,
    /// Their tickets that are not closed, for which it is refused, by number.
    not_closed: Vec<i64>,
    #[sqlx(skip)]
    pub concerns: Concerns,
}

/// What goes for good when someone is anonymised, and what stays and may say who they are. Tickets are given by
/// number, in order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
#[schema(as = AnonymisingConcerns)]
pub struct Concerns {
    /// How many tickets of theirs lose their title and every text.
    #[sqlx(skip)]
    tickets: i64,
    /// How many messages are emptied: those on their tickets, whoever wrote them, and those they wrote
    /// elsewhere, on tickets of others or on none.
    #[sqlx(skip)]
    messages: i64,
    /// How many internal notes are emptied, all on their tickets.
    #[sqlx(skip)]
    notes: i64,
    /// The tickets of others that have messages of theirs: what others wrote there stays.
    on_tickets_of_others: Vec<i64>,
    /// Their messages that wait in the inbox, and are discarded.
    waiting_in_the_inbox: i64,
    /// The e-mails to them, or on their tickets, that have not left yet and never will.
    not_sent: i64,
    /// The tickets of others whose title stays and may be of theirs: opened from an address of theirs, also
    /// when it is not known whose it was, or following a ticket of theirs, whose title it may have.
    titles_that_stay: Vec<i64>,
    /// The tickets of others with messages that stay, from or to an address of theirs, of when it is not known
    /// whose it was.
    unclear_on: Vec<i64>,
    /// How many of these messages are on no ticket.
    unclear_elsewhere: i64,
}

/// The SQL expression for the name of the requester `r` that whoever anonymises them types, as it is kept:
/// without one, their first address and, with neither, their identifier. Expands to a literal, to put into `concat!`.
macro_rules! name_to_type {
    () => {
        "coalesce(r.name, requester_first_address(r.id), r.id::text)"
    };
}

/// `text` as the command line shows it: on one line, and without the characters that a terminal obeys or that
/// do not show. A name can come from an e-mail, and whoever reads it is to type it.
fn shown(text: &str) -> String {
    let hidden = |c: &char| matches!(c, '\u{61C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}');
    let seen = text.chars().filter(|c| !hidden(c));
    let seen: String = seen.map(|c| if c.is_control() { ' ' } else { c }).collect();
    seen.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The name to type for the requester or the customer `id`, kept as `name`: the identifier when nothing of it shows.
fn to_type(name: &str, id: Uuid) -> String {
    let name = shown(name);
    if name.is_empty() {
        id.to_string()
    } else {
        name
    }
}

/// What anonymising the requester concerns now.
pub async fn extent(db: &PgPool, requester: Uuid) -> Result<Extent> {
    extent_in(&mut db.begin().await?, requester).await
}

async fn extent_in(tx: &mut Transaction<'_, Postgres>, requester: Uuid) -> Result<Extent> {
    let mut extent: Extent = sqlx::query_as(concat!(
        "SELECT ",
        name_to_type!(),
        " AS name, c.name AS customer, r.departed_at, r.anonymised_at,
                ARRAY(SELECT t.number FROM tickets t
                      WHERE t.requester_id = r.id AND t.state <> 'closed' ORDER BY t.number) AS not_closed
         FROM requesters r JOIN customers c ON c.id = r.customer_id WHERE r.id = $1"
    ))
    .bind(requester)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound("requester"))?;
    extent.name = to_type(&extent.name, requester);
    extent.customer = shown(&extent.customer);
    if extent.anonymised_at.is_some() {
        return Ok(extent);
    }
    let theirs = Theirs::of(tx, &[requester]).await?;
    let own = tickets_of(tx, &[requester], &[]).await?;
    extent.concerns = concerns_of(tx, &theirs, &own).await?;
    Ok(extent)
}

/// What goes of `theirs` with their tickets `own`, and what stays and may say who they are.
async fn concerns_of(
    tx: &mut Transaction<'_, Postgres>,
    theirs: &Theirs,
    own: &[Uuid],
) -> Result<Concerns> {
    let emptied = messages_to_empty(tx, theirs, own).await?;
    let notes: i64 = sqlx::query_scalar("SELECT count(*) FROM notes WHERE ticket_id = ANY($1)")
        .bind(own)
        .fetch_one(&mut **tx)
        .await?;
    // Such a ticket may have been opened with the title of the one it follows.
    let follow_theirs: Vec<i64> = sqlx::query_scalar(
        "SELECT t.number FROM tickets t JOIN tickets f ON f.id = t.follows_id
         WHERE (f.requester_id = ANY($1) OR f.customer_id = $2) AND t.anonymised_at IS NULL
           AND (t.requester_id = ANY($1) OR t.customer_id = $2) IS NOT TRUE",
    )
    .bind(&theirs.requesters)
    .bind(theirs.customer)
    .fetch_all(&mut **tx)
    .await?;
    let mut concerns: Concerns = sqlx::query_as(concat!(
        "SELECT coalesce(array_agg(DISTINCT number ORDER BY number) FILTER (
                    WHERE theirs AND inbound AND on_one_of_others), '{}') AS on_tickets_of_others,
                count(*) FILTER (WHERE theirs AND inbound AND ticket_id IS NULL
                                       AND discarded_at IS NULL) AS waiting_in_the_inbox,
                count(*) FILTER (WHERE NOT inbound AND (theirs OR on_their_own) AND sent_at IS NULL
                                       AND sent_with IS NULL) AS not_sent,
                ARRAY(SELECT DISTINCT title FROM unnest(
                          $3 || coalesce(array_agg(number) FILTER (
                                    WHERE (theirs OR unclear) AND on_one_of_others AND opened), '{}'))
                          AS titles (title)
                      ORDER BY title) AS titles_that_stay,
                coalesce(array_agg(DISTINCT number ORDER BY number) FILTER (
                    WHERE unclear AND NOT theirs AND on_one_of_others), '{}') AS unclear_on,
                count(*) FILTER (WHERE unclear AND NOT theirs AND ticket_id IS NULL) AS unclear_elsewhere
         FROM (SELECT m.ticket_id, m.discarded_at, m.sent_at, m.sent_with, m.direction = 'inbound' AS inbound,
                      t.number, own.ticket AND m.announcement_id IS NULL AS on_their_own,
                      t.id IS NOT NULL AND NOT own.ticket AS on_one_of_others,
                      coalesce(",
        opened_the_ticket!(),
        ", false) AS opened,
                      coalesce(",
        from_or_to_them!(),
        ", false) OR m.id = ANY($6) AS theirs,
                      m.id <> ALL($6) AND m.announcement_id IS NULL
                      AND ((",
        their_address!(),
        " = ANY($1) AND had_address(",
        their_address!(),
        ", m.created_at) IS NULL)
                           OR coalesce(m.anonymised_customer_id = $4, false)
                           OR ((t.id IS NOT NULL OR (m.sorted_at IS NOT NULL AND m.sorted_for_customer_id IS NULL))
                               AND ",
        at_their_domains!("$4", "$5"),
        ")) AS unclear
               FROM messages m LEFT JOIN tickets t ON t.id = m.ticket_id
               CROSS JOIN LATERAL (SELECT coalesce(t.requester_id = ANY($2), false)
                                          OR coalesce(t.customer_id = $4, false)) own (ticket)
               WHERE ",
        nothing_anonymised!("m"),
        " AND (own.ticket OR ",
        their_address!(),
        " = ANY($1) OR m.anonymised_customer_id = $4 OR ",
        at_their_domains!("$4", "$5"),
        ")) told"
    ))
    .bind(&theirs.addresses)
    .bind(&theirs.requesters)
    .bind(follow_theirs)
    .bind(theirs.customer)
    .bind(&theirs.domains)
    .bind(&theirs.on_no_ticket)
    .fetch_one(&mut **tx)
    .await?;
    concerns.tickets = own.len() as i64;
    concerns.messages = emptied.len() as i64;
    concerns.notes = notes;
    Ok(concerns)
}

fn counted(count: i64, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// The tickets `numbers`, as agents know them.
fn by_number(numbers: &[i64]) -> String {
    let numbers: Vec<String> = numbers.iter().map(|number| format!("#{number}")).collect();
    numbers.join(", ")
}

/// How many tickets of others `numbers` are, and which.
fn of_others(numbers: &[i64]) -> String {
    let many = numbers.len() as i64;
    let tickets = counted(many, "ticket of others", "tickets of others");
    format!("{tickets}: {}", by_number(numbers))
}

/// As the command line shows it before it is done.
impl std::fmt::Display for Extent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let concerns = &self.concerns;
        writeln!(f, "{}, a requester of {}", self.name, self.customer)?;
        writeln!(f, "What goes for good:")?;
        writeln!(
            f,
            "- their name, addresses and details, and how they sign in to the portal"
        )?;
        write!(
            f,
            "- the title, the messages and the notes of {}",
            counted(concerns.tickets, "ticket of theirs", "tickets of theirs")
        )?;
        concerns.and_elsewhere(f)
    }
}

impl Concerns {
    /// The lines of what goes beside the tickets, and of what stays and may say who they are.
    fn and_elsewhere(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if !self.on_tickets_of_others.is_empty() {
            let tickets = of_others(&self.on_tickets_of_others);
            write!(f, "\n- what they wrote on {tickets}")?;
        }
        if self.waiting_in_the_inbox > 0 {
            let waiting = counted(self.waiting_in_the_inbox, "message", "messages");
            write!(f, "\n- {waiting} of theirs waiting in the inbox, discarded")?;
        }
        if self.not_sent > 0 {
            let emails = counted(self.not_sent, "e-mail", "e-mails");
            write!(f, "\n- {emails} not sent yet, which will not be")?;
        }
        let stays = self.stays("those tickets: read them first");
        if !stays.is_empty() {
            write!(f, "\nWhat stays, and may say who they are:")?;
        }
        for line in stays {
            write!(f, "\n- {line}")?;
        }
        Ok(())
    }

    /// How many tickets of theirs go with them, in words.
    fn own_tickets(&self) -> String {
        counted(self.tickets, "ticket", "tickets")
    }

    /// What stays and may say who they are, a line each; `those` are the tickets of others they wrote on, and
    /// what to do with them.
    fn stays(&self, those: &str) -> Vec<String> {
        let mut stays = Vec::new();
        if !self.on_tickets_of_others.is_empty() {
            stays.push(format!("what others wrote on {those}"));
        }
        if !self.titles_that_stay.is_empty() {
            let many = self.titles_that_stay.len() as i64;
            let tickets = counted(many, "ticket of others", "tickets of others");
            let numbers = by_number(&self.titles_that_stay);
            stays.push(format!(
                "the title of {tickets}, opened from an address of theirs or following a ticket of theirs: {numbers}"
            ));
        }
        if !self.unclear_on.is_empty() || self.unclear_elsewhere > 0 {
            let mut where_they_are = Vec::new();
            if !self.unclear_on.is_empty() {
                where_they_are.push(format!("on {}", of_others(&self.unclear_on)));
            }
            if self.unclear_elsewhere > 0 {
                where_they_are.push(format!("{} on no ticket", self.unclear_elsewhere));
            }
            let where_they_are = where_they_are.join(", and ");
            stays.push(format!(
                "messages from or to an address they had, which may be somebody else's: {where_they_are}"
            ));
        }
        stays
    }
}

/// In short, for whoever confirmed something else.
impl std::fmt::Display for Concerns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let others = self.on_tickets_of_others.len() as i64;
        write!(
            f,
            "{} of theirs, {}, {} and {} with messages of theirs",
            counted(self.tickets, "ticket", "tickets"),
            counted(self.messages, "message", "messages"),
            counted(self.notes, "note", "notes"),
            counted(others, "ticket of others", "tickets of others"),
        )
    }
}

impl Extent {
    /// Whether they departed from their customer.
    fn departed(&self) -> bool {
        self.departed_at.is_some()
    }

    /// What keeps them from being anonymised as they are now, in the order it is said.
    fn missing(&self) -> Vec<Missing<'_>> {
        let departed = (!self.departed()).then_some(Missing::NotDeparted);
        departed
            .into_iter()
            .chain(Missing::not_closed(&self.not_closed))
            .collect()
    }

    /// Fails with why the requester is not anonymised as they are now, if they are not.
    pub fn require_ready(&self) -> Result<()> {
        refuse_the_first(&self.missing())
    }
}

/// What keeps someone, or a customer, from being anonymised as they are now. Who adds one says also whether a restored
/// backup can have it still to end ([`repeated`]).
enum Missing<'a> {
    IsTheHelpDesk,
    NotDeparted,
    Active,
    /// These tickets, by number, are not closed.
    NotClosed(&'a [i64]),
    /// An add-on lists this external reference nested in a name of an active customer.
    Nested(&'a str),
}

impl<'a> Missing<'a> {
    fn not_closed(tickets: &'a [i64]) -> Option<Missing<'a>> {
        (!tickets.is_empty()).then_some(Missing::NotClosed(tickets))
    }
}

/// Fails with the first of `missing`, if there is any.
fn refuse_the_first(missing: &[Missing<'_>]) -> Result<()> {
    match missing.first() {
        None => Ok(()),
        Some(Missing::IsTheHelpDesk) => {
            rule("the help desk's own organization cannot be anonymised")
        }
        Some(Missing::NotDeparted) => {
            rule("the requester has not departed: mark them as departed from their customer first")
        }
        Some(Missing::Active) => rule("the customer is active: offboard it first"),
        Some(Missing::NotClosed(tickets)) => refuse_open(tickets),
        Some(Missing::Nested(reference)) => rule(format!(
            "an add-on lists the external reference {reference:?} of this customer nested in a name of an active \
             customer: once this one is anonymised, it would import what is in it for that one; take it out of there in \
             the add-on's system first, and wait until the add-on has sent its names again"
        )),
    }
}

/// Refuses the tickets `not_closed`, by number.
fn refuse_open(not_closed: &[i64]) -> Result<()> {
    let how_many = match not_closed.len() {
        1 => "1 is".to_owned(),
        many => format!("{many} are"),
    };
    // The first ones: whoever closes them reads the others afterwards.
    let first = by_number(&not_closed[..not_closed.len().min(10)]);
    let more = if not_closed.len() > 10 { ", …" } else { "" };
    rule(format!(
        "only closed tickets are anonymised, and {how_many} not closed: {first}{more}; close them first"
    ))
}

/// Fails unless `typed` is `name`, the one to type of `whom`.
fn require_name(typed: &str, name: &str, whom: &str) -> Result<()> {
    if shown(typed) == name {
        return Ok(());
    }
    rule(format!(
        "that is not the {whom}'s name, which is to be typed as shown: nothing was changed"
    ))
}

/// What says that someone, or a customer, is to be anonymised, which cannot be undone.
#[derive(Debug, Clone, Copy)]
pub enum Confirmed<'a> {
    /// Whoever asks for it typed this name.
    ByName(&'a str),
    /// It was done before, and the backup that was restored is older: whoever asks for it has the identifier from
    /// the activity record ([`repeated`]), whose entry says that it was done again.
    Repeated,
}

impl Confirmed<'_> {
    /// Fails unless it is so for `whom`, whose name to type is `name`.
    fn require(self, name: &str, whom: &str) -> Result<()> {
        match self {
            Confirmed::ByName(typed) => require_name(typed, name, whom),
            Confirmed::Repeated => Ok(()),
        }
    }

    fn repeats(self) -> bool {
        matches!(self, Confirmed::Repeated)
    }
}

/// Whether [`requester`] did anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Done {
    Anonymised,
    /// They were already, and nothing changed.
    Already,
}

/// Anonymises the requester with all their tickets, as whoever `confirmed` it asks: refused, with nothing
/// changed, when the name typed is not theirs ([`Extent::name`]), and when it concerns something else than `seen`, if they
/// confirm what they saw: then the error says what it is now. The entry of the record has their identifier only.
pub async fn requester(
    db: &PgPool,
    recording: Recording<'_>,
    id: Uuid,
    confirmed: Confirmed<'_>,
    seen: Option<&Concerns>,
) -> Result<Done> {
    let mut tx = db.begin().await?;
    // A wrong name is refused before anything is waited for, and compared again once all of it is held.
    let theirs: Option<String> = sqlx::query_scalar(concat!(
        "SELECT ",
        name_to_type!(),
        " FROM requesters r WHERE r.id = $1 AND r.anonymised_at IS NULL"
    ))
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(theirs) = theirs {
        confirmed.require(&to_type(&theirs, id), "requester")?;
    }
    let held = hold_and_end_sign_ins(&mut tx, recording.by, &[id], &[], &[]).await?;
    // Not found when merged into another meanwhile, where all that was theirs is now.
    let now = extent_in(&mut tx, id).await?;
    let Some(held) = held else {
        return Ok(Done::Already);
    };
    confirmed.require(&now.name, "requester")?;
    if seen.is_some_and(|seen| now.concerns != *seen) {
        return Err(Error::AnonymisingChanged(now.concerns.to_string()));
    }
    empty(&mut tx, recording.clock.now(), held).await?;
    let what = What::RequesterAnonymised {
        repeated: confirmed.repeats(),
    };
    security_record::record_and_commit(tx, recording, what, &Concerned::Requester(id)).await?;
    Ok(Done::Anonymised)
}

/// The messages that the requester wrote, as far as is known, on whosever ticket or on none: those that
/// anonymising them empties, for the copy of what is kept about them.
pub(crate) async fn written_by(
    tx: &mut Transaction<'_, Postgres>,
    requester: Uuid,
) -> Result<Vec<Uuid>> {
    let theirs = Theirs::of(tx, &[requester]).await?;
    Ok(sqlx::query_scalar(concat!(
        "SELECT m.id FROM messages m WHERE m.direction = 'inbound' AND ",
        nothing_anonymised!("m"),
        " AND ",
        from_or_to_them!()
    ))
    .bind(&theirs.addresses)
    .bind(&theirs.requesters)
    .fetch_all(&mut **tx)
    .await?)
}

/// Some requesters, with the addresses they have or had: together, whose a message is ([`from_or_to_them`]).
#[derive(Debug, Default)]
struct Theirs {
    addresses: Vec<String>,
    requesters: Vec<Uuid>,
    /// The customer that is anonymised with them, if one is, and the mail domains it has until then.
    customer: Option<Uuid>,
    domains: Vec<String>,
    /// The messages on no ticket that go with them, whoever they are from: those of that customer
    /// ([`on_no_ticket_of`]), or discarded ones past their retention time. Found once, so that one received
    /// after that is not among those that go.
    on_no_ticket: Vec<Uuid>,
}

impl Theirs {
    async fn of(tx: &mut Transaction<'_, Postgres>, requesters: &[Uuid]) -> Result<Theirs> {
        let addresses = sqlx::query_scalar(
            "SELECT DISTINCT address FROM requester_address_periods WHERE requester_id = ANY($1)",
        )
        .bind(requesters)
        .fetch_all(&mut **tx)
        .await?;
        Ok(Theirs {
            addresses,
            requesters: requesters.to_vec(),
            ..Theirs::default()
        })
    }

    /// Those of the addresses that nobody else has now.
    async fn of_nobody_else(&self, tx: &mut Transaction<'_, Postgres>) -> Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT address FROM unnest($1::text[]) AS one (address)
             WHERE NOT EXISTS (SELECT 1 FROM requester_addresses a
                               WHERE a.address = one.address AND a.requester_id <> ALL($2))",
        )
        .bind(&self.addresses)
        .bind(&self.requesters)
        .fetch_all(&mut **tx)
        .await?)
    }
}

/// The SQL assignments, in the order of what they are bound to, that empty the message `m`, whose sender's
/// address, or recipient's, leaves `$address` in its place: `$1` is the instant and `$2` [`ADDRESS`]. An agent's
/// keep the help desk as their sender. Expands to a literal, to put into `concat!`.
macro_rules! emptied {
    ($address:literal) => {
        concat!(
            "subject = 'Anonymised message', body_text = '[anonymised]', removed_passages = '{}',
             raw = NULL, text_not_kept = NULL, rfc_message_id = NULL, in_reply_to = NULL,
             \"references\" = '{}', last_error = NULL,
             from_address = CASE m.direction WHEN 'inbound' THEN $2 ELSE m.from_address END,
             from_name = CASE m.direction WHEN 'outbound' THEN m.from_name END,
             to_address = CASE WHEN m.to_address IS NOT NULL THEN ",
            $address,
            " END,
             anonymised_at = $1, anonymised_customer_id = ",
            customer_of_the_address!()
        )
    };
}

/// The SQL expression for the customer that whoever has the address of the message `m` is of now, which the
/// message or its requester loses: for one on no ticket, only as the inbox attributes it. Where a customer was kept as
/// the address was lost ([`end_addresses`]) it is that one, whoever has the address since. What limited agents and key
/// requesters are shown, and the statistics count for them, goes by it from then on. Expands to a literal, to put into
/// `concat!`.
macro_rules! customer_of_the_address {
    () => {
        concat!(
            "CASE WHEN m.ticket_id IS NULL THEN ",
            attributed_customer!(),
            " ELSE coalesce(m.anonymised_customer_id,
                            (SELECT owner.customer_id FROM requester_addresses owned
                             JOIN requesters owner ON owner.id = owned.requester_id
                             WHERE owned.address = ",
            their_address!(),
            ")) END"
        )
    };
}

/// Anonymises `requesters`, each with all their tickets, and `tickets`, in the caller's transaction, as the core does:
/// whether anything was not anonymised already.
#[cfg(test)]
pub(crate) async fn anonymise(
    tx: &mut Transaction<'_, Postgres>,
    at: OffsetDateTime,
    requesters: &[Uuid],
    tickets: &[Uuid],
) -> Result<bool> {
    let held = hold_and_end_sign_ins(tx, &Actor::core(), requesters, tickets, &[]).await?;
    let Some(held) = held else {
        return Ok(false);
    };
    empty(tx, at, held).await?;
    Ok(true)
}

/// What [`empty`] empties, held so that nothing of it changes meanwhile.
struct Held {
    theirs: Theirs,
    /// Their tickets, and those anonymised alone.
    own: Vec<Uuid>,
    /// The tickets of others with messages of theirs.
    of_others: Vec<Uuid>,
}

/// Holds what is to be emptied of `requesters` and `tickets`, with the messages `discarded`, and takes their sign-ins
/// from the requesters, which come before their tickets in the order of locks. None when all of it is anonymised
/// already. Refused when a requester has not departed or a ticket is not closed, and when `by` is an agent who by now
/// may no longer do it. Whoever anonymises on a condition of their own, as [`by_time`] does, looks at it again once this is held.
async fn hold_and_end_sign_ins(
    tx: &mut Transaction<'_, Postgres>,
    by: &Actor,
    requesters: &[Uuid],
    tickets: &[Uuid],
    discarded: &[Uuid],
) -> Result<Option<Held>> {
    // In the order of `advisory_locks`. What is locked first is known by reading it, and read again once
    // those after are held.
    let theirs = Theirs {
        on_no_ticket: discarded.to_vec(),
        ..Theirs::of(tx, requesters).await?
    };
    let own = tickets_of(tx, requesters, tickets).await?;
    lock_in_the_inbox(tx, &theirs, &own).await?;
    let requesters = lock_requesters(tx, requesters).await?;
    let theirs = Theirs {
        on_no_ticket: discarded.to_vec(),
        ..Theirs::of(tx, &requesters).await?
    };
    end_sign_ins(tx, &theirs).await?;
    crate::agents::require_still(tx, by, Permission::ManagePersonalData, ANONYMISE).await?;
    let own = tickets_of(tx, &requesters, tickets).await?;
    let of_others = lock_tickets(tx, &theirs, &own).await?;
    if requesters.is_empty() && own.is_empty() && discarded.is_empty() {
        return Ok(None);
    }
    lock_messages(tx, &theirs, &own).await?;
    Ok(Some(Held {
        theirs,
        own,
        of_others,
    }))
}

/// Anonymises what is `held`, in the transaction that holds it: all of it or nothing.
///
/// A ticket loses its title, its notes and its messages, whoever wrote them, with the agents' drafts and what
/// add-ons proposed there; its requester stays, when they are not anonymised too. Of a requester everything
/// goes: what they wrote on the tickets of others too, where nothing else does. Their messages that wait in the
/// inbox leave it, discarded, and no e-mail goes out to them any more. The identifiers of the messages go
/// from those that answer them, and so do the events that say they were received, when add-ons have not had
/// them yet.
///
/// Every message is read a few times to find these, however many are anonymised together.
async fn empty(tx: &mut Transaction<'_, Postgres>, at: OffsetDateTime, held: Held) -> Result<()> {
    let Held {
        theirs,
        own,
        of_others,
    } = held;
    // A ticket is written once (`advisory_locks`). What an agent is writing may quote what goes, on the
    // tickets of others too: it is refused, as after a passage is removed.
    sqlx::query(
        "UPDATE tickets SET title = 'Anonymised ticket', anonymised_at = $2, removals = removals + 1
         WHERE id = ANY($1)",
    )
    .bind(&own)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    sqlx::query("UPDATE tickets SET removals = removals + 1 WHERE id = ANY($1)")
        .bind(&of_others)
        .execute(&mut **tx)
        .await?;
    let (emptied, mut addresses) = empty_messages(tx, at, &theirs, &own).await?;
    sqlx::query(
        "UPDATE notes SET body = '[anonymised]', removed_passages = '{}', anonymised_at = $2
         WHERE ticket_id = ANY($1)",
    )
    .bind(&own)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    let proposals: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM proposals WHERE ticket_id = ANY($1) OR message_id = ANY($2)",
    )
    .bind(&own)
    .bind(&emptied)
    .fetch_all(&mut **tx)
    .await?;
    empty_proposals(tx, at, &proposals).await?;
    sqlx::query("DELETE FROM drafts WHERE ticket_id = ANY($1)")
        .bind(&own)
        .execute(&mut **tx)
        .await?;
    empty_requesters(tx, at, &theirs).await?;
    addresses.extend(theirs.addresses);
    forget_addresses(tx, &addresses).await?;
    remove_events(tx, &emptied).await
}

/// The tickets of `requesters` and those of `tickets` that are not anonymised yet.
async fn tickets_of(
    tx: &mut Transaction<'_, Postgres>,
    requesters: &[Uuid],
    tickets: &[Uuid],
) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM tickets
         WHERE (requester_id = ANY($1) OR id = ANY($2)) AND anonymised_at IS NULL",
    )
    .bind(requesters)
    .bind(tickets)
    .fetch_all(&mut **tx)
    .await?)
}

/// The messages to empty: those on the tickets `own`, those received from `theirs` wherever they are, and those on no
/// ticket of their customer. An announcement stays as it was sent.
async fn messages_to_empty(
    tx: &mut Transaction<'_, Postgres>,
    theirs: &Theirs,
    own: &[Uuid],
) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar(concat!(
        "SELECT m.id FROM messages m
         WHERE m.anonymised_at IS NULL
           AND ((m.ticket_id = ANY($3) AND m.announcement_id IS NULL)
                OR (m.ticket_id IS NULL AND m.id = ANY($4))
                OR (m.direction = 'inbound' AND ",
        from_or_to_them!(),
        "))"
    ))
    .bind(&theirs.addresses)
    .bind(&theirs.requesters)
    .bind(own)
    .bind(&theirs.on_no_ticket)
    .fetch_all(&mut **tx)
    .await?)
}

/// The messages received that are on no ticket, not anonymised yet, and are of `customer`, whose mail domains are
/// `domains`: those of its requesters, and those of nobody who was ever a requester of another customer that the
/// inbox attributed to it. Of one that was sorted, such as one discarded, that is the customer kept as it was: when
/// none was, nobody can tell whose it is, and it stays. Of one that waits, it is the one that has the domain now or,
/// when it was held back, the one whose ticket it would have opened.
async fn on_no_ticket_of(
    tx: &mut Transaction<'_, Postgres>,
    customer: Uuid,
    domains: &[String],
) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar(concat!(
        "SELECT m.id FROM messages m
         WHERE m.anonymised_at IS NULL AND m.direction = 'inbound' AND m.ticket_id IS NULL
           AND ((",
        their_address!(),
        " IN (SELECT had.address FROM requester_address_periods had
              JOIN requesters who ON who.id = had.requester_id WHERE who.customer_id = $1)
                 AND EXISTS (SELECT 1 FROM requesters who
                             WHERE who.customer_id = $1 AND who.id = had_address(",
        their_address!(),
        ", m.created_at)))
                OR (coalesce(m.sorted_for_customer_id, m.anonymised_customer_id, m.held_for_customer_id, $1) = $1
                    AND (coalesce(m.sorted_for_customer_id, m.held_for_customer_id) IS NOT NULL
                         OR (m.sorted_at IS NULL AND ",
        at_the_domains!("$2"),
        ")) AND ",
        of_no_other_customer!("$1"),
        "))"
    ))
    .bind(customer)
    .bind(domains)
    .fetch_all(&mut **tx)
    .await?)
}

/// Keeps `customer` on the messages on no ticket that the inbox attributes to it by one of its mail `domains` and that
/// stay: once the domain is gone nothing else would say whom to count them for, with what was proposed on them.
async fn keep_attributed(
    tx: &mut Transaction<'_, Postgres>,
    customer: Uuid,
    domains: &[String],
) -> Result<()> {
    sqlx::query(concat!(
        "UPDATE messages m SET anonymised_customer_id = $1
         WHERE m.anonymised_at IS NULL AND m.direction = 'inbound' AND m.ticket_id IS NULL
           AND m.anonymised_customer_id IS NULL AND ",
        at_the_domains!("$2"),
        " AND ",
        attributed_customer!(),
        " = $1"
    ))
    .bind(customer)
    .bind(domains)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Addresses, each with the instant of the last message from or to it, in the same place.
struct LastMessages {
    addresses: Vec<String>,
    at: Vec<OffsetDateTime>,
}

/// The last message of each address that a requester of `customer` has and that has any.
async fn last_messages(tx: &mut Transaction<'_, Postgres>, customer: Uuid) -> Result<LastMessages> {
    let last: Vec<(String, OffsetDateTime)> = sqlx::query_as(concat!(
        "SELECT a.address, max(m.created_at)
         FROM requester_addresses a JOIN requesters r ON r.id = a.requester_id
         JOIN messages m ON a.address = ",
        their_address!(),
        " WHERE r.customer_id = $1 GROUP BY a.address"
    ))
    .bind(customer)
    .fetch_all(&mut **tx)
    .await?;
    let (addresses, at) = last.into_iter().unzip();
    Ok(LastMessages { addresses, at })
}

/// Takes their addresses from the requesters of `customer`, as of the `last` message of each ([`last_messages`]), which
/// no clock but the one that dated the messages decides: who writes from one later is somebody new, and what they
/// wrote until then is still known to be theirs. Until the messages lose the addresses too they are shown to
/// whom they were: those on the customer's own tickets, which everybody sees or nobody, need nothing for that unless
/// the ticket is a parent.
async fn end_addresses(
    tx: &mut Transaction<'_, Postgres>,
    customer: Uuid,
    last: LastMessages,
) -> Result<()> {
    sqlx::query(concat!(
        "UPDATE messages m SET anonymised_customer_id = ",
        customer_of_the_address!(),
        " WHERE m.announcement_id IS NULL AND ",
        nothing_anonymised!("m"),
        " AND ",
        their_address!(),
        " IN (SELECT a.address FROM requester_addresses a JOIN requesters r ON r.id = a.requester_id
              WHERE r.customer_id = $1)
            AND NOT EXISTS (SELECT 1 FROM tickets t
                            WHERE t.id = m.ticket_id AND t.customer_id = $1
                              AND NOT EXISTS (SELECT 1 FROM tickets child WHERE child.parent_id = t.id))"
    ))
    .bind(customer)
    .execute(&mut **tx)
    .await?;
    // What they wrote before they had an address, or between two times they had it, is theirs as long as nobody else
    // had it (`had_address`), and somebody else can from now on: each time began with the first message since the
    // one before.
    sqlx::query(concat!(
        "UPDATE requester_address_periods had SET since = first.at
         FROM (SELECT one.address, one.since, min(m.created_at) AS at
               FROM requester_address_periods one
               JOIN requesters r ON r.id = one.requester_id AND r.customer_id = $1
               JOIN messages m ON ",
        their_address!(),
        " = one.address AND m.created_at < one.since
               WHERE NOT EXISTS (SELECT 1 FROM requester_address_periods earlier
                                 WHERE earlier.address = one.address AND earlier.since < one.since
                                   AND earlier.until > m.created_at)
                 AND had_address(one.address, m.created_at) = r.id
               GROUP BY one.address, one.since) first
         WHERE had.address = first.address AND had.since = first.since"
    ))
    .bind(customer)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "UPDATE requester_address_periods had
         SET until = greatest(had.since, (SELECT last.at FROM unnest($2::text[], $3::timestamptz[]) AS last (address, at)
                                          WHERE last.address = had.address)) + interval '1 microsecond'
         WHERE until IS NULL AND requester_id IN (SELECT id FROM requesters WHERE customer_id = $1)",
    )
    .bind(customer)
    .bind(last.addresses)
    .bind(last.at)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "DELETE FROM requester_addresses
         WHERE requester_id IN (SELECT id FROM requesters WHERE customer_id = $1)",
    )
    .bind(customer)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// The Message-IDs that go: of `messages`, and of the announcements sent from the tickets `own`, to which an
/// answer is a message like any other from then on.
async fn identifiers(
    tx: &mut Transaction<'_, Postgres>,
    messages: &[Uuid],
    own: &[Uuid],
) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT rfc_message_id FROM messages
         WHERE rfc_message_id IS NOT NULL
           AND (id = ANY($1) OR (ticket_id = ANY($2) AND announcement_id IS NOT NULL
                                 AND sent_at IS NOT NULL))",
    )
    .bind(messages)
    .bind(own)
    .fetch_all(&mut **tx)
    .await?)
}

/// The messages from or to an address the requesters of `theirs` still have that are not known to be theirs, and
/// so stay. Those on their own tickets, which are emptied with them, are among these until they are.
async fn messages_that_stay(
    tx: &mut Transaction<'_, Postgres>,
    theirs: &Theirs,
) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar(concat!(
        "SELECT m.id FROM messages m
         JOIN requester_addresses a ON a.requester_id = ANY($2) AND a.address = ",
        their_address!(),
        " WHERE m.announcement_id IS NULL AND ",
        nothing_anonymised!("m"),
        " AND ",
        from_or_to_them!(),
        " IS NOT TRUE"
    ))
    .bind(&theirs.addresses)
    .bind(&theirs.requesters)
    .fetch_all(&mut **tx)
    .await?)
}

/// Holds the messages on no ticket that change: those from `theirs`, or from their addresses, and those that
/// answer a message that goes.
async fn lock_in_the_inbox(
    tx: &mut Transaction<'_, Postgres>,
    theirs: &Theirs,
    own: &[Uuid],
) -> Result<()> {
    let mut messages = messages_to_empty(tx, theirs, own).await?;
    let identifiers = identifiers(tx, &messages, own).await?;
    messages.extend(messages_that_stay(tx, theirs).await?);
    sqlx::query(
        "SELECT 1 FROM messages
         WHERE ticket_id IS NULL
           AND (id = ANY($1) OR in_reply_to = ANY($2) OR \"references\" && $2)
         ORDER BY id FOR UPDATE",
    )
    .bind(messages)
    .bind(identifiers)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Holds the customers of `requesters`, their addresses and then those of them not anonymised yet, which it
/// returns: nothing comes from their addresses meanwhile, and nothing of theirs changes. A customer may be
/// offboarded. The addresses come before the requesters, as `requesters::owner_of` takes them.
async fn lock_requesters(
    tx: &mut Transaction<'_, Postgres>,
    requesters: &[Uuid],
) -> Result<Vec<Uuid>> {
    let customers: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT customer_id FROM requesters
         WHERE id = ANY($1) AND anonymised_at IS NULL",
    )
    .bind(requesters)
    .fetch_all(&mut **tx)
    .await?;
    crate::customers::before_several(tx, &customers).await?;
    sqlx::query("SELECT 1 FROM customers WHERE id = ANY($1) ORDER BY id FOR UPDATE")
        .bind(&customers)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "SELECT 1 FROM requester_addresses WHERE requester_id = ANY($1) ORDER BY address FOR UPDATE",
    )
    .bind(requesters)
    .execute(&mut **tx)
    .await?;
    let held: Vec<(Uuid, Uuid, bool)> = sqlx::query_as(
        "SELECT id, customer_id, departed_at IS NOT NULL FROM requesters
         WHERE id = ANY($1) AND anonymised_at IS NULL ORDER BY id FOR UPDATE",
    )
    .bind(requesters)
    .fetch_all(&mut **tx)
    .await?;
    if !held.iter().all(|&(_, _, departed)| departed) {
        refuse_the_first(&[Missing::NotDeparted])?;
    }
    if held
        .iter()
        .any(|(_, customer, _)| !customers.contains(customer))
    {
        return rule("the requester has just moved to another customer: try again");
    }
    Ok(held.into_iter().map(|(id, _, _)| id).collect())
}

/// Takes from the portal what would let the requesters in, and who they are at an identity provider, with what
/// was counted of their sign-ins.
async fn end_sign_ins(tx: &mut Transaction<'_, Postgres>, theirs: &Theirs) -> Result<()> {
    let requesters = &theirs.requesters;
    let addresses = theirs.of_nobody_else(tx).await?;
    // With the e-mail of each link not sent yet.
    sqlx::query(
        "DELETE FROM portal_sign_in_links WHERE requester_id = ANY($1) OR address = ANY($2)",
    )
    .bind(requesters)
    .bind(&addresses)
    .execute(&mut **tx)
    .await?;
    let accounts: Vec<String> = (addresses.iter())
        .flat_map(|address| crate::sign_in_limits::accounts_of(address))
        .collect();
    sqlx::query("DELETE FROM sign_in_failures WHERE account = ANY($1)")
        .bind(accounts)
        .execute(&mut **tx)
        .await?;
    for query in [
        "DELETE FROM requester_sessions WHERE requester_id = ANY($1)",
        "DELETE FROM requester_identities WHERE requester_id = ANY($1)",
    ] {
        sqlx::query(query)
            .bind(requesters)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// Holds the tickets `own`, which have to be closed, and those of others with messages from `theirs`, which it
/// returns, so that nothing is written on them meanwhile; and those with other messages from their addresses.
async fn lock_tickets(
    tx: &mut Transaction<'_, Postgres>,
    theirs: &Theirs,
    own: &[Uuid],
) -> Result<Vec<Uuid>> {
    let messages = messages_to_empty(tx, theirs, own).await?;
    let of_others: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT ticket_id FROM messages
         WHERE id = ANY($1) AND ticket_id IS NOT NULL AND ticket_id <> ALL($2)",
    )
    .bind(messages)
    .bind(own)
    .fetch_all(&mut **tx)
    .await?;
    let stay = messages_that_stay(tx, theirs).await?;
    let not_closed: Vec<i64> = sqlx::query_as(
        "SELECT number, state <> 'closed' AND id = ANY($1) FROM tickets
         WHERE id = ANY($1) OR id = ANY($2) OR id IN (SELECT ticket_id FROM messages WHERE id = ANY($3))
         ORDER BY number FOR UPDATE",
    )
    .bind(own)
    .bind(&of_others)
    .bind(stay)
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .filter_map(|(number, not_closed): (i64, bool)| not_closed.then_some(number))
    .collect();
    if let Some(open) = Missing::not_closed(&not_closed) {
        refuse_the_first(&[open])?;
    }
    Ok(of_others)
}

/// Holds the messages to empty and those that wait to be sent to `theirs`. One being sent is waited for, so that
/// what is then counted as never to be sent is so.
async fn lock_messages(
    tx: &mut Transaction<'_, Postgres>,
    theirs: &Theirs,
    own: &[Uuid],
) -> Result<()> {
    let to_empty = messages_to_empty(tx, theirs, own).await?;
    sqlx::query(concat!(
        "SELECT 1 FROM messages m
         WHERE m.id = ANY($3) OR (m.direction = 'outbound' AND m.sent_at IS NULL AND ",
        from_or_to_them!(),
        ") ORDER BY m.id FOR UPDATE"
    ))
    .bind(&theirs.addresses)
    .bind(&theirs.requesters)
    .bind(to_empty)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Empties the messages on the tickets `own` and those received from `theirs`, which it returns with the addresses
/// they were from or to; takes the addresses from what was sent to them elsewhere, and the Message-IDs that are gone
/// from what answers them. The originals still stored of what others wrote there, or in answer, go too: nothing reads
/// them, and their headers and quotes may tell who it was.
async fn empty_messages(
    tx: &mut Transaction<'_, Postgres>,
    at: OffsetDateTime,
    theirs: &Theirs,
    own: &[Uuid],
) -> Result<(Vec<Uuid>, Vec<String>)> {
    let messages = messages_to_empty(tx, theirs, own).await?;
    let addresses = sqlx::query_scalar(concat!(
        "SELECT DISTINCT address FROM (SELECT ",
        their_address!(),
        " AS address FROM messages m WHERE m.id = ANY($1)) written WHERE address IS NOT NULL"
    ))
    .bind(&messages)
    .fetch_all(&mut **tx)
    .await?;
    let identifiers = identifiers(tx, &messages, own).await?;
    sqlx::query(concat!(
        "UPDATE messages m SET to_address = $3, to_anonymised_at = $4, last_error = NULL,
                anonymised_customer_id = ",
        customer_of_the_address!(),
        " WHERE m.direction = 'outbound' AND m.announcement_id IS NULL AND m.id <> ALL($5)
            AND ",
        nothing_anonymised!("m"),
        " AND ",
        from_or_to_them!()
    ))
    .bind(&theirs.addresses)
    .bind(&theirs.requesters)
    .bind(ADDRESS)
    .bind(at)
    .bind(&messages)
    .execute(&mut **tx)
    .await?;
    // One that waits in the inbox leaves it here and not by `triage::leave_inbox`: nobody sorted it, so it is
    // in no figure of how the inbox is sorted in time.
    sqlx::query(concat!(
        "UPDATE messages m SET ",
        emptied!("$2"),
        ", sorted_as = coalesce(m.sorted_as, left_now.sorted_as),
           sorted_at = coalesce(m.sorted_at, left_now.at),
           discarded_at = coalesce(m.discarded_at, left_now.at)
         FROM (SELECT id, CASE WHEN waits THEN 'discarded' END AS sorted_as,
                      CASE WHEN waits THEN greatest($1, created_at) END AS at
               FROM (SELECT id, created_at,
                            direction = 'inbound' AND ticket_id IS NULL AND discarded_at IS NULL AS waits
                     FROM messages WHERE id = ANY($3)) held) left_now
         WHERE m.id = left_now.id"
    ))
    .bind(at)
    .bind(ADDRESS)
    .bind(&messages)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "UPDATE messages SET rfc_message_id = NULL
         WHERE ticket_id = ANY($1) AND announcement_id IS NOT NULL AND sent_at IS NOT NULL",
    )
    .bind(own)
    .execute(&mut **tx)
    .await?;
    if messages.is_empty() && identifiers.is_empty() {
        return Ok((messages, addresses));
    }
    // It reads every message. With many identifiers the time goes in comparing them: `= ANY` looks them up in a
    // hash table, which `&&` does not, as long as the plan is made for them and not kept.
    sqlx::query(
        "UPDATE messages SET
             in_reply_to = CASE WHEN in_reply_to <> ALL($1) THEN in_reply_to END,
             \"references\" = ARRAY(SELECT id FROM unnest(\"references\") WITH ORDINALITY AS kept (id, place)
                                   WHERE id <> ALL($1) ORDER BY place),
             raw = NULL
         WHERE in_reply_to = ANY($1)
               OR EXISTS (SELECT 1 FROM unnest(\"references\") AS named (id) WHERE named.id = ANY($1))
               OR (raw IS NOT NULL AND ticket_id IN (SELECT ticket_id FROM messages WHERE id = ANY($2)))",
    )
    .bind(identifiers)
    .bind(&messages)
    .persistent(false)
    .execute(&mut **tx)
    .await?;
    Ok((messages, addresses))
}

/// Takes the texts from `proposals`. What the statistics count, and by which they tell whom to count it for, stays:
/// whether and when it was decided, and the identifiers of what was proposed. One still open is closed, as nobody
/// can decide on it.
async fn empty_proposals(
    tx: &mut Transaction<'_, Postgres>,
    at: OffsetDateTime,
    proposals: &[Uuid],
) -> Result<()> {
    sqlx::query(
        "UPDATE proposals SET rationale = '{}', removed_passages = '{}',
             content = (SELECT coalesce(jsonb_object_agg(name, value), '{}')
                        FROM jsonb_each(content) AS said (name, value)
                        WHERE name = ANY('{kind, action, customer_id, ticket_number, priority,
                                           asset_ids, service_ids, topic_id}'))
                       || CASE kind WHEN 'reply' THEN '{\"body\": \"\"}'::jsonb ELSE '{}' END,
             state = CASE state WHEN 'open' THEN 'superseded' ELSE state END,
             decided_at = CASE state WHEN 'open' THEN $2 ELSE decided_at END
         WHERE id = ANY($1)",
    )
    .bind(proposals)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Takes from `requesters`, and from the announcements they, or who was merged into them, received, what tells
/// who they are.
async fn empty_requesters(
    tx: &mut Transaction<'_, Postgres>,
    at: OffsetDateTime,
    theirs: &Theirs,
) -> Result<()> {
    let requesters = &theirs.requesters;
    sqlx::query(
        "UPDATE requesters SET name = $3, phone_numbers = '{}', job_title = NULL, notes = '',
                site_id = NULL, portal_language = NULL, portal_signed_in_at = NULL, anonymised_at = $2
         WHERE id = ANY($1)",
    )
    .bind(requesters)
    .bind(at)
    .bind(REQUESTER)
    .execute(&mut **tx)
    .await?;
    let received_as: Vec<Uuid> = sqlx::query_scalar(
        "SELECT unnest($1::uuid[]) UNION SELECT merged_id FROM requester_merges WHERE kept_id = ANY($1)",
    )
    .bind(requesters)
    .fetch_all(&mut **tx)
    .await?;
    // The message loses the address first, which the recipient still has: judged once both did.
    sqlx::query("SET CONSTRAINTS messages_to_an_announcement_recipient DEFERRED")
        .execute(&mut **tx)
        .await?;
    sqlx::query(concat!(
        "UPDATE messages m SET ",
        emptied!("'(anonymised ' || recipient.requester_id || ')'"),
        " FROM announcement_recipients recipient
         WHERE recipient.requester_id = ANY($3) AND recipient.anonymised_at IS NULL
           AND m.announcement_id = recipient.announcement_id AND m.to_address = recipient.address"
    ))
    .bind(at)
    .bind(ADDRESS)
    .bind(&received_as)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "UPDATE announcement_recipients
         SET name = NULL, address = '(anonymised ' || requester_id || ')', anonymised_at = $2
         WHERE requester_id = ANY($1) AND anonymised_at IS NULL",
    )
    .bind(&received_as)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    sqlx::query("SET CONSTRAINTS messages_to_an_announcement_recipient IMMEDIATE")
        .execute(&mut **tx)
        .await?;
    // A message that stays is shown to whom it was, and counted as it was, once its address is nobody's.
    let stay = messages_that_stay(tx, theirs).await?;
    sqlx::query(concat!(
        "UPDATE messages m SET anonymised_customer_id = ",
        customer_of_the_address!(),
        " WHERE m.id = ANY($1)"
    ))
    .bind(stay)
    .execute(&mut **tx)
    .await?;
    for query in [
        "DELETE FROM requester_addresses WHERE requester_id = ANY($1)",
        "UPDATE requester_address_periods SET requester_id = NULL WHERE requester_id = ANY($1)",
    ] {
        sqlx::query(query)
            .bind(requesters)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// That somebody who is anonymised had one of `addresses` is kept only while a message from or to it stays: whoever
/// gets it next is not to be taken for who wrote that.
async fn forget_addresses(tx: &mut Transaction<'_, Postgres>, addresses: &[String]) -> Result<()> {
    sqlx::query(concat!(
        "DELETE FROM requester_address_periods
         WHERE requester_id IS NULL AND address = ANY($1)
           AND address <> ALL (ARRAY(SELECT DISTINCT ",
        their_address!(),
        " FROM messages m WHERE ",
        their_address!(),
        " = ANY($1)))"
    ))
    .bind(addresses)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Removes the events that say `messages` were received, those some add-on still has to get. One on its way is
/// waited for, and then whoever sent it takes the event: its deliveries go before the event.
async fn remove_events(tx: &mut Transaction<'_, Postgres>, messages: &[Uuid]) -> Result<()> {
    let messages: Vec<String> = messages.iter().map(Uuid::to_string).collect();
    let events: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM events WHERE kind = $1 AND data ->> 'message_id' = ANY($2) ORDER BY id",
    )
    .bind(crate::addons::MESSAGE_RECEIVED)
    .bind(messages)
    .fetch_all(&mut **tx)
    .await?;
    for query in [
        "DELETE FROM event_deliveries WHERE event_id = ANY($1)",
        "DELETE FROM events WHERE id = ANY($1)",
    ] {
        sqlx::query(query).bind(&events).execute(&mut **tx).await?;
    }
    Ok(())
}
