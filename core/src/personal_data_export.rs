//! A copy of what is kept about a requester (docs/domain-rules.md, "A copy of a person's data"; ADR 0022), as one
//! ZIP file: a page that a person reads, the same in JSON for a program, and, apart, the internal notes, which
//! whoever exports them checks first. Agents and the command line get it from [`export`] alone.
//!
//! Which columns hold something of a requester is said in `http/tests/anonymising.rs`, and which of them are not
//! in the file, with why, in `http/tests/personal_data_export.rs`.

mod page;
mod words;
pub(crate) mod zip;

use std::collections::HashMap;
use std::time::Duration;

use serde::Serialize;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use self::page::Page;
use self::words::{Words, fill};
use crate::actor::Actor;
use crate::error::{Error, Result, rule};
use crate::long_reads::{limit_each_query, next_row, one_moment, or_took_too_long};
use crate::portal;
use crate::portal_tickets::{EveryOwn, PortalMessage, PortalTicketDetail};
use crate::removed_passages;
use crate::roles::Permission;
use crate::security_record::{self, Concerned, Recording, What};
use crate::sentences::PerLanguage;
use crate::slas;
use crate::spreadsheet::{self, Language, Saved};
use crate::tickets::{Direction, TicketState};
use crate::waiting::{WaitingReason, agreed_date_as_written};

/// Completes "only an agent with access to all customers can …": a requester may have written on any customer's
/// tickets.
pub(crate) const EXPORT: &str = "export what is kept about a requester";

/// The files in it. Nothing in a name comes from what somebody wrote.
const PAGE: &str = "personal-data.html";
const DATA: &str = "personal-data.json";
const NOTES: &str = "check-before-sending_internal-notes.html";

const MEGABYTE: usize = 1024 * 1024;
/// The largest file that the command makes unless it is told otherwise, and the largest it can be told: what the
/// format of the file has room for, and more than anybody's texts.
pub const COMMAND_MEGABYTES: u32 = 64;
pub const MOST_MEGABYTES: u32 = 2048;

/// How much one export may take.
#[derive(Debug, Clone, Copy)]
pub struct FileLimits {
    /// How long the database may take over each read before it gives it up.
    for_the_database: Duration,
    /// The most bytes of the files together.
    most_bytes: usize,
    by_command: bool,
}

impl FileLimits {
    /// Those of the other files made for agents.
    pub fn for_agents(for_the_database: Duration) -> FileLimits {
        FileLimits {
            for_the_database,
            most_bytes: spreadsheet::MAX_BYTES,
            by_command: false,
        }
    }

    /// Of the command line, which nobody else waits behind: files of up to `megabytes`. It is run beside the core, in
    /// the same container and so within the same memory, which the largest file, held whole, has to fit in too: whoever
    /// runs it says when there is more than for [`COMMAND_MEGABYTES`].
    pub fn command_line(megabytes: u32) -> FileLimits {
        FileLimits {
            for_the_database: Duration::from_secs(30 * 60),
            most_bytes: megabytes as usize * MEGABYTE,
            by_command: true,
        }
    }

    /// What to do about a file that took too long.
    pub fn when_too_slow(&self) -> &'static str {
        match self.by_command {
            true => "try again when it is less busy",
            false => {
                "try again when it is less busy, or have whoever runs the help desk make it with the command hd \
                 requester export, which waits longer"
            }
        }
    }
}

/// Makes the file of what is kept about `requester` and writes its entry in the activity record, without which
/// there is no file. It is in the language they chose in the portal, or else in `otherwise`. Refused when they are
/// anonymised, and when by the end `recording.by` is an agent who may no longer do it. The caller checks first that
/// they may, and their customer access.
pub async fn export(
    db: &PgPool,
    recording: Recording<'_>,
    requester: Uuid,
    otherwise: Language,
    limits: FileLimits,
) -> Result<Saved> {
    let now = recording.clock.now();
    let too_slow = limits.when_too_slow();
    let content = or_took_too_long(
        zipped(db, requester, otherwise, limits, now).await,
        too_slow,
    )?;
    or_took_too_long(record(db, recording, requester, limits).await, too_slow)?;
    Ok(Saved {
        name: format!("personal-data_{requester}.zip"),
        content,
    })
}

/// Writes the entry, unless they were anonymised while the file was made: whoever anonymises them is waited for,
/// so that no entry of an export comes after that one.
async fn record(
    db: &PgPool,
    recording: Recording<'_>,
    requester: Uuid,
    limits: FileLimits,
) -> Result<()> {
    let mut tx = db.begin().await?;
    limit_each_query(&mut tx, limits.for_the_database).await?;
    sqlx::query("SELECT 1 FROM requesters WHERE id = $1 FOR SHARE")
        .bind(requester)
        .execute(&mut *tx)
        .await?;
    require_whole(&mut tx, requester).await?;
    still_allowed(&mut tx, recording.by).await?;
    let (what, concerned) = (What::RequesterExported, Concerned::Requester(requester));
    security_record::record_and_commit(tx, recording, what, &concerned).await
}

async fn still_allowed(tx: &mut Transaction<'_, Postgres>, by: &Actor) -> Result<()> {
    crate::agents::require_still(tx, by, Permission::ManagePersonalData, EXPORT).await
}

/// Fails unless all that was kept about the requester still is.
async fn require_whole(db: &mut PgConnection, requester: Uuid) -> Result<()> {
    let (anonymised, customer_goes): (bool, bool) = sqlx::query_as(
        "SELECT r.anonymised_at IS NOT NULL, c.anonymising_since IS NOT NULL
         FROM requesters r JOIN customers c ON c.id = r.customer_id WHERE r.id = $1",
    )
    .bind(requester)
    .fetch_optional(db)
    .await?
    .ok_or(Error::NotFound("requester"))?;
    if anonymised {
        return rule(
            "the requester is anonymised: nothing that says who they were is kept, so there is nothing to export",
        );
    }
    if customer_goes {
        return rule(
            "the requester's customer is being anonymised: a part of what was kept about them is gone already, and \
             the rest follows, so there is nothing whole to export",
        );
    }
    Ok(())
}

/// Who they are, as the JSON file has it.
#[derive(Serialize, sqlx::FromRow)]
struct Who {
    id: Uuid,
    name: Option<String>,
    phone_numbers: Vec<String>,
    job_title: Option<String>,
    customer: String,
    site: Option<String>,
    /// For a key requester, where they are written to.
    key_requester_at: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    departed_at: Option<OffsetDateTime>,
    portal_language: Option<portal::Language>,
    #[serde(with = "time::serde::rfc3339::option")]
    portal_signed_in_at: Option<OffsetDateTime>,
    #[sqlx(skip)]
    addresses: Vec<Address>,
    #[sqlx(skip)]
    portal_identities: Vec<Identity>,
    /// Of the agents, and so not with the rest.
    #[serde(skip)]
    notes: String,
}

/// An address, and when it was theirs.
#[derive(Serialize, sqlx::FromRow)]
struct Address {
    address: String,
    #[serde(with = "time::serde::rfc3339")]
    since: OffsetDateTime,
    /// None while it is.
    #[serde(with = "time::serde::rfc3339::option")]
    until: Option<OffsetDateTime>,
}

/// Who they are at the identity provider for requesters.
#[derive(Serialize, sqlx::FromRow)]
struct Identity {
    issuer: String,
    subject: String,
    linked_by: String,
    #[serde(with = "time::serde::rfc3339")]
    linked_at: OffsetDateTime,
}

/// A message of a ticket of theirs, as the portal shows it.
#[derive(Serialize)]
struct Message {
    #[serde(flatten)]
    message: PortalMessage,
    /// Of one they wrote, what the portal leaves out.
    #[serde(flatten)]
    sent: Option<Sent>,
}

/// How they sent a message.
#[derive(Serialize, sqlx::FromRow)]
struct Sent {
    #[serde(skip)]
    id: Uuid,
    from_name: Option<String>,
    from_address: String,
    subject: String,
}

impl Sent {
    fn told(&self, words: &Words) -> String {
        let from = mailbox(self.from_name.as_deref(), &self.from_address);
        fill(words.sent_from, &[&from, &self.subject])
    }
}

/// An address with the name beside it, if there is one.
fn mailbox(name: Option<&str>, address: &str) -> String {
    match name.map(str::trim) {
        None | Some("") => address.to_owned(),
        Some(name) => format!("{name} <{address}>"),
    }
}

/// A ticket of theirs, as the portal shows it, whose conversation follows it.
#[derive(Serialize)]
struct Ticket {
    number: i64,
    title: String,
    #[serde(with = "time::serde::rfc3339::option")]
    anonymised_at: Option<OffsetDateTime>,
    state: TicketState,
    waiting_reason: Option<WaitingReason>,
    #[serde(serialize_with = "agreed_date_as_written")]
    agreed_date: Option<Date>,
    topic: Option<PerLanguage>,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    updated_at: OffsetDateTime,
}

impl Ticket {
    /// What the portal shows of a ticket. Every field is named, so that one the portal shows later does not
    /// compile until it is here.
    fn told(ticket: PortalTicketDetail) -> Ticket {
        let PortalTicketDetail {
            number,
            title,
            anonymised_at,
            state,
            waiting_reason,
            agreed_date,
            topic,
            created_at,
            updated_at,
            conversation: _,
        } = ticket;
        Ticket {
            number,
            title,
            anonymised_at,
            state,
            waiting_reason,
            agreed_date,
            topic,
            created_at,
            updated_at,
        }
    }
}

/// A message they wrote that no ticket of theirs shows.
#[derive(Serialize, sqlx::FromRow)]
struct Elsewhere {
    /// The ticket it is on, if any.
    ticket_number: Option<i64>,
    #[sqlx(flatten)]
    #[serde(flatten)]
    sent: Sent,
    body: String,
    removed_passages: Vec<i32>,
    automatic: bool,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
}

/// An announcement they were a recipient of.
#[derive(Serialize, sqlx::FromRow)]
struct Announcement {
    subject: String,
    body: String,
    name: Option<String>,
    address: String,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    /// None when it did not leave.
    #[serde(with = "time::serde::rfc3339::option")]
    sent_at: Option<OffsetDateTime>,
}

/// An internal note on a ticket of theirs.
#[derive(sqlx::FromRow)]
struct Note {
    ticket_number: i64,
    author: String,
    body: String,
    removed_passages: Vec<i32>,
    created_at: OffsetDateTime,
    anonymised_at: Option<OffsetDateTime>,
}

/// The ZIP file, of all that is kept at one moment.
async fn zipped(
    db: &PgPool,
    requester: Uuid,
    otherwise: Language,
    limits: FileLimits,
    now: OffsetDateTime,
) -> Result<Vec<Vec<u8>>> {
    let mut tx = one_moment(db).await?;
    limit_each_query(&mut tx, limits.for_the_database).await?;
    require_whole(&mut tx, requester).await?;
    let who = who(&mut tx, requester).await?;
    let language = who.portal_language.map_or(otherwise, Language::from);
    let zone = slas::installation_time_zone(&mut *tx).await?;
    let changed = zone.local(now)?;
    let notes = Page::new(language, zone.clone(), Words::of(language).notes_title);
    let mut files = Files {
        page: Page::new(language, zone, Words::of(language).title),
        data: Json::default(),
        notes,
        noted: false,
        limits,
    };
    files.begin(&who, language, now)?;
    files.theirs(&mut tx, requester).await?;
    files.notes(&mut tx, requester, &who.notes).await?;
    tx.commit().await?;

    let mut named = vec![(PAGE, files.page.end()), (DATA, files.data.end())];
    if files.noted {
        named.push((NOTES, files.notes.end()));
    }
    Ok(zip::stored(named, changed)?)
}

async fn who(db: &mut PgConnection, requester: Uuid) -> Result<Who> {
    let mut who: Who = sqlx::query_as(
        "SELECT r.id, r.name, r.phone_numbers, r.job_title, c.name AS customer, s.name AS site,
                k.contact_address AS key_requester_at, r.created_at, r.departed_at, r.portal_language,
                r.portal_signed_in_at, r.notes
         FROM requesters r JOIN customers c ON c.id = r.customer_id
         LEFT JOIN sites s ON s.id = r.site_id
         LEFT JOIN key_requesters k ON k.requester_id = r.id
         WHERE r.id = $1",
    )
    .bind(requester)
    .fetch_one(&mut *db)
    .await?;
    who.addresses = sqlx::query_as(
        "SELECT address, since, until FROM requester_address_periods
         WHERE requester_id = $1 ORDER BY since, address",
    )
    .bind(requester)
    .fetch_all(&mut *db)
    .await?;
    who.portal_identities = sqlx::query_as(
        "SELECT issuer, subject, linked_by, linked_at FROM requester_identities
         WHERE requester_id = $1 ORDER BY linked_at, issuer",
    )
    .bind(requester)
    .fetch_all(db)
    .await?;
    Ok(who)
}

/// The files as they are written, one thing after the other, so that they are given up as soon as they are too
/// large.
struct Files {
    page: Page,
    data: Json,
    notes: Page,
    /// Whether there is any note.
    noted: bool,
    limits: FileLimits,
}

impl Files {
    /// Fails once the files together are larger than they may be.
    fn within_the_limit(&self) -> Result<()> {
        let most = self.limits.most_bytes;
        if self.page.len() + self.data.0.len() + self.notes.len() <= most {
            return Ok(());
        }
        let instead = match self.limits.by_command {
            true => {
                "the most this command makes: where there is memory for more, say how much with --max-megabytes"
            }
            false => {
                "the most the help desk makes here: whoever runs the help desk can make a larger one with the \
                 command hd requester export"
            }
        };
        let megabytes = most / MEGABYTE;
        rule(format!(
            "the file would be larger than {megabytes} MB, {instead}"
        ))
    }

    fn begin(&mut self, who: &Who, language: Language, now: OffsetDateTime) -> Result<()> {
        self.data.field("made_at", &Instant(now))?;
        self.data.field("language", &language)?;
        self.data.field("requester", who)?;

        let words = self.page.words;
        let page = &mut self.page;
        page.paragraph(&fill(words.made, &[&page.instant(now)?, page.zone_name()]));
        page.section(words.who);
        let mut addresses = Vec::new();
        for Address {
            address,
            since,
            until,
        } in &who.addresses
        {
            let since = page.day_of(*since)?;
            addresses.push(match until {
                Some(until) => fill(
                    words.address_until,
                    &[address, &since, &page.day_of(*until)?],
                ),
                None => fill(words.address_since, &[address, &since]),
            });
        }
        let mut identities = Vec::new();
        for one in &who.portal_identities {
            let linked = page.day_of(one.linked_at)?;
            let told = [&*one.subject, &one.issuer, &one.linked_by, &linked];
            identities.push(fill(words.identity_told, &told));
        }
        let instant = |at: Option<OffsetDateTime>| at.map(|at| page.instant(at)).transpose();
        let one = |value: Option<String>| value.into_iter().collect::<Vec<_>>();
        let chosen = who.portal_language.is_some();
        let details = [
            (words.name, one(who.name.clone())),
            (words.address, addresses),
            (words.phone_numbers, who.phone_numbers.clone()),
            (words.job_title, one(who.job_title.clone())),
            (words.customer, vec![who.customer.clone()]),
            (words.site, one(who.site.clone())),
            (words.key_requester, one(who.key_requester_at.clone())),
            (words.recorded, one(instant(Some(who.created_at))?)),
            (words.departed, one(instant(who.departed_at)?)),
            (
                words.portal_language,
                one(chosen.then(|| words.this_language.to_owned())),
            ),
            (
                words.portal_signed_in,
                one(instant(who.portal_signed_in_at)?),
            ),
            (words.identity, identities),
        ];
        page.details(&details);
        self.within_the_limit()
    }

    /// Their tickets, what else they wrote, and the announcements sent to them.
    async fn theirs(&mut self, tx: &mut Transaction<'_, Postgres>, requester: Uuid) -> Result<()> {
        let words = self.page.words;
        let wrote = crate::anonymising::written_by(tx, requester).await?;
        let mut sent: HashMap<Uuid, Sent> = sqlx::query_as::<_, Sent>(
            "SELECT id, from_name, from_address, subject FROM messages WHERE id = ANY($1)",
        )
        .bind(wrote)
        .fetch_all(&mut **tx)
        .await?
        .into_iter()
        .map(|sent| (sent.id, sent))
        .collect();

        self.page.section(words.tickets);
        self.data.begin_list("tickets");
        let mut tickets = EveryOwn::of(&mut *tx, requester).await?;
        let mut any = false;
        while let Some((own, ticket)) = tickets.next() {
            any = true;
            let anonymised = ticket.anonymised_at.is_some();
            self.begin_ticket(&Ticket::told(ticket))?;
            let mut messages = own.conversation(&mut *tx);
            let mut silent = true;
            while let Some(message) = next_row(&mut messages).await? {
                silent = false;
                let sent = sent.remove(&message.id);
                self.message(&Message { message, sent })?;
            }
            if silent && !anonymised {
                self.page.paragraph(words.no_messages);
            }
            self.data.end_item();
            self.page.end_part();
        }
        self.data.end_list();
        if !any {
            self.page.paragraph(words.no_tickets);
        }

        // Those that no ticket of theirs showed.
        let elsewhere: Vec<Uuid> = sent.into_keys().collect();
        self.data.begin_list("messages_elsewhere");
        if !elsewhere.is_empty() {
            self.page.section(words.elsewhere);
            self.page.paragraph(words.elsewhere_why);
        }
        let mut messages = sqlx::query_as(
            "SELECT m.id, t.number AS ticket_number, m.from_name, m.from_address, m.subject, m.body_text AS body,
                    m.removed_passages, m.automatic, m.created_at
             FROM messages m LEFT JOIN tickets t ON t.id = m.ticket_id
             WHERE m.id = ANY($1) ORDER BY m.created_at, m.id",
        )
        .bind(&elsewhere)
        .fetch(&mut **tx);
        while let Some(message) = next_row::<Elsewhere>(&mut messages).await? {
            self.elsewhere(message)?;
        }
        drop(messages);
        self.data.end_list();

        self.data.begin_list("announcements");
        let mut announcements = sqlx::query_as(
            "SELECT n.subject, n.body, r.name, r.address, n.created_at, m.sent_at
             FROM announcement_recipients r JOIN announcements n ON n.id = r.announcement_id
             LEFT JOIN messages m ON m.announcement_id = r.announcement_id AND m.to_address = r.address
             WHERE r.requester_id = $1
                OR r.requester_id IN (SELECT merged_id FROM requester_merges WHERE kept_id = $1)
             ORDER BY n.created_at, n.id, r.address",
        )
        .bind(requester)
        .fetch(&mut **tx);
        let mut first = true;
        while let Some(announcement) = next_row::<Announcement>(&mut announcements).await? {
            if std::mem::take(&mut first) {
                self.page.section(words.announcements);
            }
            self.announcement(&announcement)?;
        }
        self.data.end_list();
        Ok(())
    }

    /// A ticket, whose messages are to follow ([`Files::message`]) until both files end it.
    fn begin_ticket(&mut self, ticket: &Ticket) -> Result<()> {
        self.data.begin_item(ticket, "conversation")?;
        let words = self.page.words;
        let page = &mut self.page;
        let number = ticket.number.to_string();
        page.part(&match ticket.anonymised_at {
            Some(_) => fill(words.ticket_anonymised, &[&number]),
            None => fill(words.ticket, &[&number, &ticket.title]),
        });
        if let Some(at) = ticket.anonymised_at {
            page.paragraph(&fill(words.gone, &[&page.day_of(at)?]));
        }
        let state = match ticket.agreed_date {
            Some(day) => fill(words.agreed_for, &[&page.day_of_the_week(day)]),
            None => words.state_of(ticket.state, ticket.waiting_reason),
        };
        let topic = ticket.topic.as_ref().and_then(|path| {
            let path = path.get(page.language().tag()).or_else(|| path.get("en"));
            path.cloned()
        });
        page.details(&[
            (words.state, vec![state]),
            (words.topic, topic.into_iter().collect()),
            (words.opened, vec![page.instant(ticket.created_at)?]),
            (words.changed, vec![page.instant(ticket.updated_at)?]),
        ]);
        self.within_the_limit()
    }

    fn message(&mut self, one: &Message) -> Result<()> {
        self.data.item(one)?;
        let words = self.page.words;
        let page = &mut self.page;
        let Message { message, sent } = one;
        let mut by = match (message.anonymised_at, &message.author) {
            (Some(at), _) => fill(words.anonymised, &[&page.day_of(at)?]),
            (None, Some(author)) => author.clone(),
            (None, None) => words.help_desk.to_owned(),
        };
        if message.yours {
            by = fill(words.you, &[&by]);
        }
        if message.direction == Direction::Inbound && message.automatic {
            by = fill(words.automatic, &[&by]);
        }
        let mut by = vec![format!("{by}, {}", page.instant(message.created_at)?)];
        by.extend(sent.as_ref().map(|sent| sent.told(words)));
        match message.anonymised_at {
            Some(at) => page.written(&by, &fill(words.text_gone, &[&page.day_of(at)?]), &[]),
            None => page.written(&by, &message.body, &message.removed_passages),
        }
        self.within_the_limit()
    }

    fn elsewhere(&mut self, mut message: Elsewhere) -> Result<()> {
        removed_passages::show(&mut message.body, &mut message.removed_passages);
        self.data.item(&message)?;
        let words = self.page.words;
        let page = &mut self.page;
        page.part(&match message.ticket_number {
            Some(number) => fill(words.on_ticket, &[&number.to_string()]),
            None => words.on_no_ticket.to_owned(),
        });
        let mut when = page.instant(message.created_at)?;
        if message.automatic {
            when = fill(words.automatic, &[&when]);
        }
        let by = [when, message.sent.told(words)];
        page.written(&by, &message.body, &message.removed_passages);
        page.end_part();
        self.within_the_limit()
    }

    fn announcement(&mut self, announcement: &Announcement) -> Result<()> {
        self.data.item(announcement)?;
        let words = self.page.words;
        let page = &mut self.page;
        page.part(&announcement.subject);
        let (when, at) = match announcement.sent_at {
            Some(at) => (words.announced, at),
            None => (words.not_sent, announcement.created_at),
        };
        let to = mailbox(announcement.name.as_deref(), &announcement.address);
        let by = fill(when, &[&page.instant(at)?, &to]);
        page.written(&[by], &announcement.body, &[]);
        page.end_part();
        self.within_the_limit()
    }

    /// The internal notes about them, `about`, and on every ticket of theirs, a parent too.
    async fn notes(&mut self, db: &mut PgConnection, requester: Uuid, about: &str) -> Result<()> {
        let words = self.notes.words;
        self.notes.warning(words.notes_warning);
        if !about.is_empty() {
            self.noted = true;
            self.notes.part(words.notes_about);
            self.notes.text(about, &[]);
            self.notes.end_part();
        }
        let mut notes = sqlx::query_as(
            "SELECT t.number AS ticket_number, coalesce(a.name, ad.name) AS author, n.body,
                    n.removed_passages, n.created_at, n.anonymised_at
             FROM notes n JOIN tickets t ON t.id = n.ticket_id
             LEFT JOIN agents a ON a.id = n.author_id LEFT JOIN addons ad ON ad.id = n.addon_id
             WHERE t.requester_id = $1 ORDER BY t.number, n.created_at, n.id",
        )
        .bind(requester)
        .fetch(db);
        let mut on = None;
        while let Some(mut note) = next_row::<Note>(&mut notes).await? {
            removed_passages::show(&mut note.body, &mut note.removed_passages);
            let page = &mut self.notes;
            if on != Some(note.ticket_number) {
                if on.is_some() {
                    page.end_part();
                }
                page.part(&fill(words.notes_on, &[&note.ticket_number.to_string()]));
                on = Some(note.ticket_number);
            }
            let by = [format!(
                "{}, {}",
                note.author,
                page.instant(note.created_at)?
            )];
            match note.anonymised_at {
                Some(at) => page.written(&by, &fill(words.text_gone, &[&page.day_of(at)?]), &[]),
                None => page.written(&by, &note.body, &note.removed_passages),
            }
            self.noted = true;
            self.within_the_limit()?;
        }
        if on.is_some() {
            self.notes.end_part();
        }
        self.within_the_limit()
    }
}

/// An instant as the API writes it.
#[derive(Serialize)]
#[serde(transparent)]
struct Instant(#[serde(with = "time::serde::rfc3339")] OffsetDateTime);

/// The JSON file as it is written: an object, whose lists are written an item at a time.
#[derive(Default)]
struct Json(Vec<u8>);

impl Json {
    /// What stands before whatever comes next: `{` or `[` at the start, a comma after something else.
    fn next(&mut self) {
        match self.0.last() {
            None => self.0.push(b'{'),
            Some(b'[') => {}
            Some(_) => self.0.push(b','),
        }
    }

    fn name(&mut self, name: &'static str) {
        self.next();
        self.0.extend(format!("\n\"{name}\":").as_bytes());
    }

    fn field(&mut self, name: &'static str, value: &impl Serialize) -> Result<()> {
        self.name(name);
        Ok(serde_json::to_writer(&mut self.0, value)?)
    }

    fn begin_list(&mut self, name: &'static str) {
        self.name(name);
        self.0.push(b'[');
    }

    fn item(&mut self, item: &impl Serialize) -> Result<()> {
        self.next();
        self.0.push(b'\n');
        Ok(serde_json::to_writer(&mut self.0, item)?)
    }

    fn end_list(&mut self) {
        self.0.push(b']');
    }

    /// Begins the object `item`, whose last field is the list `name`, until [`Json::end_item`].
    fn begin_item(&mut self, item: &impl Serialize, name: &'static str) -> Result<()> {
        self.item(item)?;
        // Its closing brace, which comes after the list.
        self.0.pop();
        self.begin_list(name);
        Ok(())
    }

    fn end_item(&mut self) {
        self.end_list();
        self.0.push(b'}');
    }

    fn end(mut self) -> Vec<u8> {
        self.0.extend(b"\n}\n");
        self.0
    }
}
