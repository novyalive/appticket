//! Add-ons (ADR 0005): their registration, the events the core records and delivers to them,
//! signed with a secret shared with each add-on, and the tokens they use to call the core.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::clock::Clock;
use crate::connection_failure::of_no_answer;
use crate::error::{Error, Result, rule};
use crate::faults::{self, Attempted, EndedBy};
use crate::roles::Permission;
use crate::security_record::{self, Concerned, Recording, What};

pub mod removal;
pub mod token;

/// Event kinds the core records.
pub const EVENT_KINDS: &[&str] = &[MESSAGE_RECEIVED, TICKET_OPENED, TICKET_STATE_CHANGED];
/// A message arrived and was routed to a ticket or to the inbox.
pub const MESSAGE_RECEIVED: &str = "message.received";
/// An agent opened a ticket, by hand or from an inbox message, or an add-on opened one.
pub const TICKET_OPENED: &str = "ticket.opened";
/// A ticket's state changed: [`crate::tickets::TicketStateChanged`].
pub const TICKET_STATE_CHANGED: &str = "ticket.state_changed";

/// What an add-on's token may do.
pub const SCOPES: &[&str] = &[
    DIRECTORY_READ,
    TICKETS_READ,
    PROPOSALS_WRITE,
    CATALOG_WRITE,
    TICKETS_WRITE,
    NAMES_WRITE,
    CONFLICTS_WRITE,
    REMOTE_SESSIONS_WRITE,
];
/// Read customers and their assets.
pub const DIRECTORY_READ: &str = "directory:read";
/// Read tickets.
pub const TICKETS_READ: &str = "tickets:read";
/// Make proposals.
pub const PROPOSALS_WRITE: &str = "proposals:write";
/// Create, update and retire the assets the add-on is the source of.
pub const CATALOG_WRITE: &str = "catalog:write";
/// Open tickets without a requester, add notes to tickets and resolve the tickets it opened.
pub const TICKETS_WRITE: &str = "tickets:write";
/// Replace the name list of the add-on's system, which customers' external references are
/// picked from.
pub const NAMES_WRITE: &str = "names:write";
/// Replace the list of conflicts the add-on reports, which those who manage add-ons read in its
/// state.
pub const CONFLICTS_WRITE: &str = "conflicts:write";
/// Say that a remote session the add-on opened has ended.
pub const REMOTE_SESSIONS_WRITE: &str = "remote_sessions:write";

/// How long an event waits to be delivered, from when it was made: then it is attempted no more, is
/// removed and counts as ended undelivered for the add-ons that did not get it ([`removal`]). It is
/// counted by the core's clock from the event's `created_at`, which the database's clock says.
const KEPT: time::Duration = time::Duration::days(30);

/// The failed attempts of a delivery that each have a line in the log. Of those after, only the first
/// for each add-on in a round has one ([`deliver_due`]).
const ATTEMPTS_LOGGED: i32 = 12;

/// The longest wait before another attempt at an event the add-on refused, and at one it did not answer,
/// nor any other of the add-on's meanwhile. The second is short, so that an add-on that is back soon
/// gets what waited for it.
const LONGEST_WAIT_REFUSED: f64 = 3600.0;
const LONGEST_WAIT_UNANSWERED: f64 = 300.0;

/// How long to wait after `failures` failed attempts in a row: 30 seconds, then twice as long each
/// time, up to `longest` seconds.
fn wait_after(failures: i32, longest: f64) -> time::Duration {
    let doubled = 30.0 * 2f64.powi((failures - 1).clamp(0, 20));
    time::Duration::seconds_f64(doubled.min(longest))
}

/// Header names of an event delivery.
pub const HEADER_EVENT_ID: &str = "hd-event-id";
pub const HEADER_TIMESTAMP: &str = "hd-timestamp";
pub const HEADER_SIGNATURE: &str = "hd-signature";

/// The credentials of an add-on, shown once: when it is registered, and when it is issued new
/// ones.
#[derive(Debug)]
pub struct Registered {
    pub id: Uuid,
    /// For the add-on's calls to the core: `Authorization: Bearer <token>`.
    pub token: String,
    /// To check the signature of the events it receives.
    pub event_secret: String,
}

pub fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// An add-on's URL as the core keeps it: http or https, without a trailing slash, since the core
/// appends `/events` and `/assets/…` to it. A refusal does not repeat it, as it may hold a password.
fn addon_url(url: &str) -> Result<String> {
    let Ok(parsed) = url::Url::parse(url) else {
        return rule(format!(
            "an add-on's URL must be a whole one, such as https://addon.example.com; {ESCAPE}"
        ));
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return rule("an add-on's URL must use http or https");
    }
    if security_record::at_after_the_host(&parsed) {
        return rule(format!(
            "an add-on's URL cannot have an @ after its host; {ESCAPE}"
        ));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

/// How to write what ends a user name or password too early.
const ESCAPE: &str =
    "in a user name or a password, write / as %2F, \\ as %5C, ? as %3F, # as %23 and @ as %40";

/// The names an add-on is known by.
#[derive(sqlx::FromRow)]
struct Names {
    id: Uuid,
    name: String,
    display_name: Option<String>,
}

/// The names of every add-on, those switched off included, by registered name. Giving a display
/// name and registering an add-on take their turn here, each until its transaction ends, so that
/// no two add-ons come to have one name at the same moment. The turn is taken before the add-on's
/// row, and nothing that holds an add-on's row waits for it; the longest it is kept is for a change
/// of that add-on's URL or secrets, which waits for a delivery under way
/// ([`retry_undelivered`]).
async fn lock_names(tx: &mut Transaction<'_, Postgres>) -> Result<Vec<Names>> {
    sqlx::query("SELECT pg_advisory_xact_lock($1, 0)")
        .bind(crate::advisory_locks::ADDON_NAMES)
        .execute(&mut **tx)
        .await?;
    Ok(
        sqlx::query_as("SELECT id, name, display_name FROM addons ORDER BY name")
            .fetch_all(&mut **tx)
            .await?,
    )
}

/// Whether two names of add-ons read the same, case aside. Compared here and not in the database,
/// whose locale may know the letters of ASCII alone. Through upper case and back, so that letters
/// with more than one lower case, or an upper case of several letters, are the same too.
fn read_the_same(one: &str, other: &str) -> bool {
    let folded = |name: &str| name.to_lowercase().to_uppercase().to_lowercase();
    folded(one) == folded(other)
}

/// Registers an add-on, unless its name is that of another or reads as the display name another
/// one shows. Its token is refused from `token_ends_at` on, if it has an end. Only an Administrator
/// does it, or the command line; no route reaches it.
pub async fn register(
    db: &PgPool,
    recording: Recording<'_>,
    name: &str,
    url: &str,
    events: &[String],
    scopes: &[String],
    token_ends_at: Option<OffsetDateTime>,
) -> Result<Registered> {
    let by = recording.by;
    by.grant().require_administrator("register an add-on")?;
    let now = recording.clock.now();
    token::check_end(token_ends_at, now)?;
    let url = addon_url(url)?;
    if let Some(kind) = events.iter().find(|k| !EVENT_KINDS.contains(&k.as_str())) {
        return rule(format!("unknown event kind {kind:?}"));
    }
    if let Some(scope) = scopes.iter().find(|s| !SCOPES.contains(&s.as_str())) {
        return rule(format!("unknown scope {scope:?}"));
    }
    let mut tx = db.begin().await?;
    let addons = lock_names(&mut tx).await?;
    if addons.iter().any(|a| a.name == name) {
        return rule(format!("there is already an add-on called {name}"));
    }
    for other in &addons {
        if let Some(shown) = &other.display_name
            && read_the_same(shown, name)
        {
            return rule(format!(
                "the add-on {} already shows {} as its display name: register this one under \
                 another name, so that agents tell the two apart",
                other.name,
                crate::live_details::quoted(shown)
            ));
        }
    }
    let registered = Registered {
        id: Uuid::new_v4(),
        token: crate::secret::random(),
        event_secret: crate::secret::random(),
    };
    sqlx::query(
        "INSERT INTO addons (id, name, url, event_secret, token_hash, events, scopes,
                             token_made_at, token_made_before_upgrade, token_ends_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, false, $9)",
    )
    .bind(registered.id)
    .bind(name)
    .bind(&url)
    .bind(&registered.event_secret)
    .bind(token_hash(&registered.token))
    .bind(events)
    .bind(scopes)
    .bind(now)
    .bind(token_ends_at)
    .execute(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.constraint() == Some("addons_name_check") => Error::Rule(
            "an add-on's name is 2 to 40 lowercase letters, digits or dashes, starting with a letter"
                .into(),
        ),
        other => other.into(),
    })?;
    let what = What::AddonRegistered {
        url: &url,
        events,
        scopes,
        token_ends_at,
    };
    let entry =
        security_record::write(&mut *tx, recording, what, &concerned(registered.id, name)).await?;
    tx.commit().await?;
    entry.log();
    Ok(registered)
}

/// The add-on `id`, registered as `name`, as an entry of the activity record concerns it.
fn concerned(id: Uuid, name: &str) -> Concerned {
    Concerned::Addon {
        id,
        name: name.to_owned(),
    }
}

/// An add-on as a change finds it.
#[derive(sqlx::FromRow)]
struct Held {
    id: Uuid,
    url: String,
    enabled: bool,
}

/// The add-on called `name`, its row held until the transaction ends, so that the entry of a change
/// says what that change found. Events are recorded for it meanwhile.
async fn hold(tx: &mut Transaction<'_, Postgres>, name: &str) -> Result<Held> {
    sqlx::query_as("SELECT id, url, enabled FROM addons WHERE name = $1 FOR NO KEY UPDATE")
        .bind(name)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound("add-on"))
}

/// Switches an add-on on or off. While it is off its token is refused and its events wait. One that did not
/// answer has no fault once it is off.
pub async fn set_enabled(
    db: &PgPool,
    recording: Recording<'_>,
    name: &str,
    enabled: bool,
) -> Result<()> {
    recording.by.grant().require(Permission::ManageAddons)?;
    let mut tx = db.begin().await?;
    let addon = hold(&mut tx, name).await?;
    if addon.enabled == enabled {
        return Ok(());
    }
    // Switched on, it is tried at once, also if it did not answer before.
    sqlx::query(
        "UPDATE addons SET enabled = $2, deliveries_unanswered = 0, deliveries_held_until = NULL
         WHERE id = $1",
    )
    .bind(addon.id)
    .bind(enabled)
    .execute(&mut *tx)
    .await?;
    let what = What::AddonSwitched { on: enabled };
    let concerned = concerned(addon.id, name);
    let entry = security_record::write(&mut *tx, recording, what, &concerned).await?;
    let ended = if enabled {
        None
    } else {
        let addon = Attempted::Deliveries(addon.id);
        let by = EndedBy::SwitchedOff;
        faults::end(&mut tx, recording.clock, addon, &concerned, by).await?
    };
    tx.commit().await?;
    security_record::log([Some(entry), ended].into_iter().flatten());
    Ok(())
}

/// Makes the add-on's undelivered events due at once, with their failed attempts forgotten: they
/// failed at the URL or with the event secret the add-on had before, and would otherwise wait out
/// their delay. A delivery in flight keeps its row locked while it sends ([`deliver_due`] selects
/// it FOR UPDATE), so the reset waits for it: the command or the request that changes the add-on
/// can take up to the delivery's timeout (10 seconds).
async fn retry_undelivered(tx: &mut Transaction<'_, Postgres>, addon: Uuid) -> Result<()> {
    sqlx::query(
        "UPDATE event_deliveries SET attempts = 0, last_error = NULL, next_attempt_at = NULL
         WHERE addon_id = $1 AND delivered_at IS NULL",
    )
    .bind(addon)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "UPDATE addons SET deliveries_unanswered = 0, deliveries_held_until = NULL WHERE id = $1",
    )
    .bind(addon)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Changes where the core reaches an add-on, for its events and the reads of live details, from
/// the next one on. Its undelivered events are retried there at once, and its token and event
/// secret stay as they are. The URL it has already only has them retried. Only an Administrator does
/// it, or the command line.
pub async fn set_url(db: &PgPool, recording: Recording<'_>, name: &str, url: &str) -> Result<()> {
    let by = recording.by;
    by.grant()
        .require_administrator("change the URL of an add-on")?;
    let url = addon_url(url)?;
    let mut tx = db.begin().await?;
    let addon = hold(&mut tx, name).await?;
    let entry = if addon.url == url {
        None
    } else {
        sqlx::query("UPDATE addons SET url = $2 WHERE id = $1")
            .bind(addon.id)
            .bind(&url)
            .execute(&mut *tx)
            .await?;
        let what = What::AddonUrlChanged {
            before: &addon.url,
            after: &url,
        };
        let concerned = concerned(addon.id, name);
        Some(security_record::write(&mut *tx, recording, what, &concerned).await?)
    };
    retry_undelivered(&mut tx, addon.id).await?;
    tx.commit().await?;
    security_record::log(entry);
    Ok(())
}

/// The longest display name an add-on gives, in characters once trimmed.
pub const MAX_DISPLAY_NAME: usize = 50;

/// Keeps the name of its system the add-on `addon` gives, as it is written, such as
/// "MeshCentral", which agents read wherever it is named: trimmed, at most [`MAX_DISPLAY_NAME`]
/// characters and without control characters. An empty one, or none, means it gives none, and
/// agents read its registered name. One that reads as the registered name or the display name of
/// another add-on is refused; the one the add-on has already is not checked again, so that add-ons
/// that read the same since before this rule go on giving theirs at every start.
pub async fn set_display_name(
    db: &PgPool,
    recording: Recording<'_>,
    addon: Uuid,
    display_name: Option<&str>,
) -> Result<()> {
    let display_name = match display_name.map(str::trim).filter(|n| !n.is_empty()) {
        None => None,
        Some(given) => Some(crate::name_lists::trimmed(given, MAX_DISPLAY_NAME, || {
            format!("the display name {}", crate::live_details::quoted(given))
        })?),
    };
    let mut tx = db.begin().await?;
    let addons = lock_names(&mut tx).await?;
    let before = addons
        .iter()
        .find(|a| a.id == addon)
        .ok_or(Error::NotFound("add-on"))?;
    if before.display_name.as_deref() == display_name {
        return Ok(());
    }
    if let Some(given) = display_name
        && let Some(other) = addons.iter().find(|a| {
            a.id != addon
                && (read_the_same(&a.name, given)
                    || a.display_name
                        .as_deref()
                        .is_some_and(|shown| read_the_same(shown, given)))
        })
    {
        return rule(format!(
            "the add-on {} already has the name {}: give one that tells the two apart",
            other.name,
            crate::live_details::quoted(given)
        ));
    }
    sqlx::query("UPDATE addons SET display_name = $2 WHERE id = $1")
        .bind(addon)
        .bind(display_name)
        .execute(&mut *tx)
        .await?;
    let what = What::AddonDisplayNameChanged {
        before: before.display_name.as_deref(),
        after: display_name,
    };
    let concerned = concerned(addon, &before.name);
    security_record::record_and_commit(tx, recording, what, &concerned).await
}

/// The display names add-ons gave, by their names; an add-on that gave none is not there.
pub async fn display_names(db: &PgPool) -> Result<std::collections::HashMap<String, String>> {
    let given: Vec<(String, String)> =
        sqlx::query_as("SELECT name, display_name FROM addons WHERE display_name IS NOT NULL")
            .fetch_all(db)
            .await?;
    Ok(given.into_iter().collect())
}

/// The SQL sub-select of the display name the add-on whose name is in the column `$name` gave, null
/// when it gave none; [`shown_name`] then gives what agents read. Its alias, `named_addon`, shadows
/// none of the query it is put into. Expands to a literal, to put into `concat!`.
macro_rules! display_name_of {
    ($name:literal) => {
        concat!(
            "(SELECT named_addon.display_name FROM addons named_addon WHERE named_addon.name = ",
            $name,
            ")"
        )
    };
}
pub(crate) use display_name_of;

/// The name agents read for the add-on `name`, in the core's sentences to them, when it gave
/// `display_name`: that one, else `name` as registered. The UI writes the registered name with a
/// capital letter instead.
pub fn shown_name<'a>(name: &'a str, display_name: Option<&'a str>) -> &'a str {
    display_name.unwrap_or(name)
}

/// [`shown_name`] for the add-on `name`, read from the database.
pub async fn read_shown_name<'e>(db: impl sqlx::PgExecutor<'e>, name: &str) -> Result<String> {
    let given: Option<String> =
        sqlx::query_scalar("SELECT display_name FROM addons WHERE name = $1")
            .bind(name)
            .fetch_optional(db)
            .await?
            .flatten();
    Ok(shown_name(name, given.as_deref()).to_owned())
}

/// Issues an add-on a new token and a new event secret, shown once: its old token is refused
/// from then on, and its undelivered events, retried at once, go out signed with the new event
/// secret, as do the core's reads of its live details. The new token is refused from `token_ends_at`
/// on, if it has an end, whatever that of the old one was. Only an Administrator does it, or the command
/// line; no route reaches it.
pub async fn new_token(
    db: &PgPool,
    recording: Recording<'_>,
    name: &str,
    token_ends_at: Option<OffsetDateTime>,
) -> Result<Registered> {
    let by = recording.by;
    by.grant()
        .require_administrator("issue an add-on a new token")?;
    token::check_end(token_ends_at, recording.clock.now())?;
    let mut tx = db.begin().await?;
    let (id, untold_end): (Uuid, Option<OffsetDateTime>) = sqlx::query_as(
        "SELECT id, CASE WHEN NOT token_end_recorded THEN token_ends_at END
         FROM addons WHERE name = $1 FOR NO KEY UPDATE",
    )
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(Error::NotFound("add-on"))?;
    // Read once the add-on is held, which can take a while.
    let now = recording.clock.now();
    // As when the core was stopped while the old one ended: nothing would say so once the new one is in its place.
    let ended = match untold_end {
        Some(at) if at <= now => {
            Some(token::record_end(&mut tx, recording.clock, id, name.to_owned(), at).await?)
        }
        _ => None,
    };
    let token = crate::secret::random();
    let event_secret = crate::secret::random();
    sqlx::query(
        "UPDATE addons SET token_hash = $2, event_secret = $3, token_made_at = $4,
                token_made_before_upgrade = false, token_last_used_at = NULL, token_ends_at = $5,
                token_end_recorded = false
         WHERE id = $1",
    )
    .bind(id)
    .bind(token_hash(&token))
    .bind(&event_secret)
    .bind(now)
    .bind(token_ends_at)
    .execute(&mut *tx)
    .await?;
    let what = What::AddonSecretsIssued { token_ends_at };
    let entry = security_record::write(&mut *tx, recording, what, &concerned(id, name)).await?;
    retry_undelivered(&mut tx, id).await?;
    tx.commit().await?;
    security_record::log(ended.into_iter().chain([entry]));
    Ok(Registered {
        id,
        token,
        event_secret,
    })
}

/// An add-on as the command line and those who manage add-ons see it; never its secrets.
#[derive(Debug, serde::Serialize, utoipa::ToSchema, sqlx::FromRow)]
pub struct AddonRow {
    pub name: String,
    /// The name of its system it gave, as agents read it, such as "MeshCentral"; none until it
    /// gives one, and agents then read its name.
    pub display_name: Option<String>,
    pub url: String,
    /// Event kinds it receives.
    pub events: Vec<String>,
    /// What its token may do.
    pub scopes: Vec<String>,
    pub enabled: bool,
    /// Events not yet delivered: retried, or waiting while the add-on is switched off, until 30 days
    /// after they were made.
    pub pending: i64,
    /// Undelivered events whose delivery has failed at least once.
    pub failing: i64,
    /// Why the latest failed delivery failed.
    pub last_error: Option<String>,
    /// Events that ended undelivered: not delivered to the add-on within 30 days of when they were
    /// made, and removed.
    pub ended_undelivered: i64,
    /// Since when they are counted: when the first of them ended; none while there is none.
    #[serde(with = "time::serde::rfc3339::option")]
    pub ended_undelivered_since: Option<OffsetDateTime>,
    /// Since when the add-on does not answer, as the activity record tells it: the first attempt that it
    /// did not answer, once there were three in a row over 15 seconds or more. None while it answers or is
    /// switched off.
    #[serde(with = "time::serde::rfc3339::option")]
    pub not_answering_since: Option<OffsetDateTime>,
    /// The age of its token, and its end if it has one.
    #[sqlx(flatten)]
    pub token: token::State,
}

/// An add-on with its state, as those who manage add-ons see it: its deliveries, the names of its
/// system no external reference covers and the conflicts it reports.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AddonState {
    #[serde(flatten)]
    pub addon: AddonRow,
    /// The name list the add-on last sent, with the names no external reference covers; none
    /// until it sends one.
    pub names: Option<crate::name_lists::NameListState>,
    /// The conflicts the add-on last reported; none until it reports any.
    pub conflicts: Option<crate::conflicts::ConflictList>,
}

/// Every add-on with its deliveries and the age of its token, as it is at `now`.
pub async fn list(db: &PgPool, now: OffsetDateTime) -> Result<Vec<AddonRow>> {
    Ok(sqlx::query_as(
        "SELECT a.name, a.display_name, a.url, a.events, a.scopes, a.enabled,
                (SELECT count(*) FROM event_deliveries d
                 WHERE d.addon_id = a.id AND d.delivered_at IS NULL) AS pending,
                (SELECT count(*) FROM event_deliveries d
                 WHERE d.addon_id = a.id AND d.delivered_at IS NULL AND d.attempts > 0) AS failing,
                (SELECT d.last_error FROM event_deliveries d
                 WHERE d.addon_id = a.id AND d.delivered_at IS NULL AND d.last_error IS NOT NULL
                 ORDER BY d.next_attempt_at DESC NULLS LAST LIMIT 1) AS last_error,
                a.ended_undelivered, a.ended_undelivered_since,
                (SELECT min(f.failing_since) FROM faults f
                 WHERE (f.of, f.which) = ('addon', a.id::text) AND f.began_at IS NOT NULL)
                    AS not_answering_since,
                a.token_made_at AS made_at, a.token_made_before_upgrade AS made_before_upgrade,
                a.token_last_used_at AS last_used_at, a.token_ends_at AS ends_at,
                CASE WHEN a.token_ends_at <= $1 THEN 'ended'
                     WHEN a.token_ends_at <= $2 THEN 'ends_soon'
                     WHEN retention_passed(a.token_made_at, $3, $1) THEN 'old' END AS notice
         FROM addons a ORDER BY a.name",
    )
    .bind(now)
    .bind(now + token::ENDS_SOON)
    .bind(token::OLD_AFTER_MONTHS)
    .fetch_all(db)
    .await?)
}

/// Every add-on with its deliveries and its state.
pub async fn states(db: &PgPool, now: OffsetDateTime) -> Result<Vec<AddonState>> {
    let addons = list(db, now).await?;
    let mut names = crate::name_lists::states(db).await?;
    let mut conflicts = crate::conflicts::lists(db).await?;
    Ok(addons
        .into_iter()
        .map(|addon| AddonState {
            names: names.remove(&addon.name),
            conflicts: conflicts.remove(&addon.name),
            addon,
        })
        .collect())
}

/// The order of add-ons for live details: when two add-ons of an asset give the same standard
/// measure, agents read the value of the one that comes first, unless it is old and a later one's
/// is current (ADR 0018). The add-ons in the order set last, then those it does not name,
/// registered since, in the order of registration; every add-on once.
pub async fn live_details_order(db: impl sqlx::PgExecutor<'_>) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT a.name FROM addons a, installation_settings s
         ORDER BY array_position(s.live_details_order, a.name) NULLS LAST, a.created_at, a.name",
    )
    .fetch_all(db)
    .await?)
}

/// Sets the order of add-ons for live details: every add-on, each once. An order that names an
/// add-on that does not exist, names one twice or leaves one out, as when one was registered
/// after the list it was made from was read, is refused. Of two orders set at once, the one set
/// last stays: the setting is locked while it is checked and changed. The order that agents' live details
/// follow already changes nothing, also while none was ever set.
pub async fn set_live_details_order(
    db: &PgPool,
    recording: Recording<'_>,
    order: &[String],
) -> Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query("SELECT 1 FROM installation_settings FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let addons: Vec<String> = sqlx::query_scalar("SELECT name FROM addons ORDER BY created_at")
        .fetch_all(&mut *tx)
        .await?;
    let mut named = std::collections::HashSet::new();
    for name in order {
        if !addons.contains(name) {
            return rule(format!(
                "the order names {}, which is no add-on: reload the add-ons and list each of them \
                 once",
                crate::live_details::quoted(name)
            ));
        }
        if !named.insert(name) {
            let addon = read_shown_name(&mut *tx, name).await?;
            return rule(format!(
                "the order names the add-on {addon} twice: list each add-on once"
            ));
        }
    }
    if let Some(left_out) = addons.iter().find(|name| !named.contains(name)) {
        let left_out = read_shown_name(&mut *tx, left_out).await?;
        return rule(format!(
            "the order leaves out the add-on {left_out}: reload the add-ons, as one may have been \
             registered since, and list each of them once"
        ));
    }
    let before = live_details_order(&mut *tx).await?;
    if before == order {
        return Ok(());
    }
    sqlx::query("UPDATE installation_settings SET live_details_order = $1")
        .bind(order)
        .execute(&mut *tx)
        .await?;
    let what = What::LiveDetailsOrderChanged {
        before: &before,
        after: order,
    };
    security_record::record_and_commit(tx, recording, what, &Concerned::LiveDetailsOrder).await
}

/// Records an event in the caller's transaction, for every add-on that receives its kind, also one
/// switched off, for which it waits. With none, nothing is stored. One statement does both, so that
/// the add-ons there are when the event is stored are those it is stored for: with one being registered
/// meanwhile, it is never stored for nobody.
pub async fn emit(tx: &mut Transaction<'_, Postgres>, kind: &str, data: Value) -> Result<()> {
    debug_assert!(EVENT_KINDS.contains(&kind), "unknown event kind {kind}");
    sqlx::query(
        "WITH receiving AS (
             SELECT id FROM addons WHERE $2 = ANY(events)
         ), event AS (
             INSERT INTO events (id, kind, data)
             SELECT $1, $2, $3 WHERE EXISTS (SELECT 1 FROM receiving) RETURNING id
         )
         INSERT INTO event_deliveries (event_id, addon_id)
         SELECT event.id, receiving.id FROM event, receiving",
    )
    .bind(Uuid::new_v4())
    .bind(kind)
    .bind(&data)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// The body of an event delivery.
#[derive(Debug, Serialize)]
pub struct Envelope<'a> {
    pub id: Uuid,
    pub kind: &'a str,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    pub data: &'a Value,
}

/// `sha256=<hex>` of HMAC-SHA-256 over `<timestamp>.<body>` with the add-on's secret.
pub fn signature(secret: &str, timestamp: u64, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC takes any key");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// An add-on to ask about an asset, for its live details or a link to it, with the reference it
/// knows the asset by.
/// Not `Debug`: it holds the add-on's event secret.
#[derive(Clone, sqlx::FromRow)]
pub struct ToAsk {
    pub asset_id: Uuid,
    pub addon: String,
    /// The display name the add-on gave, if any, which agents read in place of its name.
    pub display_name: Option<String>,
    pub url: String,
    pub event_secret: String,
    /// A switched-off add-on is not asked: its details are unavailable.
    pub enabled: bool,
    pub reference: String,
}

/// Sends the add-on `one` a request about the asset it knows by its reference: `method` to
/// `<url>/assets/<reference>`, then `path_after_asset` if any, with `body` as JSON if any. The path
/// after the asset is one segment the core fixes, such as `remote-access`, with nothing to
/// percent-encode, so that it is sent as it is signed. It is
/// signed as event deliveries are, with the add-on's event secret, over what is sent in place of
/// the body alone: the method, a space, the path from `/assets/` with the reference as it is, not
/// percent-encoded, and with a body a line feed and the body, such as `GET /assets/<reference>`
/// for live details ([`send_signed`]). The answer's body is still to be read.
pub(crate) async fn send(
    client: &reqwest::Client,
    one: &ToAsk,
    method: reqwest::Method,
    path_after_asset: Option<&'static str>,
    body: Option<Vec<u8>>,
) -> anyhow::Result<reqwest::Response> {
    let mut path = vec!["assets", one.reference.as_str()];
    path.extend(path_after_asset);
    send_signed(client, &one.url, &one.event_secret, method, &path, body).await
}

/// Sends an add-on at `addon_url` `method` to the path of `segments` under that URL, each
/// percent-encoded as one segment, with `body` as JSON if any, signed with its `event_secret` over
/// the method, a space and the path with the segments as they are, not percent-encoded, then with
/// a body a line feed and the body: `GET /assets` for the bulk read of asset states. The answer's
/// body is still to be read.
pub(crate) async fn send_signed(
    client: &reqwest::Client,
    addon_url: &str,
    event_secret: &str,
    method: reqwest::Method,
    segments: &[&str],
    body: Option<Vec<u8>>,
) -> anyhow::Result<reqwest::Response> {
    use anyhow::Context;
    let mut url = url::Url::parse(addon_url).context("the add-on's URL")?;
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("the add-on's URL cannot have a path"))?
        .pop_if_empty()
        .extend(segments);
    let mut signed = format!("{method} /{}", segments.join("/")).into_bytes();
    if let Some(body) = &body {
        signed.push(b'\n');
        signed.extend_from_slice(body);
    }
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut request = client
        .request(method, url)
        .header(reqwest::header::ACCEPT, "application/json")
        .header(HEADER_TIMESTAMP, timestamp.to_string())
        .header(
            HEADER_SIGNATURE,
            signature(event_secret, timestamp, &signed),
        );
    if let Some(body) = body {
        request = request
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
    }
    Ok(request.send().await?)
}

/// The body of an add-on's answer; one larger than `max` bytes is an error, and is not read on.
pub(crate) async fn read_answer(
    mut response: reqwest::Response,
    max: usize,
) -> anyhow::Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > max {
            anyhow::bail!("the answer is larger than {max} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Why what an add-on gave is not a URL an agent's browser goes to. It never holds the URL, which
/// may be a link that must not reach the log.
pub(crate) enum NotWebUrl {
    TooLong,
    NotUrl,
    NotHttp,
}

/// `given`, trimmed, parsed as a URL an agent's browser goes to: `http` or `https`, of at most
/// `max` characters as given.
pub(crate) fn web_url(given: &str, max: usize) -> std::result::Result<url::Url, NotWebUrl> {
    let given = given.trim();
    if given.chars().count() > max {
        return Err(NotWebUrl::TooLong);
    }
    let parsed = url::Url::parse(given).map_err(|_| NotWebUrl::NotUrl)?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(NotWebUrl::NotHttp);
    }
    Ok(parsed)
}

/// The client the core calls add-ons with, for every call to them. It follows no redirect: an
/// add-on is called at the URL it is registered at, which the signature is for.
pub fn http_client() -> anyhow::Result<reqwest::Client> {
    crate::http_client::http_client()
}

/// Delivers due events every `interval`, forever.
pub async fn deliver(db: PgPool, client: reqwest::Client, clock: Clock, interval: Duration) {
    loop {
        match deliver_due(&db, &client, &clock).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(events = n, "delivered events to add-ons"),
            Err(error) => tracing::warn!(error = format!("{error:#}"), "delivering events failed"),
        }
        tokio::time::sleep(interval).await;
    }
}

#[derive(sqlx::FromRow)]
struct Due {
    event_id: Uuid,
    addon_id: Uuid,
    addon: String,
    url: String,
    event_secret: String,
    attempts: i32,
    /// How many events in a row the add-on had not answered.
    unanswered: i32,
}

/// Keeps that the add-on of `due` answered, or that it did not and so none of its events is tried for a
/// while; not when another delivery has said so meanwhile, nor when the add-on was given another URL or
/// other secrets, or was switched on, all of which have it tried at once. Outside the transaction of the
/// delivery: whoever changes the add-on holds it and waits for its deliveries.
async fn note_answered(
    db: &PgPool,
    due: &Due,
    answered: bool,
    now: OffsetDateTime,
) -> sqlx::Result<()> {
    if answered && due.unanswered == 0 {
        return Ok(());
    }
    let unanswered = if answered { 0 } else { due.unanswered + 1 };
    let held_until = (!answered).then(|| now + wait_after(unanswered, LONGEST_WAIT_UNANSWERED));
    sqlx::query(
        "UPDATE addons SET deliveries_unanswered = $4, deliveries_held_until = $5
         WHERE id = $1 AND url = $2 AND event_secret = $3 AND deliveries_unanswered = $6",
    )
    .bind(due.addon_id)
    .bind(&due.url)
    .bind(&due.event_secret)
    .bind(unanswered)
    .bind(held_until)
    .bind(due.unanswered)
    .execute(db)
    .await?;
    Ok(())
}

/// Whether an event waits to be delivered to `addon`, now or later.
pub async fn events_wait(db: &PgPool, clock: &Clock, addon: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM event_deliveries d JOIN events e ON e.id = d.event_id
             WHERE d.addon_id = $1 AND d.delivered_at IS NULL AND e.created_at > $2)",
    )
    .bind(addon)
    .bind(clock.now() - KEPT)
    .fetch_one(db)
    .await
}

/// The data of an event as `addon` receives it. The event keeps what every add-on receives; what
/// only some add-ons may read is added here, for each of them: a `ticket.state_changed` about a
/// ticket the add-on opened with a ticket reference carries it. It is the same on every attempt,
/// since a ticket keeps its reference.
async fn data_for(
    tx: &mut Transaction<'_, Postgres>,
    addon: Uuid,
    kind: &str,
    mut data: Value,
) -> anyhow::Result<Value> {
    if kind == TICKET_STATE_CHANGED
        && let Some(fields) = data.as_object_mut()
        && let Some(number) = fields.get("ticket_number").and_then(Value::as_i64)
    {
        let reference: Option<String> = sqlx::query_scalar(
            "SELECT addon_reference FROM tickets
             WHERE number = $1 AND opened_by_addon_id = $2 AND addon_reference IS NOT NULL",
        )
        .bind(number)
        .bind(addon)
        .fetch_optional(&mut **tx)
        .await?;
        if let Some(reference) = reference {
            fields.insert("reference".into(), Value::String(reference));
        }
    }
    Ok(data)
}

/// One round: delivers every due event younger than [`KEPT`] to enabled add-ons, one transaction each,
/// and removes it with its last delivery. Returns how many arrived.
///
/// - The add-ons take turns, each with its oldest due event: one with many events that take long to fail
///   makes another wait for one attempt at a time.
/// - An event the add-on refuses waits alone: the add-on's others go on.
/// - When the add-on does not answer, all its events wait, for up to [`LONGEST_WAIT_UNANSWERED`], also
///   when it is always for the same one that it does not. Then one is tried, of those tried least, so
///   that an event the add-on never answers does not stay in front of the others. Once it answers, all go,
///   the oldest first. The record tells of an add-on that does not answer ([`crate::faults`]); one that
///   refuses answers.
pub async fn deliver_due(
    db: &PgPool,
    client: &reqwest::Client,
    clock: &Clock,
) -> anyhow::Result<usize> {
    let mut delivered = 0;
    // The add-ons that had their turn in this round, the latest last, and those whose failures past
    // `ATTEMPTS_LOGGED` have their line.
    let mut served: Vec<Uuid> = Vec::new();
    let mut logged = std::collections::HashSet::new();
    loop {
        let now = clock.now();
        let mut tx = db.begin().await?;
        // Without what the event says, which is read for the chosen one alone.
        let due: Option<Due> = sqlx::query_as(
            "SELECT d.event_id, d.addon_id, a.name AS addon, a.url, a.event_secret, d.attempts,
                    a.deliveries_unanswered AS unanswered
             FROM event_deliveries d
             JOIN addons a ON a.id = d.addon_id
             JOIN events e ON e.id = d.event_id
             WHERE d.delivered_at IS NULL AND a.enabled AND e.created_at > $1
               AND (d.next_attempt_at IS NULL OR d.next_attempt_at <= $2)
               AND (a.deliveries_held_until IS NULL OR a.deliveries_held_until <= $2)
             ORDER BY array_position($3, a.id) NULLS FIRST,
                      CASE WHEN a.deliveries_unanswered > 0 THEN d.attempts END, e.created_at
             LIMIT 1
             FOR UPDATE OF d SKIP LOCKED",
        )
        .bind(now - KEPT)
        .bind(now)
        .bind(&served)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(due) = due else {
            return Ok(delivered);
        };
        served.retain(|&addon| addon != due.addon_id);
        served.push(due.addon_id);
        let (kind, data, created_at): (String, Value, OffsetDateTime) =
            sqlx::query_as("SELECT kind, data, created_at FROM events WHERE id = $1")
                .bind(due.event_id)
                .fetch_one(&mut *tx)
                .await?;
        let data = data_for(&mut tx, due.addon_id, &kind, data).await?;
        let body = serde_json::to_vec(&Envelope {
            id: due.event_id,
            kind: &kind,
            created_at,
            data: &data,
        })?;
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let answer = client
            .post(format!("{}/events", due.url))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(HEADER_EVENT_ID, due.event_id.to_string())
            .header(HEADER_TIMESTAMP, timestamp.to_string())
            .header(
                HEADER_SIGNATURE,
                signature(&due.event_secret, timestamp, &body),
            )
            .body(body)
            .send()
            .await;
        let no_answer = answer.as_ref().err().map(|error| of_no_answer(error));
        let answered = no_answer.is_none();
        let outcome = answer.map_err(anyhow::Error::from).and_then(|r| {
            if r.status().is_success() {
                Ok(())
            } else if matches!(r.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                // Without the address it names, which may hold a secret: the reason is stored
                // and shown.
                Err(anyhow::anyhow!(
                    "the add-on's URL answers with a redirect ({}), which the core does not \
                     follow: change the URL to the address the add-on itself answers at",
                    r.status()
                ))
            } else {
                Err(anyhow::anyhow!("the add-on answered {}", r.status()))
            }
        });
        match outcome {
            Ok(()) => {
                // The event first: of two cores that deliver it to its last two add-ons at the same
                // moment, the second waits here, and then finds the other delivery made.
                sqlx::query("SELECT 1 FROM events WHERE id = $1 FOR UPDATE")
                    .bind(due.event_id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    "UPDATE event_deliveries SET delivered_at = $3, attempts = attempts + 1,
                            last_error = NULL
                     WHERE event_id = $1 AND addon_id = $2",
                )
                .bind(due.event_id)
                .bind(due.addon_id)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                removal::remove_delivered(&mut tx, &[due.event_id]).await?;
                delivered += 1;
            }
            Err(error) => {
                let attempts = due.attempts + 1;
                if attempts <= ATTEMPTS_LOGGED || logged.insert(due.addon_id) {
                    tracing::warn!(addon = %due.addon, event = %due.event_id, attempts,
                        error = format!("{error:#}"), "could not deliver an event");
                }
                let longest = if answered {
                    LONGEST_WAIT_REFUSED
                } else {
                    LONGEST_WAIT_UNANSWERED
                };
                sqlx::query(
                    "UPDATE event_deliveries SET attempts = $3, last_error = $4,
                            next_attempt_at = $5
                     WHERE event_id = $1 AND addon_id = $2",
                )
                .bind(due.event_id)
                .bind(due.addon_id)
                .bind(attempts)
                .bind(format!("{error:#}"))
                .bind(now + wait_after(attempts, longest))
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        note_answered(db, &due, answered, now).await?;
        let addon = Attempted::Deliveries(due.addon_id);
        match no_answer {
            Some(why) => faults::failed(db, clock, addon, why).await,
            None => faults::works(db, clock, addon).await,
        }
    }
}

/// An add-on calling the core with its token.
#[derive(Debug, Clone)]
pub struct Caller {
    pub id: Uuid,
    pub name: String,
    pub scopes: Vec<String>,
}

impl Caller {
    /// Fails unless the add-on's token has `scope`.
    pub fn require(&self, scope: &str) -> Result<()> {
        if self.scopes.iter().any(|s| s == scope) {
            Ok(())
        } else {
            rule(format!("the add-on {} lacks the scope {scope}", self.name))
        }
    }
}

/// What a token says of who calls with it.
#[derive(Debug)]
pub enum Called {
    /// The enabled add-on it belongs to.
    By {
        caller: Caller,
        /// Whether this use of the token is to be kept ([`token::used`]): the first of its hour.
        to_be_kept: bool,
    },
    /// It is an enabled add-on's, and has ended.
    WithAnEndedToken {
        addon: String,
        ended_at: OffsetDateTime,
    },
    /// It is nobody's, or of an add-on that is switched off.
    ByNobody,
}

/// Who calls with `token` at `now`.
pub async fn caller(db: &PgPool, token: &str, now: OffsetDateTime) -> Result<Called> {
    #[derive(sqlx::FromRow)]
    struct Found {
        id: Uuid,
        name: String,
        scopes: Vec<String>,
        token_last_used_at: Option<OffsetDateTime>,
        token_ends_at: Option<OffsetDateTime>,
    }
    let found: Option<Found> = sqlx::query_as(
        "SELECT id, name, scopes, token_last_used_at, token_ends_at FROM addons
         WHERE token_hash = $1 AND enabled",
    )
    .bind(token_hash(token))
    .fetch_optional(db)
    .await?;
    Ok(match found {
        None => Called::ByNobody,
        Some(Found {
            name,
            token_ends_at: Some(ended_at),
            ..
        }) if ended_at <= now => Called::WithAnEndedToken {
            addon: name,
            ended_at,
        },
        Some(found) => Called::By {
            to_be_kept: token::to_be_written(found.token_last_used_at, now),
            caller: Caller {
                id: found.id,
                name: found.name,
                scopes: found.scopes,
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Bytes, http::HeaderMap, routing::post};
    use std::sync::{Arc, Mutex};

    /// Every add-on, as it is now.
    async fn shown(db: &PgPool) -> Result<Vec<AddonRow>> {
        list(db, OffsetDateTime::now_utc()).await
    }

    /// The add-on that `token` lets call now.
    async fn calls_as(db: &PgPool, token: &str) -> Result<Option<Caller>> {
        Ok(match caller(db, token, OffsetDateTime::now_utc()).await? {
            Called::By { caller, .. } => Some(caller),
            _ => None,
        })
    }

    #[test]
    fn the_signature_covers_timestamp_and_body() {
        let a = signature("secret", 1_700_000_000, b"{}");
        assert!(a.starts_with("sha256=") && a.len() == 7 + 64);
        assert_ne!(a, signature("secret", 1_700_000_001, b"{}"));
        assert_ne!(a, signature("secret", 1_700_000_000, b"{ }"));
        assert_ne!(a, signature("other", 1_700_000_000, b"{}"));
    }

    #[sqlx::test]
    async fn names_kinds_and_urls_are_checked(db: PgPool) {
        let kinds = vec![MESSAGE_RECEIVED.to_owned()];
        assert!(
            register(
                &db,
                Recording::command_line(),
                "Assistant",
                "http://127.0.0.1:1",
                &kinds,
                &[],
                None
            )
            .await
            .is_err()
        );
        assert!(
            register(
                &db,
                Recording::command_line(),
                "assistant",
                "ftp://x.test",
                &kinds,
                &[],
                None
            )
            .await
            .is_err()
        );
        assert!(
            register(
                &db,
                Recording::command_line(),
                "assistant",
                "http://x.test",
                &["ticket.eaten".into()],
                &[],
                None
            )
            .await
            .is_err()
        );
        register(
            &db,
            Recording::command_line(),
            "assistant",
            "http://x.test/",
            &kinds,
            &[],
            None,
        )
        .await
        .unwrap();
        assert!(
            register(
                &db,
                Recording::command_line(),
                "assistant",
                "http://y.test",
                &kinds,
                &[],
                None
            )
            .await
            .is_err()
        );
        assert_eq!(shown(&db).await.unwrap()[0].url, "http://x.test");
    }

    /// Runs a fake add-on on a local port, emits an event, and checks it arrives signed; then
    /// checks that a switched-off add-on's events wait instead of being attempted.
    #[sqlx::test]
    async fn events_arrive_signed_and_wait_while_the_addon_is_off(db: PgPool) {
        type Seen = Arc<Mutex<Vec<(HeaderMap, Bytes)>>>;
        let seen: Seen = Arc::default();
        let app = Router::new().route(
            "/events",
            post({
                let seen = seen.clone();
                move |headers: HeaderMap, body: Bytes| async move {
                    seen.lock().unwrap().push((headers, body));
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        let addon = register(
            &db,
            Recording::command_line(),
            "assistant",
            &url,
            &[MESSAGE_RECEIVED.into()],
            &[],
            None,
        )
        .await
        .unwrap();
        let mut tx = db.begin().await.unwrap();
        emit(
            &mut tx,
            MESSAGE_RECEIVED,
            serde_json::json!({"subject": "Printer jams"}),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let client = http_client().unwrap();
        assert_eq!(
            deliver_due(&db, &client, &Clock::system()).await.unwrap(),
            1
        );
        let (headers, body) = seen.lock().unwrap().pop().unwrap();
        let timestamp: u64 = headers[HEADER_TIMESTAMP].to_str().unwrap().parse().unwrap();
        assert_eq!(
            headers[HEADER_SIGNATURE].to_str().unwrap(),
            signature(&addon.event_secret, timestamp, &body)
        );
        let envelope: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(envelope["kind"], MESSAGE_RECEIVED);
        assert_eq!(envelope["data"]["subject"], "Printer jams");

        set_enabled(&db, Recording::command_line(), "assistant", false)
            .await
            .unwrap();
        assert!(
            calls_as(&db, &addon.token).await.unwrap().is_none(),
            "token refused while off"
        );
        let mut tx = db.begin().await.unwrap();
        emit(&mut tx, MESSAGE_RECEIVED, serde_json::json!({}))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(
            deliver_due(&db, &client, &Clock::system()).await.unwrap(),
            0
        );
        assert_eq!(shown(&db).await.unwrap()[0].pending, 1, "the event waits");
        set_enabled(&db, Recording::command_line(), "assistant", true)
            .await
            .unwrap();
        assert_eq!(
            deliver_due(&db, &client, &Clock::system()).await.unwrap(),
            1
        );
        assert!(calls_as(&db, &addon.token).await.unwrap().is_some());
    }

    /// What a fake add-on received: each event delivery's headers and body, and the references
    /// of the live details it was asked for, with each request's headers.
    struct Received {
        events: Arc<Mutex<Vec<(HeaderMap, Bytes)>>>,
        reads: crate::testing::Asked,
    }

    /// The fake add-on of [`crate::testing::fake_addon`], answering every read of live details,
    /// that also takes every event. Returns its URL and what it received.
    async fn fake_addon_taking_events() -> (String, Received) {
        use crate::testing::{Answer, fake_addon_routes, live_details_answer, serve};
        let (app, reads) = fake_addon_routes(|_| Answer::Json(live_details_answer()));
        let events: Arc<Mutex<Vec<(HeaderMap, Bytes)>>> = Arc::default();
        let app = app.route(
            "/events",
            post({
                let events = events.clone();
                move |headers: HeaderMap, body: Bytes| async move {
                    events.lock().unwrap().push((headers, body));
                }
            }),
        );
        (serve(app).await, Received { events, reads })
    }

    /// A URL on a local port nothing listens on.
    async fn closed_url() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    }

    async fn emit_one(db: &PgPool) {
        let mut tx = db.begin().await.unwrap();
        emit(&mut tx, MESSAGE_RECEIVED, serde_json::json!({}))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    /// Whether `headers` carry the signature of `signed` with `secret`, at their timestamp.
    fn signed_with(headers: &HeaderMap, secret: &str, signed: &[u8]) -> bool {
        let timestamp: u64 = headers[HEADER_TIMESTAMP].to_str().unwrap().parse().unwrap();
        headers[HEADER_SIGNATURE].to_str().unwrap() == signature(secret, timestamp, signed)
    }

    /// An add-on registered at a URL where nothing answers is given its URL: an event that failed
    /// there, and is waiting for its next attempt, goes out to the new URL at once, and the core
    /// reads live details there too.
    #[sqlx::test]
    async fn after_its_url_changes_events_and_reads_go_to_the_new_url(db: PgPool) {
        let wrong = closed_url().await;
        register(
            &db,
            Recording::command_line(),
            "watchtower",
            &wrong,
            &[MESSAGE_RECEIVED.into()],
            &[],
            None,
        )
        .await
        .unwrap();
        let customer = crate::testing::customer(&db, "Brightfield").await;
        let asset =
            crate::testing::supplied_asset(&db, customer, "SRV-01", "watchtower", "host-1").await;
        emit_one(&db).await;
        let client = http_client().unwrap();
        assert_eq!(
            deliver_due(&db, &client, &Clock::system()).await.unwrap(),
            0
        );
        assert_eq!(shown(&db).await.unwrap()[0].failing, 1);

        let (right, received) = fake_addon_taking_events().await;
        set_url(
            &db,
            Recording::command_line(),
            "watchtower",
            &format!("{right}/"),
        )
        .await
        .unwrap();
        let shown = &shown(&db).await.unwrap()[0];
        assert_eq!(shown.url, right, "kept as add keeps it, without the slash");
        assert_eq!((shown.failing, shown.last_error.as_deref()), (0, None));
        assert_eq!(
            deliver_due(&db, &client, &Clock::system()).await.unwrap(),
            1
        );
        assert_eq!(received.events.lock().unwrap().len(), 1);

        let reads = http_client().unwrap();
        let details = crate::live_details::of_assets(&db, &reads, &[asset], &Clock::system())
            .await
            .unwrap();
        assert!(details[0].details.is_some(), "{details:?}");
        assert_eq!(received.reads.lock().unwrap()[0].0, "host-1");
    }

    /// A ticket that opens while an add-on is being changed does not wait for the change: its event is
    /// recorded for the add-on meanwhile.
    #[sqlx::test]
    async fn events_are_recorded_for_an_add_on_that_is_being_changed(db: PgPool) {
        crate::testing::addon_at(&db, "watchtower", "http://x.test").await;
        sqlx::query("UPDATE addons SET events = $1")
            .bind([MESSAGE_RECEIVED])
            .execute(&db)
            .await
            .unwrap();
        let mut change = db.begin().await.unwrap();
        hold(&mut change, "watchtower").await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), emit_one(&db))
            .await
            .expect("the event waits for the change");
        change.commit().await.unwrap();
        assert_eq!(shown(&db).await.unwrap()[0].pending, 1);
    }

    /// The URL is checked as at registration, and an unknown add-on is refused.
    #[sqlx::test]
    async fn a_new_url_is_checked_and_the_addon_must_exist(db: PgPool) {
        register(
            &db,
            Recording::command_line(),
            "watchtower",
            "http://x.test",
            &[],
            &[],
            None,
        )
        .await
        .unwrap();
        for url in ["not a url", "ftp://x.test"] {
            let set = set_url(&db, Recording::command_line(), "watchtower", url).await;
            assert!(matches!(set, Err(Error::Rule(_))), "{url}");
        }
        assert_eq!(shown(&db).await.unwrap()[0].url, "http://x.test");
        assert!(matches!(
            set_url(&db, Recording::command_line(), "nobody", "http://y.test").await,
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            new_token(&db, Recording::command_line(), "nobody", None).await,
            Err(Error::NotFound(_))
        ));
    }

    /// A new token and event secret, issued while the add-on is off as the guides say: the old
    /// token is refused once it is back on and the new one works, and the event that waited,
    /// like the core's reads, is signed with the new event secret.
    #[sqlx::test]
    async fn a_new_token_replaces_the_old_and_a_waiting_event_is_signed_with_the_new_secret(
        db: PgPool,
    ) {
        let (url, received) = fake_addon_taking_events().await;
        let old = register(
            &db,
            Recording::command_line(),
            "watchtower",
            &url,
            &[MESSAGE_RECEIVED.into()],
            &[],
            None,
        )
        .await
        .unwrap();
        let customer = crate::testing::customer(&db, "Brightfield").await;
        let asset =
            crate::testing::supplied_asset(&db, customer, "SRV-01", "watchtower", "host-1").await;
        set_enabled(&db, Recording::command_line(), "watchtower", false)
            .await
            .unwrap();
        emit_one(&db).await;

        let new = new_token(&db, Recording::command_line(), "watchtower", None)
            .await
            .unwrap();
        assert_eq!(new.id, old.id);
        assert_ne!(new.token, old.token);
        assert_ne!(new.event_secret, old.event_secret);
        set_enabled(&db, Recording::command_line(), "watchtower", true)
            .await
            .unwrap();
        assert!(
            calls_as(&db, &old.token).await.unwrap().is_none(),
            "old token"
        );
        assert_eq!(
            calls_as(&db, &new.token).await.unwrap().map(|c| c.name),
            Some("watchtower".to_owned())
        );

        let client = http_client().unwrap();
        assert_eq!(
            deliver_due(&db, &client, &Clock::system()).await.unwrap(),
            1
        );
        let (headers, body) = received.events.lock().unwrap().pop().unwrap();
        assert!(signed_with(&headers, &new.event_secret, &body));
        assert!(!signed_with(&headers, &old.event_secret, &body));

        let reads = http_client().unwrap();
        crate::live_details::of_assets(&db, &reads, &[asset], &Clock::system())
            .await
            .unwrap();
        let (_, headers) = received.reads.lock().unwrap().pop().unwrap();
        assert!(signed_with(
            &headers,
            &new.event_secret,
            b"GET /assets/host-1"
        ));
    }

    /// An event whose delivery failed before the new token, as deliveries fail while the add-on
    /// checks them against a secret that is not the core's, goes out at once after it, without
    /// waiting out its delay.
    #[sqlx::test]
    async fn a_new_token_retries_the_undelivered_events_at_once(db: PgPool) {
        let wrong = closed_url().await;
        register(
            &db,
            Recording::command_line(),
            "watchtower",
            &wrong,
            &[MESSAGE_RECEIVED.into()],
            &[],
            None,
        )
        .await
        .unwrap();
        emit_one(&db).await;
        let client = http_client().unwrap();
        assert_eq!(
            deliver_due(&db, &client, &Clock::system()).await.unwrap(),
            0
        );
        let (url, received) = fake_addon_taking_events().await;
        // The add-on answers from now on; the URL is changed without set_url, which would retry
        // the event itself.
        sqlx::query("UPDATE addons SET url = $1")
            .bind(&url)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(
            deliver_due(&db, &client, &Clock::system()).await.unwrap(),
            0,
            "its delay"
        );

        let new = new_token(&db, Recording::command_line(), "watchtower", None)
            .await
            .unwrap();
        assert_eq!(
            deliver_due(&db, &client, &Clock::system()).await.unwrap(),
            1
        );
        let (headers, body) = received.events.lock().unwrap().pop().unwrap();
        assert!(signed_with(&headers, &new.event_secret, &body));
    }
}
