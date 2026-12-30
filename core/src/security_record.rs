//! The security record (docs/domain-rules.md, "Security record"): agents' sign-ins, the failed and
//! refused ones, their sign-outs, and the changes of how long the record itself is kept. Nobody
//! changes an entry, and only the core removes it, once its retention time has passed ([`retention`]).
//!
//! A sign-in and a sign-out are in one transaction with their entry: when it cannot be written, they
//! do not happen either. So are the refusals that begin and the mark that they have their entry. A
//! failed sign-in with a password is counted before the password is checked, and its entry written
//! after: a failure whose entry cannot be written stays counted, and is answered as an error. Whoever
//! asks may go away in between, so the requests that write entries are carried to their end without
//! them (`http::AppState::to_its_end`).
//!
//! An entry never holds a password, a token, or what was typed for an account that no agent has. Each
//! goes to the core's own log too, once it is committed.

use serde::Serialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::actor::{Actor, Who};
use crate::clock::Clock;
use crate::error::Result;
use crate::pages::{self, Before};

pub mod retention;

/// What an entry tells of. The names are part of the API: they start with what the entry is about,
/// and are never given another meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[sqlx(type_name = "text")]
pub enum Kind {
    /// An agent signed in.
    #[serde(rename = "agent.signed_in")]
    #[sqlx(rename = "agent.signed_in")]
    SignedIn,
    /// Someone did not sign in: with a wrong password, or refused after the identity provider said
    /// who they are. Also a wrong current password, when an agent changes theirs.
    #[serde(rename = "agent.sign_in_failed")]
    #[sqlx(rename = "agent.sign_in_failed")]
    SignInFailed,
    /// The limits on failed sign-ins began to refuse attempts, for an account, an address or both.
    /// Those refused after it, until the refusals end, have no entry.
    #[serde(rename = "agent.sign_in_refused")]
    #[sqlx(rename = "agent.sign_in_refused")]
    SignInRefused,
    /// An agent signed out. A session that ends on its own has no entry.
    #[serde(rename = "agent.signed_out")]
    #[sqlx(rename = "agent.signed_out")]
    SignedOut,
    /// How long the entries of the record are kept changed: `before` and `after` say it in
    /// `retention_months`.
    #[serde(rename = "security_record.retention_changed")]
    #[sqlx(rename = "security_record.retention_changed")]
    RetentionChanged,
}

/// How an agent signs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum SignInMethod {
    /// With a local password.
    Password,
    /// Through the OpenID Connect identity provider.
    OpenidConnect,
}

/// What a limit on failed sign-ins counts them for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum RefusedFor {
    Account,
    Address,
}

/// What happened, with what only entries of its kind say.
#[derive(Debug, Clone, Copy)]
pub enum What<'a> {
    SignedIn(SignInMethod),
    SignInFailed(SignInMethod),
    /// An attempt with a password, refused for the limits given, whose refusals begin with it.
    SignInRefused(&'a [RefusedFor]),
    SignedOut,
    /// The retention time of the record, in months, before and after.
    RetentionChanged {
        before: i32,
        after: i32,
    },
}

impl What<'_> {
    fn kind(&self) -> Kind {
        match self {
            What::SignedIn(_) => Kind::SignedIn,
            What::SignInFailed(_) => Kind::SignInFailed,
            What::SignInRefused(_) => Kind::SignInRefused,
            What::SignedOut => Kind::SignedOut,
            What::RetentionChanged { .. } => Kind::RetentionChanged,
        }
    }

    fn sign_in_method(&self) -> Option<SignInMethod> {
        match self {
            What::SignedIn(method) | What::SignInFailed(method) => Some(*method),
            What::SignInRefused(_) => Some(SignInMethod::Password),
            What::SignedOut | What::RetentionChanged { .. } => None,
        }
    }

    fn refused_for(&self) -> Option<&[RefusedFor]> {
        match self {
            What::SignInRefused(limits) => Some(limits),
            _ => None,
        }
    }

    /// The values before and after a change, by name.
    fn values(&self) -> Option<(Value, Value)> {
        match self {
            What::RetentionChanged { before, after } => {
                let value = |months: &i32| json!({"retention_months": months});
                Some((value(before), value(after)))
            }
            _ => None,
        }
    }
}

/// What an entry concerns: an account, or the record itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Concerned {
    /// An agent's account, deactivated or not.
    Agent { id: Uuid, name: String },
    /// An account no agent has. What was typed or claimed for it is not kept: it may be a password.
    Unknown,
    /// The security record itself.
    SecurityRecord,
}

impl Concerned {
    /// The account of the agent `id`.
    pub async fn of_agent(db: impl sqlx::PgExecutor<'_>, id: Uuid) -> sqlx::Result<Concerned> {
        let name = sqlx::query_scalar("SELECT name FROM agents WHERE id = $1")
            .bind(id)
            .fetch_one(db)
            .await?;
        Ok(Concerned::Agent { id, name })
    }

    /// The account with the address `email`, trimmed and in lower case.
    pub async fn with_email(db: impl sqlx::PgExecutor<'_>, email: &str) -> sqlx::Result<Concerned> {
        let agent: Option<(Uuid, String)> =
            sqlx::query_as("SELECT id, name FROM agents WHERE email = $1")
                .bind(email)
                .fetch_optional(db)
                .await?;
        Ok(match agent {
            Some((id, name)) => Concerned::Agent { id, name },
            None => Concerned::Unknown,
        })
    }

    fn agent(&self) -> Option<(Uuid, &str)> {
        match self {
            Concerned::Agent { id, name } => Some((*id, name)),
            Concerned::Unknown | Concerned::SecurityRecord => None,
        }
    }

    fn concerns(&self) -> Concerns {
        match self {
            Concerned::Agent { .. } => Concerns::Agent,
            Concerned::Unknown => Concerns::UnknownAccount,
            Concerned::SecurityRecord => Concerns::SecurityRecord,
        }
    }
}

/// Who an entry says did it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum ByWhom {
    Agent,
    /// Whoever runs the server, with an `hd` command.
    CommandLine,
    /// The core by itself.
    Core,
    /// Nobody known: whoever did not sign in.
    Nobody,
}

/// What an entry concerns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum Concerns {
    Agent,
    /// An account that no agent has.
    UnknownAccount,
    /// The security record itself.
    SecurityRecord,
}

/// An entry of the security record.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct SecurityRecordEntry {
    pub id: Uuid,
    pub kind: Kind,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub by_whom: ByWhom,
    /// The agent who did it; null when it was no agent.
    pub by_agent_id: Option<Uuid>,
    /// The agent's name then.
    pub by_name: Option<String>,
    /// The address the request came from, which failed sign-ins are counted under; null for what no
    /// request asked for.
    pub address: Option<String>,
    pub concerns: Concerns,
    /// The agent it concerns; null for an account that no agent has and for the record.
    pub concerns_id: Option<Uuid>,
    /// The name, then, of what it concerns. An account that no agent has is only said to be
    /// unknown, without what was typed for it; the record has no name.
    pub concerns_name: Option<String>,
    /// How the sign-in was made or tried; null for what is no sign-in.
    pub sign_in_method: Option<SignInMethod>,
    /// Which limits on failed sign-ins began to refuse attempts, the account's, the address's or
    /// both; null but for `agent.sign_in_refused`.
    pub refused_for: Option<Vec<RefusedFor>>,
    /// The values before a change, by name; null for the entries of sign-ins and sign-outs.
    #[schema(value_type = Option<HashMap<String, Value>>)]
    pub before: Option<Value>,
    /// The values after a change, by name; null for the entries of sign-ins and sign-outs.
    #[schema(value_type = Option<HashMap<String, Value>>)]
    pub after: Option<Value>,
}

/// The columns of [`SecurityRecordEntry`].
macro_rules! entry_columns {
    () => {
        "id, kind, at, by_whom, by_agent_id, by_name, address, concerns, concerns_id,
         concerns_name, sign_in_method, refused_for, before, after"
    };
}

/// An entry written in a transaction, to be said in the core's own log once that is committed.
#[derive(Debug)]
#[must_use = "it goes to the core's log once its transaction is committed"]
pub struct Written(SecurityRecordEntry);

impl Written {
    /// Says the entry in the core's own log.
    pub fn log(self) {
        let entry = self.0;
        // Names as strings, which the log quotes and escapes: a name does not pass for a field or
        // for a line of the log.
        tracing::info!(
            entry = %entry.id,
            at = %entry.at,
            kind = text(entry.kind),
            by_whom = text(entry.by_whom),
            by_agent_id = entry.by_agent_id.map(tracing::field::display),
            by_name = entry.by_name,
            address = entry.address,
            concerns = text(entry.concerns),
            concerns_id = entry.concerns_id.map(tracing::field::display),
            concerns_name = entry.concerns_name,
            sign_in_method = entry.sign_in_method.map(text),
            refused_for = entry.refused_for.map(text),
            before = entry.before.map(tracing::field::display),
            after = entry.after.map(tracing::field::display),
            "security record"
        );
    }
}

/// A value as the API writes it, for the log.
fn text(value: impl Serialize) -> tracing::field::DisplayValue<Value> {
    tracing::field::display(serde_json::to_value(value).unwrap_or_default())
}

/// Who does what an entry tells of, and the clock that dates it.
#[derive(Clone, Copy)]
pub struct Recording<'a> {
    pub by: &'a Actor,
    pub clock: &'a Clock,
}

/// Writes the entry of `what`, done to `concerned`. `db` is the transaction of what it tells of, if
/// that changes anything.
pub async fn write(
    db: impl sqlx::PgExecutor<'_>,
    Recording { by, clock }: Recording<'_>,
    what: What<'_>,
    concerned: &Concerned,
) -> sqlx::Result<Written> {
    let by_whom = match by.who() {
        Who::Agent(_) => ByWhom::Agent,
        Who::CommandLine => ByWhom::CommandLine,
        Who::Core => ByWhom::Core,
        Who::Nobody => ByWhom::Nobody,
    };
    let agent = concerned.agent();
    let (before, after) = what.values().unzip();
    sqlx::query_as(concat!(
        "INSERT INTO security_record
             (id, kind, at, by_whom, by_agent_id, by_name, address, concerns, concerns_id,
              concerns_name, sign_in_method, refused_for, before, after)
         VALUES ($1, $2, $3, $4, $5, (SELECT name FROM agents WHERE id = $5), $6, $7, $8, $9, $10,
                 $11, $12, $13)
         RETURNING ",
        entry_columns!()
    ))
    .bind(Uuid::new_v4())
    .bind(what.kind())
    .bind(clock.now())
    .bind(by_whom)
    .bind(by.agent_id())
    .bind(by.address().map(|address| address.to_string()))
    .bind(concerned.concerns())
    .bind(agent.map(|(id, _)| id))
    .bind(agent.map(|(_, name)| name))
    .bind(what.sign_in_method())
    .bind(what.refused_for())
    .bind(before)
    .bind(after)
    .fetch_one(db)
    .await
    .map(Written)
}

/// How many entries a page has.
pub const PAGE: usize = 50;

/// A page of the security record, the most recent first.
#[derive(Serialize, ToSchema)]
pub struct SecurityRecordPage {
    /// At most 50.
    pub entries: Vec<SecurityRecordEntry>,
    /// What to read the next 50 with, as `before`; null when there are no older ones.
    pub next: Option<String>,
}

/// The entries of the record, the most recent first, [`PAGE`] at a time: those before `before`, the
/// end of the page read last, when given.
pub async fn list(db: &PgPool, before: Option<Before>) -> Result<SecurityRecordPage> {
    // One more than a page, to tell whether there are older ones.
    let entries: Vec<SecurityRecordEntry> = sqlx::query_as(concat!(
        "SELECT ",
        entry_columns!(),
        " FROM security_record
         WHERE $1::timestamptz IS NULL OR (at, id) < ($1, $2::uuid)
         ORDER BY at DESC, id DESC
         LIMIT $3"
    ))
    .bind(before.map(|b| b.at))
    .bind(before.map(|b| b.id))
    .bind(PAGE as i64 + 1)
    .fetch_all(db)
    .await?;
    let (entries, next) = pages::page(entries, PAGE, |last| Before {
        at: last.at,
        id: last.id,
    });
    Ok(SecurityRecordPage { entries, next })
}
