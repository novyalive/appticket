//! What of the product does not work, from when it begins to when it works again (docs/domain-rules.md,
//! "Security record"): reading and sending mail, an add-on, the syslog server and the database; and the
//! settings that are missing. The activity record has one entry when a fault begins and one when it ends,
//! whatever the attempts in between.
//!
//! A fault begins with the third failed attempt in a row ([`FAILURES`]), once [`FAILING_FOR`] has passed
//! since the first: what fails once and then works leaves nothing. It is counted from that first attempt, and
//! ends with the first that works.
//!
//! What fails has a row in the database from its first failed attempt until one works, which every core
//! reads: so a restart, or a second core, neither tells a fault twice nor forgets when it began. That row is
//! what Administration says of it too. The first three attempts and the beginning write it; those after only
//! read it. The syslog server keeps the same in its own row ([`crate::security_record::forwarding`]), and
//! what the core knows of the database is only in memory while it cannot reach it
//! ([`crate::core_runs`]).
//!
//! A reason is one of a fixed list, never the words of a server or a library, which may hold an address, a
//! name or a password: those stay in the core's log.

use std::error::Error as StdError;
use std::io::{self, ErrorKind};
use std::time::Duration;

use serde::Serialize;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::clock::Clock;
use crate::security_record::connection::{SyslogFailure, of_handshake, tls_error};
use crate::security_record::{self, Concerned, Recording, What, Written};

/// From how many failed attempts in a row on it is a fault, and how long after the first of them.
pub const FAILURES: i32 = 3;
pub const FAILING_FOR: Duration = Duration::from_secs(15);

/// How often what has a fault and no attempt of its own to make is looked at, to tell when it is back.
pub const LOOKING: Duration = Duration::from_secs(60);

/// Whether what failed `attempts` times in a row since `since` has a fault at `now`. A clock put back since
/// does not keep it untold.
pub fn is_a_fault(attempts: i32, since: OffsetDateTime, now: OffsetDateTime) -> bool {
    attempts >= FAILURES && !(Duration::ZERO..FAILING_FOR).contains(&(now - since))
}

/// What a fault is of, as the record tells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultOf {
    Database,
    MailReading,
    MailSending,
    Addon,
    SyslogServer,
}

/// What ended a fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndedBy {
    WorksAgain,
    /// The add-on was switched off.
    SwitchedOff,
    /// The syslog server was removed.
    Removed,
    /// The core started without the setting that has it do this.
    NotSet,
    /// Nothing waits any more for the syslog server, though it took nothing.
    NothingWaits,
}

/// Why something does not work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Reason {
    /// The connection did not come about or broke, for the same reasons as one to a syslog server.
    Connection(SyslogFailure),
    Answered(Answered),
}

/// Why something that answers, or was not even asked, does not work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Answered {
    /// The user name or the password was refused.
    CredentialsRefused,
    /// The mailbox could not be opened.
    MailboxNotOpened,
    /// It answered that it cannot do it now.
    ServerRefused,
    /// The mail server refused several messages, and took none meanwhile.
    MessagesRefused,
    /// It answered something the core does not expect.
    UnexpectedAnswer,
    /// The core could not store a message it read.
    MessageNotStored,
    /// The file of the certificate authorities could not be read.
    AuthoritiesNotRead,
}

impl Reason {
    /// It as the entries have it.
    fn word(self) -> Option<String> {
        let word = serde_json::to_value(self).ok()?;
        word.as_str().map(str::to_owned)
    }
}

impl From<SyslogFailure> for Reason {
    fn from(why: SyslogFailure) -> Reason {
        Reason::Connection(why)
    }
}

impl From<Answered> for Reason {
    fn from(why: Answered) -> Reason {
        Reason::Answered(why)
    }
}

/// How the standard library's error begins for a name without an address.
const NO_SUCH_NAME: &str = "failed to lookup address information";

/// What `error` and its causes say of a connection that did not come about or broke; none when nothing in
/// them is about a connection.
pub fn of_connection(error: &(dyn StdError + 'static)) -> Option<SyslogFailure> {
    let mut next = Some(error);
    let mut causes = std::iter::from_fn(|| {
        let cause = next?;
        next = cause.source();
        Some(cause)
    });
    causes.find_map(|cause| {
        // The words of the standard library and of the clients of HTTP and SMTP, which have no type for it.
        match cause.to_string().as_str() {
            "connection closed before message completed" | "incomplete response" => {
                return Some(SyslogFailure::Closed);
            }
            words if words == "dns error" || words.starts_with(NO_SUCH_NAME) => {
                return Some(SyslogFailure::NameNotFound);
            }
            _ => {}
        }
        let error = cause.downcast_ref::<io::Error>()?;
        if tls_error(error).is_some() {
            return Some(of_handshake(error));
        }
        match error.kind() {
            ErrorKind::ConnectionRefused => Some(SyslogFailure::Refused),
            ErrorKind::TimedOut | ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable => {
                Some(SyslogFailure::NoAnswer)
            }
            ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
            | ErrorKind::UnexpectedEof => Some(SyslogFailure::Closed),
            _ => None,
        }
    })
}

/// What an attempt is made at, and its row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempted {
    MailReading,
    MailSending,
    Addon(Uuid),
}

impl Attempted {
    /// The key of its row.
    fn row(self) -> (&'static str, String) {
        match self {
            Attempted::MailReading => ("mail_reading", String::new()),
            Attempted::MailSending => ("mail_sending", String::new()),
            Attempted::Addon(id) => ("addon", id.to_string()),
        }
    }

    fn fault_of(self) -> FaultOf {
        match self {
            Attempted::MailReading => FaultOf::MailReading,
            Attempted::MailSending => FaultOf::MailSending,
            Attempted::Addon(_) => FaultOf::Addon,
        }
    }

    /// What the entry concerns; none for an add-on that is switched off, which is no fault. An add-on is
    /// held as it is until `tx` ends: whoever switches it off comes before or after.
    async fn concerned(self, tx: &mut PgConnection) -> sqlx::Result<Option<Concerned>> {
        Ok(match self {
            Attempted::MailReading => Some(Concerned::MailReading),
            Attempted::MailSending => Some(Concerned::MailSending),
            Attempted::Addon(id) => {
                let name = "SELECT name FROM addons WHERE id = $1 AND enabled FOR SHARE";
                let name: Option<String> =
                    sqlx::query_scalar(name).bind(id).fetch_optional(tx).await?;
                name.map(|name| Concerned::Addon { id, name })
            }
        })
    }
}

/// Keeps that an attempt at `what` failed, and writes the entry of the fault when it begins. When the
/// database does not take that, the log says so and the next attempt counts.
pub async fn failed(db: &PgPool, clock: &Clock, what: Attempted, reason: impl Into<Reason>) {
    if let Err(error) = one_more_failure(db, clock, what, reason.into(), false).await {
        tracing::warn!(?what, %error, "keeping that it failed did not work");
    }
}

/// The same for what fails for good, without other attempts: its fault begins at once.
pub async fn failed_for_good(
    db: &PgPool,
    clock: &Clock,
    what: Attempted,
    reason: impl Into<Reason>,
) {
    if let Err(error) = one_more_failure(db, clock, what, reason.into(), true).await {
        tracing::warn!(?what, %error, "keeping that it failed did not work");
    }
}

/// Keeps that an attempt at `what` worked, and writes the entry of the end of its fault, if there was one.
/// When the database does not take that, the log says so and the next attempt that works does it.
pub async fn works(db: &PgPool, clock: &Clock, what: Attempted) {
    let ended = async || -> sqlx::Result<Option<Written>> {
        // As a rule nothing failed, and nothing is written or locked.
        let (of, which) = what.row();
        let failing = "SELECT EXISTS (SELECT FROM faults WHERE (of, which) = ($1, $2))";
        let failing = sqlx::query_scalar(failing).bind(of).bind(which);
        if !failing.fetch_one(db).await? {
            return Ok(None);
        }
        let mut tx = db.begin().await?;
        let Some(concerned) = what.concerned(&mut tx).await? else {
            return Ok(None);
        };
        let entry = end(&mut tx, clock, what, &concerned, EndedBy::WorksAgain).await?;
        tx.commit().await?;
        Ok(entry)
    };
    match ended().await {
        Ok(entry) => security_record::log(entry),
        Err(error) => tracing::warn!(?what, %error, "keeping that it works again did not work"),
    }
}

/// Forgets that `what`, which `concerned` names, fails, with the entry of the end of its fault if it was one.
/// An add-on is locked before, by the caller.
pub async fn end(
    tx: &mut Transaction<'_, Postgres>,
    clock: &Clock,
    what: Attempted,
    concerned: &Concerned,
    by: EndedBy,
) -> sqlx::Result<Option<Written>> {
    let (of, which) = what.row();
    let failing: Option<(OffsetDateTime, bool)> = sqlx::query_as(
        "DELETE FROM faults WHERE (of, which) = ($1, $2)
         RETURNING failing_since, began_at IS NOT NULL",
    )
    .bind(of)
    .bind(which)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((since, true)) = failing else {
        return Ok(None);
    };
    let ended = What::FaultEnded {
        of: what.fault_of(),
        since,
        until: clock.now(),
        by,
    };
    let entry = security_record::write(&mut **tx, Recording::core(clock), ended, concerned);
    entry.await.map(Some)
}

async fn one_more_failure(
    db: &PgPool,
    clock: &Clock,
    what: Attempted,
    reason: Reason,
    for_good: bool,
) -> sqlx::Result<()> {
    let now = clock.now();
    let (of, which) = what.row();
    let known: Option<(OffsetDateTime, i32, bool)> = sqlx::query_as(
        "SELECT failing_since, failed_attempts, began_at IS NOT NULL FROM faults
         WHERE (of, which) = ($1, $2)",
    )
    .bind(of)
    .bind(&which)
    .fetch_optional(db)
    .await?;
    let nothing_new = known.is_some_and(|(since, attempts, began)| {
        began || (!for_good && attempts >= FAILURES && !is_a_fault(attempts, since, now))
    });
    if nothing_new {
        return Ok(());
    }
    let mut tx = db.begin().await?;
    let Some(concerned) = what.concerned(&mut tx).await? else {
        return Ok(());
    };
    let (since, attempts, began): (OffsetDateTime, i32, bool) = sqlx::query_as(
        "INSERT INTO faults AS fault (of, which, failing_since, failed_attempts)
         VALUES ($1, $2, $3, 1)
         ON CONFLICT (of, which) DO UPDATE
             SET failed_attempts = least(fault.failed_attempts + 1, $4)
         RETURNING failing_since, failed_attempts, began_at IS NOT NULL",
    )
    .bind(of)
    .bind(&which)
    .bind(now)
    .bind(FAILURES)
    .fetch_one(&mut *tx)
    .await?;
    let entry = if !began && (for_good || is_a_fault(attempts, since, now)) {
        sqlx::query("UPDATE faults SET began_at = $3, reason = $4 WHERE (of, which) = ($1, $2)")
            .bind(of)
            .bind(&which)
            .bind(now)
            .bind(reason.word())
            .execute(&mut *tx)
            .await?;
        let began = What::FaultBegan {
            of: what.fault_of(),
            since,
            reason,
        };
        let recording = Recording::core(clock);
        Some(security_record::write(&mut *tx, recording, began, &concerned).await?)
    } else {
        None
    };
    tx.commit().await?;
    security_record::log(entry);
    Ok(())
}

/// Since when `what` has a fault, which the record tells of; none while it has none.
pub async fn since(db: &PgPool, what: Attempted) -> sqlx::Result<Option<OffsetDateTime>> {
    let (of, which) = what.row();
    sqlx::query_scalar(
        "SELECT failing_since FROM faults WHERE (of, which) = ($1, $2) AND began_at IS NOT NULL",
    )
    .bind(of)
    .bind(which)
    .fetch_optional(db)
    .await
}

/// Whether the fault that sending mail has is that the server refuses the messages; none while it has no
/// fault.
pub async fn messages_refused(db: &PgPool) -> sqlx::Result<Option<bool>> {
    let reason: Option<Option<String>> = sqlx::query_scalar(
        "SELECT reason FROM faults WHERE of = 'mail_sending' AND began_at IS NOT NULL",
    )
    .fetch_optional(db)
    .await?;
    let refused = Reason::from(Answered::MessagesRefused).word();
    Ok(reason.map(|reason| reason == refused))
}

/// What the core is set to do as it starts.
#[derive(Debug)]
pub struct Set<'a> {
    pub reads_mail: bool,
    pub sends_mail: bool,
    /// The settings that a function of the product needs, by name, and whether each is missing.
    pub settings: &'a [(&'static str, bool)],
}

/// Tells of the settings that are missing since this start and of those given since the last one, and ends
/// the faults of what the core is no longer set to do.
pub async fn at_startup(db: &PgPool, clock: &Clock, set: &Set<'_>) -> sqlx::Result<()> {
    let mut entries = Vec::new();
    let mut tx = db.begin().await?;
    let mail = [
        (
            set.reads_mail,
            Attempted::MailReading,
            Concerned::MailReading,
        ),
        (
            set.sends_mail,
            Attempted::MailSending,
            Concerned::MailSending,
        ),
    ];
    for (does, what, concerned) in mail {
        if !does {
            entries.extend(end(&mut tx, clock, what, &concerned, EndedBy::NotSet).await?);
        }
    }
    for &(name, missing) in set.settings {
        let changed = if missing {
            let missing = "INSERT INTO faults (of, which, failing_since, failed_attempts, began_at)
                           VALUES ('setting', $1, $2, 1, $2) ON CONFLICT DO NOTHING";
            sqlx::query(missing).bind(name).bind(clock.now())
        } else {
            let given = "DELETE FROM faults WHERE (of, which) = ('setting', $1)";
            sqlx::query(given).bind(name)
        };
        if changed.execute(&mut *tx).await?.rows_affected() == 0 {
            continue;
        }
        let what = if missing {
            What::SettingMissing(name)
        } else {
            What::SettingGiven(name)
        };
        let recording = Recording::core(clock);
        entries.push(security_record::write(&mut *tx, recording, what, &Concerned::Setting).await?);
    }
    tx.commit().await?;
    security_record::log(entries);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The words of a server or a library stay out of a reason, which is a word of the list.
    #[test]
    fn a_reason_is_one_word_of_the_list() {
        let words = |reason: Reason| serde_json::to_value(reason).unwrap();
        assert_eq!(words(SyslogFailure::Refused.into()), "refused");
        assert_eq!(
            words(Answered::CredentialsRefused.into()),
            "credentials_refused"
        );
        for (error, why) in [
            (
                io::Error::other("failed to lookup address information: ada@example.com"),
                Some(SyslogFailure::NameNotFound),
            ),
            (
                io::Error::new(ErrorKind::ConnectionRefused, "secret"),
                Some(SyslogFailure::Refused),
            ),
            (
                io::Error::new(ErrorKind::TimedOut, "secret"),
                Some(SyslogFailure::NoAnswer),
            ),
            (
                io::Error::new(ErrorKind::UnexpectedEof, "secret"),
                Some(SyslogFailure::Closed),
            ),
            (io::Error::other("secret"), None),
        ] {
            assert_eq!(of_connection(&error), why, "{error}");
        }
    }

    #[test]
    fn a_fault_takes_three_attempts_and_fifteen_seconds() {
        let since = OffsetDateTime::UNIX_EPOCH;
        let after = |seconds| since + time::Duration::seconds(seconds);
        assert!(!is_a_fault(2, since, after(3600)));
        assert!(!is_a_fault(3, since, after(14)));
        assert!(is_a_fault(3, since, after(15)));
        assert!(is_a_fault(3, since, after(-60)), "the clock was put back");
    }
}
