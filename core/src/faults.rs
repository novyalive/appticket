//! What of the product does not work, from when it begins to when it works again (docs/domain-rules.md,
//! "Security record"): reading and sending mail, an add-on, the syslog server and the database; and the
//! settings that are missing. The activity record has one entry when a fault begins and one when it ends,
//! whatever the attempts in between.
//!
//! A fault begins with the third failed attempt in a row ([`FAILURES`]), once [`FAILING_FOR`] has passed
//! since the first: what fails once and then works leaves nothing. It is counted from that first attempt, and
//! ends with the first that works.
//!
//! What fails has a row in the database from its first failed attempt until one works, for each way it is
//! tried ([`Attempted`]), which every core reads: so a restart, or a second core, neither tells a fault
//! twice nor forgets when it began. That row is what Administration says of it too. The first three attempts
//! and the beginning write it; those after only read it. The syslog server keeps the same in its own row
//! ([`crate::security_record::forwarding`]), and what the core knows of the database is only in memory while
//! it cannot reach it ([`crate::core_runs`]).
//!
//! No attempt may be due for a long time after one that failed. So the core looks by itself, every
//! [`LOOKING`], at the mail server and at the add-ons that have a row, and what it finds counts as any other
//! attempt.
//!
//! A reason is one of a fixed list, never the words of a server or a library, which may hold an address, a
//! name or a password: those stay in the core's log.

use std::time::Duration;

use serde::Serialize;
use sqlx::{PgConnection, PgExecutor, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::clock::Clock;
use crate::connection_failure::ConnectionFailure;
use crate::security_record::{self, Concerned, Recording, What, Written};

/// From how many failed attempts in a row on it is a fault, and how long after the first of them.
pub const FAILURES: i32 = 3;
pub const FAILING_FOR: Duration = Duration::from_secs(15);

/// How often what fails is looked at when nobody has anything for it to do: to tell when it is back, and
/// that it still fails.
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = FaultEndedBy)]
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

/// Why something does not work, as an entry of its fault says in `after.reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(untagged)]
#[schema(as = FaultReason)]
pub enum Reason {
    /// The connection did not come about or broke, for the same reasons as one to a syslog server.
    Connection(ConnectionFailure),
    Answered(Answered),
}

/// Why something that answers, or was not even asked, does not work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = FaultAnswered)]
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

impl From<ConnectionFailure> for Reason {
    fn from(why: ConnectionFailure) -> Reason {
        Reason::Connection(why)
    }
}

impl From<Answered> for Reason {
    fn from(why: Answered) -> Reason {
        Reason::Answered(why)
    }
}

/// The way something was tried. Mail is sent, and an add-on spoken to, in two ways that each fail and work
/// apart from the other: an attempt that works says it of its own way alone. What they are of has one fault,
/// which begins with the first way that has one and ends when none has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempted {
    MailReading,
    /// Connecting to the server that sends mail, up to its taking the password.
    MailServer,
    /// Having that server take a message.
    Messages,
    /// Delivering an event to an add-on.
    Deliveries(Uuid),
    /// Reading an add-on's states of its assets.
    Reads(Uuid),
}

impl Attempted {
    /// What it is of: the first two columns of the key of its row.
    fn thing(self) -> (&'static str, String) {
        match self {
            Attempted::MailReading => ("mail_reading", String::new()),
            Attempted::MailServer | Attempted::Messages => ("mail_sending", String::new()),
            Attempted::Deliveries(id) | Attempted::Reads(id) => ("addon", id.to_string()),
        }
    }

    /// The last column of that key.
    fn way(self) -> &'static str {
        match self {
            Attempted::MailReading => "",
            Attempted::MailServer => "server",
            Attempted::Messages => "messages",
            Attempted::Deliveries(_) => "events",
            Attempted::Reads(_) => "reads",
        }
    }

    fn fault_of(self) -> FaultOf {
        match self {
            Attempted::MailReading => FaultOf::MailReading,
            Attempted::MailServer | Attempted::Messages => FaultOf::MailSending,
            Attempted::Deliveries(_) | Attempted::Reads(_) => FaultOf::Addon,
        }
    }

    /// What the entry concerns; none for an add-on that is switched off, which is no fault. An add-on is
    /// held as it is until `tx` ends: whoever switches it off comes before or after.
    async fn concerned(self, tx: &mut PgConnection) -> sqlx::Result<Option<Concerned>> {
        Ok(match self {
            Attempted::MailReading => Some(Concerned::MailReading),
            Attempted::MailServer | Attempted::Messages => Some(Concerned::MailSending),
            Attempted::Deliveries(id) | Attempted::Reads(id) => {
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

/// Keeps that an attempt at `what` worked, and writes the entry of the end of the fault, if there was one and
/// no other way of trying the same still fails. When the database does not take that, the log says so and the
/// next attempt that works does it.
pub async fn works(db: &PgPool, clock: &Clock, what: Attempted) {
    let ended = async || -> sqlx::Result<Option<Written>> {
        // As a rule nothing failed, and nothing is written or locked.
        let (of, which) = what.thing();
        let failing = "SELECT EXISTS (SELECT FROM faults WHERE (of, which, way) = ($1, $2, $3))";
        let failing = sqlx::query_scalar(failing).bind(of).bind(which);
        if !failing.bind(what.way()).fetch_one(db).await? {
            return Ok(None);
        }
        let mut tx = db.begin().await?;
        let Some(concerned) = what.concerned(&mut tx).await? else {
            return Ok(None);
        };
        let way = Some(what.way());
        let entry = forget(&mut tx, clock, what, way, &concerned, EndedBy::WorksAgain).await?;
        tx.commit().await?;
        Ok(entry)
    };
    match ended().await {
        Ok(entry) => security_record::log(entry),
        Err(error) => tracing::warn!(?what, %error, "keeping that it works again did not work"),
    }
}

/// Forgets that what `what` is of fails, in whichever way it was tried, with the entry of the end of its fault
/// if it had one. An add-on, which `concerned` names, is locked before, by the caller.
pub async fn end(
    tx: &mut Transaction<'_, Postgres>,
    clock: &Clock,
    what: Attempted,
    concerned: &Concerned,
    by: EndedBy,
) -> sqlx::Result<Option<Written>> {
    forget(tx, clock, what, None, concerned, by).await
}

/// Forgets that `way` of what `what` is of fails, or all of them, with the entry of the end of the fault if
/// that ends it.
async fn forget(
    tx: &mut Transaction<'_, Postgres>,
    clock: &Clock,
    what: Attempted,
    way: Option<&str>,
    concerned: &Concerned,
    by: EndedBy,
) -> sqlx::Result<Option<Written>> {
    one_at_a_time(tx).await?;
    let (of, which) = what.thing();
    let forgotten: Vec<Option<OffsetDateTime>> = sqlx::query_scalar(
        "DELETE FROM faults WHERE (of, which) = ($1, $2) AND way = coalesce($3, way)
         RETURNING CASE WHEN began_at IS NOT NULL THEN failing_since END",
    )
    .bind(of)
    .bind(which)
    .bind(way)
    .fetch_all(&mut **tx)
    .await?;
    let Some(since) = forgotten.into_iter().flatten().next() else {
        return Ok(None);
    };
    if since_of(&mut **tx, what).await?.is_some() {
        return Ok(None);
    }
    let ended = What::FaultEnded {
        of: what.fault_of(),
        since,
        until: clock.now(),
        by,
    };
    let entry = security_record::write(&mut **tx, Recording::core(clock), ended, concerned);
    entry.await.map(Some)
}

/// Has whoever changes what fails wait until `tx` ends: the ways of one thing are of one fault, and a row that
/// is not there yet cannot be locked. It is taken a few times for each fault, and not at each attempt.
async fn one_at_a_time(tx: &mut PgConnection) -> sqlx::Result<()> {
    sqlx::query("LOCK TABLE faults IN SHARE ROW EXCLUSIVE MODE")
        .execute(tx)
        .await?;
    Ok(())
}

async fn one_more_failure(
    db: &PgPool,
    clock: &Clock,
    what: Attempted,
    reason: Reason,
    for_good: bool,
) -> sqlx::Result<()> {
    let now = clock.now();
    let (of, which) = what.thing();
    let known: Option<(OffsetDateTime, i32, bool)> = sqlx::query_as(
        "SELECT failing_since, failed_attempts, began_at IS NOT NULL FROM faults
         WHERE (of, which, way) = ($1, $2, $3)",
    )
    .bind(of)
    .bind(&which)
    .bind(what.way())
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
    one_at_a_time(&mut tx).await?;
    let of_another_way = since_of(&mut *tx, what).await?;
    let (since, attempts, began): (OffsetDateTime, i32, bool) = sqlx::query_as(
        "INSERT INTO faults AS fault (of, which, way, failing_since, failed_attempts, reason)
         VALUES ($1, $2, $3, $4, 1, $6)
         ON CONFLICT (of, which, way) DO UPDATE
             SET failed_attempts = least(fault.failed_attempts + 1, $5),
                 reason = CASE WHEN fault.began_at IS NULL THEN $6 ELSE fault.reason END
         RETURNING failing_since, failed_attempts, began_at IS NOT NULL",
    )
    .bind(of)
    .bind(&which)
    .bind(what.way())
    .bind(now)
    .bind(FAILURES)
    .bind(reason.word())
    .fetch_one(&mut *tx)
    .await?;
    let is_a_fault = for_good || is_a_fault(attempts, since, now);
    let mut entry = None;
    // A way that fails while another has a fault is part of that one, whatever its own attempts.
    if !began && (is_a_fault || of_another_way.is_some()) {
        let since = of_another_way.unwrap_or(since);
        sqlx::query(
            "UPDATE faults SET began_at = $4, failing_since = $5
             WHERE (of, which, way) = ($1, $2, $3)",
        )
        .bind(of)
        .bind(&which)
        .bind(what.way())
        .bind(now)
        .bind(since)
        .execute(&mut *tx)
        .await?;
        if of_another_way.is_none() {
            let began = What::FaultBegan {
                of: what.fault_of(),
                since,
                reason,
            };
            let recording = Recording::core(clock);
            entry = Some(security_record::write(&mut *tx, recording, began, &concerned).await?);
        }
    }
    tx.commit().await?;
    security_record::log(entry);
    Ok(())
}

/// Since when what `what` is of has a fault, which the record tells of, whichever way it was tried; none
/// while it has none.
pub async fn since(db: &PgPool, what: Attempted) -> sqlx::Result<Option<OffsetDateTime>> {
    since_of(db, what).await
}

async fn since_of(
    db: impl PgExecutor<'_>,
    what: Attempted,
) -> sqlx::Result<Option<OffsetDateTime>> {
    let (of, which) = what.thing();
    sqlx::query_scalar(
        "SELECT min(failing_since) FROM faults
         WHERE (of, which) = ($1, $2) AND began_at IS NOT NULL",
    )
    .bind(of)
    .bind(which)
    .fetch_one(db)
    .await
}

/// What fails of the server that sends mail, also when it is no fault yet.
pub struct ServerFails {
    /// Whether it refuses the password.
    pub password_refused: bool,
}

/// Whether the server that sends mail fails; none while it takes the connection and the password, also when
/// it refuses the messages.
pub async fn mail_server_fails(db: &PgPool) -> sqlx::Result<Option<ServerFails>> {
    let refused = Reason::from(Answered::CredentialsRefused).word();
    let password_refused: Option<bool> = sqlx::query_scalar(
        "SELECT reason IS NOT DISTINCT FROM $1 FROM faults
         WHERE (of, way) = ('mail_sending', 'server')",
    )
    .bind(refused)
    .fetch_optional(db)
    .await?;
    Ok(password_refused.map(|password_refused| ServerFails { password_refused }))
}

/// What the core knows of a setting as it starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    Given,
    /// Something the product does needs it.
    Missing,
    /// It is not given, and nothing needs it as the core is set.
    NotNeeded,
}

impl Setting {
    /// One that something always needs, given or not.
    pub fn needed(given: bool) -> Setting {
        if given {
            Setting::Given
        } else {
            Setting::Missing
        }
    }
}

/// What the core is set to do as it starts.
#[derive(Debug)]
pub struct Set<'a> {
    pub reads_mail: bool,
    pub sends_mail: bool,
    /// The settings that a function of the product needs, by name.
    pub settings: &'a [(&'static str, Setting)],
}

/// Tells of the settings that are missing since this start and of those given since the last one, and ends
/// the faults of what the core is no longer set to do.
pub async fn at_startup(db: &PgPool, clock: &Clock, set: &Set<'_>) -> sqlx::Result<()> {
    let mut entries = Vec::new();
    let mut tx = db.begin().await?;
    one_at_a_time(&mut tx).await?;
    let mail = [
        (
            set.reads_mail,
            Attempted::MailReading,
            Concerned::MailReading,
        ),
        (
            set.sends_mail,
            Attempted::MailServer,
            Concerned::MailSending,
        ),
    ];
    for (does, what, concerned) in mail {
        if !does {
            entries.extend(end(&mut tx, clock, what, &concerned, EndedBy::NotSet).await?);
        }
    }
    for &(name, setting) in set.settings {
        let changed = if setting == Setting::Missing {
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
        let what = match setting {
            Setting::Missing => What::SettingMissing(name),
            Setting::Given => What::SettingGiven(name),
            // It was missing, and is as it was.
            Setting::NotNeeded => continue,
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
    use crate::connection_failure::of_connection;
    use std::io::{self, ErrorKind};

    /// The words of a server or a library stay out of a reason, which is a word of the list.
    #[test]
    fn a_reason_is_one_word_of_the_list() {
        let words = |reason: Reason| serde_json::to_value(reason).unwrap();
        assert_eq!(words(ConnectionFailure::Refused.into()), "refused");
        assert_eq!(
            words(Answered::CredentialsRefused.into()),
            "credentials_refused"
        );
        for (error, why) in [
            (
                io::Error::other("failed to lookup address information: ada@example.com"),
                Some(ConnectionFailure::NameNotFound),
            ),
            (
                io::Error::new(ErrorKind::ConnectionRefused, "secret"),
                Some(ConnectionFailure::Refused),
            ),
            (
                io::Error::new(ErrorKind::TimedOut, "secret"),
                Some(ConnectionFailure::NoAnswer),
            ),
            (
                io::Error::new(ErrorKind::UnexpectedEof, "secret"),
                Some(ConnectionFailure::Closed),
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
