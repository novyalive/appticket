//! The syslog server the entries of the activity record are sent to (docs/domain-rules.md, "Security
//! record"): what an Administrator tries, sets up, changes and removes, and what whoever reads the record
//! is told of the sending. [`super::forwarding`] sends the entries.
//!
//! # The server until now is told first
//!
//! The entry of a change goes to the server used until then before another takes over, none does or it is
//! sent less, so that the sending never stops without a word there. An entry never changes, and says when
//! that server did not confirm that it received it: so the core tells it before it writes the entry. No
//! transaction is open meanwhile. The change has the server's row for itself instead, for [`CHANGE_TAKES`]
//! at most: any other is refused, and the entries that wait stay where they are.
//!
//! What the change writes is written once before, and undone: what the database refuses is refused before
//! the server is told of anything. The server is sent the entry as it was written then. Only the counts of
//! what waits of a category left out can differ in the record, when entries are written or sent while the
//! server is told: one that stays is then sent the record's own entry too. Should writing it fail all the
//! same, the server has the entry of a change that was not made.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgExecutor, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use tokio_rustls::rustls::RootCertStore;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use utoipa::ToSchema;
use uuid::Uuid;

use super::categories::{Category, SyslogSeverity};
use super::connection::{SyslogFailure, send};
use super::forwarding::{CLOCKS_APART, all_well_if_nothing_waits, end_of_fault, is_left_out};
use super::syslog_message::{frames, test_frame};
use super::{Concerned, Recording, Stamp, What, Written};
use crate::advisory_locks::{SYSLOG_SERVER, take_the_turn};
use crate::clock::Clock;
use crate::error::{Error, Result, rule};
use crate::faults::{EndedBy, is_a_fault};

/// What only an Administrator does, as its refusals say it.
pub const CHANGE: &str = "set up, change or remove the syslog server";

/// The port of syslog over TLS (RFC 5425).
const PORT_OVER_TLS: u16 = 6514;

/// The port that syslog over plain TCP has by custom: no RFC gives it one (RFC 6587).
const PORT_WITHOUT_ENCRYPTION: u16 = 514;

/// How long trying a server takes at most.
const TRYING: Duration = Duration::from_secs(15);

/// How long the server until now has to confirm the entry of its change, which then goes ahead.
const TELLING: Duration = Duration::from_secs(5);

/// How long a change has the server's row for itself: more than telling the server and writing take. One
/// whose core ended meanwhile holds up the others, and the sending of what waits, for so long and for as long
/// as clocks are apart.
const CHANGE_TAKES: Duration = Duration::from_secs(30);

/// How long the text of the authorities' certificates may be, in bytes: far more than a few take.
const LONGEST_AUTHORITY: usize = 64 * 1024;

/// The syslog server that the entries of the activity record are sent to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SyslogServer {
    /// Its name, such as `logs.example.com`, or its IP address: its certificate must be for it.
    pub host: String,
    pub port: u16,
    /// Whether the entries are sent over TLS; when they are not, whoever can read the network between the
    /// two reads them, and nothing says that the server is the right one.
    pub encrypted: bool,
    /// The certificates of the authorities that its own is checked against, in PEM; null for the
    /// public authorities. When there are some, no other authority is taken. Null without encryption, as
    /// no certificate is checked.
    pub certificate_authority: Option<String>,
    /// The fingerprint of each of those certificates, such as `sha-256:4F:0A:…`; none for the public
    /// authorities. Entries of the record have these in the place of the certificates.
    pub authority_fingerprints: Vec<String>,
    /// The entries sent are those of this severity and of the more severe ones.
    pub lowest_severity: SyslogSeverity,
    /// The entries sent are those of these categories: one at least, each once.
    pub categories: Vec<Category>,
}

/// The categories sent unless others are chosen: all but the work on tickets, which tells what each agent
/// does.
pub const USUAL_CATEGORIES: [Category; 3] = [
    Category::Security,
    Category::Configuration,
    Category::Operation,
];

/// Where the entries of the activity record are sent.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecurityRecordForwarding {
    /// Null when no server is set up, and the entries go nowhere but the record and the core's log.
    pub syslog_server: Option<SyslogServer>,
    /// Set from the third attempt to send that fails, once 15 seconds have passed since the first one, until
    /// every entry that waits has arrived; null otherwise.
    pub not_arriving: Option<EntriesNotArriving>,
    /// How many entries were removed at the end of their retention time before they could be sent, since the
    /// server was set up.
    pub ended_unsent: i64,
}

/// Entries of the activity record that the syslog server has not received.
#[derive(Debug, Serialize, ToSchema)]
pub struct EntriesNotArriving {
    /// When the first attempt failed.
    #[serde(with = "time::serde::rfc3339")]
    pub since: OffsetDateTime,
    /// How many entries wait to be sent.
    pub waiting: i64,
    /// Why the last attempt failed; null once one succeeded, or the server was changed: those that wait are
    /// being sent.
    pub reason: Option<SyslogFailure>,
}

/// What came of trying a syslog server.
#[derive(Debug, Serialize, ToSchema)]
pub struct SyslogServerTried {
    /// Why the server did not take the test message; null when it did.
    pub reason: Option<SyslogFailure>,
}

impl SyslogServer {
    /// What an Administrator gives, checked: a server that can be connected to, on the usual port unless
    /// another is given, and authorities whose certificates can be read. Without encryption it takes the
    /// Administrator's word that they know what that means.
    pub fn checked(
        host: &str,
        port: Option<u16>,
        encryption: Encryption,
        certificate_authority: Option<&str>,
        lowest_severity: SyslogSeverity,
        mut categories: Vec<Category>,
    ) -> Result<SyslogServer> {
        let encrypted = match encryption {
            Encryption::Tls => true,
            Encryption::None { acknowledged: true } => false,
            Encryption::None {
                acknowledged: false,
            } => return Err(Error::UnencryptedNotAcknowledged),
        };
        let host = checked_host(host)?;
        let port = port.unwrap_or(match encrypted {
            true => PORT_OVER_TLS,
            false => PORT_WITHOUT_ENCRYPTION,
        });
        if port == 0 {
            return rule(
                "the syslog server's port is from 1 to 65535: 6514 as a rule, or 514 without encryption",
            );
        }
        if !encrypted && certificate_authority.is_some() {
            return rule(
                "without encryption no certificate is checked: leave the authority's out, or have the \
                 entries sent over TLS",
            );
        }
        let certificate_authority = certificate_authority.map(only_certificates).transpose()?;
        // The same ones in another order are no change.
        categories.sort();
        categories.dedup();
        if categories.is_empty() {
            return rule(
                "choose at least one category of entries to send, or remove the syslog server",
            );
        }
        Ok(SyslogServer {
            host,
            port,
            encrypted,
            authority_fingerprints: fingerprints(certificate_authority.as_deref()),
            certificate_authority,
            lowest_severity,
            categories,
        })
    }

    /// Whether `other` is reached the same way and checked for the same: only the entries it is sent differ.
    /// The statement of a failed attempt ([`super::forwarding`]) compares the same values.
    fn is_reached_as(&self, other: &SyslogServer) -> bool {
        fn how(server: &SyslogServer) -> (&str, u16, bool, Option<&str>) {
            let SyslogServer {
                host,
                port,
                encrypted,
                certificate_authority,
                authority_fingerprints: _,
                lowest_severity: _,
                categories: _,
            } = server;
            (host, *port, *encrypted, certificate_authority.as_deref())
        }
        how(self) == how(other)
    }

    /// Whether it is sent every entry that `other` would be.
    fn is_sent_as_much_as(&self, other: &SyslogServer) -> bool {
        self.lowest_severity.lets_as_much_as(other.lowest_severity)
            && other.categories.iter().all(|c| self.categories.contains(c))
    }

    /// Its values as an entry holds them.
    pub(super) fn recorded(&self) -> Value {
        json!({
            "host": self.host,
            "port": self.port,
            "encrypted": self.encrypted,
            "authority_fingerprints": self.authority_fingerprints,
            "lowest_severity": self.lowest_severity,
            "categories": self.categories,
        })
    }
}

/// How an Administrator has the entries sent.
#[derive(Debug, Clone, Copy)]
pub enum Encryption {
    Tls,
    /// Over plain TCP; `acknowledged` when they say that they know that it can be read on the way.
    None {
        acknowledged: bool,
    },
}

/// `host` as it is connected to and as the server's certificate is checked for: an IP address, or a
/// name in lower case, one with letters outside ASCII in its ASCII form.
fn checked_host(host: &str) -> Result<String> {
    let host = host.trim();
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    if let Ok(address) = bare.unwrap_or(host).parse::<IpAddr>() {
        return Ok(address.to_string());
    }
    if let Ok(url::Host::Domain(name)) = url::Host::parse(host)
        && name.len() <= 253
        && ServerName::try_from(name.as_str()).is_ok()
    {
        return Ok(name);
    }
    rule(
        "the syslog server is given by its name, such as logs.example.com, or its IP address, without \
         a scheme or a port",
    )
}

/// The certificates in `text`, in PEM, each of an authority that can be read, without what is around
/// them. Anything else in PEM is refused, a private key above all: nothing of it is kept or said.
fn only_certificates(text: &str) -> Result<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    if text.contains("PRIVATE KEY") {
        return rule(
            "nothing was saved: the text holds a private key, which must stay on the machine it is of; \
             give only the authority's certificate, from BEGIN CERTIFICATE to END CERTIFICATE",
        );
    }
    if text.len() > LONGEST_AUTHORITY {
        return rule("the certificates of the authorities take at most 64 kB of text");
    }
    let mut certificates = String::new();
    let mut inside = false;
    for line in text.lines().map(str::trim) {
        if line == BEGIN && !inside {
            inside = true;
        } else if line.starts_with("-----BEGIN ") || (line.starts_with("-----END ") && line != END)
        {
            return rule(
                "the text of the authority's certificate holds something else too: give only what goes \
                 from BEGIN CERTIFICATE to END CERTIFICATE",
            );
        }
        if inside {
            certificates.push_str(line);
            certificates.push('\n');
        }
        inside &= line != END;
    }
    if certificates.is_empty() {
        return rule(
            "the certificate of the authority is given in PEM, the text from BEGIN CERTIFICATE to END \
             CERTIFICATE",
        );
    }
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(certificates.as_bytes()) {
        if inside || certificate.map_or(true, |read| roots.add(read).is_err()) {
            return rule(
                "a certificate of the authority cannot be read: give it whole, as it is in its PEM file",
            );
        }
    }
    Ok(certificates)
}

/// The SHA-256 fingerprint of each certificate, as RFC 5425 writes them.
fn fingerprints(certificates: Option<&str>) -> Vec<String> {
    CertificateDer::pem_slice_iter(certificates.unwrap_or_default().as_bytes())
        .flatten()
        .map(|certificate| {
            let bytes: Vec<String> = Sha256::digest(&certificate)
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect();
            format!("sha-256:{}", bytes.join(":"))
        })
        .collect()
}

/// The server there is now, if one is set up, and whether the entries arrive.
pub async fn current(db: &PgPool, clock: &Clock) -> Result<SecurityRecordForwarding> {
    // In one statement, so that an entry removed meanwhile is counted once: with those that wait for it to be
    // cleared or with those cleared.
    let how_it_goes: Option<HowItGoes> = sqlx::query_as(
        "SELECT host, port, encrypted, certificate_authority, lowest_severity, categories,
                failed_attempts, failing_since, failing_for, waiting,
                ended_unsent + ended AS ended_unsent
         FROM syslog_server,
              LATERAL (SELECT count(entry.id) AS waiting,
                              count(*) - count(entry.id) AS ended
                       FROM security_record_to_send to_send
                       LEFT JOIN security_record entry ON entry.id = to_send.entry_id
                       WHERE to_send.setup_id = syslog_server.setup_id) entries",
    )
    .fetch_optional(db)
    .await?;
    let Some(now) = how_it_goes else {
        return Ok(SecurityRecordForwarding {
            syslog_server: None,
            not_arriving: None,
            ended_unsent: 0,
        });
    };
    // Said when it is a fault: a server that restarts goes unsaid, also when several cores make the attempts
    // one right after the other.
    let said = now.waiting > 0
        && now
            .failing_since
            .is_some_and(|since| is_a_fault(now.failed_attempts, since, clock.now()));
    Ok(SecurityRecordForwarding {
        syslog_server: Some(now.server.into()),
        not_arriving: now
            .failing_since
            .filter(|_| said)
            .map(|since| EntriesNotArriving {
                since,
                waiting: now.waiting,
                reason: now.failing_for,
            }),
        ended_unsent: now.ended_unsent,
    })
}

#[derive(sqlx::FromRow)]
struct HowItGoes {
    #[sqlx(flatten)]
    server: Stored,
    failed_attempts: i32,
    failing_since: Option<OffsetDateTime>,
    failing_for: Option<SyslogFailure>,
    waiting: i64,
    ended_unsent: i64,
}

/// The server as the database has it.
#[derive(sqlx::FromRow)]
struct Stored {
    host: String,
    port: i32,
    encrypted: bool,
    certificate_authority: Option<String>,
    lowest_severity: SyslogSeverity,
    categories: Vec<Category>,
}

impl From<Stored> for SyslogServer {
    fn from(stored: Stored) -> SyslogServer {
        SyslogServer {
            host: stored.host,
            // The database holds the limits of a port.
            port: stored.port as u16,
            encrypted: stored.encrypted,
            authority_fingerprints: fingerprints(stored.certificate_authority.as_deref()),
            certificate_authority: stored.certificate_authority,
            lowest_severity: stored.lowest_severity,
            categories: stored.categories,
        }
    }
}

/// The server there is now, if one is set up, after which setting up it is of.
pub(super) async fn set_up_now(
    db: impl PgExecutor<'_>,
) -> sqlx::Result<Option<(Uuid, SyslogServer)>> {
    #[derive(sqlx::FromRow)]
    struct SetUp {
        setup_id: Uuid,
        #[sqlx(flatten)]
        server: Stored,
    }
    let now: Option<SetUp> = sqlx::query_as(
        "SELECT setup_id, host, port, encrypted, certificate_authority, lowest_severity, categories
         FROM syslog_server",
    )
    .fetch_optional(db)
    .await?;
    Ok(now.map(|now| (now.setup_id, now.server.into())))
}

/// Sends a test message to `server`, from `hostname`, and says what came of it: nothing that the server
/// sent, only which of the reasons it is. Nothing is saved, and it is no entry. The caller checks the
/// agent's role and access.
pub async fn try_out(clock: &Clock, hostname: &str, server: &SyslogServer) -> SyslogServerTried {
    let message = test_frame(clock.now(), hostname);
    let sent = send(clock, server, &[message], TRYING).await;
    SyslogServerTried {
        reason: sent.err().map(|failed| failed.why),
    }
}

/// What an Administrator makes of the server until now: another one, or none.
#[derive(Debug, Clone, Copy)]
struct Change<'a> {
    before: Option<&'a SyslogServer>,
    after: Option<&'a SyslogServer>,
}

/// Has the entries sent to `server` from now on, with the entry of the change: the first one sent, when
/// there was no server. When there was another, those it was not sent yet go to the new one. The same
/// server as before changes nothing and has none. The caller checks the agent's role and access.
pub async fn set(
    db: &PgPool,
    recording: Recording<'_>,
    hostname: &str,
    server: &SyslogServer,
) -> Result<()> {
    change(db, recording, hostname, Some(server)).await
}

/// Sends no entry from now on, not those that wait either, which stay in the record; with the entry of
/// the change, if there was a server. The caller checks the agent's role and access.
pub async fn remove(db: &PgPool, recording: Recording<'_>, hostname: &str) -> Result<()> {
    change(db, recording, hostname, None).await
}

/// Sets up, changes or removes the server, which is told first when it is replaced or removed (see the
/// module's own words).
async fn change(
    db: &PgPool,
    recording: Recording<'_>,
    hostname: &str,
    after: Option<&SyslogServer>,
) -> Result<()> {
    let mut tx = db.begin().await?;
    let before = locked(&mut tx, recording, None).await?;
    let change = Change {
        before: before.as_ref(),
        after,
    };
    if change.before == after {
        return Ok(());
    }
    let stamp = Stamp::now(recording.clock);
    let Some(before) = change.told_first() else {
        let entry = change.write(&mut tx, recording, stamp, false).await?;
        let ended =
            all_well_if_nothing_waits(&mut tx, recording.clock, EndedBy::NothingWaits).await?;
        tx.commit().await?;
        super::log([Some(entry), ended].into_iter().flatten());
        return Ok(());
    };

    // Written once, and undone.
    let mut rehearsal = sqlx::Acquire::begin(&mut tx).await?;
    let Written(rehearsed) = change
        .write(&mut rehearsal, recording, stamp, false)
        .await?;
    rehearsal.rollback().await?;
    let mine = Uuid::new_v4();
    sqlx::query("UPDATE syslog_server SET changing = $1, changing_until = $2")
        .bind(mine)
        .bind(recording.clock.now() + CHANGE_TAKES)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let message = frames(&rehearsed, hostname);
    let told = send(recording.clock, before, &[message], TELLING).await;
    let changed = async {
        let mut tx = db.begin().await?;
        locked(&mut tx, recording, Some(mine)).await?;
        let failing = fault_there_is(&mut *tx).await?;
        let entry = change.write(&mut tx, recording, stamp, told.is_err());
        let entry = entry.await?;
        if change.stays() {
            let has_it = told.is_ok() && entry.0.after == rehearsed.after;
            wait_unless(has_it, &mut tx, &entry).await?;
        }
        // Only now that this entry waits, or does not: while it does the server still fails.
        let ended = match (change.after, failing) {
            (None, Some(since)) => {
                Some(end_of_fault(&mut tx, recording.clock, since, EndedBy::Removed).await?)
            }
            _ => all_well_if_nothing_waits(&mut tx, recording.clock, EndedBy::NothingWaits).await?,
        };
        tx.commit().await?;
        Ok((entry, ended))
    };
    match changed.await {
        Ok((entry, ended)) => {
            super::log([Some(entry), ended].into_iter().flatten());
            Ok(())
        }
        Err(error) => {
            if told.is_ok() {
                tracing::warn!(
                    entry = %rehearsed.id,
                    host = before.host,
                    port = before.port,
                    "the syslog server was told of a change of it that was then not made"
                );
            }
            // Or the next change waits until it is over.
            let _ = sqlx::query(
                "UPDATE syslog_server SET changing = NULL, changing_until = NULL WHERE changing = $1",
            )
            .bind(mine)
            .execute(db)
            .await;
            Err(error)
        }
    }
}

impl<'a> Change<'a> {
    /// The server until now, when it is to be told before the change is made: it is replaced or removed, or
    /// will be sent less.
    fn told_first(self) -> Option<&'a SyslogServer> {
        self.before.filter(|before| {
            self.after.is_none_or(|after| {
                !after.is_reached_as(before) || !after.is_sent_as_much_as(before)
            })
        })
    }

    /// Whether the server stays, only sent more or less.
    fn stays(self) -> bool {
        let there = self.before.zip(self.after);
        there.is_some_and(|(before, after)| after.is_reached_as(before))
    }

    /// Writes the change and its entry, which says when the server until now, told first, left it
    /// `unconfirmed`.
    ///
    /// The entry is then sent as any other, when what the server is to be sent from now on includes it; that
    /// of a removal goes to nobody from here. The entries that wait of a category that is no longer chosen are
    /// not sent, and this one says how many they are now.
    async fn write(
        self,
        tx: &mut Transaction<'_, Postgres>,
        recording: Recording<'_>,
        stamp: Stamp,
        unconfirmed: bool,
    ) -> Result<Written> {
        let left_out = &match self.after {
            Some(server) => {
                self.keep(tx, server).await?;
                self.leave_out(tx).await?
            }
            None => {
                for statement in [
                    "DELETE FROM syslog_server",
                    "DELETE FROM security_record_to_send",
                ] {
                    sqlx::query(statement).execute(&mut **tx).await?;
                }
                BTreeMap::new()
            }
        };
        let what = match (self.before, self.after) {
            (None, Some(after)) => What::SyslogServerSetUp(after),
            (Some(before), Some(after)) => What::SyslogServerChanged {
                before,
                after,
                unconfirmed,
                left_out,
            },
            (Some(before), None) => What::SyslogServerRemoved {
                before,
                unconfirmed,
            },
            (None, None) => return rule("there is no syslog server to change"),
        };
        let concerned = &Concerned::SyslogServer;
        Ok(super::write_as(stamp, &mut **tx, recording, what, concerned).await?)
    }

    /// Has the entries that wait of a category that is no longer chosen wait no more, and says how many they
    /// were of each; but one of a change of the server, that it did not confirm, still goes.
    async fn leave_out(
        self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> sqlx::Result<BTreeMap<Category, i64>> {
        let fewer = self.before.zip(self.after).is_some_and(|(before, after)| {
            let mut sent = before.categories.iter();
            sent.any(|category| !after.categories.contains(category))
        });
        if !fewer {
            return Ok(BTreeMap::new());
        }
        let left_out: Vec<(Category, i64)> = sqlx::query_as(concat!(
            "WITH left_out AS (
                 DELETE FROM security_record_to_send waiting
                 USING security_record entry, syslog_server server
                 WHERE entry.id = waiting.entry_id AND ",
            is_left_out!(),
            " RETURNING entry.category)
             SELECT category, count(*) FROM left_out GROUP BY category"
        ))
        .fetch_all(&mut **tx)
        .await?;
        Ok(left_out.into_iter().collect())
    }

    /// Keeps `server` as the one there is: the same setting up while it is changed, so that what waits for the
    /// one before is still sent. Why the one before failed says nothing of another.
    async fn keep(self, tx: &mut Transaction<'_, Postgres>, server: &SyslogServer) -> Result<()> {
        sqlx::query(
            "INSERT INTO syslog_server AS there
                 (setup_id, host, port, encrypted, certificate_authority, lowest_severity,
                  categories)
             VALUES ($1, $2, $3, $4, $5, $6, $8)
             ON CONFLICT (only_one) DO UPDATE SET host = excluded.host, port = excluded.port,
                 encrypted = excluded.encrypted,
                 certificate_authority = excluded.certificate_authority,
                 lowest_severity = excluded.lowest_severity,
                 categories = excluded.categories,
                 failing_for = CASE WHEN $7 THEN NULL ELSE there.failing_for END,
                 changing = NULL, changing_until = NULL",
        )
        .bind(Uuid::new_v4())
        .bind(&server.host)
        .bind(i32::from(server.port))
        .bind(server.encrypted)
        .bind(&server.certificate_authority)
        .bind(server.lowest_severity)
        .bind(!self.stays())
        .bind(&server.categories)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}

/// Since when the server there is has a fault that the record tells of, if it has one.
async fn fault_there_is(db: impl PgExecutor<'_>) -> sqlx::Result<Option<OffsetDateTime>> {
    sqlx::query_scalar(
        "SELECT failing_since FROM syslog_server
         WHERE fault_recorded AND failing_since IS NOT NULL",
    )
    .fetch_optional(db)
    .await
}

/// Has `entry`, of a change of a server that stays and will be sent less, sent to it as any other entry,
/// whatever its severity and category; not when it `has_it` already, as it is in the record.
async fn wait_unless(
    has_it: bool,
    tx: &mut Transaction<'_, Postgres>,
    Written(entry): &Written,
) -> sqlx::Result<()> {
    let waits = match has_it {
        true => "DELETE FROM security_record_to_send WHERE (at, entry_id) = ($1, $2)",
        false => {
            "INSERT INTO security_record_to_send (at, entry_id, setup_id)
             SELECT $1, $2, setup_id FROM syslog_server
             ON CONFLICT DO NOTHING"
        }
    };
    sqlx::query(waits)
        .bind(entry.at)
        .bind(entry.id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// The server there is, which nobody else changes until `tx` ends. It is refused to an agent who is no
/// Administrator now, while another agent makes a change, and when `mine` is no longer the one being made.
async fn locked(
    tx: &mut Transaction<'_, Postgres>,
    recording: Recording<'_>,
    mine: Option<Uuid>,
) -> Result<Option<SyslogServer>> {
    let agent = recording.by.require_agent(CHANGE)?;
    // Whether they are active, their access and their role, as they are now.
    crate::agents::lock_signed_in(tx, agent)
        .await?
        .require_all(CHANGE)?;
    crate::roles::require_administrator_now(tx, agent, CHANGE).await?;
    take_the_turn(tx, SYSLOG_SERVER).await?;
    if being_changed(&mut **tx, recording.clock).await? != mine {
        return rule(
            "the syslog server is being changed by someone else at this moment: look at what it is in a \
             few seconds, and try again",
        );
    }
    Ok(set_up_now(&mut **tx).await?.map(|(_, server)| server))
}

/// The change of the server that is being made, if there is one: while the server there is is told of it.
pub(super) async fn being_changed(
    db: impl PgExecutor<'_>,
    clock: &Clock,
) -> sqlx::Result<Option<Uuid>> {
    let now = clock.now();
    sqlx::query_scalar("SELECT changing FROM syslog_server WHERE changing_until BETWEEN $1 AND $2")
        .bind(now - CLOCKS_APART)
        .bind(now + CHANGE_TAKES + CLOCKS_APART)
        .fetch_optional(db)
        .await
}
