//! The syslog server the entries of the security record are sent to (docs/domain-rules.md, "Security
//! record"): what an Administrator sets up, changes and removes. [`super::forwarding`] sends them.

use std::net::IpAddr;

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgExecutor, PgPool, Postgres, Transaction};
use tokio_rustls::rustls::RootCertStore;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use utoipa::ToSchema;
use uuid::Uuid;

use super::severity::SyslogSeverity;
use super::{Concerned, Recording, What};
use crate::advisory_locks::{SYSLOG_SERVER, take_the_turn};
use crate::error::{Result, rule};

/// What only an Administrator does, as its refusals say it.
pub const CHANGE: &str = "set up, change or remove the syslog server";

/// The port of syslog over TLS (RFC 5425).
pub const DEFAULT_PORT: u16 = 6514;

/// How long the text of the authorities' certificates may be, in bytes: far more than a few take.
const LONGEST_AUTHORITY: usize = 64 * 1024;

/// The syslog server that the entries of the security record are sent to, over TLS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SyslogServer {
    /// Its name, such as `logs.example.com`, or its IP address: its certificate must be for it.
    pub host: String,
    pub port: u16,
    /// The certificates of the authorities that its own is checked against, in PEM; null for the
    /// public authorities. When there are some, no other authority is taken.
    pub certificate_authority: Option<String>,
    /// The fingerprint of each of those certificates, such as `sha-256:4F:0A:…`; none for the public
    /// authorities. Entries of the record have these in the place of the certificates.
    pub authority_fingerprints: Vec<String>,
    /// The entries sent are those of this severity and of the more severe ones.
    pub lowest_severity: SyslogSeverity,
}

/// Where the entries of the security record are sent.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecurityRecordForwarding {
    /// Null when no server is set up, and the entries go nowhere but the record and the core's log.
    pub syslog_server: Option<SyslogServer>,
}

impl SyslogServer {
    /// What an Administrator gives, checked: a server that can be connected to, and authorities whose
    /// certificates can be read.
    pub fn checked(
        host: &str,
        port: u16,
        certificate_authority: Option<&str>,
        lowest_severity: SyslogSeverity,
    ) -> Result<SyslogServer> {
        let host = checked_host(host)?;
        if port == 0 {
            return rule("the syslog server's port is from 1 to 65535, 6514 as a rule");
        }
        let certificate_authority = certificate_authority.map(only_certificates).transpose()?;
        Ok(SyslogServer {
            host,
            port,
            authority_fingerprints: fingerprints(certificate_authority.as_deref()),
            certificate_authority,
            lowest_severity,
        })
    }

    /// Its values as an entry holds them.
    pub(super) fn recorded(&self) -> Value {
        json!({
            "host": self.host,
            "port": self.port,
            "authority_fingerprints": self.authority_fingerprints,
            "lowest_severity": self.lowest_severity,
        })
    }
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

/// The server there is now, if one is set up.
pub async fn current(db: impl PgExecutor<'_>) -> Result<SecurityRecordForwarding> {
    let syslog_server = set_up_now(db).await?.map(|(_, server)| server);
    Ok(SecurityRecordForwarding { syslog_server })
}

/// The server there is now, if one is set up, after which setting up it is of.
pub(super) async fn set_up_now(
    db: impl PgExecutor<'_>,
) -> sqlx::Result<Option<(Uuid, SyslogServer)>> {
    let server: Option<(Uuid, String, i32, Option<String>, SyslogSeverity)> = sqlx::query_as(
        "SELECT setup_id, host, port, certificate_authority, lowest_severity FROM syslog_server",
    )
    .fetch_optional(db)
    .await?;
    Ok(server.map(
        |(setup_id, host, port, certificate_authority, lowest_severity)| {
            let server = SyslogServer {
                host,
                // The database holds the limits of a port.
                port: port as u16,
                authority_fingerprints: fingerprints(certificate_authority.as_deref()),
                certificate_authority,
                lowest_severity,
            };
            (setup_id, server)
        },
    ))
}

/// Has the entries sent to `server` from now on, with the entry of the change: the first one sent, when
/// there was no server. When there was another, those it was not sent yet go to the new one. The same
/// server as before changes nothing and has none. The caller checks the agent's role and access.
///
/// The entry of a change is sent when the lowest severity until then or the new one lets it, so that whoever
/// watches the server is told that it will be sent less.
pub async fn set(db: &PgPool, recording: Recording<'_>, server: &SyslogServer) -> Result<()> {
    let mut tx = db.begin().await?;
    let before = locked(&mut tx, recording).await?;
    if before.as_ref() == Some(server) {
        return Ok(());
    }
    let what = match &before {
        None => What::SyslogServerSetUp(server),
        Some(before) => What::SyslogServerChanged {
            before,
            after: server,
        },
    };
    // Writing it goes by the severity there is: that until now when it lets more, or as much.
    let by_the_one_before = before.as_ref().is_some_and(|before| {
        before
            .lowest_severity
            .lets_as_much_as(server.lowest_severity)
    });
    let mut entry = None;
    if by_the_one_before {
        let written = super::write(&mut *tx, recording, what, &Concerned::SyslogServer);
        entry = Some(written.await?);
    }
    // The same setting up while it is changed, so that what waits for the one before is still sent.
    sqlx::query(
        "INSERT INTO syslog_server (setup_id, host, port, certificate_authority, lowest_severity)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (only_one) DO UPDATE SET host = excluded.host, port = excluded.port,
             certificate_authority = excluded.certificate_authority,
             lowest_severity = excluded.lowest_severity",
    )
    .bind(Uuid::new_v4())
    .bind(&server.host)
    .bind(i32::from(server.port))
    .bind(&server.certificate_authority)
    .bind(server.lowest_severity)
    .execute(&mut *tx)
    .await?;
    let entry = match entry {
        Some(entry) => entry,
        None => super::write(&mut *tx, recording, what, &Concerned::SyslogServer).await?,
    };
    tx.commit().await?;
    entry.log();
    Ok(())
}

/// Sends no entry from now on, not those that wait either, which stay in the record; with the entry of
/// the change, if there was a server. The caller checks the agent's role and access.
pub async fn remove(db: &PgPool, recording: Recording<'_>) -> Result<()> {
    let mut tx = db.begin().await?;
    let Some(before) = locked(&mut tx, recording).await? else {
        return Ok(());
    };
    for statement in [
        "DELETE FROM syslog_server",
        "DELETE FROM security_record_to_send",
    ] {
        sqlx::query(statement).execute(&mut *tx).await?;
    }
    let what = What::SyslogServerRemoved(&before);
    let entry = super::write(&mut *tx, recording, what, &Concerned::SyslogServer).await?;
    tx.commit().await?;
    entry.log();
    Ok(())
}

/// The server there is, which nobody else changes until `tx` ends.
async fn locked(
    tx: &mut Transaction<'_, Postgres>,
    recording: Recording<'_>,
) -> Result<Option<SyslogServer>> {
    let agent = recording.by.require_agent(CHANGE)?;
    // Whether they are active and their access, as they are now.
    crate::agents::lock_signed_in(tx, agent)
        .await?
        .require_all(CHANGE)?;
    take_the_turn(tx, SYSLOG_SERVER).await?;
    Ok(current(&mut **tx).await?.syslog_server)
}
