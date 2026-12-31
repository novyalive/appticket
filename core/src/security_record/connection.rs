//! A connection to the syslog server, over TLS (RFC 5425) or without encryption (RFC 6587): it carries
//! messages, is then closed, and says whether the server has them. The forwarding of the entries
//! ([`super::forwarding`]) goes through it, and so do trying a server and telling one that it is replaced
//! or removed ([`super::syslog_server`]).
//!
//! # What "sent" means
//!
//! Syslog has no answer that says "I have it": what was written to a connection that breaks may have
//! arrived or not. The one thing a server must answer is the end of the connection (RFC 5425, section
//! 4.4), which it reads after everything sent before. So each connection carries what there is and is then
//! closed, and the messages count as sent when the server has closed it too. When anything goes wrong
//! before that, none of them does.
//!
//! Only a close that answers the core's own counts. A server that wants a certificate of the core refuses it
//! once the handshake is done here, and one that ends, or a proxy that finds nobody behind it, closes a
//! connection it has just taken: such a close comes without being asked for, and is a failure. So the core
//! listens for a moment ([`LISTENING`]) before it writes and again before it closes.
//!
//! What is left is a close that the core takes for the answer and is none, as whoever makes it has not
//! passed on, or read, everything:
//!
//! - from the last time the core listens until it has the answer, for which it waits up to [`STEP`]: a
//!   server that has stalled and is stopped meanwhile may close in order without having read the rest, and
//!   so may whoever holds the network between the two, in its place;
//! - at every connection, by a proxy that ends the connection itself and closes it when it is asked to
//!   while the server behind it does not answer. Every message of such an outage counts as sent, and nothing
//!   here can tell: the guide says how not to have one.
//!
//! A `close_notify` is not asked for: some servers close without the one that the RFC asks of them
//! (rsyslog does with GnuTLS), and would be sent the same messages for ever. Nor does the answer say that
//! the server has written them to its disk.

use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow};
use futures_util::FutureExt;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{self, AlertDescription, CertificateError, RootCertStore};
use utoipa::ToSchema;

use super::syslog_server::SyslogServer;
use crate::clock::Clock;
use crate::tls;

/// How long the core waits for the server's name to be found, to be connected, for the TLS handshake, to
/// write what is sent at once, and for the server to close the connection.
const STEP: Duration = Duration::from_secs(10);

/// How long messages are written to one connection: those left go over the next.
const WRITING: Duration = Duration::from_secs(60);

/// How long the core listens for a server that closes the connection without being asked to, once before
/// it writes and once before it closes: what a server says on the other side of the world is here by then.
const LISTENING: Duration = Duration::from_millis(500);

/// How much a server may say, in octets, each time it is listened to: it has nothing to say.
const MOST_SAID: usize = 64 * 1024;

/// Why a syslog server does not have what it was sent, for whoever sets it up to act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum SyslogFailure {
    /// The core did not find an address for its name.
    NameNotFound,
    /// Nothing listens on that port, or something on the way refuses the connection.
    Refused,
    /// The server cannot be reached or says nothing: another address, a firewall, or a port that is not
    /// one for TLS.
    NoAnswer,
    /// A server answers, and no TLS connection comes of it: the port is not one for TLS, or the two have
    /// no version in common.
    NoTls,
    /// Its certificate is of none of the authorities it is checked against.
    CertificateOfAnotherAuthority,
    /// Its certificate is not for the name or the address it was given by.
    CertificateForAnotherName,
    /// Its certificate has ended, or is not valid yet.
    CertificateOutOfDate,
    /// Its certificate cannot be accepted for another reason.
    CertificateNotAccepted,
    /// It asks for a certificate of the core, which has none.
    CertificateAskedFor,
    /// It closed the connection before it had everything, or the connection broke.
    Closed,
    /// It never closed the connection once the core had: whether it has the messages cannot be told.
    NeverClosed,
}

/// What went wrong with a connection.
#[derive(Debug)]
pub(super) struct Failed {
    pub why: SyslogFailure,
    /// The same as the libraries say it, for the core's log: it may hold names out of the server's
    /// certificate.
    error: anyhow::Error,
}

impl Failed {
    /// Why, in the same words each time it is for the same reason: what the library says of a certificate
    /// out of date has the time of the attempt in it.
    pub fn words(&self) -> String {
        let (when, bound) = match self.error.chain().find_map(tls_error) {
            Some(rustls::Error::InvalidCertificate(CertificateError::ExpiredContext {
                not_after,
                ..
            })) => ("it expired on", not_after),
            Some(rustls::Error::InvalidCertificate(CertificateError::NotValidYetContext {
                not_before,
                ..
            })) => ("it is not valid before", not_before),
            _ => return format!("{:#}", self.error),
        };
        let bound = i64::try_from(bound.as_secs())
            .ok()
            .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
            .and_then(|time| time.format(&Rfc3339).ok())
            .unwrap_or_default();
        format!("{}: invalid peer certificate: {when} {bound}", self.error)
    }
}

/// The error of TLS inside `cause`, if it is one.
pub(crate) fn tls_error<'a>(
    cause: &'a (dyn std::error::Error + 'static),
) -> Option<&'a rustls::Error> {
    cause.downcast_ref::<io::Error>()?.get_ref()?.downcast_ref()
}

/// What a TLS handshake that failed says of the server.
pub(crate) fn of_handshake(error: &io::Error) -> SyslogFailure {
    match tls_error(error) {
        Some(rustls::Error::InvalidCertificate(why)) => match why {
            CertificateError::UnknownIssuer => SyslogFailure::CertificateOfAnotherAuthority,
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                SyslogFailure::CertificateForAnotherName
            }
            CertificateError::Expired
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYet
            | CertificateError::NotValidYetContext { .. } => SyslogFailure::CertificateOutOfDate,
            _ => SyslogFailure::CertificateNotAccepted,
        },
        Some(rustls::Error::NoCertificatesPresented) => SyslogFailure::CertificateNotAccepted,
        _ => of_broken(error, SyslogFailure::NoTls),
    }
}

/// What a connection that broke says of the server: that it asks for a certificate, which in TLS 1.3 comes
/// after the handshake, or else `otherwise`.
fn of_broken(error: &io::Error, otherwise: SyslogFailure) -> SyslogFailure {
    match tls_error(error) {
        Some(rustls::Error::AlertReceived(AlertDescription::CertificateRequired)) => {
            SyslogFailure::CertificateAskedFor
        }
        _ => otherwise,
    }
}

/// Sends `messages`, each the frames that go together, to `server` over a connection of their own: how many
/// of them it has, all unless it was slow. On an error it may have some, none of which counts. It takes no
/// longer than `at_most`, and no step of it longer than [`STEP`].
pub(super) async fn send(
    clock: &Clock,
    server: &SyslogServer,
    messages: &[String],
    at_most: Duration,
) -> Result<usize, Failed> {
    let sending = Sending {
        clock,
        until: clock.now() + at_most,
    };
    let tcp = sending.connect(server).await?;
    if !server.encrypted {
        let end = async |connection: &mut TcpStream| connection.shutdown().await;
        return sending.carry(tcp, messages, end).await;
    }
    let not_set_up = |error: anyhow::Error| Failed {
        why: SyslogFailure::CertificateNotAccepted,
        error,
    };
    let name = ServerName::try_from(server.host.clone())
        .context("the server's name")
        .map_err(not_set_up)?;
    let config = authorities(server.certificate_authority.as_deref())
        .and_then(|authorities| Ok(tls::client_config(authorities)?))
        .map_err(not_set_up)?;
    let handshake = TlsConnector::from(Arc::new(config)).connect(name, tcp);
    let silent = SyslogFailure::NoAnswer;
    let tls = sending.within("the TLS handshake", silent, of_handshake, handshake);
    let end = async |connection: &mut tokio_rustls::client::TlsStream<TcpStream>| {
        connection.get_mut().1.send_close_notify();
        connection.flush().await
    };
    sending.carry(tls.await?, messages, end).await
}

/// What is sent over one connection, and until when.
struct Sending<'a> {
    clock: &'a Clock,
    until: OffsetDateTime,
}

impl Sending<'_> {
    async fn connect(&self, server: &SyslogServer) -> Result<TcpStream, Failed> {
        let not_found = SyslogFailure::NameNotFound;
        let named = async {
            let found = tokio::net::lookup_host((server.host.as_str(), server.port)).await?;
            Ok(found.collect::<Vec<SocketAddr>>())
        };
        let addresses = self
            .within(
                "looking up the server's name",
                not_found,
                |_| not_found,
                named,
            )
            .await?;
        let why = |error: &io::Error| match error.kind() {
            ErrorKind::ConnectionRefused => SyslogFailure::Refused,
            _ => SyslogFailure::NoAnswer,
        };
        let tcp = TcpStream::connect(&addresses[..]);
        self.within("connecting", SyslogFailure::NoAnswer, why, tcp)
            .await
    }

    /// Writes `messages` to `connection`, closes it with `end` and waits for the server to close it too.
    async fn carry<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut connection: S,
        messages: &[String],
        end: impl AsyncFnOnce(&mut S) -> io::Result<()>,
    ) -> Result<usize, Failed> {
        let broken = |error: &io::Error| of_broken(error, SyslogFailure::Closed);
        still_open(&mut connection).await?;
        let started = self.clock.now();
        let mut sent = 0;
        for frames in messages {
            if sent > 0 && self.clock.now() - started > WRITING {
                break;
            }
            // As far as is known here by now.
            open(closed_by_the_server(&mut connection).now_or_never())?;
            self.within("sending", SyslogFailure::NoAnswer, broken, async {
                connection.write_all(frames.as_bytes()).await?;
                connection.flush().await
            })
            .await?;
            sent += 1;
        }
        still_open(&mut connection).await?;
        let never = SyslogFailure::NeverClosed;
        let why = |error: &io::Error| match error.kind() {
            // It says more than [`MOST_SAID`].
            ErrorKind::Other => never,
            _ => broken(error),
        };
        self.within("ending the connection", never, why, async {
            end(&mut connection).await?;
            closed_by_the_server(&mut connection).await
        })
        .await?;
        Ok(sent)
    }

    /// Does `work`, a step of sending, within [`STEP`] and what is left of the time there is; an error says
    /// which step it was, and is `silent` when it took too long or as `broken` reads it. The time is looked
    /// at first: work that always has something to go on with, as when the server never stops talking,
    /// would leave no moment for it.
    async fn within<T>(
        &self,
        step: &'static str,
        silent: SyslogFailure,
        broken: impl Fn(&io::Error) -> SyslogFailure,
        work: impl Future<Output = io::Result<T>>,
    ) -> Result<T, Failed> {
        let left = Duration::try_from(self.until - self.clock.now()).unwrap_or_default();
        let limit = left.min(STEP);
        tokio::select! {
            biased;
            () = self.clock.deadline(limit) => Err(Failed {
                why: silent,
                error: anyhow!("{step}: no answer in time"),
            }),
            done = work => done.map_err(|error| Failed {
                why: broken(&error),
                error: anyhow::Error::from(error).context(step),
            }),
        }
    }
}

/// Passes once the server has closed `connection`, with a `close_notify` or without; a connection that broke
/// is an error, as when the server refuses it. What the server says is read and left aside.
async fn closed_by_the_server(connection: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let mut said = [0; 1024];
    let mut in_all = 0;
    while in_all <= MOST_SAID {
        match connection.read(&mut said).await {
            Ok(0) => return Ok(()),
            Err(end) if end.kind() == ErrorKind::UnexpectedEof => return Ok(()),
            Ok(octets) => in_all += octets,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other("the server goes on talking"))
}

/// Fails when the server closes `connection` while it is listened to, for [`LISTENING`].
async fn still_open(connection: &mut (impl AsyncRead + Unpin)) -> Result<(), Failed> {
    open(
        tokio::time::timeout(LISTENING, closed_by_the_server(connection))
            .await
            .ok(),
    )
}

/// Fails when the server has `closed` a connection that it was not asked to close.
fn open(closed: Option<io::Result<()>>) -> Result<(), Failed> {
    let (why, error) = match closed {
        None => return Ok(()),
        Some(Ok(())) => (
            SyslogFailure::Closed,
            anyhow!("the server closed the connection before it had everything"),
        ),
        Some(Err(error)) => (
            of_broken(&error, SyslogFailure::Closed),
            anyhow::Error::from(error).context("the connection broke"),
        ),
    };
    Err(Failed { why, error })
}

/// Those a server's certificate is checked against: the ones whose certificates are given, and no other;
/// without any, the public ones.
fn authorities(certificates: Option<&str>) -> anyhow::Result<RootCertStore> {
    let Some(certificates) = certificates else {
        return Ok(tls::public_authorities());
    };
    let mut authorities = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(certificates.as_bytes()) {
        authorities.add(certificate.context("reading the authority's certificate")?)?;
    }
    Ok(authorities)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server of a public authority is refused when an authority is given: the public ones are not there.
    #[test]
    fn an_authority_given_takes_the_place_of_the_public_ones() {
        let made = rcgen::generate_simple_self_signed(vec!["logs.example.com".to_owned()]).unwrap();
        let given = authorities(Some(&made.cert.pem())).unwrap();
        assert_eq!(given.len(), 1);
        assert_eq!(
            authorities(None).unwrap().len(),
            webpki_roots::TLS_SERVER_ROOTS.len()
        );
    }
}
