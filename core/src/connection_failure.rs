//! Why a connection to another machine did not come about or broke, as a word of a fixed list: the syslog
//! server's, the mail servers', an add-on's and the database's. What a library or a server says of it may
//! hold an address or a name, and stays in the core's log.

use std::error::Error as StdError;
use std::io::{self, ErrorKind};

use serde::{Deserialize, Serialize};
use tokio_rustls::rustls::{self, AlertDescription, CertificateError};
use utoipa::ToSchema;

/// Why a connection to a server did not come about or broke, for whoever set it up to act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[schema(as = SyslogFailure)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum ConnectionFailure {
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

/// The error of TLS inside `cause`, if it is one.
pub(crate) fn tls_error<'a>(
    cause: &'a (dyn std::error::Error + 'static),
) -> Option<&'a rustls::Error> {
    cause.downcast_ref::<io::Error>()?.get_ref()?.downcast_ref()
}

/// What a TLS handshake that failed says of the server.
pub(crate) fn of_handshake(error: &io::Error) -> ConnectionFailure {
    match tls_error(error) {
        Some(rustls::Error::InvalidCertificate(why)) => match why {
            CertificateError::UnknownIssuer => ConnectionFailure::CertificateOfAnotherAuthority,
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                ConnectionFailure::CertificateForAnotherName
            }
            CertificateError::Expired
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYet
            | CertificateError::NotValidYetContext { .. } => {
                ConnectionFailure::CertificateOutOfDate
            }
            _ => ConnectionFailure::CertificateNotAccepted,
        },
        Some(rustls::Error::NoCertificatesPresented) => ConnectionFailure::CertificateNotAccepted,
        _ => of_broken(error, ConnectionFailure::NoTls),
    }
}

/// What a connection that broke says of the server: that it asks for a certificate, which in TLS 1.3 comes
/// after the handshake, or else `otherwise`.
pub(crate) fn of_broken(error: &io::Error, otherwise: ConnectionFailure) -> ConnectionFailure {
    match tls_error(error) {
        Some(rustls::Error::AlertReceived(AlertDescription::CertificateRequired)) => {
            ConnectionFailure::CertificateAskedFor
        }
        _ => otherwise,
    }
}

/// How the standard library's error begins for a name without an address.
const NO_SUCH_NAME: &str = "failed to lookup address information";

/// What `error` and its causes say of a connection that did not come about or broke; none when nothing in
/// them is about a connection.
pub fn of_connection(error: &(dyn StdError + 'static)) -> Option<ConnectionFailure> {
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
                return Some(ConnectionFailure::Closed);
            }
            words if words == "dns error" || words.starts_with(NO_SUCH_NAME) => {
                return Some(ConnectionFailure::NameNotFound);
            }
            _ => {}
        }
        let error = cause.downcast_ref::<io::Error>()?;
        if tls_error(error).is_some() {
            return Some(of_handshake(error));
        }
        match error.kind() {
            ErrorKind::ConnectionRefused => Some(ConnectionFailure::Refused),
            ErrorKind::TimedOut | ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable => {
                Some(ConnectionFailure::NoAnswer)
            }
            ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
            | ErrorKind::UnexpectedEof => Some(ConnectionFailure::Closed),
            _ => None,
        }
    })
}

/// [`of_connection`] of an error that is known to be of a connection: no answer, when nothing in it says more.
pub fn of_no_answer(error: &(dyn StdError + 'static)) -> ConnectionFailure {
    of_connection(error).unwrap_or(ConnectionFailure::NoAnswer)
}
