//! How severe each kind of entry is, for the syslog server the entries go to: the one place that says
//! it. The guide lists the same (docs/guide/syslog.md), which a test here checks.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Kind;

/// The severities an entry can have, of those RFC 5424 names, with their numbers there: a lower number
/// is more severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[repr(i16)]
pub enum SyslogSeverity {
    Critical = 2,
    Error = 3,
    Warning = 4,
    Notice = 5,
    Informational = 6,
}

impl SyslogSeverity {
    /// Whether what is sent from this severity up includes all that is from `other` up.
    pub(super) fn lets_as_much_as(self, other: SyslogSeverity) -> bool {
        self as i16 >= other as i16
    }
}

impl Kind {
    /// Every kind is here by its name, never by a `_`: one added without its severity does not compile.
    pub fn severity(self) -> SyslogSeverity {
        use SyslogSeverity::*;
        match self {
            // The copy outside the help desk stops.
            Kind::SyslogServerRemoved => Critical,
            // Someone keeps failing to sign in.
            Kind::SignInRefused => Error,
            // A sign-in that failed; what someone may do or see, by another's hand; where an add-on's data
            // goes and what it proves itself with; how people sign in, and whether agents are followed one
            // by one; what is kept of the record and where it goes.
            Kind::SignInFailed
            | Kind::AgentRoleChanged
            | Kind::AgentCustomerAccessChanged
            | Kind::AgentPasswordReset
            | Kind::RolePermissionsChanged
            | Kind::RoleMadeDefault
            | Kind::NewAgentsCustomerAccessChanged
            | Kind::AddonUrlChanged
            | Kind::AddonSecretsIssued
            | Kind::LocalSignInSwitchedOn
            | Kind::LocalSignInSwitchedOff
            | Kind::PortalEmailLinkSwitchedOn
            | Kind::PortalEmailLinkSwitchedOff
            | Kind::FiguresPerAgentTurnedOn
            | Kind::FiguresPerAgentTurnedOff
            | Kind::RetentionChanged
            | Kind::SyslogServerChanged => Warning,
            Kind::AgentAdded
            | Kind::AgentEdited
            | Kind::AgentPasswordChanged
            | Kind::AgentPasswordRemoved
            | Kind::AgentIdentityLinked
            | Kind::AgentIdentityUnlinked
            | Kind::AgentDeactivated
            | Kind::AgentReactivated
            | Kind::RoleCreated
            | Kind::RoleRenamed
            | Kind::RoleRemoved
            | Kind::AddonRegistered
            | Kind::AddonSwitchedOn
            | Kind::AddonSwitchedOff
            | Kind::LocalSignInSessionsEnded
            | Kind::PortalEmailLinkSessionsEnded
            | Kind::RecordExported
            | Kind::StatisticsExported
            | Kind::SyslogServerSetUp => Notice,
            Kind::SignedIn | Kind::SignedOut => Informational,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    /// The rows of the guide's table, `| words | `kind` | severity |`, are the kinds of the API, each
    /// once and with the severity it is sent with.
    #[test]
    fn the_guide_lists_every_kind_with_its_severity() {
        let guide = concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/guide/syslog.md");
        let guide = std::fs::read_to_string(guide).unwrap();
        let mut listed: Vec<(String, String)> = guide
            .lines()
            .filter_map(|line| {
                let mut cells = line.strip_prefix('|')?.split('|').map(str::trim).skip(1);
                let kind = cells.next()?.strip_prefix('`')?.strip_suffix('`')?;
                Some((kind.to_owned(), cells.next()?.to_owned()))
            })
            .filter(|(kind, _)| kind.contains('.'))
            .collect();
        listed.sort();

        let api = serde_json::to_value(crate::http::openapi()).unwrap();
        let kinds = api["components"]["schemas"]["Kind"]["enum"]
            .as_array()
            .unwrap();
        let mut sent: Vec<(String, String)> = kinds
            .iter()
            .map(|name| {
                let kind = Kind::deserialize(name).unwrap();
                let Value::String(severity) = serde_json::to_value(kind.severity()).unwrap() else {
                    panic!("a severity is a word");
                };
                (name.as_str().unwrap().to_owned(), severity)
            })
            .collect();
        sent.sort();
        assert_eq!(listed, sent);
    }
}
