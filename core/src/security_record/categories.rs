//! The category of each kind of entry and how severe it is: the one place that says them. The guide lists
//! the same (docs/guide/syslog.md), which a test here checks, and the database holds which kinds are of
//! which category, so that an entry of security is never kept for the time of the others.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::Kind;

/// What part of the record an entry is of.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema, sqlx::Type,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum Category {
    /// Who signed in, or tried to, who changed what others may do, and who exported data.
    Security,
    /// Changes to the settings of the installation.
    Configuration,
    /// The work on tickets, while the help desk has it recorded.
    Tickets,
    /// How the product runs: its starts and stops, and what fails and works again.
    Operation,
}

impl Category {
    pub const ALL: [Category; 4] = [
        Category::Security,
        Category::Configuration,
        Category::Tickets,
        Category::Operation,
    ];
}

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
    /// Every kind is here by its name, never by a `_`: one added without its category and its severity
    /// does not compile. One added here goes in [`Kind::ALL`] too.
    fn category_and_severity(self) -> (Category, SyslogSeverity) {
        use Category::*;
        use SyslogSeverity::*;
        match self {
            // The copy outside the help desk stops.
            Kind::SyslogServerRemoved => (Security, Critical),
            // Someone keeps failing to sign in.
            Kind::SignInRefused => (Security, Error),
            // A sign-in that failed, or made without the app that whoever it is should have, or one that asks for
            // its code no more; a password chosen by whoever reads the agent's mail; what someone may do or see,
            // by another's hand; where an add-on's data goes and what it proves itself with, or no longer does;
            // how people sign in, and whether agents are followed one by one; what is kept of the record and
            // where it goes.
            Kind::SignInFailed
            | Kind::SignInCodeFailed
            | Kind::AgentRecoveryCodeUsed
            | Kind::AgentRoleChanged
            | Kind::AgentCustomerAccessChanged
            | Kind::AgentPasswordReset
            | Kind::AgentPasswordChosenWithLink
            | Kind::AgentTwoStepRemoved
            | Kind::AgentTwoStepReset
            | Kind::RolePermissionsChanged
            | Kind::RoleMadeDefault
            | Kind::NewAgentsCustomerAccessChanged
            | Kind::AddonUrlChanged
            | Kind::AddonSecretsIssued
            | Kind::AddonTokenEnded
            | Kind::LocalSignInSwitchedOn
            | Kind::LocalSignInSwitchedOff
            | Kind::PortalEmailLinkSwitchedOn
            | Kind::PortalEmailLinkSwitchedOff
            | Kind::FiguresPerAgentTurnedOn
            | Kind::FiguresPerAgentTurnedOff
            | Kind::TicketWorkRecordingTurnedOn
            | Kind::TicketWorkRecordingTurnedOff
            | Kind::RetentionChanged
            | Kind::RequesterAnonymised
            | Kind::CustomerAnonymisingBegan
            | Kind::PersonalDataRetentionChanged
            | Kind::InstallationKeyReplaced
            | Kind::UpgradeStepConfirmed
            | Kind::SyslogServerChanged => (Security, Warning),
            Kind::AgentAdded
            | Kind::AgentEdited
            | Kind::AgentPasswordChanged
            | Kind::AgentPasswordRemoved
            | Kind::AgentPasswordLinkSent
            | Kind::AgentTwoStepSetUp
            | Kind::AgentTwoStepAppChanged
            | Kind::AgentRecoveryCodesMade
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
            | Kind::PassageRemoved
            | Kind::AnonymisedByTime
            | Kind::CustomerAnonymised
            | Kind::RecordExported
            | Kind::StatisticsExported
            | Kind::RequesterExported
            | Kind::SyslogServerSetUp => (Security, Notice),
            Kind::SignedIn | Kind::SignedOut => (Security, Informational),
            // Everyone works by what these say from then on.
            Kind::SlaCreated
            | Kind::SlaRenamed
            | Kind::SlaEdited
            | Kind::SlaMadeDefault
            | Kind::SlaRetired
            | Kind::SlaSettingsChanged
            | Kind::InboxTimeLimitChanged
            | Kind::NewTicketLimitChanged
            | Kind::TopicCreated
            | Kind::TopicRenamed
            | Kind::TopicMoved
            | Kind::TopicVisibilityChanged
            | Kind::TopicRetired
            | Kind::TopicBroughtBack
            | Kind::AssetKindCreated
            | Kind::AssetKindEdited
            | Kind::AddonDisplayNameChanged
            | Kind::LiveDetailsOrderChanged => (Configuration, Notice),
            // Who the help desk works for, and what it looks after.
            Kind::CustomerCreated
            | Kind::CustomerEdited
            | Kind::CustomerDomainAdded
            | Kind::CustomerDomainRemoved
            | Kind::CustomerReferenceAdded
            | Kind::CustomerReferenceRemoved
            | Kind::CustomerOffboarded
            | Kind::CustomerBroughtBack
            | Kind::RequesterCreated
            | Kind::RequesterEdited
            | Kind::RequesterAddressAdded
            | Kind::RequesterAddressRemoved
            | Kind::RequesterMadeKeyRequester
            | Kind::RequesterNoLongerKeyRequester
            | Kind::RequesterMerged
            | Kind::RequesterMoved
            | Kind::RequesterDeparted
            | Kind::RequesterBroughtBack
            | Kind::SiteCreated
            | Kind::SiteEdited
            | Kind::SiteRetired
            | Kind::AssetCreated
            | Kind::AssetEdited
            | Kind::AssetRetired
            | Kind::AssetLinkedInto
            | Kind::AssetAddonLinked
            | Kind::AssetLinkProposalDiscarded
            | Kind::ServiceCreated
            | Kind::ServiceEdited
            | Kind::ServiceRetired
            | Kind::ServiceCustomerAdded
            | Kind::ServiceCustomerRemoved
            | Kind::ServiceAssetAdded
            | Kind::ServiceAssetRemoved
            | Kind::ImportApplied
            | Kind::AddonAssetsChanged => (Configuration, Notice),
            // The ordinary work of a help desk.
            Kind::TicketOpened
            | Kind::TicketStateChanged
            | Kind::TicketWaitingReasonChanged
            | Kind::TicketPriorityChanged
            | Kind::TicketTopicChanged
            | Kind::TicketAssigneeChanged
            | Kind::TicketCustomerChanged
            | Kind::TicketReplySent
            | Kind::TicketNoteAdded => (Tickets, Informational),
            // Nobody can use the product.
            Kind::DatabaseFaultBegan => (Operation, Critical),
            // A function does not work.
            Kind::MailReadingFaultBegan
            | Kind::MailSendingFaultBegan
            | Kind::AddonFaultBegan
            | Kind::SyslogServerFaultBegan
            | Kind::InstallationKeyMismatchBegan => (Operation, Error),
            // Something needs a look.
            Kind::CoreStoppedUnexpectedly | Kind::AddonEventsUndelivered | Kind::SettingMissing => {
                (Operation, Warning)
            }
            Kind::CoreStarted
            | Kind::CoreStopped
            | Kind::CoreUpgraded
            | Kind::DatabaseFaultEnded
            | Kind::MailReadingFaultEnded
            | Kind::MailSendingFaultEnded
            | Kind::AddonFaultEnded
            | Kind::SyslogServerFaultEnded
            | Kind::EntriesRemoved
            | Kind::SettingGiven
            | Kind::InstallationKeyMismatchEnded => (Operation, Informational),
        }
    }

    pub fn category(self) -> Category {
        self.category_and_severity().0
    }

    pub fn severity(self) -> SyslogSeverity {
        self.category_and_severity().1
    }

    /// Those with this severity, which no row of the record holds.
    pub(super) fn of_severity(severity: SyslogSeverity) -> Vec<Kind> {
        let all = Kind::ALL.iter().copied();
        all.filter(|kind| kind.severity() == severity).collect()
    }

    /// Every kind; a test here checks that none is missing.
    const ALL: &'static [Kind] = &[
        Kind::SignedIn,
        Kind::SignInFailed,
        Kind::SignInRefused,
        Kind::SignedOut,
        Kind::AgentAdded,
        Kind::AgentEdited,
        Kind::AgentRoleChanged,
        Kind::AgentCustomerAccessChanged,
        Kind::AgentPasswordChanged,
        Kind::AgentPasswordReset,
        Kind::AgentPasswordLinkSent,
        Kind::AgentPasswordChosenWithLink,
        Kind::AgentPasswordRemoved,
        Kind::AgentTwoStepSetUp,
        Kind::AgentTwoStepAppChanged,
        Kind::AgentRecoveryCodesMade,
        Kind::AgentTwoStepRemoved,
        Kind::AgentTwoStepReset,
        Kind::SignInCodeFailed,
        Kind::AgentRecoveryCodeUsed,
        Kind::AgentIdentityLinked,
        Kind::AgentIdentityUnlinked,
        Kind::AgentDeactivated,
        Kind::AgentReactivated,
        Kind::RoleCreated,
        Kind::RoleRenamed,
        Kind::RolePermissionsChanged,
        Kind::RoleMadeDefault,
        Kind::RoleRemoved,
        Kind::NewAgentsCustomerAccessChanged,
        Kind::AddonRegistered,
        Kind::AddonSwitchedOn,
        Kind::AddonSwitchedOff,
        Kind::AddonUrlChanged,
        Kind::AddonSecretsIssued,
        Kind::AddonTokenEnded,
        Kind::LocalSignInSwitchedOn,
        Kind::LocalSignInSwitchedOff,
        Kind::LocalSignInSessionsEnded,
        Kind::PortalEmailLinkSwitchedOn,
        Kind::PortalEmailLinkSwitchedOff,
        Kind::PortalEmailLinkSessionsEnded,
        Kind::FiguresPerAgentTurnedOn,
        Kind::FiguresPerAgentTurnedOff,
        Kind::TicketWorkRecordingTurnedOn,
        Kind::TicketWorkRecordingTurnedOff,
        Kind::RetentionChanged,
        Kind::RecordExported,
        Kind::StatisticsExported,
        Kind::SyslogServerSetUp,
        Kind::SyslogServerChanged,
        Kind::SyslogServerRemoved,
        Kind::SlaCreated,
        Kind::SlaRenamed,
        Kind::SlaEdited,
        Kind::SlaMadeDefault,
        Kind::SlaRetired,
        Kind::SlaSettingsChanged,
        Kind::InboxTimeLimitChanged,
        Kind::NewTicketLimitChanged,
        Kind::TopicCreated,
        Kind::TopicRenamed,
        Kind::TopicMoved,
        Kind::TopicVisibilityChanged,
        Kind::TopicRetired,
        Kind::TopicBroughtBack,
        Kind::AssetKindCreated,
        Kind::AssetKindEdited,
        Kind::AddonDisplayNameChanged,
        Kind::LiveDetailsOrderChanged,
        Kind::CoreStarted,
        Kind::CoreStopped,
        Kind::CoreStoppedUnexpectedly,
        Kind::CoreUpgraded,
        Kind::DatabaseFaultBegan,
        Kind::DatabaseFaultEnded,
        Kind::MailReadingFaultBegan,
        Kind::MailReadingFaultEnded,
        Kind::MailSendingFaultBegan,
        Kind::MailSendingFaultEnded,
        Kind::AddonFaultBegan,
        Kind::AddonFaultEnded,
        Kind::AddonEventsUndelivered,
        Kind::SyslogServerFaultBegan,
        Kind::SyslogServerFaultEnded,
        Kind::EntriesRemoved,
        Kind::SettingMissing,
        Kind::SettingGiven,
        Kind::InstallationKeyReplaced,
        Kind::InstallationKeyMismatchBegan,
        Kind::InstallationKeyMismatchEnded,
        Kind::PassageRemoved,
        Kind::CustomerCreated,
        Kind::CustomerEdited,
        Kind::CustomerDomainAdded,
        Kind::CustomerDomainRemoved,
        Kind::CustomerReferenceAdded,
        Kind::CustomerReferenceRemoved,
        Kind::CustomerOffboarded,
        Kind::CustomerBroughtBack,
        Kind::RequesterCreated,
        Kind::RequesterEdited,
        Kind::RequesterAddressAdded,
        Kind::RequesterAddressRemoved,
        Kind::RequesterMadeKeyRequester,
        Kind::RequesterNoLongerKeyRequester,
        Kind::RequesterMerged,
        Kind::RequesterMoved,
        Kind::RequesterDeparted,
        Kind::RequesterBroughtBack,
        Kind::RequesterAnonymised,
        Kind::RequesterExported,
        Kind::CustomerAnonymisingBegan,
        Kind::CustomerAnonymised,
        Kind::PersonalDataRetentionChanged,
        Kind::UpgradeStepConfirmed,
        Kind::AnonymisedByTime,
        Kind::SiteCreated,
        Kind::SiteEdited,
        Kind::SiteRetired,
        Kind::AssetCreated,
        Kind::AssetEdited,
        Kind::AssetRetired,
        Kind::AssetLinkedInto,
        Kind::AssetAddonLinked,
        Kind::AssetLinkProposalDiscarded,
        Kind::ServiceCreated,
        Kind::ServiceEdited,
        Kind::ServiceRetired,
        Kind::ServiceCustomerAdded,
        Kind::ServiceCustomerRemoved,
        Kind::ServiceAssetAdded,
        Kind::ServiceAssetRemoved,
        Kind::ImportApplied,
        Kind::AddonAssetsChanged,
        Kind::TicketOpened,
        Kind::TicketStateChanged,
        Kind::TicketWaitingReasonChanged,
        Kind::TicketPriorityChanged,
        Kind::TicketTopicChanged,
        Kind::TicketAssigneeChanged,
        Kind::TicketCustomerChanged,
        Kind::TicketReplySent,
        Kind::TicketNoteAdded,
    ];
}

/// For an entry read from the database, which has its kind.
impl From<Kind> for SyslogSeverity {
    fn from(kind: Kind) -> SyslogSeverity {
        kind.severity()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    /// The kinds of the API, by the word each is written with.
    fn kinds_of_the_api() -> Vec<String> {
        let api = serde_json::to_value(crate::http::openapi()).unwrap();
        let kinds = api["components"]["schemas"]["Kind"]["enum"]
            .as_array()
            .unwrap();
        kinds
            .iter()
            .map(|kind| kind.as_str().unwrap().to_owned())
            .collect()
    }

    fn word(value: impl Serialize) -> String {
        let Value::String(word) = serde_json::to_value(value).unwrap() else {
            panic!("it is a word");
        };
        word
    }

    #[test]
    fn all_the_kinds_are_those_of_the_api() {
        let all: Vec<String> = Kind::ALL.iter().map(word).collect();
        assert_eq!(all, kinds_of_the_api());
    }

    /// The rows of the guide's table, `| words | `kind` | category | severity |`, are the kinds of the
    /// API, each once and with its category and the severity it is sent with.
    #[test]
    fn the_guide_lists_every_kind_with_its_category_and_severity() {
        let guide = concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/guide/syslog.md");
        let guide = std::fs::read_to_string(guide).unwrap();
        let mut listed: Vec<[String; 3]> = guide
            .lines()
            .filter_map(|line| {
                let mut cells = line.strip_prefix('|')?.split('|').map(str::trim).skip(1);
                let kind = cells.next()?.strip_prefix('`')?.strip_suffix('`')?;
                Some([kind, cells.next()?, cells.next()?].map(str::to_owned))
            })
            .filter(|[kind, ..]| kind.contains('.'))
            .collect();
        listed.sort();

        let mut kinds: Vec<[String; 3]> = kinds_of_the_api()
            .into_iter()
            .map(|name| {
                let kind = Kind::deserialize(Value::String(name.clone())).unwrap();
                [name, word(kind.category()), word(kind.severity())]
            })
            .collect();
        kinds.sort();
        assert_eq!(listed, kinds);
    }
}
