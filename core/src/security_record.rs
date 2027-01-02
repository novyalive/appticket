//! The activity record (docs/domain-rules.md, "Security record"). Every entry has a category ([`categories`]):
//! of security, which gives the record its name here, in the API and in the database, are agents'
//! sign-ins, the failed and refused ones, their sign-outs, the changes to agents, roles, customer access
//! and add-ons, of whether people can sign in with a local password or an e-mail link and figures per agent
//! are on, of how long the record itself is kept and of the syslog server it is sent to, the passages
//! removed from messages and notes, the requesters anonymised, whether the work on tickets is recorded, and
//! what agents export; of configuration, the changes to the installation's other settings and to customers,
//! requesters, sites, assets and services; of tickets, the work on them, once the help desk has it recorded
//! ([`ticket_work`]); of operation, how the product runs: the core's starts and stops
//! ([`crate::core_runs`]) and what fails and works again ([`crate::faults`]). Nobody changes an entry, and
//! only the core removes it, once its retention time has passed ([`retention`]).
//!
//! A sign-in, a sign-out and a change are in one transaction with their entry: when it cannot be
//! written, they do not happen either. What a change changes is compared under the lock of the change,
//! or by the statement that makes it, and one that changes nothing has no entry. The entry
//! of refusals that begin and the mark that they have it are in one transaction too. A failed sign-in
//! with a password is counted before the password is checked, and its entry written after: a failure
//! whose entry cannot be written stays counted, and is answered as an error. Whoever asks may go away
//! in between, so the requests that write entries are carried to their end without them
//! (`http::AppState::to_its_end`). An export changes nothing: its entry is written once the file is
//! made and before any of it goes out, and without it the file does not (`http::exports::export`). That of
//! a PDF, which the browser prints, is written when the page is about to.
//!
//! An entry never holds a password, a token, a secret, what in a URL may be one ([`without_secrets`]), or
//! what was typed for an account that no agent has, and has a customer, a requester, a site, an asset or a
//! service by its identifier only, with the names of the fields that changed and never what they
//! say: entries never change, while who these are may have to. Their names are looked up as the
//! entry is read ([`Mentioned`]).
//! Each goes to the core's own log too, once it is committed, but for those of tickets, and to the syslog
//! server if there is one ([`forwarding`]).

use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::actor::{Actor, Who};
use crate::anonymising::by_time::AnonymisedByTime;
use crate::anonymising::retention::{DiscardedMessagesRetention, PersonalDataRetention};
use crate::anonymising::upgrade_step::Choice;
use crate::asset_kinds::AssetKind;
use crate::catalog::CustomerRef;
use crate::clock::Clock;
use crate::customer_access::{CustomerAccess, DefaultCustomerAccess};
use crate::error::Result;
use crate::faults::{EndedBy, FaultOf, Reason};
use crate::installation_key;
use crate::pages::{self, PageEnd};
use crate::removed_passages::WrittenOn;
use crate::roles::Permission;
use crate::sentences::PerLanguage;
use crate::slas::{Amount, Content, Settings, written_day};
use crate::statistics::ExportCovered;
use crate::ticket_history::{UnassignedBecause, WaitedFor};
use crate::tickets::{Party, Priority, TicketOrigin, TicketState};
use crate::topics::PATH_SEPARATOR;

/// The columns of [`SecurityRecordEntry`].
macro_rules! entry_columns {
    () => {
        "id, category, kind, at, by_whom, by_agent_id, by_name, address, concerns, concerns_id,
         concerns_name, sign_in_method, refused_for, known_browser, before, after"
    };
}

// After the macro above, which they use too.
pub mod categories;
pub mod connection;
mod export;
mod fields;
mod filters;
pub mod forwarding;
mod mentioned;
pub mod retention;
mod syslog_message;
pub mod syslog_server;
pub mod ticket_work;

use categories::{Category, SyslogSeverity};
use retention::EntriesKept;
pub use syslog_message::hostname;
use syslog_server::SyslogServer;

use export::RecordCovered;
pub use export::file;
pub(crate) use fields::differing;
pub use filters::{About, By, Filters, SecurityRecordChoices, choices};
use filters::{entry_is_filtered, filtering};
pub use mentioned::Mentioned;

/// What an entry tells of. The names are part of the API: they start with what the entry is about,
/// and are never given another meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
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
    /// An agent was added, by hand or at their first sign-in through the identity provider.
    #[serde(rename = "agent.added")]
    #[sqlx(rename = "agent.added")]
    AgentAdded,
    /// An agent's name or e-mail address changed, also at a sign-in through the identity provider,
    /// which they then come from.
    #[serde(rename = "agent.edited")]
    #[sqlx(rename = "agent.edited")]
    AgentEdited,
    /// An agent was given another role.
    #[serde(rename = "agent.role_changed")]
    #[sqlx(rename = "agent.role_changed")]
    AgentRoleChanged,
    /// An agent's customer access changed, also with the Administrator role, which comes with access
    /// to all customers.
    #[serde(rename = "agent.customer_access_changed")]
    #[sqlx(rename = "agent.customer_access_changed")]
    AgentCustomerAccessChanged,
    /// An agent changed their own password.
    #[serde(rename = "agent.password_changed")]
    #[sqlx(rename = "agent.password_changed")]
    AgentPasswordChanged,
    /// An agent was given a password by someone else, also as their first one.
    #[serde(rename = "agent.password_reset")]
    #[sqlx(rename = "agent.password_reset")]
    AgentPasswordReset,
    /// A link to choose a new password was sent by e-mail to an agent, for whoever asked for one with the
    /// agent's address.
    #[serde(rename = "agent.password_link_sent")]
    #[sqlx(rename = "agent.password_link_sent")]
    AgentPasswordLinkSent,
    /// An agent chose a new password with the link sent to them by e-mail.
    #[serde(rename = "agent.password_chosen_with_link")]
    #[sqlx(rename = "agent.password_chosen_with_link")]
    AgentPasswordChosenWithLink,
    /// An agent's local password was removed.
    #[serde(rename = "agent.password_removed")]
    #[sqlx(rename = "agent.password_removed")]
    AgentPasswordRemoved,
    /// An agent set up two-step sign-in, with an authenticator app.
    #[serde(rename = "agent.two_step_set_up")]
    #[sqlx(rename = "agent.two_step_set_up")]
    AgentTwoStepSetUp,
    /// An agent moved their two-step sign-in to another authenticator app.
    #[serde(rename = "agent.two_step_app_changed")]
    #[sqlx(rename = "agent.two_step_app_changed")]
    AgentTwoStepAppChanged,
    /// An agent made new recovery codes, which void those before.
    #[serde(rename = "agent.recovery_codes_made")]
    #[sqlx(rename = "agent.recovery_codes_made")]
    AgentRecoveryCodesMade,
    /// An agent removed their own two-step sign-in.
    #[serde(rename = "agent.two_step_removed")]
    #[sqlx(rename = "agent.two_step_removed")]
    AgentTwoStepRemoved,
    /// An agent's two-step sign-in was taken away by someone else, for them to set up again.
    #[serde(rename = "agent.two_step_reset")]
    #[sqlx(rename = "agent.two_step_reset")]
    AgentTwoStepReset,
    /// Someone gave an agent's right password, then a wrong code of two-step sign-in; or gave a wrong code in the
    /// agent's session, to change their two-step sign-in.
    #[serde(rename = "agent.sign_in_code_failed")]
    #[sqlx(rename = "agent.sign_in_code_failed")]
    SignInCodeFailed,
    /// An agent signed in, or changed their two-step sign-in, with one of their recovery codes, in place of a code
    /// of the app: `after` has how many are left, in `recovery_codes_left`.
    #[serde(rename = "agent.recovery_code_used")]
    #[sqlx(rename = "agent.recovery_code_used")]
    AgentRecoveryCodeUsed,
    /// An identity of the identity provider was linked to an agent, at a sign-in through it.
    #[serde(rename = "agent.identity_linked")]
    #[sqlx(rename = "agent.identity_linked")]
    AgentIdentityLinked,
    /// An agent's identities were unlinked.
    #[serde(rename = "agent.identity_unlinked")]
    #[sqlx(rename = "agent.identity_unlinked")]
    AgentIdentityUnlinked,
    /// An agent was deactivated.
    #[serde(rename = "agent.deactivated")]
    #[sqlx(rename = "agent.deactivated")]
    AgentDeactivated,
    /// A deactivated agent was reactivated.
    #[serde(rename = "agent.reactivated")]
    #[sqlx(rename = "agent.reactivated")]
    AgentReactivated,
    /// A role was created.
    #[serde(rename = "role.created")]
    #[sqlx(rename = "role.created")]
    RoleCreated,
    /// A role was renamed.
    #[serde(rename = "role.renamed")]
    #[sqlx(rename = "role.renamed")]
    RoleRenamed,
    /// A role was given permissions, or lost some.
    #[serde(rename = "role.permissions_changed")]
    #[sqlx(rename = "role.permissions_changed")]
    RolePermissionsChanged,
    /// A role became the default for new agents, in the place of the one before.
    #[serde(rename = "role.made_default")]
    #[sqlx(rename = "role.made_default")]
    RoleMadeDefault,
    /// A role was removed.
    #[serde(rename = "role.removed")]
    #[sqlx(rename = "role.removed")]
    RoleRemoved,
    /// The customer access that new agents get changed.
    #[serde(rename = "new_agents.customer_access_changed")]
    #[sqlx(rename = "new_agents.customer_access_changed")]
    NewAgentsCustomerAccessChanged,
    /// An add-on was registered: its token may do what its scopes say.
    #[serde(rename = "addon.registered")]
    #[sqlx(rename = "addon.registered")]
    AddonRegistered,
    /// An add-on was switched on: its token works and events go to it.
    #[serde(rename = "addon.switched_on")]
    #[sqlx(rename = "addon.switched_on")]
    AddonSwitchedOn,
    /// An add-on was switched off.
    #[serde(rename = "addon.switched_off")]
    #[sqlx(rename = "addon.switched_off")]
    AddonSwitchedOff,
    /// The URL the core reaches an add-on at changed. `before` and `after` are the same when what
    /// changed is not kept: its user name, password, query or fragment.
    #[serde(rename = "addon.url_changed")]
    #[sqlx(rename = "addon.url_changed")]
    AddonUrlChanged,
    /// An add-on was issued a new token and a new event secret, in the place of those it had. `after` has the
    /// token's end in `token_ends_at`, if it has one, and so has the entry of an add-on registered.
    #[serde(rename = "addon.secrets_issued")]
    #[sqlx(rename = "addon.secrets_issued")]
    AddonSecretsIssued,
    /// An add-on's token reached the end it was given, which `after` has in `token_ends_at`, and is refused.
    #[serde(rename = "addon.token_ended")]
    #[sqlx(rename = "addon.token_ended")]
    AddonTokenEnded,
    /// Local sign-in was switched on.
    #[serde(rename = "local_sign_in.switched_on")]
    #[sqlx(rename = "local_sign_in.switched_on")]
    LocalSignInSwitchedOn,
    /// Local sign-in was switched off, which ends the sessions opened with a local password.
    #[serde(rename = "local_sign_in.switched_off")]
    #[sqlx(rename = "local_sign_in.switched_off")]
    LocalSignInSwitchedOff,
    /// Agents' sessions opened with a local password ended because local sign-in was already off, as
    /// when the core starts: `after` says how many, in `sessions_ended`.
    #[serde(rename = "local_sign_in.sessions_ended")]
    #[sqlx(rename = "local_sign_in.sessions_ended")]
    LocalSignInSessionsEnded,
    /// The portal's e-mail link was switched on.
    #[serde(rename = "portal_email_link.switched_on")]
    #[sqlx(rename = "portal_email_link.switched_on")]
    PortalEmailLinkSwitchedOn,
    /// The portal's e-mail link was switched off, which ends the sessions opened with one.
    #[serde(rename = "portal_email_link.switched_off")]
    #[sqlx(rename = "portal_email_link.switched_off")]
    PortalEmailLinkSwitchedOff,
    /// Requesters' sessions opened with an e-mail link ended because the link was already off, as when
    /// the core starts: `after` says how many, in `sessions_ended`.
    #[serde(rename = "portal_email_link.sessions_ended")]
    #[sqlx(rename = "portal_email_link.sessions_ended")]
    PortalEmailLinkSessionsEnded,
    /// Figures per agent were turned on.
    #[serde(rename = "figures_per_agent.turned_on")]
    #[sqlx(rename = "figures_per_agent.turned_on")]
    FiguresPerAgentTurnedOn,
    /// Figures per agent were turned off.
    #[serde(rename = "figures_per_agent.turned_off")]
    #[sqlx(rename = "figures_per_agent.turned_off")]
    FiguresPerAgentTurnedOff,
    /// The recording of the work on tickets was turned on: from then on it has entries of the category
    /// `tickets`.
    #[serde(rename = "ticket_work_recording.turned_on")]
    #[sqlx(rename = "ticket_work_recording.turned_on")]
    TicketWorkRecordingTurnedOn,
    /// The recording of the work on tickets was turned off. Its entries stay until their retention time
    /// ends.
    #[serde(rename = "ticket_work_recording.turned_off")]
    #[sqlx(rename = "ticket_work_recording.turned_off")]
    TicketWorkRecordingTurnedOff,
    /// How long the entries of the record are kept changed: `before` and `after` say it in
    /// `retention_months`.
    #[serde(rename = "security_record.retention_changed")]
    #[sqlx(rename = "security_record.retention_changed")]
    RetentionChanged,
    /// An agent exported entries of this record to a file: `after` says of which days, and with which
    /// filters.
    #[serde(rename = "security_record.exported")]
    #[sqlx(rename = "security_record.exported")]
    RecordExported,
    /// An agent exported the statistics, as a CSV file or as a PDF: `after` says of which days and
    /// customers, with which filters, in which hours and in which `form`.
    #[serde(rename = "statistics.exported")]
    #[sqlx(rename = "statistics.exported")]
    StatisticsExported,
    /// A syslog server was set up, where there was none: from this entry on, the entries go to it.
    #[serde(rename = "syslog_server.set_up")]
    #[sqlx(rename = "syslog_server.set_up")]
    SyslogServerSetUp,
    /// The syslog server's address, whether the entries are sent encrypted, the authority its certificate is
    /// checked against, the lowest severity or the categories sent changed. Unless it was only to be sent
    /// more, the server until then was told first: `confirmed_this_entry` in `before` is false when it did
    /// not confirm that it received this entry, which it may have all the same, and is left out otherwise.
    /// `waiting_left_out` in `after` has, by category, how many entries waited of those left out and are not
    /// sent any more; it is not there when none did.
    #[serde(rename = "syslog_server.changed")]
    #[sqlx(rename = "syslog_server.changed")]
    SyslogServerChanged,
    /// The syslog server was removed: it was sent this entry first, and no connection is begun to it from then
    /// on; entries on their way at that moment may reach it after this one. `confirmed_this_entry` in `before`
    /// is false when it did not confirm that it received it, and is left out otherwise.
    #[serde(rename = "syslog_server.removed")]
    #[sqlx(rename = "syslog_server.removed")]
    SyslogServerRemoved,
    /// An SLA was made: `after` has what it says, and in `is_default` whether it is the default, as the
    /// first one made is.
    #[serde(rename = "sla.created")]
    #[sqlx(rename = "sla.created")]
    SlaCreated,
    /// An SLA was renamed.
    #[serde(rename = "sla.renamed")]
    #[sqlx(rename = "sla.renamed")]
    SlaRenamed,
    /// An SLA was given a new version: `before` and `after` have what the two say differently.
    #[serde(rename = "sla.edited")]
    #[sqlx(rename = "sla.edited")]
    SlaEdited,
    /// An SLA became the default, in the place of the one before.
    #[serde(rename = "sla.made_default")]
    #[sqlx(rename = "sla.made_default")]
    SlaMadeDefault,
    /// An SLA was retired.
    #[serde(rename = "sla.retired")]
    #[sqlx(rename = "sla.retired")]
    SlaRetired,
    /// What the installation says for every SLA changed: its country, its time zone, or one of the two
    /// standard values.
    #[serde(rename = "sla_settings.changed")]
    #[sqlx(rename = "sla_settings.changed")]
    SlaSettingsChanged,
    /// The inbox time limit was set, changed or taken away: `limit` is null for none.
    #[serde(rename = "inbox_time_limit.changed")]
    #[sqlx(rename = "inbox_time_limit.changed")]
    InboxTimeLimitChanged,
    /// How many new tickets one address opens by e-mail within an hour was changed: `new_tickets_an_hour`.
    #[serde(rename = "new_ticket_limit.changed")]
    #[sqlx(rename = "new_ticket_limit.changed")]
    NewTicketLimitChanged,
    /// A topic was added.
    #[serde(rename = "topic.created")]
    #[sqlx(rename = "topic.created")]
    TopicCreated,
    /// A topic was renamed, in the languages that `before` and `after` have in `names`.
    #[serde(rename = "topic.renamed")]
    #[sqlx(rename = "topic.renamed")]
    TopicRenamed,
    /// A topic was put under another one, or at the top of the list, with those under it.
    #[serde(rename = "topic.moved")]
    #[sqlx(rename = "topic.moved")]
    TopicMoved,
    /// A topic was marked as seen by requesters in the portal, or as not.
    #[serde(rename = "topic.visibility_changed")]
    #[sqlx(rename = "topic.visibility_changed")]
    TopicVisibilityChanged,
    /// A topic was retired, and with it those under it that were not yet: `after` has them in
    /// `retired_with_it`, the first 20 by their place in the list, each with its `topic_id` and its
    /// `topic_path`, and how many they are in all in `retired_with_it_count`; neither is there when none was.
    #[serde(rename = "topic.retired")]
    #[sqlx(rename = "topic.retired")]
    TopicRetired,
    /// A retired topic was brought back.
    #[serde(rename = "topic.brought_back")]
    #[sqlx(rename = "topic.brought_back")]
    TopicBroughtBack,
    /// An asset kind was added.
    #[serde(rename = "asset_kind.created")]
    #[sqlx(rename = "asset_kind.created")]
    AssetKindCreated,
    /// An asset kind's name, its icon or whether its assets move with their holder changed.
    #[serde(rename = "asset_kind.edited")]
    #[sqlx(rename = "asset_kind.edited")]
    AssetKindEdited,
    /// The name that agents read for an add-on changed, as the add-on gave it: null for none.
    #[serde(rename = "addon.display_name_changed")]
    #[sqlx(rename = "addon.display_name_changed")]
    AddonDisplayNameChanged,
    /// The order of add-ons for live details changed.
    #[serde(rename = "live_details_order.changed")]
    #[sqlx(rename = "live_details_order.changed")]
    LiveDetailsOrderChanged,
    /// The core started: `after` has its `version` and, in `core_id`, which start it is, which the entry of
    /// its stop has too.
    #[serde(rename = "core.started")]
    #[sqlx(rename = "core.started")]
    CoreStarted,
    /// The core stopped as it was asked to: `after` as when it started.
    #[serde(rename = "core.stopped")]
    #[sqlx(rename = "core.stopped")]
    CoreStopped,
    /// A core ended without stopping, as one that was killed, or was cut off from the database for good:
    /// `after` has what its start had, and in `last_seen_at` when it was last at work. Written by the next
    /// core.
    #[serde(rename = "core.stopped_unexpectedly")]
    #[sqlx(rename = "core.stopped_unexpectedly")]
    CoreStoppedUnexpectedly,
    /// Another version of the core runs than before, or migrations were applied to the database: `before`
    /// has the `version` until then, null when it is not known, and `after` the one now and, in
    /// `migrations`, the `first` and the `last` applied and how many they are (`count`), when there were
    /// any.
    #[serde(rename = "core.upgraded")]
    #[sqlx(rename = "core.upgraded")]
    CoreUpgraded,
    /// The core cannot reach the database: nobody can use the product. Written once it can again, with the
    /// time of when it began. `after` has, as for every fault, the first failed attempt in `failing_since`
    /// and why in `reason`.
    #[serde(rename = "database.fault_began")]
    #[sqlx(rename = "database.fault_began")]
    DatabaseFaultBegan,
    /// The core reaches the database again. `after` has, as for every fault that ends, the first failed
    /// attempt in `failing_since`, how long it lasted since then in `lasted_seconds`, and in `ended_by` what
    /// ended it: `works_again`, or what is not working again, `switched_off`, `removed`, `not_set` or
    /// `nothing_waits`.
    #[serde(rename = "database.fault_ended")]
    #[sqlx(rename = "database.fault_ended")]
    DatabaseFaultEnded,
    /// The core cannot read the help desk's mailbox.
    #[serde(rename = "mail_reading.fault_began")]
    #[sqlx(rename = "mail_reading.fault_began")]
    MailReadingFaultBegan,
    /// The core reads the help desk's mailbox again, or no mailbox is set any more (`not_set`).
    #[serde(rename = "mail_reading.fault_ended")]
    #[sqlx(rename = "mail_reading.fault_ended")]
    MailReadingFaultEnded,
    /// The core cannot send e-mail.
    #[serde(rename = "mail_sending.fault_began")]
    #[sqlx(rename = "mail_sending.fault_began")]
    MailSendingFaultBegan,
    /// The core can send e-mail again, or no server is set any more (`not_set`).
    #[serde(rename = "mail_sending.fault_ended")]
    #[sqlx(rename = "mail_sending.fault_ended")]
    MailSendingFaultEnded,
    /// An add-on does not answer the core.
    #[serde(rename = "addon.fault_began")]
    #[sqlx(rename = "addon.fault_began")]
    AddonFaultBegan,
    /// An add-on answers the core again, or was switched off (`switched_off`).
    #[serde(rename = "addon.fault_ended")]
    #[sqlx(rename = "addon.fault_ended")]
    AddonFaultEnded,
    /// Events for an add-on ended undelivered: `after` has how many since the last entry of this kind, in
    /// `events`, and how many in all, in `in_all`.
    #[serde(rename = "addon.events_undelivered")]
    #[sqlx(rename = "addon.events_undelivered")]
    AddonEventsUndelivered,
    /// The syslog server does not take the entries of this record.
    #[serde(rename = "syslog_server.fault_began")]
    #[sqlx(rename = "syslog_server.fault_began")]
    SyslogServerFaultBegan,
    /// The syslog server has taken all the entries that waited, or was removed (`removed`), or none waits
    /// for it any more though it took none (`nothing_waits`).
    #[serde(rename = "syslog_server.fault_ended")]
    #[sqlx(rename = "syslog_server.fault_ended")]
    SyslogServerFaultEnded,
    /// Entries of this record were removed at the end of their retention time: `after` has, in `removed`,
    /// how many of each category since the last entry of this kind.
    #[serde(rename = "security_record.entries_removed")]
    #[sqlx(rename = "security_record.entries_removed")]
    EntriesRemoved,
    /// The core started without a setting that a function of the product needs: `after` has its name in
    /// `setting`.
    #[serde(rename = "setting.missing")]
    #[sqlx(rename = "setting.missing")]
    SettingMissing,
    /// The core started with a setting that was missing until then.
    #[serde(rename = "setting.given")]
    #[sqlx(rename = "setting.given")]
    SettingGiven,
    /// The installation's key (`HD_INSTALLATION_KEY`, which `after` names in `setting`) was replaced with
    /// another one, from the command line: what was encrypted with the one before is not read any more.
    #[serde(rename = "installation_key.replaced")]
    #[sqlx(rename = "installation_key.replaced")]
    InstallationKeyReplaced,
    /// The core started with another key than the installation's, which `after` names in `setting`.
    #[serde(rename = "installation_key.mismatch_began")]
    #[sqlx(rename = "installation_key.mismatch_began")]
    InstallationKeyMismatchBegan,
    /// The core started with the installation's key again.
    #[serde(rename = "installation_key.mismatch_ended")]
    #[sqlx(rename = "installation_key.mismatch_ended")]
    InstallationKeyMismatchEnded,
    /// A passage was removed from a message or a note of a ticket: `after` says of which, by its
    /// identifier, in `message_id` or `note_id` and, in `also_on_tickets`, the numbers of the other
    /// tickets that had the same passage in a copy of the text; it is not there when none had. The
    /// passage is not in the entry.
    #[serde(rename = "ticket.passage_removed")]
    #[sqlx(rename = "ticket.passage_removed")]
    PassageRemoved,
    /// A customer was created: `after` has the names of the fields it was given in `fields`.
    #[serde(rename = "customer.created")]
    #[sqlx(rename = "customer.created")]
    CustomerCreated,
    /// A customer was edited, the SLA it has included: `after` has the names of the fields that changed
    /// in `fields`, never what they say.
    #[serde(rename = "customer.edited")]
    #[sqlx(rename = "customer.edited")]
    CustomerEdited,
    /// A mail domain was registered on a customer. The entry does not say which.
    #[serde(rename = "customer.domain_added")]
    #[sqlx(rename = "customer.domain_added")]
    CustomerDomainAdded,
    /// A mail domain was taken from a customer. The entry does not say which.
    #[serde(rename = "customer.domain_removed")]
    #[sqlx(rename = "customer.domain_removed")]
    CustomerDomainRemoved,
    /// A customer was given an external reference. The entry does not say which.
    #[serde(rename = "customer.reference_added")]
    #[sqlx(rename = "customer.reference_added")]
    CustomerReferenceAdded,
    /// An external reference was taken from a customer. The entry does not say which.
    #[serde(rename = "customer.reference_removed")]
    #[sqlx(rename = "customer.reference_removed")]
    CustomerReferenceRemoved,
    /// A customer was offboarded.
    #[serde(rename = "customer.offboarded")]
    #[sqlx(rename = "customer.offboarded")]
    CustomerOffboarded,
    /// An offboarded customer was brought back.
    #[serde(rename = "customer.brought_back")]
    #[sqlx(rename = "customer.brought_back")]
    CustomerBroughtBack,
    /// A requester was created: `after` has their customer in `customer_id`; in `made_for`, `incoming_mail`
    /// or `portal` when the core made them for an e-mail or a sign-in to the portal; and in
    /// `address_from_requester_id` the departed requester whose address passed to them, if one did.
    #[serde(rename = "requester.created")]
    #[sqlx(rename = "requester.created")]
    RequesterCreated,
    /// A requester was edited, the contact address of a key requester included: `after` has the names
    /// of the fields that changed in `fields`, never what they say.
    #[serde(rename = "requester.edited")]
    #[sqlx(rename = "requester.edited")]
    RequesterEdited,
    /// A requester was given one more e-mail address: `after` has, in `address_from_requester_id`, the
    /// departed requester it passed from, and is null when it was nobody's.
    #[serde(rename = "requester.address_added")]
    #[sqlx(rename = "requester.address_added")]
    RequesterAddressAdded,
    /// An e-mail address was taken from a requester.
    #[serde(rename = "requester.address_removed")]
    #[sqlx(rename = "requester.address_removed")]
    RequesterAddressRemoved,
    /// A requester was made a key requester of their customer.
    #[serde(rename = "requester.made_key_requester")]
    #[sqlx(rename = "requester.made_key_requester")]
    RequesterMadeKeyRequester,
    /// A key requester was made a plain requester again. One who departs or is moved stops being one
    /// with that entry alone.
    #[serde(rename = "requester.no_longer_key_requester")]
    #[sqlx(rename = "requester.no_longer_key_requester")]
    RequesterNoLongerKeyRequester,
    /// A requester was merged into the one the entry concerns, who remains: `after` has the one merged
    /// in `merged_requester_id`.
    #[serde(rename = "requester.merged")]
    #[sqlx(rename = "requester.merged")]
    RequesterMerged,
    /// A requester was moved to another customer, with their tickets: `before` and `after` have the two
    /// in `customer_id`.
    #[serde(rename = "requester.moved")]
    #[sqlx(rename = "requester.moved")]
    RequesterMoved,
    /// A requester was marked as departed from their customer.
    #[serde(rename = "requester.departed")]
    #[sqlx(rename = "requester.departed")]
    RequesterDeparted,
    /// A departed requester was brought back.
    #[serde(rename = "requester.brought_back")]
    #[sqlx(rename = "requester.brought_back")]
    RequesterBroughtBack,
    /// A departed requester was anonymised, with all their tickets, for good: the entry has their
    /// identifier only. It is of security, as what is kept of people is.
    #[serde(rename = "requester.anonymised")]
    #[sqlx(rename = "requester.anonymised")]
    RequesterAnonymised,
    /// What is kept about a requester was exported to a file: the entry has their identifier only. It is of
    /// security, as the other exports are.
    #[serde(rename = "requester.exported")]
    #[sqlx(rename = "requester.exported")]
    RequesterExported,
    /// Anonymising an offboarded customer began, with its requesters and its tickets, which cannot be undone: the
    /// entry has its identifier only, and says who asked for it.
    #[serde(rename = "customer.anonymising_began")]
    #[sqlx(rename = "customer.anonymising_began")]
    CustomerAnonymisingBegan,
    /// Nothing is left of a customer being anonymised but what the statistics count: by the core, whoever asked
    /// for it.
    #[serde(rename = "customer.anonymised")]
    #[sqlx(rename = "customer.anonymised")]
    CustomerAnonymised,
    /// Whether closed tickets and departed requesters are anonymised by themselves was changed, or their
    /// retention time: `before` and `after` have `on`, `retention_months` or both, whichever changed. When it was on
    /// by default and waited to be confirmed, they have `confirmed` too. Of anonymising discarded messages it is
    /// the same, in `discarded_on`, `discarded_retention_days` and `discarded_confirmed`.
    #[serde(rename = "personal_data.retention_changed")]
    #[sqlx(rename = "personal_data.retention_changed")]
    PersonalDataRetentionChanged,
    /// An agent did the guided step after an upgrade: `before` and `after` have whether closed tickets and departed
    /// requesters are anonymised by themselves, in `on`, and after how many months, in `retention_months`, and the
    /// same of discarded messages, in `discarded_on` and `discarded_retention_days`; `after` also how many stored
    /// `originals` of e-mails are removed from then on.
    #[serde(rename = "personal_data.upgrade_step_confirmed")]
    #[sqlx(rename = "personal_data.upgrade_step_confirmed")]
    UpgradeStepConfirmed,
    /// The core anonymised closed tickets, departed requesters and discarded messages whose retention time had
    /// passed, or removed stored originals of e-mails: `after` says how many since the last entry of this kind, in
    /// `tickets`, `requesters`, `discarded_messages` and `originals`, the last two when there were some.
    #[serde(rename = "personal_data.anonymised")]
    #[sqlx(rename = "personal_data.anonymised")]
    AnonymisedByTime,
    /// A site was created: `after` has its customer in `customer_id`.
    #[serde(rename = "site.created")]
    #[sqlx(rename = "site.created")]
    SiteCreated,
    /// A site was edited: `after` has the names of the fields that changed in `fields`, never what they
    /// say.
    #[serde(rename = "site.edited")]
    #[sqlx(rename = "site.edited")]
    SiteEdited,
    /// A site was retired.
    #[serde(rename = "site.retired")]
    #[sqlx(rename = "site.retired")]
    SiteRetired,
    /// An asset was created by hand: `after` has its customer in `customer_id`.
    #[serde(rename = "asset.created")]
    #[sqlx(rename = "asset.created")]
    AssetCreated,
    /// An asset was edited by hand: `after` has the names of the fields that changed in `fields`, never
    /// what they say.
    #[serde(rename = "asset.edited")]
    #[sqlx(rename = "asset.edited")]
    AssetEdited,
    /// An asset was retired by hand.
    #[serde(rename = "asset.retired")]
    #[sqlx(rename = "asset.retired")]
    AssetRetired,
    /// An asset an add-on supplied was linked by hand into another, and retired: `after` has the other
    /// in `into_asset_id` and the add-on in `addon`.
    #[serde(rename = "asset.linked_into")]
    #[sqlx(rename = "asset.linked_into")]
    AssetLinkedInto,
    /// An add-on's link proposal was accepted: the asset is linked to the `addon` that `after` has.
    #[serde(rename = "asset.addon_linked")]
    #[sqlx(rename = "asset.addon_linked")]
    AssetAddonLinked,
    /// The link proposal of an add-on, in `addon`, for an asset was discarded.
    #[serde(rename = "asset.link_proposal_discarded")]
    #[sqlx(rename = "asset.link_proposal_discarded")]
    AssetLinkProposalDiscarded,
    /// A service was created.
    #[serde(rename = "service.created")]
    #[sqlx(rename = "service.created")]
    ServiceCreated,
    /// A service was edited: `after` has the names of the fields that changed in `fields`, never what
    /// they say.
    #[serde(rename = "service.edited")]
    #[sqlx(rename = "service.edited")]
    ServiceEdited,
    /// A service was retired.
    #[serde(rename = "service.retired")]
    #[sqlx(rename = "service.retired")]
    ServiceRetired,
    /// A customer began to use a service: `after` has it in `customer_id`.
    #[serde(rename = "service.customer_added")]
    #[sqlx(rename = "service.customer_added")]
    ServiceCustomerAdded,
    /// A customer stopped using a service: `after` has it in `customer_id`.
    #[serde(rename = "service.customer_removed")]
    #[sqlx(rename = "service.customer_removed")]
    ServiceCustomerRemoved,
    /// A service was recorded as running on an asset: `after` has it in `asset_id`.
    #[serde(rename = "service.asset_added")]
    #[sqlx(rename = "service.asset_added")]
    ServiceAssetAdded,
    /// A service was recorded as no longer running on an asset: `after` has it in `asset_id`.
    #[serde(rename = "service.asset_removed")]
    #[sqlx(rename = "service.asset_removed")]
    ServiceAssetRemoved,
    /// CSV files were imported: `after` has, for `customers`, `sites`, `requesters` and `assets`, how
    /// many were `created` and `edited`, where any was. There is no other entry of what an import
    /// changed.
    #[serde(rename = "import.applied")]
    #[sqlx(rename = "import.applied")]
    ImportApplied,
    /// An add-on changed the assets it supplies: one entry for all it changed in one run, which is what
    /// it sent without a pause. `after` has, in `assets`, how many it `created`, `edited`,
    /// `brought_back`, `retired` and `unlinked` itself from, where any was; the first change in `from`
    /// and the last one it was at work in `until`.
    #[serde(rename = "addon.assets_changed")]
    #[sqlx(rename = "addon.assets_changed")]
    AddonAssetsChanged,
    /// A ticket was opened: `after` has its `origin`, its `customer_id`, its `priority` and, when it was
    /// opened with a topic, its `topic_id` and its `topic_path`. As all the kinds of the category
    /// `tickets`, only while the help desk has the work on tickets recorded.
    #[serde(rename = "ticket.opened")]
    #[sqlx(rename = "ticket.opened")]
    TicketOpened,
    /// A ticket went to another state, `state`: in `after` also what it waits for from then on, in
    /// `waiting_reason`, and in `agreed_date` the day an intervention was agreed for.
    #[serde(rename = "ticket.state_changed")]
    #[sqlx(rename = "ticket.state_changed")]
    TicketStateChanged,
    /// A waiting ticket went on waiting for another reason, or for an intervention agreed for another day.
    #[serde(rename = "ticket.waiting_reason_changed")]
    #[sqlx(rename = "ticket.waiting_reason_changed")]
    TicketWaitingReasonChanged,
    /// A ticket was given another priority.
    #[serde(rename = "ticket.priority_changed")]
    #[sqlx(rename = "ticket.priority_changed")]
    TicketPriorityChanged,
    /// A ticket was given another topic, or its first, or none: `topic_id` and `topic_path`, both null for
    /// none.
    #[serde(rename = "ticket.topic_changed")]
    #[sqlx(rename = "ticket.topic_changed")]
    TicketTopicChanged,
    /// A ticket was assigned to an agent, passed from one to another or left to nobody: `assignee_id` and
    /// `assignee_name`, both null for nobody. `because` is there in `after` when nobody asked for it itself:
    /// `agent_deactivated`, `customer_access_changed` or `ticket_moved`.
    #[serde(rename = "ticket.assignee_changed")]
    #[sqlx(rename = "ticket.assignee_changed")]
    TicketAssigneeChanged,
    /// A ticket moved to another customer, on its own or with its requester.
    #[serde(rename = "ticket.customer_changed")]
    #[sqlx(rename = "ticket.customer_changed")]
    TicketCustomerChanged,
    /// An agent sent a reply on a ticket: one entry, to however many people it went. An announcement is no
    /// reply and has none.
    #[serde(rename = "ticket.reply_sent")]
    #[sqlx(rename = "ticket.reply_sent")]
    TicketReplySent,
    /// A note was added to a ticket, also as it was opened or as the solution kept on it.
    #[serde(rename = "ticket.note_added")]
    #[sqlx(rename = "ticket.note_added")]
    TicketNoteAdded,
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
    /// An attempt with a password, refused for the limits given, whose refusals begin with it, and whether it
    /// came from a browser known to the account's agent.
    SignInRefused {
        limits: &'a [RefusedFor],
        known_browser: bool,
    },
    SignedOut,
    /// An agent added as the values say.
    AgentAdded {
        email: &'a str,
        role: &'a NamedRole,
        customer_access: &'a CustomerAccess,
        has_local_password: bool,
    },
    AgentEdited {
        before: NameAndEmail<'a>,
        after: NameAndEmail<'a>,
    },
    AgentRoleChanged {
        before: &'a NamedRole,
        after: &'a NamedRole,
    },
    AgentCustomerAccessChanged {
        before: &'a CustomerAccess,
        after: &'a CustomerAccess,
    },
    AgentPasswordChanged,
    AgentPasswordReset {
        /// Whether the agent had a local password before.
        had_one: bool,
    },
    AgentPasswordLinkSent,
    AgentPasswordChosenWithLink,
    AgentPasswordRemoved,
    AgentTwoStepSetUp,
    AgentTwoStepAppChanged,
    AgentRecoveryCodesMade,
    AgentTwoStepRemoved,
    AgentTwoStepReset,
    SignInCodeFailed,
    AgentRecoveryCodeUsed {
        left: i64,
    },
    /// The identity providers, by issuer, whose identities the agent has linked. Not the provider's
    /// identifier of the person, which tells more of them than an entry needs to.
    AgentIdentityLinked {
        before: &'a [String],
        after: &'a [String],
    },
    AgentIdentityUnlinked {
        before: &'a [String],
    },
    AgentDeactivated,
    AgentReactivated,
    /// A role created with the permissions.
    RoleCreated(&'a [Permission]),
    RoleRenamed {
        before: &'a str,
        after: &'a str,
    },
    RolePermissionsChanged {
        before: &'a [Permission],
        after: &'a [Permission],
    },
    RoleMadeDefault {
        /// The role that was the default, if one was.
        before: Option<&'a NamedRole>,
        after: &'a NamedRole,
    },
    /// A role removed that had the permissions.
    RoleRemoved(&'a [Permission]),
    NewAgentsCustomerAccessChanged {
        before: DefaultCustomerAccess,
        after: DefaultCustomerAccess,
    },
    /// An add-on registered, switched on, with the event kinds it receives, what its token may do and the
    /// token's end, if it has one.
    AddonRegistered {
        url: &'a str,
        events: &'a [String],
        scopes: &'a [String],
        token_ends_at: Option<OffsetDateTime>,
    },
    AddonSwitched {
        on: bool,
    },
    AddonUrlChanged {
        before: &'a str,
        after: &'a str,
    },
    AddonSecretsIssued {
        token_ends_at: Option<OffsetDateTime>,
    },
    AddonTokenEnded {
        ended_at: OffsetDateTime,
    },
    LocalSignInSwitched {
        on: bool,
    },
    /// How many sessions ended with local sign-in already off.
    LocalSignInSessionsEnded(i64),
    PortalEmailLinkSwitched {
        on: bool,
    },
    /// How many sessions ended with the portal's e-mail link already off.
    PortalEmailLinkSessionsEnded(i64),
    FiguresPerAgentTurned {
        on: bool,
    },
    TicketWorkRecordingTurned {
        on: bool,
    },
    /// The retention time of the entries of security or of the others, in months, before and after.
    RetentionChanged {
        of: EntriesKept,
        before: i32,
        after: i32,
    },
    Exported(&'a Exported),
    SyslogServerSetUp(&'a SyslogServer),
    SyslogServerChanged {
        before: &'a SyslogServer,
        after: &'a SyslogServer,
        /// Whether the server before was told first and did not confirm that it received this entry.
        unconfirmed: bool,
        /// How many entries waited of each category that is left out, and are not sent any more.
        left_out: &'a BTreeMap<Category, i64>,
    },
    SyslogServerRemoved {
        before: &'a SyslogServer,
        /// Whether it did not confirm that it received this entry.
        unconfirmed: bool,
    },
    SlaCreated {
        is_default: bool,
        content: &'a Content,
    },
    SlaRenamed {
        before: &'a str,
        after: &'a str,
    },
    SlaEdited {
        before: &'a Content,
        after: &'a Content,
    },
    SlaMadeDefault {
        before: Option<&'a NamedSla>,
        after: &'a NamedSla,
    },
    SlaRetired,
    SlaSettingsChanged {
        before: &'a Settings,
        after: &'a Settings,
    },
    /// The inbox time limit, none when there is none.
    InboxTimeLimitChanged {
        before: Option<Amount>,
        after: Option<Amount>,
    },
    /// How many new tickets one address opens by e-mail within an hour.
    NewTicketLimitChanged {
        before: i32,
        after: i32,
    },
    TopicCreated {
        names: &'a PerLanguage,
        /// The topic it is under, if it is not at the top of the list.
        parent: Option<&'a NamedTopic>,
        seen_by_requesters: bool,
    },
    TopicRenamed {
        before: &'a PerLanguage,
        after: &'a PerLanguage,
    },
    /// The topics it was and is under, none at the top of the list.
    TopicMoved {
        before: Option<&'a NamedTopic>,
        after: Option<&'a NamedTopic>,
    },
    TopicVisibilityChanged {
        seen_by_requesters: bool,
    },
    TopicRetired {
        /// The first of the topics under it that were retired with it.
        with_it: &'a [NamedTopic],
        /// How many those are in all.
        in_all: i64,
    },
    TopicBroughtBack,
    AssetKindCreated(&'a AssetKind),
    AssetKindEdited {
        before: &'a AssetKind,
        after: &'a AssetKind,
    },
    AddonDisplayNameChanged {
        before: Option<&'a str>,
        after: Option<&'a str>,
    },
    /// Every add-on by the name it is registered with, the first to speak first.
    LiveDetailsOrderChanged {
        before: &'a [String],
        after: &'a [String],
    },
    CoreStarted(Core<'a>),
    CoreStopped(Core<'a>),
    CoreStoppedUnexpectedly {
        core: Core<'a>,
        last_seen_at: OffsetDateTime,
    },
    CoreUpgraded {
        /// The version until now, when it is known.
        before: Option<&'a str>,
        after: &'a str,
        /// The migrations applied, in order.
        migrations: &'a [i64],
    },
    FaultBegan {
        of: FaultOf,
        /// The first failed attempt.
        since: OffsetDateTime,
        reason: Reason,
    },
    FaultEnded {
        of: FaultOf,
        since: OffsetDateTime,
        /// Until when.
        until: OffsetDateTime,
        by: EndedBy,
    },
    /// How many events ended undelivered for an add-on, since the last entry and in all.
    AddonEventsUndelivered {
        events: i64,
        in_all: i64,
    },
    /// How many entries of each category were removed.
    EntriesRemoved(&'a BTreeMap<Category, i64>),
    /// The setting, by its name, such as `HD_IMAP_URL`; never its value.
    SettingMissing(&'a str),
    SettingGiven(&'a str),
    InstallationKeyReplaced,
    /// A core started with another key than the one in use, or with that one again.
    InstallationKeyMismatch {
        ended: bool,
    },
    PassageRemoved {
        from: WrittenOn,
        /// The numbers of the other tickets it went from.
        also_on: &'a [i64],
    },
    /// The names of the fields given.
    CustomerCreated(&'a [&'a str]),
    /// The names of the fields that changed, as for all that are edited.
    CustomerEdited(&'a [&'a str]),
    CustomerDomainAdded,
    CustomerDomainRemoved,
    CustomerReferenceAdded,
    CustomerReferenceRemoved,
    CustomerOffboarded,
    CustomerBroughtBack,
    RequesterCreated {
        customer: Uuid,
        /// What the core made them for, when it was the core.
        made_for: Option<MadeFor>,
        /// The departed requester their address passed from.
        address_from: Option<Uuid>,
    },
    RequesterEdited(&'a [&'a str]),
    RequesterAddressAdded {
        /// The departed requester it passed from.
        from: Option<Uuid>,
    },
    RequesterAddressRemoved,
    RequesterMadeKeyRequester,
    RequesterNoLongerKeyRequester,
    /// The requester merged into the one it concerns.
    RequesterMerged(Uuid),
    /// Their customers before and after.
    RequesterMoved {
        before: Uuid,
        after: Uuid,
    },
    RequesterDeparted,
    RequesterBroughtBack,
    /// `repeated` when it is done again, as a restored backup brought them back ([`crate::anonymising::repeated`]).
    RequesterAnonymised {
        repeated: bool,
    },
    RequesterExported,
    /// `repeated` as for a requester.
    CustomerAnonymisingBegan {
        repeated: bool,
    },
    CustomerAnonymised,
    PersonalDataRetentionChanged {
        before: PersonalDataRetention,
        after: PersonalDataRetention,
    },
    DiscardedMessagesRetentionChanged {
        before: DiscardedMessagesRetention,
        after: DiscardedMessagesRetention,
    },
    UpgradeStepConfirmed {
        before: Choice,
        after: Choice,
        /// How many originals of e-mails are removed from then on.
        originals: i64,
    },
    AnonymisedByTime(AnonymisedByTime),
    SiteCreated {
        customer: Uuid,
    },
    SiteEdited(&'a [&'a str]),
    SiteRetired,
    AssetCreated {
        customer: Uuid,
    },
    AssetEdited(&'a [&'a str]),
    AssetRetired,
    AssetLinkedInto {
        into: Uuid,
        /// The add-on it came from, by the name it is registered with, as in the two below.
        addon: &'a str,
    },
    AssetAddonLinked {
        addon: &'a str,
    },
    AssetLinkProposalDiscarded {
        addon: &'a str,
    },
    ServiceCreated,
    ServiceEdited(&'a [&'a str]),
    ServiceRetired,
    /// The customer that begins to use the service.
    ServiceCustomerAdded(Uuid),
    ServiceCustomerRemoved(Uuid),
    /// The asset the service runs on.
    ServiceAssetAdded(Uuid),
    ServiceAssetRemoved(Uuid),
    ImportApplied(&'a Imported),
    AddonAssetsChanged {
        assets: &'a AssetsChanged,
        from: OffsetDateTime,
        until: OffsetDateTime,
    },
    TicketOpened {
        origin: TicketOrigin,
        customer: Uuid,
        priority: Priority,
        topic: Option<&'a NamedTopic>,
    },
    TicketStateChanged {
        before: TicketState,
        after: TicketState,
        /// What it waits for from then on, when it is known.
        waiting: Option<WaitedFor>,
    },
    TicketWaitingReasonChanged {
        before: WaitedFor,
        after: WaitedFor,
    },
    TicketPriorityChanged {
        before: Priority,
        after: Priority,
    },
    /// None where the ticket had no topic, or has none any more.
    TicketTopicChanged {
        before: Option<&'a NamedTopic>,
        after: Option<&'a NamedTopic>,
    },
    /// None for nobody.
    TicketAssigneeChanged {
        before: Option<&'a Party>,
        after: Option<&'a Party>,
        because: Option<UnassignedBecause>,
    },
    /// The customer it was of, and the one it is of.
    TicketCustomerChanged {
        before: Uuid,
        after: Uuid,
    },
    TicketReplySent,
    TicketNoteAdded,
}

/// What the core makes a requester for, by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MadeFor {
    IncomingMail,
    Portal,
}

/// How many customers, sites, requesters and assets an import created and edited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Imported {
    #[serde(skip_serializing_if = "CreatedAndEdited::is_none")]
    pub customers: CreatedAndEdited,
    #[serde(skip_serializing_if = "CreatedAndEdited::is_none")]
    pub sites: CreatedAndEdited,
    #[serde(skip_serializing_if = "CreatedAndEdited::is_none")]
    pub requesters: CreatedAndEdited,
    #[serde(skip_serializing_if = "CreatedAndEdited::is_none")]
    pub assets: CreatedAndEdited,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CreatedAndEdited {
    pub created: usize,
    pub edited: usize,
}

impl CreatedAndEdited {
    fn is_none(&self) -> bool {
        *self == CreatedAndEdited::default()
    }
}

/// How many of its assets an add-on changed, by what it did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct AssetsChanged {
    #[serde(skip_serializing_if = "none")]
    pub created: i64,
    #[serde(skip_serializing_if = "none")]
    pub edited: i64,
    #[serde(skip_serializing_if = "none")]
    pub brought_back: i64,
    #[serde(skip_serializing_if = "none")]
    pub retired: i64,
    #[serde(skip_serializing_if = "none")]
    pub unlinked: i64,
}

fn none(count: &i64) -> bool {
    *count == 0
}

/// A core at work, from its start to its stop.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Core<'a> {
    #[serde(rename = "core_id")]
    pub id: Uuid,
    pub version: &'a str,
}

/// What an export covers.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum Exported {
    Record(RecordCovered),
    Statistics(ExportCovered),
}

impl Exported {
    /// What the entry of the export concerns.
    pub fn concerned(&self) -> Concerned {
        match self {
            Exported::Record(_) => Concerned::SecurityRecord,
            Exported::Statistics(_) => Concerned::Statistics,
        }
    }

    /// It as its entry holds it: without what the file was not asked for with.
    fn value(&self) -> Value {
        let mut covered = json!(self);
        if let Some(covered) = covered.as_object_mut() {
            covered.retain(|_, asked| !asked.is_null());
        }
        covered
    }
}

/// The name and the e-mail address of an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameAndEmail<'a> {
    pub name: &'a str,
    pub email: &'a str,
}

/// A role, with its name then.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct NamedRole {
    #[serde(rename = "role_id")]
    pub id: Uuid,
    #[serde(rename = "role_name")]
    pub name: String,
}

/// An SLA, with its name then.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct NamedSla {
    #[serde(rename = "sla_id")]
    pub id: Uuid,
    #[serde(rename = "sla_name")]
    pub name: String,
}

/// A topic, by its place in the list then, in English: `Account › Unlock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedTopic {
    pub id: Uuid,
    pub path: String,
}

impl NamedTopic {
    /// The topic `id` under the names of `levels`, from the top of the list to its own. In a path that is
    /// too long for an entry each name is cut, so that the last one, the topic's own, is always there.
    pub fn new(id: Uuid, levels: &[&str]) -> NamedTopic {
        let path = levels.join(PATH_SEPARATOR);
        if path.chars().count() <= LONGEST {
            return NamedTopic { id, path };
        }
        let separators = PATH_SEPARATOR.chars().count() * (levels.len() - 1);
        // With room for the `…` of each.
        let longest = (LONGEST - separators) / levels.len() - 1;
        let levels: Vec<String> = levels.iter().map(|name| cut_to(name, longest)).collect();
        NamedTopic {
            id,
            path: levels.join(PATH_SEPARATOR),
        }
    }
}

/// A customer access as an entry holds it: the customers of a list by their identifiers.
fn customer_access(access: &CustomerAccess) -> Value {
    json!({"customer_access": access})
}

/// The customers that the values of an entry hold.
fn customers_in(values: &Option<Value>) -> Vec<Uuid> {
    let Some(values) = values else {
        return Vec::new();
    };
    let listed = values.pointer("/customer_access/customer_ids");
    let listed = listed.and_then(Value::as_array).into_iter().flatten();
    listed
        .chain(values.get("customer_id"))
        .filter_map(|id| id.as_str()?.parse().ok())
        .collect()
}

/// What an entry says of a new secret, in the place of its value.
const ISSUED: &str = "issued";

/// `url` without what in it may be a secret, as an entry holds it: its user name, password, query and
/// fragment. None when it cannot be read as a web address, or has an `@` after its host
/// ([`at_after_the_host`]), so that nobody can tell what it holds.
fn without_secrets(url: &str) -> Option<String> {
    let mut url = url::Url::parse(url).ok().filter(|url| url.has_host())?;
    if at_after_the_host(&url) {
        return None;
    }
    url.set_username("").ok()?;
    url.set_password(None).ok()?;
    url.set_query(None);
    url.set_fragment(None);
    Some(url.as_str().trim_end_matches('/').to_owned())
}

/// Whether `url` has an `@` after its host, also percent-encoded. In a user name or password that has a
/// `/`, `\`, `?` or `#` not percent-encoded, the host ends there: what is read as the host, the port and the
/// rest are then parts of them.
pub(crate) fn at_after_the_host(url: &url::Url) -> bool {
    let rest = &url[url::Position::BeforePath..];
    rest.contains('@') || rest.contains("%40")
}

/// An instant as the values of an entry hold it.
fn instant(at: OffsetDateTime) -> Value {
    json!(
        at.format(&time::format_description::well_known::Rfc3339)
            .ok()
    )
}

/// `values` with the end of an add-on's token, if it has one.
fn with_end(mut values: Value, token_ends_at: Option<OffsetDateTime>) -> Value {
    if let Some(end) = token_ends_at {
        values["token_ends_at"] = instant(end);
    }
    values
}

/// The values `before` and `after` without those that are the same, as an entry of a change holds them; so
/// too in the values that are objects, down to `levels`.
fn only_changed(mut before: Value, mut after: Value, levels: u8) -> (Value, Value) {
    if let (Some(old), Some(new)) = (before.as_object_mut(), after.as_object_mut()) {
        let names: Vec<String> = old.keys().cloned().collect();
        for name in names {
            let Some(is) = new.get_mut(&name) else {
                continue;
            };
            let was = &mut old[&name];
            if was == is {
                old.remove(&name);
                new.remove(&name);
            } else if levels > 1 && was.is_object() && is.is_object() {
                (*was, *is) = only_changed(was.take(), is.take(), levels - 1);
            }
        }
    }
    (before, after)
}

impl What<'_> {
    fn kind(&self) -> Kind {
        match self {
            What::SignedIn(_) => Kind::SignedIn,
            What::SignInFailed(_) => Kind::SignInFailed,
            What::SignInRefused { .. } => Kind::SignInRefused,
            What::SignedOut => Kind::SignedOut,
            What::AgentAdded { .. } => Kind::AgentAdded,
            What::AgentEdited { .. } => Kind::AgentEdited,
            What::AgentRoleChanged { .. } => Kind::AgentRoleChanged,
            What::AgentCustomerAccessChanged { .. } => Kind::AgentCustomerAccessChanged,
            What::AgentPasswordChanged => Kind::AgentPasswordChanged,
            What::AgentPasswordReset { .. } => Kind::AgentPasswordReset,
            What::AgentPasswordLinkSent => Kind::AgentPasswordLinkSent,
            What::AgentPasswordChosenWithLink => Kind::AgentPasswordChosenWithLink,
            What::AgentPasswordRemoved => Kind::AgentPasswordRemoved,
            What::AgentTwoStepSetUp => Kind::AgentTwoStepSetUp,
            What::AgentTwoStepAppChanged => Kind::AgentTwoStepAppChanged,
            What::AgentRecoveryCodesMade => Kind::AgentRecoveryCodesMade,
            What::AgentTwoStepRemoved => Kind::AgentTwoStepRemoved,
            What::AgentTwoStepReset => Kind::AgentTwoStepReset,
            What::SignInCodeFailed => Kind::SignInCodeFailed,
            What::AgentRecoveryCodeUsed { .. } => Kind::AgentRecoveryCodeUsed,
            What::AgentIdentityLinked { .. } => Kind::AgentIdentityLinked,
            What::AgentIdentityUnlinked { .. } => Kind::AgentIdentityUnlinked,
            What::AgentDeactivated => Kind::AgentDeactivated,
            What::AgentReactivated => Kind::AgentReactivated,
            What::RoleCreated(_) => Kind::RoleCreated,
            What::RoleRenamed { .. } => Kind::RoleRenamed,
            What::RolePermissionsChanged { .. } => Kind::RolePermissionsChanged,
            What::RoleMadeDefault { .. } => Kind::RoleMadeDefault,
            What::RoleRemoved(_) => Kind::RoleRemoved,
            What::NewAgentsCustomerAccessChanged { .. } => Kind::NewAgentsCustomerAccessChanged,
            What::AddonRegistered { .. } => Kind::AddonRegistered,
            What::AddonSwitched { on: true } => Kind::AddonSwitchedOn,
            What::AddonSwitched { on: false } => Kind::AddonSwitchedOff,
            What::AddonUrlChanged { .. } => Kind::AddonUrlChanged,
            What::AddonSecretsIssued { .. } => Kind::AddonSecretsIssued,
            What::AddonTokenEnded { .. } => Kind::AddonTokenEnded,
            What::LocalSignInSwitched { on: true } => Kind::LocalSignInSwitchedOn,
            What::LocalSignInSwitched { on: false } => Kind::LocalSignInSwitchedOff,
            What::LocalSignInSessionsEnded(_) => Kind::LocalSignInSessionsEnded,
            What::PortalEmailLinkSwitched { on: true } => Kind::PortalEmailLinkSwitchedOn,
            What::PortalEmailLinkSwitched { on: false } => Kind::PortalEmailLinkSwitchedOff,
            What::PortalEmailLinkSessionsEnded(_) => Kind::PortalEmailLinkSessionsEnded,
            What::FiguresPerAgentTurned { on: true } => Kind::FiguresPerAgentTurnedOn,
            What::FiguresPerAgentTurned { on: false } => Kind::FiguresPerAgentTurnedOff,
            What::TicketWorkRecordingTurned { on: true } => Kind::TicketWorkRecordingTurnedOn,
            What::TicketWorkRecordingTurned { on: false } => Kind::TicketWorkRecordingTurnedOff,
            What::RetentionChanged { .. } => Kind::RetentionChanged,
            What::Exported(Exported::Record(_)) => Kind::RecordExported,
            What::Exported(Exported::Statistics(_)) => Kind::StatisticsExported,
            What::SyslogServerSetUp(_) => Kind::SyslogServerSetUp,
            What::SyslogServerChanged { .. } => Kind::SyslogServerChanged,
            What::SyslogServerRemoved { .. } => Kind::SyslogServerRemoved,
            What::SlaCreated { .. } => Kind::SlaCreated,
            What::SlaRenamed { .. } => Kind::SlaRenamed,
            What::SlaEdited { .. } => Kind::SlaEdited,
            What::SlaMadeDefault { .. } => Kind::SlaMadeDefault,
            What::SlaRetired => Kind::SlaRetired,
            What::SlaSettingsChanged { .. } => Kind::SlaSettingsChanged,
            What::InboxTimeLimitChanged { .. } => Kind::InboxTimeLimitChanged,
            What::NewTicketLimitChanged { .. } => Kind::NewTicketLimitChanged,
            What::TopicCreated { .. } => Kind::TopicCreated,
            What::TopicRenamed { .. } => Kind::TopicRenamed,
            What::TopicMoved { .. } => Kind::TopicMoved,
            What::TopicVisibilityChanged { .. } => Kind::TopicVisibilityChanged,
            What::TopicRetired { .. } => Kind::TopicRetired,
            What::TopicBroughtBack => Kind::TopicBroughtBack,
            What::AssetKindCreated(_) => Kind::AssetKindCreated,
            What::AssetKindEdited { .. } => Kind::AssetKindEdited,
            What::AddonDisplayNameChanged { .. } => Kind::AddonDisplayNameChanged,
            What::LiveDetailsOrderChanged { .. } => Kind::LiveDetailsOrderChanged,
            What::CoreStarted(_) => Kind::CoreStarted,
            What::CoreStopped(_) => Kind::CoreStopped,
            What::CoreStoppedUnexpectedly { .. } => Kind::CoreStoppedUnexpectedly,
            What::CoreUpgraded { .. } => Kind::CoreUpgraded,
            What::FaultBegan { of, .. } => match of {
                FaultOf::Database => Kind::DatabaseFaultBegan,
                FaultOf::MailReading => Kind::MailReadingFaultBegan,
                FaultOf::MailSending => Kind::MailSendingFaultBegan,
                FaultOf::Addon => Kind::AddonFaultBegan,
                FaultOf::SyslogServer => Kind::SyslogServerFaultBegan,
            },
            What::FaultEnded { of, .. } => match of {
                FaultOf::Database => Kind::DatabaseFaultEnded,
                FaultOf::MailReading => Kind::MailReadingFaultEnded,
                FaultOf::MailSending => Kind::MailSendingFaultEnded,
                FaultOf::Addon => Kind::AddonFaultEnded,
                FaultOf::SyslogServer => Kind::SyslogServerFaultEnded,
            },
            What::AddonEventsUndelivered { .. } => Kind::AddonEventsUndelivered,
            What::EntriesRemoved(_) => Kind::EntriesRemoved,
            What::SettingMissing(_) => Kind::SettingMissing,
            What::SettingGiven(_) => Kind::SettingGiven,
            What::InstallationKeyReplaced => Kind::InstallationKeyReplaced,
            What::InstallationKeyMismatch { ended: false } => Kind::InstallationKeyMismatchBegan,
            What::InstallationKeyMismatch { ended: true } => Kind::InstallationKeyMismatchEnded,
            What::PassageRemoved { .. } => Kind::PassageRemoved,
            What::CustomerCreated(_) => Kind::CustomerCreated,
            What::CustomerEdited(_) => Kind::CustomerEdited,
            What::CustomerDomainAdded => Kind::CustomerDomainAdded,
            What::CustomerDomainRemoved => Kind::CustomerDomainRemoved,
            What::CustomerReferenceAdded => Kind::CustomerReferenceAdded,
            What::CustomerReferenceRemoved => Kind::CustomerReferenceRemoved,
            What::CustomerOffboarded => Kind::CustomerOffboarded,
            What::CustomerBroughtBack => Kind::CustomerBroughtBack,
            What::RequesterCreated { .. } => Kind::RequesterCreated,
            What::RequesterEdited(_) => Kind::RequesterEdited,
            What::RequesterAddressAdded { .. } => Kind::RequesterAddressAdded,
            What::RequesterAddressRemoved => Kind::RequesterAddressRemoved,
            What::RequesterMadeKeyRequester => Kind::RequesterMadeKeyRequester,
            What::RequesterNoLongerKeyRequester => Kind::RequesterNoLongerKeyRequester,
            What::RequesterMerged(_) => Kind::RequesterMerged,
            What::RequesterMoved { .. } => Kind::RequesterMoved,
            What::RequesterDeparted => Kind::RequesterDeparted,
            What::RequesterBroughtBack => Kind::RequesterBroughtBack,
            What::RequesterAnonymised { .. } => Kind::RequesterAnonymised,
            What::RequesterExported => Kind::RequesterExported,
            What::CustomerAnonymisingBegan { .. } => Kind::CustomerAnonymisingBegan,
            What::CustomerAnonymised => Kind::CustomerAnonymised,
            What::PersonalDataRetentionChanged { .. }
            | What::DiscardedMessagesRetentionChanged { .. } => Kind::PersonalDataRetentionChanged,
            What::UpgradeStepConfirmed { .. } => Kind::UpgradeStepConfirmed,
            What::AnonymisedByTime(_) => Kind::AnonymisedByTime,
            What::SiteCreated { .. } => Kind::SiteCreated,
            What::SiteEdited(_) => Kind::SiteEdited,
            What::SiteRetired => Kind::SiteRetired,
            What::AssetCreated { .. } => Kind::AssetCreated,
            What::AssetEdited(_) => Kind::AssetEdited,
            What::AssetRetired => Kind::AssetRetired,
            What::AssetLinkedInto { .. } => Kind::AssetLinkedInto,
            What::AssetAddonLinked { .. } => Kind::AssetAddonLinked,
            What::AssetLinkProposalDiscarded { .. } => Kind::AssetLinkProposalDiscarded,
            What::ServiceCreated => Kind::ServiceCreated,
            What::ServiceEdited(_) => Kind::ServiceEdited,
            What::ServiceRetired => Kind::ServiceRetired,
            What::ServiceCustomerAdded(_) => Kind::ServiceCustomerAdded,
            What::ServiceCustomerRemoved(_) => Kind::ServiceCustomerRemoved,
            What::ServiceAssetAdded(_) => Kind::ServiceAssetAdded,
            What::ServiceAssetRemoved(_) => Kind::ServiceAssetRemoved,
            What::ImportApplied(_) => Kind::ImportApplied,
            What::AddonAssetsChanged { .. } => Kind::AddonAssetsChanged,
            What::TicketReplySent => Kind::TicketReplySent,
            What::TicketNoteAdded => Kind::TicketNoteAdded,
            What::TicketOpened { .. } => Kind::TicketOpened,
            What::TicketStateChanged { .. } => Kind::TicketStateChanged,
            What::TicketWaitingReasonChanged { .. } => Kind::TicketWaitingReasonChanged,
            What::TicketPriorityChanged { .. } => Kind::TicketPriorityChanged,
            What::TicketTopicChanged { .. } => Kind::TicketTopicChanged,
            What::TicketAssigneeChanged { .. } => Kind::TicketAssigneeChanged,
            What::TicketCustomerChanged { .. } => Kind::TicketCustomerChanged,
        }
    }

    fn sign_in_method(&self) -> Option<SignInMethod> {
        match self {
            What::SignedIn(method) | What::SignInFailed(method) => Some(*method),
            What::SignInRefused { .. } => Some(SignInMethod::Password),
            _ => None,
        }
    }

    /// The values before and after, by name: none before what was not there, none after what no
    /// longer is.
    fn values(&self) -> (Option<Value>, Option<Value>) {
        let both = |before, after| (Some(before), Some(after));
        let password = |had, has| {
            both(
                json!({"has_local_password": had}),
                json!({"has_local_password": has}),
            )
        };
        let deactivated = |was, is| both(json!({"deactivated": was}), json!({"deactivated": is}));
        let providers = |issuers: &[String]| json!({"identity_providers": issuers});
        let permissions = |held: &[Permission]| json!({"permissions": held});
        let url = |url: &str| json!({"url": without_secrets(url)});
        let changed = |before, after, levels| {
            let (before, after) = only_changed(before, after, levels);
            (Some(before), Some(after))
        };
        let name = |name: &str| json!({"name": name});
        let retired = |was, is| both(json!({"retired": was}), json!({"retired": is}));
        let under = |parent: Option<&NamedTopic>| {
            json!({
                "parent_id": parent.map(|topic| topic.id),
                "parent_path": parent.map(|topic| &topic.path),
            })
        };
        let asset_kind = |kind: &AssetKind| {
            json!({
                "name": kind.name,
                "moves_with_holder": kind.moves_with_holder,
                "icon": kind.icon,
            })
        };
        let topic = |topic: Option<&NamedTopic>| {
            json!({"topic_id": topic.map(|topic| topic.id),
                   "topic_path": topic.map(|topic| &topic.path)})
        };
        let assignee = |agent: Option<&Party>| {
            json!({"assignee_id": agent.map(|agent| agent.id),
                   "assignee_name": agent.map(|agent| &agent.name)})
        };
        let waited_for = |waited: WaitedFor| {
            let mut told = json!({"waiting_reason": waited.reason});
            if let Some(date) = waited.agreed_date {
                told["agreed_date"] = json!(written_day(date));
            }
            told
        };
        // Said only when it did not: the server is sent the entry before it can confirm it.
        let told = |mut server: Value, unconfirmed| {
            if unconfirmed {
                server["confirmed_this_entry"] = json!(false);
            }
            server
        };
        let customer = |id: Uuid| json!({"customer_id": id});
        let asset = |id: Uuid| json!({"asset_id": id});
        match *self {
            What::SignedIn(_)
            | What::SignInFailed(_)
            | What::SignInRefused { .. }
            | What::SignedOut
            // Their kind says it all.
            | What::AgentPasswordLinkSent
            | What::AgentTwoStepSetUp
            | What::AgentTwoStepAppChanged
            | What::AgentRecoveryCodesMade
            | What::AgentTwoStepRemoved
            | What::AgentTwoStepReset
            | What::SignInCodeFailed
            | What::CustomerDomainAdded
            | What::CustomerDomainRemoved
            | What::CustomerReferenceAdded
            | What::CustomerReferenceRemoved
            | What::CustomerOffboarded
            | What::CustomerBroughtBack
            | What::RequesterAddressAdded { from: None }
            | What::RequesterAddressRemoved
            | What::RequesterMadeKeyRequester
            | What::RequesterNoLongerKeyRequester
            | What::RequesterDeparted
            | What::RequesterBroughtBack
            | What::RequesterAnonymised { repeated: false }
            | What::RequesterExported
            | What::CustomerAnonymisingBegan { repeated: false }
            | What::CustomerAnonymised
            | What::SiteRetired
            | What::AssetRetired
            | What::ServiceCreated
            | What::ServiceRetired => (None, None),
            What::RequesterAnonymised { repeated: true }
            | What::CustomerAnonymisingBegan { repeated: true } => {
                (None, Some(json!({"repeated": true})))
            }
            What::AgentAdded {
                email,
                role,
                customer_access: access,
                has_local_password,
            } => {
                let mut added = customer_access(access);
                added["email"] = json!(email);
                added["role_id"] = json!(role.id);
                added["role_name"] = json!(role.name);
                added["has_local_password"] = json!(has_local_password);
                (None, Some(added))
            }
            What::AgentEdited { before, after } => {
                let values =
                    |agent: NameAndEmail| json!({"name": agent.name, "email": agent.email});
                changed(values(before), values(after), 1)
            }
            What::AgentRoleChanged { before, after } => both(json!(before), json!(after)),
            What::AgentCustomerAccessChanged { before, after } => {
                both(customer_access(before), customer_access(after))
            }
            What::AgentPasswordChanged | What::AgentPasswordChosenWithLink => password(true, true),
            What::AgentPasswordReset { had_one } => password(had_one, true),
            What::AgentPasswordRemoved => password(true, false),
            What::AgentRecoveryCodeUsed { left } => {
                (None, Some(json!({"recovery_codes_left": left})))
            }
            What::AgentIdentityLinked { before, after } => {
                both(providers(before), providers(after))
            }
            What::AgentIdentityUnlinked { before } => both(providers(before), providers(&[])),
            What::AgentDeactivated => deactivated(false, true),
            What::AgentReactivated => deactivated(true, false),
            What::RoleCreated(held) => (None, Some(permissions(held))),
            What::RoleRenamed { before, after } | What::SlaRenamed { before, after } => {
                both(name(before), name(after))
            }
            What::RolePermissionsChanged { before, after } => {
                both(permissions(before), permissions(after))
            }
            What::RoleMadeDefault { before, after } => {
                (before.map(|role| json!(role)), Some(json!(after)))
            }
            What::RoleRemoved(held) => (Some(permissions(held)), None),
            What::NewAgentsCustomerAccessChanged { before, after } => both(
                json!({"customer_access": before}),
                json!({"customer_access": after}),
            ),
            What::AddonRegistered {
                url,
                events,
                scopes,
                token_ends_at,
            } => {
                let registered = json!({
                    "url": without_secrets(url),
                    "events": events,
                    "scopes": scopes,
                    "enabled": true,
                    "token": ISSUED,
                    "event_secret": ISSUED,
                });
                (None, Some(with_end(registered, token_ends_at)))
            }
            What::AddonSwitched { on } => both(json!({"enabled": !on}), json!({"enabled": on})),
            What::AddonUrlChanged { before, after } => both(url(before), url(after)),
            What::AddonSecretsIssued { token_ends_at } => {
                let issued = json!({"token": ISSUED, "event_secret": ISSUED});
                (None, Some(with_end(issued, token_ends_at)))
            }
            What::AddonTokenEnded { ended_at } => {
                (None, Some(with_end(json!({}), Some(ended_at))))
            }
            What::LocalSignInSwitched { on }
            | What::PortalEmailLinkSwitched { on }
            | What::FiguresPerAgentTurned { on }
            | What::TicketWorkRecordingTurned { on } => both(json!({"on": !on}), json!({"on": on})),
            What::LocalSignInSessionsEnded(ended) | What::PortalEmailLinkSessionsEnded(ended) => {
                (None, Some(json!({"sessions_ended": ended})))
            }
            What::RetentionChanged { of, before, after } => {
                let months = |months: i32| match of {
                    EntriesKept::Security => json!({"retention_months": months}),
                    EntriesKept::Others => json!({"other_entries_retention_months": months}),
                };
                both(months(before), months(after))
            }
            What::Exported(exported) => (None, Some(exported.value())),
            What::SyslogServerSetUp(server) => (None, Some(server.recorded())),
            What::SyslogServerChanged {
                before,
                after,
                unconfirmed,
                left_out,
            } => {
                let (old, mut new) = only_changed(before.recorded(), after.recorded(), 1);
                if !left_out.is_empty() {
                    new["waiting_left_out"] = json!(left_out);
                }
                both(told(old, unconfirmed), new)
            }
            What::SyslogServerRemoved {
                before,
                unconfirmed,
            } => (Some(told(before.recorded(), unconfirmed)), None),
            What::SlaCreated {
                is_default,
                content,
            } => {
                let mut made = json!(content);
                made["is_default"] = json!(is_default);
                (None, Some(made))
            }
            // Down to the one time of a priority that changed.
            What::SlaEdited { before, after } => changed(json!(before), json!(after), 3),
            What::SlaMadeDefault { before, after } => {
                (before.map(|sla| json!(sla)), Some(json!(after)))
            }
            What::SlaRetired => retired(false, true),
            What::TopicRetired { with_it, in_all } => {
                let (before, mut after) = (json!({"retired": false}), json!({"retired": true}));
                if !with_it.is_empty() {
                    let topic = |topic: &NamedTopic| json!({"topic_id": topic.id, "topic_path": topic.path});
                    after["retired_with_it"] = with_it.iter().map(topic).collect();
                    after["retired_with_it_count"] = json!(in_all);
                }
                both(before, after)
            }
            What::TopicBroughtBack => retired(true, false),
            What::SlaSettingsChanged { before, after } => changed(json!(before), json!(after), 1),
            What::InboxTimeLimitChanged { before, after } => {
                both(json!({"limit": before}), json!({"limit": after}))
            }
            What::NewTicketLimitChanged { before, after } => both(
                json!({"new_tickets_an_hour": before}),
                json!({"new_tickets_an_hour": after}),
            ),
            What::TopicCreated {
                names,
                parent,
                seen_by_requesters,
            } => {
                let mut added = under(parent);
                added["names"] = json!(names);
                added["seen_by_requesters"] = json!(seen_by_requesters);
                (None, Some(added))
            }
            What::TopicRenamed { before, after } => {
                changed(json!({"names": before}), json!({"names": after}), 2)
            }
            What::TopicMoved { before, after } => both(under(before), under(after)),
            What::TopicVisibilityChanged {
                seen_by_requesters: seen,
            } => both(
                json!({"seen_by_requesters": !seen}),
                json!({"seen_by_requesters": seen}),
            ),
            What::AssetKindCreated(kind) => {
                let mut added = asset_kind(kind);
                if let Some(added) = added.as_object_mut() {
                    // It is what the entry concerns.
                    added.remove("name");
                }
                (None, Some(added))
            }
            What::AssetKindEdited { before, after } => {
                changed(asset_kind(before), asset_kind(after), 1)
            }
            What::AddonDisplayNameChanged { before, after } => both(
                json!({"display_name": before}),
                json!({"display_name": after}),
            ),
            What::LiveDetailsOrderChanged { before, after } => {
                both(json!({"addons": before}), json!({"addons": after}))
            }
            What::CoreStarted(core) | What::CoreStopped(core) => (None, Some(json!(core))),
            What::CoreStoppedUnexpectedly { core, last_seen_at } => {
                let mut ended = json!(core);
                ended["last_seen_at"] = instant(last_seen_at);
                (None, Some(ended))
            }
            What::CoreUpgraded {
                before,
                after,
                migrations,
            } => {
                let mut now = json!({"version": after});
                if let (Some(first), Some(last)) = (migrations.first(), migrations.last()) {
                    now["migrations"] =
                        json!({"first": first, "last": last, "count": migrations.len()});
                }
                both(json!({"version": before}), now)
            }
            What::FaultBegan { since, reason, .. } => (
                None,
                Some(json!({"failing_since": instant(since), "reason": reason})),
            ),
            What::FaultEnded {
                since, until, by, ..
            } => (
                None,
                Some(json!({
                    "failing_since": instant(since),
                    // A clock put back meanwhile does not make it negative.
                    "lasted_seconds": (until - since).whole_seconds().max(0),
                    "ended_by": by,
                })),
            ),
            What::AddonEventsUndelivered { events, in_all } => {
                (None, Some(json!({"events": events, "in_all": in_all})))
            }
            What::EntriesRemoved(removed) => (None, Some(json!({"removed": removed}))),
            What::PersonalDataRetentionChanged { before, after } => {
                let values = |kept: PersonalDataRetention| {
                    let confirmed = !kept.waits_to_be_confirmed;
                    json!({"on": kept.on, "retention_months": kept.months, "confirmed": confirmed})
                };
                changed(values(before), values(after), 1)
            }
            What::DiscardedMessagesRetentionChanged { before, after } => {
                let values = |kept: DiscardedMessagesRetention| {
                    json!({
                        "discarded_on": kept.on,
                        "discarded_retention_days": kept.days,
                        "discarded_confirmed": !kept.waits_to_be_confirmed,
                    })
                };
                changed(values(before), values(after), 1)
            }
            What::UpgradeStepConfirmed {
                before,
                after,
                originals,
            } => {
                let mut after = json!(after);
                after["originals"] = json!(originals);
                (Some(json!(before)), Some(after))
            }
            What::AnonymisedByTime(done) => (None, Some(json!(done))),
            What::SettingMissing(name) | What::SettingGiven(name) => {
                (None, Some(json!({"setting": name})))
            }
            What::InstallationKeyReplaced | What::InstallationKeyMismatch { .. } => {
                (None, Some(json!({"setting": installation_key::SETTING})))
            }
            What::PassageRemoved { from, also_on } => {
                let mut removed = match from {
                    WrittenOn::Message(id) => json!({"message_id": id}),
                    WrittenOn::Note(id) => json!({"note_id": id}),
                };
                if !also_on.is_empty() {
                    removed["also_on_tickets"] = json!(also_on);
                }
                (None, Some(removed))
            }
            What::CustomerCreated(names)
            | What::CustomerEdited(names)
            | What::RequesterEdited(names)
            | What::SiteEdited(names)
            | What::AssetEdited(names)
            | What::ServiceEdited(names) => (None, Some(fields::value(names))),
            What::RequesterCreated {
                customer: of,
                made_for,
                address_from,
            } => {
                let mut created = customer(of);
                if let Some(made_for) = made_for {
                    created["made_for"] = json!(made_for);
                }
                if let Some(departed) = address_from {
                    created["address_from_requester_id"] = json!(departed);
                }
                (None, Some(created))
            }
            What::RequesterAddressAdded {
                from: Some(departed),
            } => (None, Some(json!({"address_from_requester_id": departed}))),
            What::RequesterMerged(merged) => {
                (None, Some(json!({"merged_requester_id": merged})))
            }
            What::RequesterMoved { before, after }
            | What::TicketCustomerChanged { before, after } => {
                both(customer(before), customer(after))
            }
            What::SiteCreated { customer: of } | What::AssetCreated { customer: of } => {
                (None, Some(customer(of)))
            }
            What::AssetLinkedInto { into, addon } => {
                (None, Some(json!({"into_asset_id": into, "addon": addon})))
            }
            What::AssetAddonLinked { addon } | What::AssetLinkProposalDiscarded { addon } => {
                (None, Some(json!({"addon": addon})))
            }
            What::ServiceCustomerAdded(user) | What::ServiceCustomerRemoved(user) => {
                (None, Some(customer(user)))
            }
            What::ServiceAssetAdded(id) | What::ServiceAssetRemoved(id) => (None, Some(asset(id))),
            What::ImportApplied(imported) => (None, Some(json!(imported))),
            What::AddonAssetsChanged {
                assets,
                from,
                until,
            } => (
                None,
                Some(json!({
                    "assets": assets,
                    "from": instant(from),
                    "until": instant(until),
                })),
            ),
            What::TicketOpened {
                origin,
                customer: of,
                priority,
                topic: given,
            } => {
                let mut opened = match given {
                    Some(given) => topic(Some(given)),
                    None => json!({}),
                };
                opened["origin"] = json!(origin);
                opened["customer_id"] = json!(of);
                opened["priority"] = json!(priority);
                (None, Some(opened))
            }
            What::TicketStateChanged {
                before,
                after,
                waiting,
            } => {
                let mut now = waiting.map_or_else(|| json!({}), waited_for);
                now["state"] = json!(after);
                both(json!({"state": before}), now)
            }
            What::TicketWaitingReasonChanged { before, after } => {
                both(waited_for(before), waited_for(after))
            }
            What::TicketPriorityChanged { before, after } => {
                both(json!({"priority": before}), json!({"priority": after}))
            }
            What::TicketTopicChanged { before, after } => both(topic(before), topic(after)),
            What::TicketAssigneeChanged {
                before,
                after,
                because,
            } => {
                let mut now = assignee(after);
                if let Some(because) = because {
                    now["because"] = json!(because);
                }
                both(assignee(before), now)
            }
            What::TicketReplySent | What::TicketNoteAdded => (None, None),
        }
    }

    fn refused_for(&self) -> Option<&[RefusedFor]> {
        match self {
            What::SignInRefused { limits, .. } => Some(limits),
            _ => None,
        }
    }

    fn known_browser(&self) -> Option<bool> {
        match self {
            What::SignInRefused { known_browser, .. } => Some(*known_browser),
            _ => None,
        }
    }
}

/// What an entry concerns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Concerned {
    /// An agent, deactivated or not.
    Agent {
        id: Uuid,
        name: String,
    },
    /// An account no agent has. What was typed or claimed for it is not kept: it may be a password.
    Unknown,
    /// A role, by the name it had before the change; when it is renamed and given other permissions at
    /// once, the entry of the permissions has the new name.
    Role(NamedRole),
    /// The agents to come, for what they get when nobody says otherwise.
    NewAgents,
    /// An add-on, by the name it is registered with.
    Addon {
        id: Uuid,
        name: String,
    },
    /// Whether agents can sign in with a local password.
    LocalSignIn,
    /// Whether requesters can sign in to the portal with a link sent by e-mail.
    PortalEmailLink,
    /// The statistics that single out an agent.
    FiguresPerAgent,
    /// Whether the work on tickets is in the activity record.
    TicketWorkRecording,
    /// The activity record itself.
    SecurityRecord,
    /// The statistics.
    Statistics,
    /// The syslog server the entries are sent to.
    SyslogServer,
    /// An SLA, by the name it had before the change.
    Sla(NamedSla),
    /// What the installation says for every SLA.
    SlaSettings,
    /// The time within which a message waiting in the inbox should be sorted.
    InboxTimeLimit,
    /// How many new tickets one address opens by e-mail within an hour.
    NewTicketLimit,
    /// A topic, by its place in the list before the change.
    Topic(NamedTopic),
    /// An asset kind, by the name it had before the change.
    AssetKind {
        id: Uuid,
        name: String,
    },
    /// Which add-on's live details agents read when several give the same.
    LiveDetailsOrder,
    /// The core itself.
    Core,
    /// The database the core keeps everything in.
    Database,
    /// Reading the help desk's mailbox.
    MailReading,
    /// Sending the help desk's e-mail.
    MailSending,
    /// A setting of the installation, which the values name.
    Setting,
    /// A ticket, by its number. Never by its title, which a requester may have written.
    Ticket {
        id: Uuid,
        number: String,
    },
    /// A customer, by its identifier alone as the four below: its name is looked up as the entry is read.
    Customer(Uuid),
    Requester(Uuid),
    Site(Uuid),
    Asset(Uuid),
    Service(Uuid),
    /// What is kept of people.
    PersonalData,
    /// The importing of CSV files.
    Import,
}

impl Concerned {
    /// The agent `id`, by the name they have now.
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

    /// What it is, with its identifier and its name when it has them.
    fn stored(&self) -> (Concerns, Option<Uuid>, Option<&str>) {
        let by_id = |concerns, id: &Uuid| (concerns, Some(*id), None);
        let only_one = |concerns| (concerns, None, None);
        match self {
            Concerned::Agent { id, name } => (Concerns::Agent, Some(*id), Some(name)),
            Concerned::Unknown => only_one(Concerns::UnknownAccount),
            Concerned::Role(role) => (Concerns::Role, Some(role.id), Some(&role.name)),
            Concerned::NewAgents => only_one(Concerns::NewAgents),
            Concerned::Addon { id, name } => (Concerns::Addon, Some(*id), Some(name)),
            Concerned::LocalSignIn => only_one(Concerns::LocalSignIn),
            Concerned::PortalEmailLink => only_one(Concerns::PortalEmailLink),
            Concerned::FiguresPerAgent => only_one(Concerns::FiguresPerAgent),
            Concerned::TicketWorkRecording => only_one(Concerns::TicketWorkRecording),
            Concerned::SecurityRecord => only_one(Concerns::SecurityRecord),
            Concerned::Statistics => only_one(Concerns::Statistics),
            Concerned::SyslogServer => only_one(Concerns::SyslogServer),
            Concerned::Sla(sla) => (Concerns::Sla, Some(sla.id), Some(&sla.name)),
            Concerned::SlaSettings => only_one(Concerns::SlaSettings),
            Concerned::InboxTimeLimit => only_one(Concerns::InboxTimeLimit),
            Concerned::NewTicketLimit => only_one(Concerns::NewTicketLimit),
            Concerned::Topic(topic) => (Concerns::Topic, Some(topic.id), Some(&topic.path)),
            Concerned::AssetKind { id, name } => (Concerns::AssetKind, Some(*id), Some(name)),
            Concerned::LiveDetailsOrder => only_one(Concerns::LiveDetailsOrder),
            Concerned::Core => only_one(Concerns::Core),
            Concerned::Database => only_one(Concerns::Database),
            Concerned::MailReading => only_one(Concerns::MailReading),
            Concerned::MailSending => only_one(Concerns::MailSending),
            Concerned::Setting => only_one(Concerns::Setting),
            Concerned::Ticket { id, number } => (Concerns::Ticket, Some(*id), Some(number)),
            Concerned::Customer(id) => by_id(Concerns::Customer, id),
            Concerned::Requester(id) => by_id(Concerns::Requester, id),
            Concerned::Site(id) => by_id(Concerns::Site, id),
            Concerned::Asset(id) => by_id(Concerns::Asset, id),
            Concerned::Service(id) => by_id(Concerns::Service, id),
            Concerned::PersonalData => only_one(Concerns::PersonalData),
            Concerned::Import => only_one(Concerns::Import),
        }
    }
}

/// Who an entry says did it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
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
    /// An add-on, with its token: the one in `by_name`, or without a name the one that the entry concerns.
    Addon,
    /// A message received by e-mail or written in the portal, which opened a ticket or reopened it. The entry
    /// does not say from whom it was.
    Message,
}

/// What an entry concerns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum Concerns {
    Agent,
    /// An account that no agent has.
    UnknownAccount,
    Role,
    /// The agents to come: what they get when nobody says otherwise.
    NewAgents,
    Addon,
    /// Whether agents can sign in with a local password.
    LocalSignIn,
    /// Whether requesters can sign in to the portal with a link sent by e-mail.
    PortalEmailLink,
    /// The statistics that single out an agent.
    FiguresPerAgent,
    /// Whether the work on tickets is in the activity record.
    TicketWorkRecording,
    /// The activity record itself.
    SecurityRecord,
    /// The statistics.
    Statistics,
    /// The syslog server the entries are sent to.
    SyslogServer,
    Sla,
    /// What the installation says for every SLA: its country, its time zone and the two standard values.
    SlaSettings,
    /// The time within which a message waiting in the inbox should be sorted.
    InboxTimeLimit,
    /// How many new tickets one address opens by e-mail within an hour.
    NewTicketLimit,
    Topic,
    AssetKind,
    /// The order of add-ons for live details.
    LiveDetailsOrder,
    /// The core itself: its starts, its stops and its version.
    Core,
    /// The database.
    Database,
    /// Reading the help desk's mailbox.
    MailReading,
    /// Sending the help desk's e-mail.
    MailSending,
    /// A setting of the installation, in the server's configuration.
    Setting,
    Ticket,
    Customer,
    Requester,
    Site,
    Asset,
    Service,
    /// What is kept of people.
    PersonalData,
    /// The importing of CSV files.
    Import,
}

/// An entry of the activity record.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct SecurityRecordEntry {
    pub id: Uuid,
    pub category: Category,
    pub kind: Kind,
    /// How severe an entry of this kind is: it is the one the syslog server gets.
    #[sqlx(rename = "kind", try_from = "Kind")]
    pub severity: SyslogSeverity,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub by_whom: ByWhom,
    /// The agent who did it; null when it was no agent.
    pub by_agent_id: Option<Uuid>,
    /// The agent's name then, or that of the add-on that worked on a ticket, the one it is registered with.
    pub by_name: Option<String>,
    /// The address the request came from, which failed sign-ins are counted under; null for what no
    /// request asked for and for the work on tickets.
    pub address: Option<String>,
    pub concerns: Concerns,
    /// The agent, the role, the add-on, the SLA, the topic, the asset kind, the ticket, the customer, the
    /// requester, the site, the asset or the service it concerns; null for all else, which there is one of,
    /// and for an account that no agent has.
    pub concerns_id: Option<Uuid>,
    /// The name, then, of what it concerns: the one before the change, when it is renamed. A topic has
    /// its place in the list, in English, such as `Account › Unlock`, and a ticket its number.
    /// A name, an address or the URL of an identity provider or an add-on of more than 255 characters is
    /// cut in the entry, `…` in the place of the rest. An account that no agent has is only said to be
    /// unknown, without what was typed for it. Null for what `concerns_id` is null for, and for a customer,
    /// a requester, a site, an asset or a service: the entry does not hold their names, and `mentioned` has
    /// the one of now.
    pub concerns_name: Option<String>,
    /// How the sign-in was made or tried; null for what is no sign-in.
    pub sign_in_method: Option<SignInMethod>,
    /// Which limits on failed sign-ins began to refuse attempts, the account's, the address's or
    /// both; null but for `agent.sign_in_refused`.
    pub refused_for: Option<Vec<RefusedFor>>,
    /// Whether the attempt came from a browser known to the account's agent, whose failures are counted apart;
    /// null but for `agent.sign_in_refused`, and for those from before the record said it.
    pub known_browser: Option<bool>,
    /// The values before a change, by name, such as `role_name` or `permissions`: what the kind says
    /// changed, or all there was of what was removed. Null for the entries of sign-ins and sign-outs,
    /// and when nothing was there before. A customer is there by its identifier only, a new secret as
    /// `issued`, and a URL without its user name, password, query and fragment: null when it cannot be
    /// read, or has an `@` after its host, as when a part of a password is there.
    #[schema(value_type = Option<HashMap<String, Value>>)]
    pub before: Option<Value>,
    /// The values after a change, by the same names; null for the entries of sign-ins and sign-outs,
    /// and when nothing is there any more. Those of an export are what it was asked for with and, of
    /// the statistics, the customer access of the agent who made it.
    #[schema(value_type = Option<HashMap<String, Value>>)]
    pub after: Option<Value>,
    /// The customers in `before` and `after`, by the name they have now: the entry does not hold it.
    /// One that is no longer there is left out.
    #[sqlx(skip)]
    pub customers: Vec<CustomerRef>,
    /// The customer, the requester, the site, the asset or the service the entry concerns, and the
    /// requesters and assets in `before` and `after`, as they are now: the entry has their identifiers alone.
    #[sqlx(skip)]
    pub mentioned: Vec<Mentioned>,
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
            category = text(entry.category),
            kind = text(entry.kind),
            severity = text(entry.severity),
            by_whom = text(entry.by_whom),
            by_agent_id = entry.by_agent_id.map(tracing::field::display),
            by_name = entry.by_name,
            address = entry.address,
            concerns = text(entry.concerns),
            concerns_id = entry.concerns_id.map(tracing::field::display),
            concerns_name = entry.concerns_name,
            sign_in_method = entry.sign_in_method.map(text),
            refused_for = entry.refused_for.map(text),
            known_browser = entry.known_browser,
            // Without `customers` and `mentioned`, whose names no line of the log has.
            before = entry.before.map(|values| values.to_string()),
            after = entry.after.map(|values| values.to_string()),
            "security record"
        );
    }
}

/// Says in the core's own log the entries of a transaction, now committed.
pub fn log(entries: impl IntoIterator<Item = Written>) {
    entries.into_iter().for_each(Written::log);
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

impl Recording<'_> {
    /// What the core does by itself.
    pub fn core(clock: &Clock) -> Recording<'_> {
        static CORE: LazyLock<Actor> = LazyLock::new(Actor::core);
        Recording { by: &CORE, clock }
    }
}

impl Recording<'static> {
    /// What an `hd` command does, by the system's clock.
    pub fn command_line() -> Recording<'static> {
        static COMMAND_LINE: LazyLock<(Actor, Clock)> =
            LazyLock::new(|| (Actor::command_line(), Clock::system()));
        let (by, clock) = &*COMMAND_LINE;
        Recording { by, clock }
    }
}

/// How many characters of a name, an address or a URL an entry holds, whatever their own length:
/// entries stay for long, and nobody shortens them later.
const LONGEST: usize = 255;

/// `text` as an entry holds it: whole, or its first [`LONGEST`] characters and `…`.
fn cut(text: &str) -> String {
    cut_to(text, LONGEST)
}

fn cut_to(text: &str, longest: usize) -> String {
    match text.char_indices().nth(longest) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// The values of an entry with each text in them [`cut`].
fn cut_all(values: Value) -> Value {
    match values {
        Value::String(text) => Value::String(cut(&text)),
        Value::Array(values) => values.into_iter().map(cut_all).collect(),
        Value::Object(values) => values
            .into_iter()
            .map(|(name, value)| (name, cut_all(value)))
            .collect(),
        other => other,
    }
}

/// Which entry it is, and its time.
#[derive(Debug, Clone, Copy)]
struct Stamp {
    id: Uuid,
    at: OffsetDateTime,
}

impl Stamp {
    /// That of an entry made now.
    fn now(clock: &Clock) -> Stamp {
        Stamp {
            id: Uuid::new_v4(),
            at: clock.now(),
        }
    }
}

/// Writes the entry of `what`, done to `concerned`, and keeps it to be sent when there is a syslog
/// server that takes its category and its severity. `db` is the transaction of what it tells of, if that
/// changes anything.
pub async fn write(
    db: impl sqlx::PgExecutor<'_>,
    recording: Recording<'_>,
    what: What<'_>,
    concerned: &Concerned,
) -> sqlx::Result<Written> {
    let stamp = Stamp::now(recording.clock);
    write_as(stamp, db, recording, what, concerned).await
}

/// The same as [`write`], for what happened at `at` and could not be written then.
pub(crate) async fn write_late(
    at: OffsetDateTime,
    db: impl sqlx::PgExecutor<'_>,
    recording: Recording<'_>,
    what: What<'_>,
    concerned: &Concerned,
) -> sqlx::Result<Written> {
    let id = Uuid::new_v4();
    write_as(Stamp { id, at }, db, recording, what, concerned).await
}

/// Ends a change: writes the entry of `what` it did to `concerned`, commits `tx` and says the entry in the
/// core's own log. For a change with one entry; one with more writes and logs them itself.
pub async fn record_and_commit(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    recording: Recording<'_>,
    what: What<'_>,
    concerned: &Concerned,
) -> Result<()> {
    let entry = write(&mut *tx, recording, what, concerned).await?;
    tx.commit().await?;
    entry.log();
    Ok(())
}

/// The SQL expression for the name `name` cut as [`cut`] does, at the parameter `$longest`. Expands to a
/// literal, to put into `concat!`.
macro_rules! cut_name {
    ($longest:literal) => {
        concat!(
            "CASE WHEN length(name) > ",
            $longest,
            " THEN left(name, ",
            $longest,
            ") || '…' ELSE name END"
        )
    };
}
use cut_name;

/// The SQL statement that keeps the entries just written, whose `id` and `at` are in `$entries`, to be sent
/// when there is a syslog server that takes their severity and their category. Expands to a literal, to put
/// into `concat!`.
macro_rules! keep_to_send {
    ($entries:literal, $severity:literal, $category:literal) => {
        concat!(
            "INSERT INTO security_record_to_send (at, entry_id, setup_id)
             SELECT written.at, written.id, server.setup_id
             FROM ",
            $entries,
            " written, syslog_server server
             WHERE server.lowest_severity >= ",
            $severity,
            " AND ",
            $category,
            " = ANY(server.categories)"
        )
    };
}
use keep_to_send;

/// The same as [`write`], for an entry whose identifier and time are given already: they were told outside.
async fn write_as(
    stamp: Stamp,
    db: impl sqlx::PgExecutor<'_>,
    Recording { by, .. }: Recording<'_>,
    what: What<'_>,
    concerned: &Concerned,
) -> sqlx::Result<Written> {
    let by_whom = match by.who() {
        Who::Agent(_) => ByWhom::Agent,
        Who::CommandLine => ByWhom::CommandLine,
        Who::Core => ByWhom::Core,
        Who::Nobody => ByWhom::Nobody,
        Who::Addon => ByWhom::Addon,
    };
    let (concerns, concerns_id, concerns_name) = concerned.stored();
    let (before, after) = what.values();
    sqlx::query_as(concat!(
        "WITH entry AS (
         INSERT INTO security_record
             (id, kind, at, by_whom, by_agent_id, by_name, address, concerns, concerns_id,
              concerns_name, sign_in_method, refused_for, before, after, category,
              known_browser)
         VALUES ($1, $2, $3, $4, $5,
                 (SELECT ",
        cut_name!("$14"),
        " FROM agents WHERE id = $5),
                 $6, $7, $8, $9, $10, $11, $12, $13, $16, $17)
         RETURNING ",
        entry_columns!(),
        "), to_send AS (",
        keep_to_send!("entry", "$15", "$16"),
        ")
         SELECT ",
        entry_columns!(),
        " FROM entry"
    ))
    .bind(stamp.id)
    .bind(what.kind())
    .bind(stamp.at)
    .bind(by_whom)
    .bind(by.agent_id())
    .bind(by.address().map(|address| address.to_string()))
    .bind(concerns)
    .bind(concerns_id)
    .bind(concerns_name.map(cut))
    .bind(what.sign_in_method())
    .bind(what.refused_for())
    .bind(before.map(cut_all))
    .bind(after.map(cut_all))
    .bind(LONGEST as i32)
    .bind(what.kind().severity())
    .bind(what.kind().category())
    .bind(what.known_browser())
    .fetch_one(db)
    .await
    .map(Written)
}

/// How many entries a page has.
pub const PAGE: usize = 50;

/// A page of the activity record, the most recent first.
#[derive(Serialize, ToSchema)]
pub struct SecurityRecordPage {
    /// At most 50.
    pub entries: Vec<SecurityRecordEntry>,
    /// What to read the next 50 with, as `before`; null when there are no older ones.
    pub next: Option<String>,
}

/// The entries of the record that `filters` leave, the most recent first, [`PAGE`] at a time: those
/// before `before`, the end of the page read last, when given.
pub async fn list(
    db: &PgPool,
    filters: &Filters,
    before: Option<PageEnd>,
) -> Result<SecurityRecordPage> {
    let bound = filters.bound(&mut *db.acquire().await?).await?;
    // One more than a page, to tell whether there are older ones.
    let query = sqlx::query_as(concat!(
        "SELECT ",
        entry_columns!(),
        " FROM security_record
         WHERE ($10::timestamptz IS NULL OR (at, id) < ($10, $11::uuid)) AND ",
        entry_is_filtered!(),
        " ORDER BY at DESC, id DESC
         LIMIT $12"
    ));
    let entries: Vec<SecurityRecordEntry> = filtering!(query, bound)
        .bind(before.map(|b| b.at))
        .bind(before.map(|b| b.id))
        .bind(PAGE as i64 + 1)
        .fetch_all(db)
        .await?;
    let (mut entries, next) = pages::page(entries, PAGE, |last| PageEnd {
        at: last.at,
        id: last.id,
    });
    name_customers(db, &mut entries).await?;
    mentioned::find(db, &mut entries).await?;
    Ok(SecurityRecordPage { entries, next })
}

/// Gives each entry the customers its values hold, as they are called now.
async fn name_customers(db: &PgPool, entries: &mut [SecurityRecordEntry]) -> Result<()> {
    let held: Vec<HashSet<Uuid>> = entries
        .iter()
        .map(|entry| {
            let (before, after) = (customers_in(&entry.before), customers_in(&entry.after));
            before.into_iter().chain(after).collect()
        })
        .collect();
    let all: Vec<Uuid> = held.iter().flatten().copied().collect();
    if all.is_empty() {
        return Ok(());
    }
    let customers: Vec<CustomerRef> = sqlx::query_as(
        "SELECT id, name, is_help_desk FROM customers WHERE id = ANY($1) ORDER BY lower(name), id",
    )
    .bind(&all)
    .fetch_all(db)
    .await?;
    for (entry, held) in entries.iter_mut().zip(held) {
        entry.customers = customers
            .iter()
            .filter(|customer| held.contains(&customer.id))
            .cloned()
            .collect();
    }
    Ok(())
}
