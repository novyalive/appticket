//! Errors of the domain operations, independent of how they are reached (HTTP, command line).

use std::fmt;

use crate::passwords::PasswordRefused;
use crate::security_record::retention::RetentionNotConfirmed;
use crate::slas::SlaRefused;
use crate::solution::SolutionRefused;
use crate::two_step_sign_in::TwoStepRefused;
use crate::waiting::WaitingRefused;

#[derive(Debug)]
pub enum Error {
    /// The named thing does not exist.
    NotFound(&'static str),
    /// The operation would break a rule of docs/domain-rules.md; the text says which. Like that of
    /// `Forbidden`, it never starts with a name or other data, as the API capitalises every
    /// error it answers ("the asset mac-03 is offline", never "mac-03 is offline"; see
    /// `http::sentence`).
    Rule(String),
    /// The agent's role does not allow it, or it needs access to all customers, which the agent
    /// does not have; the text says what, starting with a word as `Rule`'s does.
    Forbidden(String),
    /// The agent is limited to some customers and gives one of their requesters an address nobody
    /// has, outside the mail domains registered on that customer (ADR 0012): the same whatever the
    /// address is, so that it tells nothing of other customers' domains.
    AddressOutsideDomains,
    /// The ticket is not put in Waiting as asked: a rule as `Rule`, with a code in the API.
    Waiting(WaitingRefused),
    /// The ticket is not resolved or closed as asked: a rule as `Rule`, with a code in the API.
    Solution(SolutionRefused),
    /// The SLA, the installation's settings that go with the SLAs or a customer's own values do not
    /// change as asked: a rule as `Rule`, with a code in the API.
    Sla(SlaRefused),
    /// The password set for an agent is not one the rule takes: a rule as `Rule`, with a code in the API.
    Password(PasswordRefused),
    /// An agent changes their own e-mail address without giving their current password: a rule as `Rule`, with a
    /// code in the API.
    CurrentPasswordNeeded,
    /// Two-step sign-in is not set up, or a code of it not taken: a rule as `Rule`, with a code in the API.
    TwoStep(TwoStepRefused),
    /// A shorter retention time of the activity record, sent without saying that it removes as many
    /// entries as it does: a rule as `Rule`, with a code in the API.
    RetentionNotConfirmed(RetentionNotConfirmed),
    /// Anonymising by itself was not turned on, or sooner than before: what was confirmed is not what it concerns,
    /// as the text says.
    AnonymisingNotConfirmed(String),
    /// Whether and when something is anonymised by itself does not change until the guided step after an upgrade
    /// is done: a rule as `Rule`, with a code in the API.
    UpgradeStepDue,
    /// The guided step after an upgrade is not to be done, or was done meanwhile: a rule as `Rule`, with a code in
    /// the API.
    UpgradeStepDone,
    /// A syslog server without encryption, sent without saying that whoever asks knows what that means: a
    /// rule as `Rule`, with a code in the API.
    UnencryptedNotAcknowledged,
    /// A text begun before a passage was removed from the ticket: a rule as `Rule`, with a code in the API.
    PassageRemoved,
    /// A passage that the text does not have there any more: a rule as `Rule`, with a code in the API.
    PassageChanged,
    /// The messages of a sender to discard as of a number that is not of the database as it is now: a rule as
    /// `Rule`, with a code in the API.
    CountAgain,
    /// Anonymising someone, or a customer, concerns something else than what was confirmed: what it is now, in
    /// short. A rule as `Rule`, with a code in the API.
    AnonymisingChanged(String),
    /// The session the agent asked from has ended since: they are no longer signed in.
    SessionEnded,
    Internal(anyhow::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn rule<T>(why: impl Into<String>) -> Result<T> {
    Err(Error::Rule(why.into()))
}

/// Whether the database stopped a write because it crossed another change made at the same time:
/// a deadlock (40P01) or, under a stricter isolation, a serialization failure (40001), which the
/// database ends by stopping one of them. Such a write is refused as a rule, to be tried again on
/// the data as it is now, rather than answered as an internal error; the caller logs what the
/// database said, should a bug of the core hide behind it.
pub fn crossed_another_change(e: &dyn sqlx::error::DatabaseError) -> bool {
    matches!(e.code().as_deref(), Some("40P01" | "40001"))
}

/// Whether the database says so of itself, as that it has no room or is stopping (classes 53, 57 and 58),
/// and not of what it was given.
pub fn of_the_database_itself(e: &dyn sqlx::error::DatabaseError) -> bool {
    let code = e.code().unwrap_or_default();
    ["53", "57", "58"]
        .iter()
        .any(|class| code.starts_with(class))
}

impl Error {
    /// The error for a caller that works with `anyhow`: an internal error as it came, so that the
    /// database error inside it can still be told apart.
    pub fn into_anyhow(self) -> anyhow::Error {
        match self {
            Error::Internal(error) => error,
            other => anyhow::anyhow!("{other}"),
        }
    }
}

impl<E: Into<anyhow::Error>> From<E> for Error {
    fn from(error: E) -> Self {
        Error::Internal(error.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound(what) => write!(f, "{what} not found"),
            Error::Rule(why) | Error::Forbidden(why) => f.write_str(why),
            Error::AddressOutsideDomains => f.write_str(
                "only an agent with access to all customers can register an address outside the \
                 customer's mail domains",
            ),
            Error::Waiting(why) => write!(f, "{why}"),
            Error::Solution(why) => write!(f, "{why}"),
            Error::Sla(why) => write!(f, "{why}"),
            Error::Password(why) => write!(f, "{why}"),
            Error::CurrentPasswordNeeded => f.write_str(
                "changing your own e-mail address takes your current password, as a link to choose another one \
                 goes there: send it in current_password",
            ),
            Error::TwoStep(why) => write!(f, "{why}"),
            Error::RetentionNotConfirmed(why) => write!(f, "{why}"),
            Error::AnonymisingNotConfirmed(why) => f.write_str(why),
            Error::UpgradeStepDue => f.write_str(
                "nothing was changed: this installation was upgraded, and whether and when personal data is \
                 anonymised by itself is chosen in the guided step first, in Administration, Personal data",
            ),
            Error::UpgradeStepDone => f.write_str(
                "nothing was changed: the guided step is not to be done, or somebody else has just done it; read how \
                 anonymising by itself is set now",
            ),
            Error::UnencryptedNotAcknowledged => f.write_str(
                "without encryption, whoever can read the network on the way reads the entries, and \
                 nothing says that the server is the right one: to have them sent all the same, say so \
                 with unencrypted_acknowledged",
            ),
            Error::PassageRemoved => f.write_str(
                "a passage was removed from the ticket after this text was begun, and the text may have \
                 it still: read the ticket and the draft again first",
            ),
            Error::PassageChanged => f.write_str(
                "the text or the conversation changed meanwhile, as when another passage is removed: \
                 nothing was removed; reload and select the passage again",
            ),
            Error::CountAgain => f.write_str(
                "nothing was discarded: the number shown is not of the database as it is now, as after a \
                 backup is restored; count the messages again",
            ),
            Error::AnonymisingChanged(now) => write!(
                f,
                "nothing was changed: what it concerns is no longer what was confirmed, but {now}; read it \
                 again, and confirm that"
            ),
            Error::SessionEnded => f.write_str("the session has ended"),
            Error::Internal(error) => write!(f, "{error:#}"),
        }
    }
}
