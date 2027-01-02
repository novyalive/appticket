//! Limits on failed sign-ins (docs/domain-rules.md, "Signing in"): repeated failures for an
//! account or from an address are slowed, then refused for a while. Those in a browser the agent has
//! signed in with are counted for the account apart from the others ([`crate::known_browsers`]).
//! Requests for links to sign in to the portal, and those of agents for links to choose a new password, are
//! limited the same way, with the same settings, but each counted apart; and the portal's links sent to
//! addresses of a registered domain that lead to no requester yet are limited per domain
//! (docs/domain-rules.md, "Portal").
//!
//! The security record gets its entries of failed and refused password sign-ins here, where both
//! are told apart; requests for links leave none.

use std::future::Future;
use std::net::IpAddr;
use std::time::Duration;

use sqlx::{PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::advisory_locks;
use crate::clock::Clock;
use crate::known_browsers::{self, Marks};
use crate::security_record::{self, Concerned, Recording, RefusedFor, SignInMethod, What};

/// The limits, with the clock they are measured by.
#[derive(Clone)]
pub struct SignInLimits {
    /// Failures within the window after which attempts are slowed.
    failures: u32,
    window: time::Duration,
    /// Links to sign in to the portal sent within the window to addresses of one registered domain
    /// that lead to no requester yet, after which no more are sent.
    links_per_domain: u32,
    clock: Clock,
}

/// Links sent within the window to addresses of one registered domain that lead to no requester
/// yet, by default (HD_SIGN_IN_LINKS_PER_DOMAIN). More than the nine requests one address may
/// make, as a customer's people sign in for the first time together on the day the portal opens;
/// few enough that a flood of made-up addresses brings the customer's mailbox at most 30 e-mails
/// every 15 minutes with the default window.
pub const DEFAULT_LINKS_PER_DOMAIN: u32 = 30;

/// What an attempt tries, and whose.
#[derive(Clone)]
pub enum Tried {
    /// The password of the account with this e-mail address, as typed in: it counts for the address, whoever has it.
    Password(String),
    /// The code of two-step sign-in of this agent, whose password was right: it counts for them from now on, whichever
    /// address they have.
    Code(Uuid),
}

/// Whether an attempt may go on.
pub enum CountedAttempt {
    Allowed(Attempt),
    /// Too many failures: it is not counted, nor its password to be checked. Retrying makes sense after
    /// `retry_after`.
    Refused {
        retry_after: Duration,
    },
}

/// An attempt counted as a failure, whose password is to be checked.
pub struct Attempt {
    id: Uuid,
    account: AccountCount,
    /// How long it waits first.
    delay: Duration,
}

/// What checking the password of an attempt came to.
pub enum Checked<T> {
    /// The password is wrong, or the account unknown: a failure.
    Wrong,
    /// The password was right, and the code given after it is wrong: a failure as well.
    WrongCode,
    /// The password is right, but the sign-in has steps left: no failure, and nothing that clears those
    /// there, which the last step does ([`SignInLimits::clear_failures_in_unknown_browsers`]). So it is for the
    /// code that begins a change of two-step sign-in, whose last step clears none.
    StepsLeft(T),
    /// The current password that an agent who is signed in gives for a change is right, and the change is made:
    /// it clears the wrong passwords, and not the wrong codes, of which it says nothing.
    CurrentPassword(T),
    /// All that was asked for is done.
    Completed(T),
}

impl SignInLimits {
    pub fn new(failures: u32, window: Duration, links_per_domain: u32) -> SignInLimits {
        SignInLimits::with_clock(failures, window, links_per_domain, Clock::system())
    }

    fn with_clock(
        failures: u32,
        window: Duration,
        links_per_domain: u32,
        clock: Clock,
    ) -> SignInLimits {
        SignInLimits {
            failures,
            window: time::Duration::try_from(window)
                .expect("the window is at most a day (HD_SIGN_IN_WINDOW_SECONDS, 1 to 86400)"),
            links_per_domain,
            clock,
        }
    }

    /// Counts an attempt at what is `tried` from `address`, to sign in or to change something of one's own, in the
    /// browser that has `marks`, unless it is refused. The first refused has its entry
    /// in the security record, by `recording`. An attempt stays counted as a failure until
    /// [`SignInLimits::conclude`] says otherwise, also when whoever made it goes away.
    pub async fn count(
        &self,
        db: &PgPool,
        recording: Recording<'_>,
        tried: &Tried,
        marks: &Marks,
        address: IpAddr,
    ) -> anyhow::Result<CountedAttempt> {
        let (account, agent) = match tried {
            Tried::Password(account) => (account.clone(), agent_with(db, account).await?),
            Tried::Code(agent) => (address_of(db, *agent).await?, Some(*agent)),
        };
        let account = AccountCount {
            account: AccountKey::new(&account),
            agent,
            of_code: matches!(tried, Tried::Code(_)),
            known_browser: known_browsers::known_to(db, &account, marks, self.clock.now()).await?,
        };
        let address = AddressKey::new(address);
        let reserved = self
            .reserve(db, Counted::Password, Some(recording), &account, &address)
            .await?;
        Ok(match reserved {
            Reserved::Refused { retry_after } => CountedAttempt::Refused { retry_after },
            Reserved::Allowed { attempt, delay } => CountedAttempt::Allowed(Attempt {
                id: attempt,
                account,
                delay,
            }),
        })
    }

    /// Waits as long as the limits say before the password of `attempt` is checked.
    pub async fn wait(&self, attempt: &Attempt) {
        if !attempt.delay.is_zero() {
            self.clock.sleep(attempt.delay).await;
        }
    }

    /// Runs `check`, which checks the password or the code of `attempt`, and counts what became of it, which it
    /// returns: `None` when it is wrong. A failure has its entry in the
    /// security record, by `recording`; when it cannot be written, it is not answered as such, and
    /// nobody is signed in. A request carries this to its end even when nobody waits for the answer.
    pub async fn conclude<T>(
        &self,
        db: &PgPool,
        recording: Recording<'_>,
        attempt: Attempt,
        check: impl Future<Output = anyhow::Result<Checked<T>>>,
    ) -> anyhow::Result<Option<T>> {
        let Attempt {
            id: attempt,
            account,
            ..
        } = attempt;
        let checked = match check.await {
            Ok(checked) => checked,
            Err(error) => {
                // The password could not be checked: that was no guess.
                withdraw(db, attempt).await?;
                return Err(error);
            }
        };
        if let (Checked::WrongCode, Some(agent)) = (&checked, account.agent) {
            count_as_wrong_code(db, &account, agent, attempt).await?;
        }
        let cleared = match checked {
            Checked::CurrentPassword(_) => Cleared::WrongPasswords,
            _ => Cleared::All,
        };
        let failed = match checked {
            Checked::Completed(value) | Checked::CurrentPassword(value) => {
                if let Err(error) = clear(db, &account, Some(attempt), cleared).await {
                    // The agent is signed in or their password changed, which an error would not tell them,
                    // nor give their browser its new mark. The failures stay counted.
                    tracing::warn!(%error, "clearing the failed sign-ins of an account");
                }
                return Ok(Some(value));
            }
            Checked::StepsLeft(value) => {
                withdraw(db, attempt).await?;
                return Ok(Some(value));
            }
            Checked::Wrong => What::SignInFailed(SignInMethod::Password),
            Checked::WrongCode => What::SignInCodeFailed,
        };
        // The same statements whether or not an agent has the account, and none that waits for a change of the
        // agent, so that how long the answer takes tells nothing. The failure stays counted if they fail.
        let mut db = db.acquire().await?;
        let account = concerned(&mut db, recording, &account).await?;
        security_record::write(&mut *db, recording, failed, &account)
            .await?
            .log();
        Ok(None)
    }

    /// Clears the failed sign-ins of `agent` in the browsers not known as theirs, and no others, as the last step of a
    /// sign-in does, whose password was checked before. The password that asks for a step was set by someone else,
    /// which ended the browsers the agent had: none of them is the one that signs in.
    pub async fn clear_failures_in_unknown_browsers(
        &self,
        db: &PgPool,
        agent: Uuid,
    ) -> anyhow::Result<()> {
        let count = AccountCount::of_unknown_browsers(db, agent).await?;
        clear(db, &count, None, Cleared::All).await
    }

    /// Clears the wrong passwords of `agent` in the browsers not known as theirs, which are all of their browsers once
    /// the password has changed, as a password chosen with a link sent by e-mail does. The wrong codes stay counted:
    /// the link proves nothing of the app, and asking for links must give no more guesses.
    pub async fn clear_wrong_passwords(&self, db: &PgPool, agent: Uuid) -> anyhow::Result<()> {
        let count = AccountCount::of_unknown_browsers(db, agent).await?;
        clear(db, &count, None, Cleared::WrongPasswords).await
    }

    /// Counts a request for a link to sign in to the portal, sent to `account` and asked from
    /// `address`, whatever it then finds: past the limits it waits first, then is refused. It is
    /// counted with the other requests for links, apart from failed sign-ins. Whether it may go
    /// on: false when refused, and then it is not counted.
    pub async fn count_link_request(
        &self,
        db: &PgPool,
        account: &str,
        address: IpAddr,
    ) -> anyhow::Result<bool> {
        let account = AccountCount::whichever_browser(AccountKey::new(account));
        Ok(matches!(
            self.admit(db, Counted::LinkRequest, None, &account, address)
                .await?,
            Reserved::Allowed { .. }
        ))
    }

    /// As [`SignInLimits::count_link_request`], for a link to choose a new password sent to the agent with the
    /// address `email`. What was typed is kept only as its hash, as it may be nobody's here.
    pub async fn count_password_link_request(
        &self,
        db: &PgPool,
        email: &str,
        address: IpAddr,
    ) -> anyhow::Result<bool> {
        let account = AccountCount::whichever_browser(AccountKey::hashed(email));
        let counted = Counted::PasswordLinkRequest;
        Ok(matches!(
            self.admit(db, counted, None, &account, address).await?,
            Reserved::Allowed { .. }
        ))
    }

    /// Counts a link to sign in to the portal about to be sent, within `tx`, the transaction that
    /// sends it, to an address of `domain`, a registered domain, that leads to no requester yet:
    /// whether it may be sent. At most the limit's links go to such addresses of one domain within
    /// a window; past it the link is not sent, nor counted, so that one goes out again as soon as
    /// the oldest has left the window. Nothing is slowed, as the request has been answered
    /// already. Links to addresses of one domain take their turn until `tx` ends.
    pub(crate) async fn count_domain_link(
        &self,
        tx: &mut PgConnection,
        domain: &str,
    ) -> anyhow::Result<bool> {
        let now = self.clock.now();
        advisory_locks::take_turn(tx, advisory_locks::PORTAL_LINKS_TO_DOMAIN, domain).await?;
        // A domain keeps only its links within the window, so at most the limit's.
        sqlx::query("DELETE FROM portal_links_by_domain WHERE domain = $1 AND sent_at <= $2")
            .bind(domain)
            .bind(now - self.window)
            .execute(&mut *tx)
            .await?;
        let sent: i64 =
            sqlx::query_scalar("SELECT count(*) FROM portal_links_by_domain WHERE domain = $1")
                .bind(domain)
                .fetch_one(&mut *tx)
                .await?;
        let limit = i64::from(self.links_per_domain);
        if sent >= limit {
            return Ok(false);
        }
        sqlx::query("INSERT INTO portal_links_by_domain (domain, sent_at) VALUES ($1, $2)")
            .bind(domain)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        if sent + 1 == limit {
            // When the domain fills up, not for every link held back, so that a flood does not
            // flood the log too. The domain is the customer's, no one's address.
            tracing::warn!(
                domain,
                "links to new addresses of the domain reached HD_SIGN_IN_LINKS_PER_DOMAIN: the \
                 next ones are not sent until the oldest has left the window"
            );
        }
        Ok(true)
    }

    /// Records an attempt for `account` from `address` as a failure, unless it is refused, and
    /// waits as long as the limits say before it goes on. The first refused has its entry in the
    /// security record, when `recording` is given.
    async fn admit(
        &self,
        db: &PgPool,
        counted: Counted,
        recording: Option<Recording<'_>>,
        account: &AccountCount,
        address: IpAddr,
    ) -> anyhow::Result<Reserved> {
        let reserved = self
            .reserve(db, counted, recording, account, &AddressKey::new(address))
            .await?;
        if let Reserved::Allowed { delay, .. } = &reserved
            && !delay.is_zero()
        {
            self.clock.sleep(*delay).await;
        }
        Ok(reserved)
    }

    /// Records the attempt as `counted`, unless it is refused, and says how long it waits first.
    /// Attempts counted alike for the same account or from the same address take their turn, so
    /// that attempts sent at once cannot all pass before any is counted.
    async fn reserve(
        &self,
        db: &PgPool,
        counted: Counted,
        recording: Option<Recording<'_>>,
        account: &AccountCount,
        address: &AddressKey,
    ) -> anyhow::Result<Reserved> {
        let now = self.clock.now();
        self.forget_old_failures(db, now).await;
        let mut tx = db.begin().await?;
        // Always the account before the address, so that two attempts never wait for each other.
        let by_account = self
            .newest_failures(&mut tx, counted, CountedFor::Account(account))
            .await?;
        let by_address = self
            .newest_failures(&mut tx, counted, CountedFor::Address(address))
            .await?;
        let (for_account, for_address) = (
            self.verdict(&by_account, now),
            self.verdict(&by_address, now),
        );
        let mut entry = None;
        if let Some(recording) = recording {
            let begin = Refusals {
                of_account: for_account.begins_with(&by_account),
                from_address: for_address.begins_with(&by_address),
            };
            entry = begin.record(&mut tx, recording, account).await?;
        }
        let reserved = match for_account.stricter(for_address) {
            Verdict::Refused { retry_after } => Reserved::Refused { retry_after },
            Verdict::Allowed { delay } => {
                let attempt = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO sign_in_failures
                         (id, counted_as, account, agent_id, known_browser, address, failed_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7)",
                )
                .bind(attempt)
                .bind(counted)
                .bind((!account.of_code).then_some(&account.account.0))
                .bind(account.agent.filter(|_| account.of_code))
                .bind(account.known_browser)
                .bind(&address.0)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                Reserved::Allowed { attempt, delay }
            }
        };
        tx.commit().await?;
        if let Some(entry) = entry {
            entry.log();
        }
        Ok(reserved)
    }

    /// Deletes failures that can no longer slow or refuse an attempt: a refusal rests on failures
    /// up to a window before the last one, itself within the window. Outside the attempt's
    /// transaction and skipping rows another statement holds, it never waits for a lock, so it
    /// cannot deadlock; rows it leaves go with a later attempt. Keeping a few rows too long is
    /// harmless, so a failure here only goes to the log.
    async fn forget_old_failures(&self, db: &PgPool, now: OffsetDateTime) {
        let deleted = sqlx::query(
            "DELETE FROM sign_in_failures WHERE id IN (
                 SELECT id FROM sign_in_failures WHERE failed_at <= $1
                 LIMIT 1000 FOR UPDATE SKIP LOCKED)",
        )
        .bind(now - 2 * self.window)
        .execute(db)
        .await;
        if let Err(error) = deleted {
            tracing::warn!(%error, "deleting old failed sign-ins");
        }
    }

    /// Takes the turn of the account or the address for attempts counted as `counted` until `tx`
    /// ends, and gives their newest, as many as can refuse an attempt.
    async fn newest_failures(
        &self,
        tx: &mut PgConnection,
        counted: Counted,
        counted_for: CountedFor<'_>,
    ) -> anyhow::Result<Vec<Failure>> {
        let (of_account, from_address) = counted.turns();
        let most = i64::from(self.most_checked());
        let newest = match counted_for {
            CountedFor::Account(count) => {
                advisory_locks::take_turn(tx, of_account, &count.turn()).await?;
                sqlx::query_as(BY_ACCOUNT)
                    .bind(counted)
                    .bind(&count.account.0)
                    .bind(most)
                    .bind(count.known_browser)
                    .bind(count.agent)
            }
            CountedFor::Address(address) => {
                advisory_locks::take_turn(tx, from_address, &address.0).await?;
                sqlx::query_as(BY_ADDRESS)
                    .bind(counted)
                    .bind(&address.0)
                    .bind(most)
            }
        };
        Ok(newest.fetch_all(&mut *tx).await?)
    }

    /// The most failures within a window: those answered at once, then the slowed ones.
    fn most_checked(&self) -> u32 {
        self.failures + SLOWED_ATTEMPTS
    }

    /// What the failures of one account or address, newest first, allow now.
    fn verdict(&self, newest_first: &[Failure], now: OffsetDateTime) -> Verdict {
        let window = self.window;
        let Some(last) = newest_first.first().map(|failure| failure.failed_at) else {
            return Verdict::Allowed {
                delay: Duration::ZERO,
            };
        };
        // Once the most failures fall within one window, attempts are refused until a whole
        // window has passed since the last of them; then none of them counts any more.
        let up_to_last = newest_first
            .iter()
            .take_while(|failure| last - failure.failed_at < window)
            .count() as u32;
        if up_to_last >= self.most_checked() && now - last < window {
            let retry_after = (last + window - now).try_into().unwrap_or(Duration::ZERO);
            return Verdict::Refused { retry_after };
        }
        let in_window = newest_first
            .iter()
            .take_while(|failure| now - failure.failed_at < window)
            .count() as u32;
        let delay = match in_window.checked_sub(self.failures) {
            Some(past) => FIRST_DELAY * 2u32.pow(past),
            None => Duration::ZERO,
        };
        Verdict::Allowed { delay }
    }
}

/// The newest attempts counted as $1 for the account $2, and for the agent $5 who has it, in its count $4, a known
/// browser or none, at most $3.
/// The id settles which is the newest of those of the same instant.
const BY_ACCOUNT: &str = "SELECT id, failed_at, account_refusal_recorded AS refusal_recorded
     FROM sign_in_failures
     WHERE counted_as = $1 AND (account = $2 OR agent_id = $5) AND known_browser IS NOT DISTINCT FROM $4
     ORDER BY failed_at DESC, id DESC LIMIT $3";
/// The newest attempts counted as $1 from the address $2, at most $3, in the same order.
const BY_ADDRESS: &str = "SELECT id, failed_at, address_refusal_recorded AS refusal_recorded
     FROM sign_in_failures
     WHERE counted_as = $1 AND address = $2 ORDER BY failed_at DESC, id DESC LIMIT $3";

/// How many attempts past the limit are slowed before attempts are refused.
const SLOWED_ATTEMPTS: u32 = 4;
/// How long the first slowed attempt waits; each one after waits twice as long as the last.
const FIRST_DELAY: Duration = Duration::from_secs(1);

/// The agent who has the address `account`, as typed in, if one has. It takes the same statement, with an answer of
/// the same form, when nobody has.
async fn agent_with(db: &PgPool, account: &str) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar("SELECT (SELECT id FROM agents WHERE email = $1)")
        .bind(AccountKey::new(account).0)
        .fetch_one(db)
        .await
}

/// The e-mail address that `agent` has now.
async fn address_of(db: &PgPool, agent: Uuid) -> sqlx::Result<String> {
    sqlx::query_scalar("SELECT email FROM agents WHERE id = $1")
        .bind(agent)
        .fetch_one(db)
        .await
}

/// Whose account an attempt of `count` concerns: the agent's who is signed in, as they change their password, or
/// whose code it is, or the one with the address typed in.
async fn concerned(
    db: &mut PgConnection,
    recording: Recording<'_>,
    count: &AccountCount,
) -> sqlx::Result<Concerned> {
    let of_code = count.agent.filter(|_| count.of_code);
    match recording.by.agent_id().or(of_code) {
        Some(agent) => Concerned::of_agent(db, agent).await,
        None => Concerned::with_email(db, &count.account.0).await,
    }
}

/// Which failures of a count are cleared.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Cleared {
    All,
    WrongPasswords,
}

/// Makes the account forget the failures in `count` that `cleared` says, which were the person's own, and withdraws
/// `attempt`, the one that succeeded. Its other counts and the address keep theirs, as they may be someone else's guesses, and
/// requests for links to the account's address are no failures of theirs.
async fn clear(
    db: &PgPool,
    count: &AccountCount,
    attempt: Option<Uuid>,
    cleared: Cleared,
) -> anyhow::Result<()> {
    let mut tx = db.begin().await?;
    // Of two attempts that succeed together one forgets them after the other: each clears the other's
    // attempt too.
    advisory_locks::take_turn(&mut tx, advisory_locks::SIGN_INS_OF_ACCOUNT, &count.turn()).await?;
    if let Some(attempt) = attempt {
        withdraw(&mut *tx, attempt).await?;
    }
    sqlx::query(
        "UPDATE sign_in_failures SET account = NULL, agent_id = NULL
         WHERE counted_as = $1 AND (account = $2 OR agent_id = $4) AND known_browser IS NOT DISTINCT FROM $3",
    )
    .bind(Counted::Password)
    .bind(&count.account.0)
    .bind(count.known_browser)
    .bind(count.agent.filter(|_| cleared == Cleared::All))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Counts `attempt`, a wrong code of `agent`, in `count` also when the failures there were cleared while the code was
/// being checked.
async fn count_as_wrong_code(
    db: &PgPool,
    count: &AccountCount,
    agent: Uuid,
    attempt: Uuid,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE sign_in_failures SET agent_id = $2, known_browser = $3 WHERE id = $1")
        .bind(attempt)
        .bind(agent)
        .bind(count.known_browser)
        .execute(db)
        .await?;
    Ok(())
}

/// An attempt counted for an account or an address.
#[derive(sqlx::FromRow)]
struct Failure {
    id: Uuid,
    failed_at: OffsetDateTime,
    /// Whether the refusals that rest on it, for that account or address, have their entry in the
    /// security record.
    refusal_recorded: bool,
}

/// The refusals that begin with an attempt: the failure that those of the account rest on, and the
/// one that those of the address do.
struct Refusals {
    of_account: Option<Uuid>,
    from_address: Option<Uuid>,
}

impl Refusals {
    /// Writes the one entry of the refusals that begin, if any does, and marks the failures they
    /// rest on, so that the attempts refused next add none. `tx` holds the turns of the account and
    /// of the address, under which each mark is read and set: of attempts refused at once, whichever
    /// core they reach, one writes it.
    async fn record(
        self,
        tx: &mut PgConnection,
        recording: Recording<'_>,
        count: &AccountCount,
    ) -> sqlx::Result<Option<security_record::Written>> {
        let refused_for: Vec<RefusedFor> = [
            self.of_account.map(|_| RefusedFor::Account),
            self.from_address.map(|_| RefusedFor::Address),
        ]
        .into_iter()
        .flatten()
        .collect();
        if refused_for.is_empty() {
            return Ok(None);
        }
        // Taken by id: another account's attempt from another address may mark the same two.
        sqlx::query(
            "UPDATE sign_in_failures f
             SET account_refusal_recorded = f.account_refusal_recorded OR f.id IS NOT DISTINCT FROM $1,
                 address_refusal_recorded = f.address_refusal_recorded OR f.id IS NOT DISTINCT FROM $2
             FROM (SELECT id FROM sign_in_failures WHERE id IN ($1, $2) ORDER BY id FOR UPDATE) held
             WHERE f.id = held.id",
        )
        .bind(self.of_account)
        .bind(self.from_address)
        .execute(&mut *tx)
        .await?;
        let account = concerned(tx, recording, count).await?;
        let what = What::SignInRefused {
            limits: &refused_for,
            known_browser: count.known_browser.is_some(),
        };
        security_record::write(tx, recording, what, &account)
            .await
            .map(Some)
    }
}

/// What the failures of an account or an address allow.
enum Verdict {
    Allowed { delay: Duration },
    Refused { retry_after: Duration },
}

impl Verdict {
    /// The failure that the refusals rest on, the newest, when this refuses an attempt and none
    /// was recorded as refused since that failure.
    fn begins_with(&self, newest_first: &[Failure]) -> Option<Uuid> {
        match (self, newest_first.first()) {
            (Verdict::Refused { .. }, Some(last)) if !last.refusal_recorded => Some(last.id),
            _ => None,
        }
    }

    /// The stricter of the account's and the address's verdicts.
    fn stricter(self, other: Verdict) -> Verdict {
        match (self, other) {
            (Verdict::Refused { retry_after: a }, Verdict::Refused { retry_after: b }) => {
                Verdict::Refused {
                    retry_after: a.max(b),
                }
            }
            (refused @ Verdict::Refused { .. }, _) | (_, refused @ Verdict::Refused { .. }) => {
                refused
            }
            (Verdict::Allowed { delay: a }, Verdict::Allowed { delay: b }) => {
                Verdict::Allowed { delay: a.max(b) }
            }
        }
    }
}

enum Reserved {
    /// The attempt is recorded as `attempt`, and waits `delay` before its password is checked.
    Allowed {
        attempt: Uuid,
        delay: Duration,
    },
    Refused {
        retry_after: Duration,
    },
}

/// The account an attempt counts for, as stored.
struct AccountKey(String);

impl AccountKey {
    /// What was typed in, trimmed and in lower case, as agents are looked up by their e-mail.
    /// Longer than any e-mail, it is kept as its SHA-256, which fits the table's index.
    fn new(account: &str) -> AccountKey {
        let account = account.trim().to_lowercase();
        if account.len() <= 254 {
            return AccountKey(account);
        }
        AccountKey::hashed(&account)
    }

    /// The SHA-256 of what was typed in, trimmed and in lower case.
    fn hashed(account: &str) -> AccountKey {
        use sha2::Digest;
        let account = account.trim().to_lowercase();
        AccountKey(format!(
            "sha256:{}",
            hex::encode(sha2::Sha256::digest(account.as_bytes()))
        ))
    }
}

/// The accounts that what was typed as `address` is counted for: itself, and its hash for the requests for links to
/// choose a new password.
pub(crate) fn accounts_of(address: &str) -> [String; 2] {
    [AccountKey::new(address).0, AccountKey::hashed(address).0]
}

/// One of the counts of an account, each with the limit: that of a browser known to its agent, or the one
/// without a browser, which is of all those not known ([`AccountCount::of_unknown_browsers`]). The wrong passwords in
/// it are those of the account, and the wrong codes those of the agent who has it: an agent given another address
/// takes their codes along, and leaves the passwords typed for the one before.
///
/// Whoever must have one limit whichever the browser has that one alone, whatever marks come with the
/// attempt ([`AccountCount::whichever_browser`]). So are requests for links, and so are the passwords of a
/// directory to be, under the person's stable identifier, so that its own lockout is not reached.
struct AccountCount {
    account: AccountKey,
    /// Who has the account, if anyone does.
    agent: Option<Uuid>,
    /// Whether what is tried is their code, which is kept with the agent, and not a password, which is with the account.
    of_code: bool,
    known_browser: Option<Uuid>,
}

impl AccountCount {
    /// The count of `agent` in the browsers not known as theirs.
    async fn of_unknown_browsers(db: &PgPool, agent: Uuid) -> sqlx::Result<AccountCount> {
        Ok(AccountCount {
            account: AccountKey::new(&address_of(db, agent).await?),
            agent: Some(agent),
            of_code: false,
            known_browser: None,
        })
    }

    /// The only count of `person`, for whom no browser is told from another.
    fn whichever_browser(person: AccountKey) -> AccountCount {
        AccountCount {
            account: person,
            agent: None,
            of_code: false,
            known_browser: None,
        }
    }

    /// What its attempts take their turn under: of an agent the same, whichever address they have.
    fn turn(&self) -> String {
        let whose = match self.agent {
            Some(agent) => agent.to_string(),
            None => self.account.0.clone(),
        };
        match self.known_browser {
            Some(browser) => format!("{whose} {browser}"),
            None => whose,
        }
    }
}

/// The address an attempt counts for, as stored.
pub(crate) struct AddressKey(pub(crate) String);

/// What an attempt is counted as: each is limited apart from the others, with the same settings.
#[derive(Clone, Copy, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
enum Counted {
    /// A password sign-in, counted until its password turns out right.
    Password,
    /// A request for a link to sign in to the portal.
    LinkRequest,
    /// A request for a link to choose a new password.
    PasswordLinkRequest,
}

impl Counted {
    /// The classes of the turns its attempts take, for the account and for the address: of their own, so
    /// that requests for links never wait for agents' sign-ins nor the reverse.
    fn turns(self) -> (i32, i32) {
        match self {
            Counted::Password => (
                advisory_locks::SIGN_INS_OF_ACCOUNT,
                advisory_locks::SIGN_INS_FROM_ADDRESS,
            ),
            Counted::LinkRequest => (
                advisory_locks::LINK_REQUESTS_OF_ACCOUNT,
                advisory_locks::LINK_REQUESTS_FROM_ADDRESS,
            ),
            Counted::PasswordLinkRequest => (
                advisory_locks::PASSWORD_LINK_REQUESTS_OF_ACCOUNT,
                advisory_locks::PASSWORD_LINK_REQUESTS_FROM_ADDRESS,
            ),
        }
    }
}

/// What failures are counted for.
enum CountedFor<'a> {
    Account(&'a AccountCount),
    Address(&'a AddressKey),
}

/// Forgets the attempt recorded as `attempt`.
async fn withdraw(db: impl PgExecutor<'_>, attempt: Uuid) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM sign_in_failures WHERE id = $1")
        .bind(attempt)
        .execute(db)
        .await?;
    Ok(())
}

impl AddressKey {
    /// An IPv4 address (also when mapped into IPv6), or the /64 network of an IPv6 address, as
    /// one client usually holds a whole /64.
    pub(crate) fn new(address: IpAddr) -> AddressKey {
        AddressKey(match address.to_canonical() {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => ipnet::Ipv6Net::new_assert(v6, 64).trunc().to_string(),
        })
    }
}

/// What became of an attempt.
#[cfg(test)]
#[derive(Debug, PartialEq)]
enum Guarded<T> {
    /// The check passed, with what it returned.
    Passed(T),
    /// The check failed: a wrong password, or an account nobody has.
    Failed,
    /// Too many failures: the check was not run. Retrying makes sense after `retry_after`.
    Refused { retry_after: Duration },
}

#[cfg(test)]
impl SignInLimits {
    /// The limits measured by a test clock.
    pub fn for_tests(failures: u32, window: Duration) -> SignInLimits {
        SignInLimits::with_clock(failures, window, DEFAULT_LINKS_PER_DOMAIN, Clock::test())
    }

    pub fn clock(&self) -> &Clock {
        &self.clock
    }

    /// An attempt from its count to its end, with `check` for its password check.
    async fn guard<T>(
        &self,
        db: &PgPool,
        recording: Recording<'_>,
        account: &str,
        address: IpAddr,
        check: impl Future<Output = anyhow::Result<Option<T>>>,
    ) -> anyhow::Result<Guarded<T>> {
        let marks = Marks::default();
        let tried = Tried::Password(account.to_owned());
        match self.count(db, recording, &tried, &marks, address).await? {
            CountedAttempt::Refused { retry_after } => Ok(Guarded::Refused { retry_after }),
            CountedAttempt::Allowed(attempt) => {
                self.wait(&attempt).await;
                let check = async { Ok(check.await?.map_or(Checked::Wrong, Checked::Completed)) };
                let concluded = self.conclude(db, recording, attempt, check).await?;
                Ok(concluded.map_or(Guarded::Failed, Guarded::Passed))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actor::Actor;

    const MINUTE: Duration = Duration::from_secs(60);

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Who tries to sign in, and the clock their entries in the security record are dated by.
    struct Somebody(Actor, Clock);

    /// Nobody known, from the address `from`.
    fn nobody(from: &str) -> Somebody {
        Somebody(Actor::nobody(address(from)), Clock::system())
    }

    impl Somebody {
        fn recording(&self) -> Recording<'_> {
            Recording {
                by: &self.0,
                clock: &self.1,
            }
        }
    }

    fn secs(list: &[u64]) -> Vec<Duration> {
        list.iter().copied().map(Duration::from_secs).collect()
    }

    /// A sign-in with a wrong password.
    async fn wrong(db: &PgPool, limits: &SignInLimits, account: &str, from: &str) -> Guarded<()> {
        limits
            .guard(
                db,
                nobody(from).recording(),
                account,
                address(from),
                async { Ok(None) },
            )
            .await
            .unwrap()
    }

    /// A sign-in with the right password.
    async fn right(db: &PgPool, limits: &SignInLimits, account: &str, from: &str) -> Guarded<()> {
        limits
            .guard(
                db,
                nobody(from).recording(),
                account,
                address(from),
                async { Ok(Some(())) },
            )
            .await
            .unwrap()
    }

    /// Guesses sent all at once cannot pass before the ones ahead of them are counted.
    #[sqlx::test]
    async fn attempts_sent_at_once_check_no_more_passwords_than_the_limits_allow(db: PgPool) {
        // Open the pool's connections first, so that the attempts run side by side rather than
        // one after the other while connections are being opened.
        let mut open = Vec::new();
        for _ in 0..db.options().get_max_connections() {
            open.push(db.acquire().await.unwrap());
        }
        drop(open);
        let limits = SignInLimits::for_tests(5, 15 * MINUTE);
        let checked = std::sync::atomic::AtomicUsize::new(0);
        let (guesser, from) = (nobody("203.0.113.7"), address("203.0.113.7"));
        let attempts = (0..20).map(|_| {
            limits.guard(&db, guesser.recording(), "ada@example.com", from, async {
                checked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(None::<()>)
            })
        });
        let outcomes = futures_util::future::join_all(attempts).await;
        let refused = outcomes
            .iter()
            .filter(|o| matches!(o.as_ref().unwrap(), Guarded::Refused { .. }))
            .count();
        assert_eq!(checked.load(std::sync::atomic::Ordering::SeqCst), 9);
        assert_eq!(refused, 11);
    }

    /// Links to one domain counted all at once cannot pass before the ones ahead of them are
    /// counted; another domain has a count of its own.
    #[sqlx::test]
    async fn links_to_one_domain_counted_at_once_pass_no_more_than_the_limit(db: PgPool) {
        let mut open = Vec::new();
        for _ in 0..db.options().get_max_connections() {
            open.push(db.acquire().await.unwrap());
        }
        drop(open);
        let limits = SignInLimits::with_clock(5, 15 * MINUTE, 3, Clock::test());
        let count = |domain: &'static str| {
            let (db, limits) = (&db, &limits);
            async move {
                let mut tx = db.begin().await.unwrap();
                let passed = limits.count_domain_link(&mut tx, domain).await.unwrap();
                tx.commit().await.unwrap();
                passed
            }
        };
        let outcomes = futures_util::future::join_all((0..12).map(|_| count("oakmont.test"))).await;
        assert_eq!(outcomes.iter().filter(|&&passed| passed).count(), 3);
        assert!(count("ashby.test").await);
    }

    /// A check that could not be made, such as a directory that does not answer, is no guess.
    #[sqlx::test]
    async fn a_check_that_fails_with_an_error_is_not_counted(db: PgPool) {
        let limits = SignInLimits::for_tests(1, 15 * MINUTE);
        let broken = limits
            .guard(
                &db,
                nobody("203.0.113.7").recording(),
                "ada@example.com",
                address("203.0.113.7"),
                async { Err::<Option<()>, _>(anyhow::anyhow!("the directory does not answer")) },
            )
            .await;
        assert!(broken.is_err());
        wrong(&db, &limits, "ada@example.com", "203.0.113.7").await;
        // That was the first failure: only the attempt after it waits.
        assert_eq!(limits.clock().sleeps(), secs(&[]));
    }

    /// A single IPv6 client usually holds a whole /64 network; an IPv4 client may connect over
    /// IPv6 as a mapped address.
    #[sqlx::test]
    async fn ipv6_addresses_count_by_their_64_network(db: PgPool) {
        let limits = SignInLimits::for_tests(5, 15 * MINUTE);
        for n in 1..=9 {
            let from = format!("2001:db8:7:1::{n:x}");
            wrong(&db, &limits, &format!("guess{n}@example.com"), &from).await;
        }
        assert!(matches!(
            wrong(&db, &limits, "ada@example.com", "2001:db8:7:1:ffff::1").await,
            Guarded::Refused { .. }
        ));
        assert_eq!(
            wrong(&db, &limits, "ada@example.com", "2001:db8:7:2::1").await,
            Guarded::Failed
        );

        for n in 1..=9 {
            wrong(&db, &limits, &format!("try{n}@example.com"), "203.0.113.7").await;
        }
        assert!(matches!(
            wrong(&db, &limits, "bo@example.com", "::ffff:203.0.113.7").await,
            Guarded::Refused { .. }
        ));
    }

    /// Whatever is typed in as the e-mail, however long, is counted like any other account.
    #[sqlx::test]
    async fn an_overlong_account_is_counted_too(db: PgPool) {
        let limits = SignInLimits::for_tests(1, 15 * MINUTE);
        // Text that does not compress, as a repeated one would.
        let mut seed: u32 = 27;
        let noise: String = (0..9000)
            .map(|_| {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                char::from(b'a' + ((seed >> 16) % 26) as u8)
            })
            .collect();
        let long = format!("{noise}@Example.com");
        for n in 1..=5 {
            let from = format!("203.0.113.{n}");
            assert_eq!(wrong(&db, &limits, &long, &from).await, Guarded::Failed);
        }
        assert!(matches!(
            wrong(&db, &limits, &long.to_lowercase(), "198.51.100.4").await,
            Guarded::Refused { .. }
        ));
    }

    #[sqlx::test]
    async fn failures_older_than_the_window_are_deleted(db: PgPool) {
        let limits = SignInLimits::for_tests(5, 15 * MINUTE);
        wrong(&db, &limits, "ada@example.com", "203.0.113.7").await;
        wrong(&db, &limits, "bo@example.com", "198.51.100.4").await;
        // A refusal can rest on failures up to a window before the last one: they are kept for
        // two windows.
        limits.clock().advance(29 * MINUTE);
        wrong(&db, &limits, "cy@example.com", "192.0.2.9").await;
        let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM sign_in_failures")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(kept, 3);
        limits.clock().advance(MINUTE);
        wrong(&db, &limits, "cy@example.com", "192.0.2.9").await;
        let kept: Vec<String> = sqlx::query_scalar("SELECT account FROM sign_in_failures")
            .fetch_all(&db)
            .await
            .unwrap();
        assert_eq!(kept, ["cy@example.com", "cy@example.com"]);
    }

    /// Signing in proves the person knows the account's password, not that nobody at their
    /// address is guessing at others.
    #[sqlx::test]
    async fn signing_in_clears_the_accounts_failures_but_not_the_addresss(db: PgPool) {
        let limits = SignInLimits::for_tests(5, 15 * MINUTE);
        for _ in 0..4 {
            wrong(&db, &limits, "ada@example.com", "203.0.113.7").await;
        }
        assert_eq!(
            right(&db, &limits, "ada@example.com", "203.0.113.7").await,
            Guarded::Passed(())
        );
        for _ in 0..5 {
            wrong(&db, &limits, "ada@example.com", "198.51.100.4").await;
        }
        assert_eq!(limits.clock().sleeps(), secs(&[]));
        // The address still has its four failures: one more, and the next attempt waits.
        wrong(&db, &limits, "bo@example.com", "203.0.113.7").await;
        wrong(&db, &limits, "bo@example.com", "203.0.113.7").await;
        assert_eq!(limits.clock().sleeps(), secs(&[1]));
    }

    #[sqlx::test]
    async fn failures_past_the_limit_are_slowed_then_refused(db: PgPool) {
        let limits = SignInLimits::for_tests(5, 15 * MINUTE);
        for _ in 0..9 {
            assert_eq!(
                wrong(&db, &limits, "ada@example.com", "203.0.113.7").await,
                Guarded::Failed
            );
        }
        // The first five are answered at once; each one after waits twice as long as the last.
        assert_eq!(limits.clock().sleeps(), secs(&[1, 2, 4, 8]));
        assert!(matches!(
            wrong(&db, &limits, "ada@example.com", "203.0.113.7").await,
            Guarded::Refused { .. }
        ));
    }

    /// Nine failures, the most within a window with the default limit.
    async fn nine_failures(db: &PgPool, limits: &SignInLimits, account: &str, from: &str) {
        for _ in 0..9 {
            assert_eq!(wrong(db, limits, account, from).await, Guarded::Failed);
        }
    }

    #[sqlx::test]
    async fn a_refused_attempt_does_not_check_the_password(db: PgPool) {
        let limits = SignInLimits::for_tests(5, 15 * MINUTE);
        nine_failures(&db, &limits, "ada@example.com", "203.0.113.7").await;
        let checked = std::sync::atomic::AtomicBool::new(false);
        let right = limits
            .guard(
                &db,
                nobody("203.0.113.7").recording(),
                "ada@example.com",
                address("203.0.113.7"),
                async {
                    checked.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok(Some("session"))
                },
            )
            .await
            .unwrap();
        // The last failure waited 8 seconds after it was counted; a window from it is left.
        assert_eq!(
            right,
            Guarded::Refused {
                retry_after: Duration::from_secs(15 * 60 - 8)
            }
        );
        assert!(!checked.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[sqlx::test]
    async fn attempts_are_refused_until_a_window_has_passed_since_the_last_failure(db: PgPool) {
        let limits = SignInLimits::for_tests(5, 15 * MINUTE);
        for _ in 0..5 {
            wrong(&db, &limits, "ada@example.com", "203.0.113.7").await;
        }
        limits.clock().advance(10 * MINUTE);
        for _ in 0..4 {
            wrong(&db, &limits, "ada@example.com", "203.0.113.7").await;
        }
        // The first five failures leave the window, the last four keep it refused.
        limits.clock().advance(6 * MINUTE);
        assert!(matches!(
            wrong(&db, &limits, "ada@example.com", "203.0.113.7").await,
            Guarded::Refused { .. }
        ));
        limits.clock().advance(9 * MINUTE);
        assert_eq!(
            wrong(&db, &limits, "ada@example.com", "203.0.113.7").await,
            Guarded::Failed
        );
        // Nothing counts any more: that failure was answered at once.
        assert_eq!(limits.clock().sleeps(), secs(&[1, 2, 4, 8]));
    }

    /// Accounts are counted whether or not an agent has them, whatever the case and the spaces
    /// around them.
    #[sqlx::test]
    async fn failures_count_for_the_account_from_any_address(db: PgPool) {
        let limits = SignInLimits::for_tests(5, 15 * MINUTE);
        for n in 0..9 {
            let account = if n % 2 == 0 {
                " Ada@Example.com"
            } else {
                "ada@example.com"
            };
            let from = format!("203.0.113.{}", n + 1);
            assert_eq!(wrong(&db, &limits, account, &from).await, Guarded::Failed);
        }
        assert!(matches!(
            wrong(&db, &limits, "ADA@example.com ", "198.51.100.4").await,
            Guarded::Refused { .. }
        ));
        assert_eq!(
            wrong(&db, &limits, "bo@example.com", "198.51.100.4").await,
            Guarded::Failed
        );
    }

    /// Whoever must have one limit for all browsers has one, whatever browser is known to the agent: such as a
    /// person whose passwords a directory checks, by their stable identifier.
    #[sqlx::test]
    async fn a_count_for_all_browsers_is_one_whichever_is_known(db: PgPool) {
        let limits = SignInLimits::for_tests(5, 15 * MINUTE);
        let count = async |count: &AccountCount, n: u8| {
            let address = AddressKey::new(IpAddr::from([203, 0, 113, n]));
            let counted = Counted::Password;
            matches!(
                limits.reserve(&db, counted, None, count, &address).await,
                Ok(Reserved::Allowed { .. })
            )
        };
        let person = AccountCount::whichever_browser(AccountKey::new("ada@example.com"));
        let in_a_known_browser = AccountCount {
            known_browser: Some(Uuid::new_v4()),
            ..AccountCount::whichever_browser(AccountKey::new("ada@example.com"))
        };
        for n in 1..=9 {
            assert!(count(&person, n).await, "{n}");
        }
        assert!(!count(&person, 10).await);
        assert!(count(&in_a_known_browser, 11).await);
    }

    #[sqlx::test]
    async fn failures_count_for_the_address_for_any_account(db: PgPool) {
        let limits = SignInLimits::for_tests(5, 15 * MINUTE);
        for n in 0..9 {
            let account = format!("guess{n}@example.com");
            assert_eq!(
                wrong(&db, &limits, &account, "203.0.113.7").await,
                Guarded::Failed
            );
        }
        assert!(matches!(
            wrong(&db, &limits, "ada@example.com", "203.0.113.7").await,
            Guarded::Refused { .. }
        ));
        assert_eq!(
            wrong(&db, &limits, "ada@example.com", "198.51.100.4").await,
            Guarded::Failed
        );
    }
}
