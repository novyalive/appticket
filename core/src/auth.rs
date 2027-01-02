//! Agents' sign-ins with a password, and sessions.

use anyhow::bail;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::known_browsers::{self, Marks};
use crate::passwords::Turn;
use crate::roles::Grant;
use crate::security_record::{self, Concerned, Recording, SignInMethod, What, Written};
use crate::sign_in_under_way::{self, Progress, SignIn};
use crate::two_step_sign_in;

/// Name of the cookie that carries an agent's session token.
pub const SESSION_COOKIE: &str = "hd_session";

/// How long a session lasts, the same however it was opened (docs/domain-rules.md, "Signing in";
/// ADR 0013): it ends after a time without the agent's activity, and at the latest a time after
/// the sign-in. Both are measured by the clock, and read from the settings at every request.
#[derive(Clone)]
pub struct SessionLimits {
    idle: Duration,
    maximum: Duration,
    clock: Clock,
}

/// The limits of the sessions as `serve` takes them, and the commands that end sessions, to tell those
/// still open.
#[derive(clap::Args, Clone, Copy, Debug)]
pub struct SessionLimitSettings {
    /// Minutes without the agent's activity after which their session ends (5 to 480, and
    /// not more than HD_SESSION_MAX_HOURS). The UI's own refreshes are no activity.
    #[arg(long, env = "HD_SESSION_IDLE_MINUTES", default_value_t = 60)]
    session_idle_minutes: u32,
    /// Hours after the sign-in at which a session ends, whatever the agent does (1 to 24).
    #[arg(long, env = "HD_SESSION_MAX_HOURS", default_value_t = 10)]
    session_max_hours: u32,
}

impl SessionLimitSettings {
    pub fn limits(self) -> anyhow::Result<SessionLimits> {
        SessionLimits::new(self.session_idle_minutes, self.session_max_hours)
    }

    /// Those by default.
    #[cfg(test)]
    pub fn for_tests() -> SessionLimitSettings {
        SessionLimitSettings {
            session_idle_minutes: 60,
            session_max_hours: 10,
        }
    }
}

impl SessionLimits {
    /// Sessions that end after `idle_minutes` without activity (HD_SESSION_IDLE_MINUTES, 5 to
    /// 480) and `max_hours` after the sign-in (HD_SESSION_MAX_HOURS, 1 to 24), the first not
    /// more than the second.
    pub fn new(idle_minutes: u32, max_hours: u32) -> anyhow::Result<SessionLimits> {
        if !(5..=480).contains(&idle_minutes) {
            bail!("HD_SESSION_IDLE_MINUTES must be between 5 and 480");
        }
        if !(1..=24).contains(&max_hours) {
            bail!("HD_SESSION_MAX_HOURS must be between 1 and 24");
        }
        if idle_minutes > max_hours * 60 {
            bail!(
                "HD_SESSION_IDLE_MINUTES is {idle_minutes}, more than HD_SESSION_MAX_HOURS \
                 ({max_hours} hours) allows a session to last: set it to {} at most",
                max_hours * 60
            );
        }
        Ok(SessionLimits {
            idle: Duration::minutes(idle_minutes.into()),
            maximum: Duration::hours(max_hours.into()),
            clock: Clock::system(),
        })
    }

    /// The time now, by the clock the limits are measured by.
    pub fn now(&self) -> OffsetDateTime {
        self.clock.now()
    }

    /// The clock the limits are measured by.
    pub fn clock(&self) -> &Clock {
        &self.clock
    }

    /// The times a session must have opened after and been active after to be live `now`.
    pub(crate) fn live_since(&self, now: OffsetDateTime) -> (OffsetDateTime, OffsetDateTime) {
        (now - self.maximum, now - self.idle)
    }

    /// How long a session opened at `opened_at` and last active at `last_active_at` has left
    /// `now`.
    pub(crate) fn remaining(
        &self,
        opened_at: OffsetDateTime,
        last_active_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Remaining {
        Remaining {
            inactivity: last_active_at + self.idle - now,
            maximum: opened_at + self.maximum - now,
        }
    }
}

#[cfg(test)]
impl SessionLimits {
    /// The same limits, measured by `clock`.
    pub fn with_clock(self, clock: Clock) -> SessionLimits {
        SessionLimits { clock, ..self }
    }

    /// The limits by default, 60 minutes without activity and 10 hours at most, measured by a
    /// test clock.
    pub fn for_tests() -> SessionLimits {
        SessionLimits::new(60, 10)
            .expect("the limits by default")
            .with_clock(Clock::test())
    }
}

/// Whether a request is the activity of the person signed in, an agent or a requester in the
/// portal, or a refresh the UI makes on its own: the latter needs a live session, but does not keep
/// it open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activity {
    Person,
    OwnRefresh,
}

/// The ID token of a sign-in through an identity provider, the agents' or the requesters', kept
/// with its session to end the provider's session too when the agent or the requester signs out
/// (ADR 0013). It says who they are to the provider, so it is never shown nor logged.
#[derive(Clone, PartialEq, Eq)]
pub struct IdToken(String);

impl IdToken {
    pub fn new(token: String) -> IdToken {
        IdToken(token)
    }

    pub fn secret(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for IdToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdToken(***)")
    }
}

/// How a session was opened (docs/domain-rules.md, "Signing in"): an agent's with a local password
/// or through the identity provider, a requester's with an e-mail link or through the identity
/// provider for requesters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenedWith {
    Password,
    EmailLink,
    OpenIdConnect,
}

impl OpenedWith {
    fn as_str(self) -> &'static str {
        match self {
            OpenedWith::Password => "password",
            OpenedWith::EmailLink => "email_link",
            OpenedWith::OpenIdConnect => "openid_connect",
        }
    }
}

impl From<SignInMethod> for OpenedWith {
    fn from(method: SignInMethod) -> OpenedWith {
        match method {
            SignInMethod::Password => OpenedWith::Password,
            SignInMethod::OpenidConnect => OpenedWith::OpenIdConnect,
        }
    }
}

/// Whose a session is about to be: an agent's, or a requester's, signed in with an address of
/// theirs.
#[derive(Debug, Clone, Copy)]
pub enum SessionOwner<'a> {
    Agent(Uuid),
    Requester { id: Uuid, address: &'a str },
}

/// Opens a session for `owner` at `now`, keeping the ID token of a sign-in through an identity
/// provider. Returns its token.
pub async fn open_session_of(
    db: impl sqlx::PgExecutor<'_>,
    owner: SessionOwner<'_>,
    opened_with: OpenedWith,
    id_token: Option<&IdToken>,
    now: OffsetDateTime,
) -> sqlx::Result<String> {
    let token = crate::secret::random();
    let (store, id, address) = match owner {
        SessionOwner::Agent(id) => (SessionStore::Agents, id, None),
        SessionOwner::Requester { id, address } => (SessionStore::Requesters, id, Some(address)),
    };
    let mut insert = sqlx::query(store.open_statement())
        .bind(token_hash(&token))
        .bind(id)
        .bind(opened_with.as_str())
        .bind(id_token.map(IdToken::secret))
        .bind(now);
    if let Some(address) = address {
        insert = insert.bind(address);
    }
    insert.execute(db).await?;
    Ok(token)
}

/// Opens a session for `agent` at `now`, keeping the ID token of a sign-in through the identity
/// provider, and writes the entry of the sign-in in the security record: neither is there without the
/// other once `tx` is committed. Returns the session's token and the entry, to log then.
pub async fn open_session(
    tx: &mut PgConnection,
    recording: Recording<'_>,
    agent: Uuid,
    method: SignInMethod,
    id_token: Option<&IdToken>,
    now: OffsetDateTime,
) -> anyhow::Result<(String, Written)> {
    let owner = SessionOwner::Agent(agent);
    let token = open_session_of(&mut *tx, owner, method.into(), id_token, now)
        .await
        .map_err(crate::local_sign_in::refused_when_off)?;
    let account = Concerned::of_agent(&mut *tx, agent).await?;
    let what = What::SignedIn(method);
    let by = &recording.by.as_agent(agent);
    let entry = security_record::write(tx, Recording { by, ..recording }, what, &account).await?;
    Ok((token, entry))
}

/// Where sessions are kept: the agents' and the requesters' apart, each opened by its own cookie,
/// both by the same limits (ADR 0013, ADR 0017).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStore {
    Agents,
    Requesters,
}

impl SessionStore {
    const ALL: [SessionStore; 2] = [SessionStore::Agents, SessionStore::Requesters];

    /// Inserts a session opened at `$5` with its token's hash (`$1`), whose it is (`$2`), how it
    /// was opened (`$3`) and the ID token it keeps (`$4`); a requester's also with the address they
    /// signed in with (`$6`).
    fn open_statement(self) -> &'static str {
        match self {
            SessionStore::Agents => {
                "INSERT INTO agent_sessions
                     (token_hash, agent_id, opened_with, id_token, created_at, last_active_at)
                 VALUES ($1, $2, $3, $4, $5, $5)"
            }
            SessionStore::Requesters => {
                "INSERT INTO requester_sessions
                     (token_hash, requester_id, opened_with, id_token, created_at, last_active_at,
                      address)
                 VALUES ($1, $2, $3, $4, $5, $5, $6)"
            }
        }
    }

    /// Deletes the session with its token's hash (`$1`), returning whose it was, whether it was
    /// still live (opened after `$2`, active after `$3`) and the ID token it kept.
    fn end_statement(self) -> &'static str {
        match self {
            SessionStore::Agents => {
                "DELETE FROM agent_sessions WHERE token_hash = $1
                 RETURNING agent_id, created_at > $2 AND last_active_at > $3, id_token"
            }
            SessionStore::Requesters => {
                "DELETE FROM requester_sessions WHERE token_hash = $1
                 RETURNING requester_id, created_at > $2 AND last_active_at > $3, id_token"
            }
        }
    }

    /// Reads a session live at `$2` (opened after `$3`, active after `$4`) by its token's hash
    /// (`$1`): whose it is, when it opened and when it was last active before this request, which
    /// it records when `$5` says it is the person's activity. The update and the read see the
    /// session as it was.
    fn live_statement(self) -> &'static str {
        match self {
            SessionStore::Agents => {
                "WITH active AS (
                     UPDATE agent_sessions SET last_active_at = greatest(last_active_at, $2)
                     WHERE token_hash = $1 AND $5 AND created_at > $3 AND last_active_at > $4
                 )
                 SELECT agent_id, created_at, last_active_at FROM agent_sessions
                 WHERE token_hash = $1 AND created_at > $3 AND last_active_at > $4"
            }
            SessionStore::Requesters => {
                "WITH active AS (
                     UPDATE requester_sessions SET last_active_at = greatest(last_active_at, $2)
                     WHERE token_hash = $1 AND $5 AND created_at > $3 AND last_active_at > $4
                 )
                 SELECT requester_id, created_at, last_active_at FROM requester_sessions
                 WHERE token_hash = $1 AND created_at > $3 AND last_active_at > $4"
            }
        }
    }

    /// Deletes every session opened with `$1`, returning how many were still live (opened after `$2`,
    /// active after `$3`).
    fn end_all_statement(self) -> &'static str {
        match self {
            SessionStore::Agents => {
                "WITH ended AS (
                     DELETE FROM agent_sessions WHERE opened_with = $1
                     RETURNING created_at > $2 AND last_active_at > $3 AS was_live
                 )
                 SELECT count(*) FILTER (WHERE was_live) FROM ended"
            }
            SessionStore::Requesters => {
                "WITH ended AS (
                     DELETE FROM requester_sessions WHERE opened_with = $1
                     RETURNING created_at > $2 AND last_active_at > $3 AS was_live
                 )
                 SELECT count(*) FILTER (WHERE was_live) FROM ended"
            }
        }
    }

    /// Deletes up to 1000 sessions ended by `$1` (opened at or before) or `$2` (last active at or
    /// before), without waiting for a row another request holds.
    fn forget_statement(self) -> &'static str {
        match self {
            SessionStore::Agents => {
                "DELETE FROM agent_sessions WHERE token_hash IN (
                     SELECT token_hash FROM agent_sessions
                     WHERE created_at <= $1 OR last_active_at <= $2
                     LIMIT 1000 FOR UPDATE SKIP LOCKED)"
            }
            SessionStore::Requesters => {
                "DELETE FROM requester_sessions WHERE token_hash IN (
                     SELECT token_hash FROM requester_sessions
                     WHERE created_at <= $1 OR last_active_at <= $2
                     LIMIT 1000 FOR UPDATE SKIP LOCKED)"
            }
        }
    }
}

/// A session live as of a request.
#[derive(Debug, Clone, Copy)]
pub struct LiveSession {
    /// The agent or the requester whose session it is.
    pub owner: Uuid,
    pub time_left: Remaining,
}

/// The session a token opens in `store`, if it is live. A request of the person's
/// (`Activity::Person`) starts the time without activity again.
pub async fn live_session(
    db: &PgPool,
    store: SessionStore,
    token: &str,
    limits: &SessionLimits,
    activity: Activity,
) -> sqlx::Result<Option<LiveSession>> {
    let now = limits.now();
    let (opened_since, active_since) = limits.live_since(now);
    let row: Option<(Uuid, OffsetDateTime, OffsetDateTime)> =
        sqlx::query_as(store.live_statement())
            .bind(token_hash(token))
            .bind(now)
            .bind(opened_since)
            .bind(active_since)
            .bind(activity == Activity::Person)
            .fetch_optional(db)
            .await?;
    Ok(row.map(|(owner, opened_at, last_active_at)| {
        let last_active_at = match activity {
            Activity::Person => last_active_at.max(now),
            Activity::OwnRefresh => last_active_at,
        };
        LiveSession {
            owner,
            time_left: limits.remaining(opened_at, last_active_at, now),
        }
    }))
}

/// Ends every session in `store` opened with `opened_with`. Returns how many were still live by `limits`:
/// the others had ended on their own.
pub async fn end_all_opened_with(
    tx: &mut PgConnection,
    store: SessionStore,
    opened_with: OpenedWith,
    limits: &SessionLimits,
) -> sqlx::Result<i64> {
    let (opened_since, active_since) = limits.live_since(limits.now());
    sqlx::query_scalar(store.end_all_statement())
        .bind(opened_with.as_str())
        .bind(opened_since)
        .bind(active_since)
        .fetch_one(tx)
        .await
}

/// Deletes the sessions that have ended, agents' and requesters', with the ID tokens agents'
/// kept; rows another request holds go with a later call. A failure is only logged.
pub async fn forget_ended_sessions(db: &PgPool, limits: &SessionLimits) {
    let (opened_since, active_since) = limits.live_since(limits.now());
    for store in SessionStore::ALL {
        let deleted = sqlx::query(store.forget_statement())
            .bind(opened_since)
            .bind(active_since)
            .execute(db)
            .await;
        if let Err(error) = deleted {
            tracing::warn!(%error, ?store, "deleting ended sessions");
        }
    }
}

/// Deletes the sessions, the sign-ins under way, the known browsers, the setups of agents' apps and the portal's
/// sign-in links that have ended, again and again, `every` so often.
pub async fn forget_ended_every(db: PgPool, limits: SessionLimits, every: std::time::Duration) {
    loop {
        forget_ended_sessions(&db, &limits).await;
        sign_in_under_way::forget_ended(&db, limits.now()).await;
        known_browsers::forget_ended(&db, limits.now()).await;
        two_step_sign_in::forget_ended_changes(&db, limits.now()).await;
        crate::portal::forget_ended_links(&db, limits.now()).await;
        crate::password_links::forget_ended(&db, limits.now()).await;
        tokio::time::sleep(every).await;
    }
}

pub(crate) fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// Checks the credentials and opens a session at `now`, with its entry in the security record, or a sign-in
/// under way when steps are left, in the browser that has `marks`. An agent without a local password is
/// answered as a wrong password is, and so is one whose password was changed, or who was deactivated, while it
/// was being checked; whoever limits the attempts records those that fail.
pub async fn sign_in(
    db: &PgPool,
    turn: Turn,
    recording: Recording<'_>,
    email: &str,
    password: &str,
    marks: &Marks,
    now: OffsetDateTime,
) -> anyhow::Result<Option<SignIn>> {
    let agent: Option<(Uuid, Option<String>)> = sqlx::query_as(
        "SELECT id, password_hash FROM agents WHERE email = $1 AND deactivated_at IS NULL",
    )
    .bind(email.trim().to_lowercase())
    .fetch_optional(db)
    .await?;
    let (agent, hash) = agent.unzip();
    let hash = hash.flatten();
    // Also without a hash, for the same time as a wrong password: it reveals neither addresses, nor which
    // agents have no local password.
    let right = turn.matches(password, hash.as_deref()).await?;
    drop(turn);
    let (true, Some(agent_id)) = (right, agent) else {
        return Ok(None);
    };
    let mut tx = db.begin().await?;
    // The lock that opening the session takes, taken before: a change of the password made meanwhile is
    // seen here, and one that comes later ends the session.
    let still_theirs = sqlx::query(
        "SELECT 1 FROM agents WHERE id = $1 AND password_hash = $2 AND deactivated_at IS NULL
         FOR NO KEY UPDATE",
    )
    .bind(agent_id)
    .bind(&hash)
    .fetch_optional(&mut *tx)
    .await?;
    if still_theirs.is_none() {
        return Ok(None);
    }
    let progress = Progress::of_the_password(now);
    let (sign_in, entry) =
        sign_in_under_way::go_on(&mut tx, recording, agent_id, marks, progress, now).await?;
    tx.commit().await?;
    security_record::log(entry);
    Ok(Some(sign_in))
}

/// A session ended while it was still live.
pub struct EndedSession {
    /// The agent or the requester whose session it was.
    pub owner: Uuid,
    /// The ID token it kept, for signing out of the identity provider too.
    pub id_token: Option<IdToken>,
}

/// Ends the session a token opens in `store`, if there is one. `None` when there was none, or it
/// had ended on its own, which ends only the help desk's.
pub async fn end_session(
    db: impl sqlx::PgExecutor<'_>,
    store: SessionStore,
    token: &str,
    limits: &SessionLimits,
) -> sqlx::Result<Option<EndedSession>> {
    let (opened_since, active_since) = limits.live_since(limits.now());
    let ended: Option<(Uuid, bool, Option<String>)> = sqlx::query_as(store.end_statement())
        .bind(token_hash(token))
        .bind(opened_since)
        .bind(active_since)
        .fetch_optional(db)
        .await?;
    Ok(ended
        .filter(|(_, live, _)| *live)
        .map(|(owner, _, id_token)| EndedSession {
            owner,
            id_token: id_token.map(IdToken),
        }))
}

/// Ends the agent's session, with its entry in the security record: when that cannot be written the
/// agent stays signed in. A session that had ended on its own has no entry: nobody was signed in any
/// more. Returns the ID token the session kept.
pub async fn sign_out(
    db: &PgPool,
    recording: Recording<'_>,
    token: &str,
    limits: &SessionLimits,
) -> anyhow::Result<Option<IdToken>> {
    let mut tx = db.begin().await?;
    let ended = end_session(&mut *tx, SessionStore::Agents, token, limits).await?;
    let mut entry = None;
    if let Some(ended) = &ended {
        let account = Concerned::of_agent(&mut *tx, ended.owner).await?;
        let by = &recording.by.as_agent(ended.owner);
        let recording = Recording { by, ..recording };
        entry = Some(security_record::write(&mut *tx, recording, What::SignedOut, &account).await?);
    }
    tx.commit().await?;
    if let Some(entry) = entry {
        entry.log();
    }
    Ok(ended.and_then(|ended| ended.id_token))
}

/// The agent a session token belongs to, with what their role allows and their customer access
/// now, if the session is live and the agent not deactivated. A request of the agent's
/// (`Activity::Person`) starts the time without activity again.
pub async fn agent_for(
    db: &PgPool,
    token: &str,
    limits: &SessionLimits,
    activity: Activity,
) -> anyhow::Result<Option<SignedIn>> {
    let Some(session) = live_session(db, SessionStore::Agents, token, limits, activity).await?
    else {
        return Ok(None);
    };
    let row: Option<AgentRow> = sqlx::query_as(
        "SELECT a.id, a.email, a.name, a.password_hash IS NOT NULL, r.name, r.is_administrator,
                r.permissions, a.all_customers,
                array(SELECT ac.customer_id FROM agent_customers ac WHERE ac.agent_id = a.id)
         FROM agents a JOIN roles r ON r.id = a.role_id
         WHERE a.id = $1 AND a.deactivated_at IS NULL",
    )
    .bind(session.owner)
    .fetch_optional(db)
    .await?;
    Ok(row.map(
        |(
            id,
            email,
            name,
            has_local_password,
            role_name,
            administrator,
            permissions,
            all_customers,
            customers,
        )| SignedIn {
            id,
            email,
            name,
            has_local_password,
            role_name,
            grant: Grant::from_stored(administrator, &permissions),
            customer_access: CustomerAccess::from_stored(all_customers, customers),
            token: token.to_owned(),
            time_left: session.time_left,
        },
    ))
}

type AgentRow = (
    Uuid,
    String,
    String,
    bool,
    String,
    bool,
    Vec<String>,
    bool,
    Vec<Uuid>,
);

/// How long a session has left, as of the request.
#[derive(Debug, Clone, Copy)]
pub struct Remaining {
    /// Until it ends unless the agent does something.
    pub inactivity: Duration,
    /// Until its maximum from the sign-in, which nothing extends.
    pub maximum: Duration,
}

#[derive(Debug, Clone)]
pub struct SignedIn {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    /// Whether the agent has a local password.
    pub has_local_password: bool,
    pub role_name: String,
    /// What the agent's role allows, read with the session on every request.
    pub grant: Grant,
    /// The customers the agent may see and act on, read with the session on every request.
    pub customer_access: CustomerAccess,
    /// The session's token, so that changing one's password can keep this session.
    pub token: String,
    /// How long the session has left.
    pub time_left: Remaining,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::actor::Actor;

    /// Signs in with a local password as [`super::sign_in`] does, from an address of the
    /// documentation, with no step left: the one given to this agent counts as chosen first.
    pub async fn sign_in(
        db: &PgPool,
        email: &str,
        password: &str,
        now: OffsetDateTime,
    ) -> anyhow::Result<Option<String>> {
        crate::agents::count_password_as_chosen(db, email).await;
        let recording = Recording {
            by: &Actor::nobody(std::net::IpAddr::from([192, 0, 2, 1])),
            clock: &Clock::system(),
        };
        let signed_in = super::sign_in(
            db,
            crate::passwords::turn_for_tests().await,
            recording,
            email,
            password,
            &Marks::default(),
            now,
        )
        .await?;
        Ok(signed_in.map(|sign_in| match sign_in {
            SignIn::Completed { token, .. } => token,
            SignIn::UnderWay { step, .. } => panic!("{step:?} is left"),
        }))
    }

    /// Opens a session for the agent without its entry in the security record, for tests of
    /// something else, also on a schema that does not have it yet. Returns its token.
    pub async fn open_session(
        db: &PgPool,
        agent: Uuid,
        opened_with: OpenedWith,
        now: OffsetDateTime,
    ) -> anyhow::Result<String> {
        open_session_of(db, SessionOwner::Agent(agent), opened_with, None, now)
            .await
            .map_err(crate::local_sign_in::refused_when_off)
    }

    /// How a session was opened, as stored.
    pub async fn opened_with(db: &PgPool, token: &str) -> String {
        sqlx::query_scalar("SELECT opened_with FROM agent_sessions WHERE token_hash = $1")
            .bind(token_hash(token))
            .fetch_one(db)
            .await
            .unwrap()
    }

    /// The time every test clock starts at, which sessions opened outside the API open at, so
    /// that the API's limits find them just opened.
    pub fn now() -> OffsetDateTime {
        Clock::test().now()
    }

    /// Whether the session is live, by the limits by default, without counting as activity.
    pub async fn works(db: &PgPool, token: &str) -> bool {
        agent_for(db, token, &SessionLimits::for_tests(), Activity::OwnRefresh)
            .await
            .unwrap()
            .is_some()
    }

    /// An agent without a local password, as a first sign-in through an identity provider makes.
    pub async fn agent_without_local_password(db: &PgPool, email: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO agents (id, email, name, password_hash, role_id)
             VALUES ($1, $2, 'Vera Lind', NULL, (SELECT id FROM roles WHERE is_default))",
        )
        .bind(id)
        .bind(email)
        .execute(db)
        .await
        .unwrap();
        id
    }

    #[sqlx::test]
    async fn an_agent_without_a_local_password_cannot_sign_in_with_one(db: PgPool) {
        agent_without_local_password(&db, "vera.lind@example.com").await;
        for password in ["", "any password at all"] {
            assert!(
                sign_in(&db, "vera.lind@example.com", password, now())
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_sessions")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(sessions, 0);
    }

    /// No local password is kept as no hash at all, never as an empty one.
    #[sqlx::test]
    async fn the_database_keeps_no_empty_password(db: PgPool) {
        let empty = sqlx::query(
            "INSERT INTO agents (id, email, name, password_hash, role_id)
             VALUES (gen_random_uuid(), 'bo@helpdesk.test', 'Bo', '',
                     (SELECT id FROM roles WHERE is_default))",
        )
        .execute(&db)
        .await;
        assert!(empty.is_err());
    }

    #[sqlx::test]
    async fn a_local_password_opens_a_session_opened_with_it(db: PgPool) {
        crate::agents::add(
            &db,
            crate::passwords::turn_for_tests().await,
            Recording::command_line(),
            "ada@helpdesk.test",
            "Ada",
            None,
            Some("nine quiet boats at dawn"),
        )
        .await
        .unwrap();
        let token = sign_in(&db, "ada@helpdesk.test", "nine quiet boats at dawn", now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(opened_with(&db, &token).await, "password");
    }

    /// A sign-in whose password is checked as local sign-in goes off opens no session, and says
    /// why rather than failing.
    #[sqlx::test]
    async fn a_local_password_opens_no_session_once_local_sign_in_is_off(db: PgPool) {
        crate::agents::add(
            &db,
            crate::passwords::turn_for_tests().await,
            Recording::command_line(),
            "ada@helpdesk.test",
            "Ada",
            None,
            Some("nine quiet boats at dawn"),
        )
        .await
        .unwrap();
        // As the switch does, between the core's look at the setting and the session.
        sqlx::query("UPDATE installation_settings SET local_sign_in = false")
            .execute(&db)
            .await
            .unwrap();
        let refused = sign_in(&db, "ada@helpdesk.test", "nine quiet boats at dawn", now()).await;
        assert!(
            matches!(&refused, Err(e) if e.is::<crate::local_sign_in::Off>()),
            "{refused:?}"
        );
    }
}
