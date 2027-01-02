//! A sign-in under way (docs/domain-rules.md, "Signing in"): the right password with steps left opens no
//! session but one of these, with a cookie of its own that serves only for what is left. The session opens
//! once nothing is, so that no other route knows of the steps.

use serde::Serialize;
use sqlx::{PgConnection, PgExecutor, PgPool};
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::agents;
use crate::auth::{self, token_hash};
use crate::error::{Error, Result, rule};
use crate::installation_key::InstallationKey;
use crate::known_browsers::{self, Marks};
use crate::passwords::{Owner, Turn};
use crate::security_record::{self, Recording, SignInMethod, What, Written};
use crate::two_step_sign_in::{self, Asked};

/// Name of the cookie that carries the token of a sign-in under way.
pub const COOKIE: &str = "hd_sign_in";

/// How long a sign-in lasts from its password to its last step.
const LASTS: Duration = Duration::minutes(10);

/// How many times an agent's steps are tried within [`LASTS`], over all their sign-ins under way: more than
/// anyone needs to find a password the rule takes, few enough that the work each asks for has an end,
/// however many sign-ins are begun.
const MOST_TRIES: i32 = 20;

/// What is left to do before the agent is signed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignInStep {
    /// To give a code of the authenticator app, or a recovery code.
    GiveCode,
    /// To choose a password of one's own, in place of the one given by another agent or from the command
    /// line.
    ChoosePassword,
}

/// Where a sign-in has got to after its password or a step.
#[derive(Debug)]
pub enum SignIn {
    /// Nothing is left: the session that `token` opens is open, and the browser is a known one of the agent,
    /// with `marks` from now on.
    Completed { token: String, marks: Marks },
    /// `step` is next, for whoever has the `token` of the sign-in under way.
    UnderWay { token: String, step: SignInStep },
}

/// How far a sign-in has got.
#[derive(Debug, Clone, Copy, sqlx::FromRow)]
pub struct Progress {
    /// When its password was right.
    began_at: OffsetDateTime,
    /// Whether a code of two-step sign-in was taken since.
    code_given: bool,
}

impl Progress {
    /// Of a sign-in whose password is right, at `now`.
    pub fn of_the_password(now: OffsetDateTime) -> Progress {
        Progress {
            began_at: now,
            code_given: false,
        }
    }
}

/// Goes on with the sign-in of `agent`, whom `tx` holds, which has got as far as `progress`: opens the session,
/// with its entry in the security record, and makes the browser, which has `marks`, a known one, or else opens a
/// sign-in under way for the step that is next. The one place that opens a session after a password. Returns the
/// entry too, to log once `tx` is committed.
pub async fn go_on(
    tx: &mut PgConnection,
    recording: Recording<'_>,
    agent: Uuid,
    marks: &Marks,
    progress: Progress,
    now: OffsetDateTime,
) -> anyhow::Result<(SignIn, Option<Written>)> {
    let Some(step) = next_step(&mut *tx, agent, progress).await? else {
        let method = SignInMethod::Password;
        let (token, entry) =
            auth::open_session(&mut *tx, recording, agent, method, None, now).await?;
        let marks = known_browsers::mark(tx, agent, marks, now).await?;
        return Ok((SignIn::Completed { token, marks }, Some(entry)));
    };
    let token = crate::secret::random();
    sqlx::query(
        "INSERT INTO agent_sign_ins_under_way (token_hash, agent_id, began_at, code_given)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(token_hash(&token))
    .bind(agent)
    .bind(progress.began_at)
    .bind(progress.code_given)
    .execute(tx)
    .await
    .map_err(crate::local_sign_in::refused_when_off)?;
    Ok((SignIn::UnderWay { token, step }, None))
}

/// The step that `agent` has to do next in a sign-in that has got as far as `progress`. The code comes first:
/// before it, whoever has only the password changes nothing.
async fn next_step(
    db: &mut PgConnection,
    agent: Uuid,
    progress: Progress,
) -> sqlx::Result<Option<SignInStep>> {
    if !progress.code_given && two_step_sign_in::standing(&mut *db, agent).await?.on() {
        return Ok(Some(SignInStep::GiveCode));
    }
    let to_replace: bool =
        sqlx::query_scalar("SELECT password_to_replace FROM agents WHERE id = $1")
            .bind(agent)
            .fetch_one(db)
            .await?;
    Ok(to_replace.then_some(SignInStep::ChoosePassword))
}

/// Whether a step can be tried.
pub enum Try {
    Counted,
    /// There is no sign-in under way any more.
    Ended,
    /// The agent's steps were tried too many times, and are again after `retry_after`.
    TooMany {
        retry_after: std::time::Duration,
    },
}

/// Counts a try at a step of the sign-in under way that `token` opens, before the work it asks for. Each
/// step does, whichever it is, once [`require_next`] has said that it is its turn. Only whoever has given
/// the right password has a token to try with, and a change of the password forgets the tries
/// (migration 0107), unless it is chosen with a link: nobody else can keep the agent out.
pub async fn count_try(db: &PgPool, token: &str, now: OffsetDateTime) -> sqlx::Result<Try> {
    let agent: Option<Uuid> = sqlx::query_scalar(
        "SELECT agent_id FROM agent_sign_ins_under_way WHERE token_hash = $1 AND began_at > $2",
    )
    .bind(token_hash(token))
    .bind(now - LASTS)
    .fetch_optional(db)
    .await?;
    let Some(agent) = agent else {
        return Ok(Try::Ended);
    };
    // One statement, which two tries at once take one after the other.
    let counted = sqlx::query(
        "INSERT INTO agent_sign_in_tries AS t (agent_id, since, tries)
         SELECT id, $2, 1 FROM agents WHERE id = $1
         ON CONFLICT (agent_id) DO UPDATE
         SET since = CASE WHEN t.since > $3 THEN t.since ELSE excluded.since END,
             tries = CASE WHEN t.since > $3 THEN t.tries + 1 ELSE 1 END
         WHERE t.since <= $3 OR t.tries < $4",
    )
    .bind(agent)
    .bind(now)
    .bind(now - LASTS)
    .bind(MOST_TRIES)
    .execute(db)
    .await?;
    if counted.rows_affected() == 1 {
        return Ok(Try::Counted);
    }
    let since: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT since FROM agent_sign_in_tries WHERE agent_id = $1")
            .bind(agent)
            .fetch_optional(db)
            .await?;
    let left = since.map_or(Duration::ZERO, |since| since + LASTS - now);
    Ok(Try::TooMany {
        retry_after: left.try_into().unwrap_or_default(),
    })
}

/// The tries at an agent's steps, from [`set_aside_tries`] to [`put_back_tries`].
pub(crate) struct Tries {
    since: OffsetDateTime,
    tries: i32,
}

/// The tries counted for `agent`, whom `tx` holds, before their password changes, which forgets them
/// (migration 0107). Nobody counts another until `tx` ends.
pub(crate) async fn set_aside_tries(
    tx: &mut PgConnection,
    agent: Uuid,
    now: OffsetDateTime,
) -> sqlx::Result<Tries> {
    // Also where there are none, so that there is a row to hold.
    let (since, tries) = sqlx::query_as(
        "INSERT INTO agent_sign_in_tries AS t (agent_id, since, tries) VALUES ($1, $2, 0)
         ON CONFLICT (agent_id) DO UPDATE SET tries = t.tries
         RETURNING since, tries",
    )
    .bind(agent)
    .bind(now)
    .fetch_one(tx)
    .await?;
    Ok(Tries { since, tries })
}

/// Counts for `agent` the tries set aside, now that their password has changed.
pub(crate) async fn put_back_tries(
    tx: &mut PgConnection,
    agent: Uuid,
    Tries { since, tries }: Tries,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO agent_sign_in_tries (agent_id, since, tries) SELECT $1, $2, $3 WHERE $3 > 0",
    )
    .bind(agent)
    .bind(since)
    .bind(tries)
    .execute(tx)
    .await?;
    Ok(())
}

/// The agent whose sign-in under way `token` opens, when `step` is the one that is next. Every step asks before it counts a try or a failure, so that one out of its turn is refused
/// and counts for nothing; [`hold`] asks again, as it does the step.
pub async fn require_next(
    db: &PgPool,
    token: &str,
    step: SignInStep,
    now: OffsetDateTime,
) -> Result<Uuid> {
    let mut db = db.acquire().await?;
    let found: Option<(Uuid, OffsetDateTime, bool)> = sqlx::query_as(
        "SELECT agent_id, began_at, code_given FROM agent_sign_ins_under_way
         WHERE token_hash = $1 AND began_at > $2",
    )
    .bind(token_hash(token))
    .bind(now - LASTS)
    .fetch_optional(&mut *db)
    .await?;
    let (agent, began_at, code_given) = found.ok_or(Error::SessionEnded)?;
    let progress = Progress {
        began_at,
        code_given,
    };
    let next = next_step(&mut db, agent, progress).await?;
    its_turn(next, step)?;
    Ok(agent)
}

/// Refuses `step` unless it is the one that is `next`.
fn its_turn(next: Option<SignInStep>, step: SignInStep) -> Result<()> {
    match next {
        Some(next) if next == step => Ok(()),
        Some(SignInStep::GiveCode) => {
            rule("the sign-in asks for a code of the authenticator app, or a recovery code, first")
        }
        Some(SignInStep::ChoosePassword) => {
            rule("the code was given already: the sign-in asks for a password of your own")
        }
        None => Err(Error::SessionEnded),
    }
}

/// A sign-in under way that a transaction holds, with its agent.
struct Held {
    progress: Progress,
    password: Option<String>,
}

/// Holds the sign-in under way of `agent` that `token` opens, for its step `step`. Refused as ended when it is
/// no longer under way, judged with the agent held, and as not its turn when another step is next.
async fn hold(
    tx: &mut PgConnection,
    agent: Uuid,
    token: &str,
    step: SignInStep,
    now: OffsetDateTime,
) -> Result<Held> {
    let password: Option<Option<String>> = sqlx::query_scalar(
        "SELECT password_hash FROM agents WHERE id = $1 AND deactivated_at IS NULL
         FOR NO KEY UPDATE",
    )
    .bind(agent)
    .fetch_optional(&mut *tx)
    .await?;
    let password = password.ok_or(Error::SessionEnded)?;
    // Before the sign-in under way, which the switch takes after the setting.
    let local_sign_in: bool =
        sqlx::query_scalar("SELECT local_sign_in FROM installation_settings FOR SHARE")
            .fetch_one(&mut *tx)
            .await?;
    if !local_sign_in {
        return Err(Error::SessionEnded);
    }
    let progress: Option<Progress> = sqlx::query_as(
        "SELECT began_at, code_given FROM agent_sign_ins_under_way
         WHERE token_hash = $1 AND agent_id = $2 AND began_at > $3 FOR UPDATE",
    )
    .bind(token_hash(token))
    .bind(agent)
    .bind(now - LASTS)
    .fetch_optional(&mut *tx)
    .await?;
    let progress = progress.ok_or(Error::SessionEnded)?;
    its_turn(next_step(tx, agent, progress).await?, step)?;
    Ok(Held { progress, password })
}

/// What taking a code came to.
pub struct CodeTaken {
    pub sign_in: SignIn,
    /// How many recovery codes are left, when it was one.
    pub recovery_codes_left: Option<i64>,
    /// Whether the codes of the agent's app can be checked.
    pub key_works: bool,
}

/// Goes on with the sign-in under way of the agent `token` opens once `code`, of their authenticator app or a
/// recovery code, is taken. `None` when it is not one to take, which leaves the sign-in as it is. Of two
/// requests at once with the same code, or in the same sign-in, only one has it taken.
pub async fn give_code(
    db: &PgPool,
    key: &InstallationKey,
    recording: Recording<'_>,
    token: &str,
    marks: &Marks,
    code: &str,
    now: OffsetDateTime,
) -> Result<Option<CodeTaken>> {
    let agent = require_next(db, token, SignInStep::GiveCode, now).await?;
    let mut tx = db.begin().await?;
    let held = hold(&mut tx, agent, token, SignInStep::GiveCode, now).await?;
    let taken = {
        let by = &recording.by.as_agent(agent);
        let asked = Asked {
            recording: Recording { by, ..recording },
            key,
            now,
        };
        two_step_sign_in::take_code(&mut tx, asked, agent, code).await?
    };
    let Some(taken) = taken else {
        return Ok(None);
    };
    end(&mut *tx, token).await?;
    let progress = Progress {
        code_given: true,
        ..held.progress
    };
    let (sign_in, signed_in) = go_on(&mut tx, recording, agent, marks, progress, now).await?;
    tx.commit().await?;
    security_record::log(taken.entry.into_iter().chain(signed_in));
    Ok(Some(CodeTaken {
        sign_in,
        recovery_codes_left: taken.recovery_codes_left,
        key_works: taken.key_works,
    }))
}

/// What choosing a password came to.
pub struct Chosen {
    pub sign_in: SignIn,
    pub agent: Uuid,
}

/// Replaces the password given to the agent whose sign-in under way `token` opens with `new`, which the
/// rule must take and is not the one given, and goes on with the sign-in; the agent's sessions, opened
/// through the identity provider, end as with any change of the password. Refused as ended when the sign-in
/// is no longer under way, judged with the agent held: of two requests at once only one finds it.
pub async fn choose_password(
    db: &PgPool,
    turn: Turn,
    recording: Recording<'_>,
    token: &str,
    marks: &Marks,
    new: &str,
    now: OffsetDateTime,
) -> Result<Chosen> {
    let row: Option<(Uuid, String, String, Option<String>)> = sqlx::query_as(
        "SELECT a.id, a.name, a.email, a.password_hash
         FROM agent_sign_ins_under_way u JOIN agents a ON a.id = u.agent_id
         WHERE u.token_hash = $1 AND u.began_at > $2",
    )
    .bind(token_hash(token))
    .bind(now - LASTS)
    .fetch_optional(db)
    .await?;
    let Some((agent, name, email, given)) = row else {
        return Err(Error::SessionEnded);
    };
    let owner = Owner {
        name: &name,
        email: &email,
    };
    let hash = agents::hash_of_chosen(db, &turn, owner, new, given.as_deref()).await?;
    drop(turn);

    let mut tx = db.begin().await?;
    let held = hold(&mut tx, agent, token, SignInStep::ChoosePassword, now).await?;
    if held.password != given {
        return Err(Error::SessionEnded);
    }
    end(&mut *tx, token).await?;
    // The database ends the others under way with the password they began with (migration 0107).
    let changed = {
        let by = &recording.by.as_agent(agent);
        let recording = Recording { by, ..recording };
        let what = What::AgentPasswordChanged;
        agents::keep_chosen_password(&mut tx, recording, agent, &hash, what, None).await?
    };
    let (sign_in, signed_in) = go_on(&mut tx, recording, agent, marks, held.progress, now).await?;
    tx.commit().await?;
    security_record::log(std::iter::once(changed).chain(signed_in));
    Ok(Chosen { sign_in, agent })
}

/// Ends the sign-in under way that `token` opens, when whoever began it leaves it.
pub async fn leave(db: &PgPool, token: &str) -> sqlx::Result<()> {
    end(db, token).await
}

async fn end(db: impl PgExecutor<'_>, token: &str) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM agent_sign_ins_under_way WHERE token_hash = $1")
        .bind(token_hash(token))
        .execute(db)
        .await?;
    Ok(())
}

/// Ends them all, in `tx`, which switches local sign-in off and ends the sessions after them, as whoever
/// changes a password does.
pub async fn end_all(tx: &mut PgConnection) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM agent_sign_ins_under_way")
        .execute(tx)
        .await?;
    Ok(())
}

/// Ends the sign-in under way, if any, that a browser had as `token`, once another sign-in of that browser
/// has got as far or further. A failure is only logged: the other is there, and the one before ends on its
/// own.
pub async fn replaced(db: &PgPool, token: Option<&str>) {
    let Some(token) = token else { return };
    if let Err(error) = leave(db, token).await {
        tracing::warn!(%error, "ending the sign-in under way that another took the place of");
    }
}

/// Deletes those whose time has passed, and the tries that no longer count; rows another request holds go
/// with a later call. A failure is only logged.
pub async fn forget_ended(db: &PgPool, now: OffsetDateTime) {
    let deleted = sqlx::query(
        "DELETE FROM agent_sign_ins_under_way WHERE token_hash IN (
             SELECT token_hash FROM agent_sign_ins_under_way WHERE began_at <= $1
             LIMIT 1000 FOR UPDATE SKIP LOCKED)",
    )
    .bind(now - LASTS)
    .execute(db)
    .await;
    if let Err(error) = deleted {
        tracing::warn!(%error, "deleting ended sign-ins under way");
    }
    let forgotten = sqlx::query(
        "DELETE FROM agent_sign_in_tries WHERE agent_id IN (
             SELECT agent_id FROM agent_sign_in_tries WHERE since <= $1
             LIMIT 1000 FOR UPDATE SKIP LOCKED)",
    )
    .bind(now - LASTS)
    .execute(db)
    .await;
    if let Err(error) = forgotten {
        tracing::warn!(%error, "deleting the tries of ended sign-ins under way");
    }
}
