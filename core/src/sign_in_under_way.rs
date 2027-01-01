//! A sign-in under way (docs/domain-rules.md, "Signing in"): the right password with steps left opens no
//! session but one of these, with a cookie of its own that serves only for what is left. The session opens
//! once nothing is, so that no other route knows of the steps.

use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::{self, token_hash};
use crate::error::{Error, Result};
use crate::passwords::{Owner, PasswordRefused, Turn};
use crate::security_record::{self, Concerned, Recording, SignInMethod, What, Written};

/// Name of the cookie that carries the token of a sign-in under way.
pub const COOKIE: &str = "hd_sign_in";

/// How long a sign-in lasts from its password to its last step.
const LASTS: Duration = Duration::minutes(10);

/// How many times the steps of one sign-in are tried: more than anyone needs to find a password the rule
/// takes, few enough that the work each asks for has an end. Whoever goes on signs in again.
const MOST_TRIES: i32 = 20;

/// What is left to do before the agent is signed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignInStep {
    /// To choose a password of one's own, in place of the one given by another agent or from the command
    /// line.
    ChoosePassword,
}

/// Where a sign-in has got to after its password or a step.
#[derive(Debug)]
pub enum SignIn {
    /// Nothing is left: the session is open, and this is its token.
    Completed(String),
    /// `step` is next, for whoever has the `token` of the sign-in under way.
    UnderWay { token: String, step: SignInStep },
}

/// Goes on with the sign-in of `agent`, whom `tx` holds and whose password was right at `began_at`: opens
/// the session, with its entry in the security record, or else a sign-in under way for the step that is
/// next. The one place that opens a session after a password. Returns the entry too, to log once `tx` is
/// committed.
pub async fn go_on(
    tx: &mut PgConnection,
    recording: Recording<'_>,
    agent: Uuid,
    began_at: OffsetDateTime,
    now: OffsetDateTime,
) -> anyhow::Result<(SignIn, Option<Written>)> {
    let Some(step) = next_step(&mut *tx, agent).await? else {
        let method = SignInMethod::Password;
        let (token, entry) = auth::open_session(tx, recording, agent, method, None, now).await?;
        return Ok((SignIn::Completed(token), Some(entry)));
    };
    let token = crate::secret::random();
    sqlx::query(
        "INSERT INTO agent_sign_ins_under_way (token_hash, agent_id, began_at) VALUES ($1, $2, $3)",
    )
    .bind(token_hash(&token))
    .bind(agent)
    .bind(began_at)
    .execute(tx)
    .await
    .map_err(crate::local_sign_in::refused_when_off)?;
    Ok((SignIn::UnderWay { token, step }, None))
}

/// The step that `agent`, whom the caller holds, has to do next.
async fn next_step(db: &mut PgConnection, agent: Uuid) -> sqlx::Result<Option<SignInStep>> {
    let to_replace: bool =
        sqlx::query_scalar("SELECT password_to_replace FROM agents WHERE id = $1")
            .bind(agent)
            .fetch_one(db)
            .await?;
    Ok(to_replace.then_some(SignInStep::ChoosePassword))
}

/// Counts a try at a step of the sign-in under way that `token` opens, before the work it asks for. `false`
/// when there is none any more: it ended, or was tried too many times.
pub async fn count_try(db: &PgPool, token: &str, now: OffsetDateTime) -> sqlx::Result<bool> {
    let counted = sqlx::query(
        "UPDATE agent_sign_ins_under_way SET tries = tries + 1
         WHERE token_hash = $1 AND began_at > $2 AND tries < $3",
    )
    .bind(token_hash(token))
    .bind(now - LASTS)
    .bind(MOST_TRIES)
    .execute(db)
    .await?;
    Ok(counted.rows_affected() == 1)
}

/// What choosing a password came to.
pub struct Chosen {
    pub sign_in: SignIn,
    /// The e-mail address of the agent's account.
    pub account: String,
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
    let hash = turn.hash(db, owner, new).await?;
    if turn.matches(new, given.as_deref()).await? {
        return Err(PasswordRefused::SameAsGiven.into());
    }
    drop(turn);

    let mut tx = db.begin().await?;
    let still_theirs = sqlx::query(
        "SELECT 1 FROM agents
         WHERE id = $1 AND password_hash = $2 AND password_to_replace AND deactivated_at IS NULL
         FOR NO KEY UPDATE",
    )
    .bind(agent)
    .bind(&given)
    .fetch_optional(&mut *tx)
    .await?;
    if still_theirs.is_none() {
        return Err(Error::SessionEnded);
    }
    // Before the sign-in under way, which the switch takes after the setting.
    let local_sign_in: bool =
        sqlx::query_scalar("SELECT local_sign_in FROM installation_settings FOR SHARE")
            .fetch_one(&mut *tx)
            .await?;
    if !local_sign_in {
        return Err(Error::SessionEnded);
    }
    let began_at: Option<OffsetDateTime> = sqlx::query_scalar(
        "DELETE FROM agent_sign_ins_under_way
         WHERE token_hash = $1 AND agent_id = $2 AND began_at > $3
         RETURNING began_at",
    )
    .bind(token_hash(token))
    .bind(agent)
    .bind(now - LASTS)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(began_at) = began_at else {
        return Err(Error::SessionEnded);
    };
    // The database ends the others under way with the password they began with (migration 0107).
    sqlx::query("UPDATE agents SET password_hash = $2, password_to_replace = false WHERE id = $1")
        .bind(agent)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM agent_sessions WHERE agent_id = $1")
        .bind(agent)
        .execute(&mut *tx)
        .await?;
    let changed = {
        let by = &recording.by.as_agent(agent);
        let recording = Recording { by, ..recording };
        let account = Concerned::of_agent(&mut *tx, agent).await?;
        security_record::write(&mut *tx, recording, What::AgentPasswordChanged, &account).await?
    };
    let (sign_in, signed_in) = go_on(&mut tx, recording, agent, began_at, now).await?;
    tx.commit().await?;
    security_record::log(std::iter::once(changed).chain(signed_in));
    Ok(Chosen {
        sign_in,
        account: email,
    })
}

/// Ends the sign-in under way that `token` opens, when whoever began it leaves it.
pub async fn leave(db: &PgPool, token: &str) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM agent_sign_ins_under_way WHERE token_hash = $1")
        .bind(token_hash(token))
        .execute(db)
        .await?;
    Ok(())
}

/// Deletes those whose time has passed; rows another request holds go with a later call. A failure is only
/// logged.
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
}
