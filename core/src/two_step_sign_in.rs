//! Two-step sign-in (docs/domain-rules.md, "Signing in"; ADR 0024): an agent sets up an authenticator app from
//! their account, and from then on gives a code of it, or a recovery code, at every sign-in with a password.
//! When the code is asked for is for [`crate::sign_in_under_way`] to say; which codes an app shows, for
//! [`crate::authenticator_app`].

use std::fmt;

use sqlx::{PgConnection, PgExecutor, PgPool, Postgres, Transaction};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::agents::{no_local_password, require_session, write_entry_of_agent};
use crate::auth::token_hash;
use crate::authenticator_app::{self, AppKey, base32, random_bytes};
use crate::error::{Error, Result};
use crate::installation_key::{InstallationKey, SecretOf, State};
use crate::passwords::Turn;
use crate::security_record::{Recording, What, Written};

/// How long setting up an app may take, from its password to the confirmation.
const SETUP_LASTS: Duration = Duration::minutes(30);

/// How many recovery codes an agent is given.
const RECOVERY_CODES: usize = 10;
/// The random bytes of each: enough that its hash gives nothing away, as a session's token does not.
const RECOVERY_CODE_BYTES: usize = 10;

/// What the app calls the account of a help desk that has not said its name.
const NAMELESS_HELP_DESK: &str = "Help desk";

/// Why two-step sign-in is not set up, or a code not taken: each has a code in the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TwoStepRefused {
    /// The agent has it already.
    AlreadyOn,
    /// The core has not the installation's key, which the app's is encrypted with.
    NoWorkingKey,
    /// The one being set up is no longer there: its time has passed, or another was begun after it.
    SetupEnded,
    /// The code is not one the app shows now, or was taken already, or is no recovery code left.
    WrongCode,
    /// The key that the app's is encrypted with is missing or is another one: no code of the app can be checked.
    AppCodesNotChecked,
}

impl fmt::Display for TwoStepRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TwoStepRefused::AlreadyOn => "you have two-step sign-in already: nothing was changed",
            TwoStepRefused::NoWorkingKey => {
                "two-step sign-in cannot be set up now, as the help desk's installation has not its key: \
                 tell whoever runs the help desk"
            }
            TwoStepRefused::SetupEnded => {
                "this setup has ended, as it does after 30 minutes or when another is begun: nothing was \
                 turned on; begin again"
            }
            TwoStepRefused::WrongCode => "the code is wrong, or was used already",
            TwoStepRefused::AppCodesNotChecked => {
                "the codes of the app cannot be checked now, as the help desk's installation has not the key it \
                 had: use a recovery code, if you have one left, and tell whoever runs the help desk"
            }
        })
    }
}

impl From<TwoStepRefused> for Error {
    fn from(why: TwoStepRefused) -> Error {
        Error::TwoStep(why)
    }
}

/// How two-step sign-in is for an agent.
pub struct Standing {
    pub on: bool,
    pub recovery_codes_left: i64,
}

pub async fn standing(db: impl PgExecutor<'_>, agent: Uuid) -> sqlx::Result<Standing> {
    let (on, recovery_codes_left) = sqlx::query_as(
        "SELECT EXISTS (SELECT FROM agent_sign_in_methods WHERE agent_id = $1),
                (SELECT count(*) FROM agent_recovery_codes WHERE agent_id = $1)",
    )
    .bind(agent)
    .fetch_one(db)
    .await?;
    Ok(Standing {
        on,
        recovery_codes_left,
    })
}

/// Whether the core has the key it needs for the codes of `agent`: the one their app's is encrypted with, or the
/// installation's to set one up.
pub async fn key_works(db: &PgPool, key: &InstallationKey, agent: Uuid) -> sqlx::Result<bool> {
    let app: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT app_key FROM agent_sign_in_methods
         WHERE agent_id = $1 AND method = 'authenticator_app'",
    )
    .bind(agent)
    .fetch_optional(db)
    .await?;
    match app {
        Some(encrypted) => Ok(decrypt(key, agent, &encrypted).is_some()),
        None => Ok(key.state(db).await? == State::Working),
    }
}

/// Refuses an agent who cannot set it up, before their password is asked for anything.
pub async fn require_not_on(db: &PgPool, key: &InstallationKey, agent: Uuid) -> Result<()> {
    if standing(db, agent).await?.on {
        return Err(TwoStepRefused::AlreadyOn.into());
    }
    if !key_works(db, key, agent).await? {
        return Err(TwoStepRefused::NoWorkingKey.into());
    }
    Ok(())
}

/// An app being set up, shown once.
pub struct Setup {
    pub id: Uuid,
    pub key: AppKey,
    /// What the QR code says.
    pub address: String,
}

/// Holds the agent who asks, whose session must still be there, and returns them with the hash of their
/// password. Whatever they set up is taken after.
async fn hold(
    tx: &mut Transaction<'_, Postgres>,
    recording: Recording<'_>,
) -> Result<(Uuid, Option<String>)> {
    let agent = recording.by.require_agent("set up two-step sign-in")?;
    let password: Option<String> =
        sqlx::query_scalar("SELECT password_hash FROM agents WHERE id = $1 FOR NO KEY UPDATE")
            .bind(agent)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(Error::NotFound("agent"))?;
    require_session(tx, agent, session_of(recording)?).await?;
    Ok((agent, password))
}

/// The hash of the token of the session that the agent asks from, which a setup is of.
fn session_of(recording: Recording<'_>) -> Result<&[u8]> {
    recording.by.session().ok_or(Error::SessionEnded)
}

/// Begins to set up an app for the agent who asks, in place of the one they had begun in this session. Nothing
/// is on yet. `None` when `password` is not theirs.
pub async fn begin(
    db: &PgPool,
    turn: Turn,
    recording: Recording<'_>,
    key: &InstallationKey,
    password: &str,
    now: OffsetDateTime,
) -> Result<Option<Setup>> {
    let agent = recording.by.require_agent("set up two-step sign-in")?;
    let (email, kept): (String, Option<String>) =
        sqlx::query_as("SELECT email, password_hash FROM agents WHERE id = $1")
            .bind(agent)
            .fetch_one(db)
            .await?;
    if kept.is_none() {
        return Err(no_local_password());
    }
    let right = turn.matches(password, kept.as_deref()).await?;
    drop(turn);
    if !right {
        return Ok(None);
    }
    let issuer: Option<String> =
        sqlx::query_scalar("SELECT name FROM customers WHERE is_help_desk")
            .fetch_optional(db)
            .await?;

    let mut tx = db.begin().await?;
    let (_, password_now) = hold(&mut tx, recording).await?;
    if password_now != kept {
        return Ok(None);
    }
    if standing(&mut *tx, agent).await?.on {
        return Err(TwoStepRefused::AlreadyOn.into());
    }
    let session = session_of(recording)?;
    sqlx::query("DELETE FROM agent_app_setups WHERE session_token_hash = $1")
        .bind(session)
        .execute(&mut *tx)
        .await?;
    let app = AppKey::random()?;
    let setup = Setup {
        id: Uuid::new_v4(),
        address: app.address(issuer.as_deref().unwrap_or(NAMELESS_HELP_DESK), &email),
        key: app,
    };
    let encrypted = encrypt(&mut tx, key, agent, &setup.key).await?;
    sqlx::query(
        "INSERT INTO agent_app_setups (session_token_hash, id, app_key, began_at)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(session)
    .bind(setup.id)
    .bind(encrypted)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(setup))
}

async fn encrypt(
    tx: &mut PgConnection,
    key: &InstallationKey,
    agent: Uuid,
    app: &AppKey,
) -> Result<Vec<u8>> {
    let encrypted = key.encrypt(tx, SecretOf::agents_app(agent), app.bytes());
    encrypted.await.map_err(|error| match error {
        // What it says to do is for whoever runs the core, who reads it in the log and in Administration.
        Error::Rule(_) => TwoStepRefused::NoWorkingKey.into(),
        error => error,
    })
}

fn decrypt(key: &InstallationKey, agent: Uuid, encrypted: &[u8]) -> Option<AppKey> {
    let app = key.decrypt(SecretOf::agents_app(agent), encrypted);
    app.ok().map(AppKey::from_bytes)
}

/// Proves the app of the setup `id` with the `code` it shows, and gives the recovery codes to keep, which are
/// not shown again. Another code of the app gives others, in place of those before. Nothing is on yet.
pub async fn prove(
    db: &PgPool,
    recording: Recording<'_>,
    key: &InstallationKey,
    id: Uuid,
    code: &str,
    now: OffsetDateTime,
) -> Result<Vec<String>> {
    let mut tx = db.begin().await?;
    let (agent, _) = hold(&mut tx, recording).await?;
    let session = session_of(recording)?;
    let setup: Option<(Vec<u8>, Option<i64>)> = sqlx::query_as(
        "SELECT app_key, last_step FROM agent_app_setups
         WHERE session_token_hash = $1 AND id = $2 AND began_at > $3",
    )
    .bind(session)
    .bind(id)
    .bind(now - SETUP_LASTS)
    .fetch_optional(&mut *tx)
    .await?;
    let (encrypted, last) = setup.ok_or(TwoStepRefused::SetupEnded)?;
    let app = decrypt(key, agent, &encrypted).ok_or(TwoStepRefused::NoWorkingKey)?;
    let step = authenticator_app::typed(code)
        .and_then(|code| app.step_of(code, now, last))
        .ok_or(TwoStepRefused::WrongCode)?;
    let codes = (0..RECOVERY_CODES)
        .map(|_| Ok(base32(&random_bytes::<RECOVERY_CODE_BYTES>()?)))
        .collect::<anyhow::Result<Vec<String>>>()?;
    let hashes: Vec<Vec<u8>> = codes.iter().map(|code| token_hash(code)).collect();
    sqlx::query(
        "UPDATE agent_app_setups SET last_step = $2, recovery_code_hashes = $3
         WHERE session_token_hash = $1",
    )
    .bind(session)
    .bind(step)
    .bind(hashes)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(codes.iter().map(|code| in_groups(code)).collect())
}

/// Turns two-step sign-in on with the app of the setup `id`, once the agent has proved it and says that they
/// have the recovery codes. Their other sessions end, and their sign-ins under way, which began without it.
pub async fn confirm(
    db: &PgPool,
    recording: Recording<'_>,
    key: &InstallationKey,
    id: Uuid,
    now: OffsetDateTime,
) -> Result<()> {
    let mut tx = db.begin().await?;
    let (agent, password) = hold(&mut tx, recording).await?;
    if password.is_none() {
        return Err(no_local_password());
    }
    if standing(&mut *tx, agent).await?.on {
        return Err(TwoStepRefused::AlreadyOn.into());
    }
    let session = session_of(recording)?;
    let setup: Option<(Vec<u8>, i64, Vec<Vec<u8>>)> = sqlx::query_as(
        "SELECT app_key, last_step, recovery_code_hashes FROM agent_app_setups
         WHERE session_token_hash = $1 AND id = $2 AND began_at > $3 AND last_step IS NOT NULL",
    )
    .bind(session)
    .bind(id)
    .bind(now - SETUP_LASTS)
    .fetch_optional(&mut *tx)
    .await?;
    let (encrypted, last_step, recovery_codes) = setup.ok_or(TwoStepRefused::SetupEnded)?;
    let app = decrypt(key, agent, &encrypted).ok_or(TwoStepRefused::NoWorkingKey)?;

    sqlx::query("DELETE FROM agent_sign_ins_under_way WHERE agent_id = $1")
        .bind(agent)
        .execute(&mut *tx)
        .await?;
    // With what was being set up in them.
    sqlx::query("DELETE FROM agent_sessions WHERE agent_id = $1 AND token_hash <> $2")
        .bind(agent)
        .bind(session)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM agent_app_setups WHERE session_token_hash = $1")
        .bind(session)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO agent_recovery_codes (agent_id, code_hash) SELECT $1, unnest($2::bytea[])",
    )
    .bind(agent)
    .bind(recovery_codes)
    .execute(&mut *tx)
    .await?;
    let entry = write_entry_of_agent(&mut tx, recording, What::AgentTwoStepSetUp, agent).await?;
    // Encrypted anew, so that it is with the key in use now: another may have taken its place meanwhile.
    let encrypted = encrypt(&mut tx, key, agent, &app).await?;
    sqlx::query(
        "INSERT INTO agent_sign_in_methods (id, agent_id, method, set_up_at, app_key, last_step)
         VALUES ($1, $2, 'authenticator_app', $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(agent)
    .bind(now)
    .bind(encrypted)
    .bind(last_step)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    entry.log();
    Ok(())
}

/// Refuses `code` when it is one of the app of `agent` and the core has not the key that it is checked with. A
/// sign-in asks before it counts anything: what cannot be checked is neither a try nor a failure, and leaves the
/// agent's tries to their recovery codes.
pub async fn require_checkable(
    db: &PgPool,
    key: &InstallationKey,
    agent: Uuid,
    code: &str,
) -> Result<()> {
    if authenticator_app::typed(code).is_some() && !key_works(db, key, agent).await? {
        return Err(TwoStepRefused::AppCodesNotChecked.into());
    }
    Ok(())
}

/// A code taken at a sign-in.
pub struct Taken {
    /// How many recovery codes are left, when it was one.
    pub recovery_codes_left: Option<i64>,
    /// Whether the codes of the agent's app can be checked, as [`key_works`] says.
    pub key_works: bool,
    /// The entry of a recovery code.
    pub entry: Option<Written>,
}

/// Takes `code`, of the app of `agent`, whom `tx` holds, or a recovery code of theirs: neither is taken again
/// once `tx` is committed. `None` when it is not one to take. `recording` is by the agent, as they sign in.
pub async fn take_code(
    tx: &mut Transaction<'_, Postgres>,
    recording: Recording<'_>,
    key: &InstallationKey,
    agent: Uuid,
    code: &str,
    now: OffsetDateTime,
) -> Result<Option<Taken>> {
    let app: Option<(Uuid, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT id, app_key, last_step FROM agent_sign_in_methods
         WHERE agent_id = $1 AND method = 'authenticator_app' FOR NO KEY UPDATE",
    )
    .bind(agent)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((method, encrypted, last)) = app else {
        return Ok(None);
    };
    let app = decrypt(key, agent, &encrypted);
    let Some(code_of_app) = authenticator_app::typed(code) else {
        return take_recovery_code(tx, recording, agent, code, app.is_some()).await;
    };
    let app = app.ok_or(TwoStepRefused::AppCodesNotChecked)?;
    let Some(step) = app.step_of(code_of_app, now, Some(last)) else {
        return Ok(None);
    };
    sqlx::query("UPDATE agent_sign_in_methods SET last_step = $2 WHERE id = $1")
        .bind(method)
        .bind(step)
        .execute(&mut **tx)
        .await?;
    Ok(Some(Taken {
        recovery_codes_left: None,
        key_works: true,
        entry: None,
    }))
}

async fn take_recovery_code(
    tx: &mut Transaction<'_, Postgres>,
    recording: Recording<'_>,
    agent: Uuid,
    code: &str,
    key_works: bool,
) -> Result<Option<Taken>> {
    // However its groups are parted, and in small letters too.
    let code: String = (code.chars().filter(char::is_ascii_alphanumeric))
        .map(|letter| letter.to_ascii_uppercase())
        .collect();
    let used =
        sqlx::query("DELETE FROM agent_recovery_codes WHERE agent_id = $1 AND code_hash = $2")
            .bind(agent)
            .bind(token_hash(&code))
            .execute(&mut **tx)
            .await?;
    if used.rows_affected() == 0 {
        return Ok(None);
    }
    let left = standing(&mut **tx, agent).await?.recovery_codes_left;
    let what = What::AgentRecoveryCodeUsed { left };
    let entry = write_entry_of_agent(tx, recording, what, agent).await?;
    Ok(Some(Taken {
        recovery_codes_left: Some(left),
        key_works,
        entry: Some(entry),
    }))
}

/// A recovery code as it is shown: four letters at a time, which is how whoever copies it by hand reads it.
fn in_groups(code: &str) -> String {
    let letters: Vec<char> = code.chars().collect();
    let groups: Vec<String> = letters.chunks(4).map(String::from_iter).collect();
    groups.join("-")
}

/// Deletes the setups whose time has passed; rows another request holds go with a later call. A failure is only
/// logged.
pub async fn forget_ended_setups(db: &PgPool, now: OffsetDateTime) {
    let deleted = sqlx::query(
        "DELETE FROM agent_app_setups WHERE session_token_hash IN (
             SELECT session_token_hash FROM agent_app_setups WHERE began_at <= $1
             LIMIT 1000 FOR UPDATE SKIP LOCKED)",
    )
    .bind(now - SETUP_LASTS)
    .execute(db)
    .await;
    if let Err(error) = deleted {
        tracing::warn!(%error, "deleting ended setups of agents' apps");
    }
}
