//! Two-step sign-in (docs/domain-rules.md, "Signing in"; ADR 0024): an agent sets up an authenticator app from
//! their account, and from then on gives a code of it, or a recovery code, at every sign-in with a password, and
//! to move to another app, to make new recovery codes or to remove it. Who resets it for them is for
//! [`crate::agents`] to say.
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
use crate::security_record::{self, Recording, What, Written};

/// How long setting up an app may take, from its password to the confirmation, and so moving to another and making
/// new recovery codes, from their code.
const CHANGE_LASTS: Duration = Duration::minutes(30);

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
    /// The agent has it not, or no more.
    NotOn,
    /// The core has not the installation's key, which the app's is encrypted with.
    NoWorkingKey,
    /// The one being set up is no longer there: its time has passed, or another was begun after it, or the recovery
    /// code given for it was used since.
    SetupEnded,
    /// The recovery codes just made are no longer there, for the same reasons: those before them still hold.
    NewCodesEnded,
    /// The code is not one the app shows now, or was taken already, or is no recovery code left.
    WrongCode,
    /// The key that the app's is encrypted with is missing or is another one: no code of the app can be checked.
    AppCodesNotChecked,
}

impl fmt::Display for TwoStepRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TwoStepRefused::AlreadyOn => "you have two-step sign-in already: nothing was changed",
            TwoStepRefused::NotOn => "you have no two-step sign-in: nothing was changed",
            TwoStepRefused::NoWorkingKey => {
                "no authenticator app can be set up now, as the help desk's installation has not its key: \
                 tell whoever runs the help desk"
            }
            TwoStepRefused::SetupEnded => {
                "this setup has ended, as it does after 30 minutes, when another is begun or when the recovery \
                 code given for it was used since: nothing was changed; begin again"
            }
            TwoStepRefused::NewCodesEnded => {
                "these recovery codes are void, as they are after 30 minutes, when others are made or when the \
                 recovery code given for them was used since: those you had before and have not used still \
                 work; make others"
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
    /// When the app there is was set up; none when it is off.
    pub set_up_at: Option<OffsetDateTime>,
    pub recovery_codes_left: i64,
}

impl Standing {
    pub fn on(&self) -> bool {
        self.set_up_at.is_some()
    }
}

pub async fn standing(db: impl PgExecutor<'_>, agent: Uuid) -> sqlx::Result<Standing> {
    let (set_up_at, recovery_codes_left) = sqlx::query_as(
        "SELECT (SELECT max(set_up_at) FROM agent_sign_in_methods WHERE agent_id = $1),
                (SELECT count(*) FROM agent_recovery_codes WHERE agent_id = $1)",
    )
    .bind(agent)
    .fetch_one(db)
    .await?;
    Ok(Standing {
        set_up_at,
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
        None => can_set_up(db, key).await,
    }
}

/// Whether the core has the installation's key, which an app is set up with.
pub async fn can_set_up(db: &PgPool, key: &InstallationKey) -> sqlx::Result<bool> {
    Ok(key.state(db).await? == State::Working)
}

/// Refuses an agent who cannot set it up, before their password is asked for anything.
pub async fn require_not_on(db: &PgPool, key: &InstallationKey, agent: Uuid) -> Result<()> {
    if standing(db, agent).await?.on() {
        return Err(TwoStepRefused::AlreadyOn.into());
    }
    require_can_set_up(db, key).await
}

/// Refuses whoever would set up an app, or move to another, without the installation's key.
pub async fn require_can_set_up(db: &PgPool, key: &InstallationKey) -> Result<()> {
    if !can_set_up(db, key).await? {
        return Err(TwoStepRefused::NoWorkingKey.into());
    }
    Ok(())
}

/// What an agent asks of their own two-step sign-in, by `recording`, with the key that the core has.
#[derive(Clone, Copy)]
pub struct Asked<'a> {
    pub recording: Recording<'a>,
    pub key: &'a InstallationKey,
    /// When: a code is judged by it, also when the request then waits.
    pub now: OffsetDateTime,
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
    let agent = recording
        .by
        .require_agent("change their two-step sign-in")?;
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
    asked: Asked<'_>,
    password: &str,
) -> Result<Option<Setup>> {
    let agent = asked
        .recording
        .by
        .require_agent("set up two-step sign-in")?;
    let kept: Option<String> = sqlx::query_scalar("SELECT password_hash FROM agents WHERE id = $1")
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

    let mut tx = db.begin().await?;
    let (_, password_now) = hold(&mut tx, asked.recording).await?;
    if password_now != kept {
        return Ok(None);
    }
    if standing(&mut *tx, agent).await?.on() {
        return Err(TwoStepRefused::AlreadyOn.into());
    }
    let setup = add_setup(&mut tx, asked, agent, SetupFor::TurningOn).await?;
    tx.commit().await?;
    Ok(Some(setup))
}

/// What an app is set up for.
enum SetupFor {
    /// To turn two-step sign-in on.
    TurningOn,
    /// To take the place of the one that the agent has, with the code they asked for it with.
    Moving(GivenCode),
}

/// Makes an app for `agent`, whom `tx` holds, to be proved in the session they ask from, in place of the one they
/// had begun there.
async fn add_setup(
    tx: &mut Transaction<'_, Postgres>,
    asked: Asked<'_>,
    agent: Uuid,
    what_for: SetupFor,
) -> Result<Setup> {
    let email: String = sqlx::query_scalar("SELECT email FROM agents WHERE id = $1")
        .bind(agent)
        .fetch_one(&mut **tx)
        .await?;
    let issuer: Option<String> =
        sqlx::query_scalar("SELECT name FROM customers WHERE is_help_desk")
            .fetch_optional(&mut **tx)
            .await?;
    let session = session_of(asked.recording)?;
    sqlx::query("DELETE FROM agent_app_setups WHERE session_token_hash = $1")
        .bind(session)
        .execute(&mut **tx)
        .await?;
    let app = AppKey::random()?;
    let setup = Setup {
        id: Uuid::new_v4(),
        address: app.address(issuer.as_deref().unwrap_or(NAMELESS_HELP_DESK), &email),
        key: app,
    };
    let (in_place, given) = match what_for {
        SetupFor::TurningOn => (false, None),
        SetupFor::Moving(given) => (true, given.recovery_code()),
    };
    let encrypted = encrypt(tx, asked.key, agent, &setup.key).await?;
    sqlx::query(
        "INSERT INTO agent_app_setups (session_token_hash, id, app_key, began_at, in_place,
                                       given_code_hash)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(session)
    .bind(setup.id)
    .bind(encrypted)
    .bind(asked.now)
    .bind(in_place)
    .bind(given)
    .execute(&mut **tx)
    .await?;
    Ok(setup)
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
pub async fn prove(db: &PgPool, asked: Asked<'_>, id: Uuid, code: &str) -> Result<Vec<String>> {
    let mut tx = db.begin().await?;
    let (agent, _) = hold(&mut tx, asked.recording).await?;
    let app = prove_app(&mut tx, asked, agent, id, false, code).await?;
    let (codes, hashes) = random_recovery_codes()?;
    sqlx::query(
        "UPDATE agent_app_setups SET last_step = $2, recovery_code_hashes = $3
         WHERE session_token_hash = $1",
    )
    .bind(session_of(asked.recording)?)
    .bind(app.step)
    .bind(hashes)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(codes)
}

/// A setup as it is kept.
#[derive(sqlx::FromRow)]
struct BegunSetup {
    app_key: Vec<u8>,
    last_step: Option<i64>,
    given_code_hash: Option<Vec<u8>>,
}

/// An app that showed a right code.
struct ProvedApp {
    key: AppKey,
    /// The step of the code.
    step: i64,
    /// The recovery code that the setup was asked for with, if it was one.
    given: Option<Vec<u8>>,
}

/// The app of the setup `id`, which is for a move when it is `in_place`, once `code` proves it: one it shows now and
/// that was not given for it before. `tx` holds `agent`, whose session has the setup.
async fn prove_app(
    tx: &mut Transaction<'_, Postgres>,
    asked: Asked<'_>,
    agent: Uuid,
    id: Uuid,
    in_place: bool,
    code: &str,
) -> Result<ProvedApp> {
    let setup: Option<BegunSetup> = sqlx::query_as(
        "SELECT app_key, last_step, given_code_hash FROM agent_app_setups
         WHERE session_token_hash = $1 AND id = $2 AND began_at > $3 AND in_place = $4",
    )
    .bind(session_of(asked.recording)?)
    .bind(id)
    .bind(asked.now - CHANGE_LASTS)
    .bind(in_place)
    .fetch_optional(&mut **tx)
    .await?;
    let setup = setup.ok_or(TwoStepRefused::SetupEnded)?;
    let key = decrypt(asked.key, agent, &setup.app_key).ok_or(TwoStepRefused::NoWorkingKey)?;
    let step = authenticator_app::typed(code)
        .and_then(|code| key.step_of(code, asked.now, setup.last_step))
        .ok_or(TwoStepRefused::WrongCode)?;
    Ok(ProvedApp {
        key,
        step,
        given: setup.given_code_hash,
    })
}

/// Recovery codes as they are shown, and their hashes.
fn random_recovery_codes() -> Result<(Vec<String>, Vec<Vec<u8>>)> {
    let codes = (0..RECOVERY_CODES)
        .map(|_| Ok(base32(&random_bytes::<RECOVERY_CODE_BYTES>()?)))
        .collect::<anyhow::Result<Vec<String>>>()?;
    let hashes = codes.iter().map(|code| token_hash(code)).collect();
    Ok((codes.iter().map(|code| in_groups(code)).collect(), hashes))
}

/// Gives `agent`, whom `tx` holds, the recovery codes with these `hashes`, and voids all those before.
async fn replace_recovery_codes(
    tx: &mut PgConnection,
    agent: Uuid,
    hashes: Vec<Vec<u8>>,
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM agent_recovery_codes WHERE agent_id = $1")
        .bind(agent)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO agent_recovery_codes (agent_id, code_hash) SELECT $1, unnest($2::bytea[])",
    )
    .bind(agent)
    .bind(hashes)
    .execute(tx)
    .await?;
    Ok(())
}

/// Ends what `agent`, whom `tx` holds, has open beside `session`, where they change their two-step sign-in: their
/// sign-ins under way and their other sessions, with what was being set up or made in them, and that of `session`.
async fn end_the_rest(tx: &mut PgConnection, agent: Uuid, session: &[u8]) -> sqlx::Result<()> {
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
    for begun in [
        "DELETE FROM agent_app_setups WHERE session_token_hash = $1",
        "DELETE FROM agent_new_recovery_codes WHERE session_token_hash = $1",
    ] {
        sqlx::query(begun).bind(session).execute(&mut *tx).await?;
    }
    Ok(())
}

/// Turns two-step sign-in on with the app of the setup `id`, once the agent has proved it and says that they
/// have the recovery codes. Their other sessions end, and their sign-ins under way, which began without it.
pub async fn confirm(db: &PgPool, asked: Asked<'_>, id: Uuid) -> Result<()> {
    let Asked {
        recording,
        key,
        now,
    } = asked;
    let mut tx = db.begin().await?;
    let (agent, password) = hold(&mut tx, recording).await?;
    if password.is_none() {
        return Err(no_local_password());
    }
    if standing(&mut *tx, agent).await?.on() {
        return Err(TwoStepRefused::AlreadyOn.into());
    }
    let session = session_of(recording)?;
    let setup: Option<(Vec<u8>, i64, Vec<Vec<u8>>)> = sqlx::query_as(
        "SELECT app_key, last_step, recovery_code_hashes FROM agent_app_setups
         WHERE session_token_hash = $1 AND id = $2 AND began_at > $3 AND last_step IS NOT NULL",
    )
    .bind(session)
    .bind(id)
    .bind(now - CHANGE_LASTS)
    .fetch_optional(&mut *tx)
    .await?;
    let (encrypted, last_step, recovery_codes) = setup.ok_or(TwoStepRefused::SetupEnded)?;
    let app = decrypt(key, agent, &encrypted).ok_or(TwoStepRefused::NoWorkingKey)?;

    end_the_rest(&mut tx, agent, session).await?;
    replace_recovery_codes(&mut tx, agent, recovery_codes).await?;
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

/// Refuses `code` for a change that `agent` makes to their two-step sign-in, when they have none or when it cannot
/// be checked ([`require_checkable`]), before anything is counted.
pub async fn require_to_change(
    db: &PgPool,
    key: &InstallationKey,
    agent: Uuid,
    code: &str,
) -> Result<()> {
    if !standing(db, agent).await?.on() {
        return Err(TwoStepRefused::NotOn.into());
    }
    require_checkable(db, key, agent, code).await
}

/// Holds the agent who asks for a change, which is for who has two-step sign-in alone.
async fn hold_to_change(
    tx: &mut Transaction<'_, Postgres>,
    recording: Recording<'_>,
) -> Result<Uuid> {
    let (agent, _) = hold(tx, recording).await?;
    if !standing(&mut **tx, agent).await?.on() {
        return Err(TwoStepRefused::NotOn.into());
    }
    Ok(agent)
}

/// The right code that a change with a step after it was asked for with.
enum GivenCode {
    /// Of the app, and taken.
    OfTheApp,
    /// The hash of a recovery code, which the last step takes ([`use_up`]): a change left half-way leaves the agent
    /// what may be their last one.
    Recovery(Vec<u8>),
}

impl GivenCode {
    /// What is kept of it with the change.
    fn recovery_code(self) -> Option<Vec<u8>> {
        match self {
            GivenCode::OfTheApp => None,
            GivenCode::Recovery(hash) => Some(hash),
        }
    }
}

/// The `code` that `agent`, whom `tx` holds, asks with for a change that has a step after it. `None` when it is not
/// one to take.
async fn given_code(
    tx: &mut Transaction<'_, Postgres>,
    asked: Asked<'_>,
    agent: Uuid,
    code: &str,
) -> Result<Option<GivenCode>> {
    if authenticator_app::typed(code).is_some() {
        let taken = take_code(tx, asked, agent, code).await?;
        return Ok(taken.map(|_| GivenCode::OfTheApp));
    }
    let hash = recovery_code_hash(code);
    let theirs: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM agent_recovery_codes WHERE agent_id = $1 AND code_hash = $2)",
    )
    .bind(agent)
    .bind(&hash)
    .fetch_one(&mut **tx)
    .await?;
    Ok(theirs.then_some(GivenCode::Recovery(hash)))
}

/// Takes the recovery code that a change was `given`, if it was one, now that `agent`, whom `tx` holds, makes the
/// change: its entry. Refused as `ended` when it was used since, as one code makes one change or one sign-in.
async fn use_up(
    tx: &mut Transaction<'_, Postgres>,
    recording: Recording<'_>,
    agent: Uuid,
    given: Option<Vec<u8>>,
    ended: TwoStepRefused,
) -> Result<Option<Written>> {
    let Some(hash) = given else { return Ok(None) };
    let used = take_recovery_code(tx, recording, agent, &hash).await?;
    let (_, entry) = used.ok_or(ended)?;
    Ok(Some(entry))
}

/// Begins to move the agent who asks to another app, in place of the move or the setup they had begun in this
/// session. The one they have works until the other is proved ([`finish_move`]), and their recovery codes stay.
/// `None` when `code` is not one to take.
pub async fn begin_move(db: &PgPool, asked: Asked<'_>, code: &str) -> Result<Option<Setup>> {
    let mut tx = db.begin().await?;
    let agent = hold_to_change(&mut tx, asked.recording).await?;
    let Some(given) = given_code(&mut tx, asked, agent, code).await? else {
        return Ok(None);
    };
    let setup = add_setup(&mut tx, asked, agent, SetupFor::Moving(given)).await?;
    tx.commit().await?;
    Ok(Some(setup))
}

/// Puts the app of the move `id` in the place of the one that the agent has, once the `code` it shows proves it.
/// It happens with the proof, as from then on nobody keeps the old one. What else they have open ends, as it does
/// when they set it up.
pub async fn finish_move(db: &PgPool, asked: Asked<'_>, id: Uuid, code: &str) -> Result<()> {
    let recording = asked.recording;
    let mut tx = db.begin().await?;
    let (agent, _) = hold(&mut tx, recording).await?;
    let app = prove_app(&mut tx, asked, agent, id, true, code).await?;
    end_the_rest(&mut tx, agent, session_of(recording)?).await?;
    let ended = TwoStepRefused::SetupEnded;
    let used = use_up(&mut tx, recording, agent, app.given, ended).await?;
    let what = What::AgentTwoStepAppChanged;
    let changed = write_entry_of_agent(&mut tx, recording, what, agent).await?;
    // Encrypted anew, as in `confirm`.
    let encrypted = encrypt(&mut tx, asked.key, agent, &app.key).await?;
    sqlx::query(
        "UPDATE agent_sign_in_methods SET app_key = $2, last_step = $3, set_up_at = $4
         WHERE agent_id = $1 AND method = 'authenticator_app'",
    )
    .bind(agent)
    .bind(encrypted)
    .bind(app.step)
    .bind(asked.now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    security_record::log(used.into_iter().chain([changed]));
    Ok(())
}

/// Recovery codes just made, as they are kept until the agent keeps them.
#[derive(sqlx::FromRow)]
struct MadeCodes {
    code_hashes: Vec<Vec<u8>>,
    given_code_hash: Option<Vec<u8>>,
}

/// Recovery codes just made, shown once.
pub struct NewRecoveryCodes {
    pub id: Uuid,
    pub codes: Vec<String>,
}

/// Makes new recovery codes for the agent who asks, in place of those they had made in this session and not yet
/// kept. The ones they have hold until they say that they keep the new ones ([`keep_recovery_codes`]), so that
/// codes lost on the way leave nobody without. `None` when `code` is not one to take.
pub async fn make_recovery_codes(
    db: &PgPool,
    asked: Asked<'_>,
    code: &str,
) -> Result<Option<NewRecoveryCodes>> {
    let mut tx = db.begin().await?;
    let agent = hold_to_change(&mut tx, asked.recording).await?;
    let Some(given) = given_code(&mut tx, asked, agent, code).await? else {
        return Ok(None);
    };
    let (codes, hashes) = random_recovery_codes()?;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agent_new_recovery_codes (session_token_hash, id, code_hashes, made_at,
                                               given_code_hash)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (session_token_hash) DO UPDATE
         SET id = excluded.id, code_hashes = excluded.code_hashes, made_at = excluded.made_at,
             given_code_hash = excluded.given_code_hash",
    )
    .bind(session_of(asked.recording)?)
    .bind(id)
    .bind(hashes)
    .bind(asked.now)
    .bind(given.recovery_code())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(NewRecoveryCodes { id, codes }))
}

/// Puts the recovery codes `id`, which the agent who asks says that they keep, in the place of all those they had.
/// What else they have open ends, as it does when they set it up.
pub async fn keep_recovery_codes(
    db: &PgPool,
    recording: Recording<'_>,
    id: Uuid,
    now: OffsetDateTime,
) -> Result<()> {
    let mut tx = db.begin().await?;
    let (agent, _) = hold(&mut tx, recording).await?;
    let session = session_of(recording)?;
    let made: Option<MadeCodes> = sqlx::query_as(
        "SELECT code_hashes, given_code_hash FROM agent_new_recovery_codes
         WHERE session_token_hash = $1 AND id = $2 AND made_at > $3",
    )
    .bind(session)
    .bind(id)
    .bind(now - CHANGE_LASTS)
    .fetch_optional(&mut *tx)
    .await?;
    let ended = TwoStepRefused::NewCodesEnded;
    let made = made.ok_or(ended)?;
    end_the_rest(&mut tx, agent, session).await?;
    let used = use_up(&mut tx, recording, agent, made.given_code_hash, ended).await?;
    replace_recovery_codes(&mut tx, agent, made.code_hashes).await?;
    let entry =
        write_entry_of_agent(&mut tx, recording, What::AgentRecoveryCodesMade, agent).await?;
    tx.commit().await?;
    security_record::log(used.into_iter().chain([entry]));
    Ok(())
}

/// Removes the two-step sign-in of the agent who asks: from then on their password is enough. What else they have
/// open ends, as it does when they set it up. `None` when `code` is not one to take.
pub async fn remove(db: &PgPool, asked: Asked<'_>, code: &str) -> Result<Option<()>> {
    let recording = asked.recording;
    let mut tx = db.begin().await?;
    let agent = hold_to_change(&mut tx, recording).await?;
    let Some(taken) = take_code(&mut tx, asked, agent, code).await? else {
        return Ok(None);
    };
    end_the_rest(&mut tx, agent, session_of(recording)?).await?;
    turn_off(&mut tx, agent).await?;
    let removed =
        write_entry_of_agent(&mut tx, recording, What::AgentTwoStepRemoved, agent).await?;
    tx.commit().await?;
    security_record::log(taken.entry.into_iter().chain([removed]));
    Ok(Some(()))
}

/// Takes the two-step sign-in of `agent`, whom `tx` holds, away: their app and their recovery codes. The caller
/// ends the sessions that something is being set up in.
pub async fn turn_off(tx: &mut PgConnection, agent: Uuid) -> sqlx::Result<()> {
    for of_agent in [
        "DELETE FROM agent_sign_in_methods WHERE agent_id = $1",
        "DELETE FROM agent_recovery_codes WHERE agent_id = $1",
    ] {
        sqlx::query(of_agent).bind(agent).execute(&mut *tx).await?;
    }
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

/// A code taken.
pub struct Taken {
    /// How many recovery codes are left, when it was one.
    pub recovery_codes_left: Option<i64>,
    /// Whether the codes of the agent's app can be checked, as [`key_works`] says.
    pub key_works: bool,
    /// The entry of a recovery code.
    pub entry: Option<Written>,
}

/// Takes `code`, of the app of `agent`, whom `tx` holds, or a recovery code of theirs: neither is taken again
/// once `tx` is committed. `None` when it is not one to take. It is asked by the agent, as they sign in or change their
/// two-step sign-in.
pub async fn take_code(
    tx: &mut Transaction<'_, Postgres>,
    asked: Asked<'_>,
    agent: Uuid,
    code: &str,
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
    let app = decrypt(asked.key, agent, &encrypted);
    let Some(code_of_app) = authenticator_app::typed(code) else {
        let used =
            take_recovery_code(tx, asked.recording, agent, &recovery_code_hash(code)).await?;
        return Ok(used.map(|(left, entry)| Taken {
            recovery_codes_left: Some(left),
            key_works: app.is_some(),
            entry: Some(entry),
        }));
    };
    let app = app.ok_or(TwoStepRefused::AppCodesNotChecked)?;
    let Some(step) = app.step_of(code_of_app, asked.now, Some(last)) else {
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

/// The hash that a recovery code is kept as, however its groups are parted, and in small letters too.
fn recovery_code_hash(code: &str) -> Vec<u8> {
    let code: String = (code.chars().filter(char::is_ascii_alphanumeric))
        .map(|letter| letter.to_ascii_uppercase())
        .collect();
    token_hash(&code)
}

/// Takes the recovery code of `agent` that has this hash: how many are left, and its entry. `None` when they have it
/// not, or no more.
async fn take_recovery_code(
    tx: &mut Transaction<'_, Postgres>,
    recording: Recording<'_>,
    agent: Uuid,
    hash: &[u8],
) -> Result<Option<(i64, Written)>> {
    let used =
        sqlx::query("DELETE FROM agent_recovery_codes WHERE agent_id = $1 AND code_hash = $2")
            .bind(agent)
            .bind(hash)
            .execute(&mut **tx)
            .await?;
    if used.rows_affected() == 0 {
        return Ok(None);
    }
    let left = standing(&mut **tx, agent).await?.recovery_codes_left;
    let what = What::AgentRecoveryCodeUsed { left };
    let entry = write_entry_of_agent(tx, recording, what, agent).await?;
    Ok(Some((left, entry)))
}

/// A recovery code as it is shown: four letters at a time, which is how whoever copies it by hand reads it.
fn in_groups(code: &str) -> String {
    let letters: Vec<char> = code.chars().collect();
    let groups: Vec<String> = letters.chunks(4).map(String::from_iter).collect();
    groups.join("-")
}

/// Deletes the setups and the new recovery codes whose time has passed; rows another request holds go with a later
/// call. A failure is only logged.
pub async fn forget_ended_changes(db: &PgPool, now: OffsetDateTime) {
    for (ended, what) in [
        (
            "DELETE FROM agent_app_setups WHERE session_token_hash IN (
                 SELECT session_token_hash FROM agent_app_setups WHERE began_at <= $1
                 LIMIT 1000 FOR UPDATE SKIP LOCKED)",
            "deleting ended setups of agents' apps",
        ),
        (
            "DELETE FROM agent_new_recovery_codes WHERE session_token_hash IN (
                 SELECT session_token_hash FROM agent_new_recovery_codes WHERE made_at <= $1
                 LIMIT 1000 FOR UPDATE SKIP LOCKED)",
            "deleting recovery codes that no agent kept",
        ),
    ] {
        let deleted = sqlx::query(ended)
            .bind(now - CHANGE_LASTS)
            .execute(db)
            .await;
        if let Err(error) = deleted {
            tracing::warn!(%error, "{what}");
        }
    }
}
