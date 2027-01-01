//! The installation's key (docs/domain-rules.md, "The installation's key"): the one place where the secrets of
//! agents' apps are encrypted and decrypted. The key comes with the deployment and is never in the database, so
//! that neither the database nor a dump of it gives them.
//!
//! What the database has is a check value, derived from the key in use one way and for that alone. A core that
//! starts without a key, or with another one, says so and goes on: it encrypts nothing until the right key is
//! back, so that the secrets of an installation are never of two keys by mistake, and only
//! `hd installation-key replace` puts another key in the place of one that is lost.
//!
//! An encrypted secret is a byte that says its form, a nonce and what AES-256-GCM makes of the secret with them:
//! whose it is and what it is for are authenticated with it, so that one moved to somebody else is refused as
//! one that was changed is. A nonce is 96 random bits, which hold for the 2^32 secrets that NIST SP 800-38D
//! allows one key: far more than an installation ever encrypts.

use std::fmt;
use std::sync::Arc;

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use sqlx::{PgConnection, PgExecutor, PgPool};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::clock::Clock;
use crate::error::{Result, rule};
use crate::secret;
use crate::security_record::{self, Concerned, Recording, What};

/// The variable that gives the key.
pub const SETTING: &str = "HD_INSTALLATION_KEY";

/// What the key is derived for: each is a use of its own, and knowing one derived value says nothing of the
/// other, nor of the key.
const TO_ENCRYPT: &[&[u8]] = &[b"hd installation key: encryption, 1"];
const TO_CHECK: &[&[u8]] = &[b"hd installation key: check value, 1"];

/// The first byte of an encrypted secret: how the rest is made. Another way takes another number.
const FORM: u8 = 1;

/// The key as the deployment gives it, or that it gives none.
#[derive(Clone)]
pub struct InstallationKey(Option<Arc<Derived>>);

/// What the key is used as. The key itself is not kept.
struct Derived {
    encryption: LessSafeKey,
    check_value: [u8; 32],
}

// Whether there is one, wherever what holds it is written out.
impl fmt::Debug for InstallationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let given = if self.0.is_some() { "***" } else { "none" };
        f.debug_tuple("InstallationKey").field(&given).finish()
    }
}

/// How the key a core has stands to the one the installation uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = InstallationKeyState)]
pub enum State {
    /// It is the one in use.
    Working,
    /// There is none, and the installation never had one.
    NeverGiven,
    /// There is none, and the installation used one before.
    NoLongerGiven,
    /// It is not the one used before.
    NotTheOneBefore,
}

impl State {
    /// What is wrong and what to do about it, when something is.
    pub fn trouble(self) -> Option<&'static str> {
        match self {
            State::Working => None,
            State::NeverGiven => Some(
                "the installation has no key for the secrets of agents' apps: make one and give it in \
                 HD_INSTALLATION_KEY or HD_INSTALLATION_KEY_FILE (docs/deploy.md, \"The installation's key\")",
            ),
            State::NoLongerGiven => Some(
                "the installation's key is missing, and what was encrypted with it cannot be read: give the \
                 key used before in HD_INSTALLATION_KEY or HD_INSTALLATION_KEY_FILE, not a new one \
                 (docs/deploy.md, \"The installation's key\")",
            ),
            State::NotTheOneBefore => Some(
                "the installation's key is not the one used before, and what was encrypted with that one \
                 cannot be read: give the key used before in HD_INSTALLATION_KEY or \
                 HD_INSTALLATION_KEY_FILE or, only if it is lost for good, have this one take its place with \
                 `hd installation-key replace` (docs/deploy.md, \"The installation's key\")",
            ),
        }
    }
}

/// What a secret is for and whom it belongs to: authenticated with the secret, and given again to read it.
#[derive(Debug, Clone, Copy)]
pub struct SecretOf {
    /// A word of its own for each kind of secret, which never changes: what is encrypted holds it.
    kind: &'static str,
    id: Uuid,
}

impl SecretOf {
    /// What the codes of the agent's authenticator app are checked with.
    #[cfg_attr(not(test), expect(dead_code, reason = "no agent sets up an app yet"))]
    pub fn agents_app(agent: Uuid) -> SecretOf {
        SecretOf {
            kind: "agent app",
            id: agent,
        }
    }

    /// The bytes authenticated: the identifier has always the same length, so that no two are alike.
    fn authenticated(self) -> Vec<u8> {
        [self.id.as_bytes(), self.kind.as_bytes()].concat()
    }
}

/// An encrypted secret that is not read: the key is missing or not the one it was encrypted with, or the secret
/// is someone else's, of another kind or changed. Which of them, only [`InstallationKey::state`] can tell in
/// part.
#[derive(Debug, PartialEq, Eq)]
pub struct NotDecrypted;

impl InstallationKey {
    /// The key that `given` has, if any. One that is not 64 hexadecimal digits is refused, without saying
    /// anything of it.
    pub fn read(given: secret::InstallationKey) -> anyhow::Result<InstallationKey> {
        let not_a_key = || {
            anyhow::anyhow!(
                "{SETTING} is not a key: it is to be 64 hexadecimal digits, as `openssl rand -hex 32` makes \
                 them, in {SETTING} or in the file that {SETTING}_FILE names"
            )
        };
        let given = given.read().map_err(|why| {
            // A file that is not even a text, such as the 32 bytes themselves.
            let no_text = why
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::InvalidData);
            if no_text { not_a_key() } else { why }
        })?;
        let Some(digits) = given else {
            return Ok(InstallationKey(None));
        };
        let mut key = [0; 32];
        // The error would tell the digit that is wrong.
        hex::decode_to_slice(digits, &mut key).map_err(|_| not_a_key())?;
        Ok(InstallationKey(Some(Arc::new(Derived::from(&key)))))
    }

    #[cfg(test)]
    pub fn for_tests() -> InstallationKey {
        let digits = "5e".repeat(32);
        InstallationKey::read(secret::InstallationKey::given(&digits)).expect("a key")
    }

    /// Whether the deployment gives one.
    pub fn is_given(&self) -> bool {
        self.0.is_some()
    }

    /// How it stands to the one in use, as the database has it now.
    pub async fn state(&self, db: impl PgExecutor<'_>) -> sqlx::Result<State> {
        let in_use: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT check_value FROM installation_key")
                .fetch_optional(db)
                .await?;
        Ok(match (&self.0, in_use) {
            (None, None) => State::NeverGiven,
            (None, Some(_)) => State::NoLongerGiven,
            (Some(key), Some(in_use)) if key.check_value[..] != in_use => State::NotTheOneBefore,
            (Some(_), _) => State::Working,
        })
    }

    /// What a core does about it as it starts: the first key an installation is given is the one in use from
    /// then on, and a missing one or another one is said in the log. The activity record has one entry when the
    /// cores begin to start with another one, and one when they no longer do; that none is given is there as
    /// for every setting ([`crate::faults::at_startup`]).
    pub async fn at_startup(&self, db: &PgPool, clock: &Clock) -> sqlx::Result<State> {
        let mut entry = None;
        if let Some(key) = &self.0 {
            let mut tx = db.begin().await?;
            let (is_in_use, other_since) = key.hold(&mut tx).await?;
            if is_in_use == other_since.is_some() {
                let since = (!is_in_use).then(|| clock.now());
                sqlx::query("UPDATE installation_key SET other_key_since = $1")
                    .bind(since)
                    .execute(&mut *tx)
                    .await?;
                let what = What::InstallationKeyMismatch { ended: is_in_use };
                let recording = Recording::core(clock);
                entry = Some(
                    security_record::write(&mut *tx, recording, what, &Concerned::Setting).await?,
                );
            }
            tx.commit().await?;
        }
        security_record::log(entry);
        let state = self.state(db).await?;
        match (state, state.trouble()) {
            // Nothing is encrypted yet, and everything works as it did without a key.
            (State::NeverGiven, Some(trouble)) => tracing::warn!("{trouble}"),
            (_, Some(trouble)) => tracing::error!("{trouble}"),
            (_, None) => {}
        }
        Ok(state)
    }

    /// Puts this key in the place of the one in use, which is lost: what was encrypted with that one is not
    /// read any more. Returns whether it did: not when it is the one in use already.
    pub async fn replace(&self, db: &PgPool, recording: Recording<'_>) -> Result<bool> {
        let by = recording.by.grant();
        by.require_administrator("replace the installation's key")?;
        let Some(key) = &self.0 else {
            return rule(format!(
                "the key to use from now on is missing: give it in {SETTING} or {SETTING}_FILE"
            ));
        };
        let mut tx = db.begin().await?;
        if key.hold(&mut tx).await?.0 {
            tx.commit().await?;
            return Ok(false);
        }
        sqlx::query("UPDATE installation_key SET check_value = $1, other_key_since = NULL")
            .bind(&key.check_value[..])
            .execute(&mut *tx)
            .await?;
        let what = What::InstallationKeyReplaced;
        security_record::record_and_commit(tx, recording, what, &Concerned::Setting).await?;
        Ok(true)
    }

    /// Encrypts `secret`, which is `of` someone, to be stored in `tx`: refused, with what to do, without the
    /// key in use, which stays so until `tx` ends. It is the last thing `tx` locks.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "no secret is kept encrypted yet")
    )]
    pub async fn encrypt(
        &self,
        tx: &mut PgConnection,
        of: SecretOf,
        secret: &[u8],
    ) -> Result<Vec<u8>> {
        if let Some(key) = &self.0
            && key.remember(tx).await?
        {
            return Ok(key.encrypt(of, secret)?);
        }
        let trouble = self.state(tx).await?.trouble();
        rule(trouble.unwrap_or("the installation's key has just changed: try again"))
    }

    /// Reads back what [`InstallationKey::encrypt`] made `of` the same.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "no secret is kept encrypted yet")
    )]
    pub fn decrypt(
        &self,
        of: SecretOf,
        encrypted: &[u8],
    ) -> std::result::Result<Vec<u8>, NotDecrypted> {
        let key = self.0.as_ref().ok_or(NotDecrypted)?;
        key.decrypt(of, encrypted).ok_or(NotDecrypted)
    }
}

impl Derived {
    fn from(key: &[u8; 32]) -> Derived {
        // The key is random and as long as the hash, so that no salt is needed (RFC 5869, 3.1).
        let key = Salt::new(HKDF_SHA256, &[]).extract(key);
        let encryption: UnboundKey = key
            .expand(TO_ENCRYPT, &AES_256_GCM)
            .expect("a key's length can be derived")
            .into();
        let mut check_value = [0; 32];
        key.expand(TO_CHECK, HKDF_SHA256)
            .and_then(|derived| derived.fill(&mut check_value))
            .expect("a hash's length can be derived");
        Derived {
            encryption: LessSafeKey::new(encryption),
            check_value,
        }
    }

    /// Makes it the key in use where there is none yet, and says whether it is the one in use, which stays so
    /// until `tx` ends. Of two cores that start together with a key each, the first to come decides.
    async fn remember(&self, tx: &mut PgConnection) -> sqlx::Result<bool> {
        self.insert_if_none(tx).await?;
        let in_use: Vec<u8> =
            sqlx::query_scalar("SELECT check_value FROM installation_key FOR SHARE")
                .fetch_one(tx)
                .await?;
        Ok(self.check_value[..] == in_use)
    }

    /// The same for whoever then changes it, with since when a core starts with another key.
    async fn hold(&self, tx: &mut PgConnection) -> sqlx::Result<(bool, Option<OffsetDateTime>)> {
        self.insert_if_none(tx).await?;
        let (in_use, other_since): (Vec<u8>, _) =
            sqlx::query_as("SELECT check_value, other_key_since FROM installation_key FOR UPDATE")
                .fetch_one(tx)
                .await?;
        Ok((self.check_value[..] == in_use, other_since))
    }

    async fn insert_if_none(&self, tx: &mut PgConnection) -> sqlx::Result<()> {
        sqlx::query(
            "INSERT INTO installation_key (check_value) VALUES ($1) ON CONFLICT DO NOTHING",
        )
        .bind(&self.check_value[..])
        .execute(tx)
        .await?;
        Ok(())
    }

    fn encrypt(&self, of: SecretOf, secret: &[u8]) -> anyhow::Result<Vec<u8>> {
        let mut nonce = [0; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| anyhow::anyhow!("the system gave no random number"))?;
        let mut sealed = secret.to_vec();
        let of = Aad::from(of.authenticated());
        self.encryption
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), of, &mut sealed)
            .map_err(|_| anyhow::anyhow!("encrypting a secret failed"))?;
        Ok([&[FORM], &nonce[..], &sealed].concat())
    }

    fn decrypt(&self, of: SecretOf, encrypted: &[u8]) -> Option<Vec<u8>> {
        let (&[FORM], rest) = encrypted.split_first_chunk()? else {
            return None;
        };
        let (nonce, sealed) = rest.split_first_chunk::<NONCE_LEN>()?;
        let mut sealed = sealed.to_vec();
        let nonce = Nonce::assume_unique_for_key(*nonce);
        let of = Aad::from(of.authenticated());
        let secret = self.encryption.open_in_place(nonce, of, &mut sealed).ok()?;
        Some(secret.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::error::Error;

    const DIGITS: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
    const SECRET: &[u8] = b"four tall lamps";
    const ADA: Uuid = Uuid::from_u128(0x7b0f7c7e_1c2a_4a53_a3c1_d2e3f4051627);

    fn key(digits: &str) -> InstallationKey {
        InstallationKey::read(secret::InstallationKey::given(digits)).unwrap()
    }

    async fn encrypted(db: &PgPool, key: &InstallationKey, of: SecretOf) -> Vec<u8> {
        let mut tx = db.begin().await.unwrap();
        let encrypted = key.encrypt(&mut tx, of, SECRET).await.unwrap();
        tx.commit().await.unwrap();
        encrypted
    }

    #[test]
    fn a_key_is_read_from_its_variable_or_its_file_whatever_the_case_and_a_last_newline() {
        let file = std::env::temp_dir().join(format!("hd-installation-key-{}", Uuid::new_v4()));
        std::fs::write(&file, format!("{DIGITS}\r\n")).unwrap();
        let from_file = InstallationKey::read(secret::InstallationKey::from_file(file.clone()));
        std::fs::remove_file(file).unwrap();
        let upper = key(&DIGITS.to_uppercase());
        for same in [from_file.unwrap(), upper] {
            let (same, given) = (same.0.unwrap(), key(DIGITS).0.unwrap());
            assert_eq!(same.check_value, given.check_value);
        }
        for none in [
            secret::InstallationKey::default(),
            secret::InstallationKey::given(" \n"),
        ] {
            assert!(!InstallationKey::read(none).unwrap().is_given());
        }
        let both =
            secret::InstallationKey::given_and_from_file(DIGITS, PathBuf::from("installation-key"));
        let why = format!("{:#}", InstallationKey::read(both).unwrap_err());
        assert!(why.contains("not both") && !why.contains(DIGITS), "{why}");
    }

    /// What is given in place of a key is not in the message, which says what a key is.
    #[test]
    fn what_is_no_key_is_refused_without_repeating_it() {
        let spaced = DIGITS.replace("0f1e", "0f1e ");
        for no_key in [
            &DIGITS[..62],
            &DIGITS[..63],
            &format!("{DIGITS}0f"),
            &DIGITS.replace('a', "g"),
            &format!("0x{}", &DIGITS[2..]),
            &spaced,
            "Dx4tPEtaaXiHlqW0w9Lh8A8eLTxLWml4h5altMPS4fA=",
            "four tall lamps, è",
        ] {
            let given = secret::InstallationKey::given(no_key);
            let why = format!("{:?}", InstallationKey::read(given).unwrap_err());
            assert!(why.contains("64 hexadecimal digits"), "{why}");
            assert!(why.contains("openssl rand -hex 32"), "{why}");
            assert!(why.contains("HD_INSTALLATION_KEY_FILE"), "{why}");
            assert!(
                !why.contains(no_key) && !why.contains(&no_key[..8]),
                "{why}"
            );
        }
    }

    /// A file that is no key is told as any other, and no error has its path: somebody may have given the key
    /// itself in its place.
    #[test]
    fn a_file_that_holds_no_key_is_refused_without_its_path() {
        let file = std::env::temp_dir().join(format!("hd-installation-key-{}", Uuid::new_v4()));
        let refused = |file: &std::path::Path| {
            let given = secret::InstallationKey::from_file(file.to_owned());
            let why = format!("{:?}", InstallationKey::read(given).unwrap_err());
            let name = file.file_name().unwrap().to_str().unwrap();
            assert!(!why.contains(name), "{why}");
            assert!(why.contains("HD_INSTALLATION_KEY_FILE"), "{why}");
            why
        };
        for no_key in [&[0xff; 32][..], b"four tall lamps"] {
            std::fs::write(&file, no_key).unwrap();
            let why = refused(&file);
            assert!(why.contains("64 hexadecimal digits"), "{why}");
        }
        std::fs::write(&file, "\n").unwrap();
        assert!(refused(&file).contains("is empty"));
        std::fs::remove_file(&file).unwrap();
        assert!(refused(&file).contains("reading the file"));
        refused(std::path::Path::new(DIGITS));
    }

    #[test]
    fn the_key_is_not_written_out() {
        assert_eq!(format!("{:?}", key(DIGITS)), r#"InstallationKey("***")"#);
        assert_eq!(
            format!("{:?}", InstallationKey(None)),
            r#"InstallationKey("none")"#
        );
    }

    /// Both values were made with another library (Node's crypto), as this module's documentation and the
    /// constants above say: what is stored is read, and the key in use known again, by every later version.
    #[test]
    fn the_form_stored_stays_the_same() {
        let stored = "01000102030405060708090a0b993b6f7dd96d982ea4691363f154dc46078265a1ce5b866e99afc279\
                      ccdd26";
        let key = key(DIGITS);
        let read = key.decrypt(SecretOf::agents_app(ADA), &hex::decode(stored).unwrap());
        assert_eq!(read.as_deref(), Ok(SECRET));
        assert_eq!(
            hex::encode(key.0.unwrap().check_value),
            "4724a486cc6f74bed1cc92e0676d7cdc7cf86989a58bc235cc6c0dd5e13c94a2"
        );
    }

    #[sqlx::test]
    async fn a_secret_is_read_only_for_whom_and_what_it_was_encrypted_for(db: PgPool) {
        let key = key(DIGITS);
        let of_ada = SecretOf::agents_app(ADA);
        let one = encrypted(&db, &key, of_ada).await;
        assert_eq!(key.decrypt(of_ada, &one).as_deref(), Ok(SECRET));
        assert!(
            !one.windows(4)
                .any(|part| SECRET.windows(4).any(|of| of == part))
        );
        // The same secret is never encrypted the same.
        assert_ne!(encrypted(&db, &key, of_ada).await, one);

        let of_bo = SecretOf::agents_app(Uuid::new_v4());
        assert_eq!(key.decrypt(of_bo, &one), Err(NotDecrypted));
        let of_another_kind = SecretOf {
            kind: "add-on's events",
            id: ADA,
        };
        assert_eq!(key.decrypt(of_another_kind, &one), Err(NotDecrypted));
        let with_another_key = self::key(&"5e".repeat(32));
        assert_eq!(with_another_key.decrypt(of_ada, &one), Err(NotDecrypted));
        assert_eq!(
            InstallationKey(None).decrypt(of_ada, &one),
            Err(NotDecrypted)
        );
    }

    #[sqlx::test]
    async fn a_secret_that_was_changed_or_cut_is_not_read(db: PgPool) {
        let (key, of) = (key(DIGITS), SecretOf::agents_app(ADA));
        let encrypted = encrypted(&db, &key, of).await;
        for at in 0..encrypted.len() {
            let mut changed = encrypted.clone();
            changed[at] ^= 1;
            assert_eq!(key.decrypt(of, &changed), Err(NotDecrypted), "byte {at}");
            assert_eq!(
                key.decrypt(of, &encrypted[..at]),
                Err(NotDecrypted),
                "cut at {at}"
            );
        }
        let longer = [&encrypted[..], &[0]].concat();
        assert_eq!(key.decrypt(of, &longer), Err(NotDecrypted));
    }

    /// Nothing is encrypted with another key than the one in use, so that no installation has secrets of two
    /// by mistake; the refusal says what to do.
    #[sqlx::test]
    async fn without_the_key_in_use_nothing_is_encrypted(db: PgPool) {
        let of = SecretOf::agents_app(ADA);
        let refused = async |key: &InstallationKey| {
            let mut tx = db.begin().await.unwrap();
            match key.encrypt(&mut tx, of, SECRET).await {
                Err(Error::Rule(why)) => why,
                other => panic!("{other:?}"),
            }
        };
        let why = refused(&InstallationKey(None)).await;
        assert!(why.contains("has no key"), "{why}");
        encrypted(&db, &key(DIGITS), of).await;
        let why = refused(&key(&"5e".repeat(32))).await;
        assert!(why.contains("is not the one used before"), "{why}");
        let why = refused(&InstallationKey(None)).await;
        assert!(why.contains("is missing"), "{why}");
    }

    /// The key is not replaced while a secret is being stored: it is either of the key before, whose place is
    /// taken after it, or refused.
    #[sqlx::test]
    async fn the_key_is_not_replaced_while_a_secret_is_being_stored(db: PgPool) {
        let (first, other) = (key(DIGITS), key(&"5e".repeat(32)));
        let of = SecretOf::agents_app(ADA);
        let mut tx = db.begin().await.unwrap();
        first.encrypt(&mut tx, of, SECRET).await.unwrap();
        let replacing = tokio::spawn({
            let db = db.clone();
            async move { other.replace(&db, Recording::command_line()).await }
        });
        let waits = "SELECT EXISTS (SELECT FROM pg_stat_activity
                           WHERE datname = current_database() AND wait_event_type = 'Lock')";
        while !sqlx::query_scalar::<_, bool>(waits)
            .fetch_one(&db)
            .await
            .unwrap()
        {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(!replacing.is_finished());
        tx.commit().await.unwrap();
        assert!(replacing.await.unwrap().unwrap());
        assert_eq!(first.state(&db).await.unwrap(), State::NotTheOneBefore);
    }
}
