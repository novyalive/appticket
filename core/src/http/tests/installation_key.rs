//! The installation's key (docs/domain-rules.md, "The installation's key"): what a core says as it starts with
//! the one in use, without any or with another one, in its log, in Administration and in the activity record;
//! and `hd installation-key`, which also puts a key in the place of one that is lost. What it encrypts is among
//! the tests of [`crate::installation_key`].

use serde_json::{Value, json};
use sqlx::PgPool;

use super::security_record::all_entries;
use super::{Client, Logs, agent_with};
use crate::cli;
use crate::clock::Clock;
use crate::customer_access::CustomerAccess;
use crate::installation_key::{InstallationKey, State};
use crate::roles::Permission;
use crate::{Command, secret};

const FIRST: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
const OTHER: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

fn key(digits: Option<&str>) -> InstallationKey {
    let given = digits.map(secret::InstallationKey::given);
    InstallationKey::read(given.unwrap_or_default()).unwrap()
}

/// A help desk whose cores start with one key or another, and its Administrator.
struct Desk {
    admin: Client,
    clock: Clock,
}

impl Desk {
    async fn new(db: &PgPool) -> Desk {
        let (admin, clock) = (Client::new(db).await, Clock::test());
        Desk { admin, clock }
    }

    /// Starts a core with the key that `digits` are; what its log and Administration then say.
    async fn start(&mut self, digits: Option<&str>) -> (String, Value) {
        self.clock.advance(std::time::Duration::from_secs(60));
        let installation_key = key(digits);
        let logs = Logs::default();
        let capturing = logs.capture();
        let db = &self.admin.state.db;
        installation_key.at_startup(db, &self.clock).await.unwrap();
        drop(capturing);
        self.admin.state.installation_key = installation_key;
        let answer = self.admin.get("/api/admin/installation-key").await;
        (logs.text(), answer)
    }

    /// The kinds of the entries of the key, the earliest first, each with the setting and not its value.
    async fn entries(&self) -> Vec<String> {
        let entries = all_entries(&self.admin).await;
        let of_the_key = entries
            .iter()
            .filter(|entry| entry["concerns"] == "setting");
        of_the_key
            .map(|entry| {
                assert_eq!(entry["before"], Value::Null);
                assert_eq!(entry["after"], json!({"setting": "HD_INSTALLATION_KEY"}));
                entry["kind"].as_str().unwrap().to_owned()
            })
            .collect()
    }
}

/// `hd installation-key` with `args`: what it prints, or why it fails.
async fn command(db: &PgPool, args: &[&str]) -> Result<String, String> {
    let args = [&["hd", "installation-key"], args].concat();
    let Command::InstallationKey(args) = crate::tests::parse(&args).unwrap().command else {
        unreachable!("it is that command");
    };
    let mut out = Vec::new();
    let done = cli::installation_key(db, args, &mut out).await;
    done.map_err(|e| format!("{e:#}"))?;
    Ok(String::from_utf8(out).unwrap())
}

/// The first key given is the one in use: a core that starts with it says nothing, and each other case is told
/// in the log and in Administration, with what to do and without the key.
#[sqlx::test]
async fn a_core_without_the_key_or_with_another_one_says_which_and_what_to_do(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    let (log, answer) = desk.start(None).await;
    assert!(log.contains("WARN") && log.contains("has no key"), "{log}");
    assert!(
        log.contains("make one and give it in HD_INSTALLATION_KEY"),
        "{log}"
    );
    assert_eq!(answer, json!({"state": "never_given"}));

    for _ in 0..2 {
        let (log, answer) = desk.start(Some(FIRST)).await;
        assert_eq!(log, "");
        assert_eq!(answer, json!({"state": "working"}));
    }

    let (log, answer) = desk.start(None).await;
    assert!(
        log.contains("ERROR") && log.contains("key is missing"),
        "{log}"
    );
    assert!(log.contains("give the key used before"), "{log}");
    assert_eq!(answer, json!({"state": "no_longer_given"}));

    for _ in 0..2 {
        let (log, answer) = desk.start(Some(OTHER)).await;
        assert!(log.contains("ERROR"), "{log}");
        assert!(log.contains("is not the one used before"), "{log}");
        assert!(log.contains("hd installation-key replace"), "{log}");
        assert!(!log.contains(OTHER) && !log.contains(FIRST), "{log}");
        assert_eq!(answer, json!({"state": "not_the_one_before"}));
    }

    // That one left no trace on the one in use.
    let (_, answer) = desk.start(Some(FIRST)).await;
    assert_eq!(answer, json!({"state": "working"}));
    assert_eq!(
        desk.entries().await,
        [
            "installation_key.mismatch_began",
            "installation_key.mismatch_ended"
        ]
    );
}

/// Of two cores that start at the same moment with a key each, one has the key in use, and the other says that
/// it has not.
#[sqlx::test]
async fn of_two_keys_given_at_once_one_is_in_use(db: PgPool) {
    let desk = Desk::new(&db).await;
    let clock = &desk.clock;
    let (one, other) = (key(Some(FIRST)), key(Some(OTHER)));
    let (one, other) = tokio::join!(one.at_startup(&db, clock), other.at_startup(&db, clock));
    let mut states = [one.unwrap(), other.unwrap()];
    states.sort_by_key(|state| *state != State::Working);
    assert_eq!(states, [State::Working, State::NotTheOneBefore]);
    assert_eq!(desk.entries().await, ["installation_key.mismatch_began"]);
}

/// Only who sees the state of the mail and of signing in, with access to all customers, reads how the key is.
#[sqlx::test]
async fn how_the_key_is_needs_its_permission(db: PgPool) {
    const PATH: &str = "/api/admin/installation-key";
    let all = CustomerAccess::All;
    let sees = agent_with(&db, "ines@northgate.test", &[Permission::ViewMail], &all).await;
    assert_eq!(sees.get(PATH).await, json!({"state": "working"}));
    let others = &[Permission::ManageAgents, Permission::ManageAddons];
    let does_not = agent_with(&db, "sara@northgate.test", others, &all).await;
    assert_eq!(does_not.call("GET", PATH, None).await.0, 403);
}

/// `hd installation-key` says how the key is, as the log does, and `replace` has the key given take the place
/// of one that is lost: a core that has it works at once, and the one before is then another one.
#[sqlx::test]
async fn a_lost_key_is_replaced_from_the_command_line(db: PgPool) {
    let mut desk = Desk::new(&db).await;
    let first = &["--installation-key", FIRST];
    let other = &["--installation-key", OTHER];
    let replace = |key: &[&'static str]| [&["replace"], key].concat();

    let why = command(&db, &[]).await.unwrap_err();
    assert!(why.contains("has no key"), "{why}");
    let why = command(&db, &["replace"]).await.unwrap_err();
    assert!(
        why.contains("is missing") && why.contains("HD_INSTALLATION_KEY_FILE"),
        "{why}"
    );
    desk.start(Some(FIRST)).await;
    assert_eq!(
        command(&db, first).await.unwrap(),
        "the installation has its key\n"
    );
    let said = command(&db, &replace(first)).await.unwrap();
    assert!(said.contains("nothing changed"), "{said}");
    assert!(desk.entries().await.is_empty());

    desk.start(Some(OTHER)).await;
    let why = command(&db, other).await.unwrap_err();
    assert!(
        why.contains("is not the one used before") && !why.contains(OTHER),
        "{why}"
    );
    let said = command(&db, &replace(other)).await.unwrap();
    assert!(
        said.contains("from now on") && !said.contains(OTHER),
        "{said}"
    );
    assert_eq!(
        command(&db, other).await.unwrap(),
        "the installation has its key\n"
    );
    let (log, answer) = desk.start(Some(OTHER)).await;
    assert_eq!((log.as_str(), answer), ("", json!({"state": "working"})));
    assert_eq!(
        key(Some(FIRST)).state(&db).await.unwrap(),
        State::NotTheOneBefore
    );
    assert_eq!(
        desk.entries().await,
        [
            "installation_key.mismatch_began",
            "installation_key.replaced"
        ]
    );
}
