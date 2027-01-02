//! What the security record tells of the changes made with the `hd` commands (docs/domain-rules.md,
//! "Security record"): every command that changes what others may do leaves its entries.

use serde_json::Value;
use sqlx::PgPool;

use super::Client;
use super::role_with;
use super::security_record::{all_entries, refuse_entries, told};
use super::security_record_changes::access;
use super::two_step_sign_in::asked_for_a_code;
use crate::Command;
use crate::cli;
use crate::clock::Clock;
use crate::installation_key::InstallationKey;
use crate::testing;

/// The commands that need no entry, as [`commands`] has them, with why.
const WITHOUT_ENTRY: &[(&str, &[&str])] = &[
    (
        "where the database is, which every command takes and none changes",
        &[
            "hd --database-url --database-url-file --database-host --database-port \
             --database-name --database-user --database-password --database-password-file \
             --database-sslmode --database-ca-file",
        ],
    ),
    (
        "reading, which changes nothing",
        &[
            "addon list",
            "agent list",
            "customer list",
            "installation-key --installation-key --installation-key-file",
            "openapi",
            "personal-data retention",
            "role list",
            "role permissions",
            "sign-in check --oidc-issuer --oidc-client-id --oidc-client-secret \
             --oidc-client-secret-file --oidc-label --oidc-authorized-group --oidc-group-claim \
             --public-url",
            "sign-in email-link --portal-oidc-issuer --portal-oidc-client-id \
             --portal-oidc-client-secret --portal-oidc-client-secret-file --portal-oidc-label \
             --portal-oidc-authorized-group --portal-oidc-group-claim --public-url",
            "sign-in local",
        ],
    ),
    (
        "the form of the database and what a new version starts with, also of roles and their \
         permissions: nobody chooses it, and docs/upgrading.md says it",
        &["migrate"],
    ),
];

/// The command that goes on running and the one that reads files, with the tests that look at their entries.
const TESTED_APART: &[(&str, &str)] = &[
    (
        "personal-data anonymise-again --requester --customer --file --end-first",
        "the tests of anonymising_again.rs",
    ),
    (
        "import --customers --sites --requesters --assets --apply --left-out",
        "`an_import_by_command_is_one_entry`",
    ),
    (
        "serve --listen --imap-url --imap-url-file --smtp-url --smtp-url-file --mail-ca-file --mail-from \
     --mail-from-name --imap-import-existing --imap-poll-seconds --mail-max-message-bytes --web-dir \
     --frame-ancestors --sign-in-failures --sign-in-window-seconds --sign-in-links-per-domain \
     --trusted-proxies --session-idle-minutes --session-max-hours --installation-key \
     --installation-key-file --public-url --oidc-issuer \
     --oidc-client-id --oidc-client-secret --oidc-client-secret-file --oidc-label \
     --oidc-authorized-group --oidc-group-claim --portal-oidc-issuer --portal-oidc-client-id \
     --portal-oidc-client-secret --portal-oidc-client-secret-file --portal-oidc-label \
     --portal-oidc-authorized-group --portal-oidc-group-claim",
        "`the_core_records_the_sessions_it_ends_as_it_starts`, of the process itself",
    ),
];

/// Each command there is to give, with what it takes, such as `role rename NAME NEW_NAME`, so that an
/// option it is given later is looked at too: also one that has others under it and does something of
/// its own without them, such as `sign-in local`, and `hd` itself, with what every command takes.
fn commands(command: &clap::Command, path: &str) -> Vec<String> {
    let mut found = Vec::new();
    let takes: Vec<String> = command
        .get_arguments()
        .map(|arg| match arg.get_long() {
            Some(option) => format!(" --{option}"),
            None => format!(" {}", arg.get_id().as_str().to_uppercase()),
        })
        .collect();
    if !command.is_subcommand_required_set() || !takes.is_empty() {
        let name = if path.is_empty() { "hd" } else { path };
        found.push(name.to_owned() + &takes.concat());
    }
    for under in command.get_subcommands() {
        let path = format!("{path} {}", under.get_name());
        found.extend(commands(under, path.trim_start()));
    }
    found
}

/// Runs `hd` with `args`, as its own `main` does once it has the database.
pub(super) async fn run(db: &PgPool, args: &[&str]) -> anyhow::Result<()> {
    printed(db, args).await.map(drop)
}

/// Runs `hd` with `args`, and gives what it prints, but for the commands of roles, which print it by themselves.
pub(super) async fn printed(db: &PgPool, args: &[&str]) -> anyhow::Result<String> {
    let mut out = Vec::new();
    let args = [&["hd"], args].concat();
    match crate::tests::parse(&args)?.command {
        Command::Customer(command) => {
            cli::customer(db, command, &mut std::io::empty(), &mut out).await
        }
        Command::Requester(command) => {
            cli::requester(db, command, &mut std::io::empty(), &mut out).await
        }
        Command::PersonalData(command) => {
            cli::personal_data(db, command, &mut std::io::empty(), &mut out).await
        }
        Command::Agent(command) => cli::agent(db, command, &mut out).await,
        Command::Role(command) => cli::role(db, command).await,
        Command::Addon(command) => cli::addon(db, command, &mut out).await,
        Command::SignIn(command) => cli::sign_in(db, command, &mut out).await,
        Command::InstallationKey(args) => cli::installation_key(db, args, &mut out).await,
        Command::Import(command) => cli::import(db, command, &mut out).await,
        Command::Serve { .. } | Command::Migrate | Command::Openapi => {
            unreachable!("it is not walked")
        }
    }?;
    // Not all of it is text: an export is a ZIP file.
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// A command that leaves entries.
struct Change {
    /// As [`commands`] has it.
    command: &'static str,
    args: &'static [&'static str],
    /// The kind of each entry it leaves, and what it concerns.
    leaves: &'static [(&'static str, &'static str)],
    /// Whether giving it again does nothing more, and succeeds.
    repeats: bool,
}

const fn change(
    command: &'static str,
    args: &'static [&'static str],
    leaves: &'static [(&'static str, &'static str)],
) -> Change {
    Change {
        command,
        args,
        leaves,
        repeats: true,
    }
}

const fn once(change: Change) -> Change {
    Change {
        repeats: false,
        ..change
    }
}

const BO: &str = "bo@northgate.test";

/// An identity provider for agents, as `serve` and `hd sign-in local off` take it.
pub(super) const STAFF_PROVIDER: &[&str] = &[
    "--oidc-issuer",
    "https://login.example.com/realms/staff",
    "--oidc-client-id",
    "helpdesk",
    "--oidc-client-secret",
    "invented-secret",
    "--public-url",
    "https://helpdesk.example.com",
];

/// An identity provider for requesters, as `serve` and `hd sign-in email-link off` take it.
pub(super) const CUSTOMERS_PROVIDER: &[&str] = &[
    "--portal-oidc-issuer",
    "https://login.example.com/realms/customers",
    "--portal-oidc-client-id",
    "helpdesk-portal",
    "--portal-oidc-client-secret",
    "invented-secret",
    "--public-url",
    "https://helpdesk.example.com",
];

const WALKED: &[Change] = &[
    once(change(
        "customer add NAME --domain --help-desk",
        &["Brightfield", "--domain", "brightfield.test"],
        &[("customer.created", "customer")],
    )),
    once(change(
        "customer anonymise CUSTOMER --name",
        &["Harbor Lane", "--name", "Harbor Lane"],
        &[
            ("customer.anonymising_began", "customer"),
            ("customer.anonymised", "customer"),
        ],
    )),
    once(change(
        "requester export REQUESTER --output --language --max-megabytes",
        &["ada@oakmont.test", "--output", "-"],
        &[("requester.exported", "requester")],
    )),
    once(change(
        "requester anonymise REQUESTER --name",
        &["ada@oakmont.test", "--name", "Ada Reed"],
        &[("requester.anonymised", "requester")],
    )),
    once(change(
        "role add NAME --permission",
        &["Front desk", "--permission", "tickets.reply"],
        &[("role.created", "Front desk")],
    )),
    once(change(
        "agent add EMAIL --name --role --password --password-file --mail-from-name",
        &[BO, "--name", "Bo"],
        &[("agent.added", "Bo")],
    )),
    change(
        "agent set-role EMAIL ROLE",
        &[BO, "Front desk"],
        &[("agent.role_changed", "Bo")],
    ),
    once(change(
        "agent set-password EMAIL --password --password-file --mail-from-name",
        &[BO],
        &[("agent.password_reset", "Bo")],
    )),
    change(
        "agent reset-two-step EMAIL",
        &["cleo@northgate.test"],
        &[("agent.two_step_reset", "New")],
    ),
    change(
        "agent deactivate EMAIL",
        &[BO],
        &[("agent.deactivated", "Bo")],
    ),
    change(
        "agent reactivate EMAIL",
        &[BO],
        &[("agent.reactivated", "Bo")],
    ),
    change(
        "role set NAME --permission",
        &["Front desk", "--permission", "tickets.open"],
        &[("role.permissions_changed", "Front desk")],
    ),
    once(change(
        "role rename NAME NEW_NAME",
        &["Front desk", "Reception"],
        &[("role.renamed", "Front desk")],
    )),
    change(
        "role default NAME",
        &["Reception"],
        &[("role.made_default", "Reception")],
    ),
    once(change(
        "role remove NAME",
        &["Unused"],
        &[("role.removed", "Unused")],
    )),
    once(change(
        "addon add NAME --url --event --scope --token-ends",
        &[
            "watchtower",
            "--url",
            "https://watchtower.example.com",
            "--token-ends",
            "2099-06-30T18:00:00+02:00",
        ],
        &[("addon.registered", "watchtower")],
    )),
    change(
        "addon disable NAME",
        &["watchtower"],
        &[("addon.switched_off", "watchtower")],
    ),
    change(
        "addon enable NAME",
        &["watchtower"],
        &[("addon.switched_on", "watchtower")],
    ),
    change(
        "addon set-url NAME URL",
        &["watchtower", "https://watchtower.example.com/hd"],
        &[("addon.url_changed", "watchtower")],
    ),
    once(change(
        "addon new-token NAME --token-ends",
        &["watchtower", "--token-ends", "2099-12-31T23:59:59Z"],
        &[("addon.secrets_issued", "watchtower")],
    )),
    change(
        "sign-in local off --session-idle-minutes --session-max-hours --oidc-issuer --oidc-client-id \
         --oidc-client-secret --oidc-client-secret-file --oidc-label --oidc-authorized-group \
         --oidc-group-claim --public-url",
        STAFF_PROVIDER,
        &[("local_sign_in.switched_off", "local_sign_in")],
    ),
    change(
        "sign-in local on",
        &[],
        &[("local_sign_in.switched_on", "local_sign_in")],
    ),
    change(
        "sign-in email-link off --session-idle-minutes --session-max-hours --portal-oidc-issuer \
         --portal-oidc-client-id --portal-oidc-client-secret --portal-oidc-client-secret-file \
         --portal-oidc-label --portal-oidc-authorized-group --portal-oidc-group-claim --public-url",
        CUSTOMERS_PROVIDER,
        &[("portal_email_link.switched_off", "portal_email_link")],
    ),
    change(
        "sign-in email-link on",
        &[],
        &[("portal_email_link.switched_on", "portal_email_link")],
    ),
    change(
        "installation-key replace",
        &[
            "--installation-key",
            "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00",
        ],
        &[("installation_key.replaced", "setting")],
    ),
];

/// Every `hd` command leaves the entries of what it changed, made by the command line and from no
/// address, and none when what it is asked for is so already; when the entry cannot be written, it fails
/// and nothing changes. The commands are those `hd` takes: one added later, or an option added to
/// one, fails here until it is among those walked, or among those that need none ([`WITHOUT_ENTRY`]) with
/// why.
#[sqlx::test]
async fn every_command_leaves_an_entry_or_is_listed_as_needing_none(db: PgPool) {
    let mut given = commands(&<crate::Cli as clap::CommandFactory>::command(), "");
    let mut known: Vec<&str> = WALKED.iter().map(|change| change.command).collect();
    known.extend(WITHOUT_ENTRY.iter().flat_map(|(_, commands)| *commands));
    known.extend(TESTED_APART.iter().map(|(command, _)| *command));
    known.sort();
    given.sort();
    assert_eq!(
        given, known,
        "a command that changes what others may do, also by an option, is to leave an entry and be walked \
         here; any other is to be named in WITHOUT_ENTRY with why"
    );

    let api = Client::new(&db).await;
    // The session that reads the record goes on without local sign-in.
    sqlx::query("UPDATE agent_sessions SET opened_with = 'openid_connect'")
        .execute(&db)
        .await
        .unwrap();
    role_with(&db, "Unused", &[]).await;
    asked_for_a_code(&api, "cleo@northgate.test").await;
    let key = InstallationKey::for_tests();
    key.at_startup(&db, &Clock::system()).await.unwrap();
    let oakmont = testing::customer(&db, "Oakmont").await;
    let ada = testing::requester(&db, oakmont, "ada@oakmont.test").await;
    sqlx::query("UPDATE requesters SET name = 'Ada Reed', departed_at = now() WHERE id = $1")
        .bind(ada)
        .execute(&db)
        .await
        .unwrap();
    let harbor = testing::customer(&db, "Harbor Lane").await;
    sqlx::query("UPDATE customers SET offboarded_at = now() WHERE id = $1")
        .bind(harbor)
        .execute(&db)
        .await
        .unwrap();
    for change in WALKED {
        // Without what it takes, which `args` gives.
        let command: Vec<&str> = change
            .command
            .split(' ')
            .take_while(|word| word.starts_with(|first: char| first.is_lowercase()))
            .collect();
        let args = [&command, change.args].concat();
        let before = access(&db).await;
        refuse_entries(&db, true).await;
        assert!(run(&db, &args).await.is_err(), "{args:?}");
        refuse_entries(&db, false).await;
        assert_eq!(
            access(&db).await,
            before,
            "{args:?}: changed without its entry"
        );

        let written = all_entries(&api).await.len();
        for _ in 0..if change.repeats { 2 } else { 1 } {
            run(&db, &args).await.unwrap();
        }
        let entries = all_entries(&api).await.split_off(written);
        let expected: Vec<(&str, &str, &str)> = change
            .leaves
            .iter()
            // That nothing is left of a customer is the core's to say, whoever asked for it.
            .map(|(kind, concerned)| {
                let core = *kind == "customer.anonymised";
                (
                    *kind,
                    if core { "core" } else { "command_line" },
                    *concerned,
                )
            })
            .collect();
        assert_eq!(told(&entries), expected, "{args:?}");
        for entry in &entries {
            assert_eq!(entry["address"], Value::Null, "{args:?}");
            assert_eq!(entry["by_agent_id"], Value::Null, "{args:?}");
        }
    }

    let written = all_entries(&api).await.len();
    for refused in [
        &["agent", "reactivate", "ghost@northgate.test"][..],
        &["addon", "disable", "ghost"],
        &[
            "addon",
            "set-url",
            "watchtower",
            "ftp://watchtower.example.com",
        ],
        &["sign-in", "local", "off"],
    ] {
        assert!(run(&db, refused).await.is_err(), "{refused:?}");
    }
    assert_eq!(all_entries(&api).await.len(), written, "what is refused");
}

/// `hd import` leaves one entry when it is told to apply the files, and changes something: none when it
/// only says what it would do, or finds all as the files have it.
#[sqlx::test]
async fn an_import_by_command_is_one_entry(db: PgPool) {
    let api = Client::new(&db).await;
    let file = std::env::temp_dir().join(format!("hd-customers-{}.csv", uuid::Uuid::new_v4()));
    std::fs::write(&file, "name\nBrightfield\nOakmont\n").unwrap();
    let args = ["import", "--customers", file.to_str().unwrap()];
    let apply = [&args[..], &["--apply"]].concat();
    let mut left = Vec::new();
    for args in [&args[..], &apply, &apply] {
        run(&db, args).await.unwrap();
        left.push(all_entries(&api).await.len());
    }
    std::fs::remove_file(&file).unwrap();
    assert_eq!(left, [0, 1, 1]);
    let entries = all_entries(&api).await;
    assert_eq!(
        told(&entries),
        [("import.applied", "command_line", "import")]
    );
    let counts = serde_json::json!({"customers": {"created": 2, "edited": 0}});
    assert_eq!(entries[0]["after"], counts);
    assert_eq!(entries[0]["address"], Value::Null);
}
