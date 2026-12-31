//! What the security record tells of the changes made with the `hd` commands (docs/domain-rules.md,
//! "Security record"): every command that changes what others may do leaves its entries.

use serde_json::Value;
use sqlx::PgPool;

use super::Client;
use super::role_with;
use super::security_record::{all_entries, refuse_entries, told};
use super::security_record_changes::access;
use crate::Command;
use crate::cli;

/// The commands that need no entry, with why.
const WITHOUT_ENTRY: &[(&str, &[&str])] = &[
    (
        "reading, which changes nothing",
        &[
            "addon list",
            "agent list",
            "customer list",
            "openapi",
            "role list",
            "role permissions",
            "sign-in check",
            "sign-in email-link",
            "sign-in local",
        ],
    ),
    (
        "the customers of the help desk and what is imported of them, as through the API",
        &["customer add", "import"],
    ),
    (
        "the form of the database, which every other command brings up to date too",
        &["migrate"],
    ),
];

/// The command that goes on running, with the test that looks at the entries of its start.
const TESTED_APART: &[(&str, &str)] = &[(
    "serve",
    "`the_core_records_the_sessions_it_ends_as_it_starts`, of the process itself",
)];

/// Each command there is to give, such as `role add`: also one that has others under it and does
/// something of its own without them, such as `sign-in local`.
fn commands(command: &clap::Command, path: &str) -> Vec<String> {
    let mut found = Vec::new();
    if !command.is_subcommand_required_set() {
        found.push(path.to_owned());
    }
    for under in command.get_subcommands() {
        let path = format!("{path} {}", under.get_name());
        found.extend(commands(under, path.trim_start()));
    }
    found
}

/// Runs `hd` with `args`, as its own `main` does once it has the database.
async fn run(db: &PgPool, args: &[&str]) -> anyhow::Result<()> {
    let args = [&["hd"], args].concat();
    match crate::tests::parse(&args)?.command {
        Command::Customer(command) => cli::customer(db, command).await,
        Command::Agent(command) => cli::agent(db, command).await,
        Command::Role(command) => cli::role(db, command).await,
        Command::Addon(command) => cli::addon(db, command).await,
        Command::SignIn(command) => cli::sign_in(db, command, &mut Vec::new()).await,
        Command::Import(command) => cli::import(db, command, &mut Vec::new()).await,
        Command::Serve { .. } | Command::Migrate | Command::Openapi => {
            unreachable!("it is not walked")
        }
    }
}

/// A command that leaves entries.
struct Change {
    /// As the command line has it, without its arguments.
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

const WALKED: &[Change] = &[
    once(change(
        "role add",
        &["Front desk", "--permission", "tickets.reply"],
        &[("role.created", "Front desk")],
    )),
    once(change(
        "agent add",
        &[BO, "--name", "Bo"],
        &[("agent.added", "Bo")],
    )),
    change(
        "agent set-role",
        &[BO, "Front desk"],
        &[("agent.role_changed", "Bo")],
    ),
    once(change(
        "agent set-password",
        &[BO],
        &[("agent.password_reset", "Bo")],
    )),
    change("agent deactivate", &[BO], &[("agent.deactivated", "Bo")]),
    change("agent reactivate", &[BO], &[("agent.reactivated", "Bo")]),
    change(
        "role set",
        &["Front desk", "--permission", "tickets.open"],
        &[("role.permissions_changed", "Front desk")],
    ),
    once(change(
        "role rename",
        &["Front desk", "Reception"],
        &[("role.renamed", "Front desk")],
    )),
    change(
        "role default",
        &["Reception"],
        &[("role.made_default", "Reception")],
    ),
    once(change(
        "role remove",
        &["Unused"],
        &[("role.removed", "Unused")],
    )),
    once(change(
        "addon add",
        &["watchtower", "--url", "https://watchtower.example.com"],
        &[("addon.registered", "watchtower")],
    )),
    change(
        "addon disable",
        &["watchtower"],
        &[("addon.switched_off", "watchtower")],
    ),
    change(
        "addon enable",
        &["watchtower"],
        &[("addon.switched_on", "watchtower")],
    ),
    change(
        "addon set-url",
        &["watchtower", "https://watchtower.example.com/hd"],
        &[("addon.url_changed", "watchtower")],
    ),
    once(change(
        "addon new-token",
        &["watchtower"],
        &[("addon.secrets_issued", "watchtower")],
    )),
    change(
        "sign-in local off",
        &[
            "--oidc-issuer",
            "https://login.example.com/realms/staff",
            "--oidc-client-id",
            "helpdesk",
            "--oidc-client-secret",
            "invented-secret",
            "--public-url",
            "https://helpdesk.example.com",
        ],
        &[("local_sign_in.switched_off", "local_sign_in")],
    ),
    change(
        "sign-in local on",
        &[],
        &[("local_sign_in.switched_on", "local_sign_in")],
    ),
    change(
        "sign-in email-link off",
        &[
            "--portal-oidc-issuer",
            "https://login.example.com/realms/customers",
            "--portal-oidc-client-id",
            "helpdesk-portal",
            "--portal-oidc-client-secret",
            "invented-secret",
            "--public-url",
            "https://helpdesk.example.com",
        ],
        &[("portal_email_link.switched_off", "portal_email_link")],
    ),
    change(
        "sign-in email-link on",
        &[],
        &[("portal_email_link.switched_on", "portal_email_link")],
    ),
];

/// Every `hd` command leaves the entries of what it changed, made by the command line and from no
/// address, and none when what it is asked for is so already; when the entry cannot be written, it fails
/// and nothing changes. The commands are those `hd` takes: one added later fails here until it is among
/// those walked, or among those that need no entry ([`WITHOUT_ENTRY`]) with why.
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
        "a command that changes what others may do is to leave an entry and be walked here; any other \
         is to be named in WITHOUT_ENTRY with why"
    );

    let api = Client::new(&db).await;
    // The session that reads the record goes on without local sign-in.
    sqlx::query("UPDATE agent_sessions SET opened_with = 'openid_connect'")
        .execute(&db)
        .await
        .unwrap();
    role_with(&db, "Unused", &[]).await;
    for change in WALKED {
        let command: Vec<&str> = change.command.split(' ').collect();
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
            .map(|(kind, concerned)| (*kind, "command_line", *concerned))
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
