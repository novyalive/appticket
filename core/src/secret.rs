//! Secrets given in a variable or read from a file, and those the core makes.
//!
//! Every secret of the core can be read from a file, so that Compose keeps secrets out of its
//! environment file and Kubernetes can mount them (ADR 0009). A secret is an argument whose
//! environment value is hidden (`hide_env_values`), next to a `_FILE` argument naming the file;
//! a test checks that every such argument has one.

use std::path::{Path, PathBuf};

use anyhow::Context;
use uuid::Uuid;

/// A secret made by the core, such as a session's token or a password: 244 random bits from the operating
/// system's generator, as two v4 UUIDs.
pub fn random() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// Declares the arguments of a secret: `--<long>` / `<ENV>` with its value hidden, and
/// `--<long>-file` / `<ENV>_FILE`. The value is reached only through `read`, so that giving both
/// is refused wherever the secret is used. With `hides_path` the file's path, in whose place somebody
/// may have put the secret itself, is in no error, nor in the help or where the settings are written out.
macro_rules! secret {
    ($name:ident {
        long: $long:literal,
        env: $env:literal,
        value_name: $value_name:literal,
        help: $help:literal $(,
        global: $global:literal)? $(,
        hides_path: $hides_path:literal)? $(,)?
    }) => {
        #[derive(clap::Args, Clone, Default)]
        pub struct $name {
            #[arg(id = $env, long = $long, env = $env, hide_env_values = true,
                value_name = $value_name, help = $help $(, global = $global)?)]
            value: Option<String>,
            #[arg(id = concat!($env, "_FILE"), long = concat!($long, "-file"),
                env = concat!($env, "_FILE"), hide_env_values = false $(|| $hides_path)?,
                value_name = "FILE",
                help = concat!("A file holding ", $env, ", such as a mounted secret")
                $(, global = $global)?)]
            file: Option<PathBuf>,
        }

        // Without the secret, wherever the settings it is one of are written out.
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let hides_path = false $(|| $hides_path)?;
                let shown = |file| if hides_path { Path::new("***") } else { file };
                f.debug_struct(stringify!($name))
                    .field("value", &self.value.as_ref().map(|_| "***"))
                    .field("file", &self.file.as_deref().map(shown))
                    .finish()
            }
        }

        impl $name {
            /// The secret, from its variable or its file.
            pub fn read(self) -> anyhow::Result<Option<String>> {
                read($env, self.value, self.file.as_deref(), false $(|| $hides_path)?)
            }

            /// The secret given as a value, as tests set it.
            #[cfg(test)]
            #[allow(dead_code, reason = "not every secret is set by a test")]
            pub fn given(value: &str) -> Self {
                Self {
                    value: Some(value.to_owned()),
                    file: None,
                }
            }

            /// The secret given as a file, as tests set it.
            #[cfg(test)]
            #[allow(dead_code, reason = "not every secret is set by a test")]
            pub fn from_file(file: PathBuf) -> Self {
                Self {
                    value: None,
                    file: Some(file),
                }
            }

            /// The secret given both as a value and as a file, which `read` refuses.
            #[cfg(test)]
            #[allow(dead_code, reason = "not every secret is set by a test")]
            pub fn given_and_from_file(value: &str, file: PathBuf) -> Self {
                Self {
                    value: Some(value.to_owned()),
                    file: Some(file),
                }
            }
        }
    };
}

secret!(DatabaseUrl {
    long: "database-url",
    env: "HD_DATABASE_URL",
    value_name: "URL",
    help: "PostgreSQL connection string, as postgres://user:password@host[:port]/database \
     (percent-encode @, / and : inside the user name or password). Or give the database as \
     separate parameters: HD_DATABASE_HOST, HD_DATABASE_PORT, HD_DATABASE_NAME, HD_DATABASE_USER \
     and HD_DATABASE_PASSWORD or HD_DATABASE_PASSWORD_FILE.",
    global: true,
});
secret!(DatabasePassword {
    long: "database-password",
    env: "HD_DATABASE_PASSWORD",
    value_name: "PASSWORD",
    help: "Password of HD_DATABASE_USER, with no percent-encoding. Surrounding whitespace is \
     removed, as from every secret, so a password cannot start or end with a space.",
    global: true,
});
secret!(ImapUrl {
    long: "imap-url",
    env: "HD_IMAP_URL",
    value_name: "URL",
    help: "Mailbox to read, as imaps://user:password@host[:port]/MAILBOX (imap:// only for a server \
     on this machine). Without it no mail is read.",
});
secret!(SmtpUrl {
    long: "smtp-url",
    env: "HD_SMTP_URL",
    value_name: "URL",
    help: "Server that sends replies: smtps://user:password@host[:port] or \
     smtp://user:password@host[:port]?tls=required (plain smtp:// only for a server on this \
     machine). Without it replies wait in the outbox.",
});
secret!(AgentPassword {
    long: "password",
    env: "HD_AGENT_PASSWORD",
    value_name: "PASSWORD",
    help: "The password to set; prefer the variable or its file to the option, which other users of \
     the machine can see. Without it one is generated and printed once.",
});
secret!(OidcClientSecret {
    long: "oidc-client-secret",
    env: "HD_OIDC_CLIENT_SECRET",
    value_name: "SECRET",
    help: "The client's secret",
});
secret!(InstallationKey {
    long: "installation-key",
    env: "HD_INSTALLATION_KEY",
    value_name: "KEY",
    help: "The key that encrypts the secrets of agents' apps: 64 hexadecimal digits, as `openssl rand -hex 32` \
     makes them; prefer the variable or its file to the option, which other users of the machine \
     can see. Keep a copy apart from the database's dumps, which do not hold it",
    global: true,
    hides_path: true,
});
secret!(PortalOidcClientSecret {
    long: "portal-oidc-client-secret",
    env: "HD_PORTAL_OIDC_CLIENT_SECRET",
    value_name: "SECRET",
    help: "The secret of the portal's client at the identity provider for requesters",
});

/// The secret `variable` gives, either as its `value` or read from its `_FILE` variant's `file`.
/// Either is trimmed of surrounding whitespace. A blank value counts as not given, as an unset
/// variable does; a blank file, a missing one or giving both is an error naming the variables
/// and, unless `hides_path`, the file.
pub fn read(
    variable: &str,
    value: Option<String>,
    file: Option<&Path>,
    hides_path: bool,
) -> anyhow::Result<Option<String>> {
    let value = value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    match (value, file) {
        (Some(_), Some(_)) => anyhow::bail!("set {variable} or {variable}_FILE, not both"),
        (Some(value), None) => Ok(Some(value)),
        (None, Some(file)) => {
            let named = if hides_path {
                format!("the file that {variable}_FILE names")
            } else {
                format!("{variable}_FILE {}", file.display())
            };
            let content =
                std::fs::read_to_string(file).with_context(|| format!("reading {named}"))?;
            let secret = content.trim();
            if secret.is_empty() {
                anyhow::bail!("{named} is empty");
            }
            Ok(Some(secret.to_owned()))
        }
        (None, None) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("hd-secret-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_secret_is_not_written_out_with_its_settings() {
        let shown = format!("{:?}", AgentPassword::given("four tall lamps"));
        assert_eq!(shown, r#"AgentPassword { value: Some("***"), file: None }"#);
        let file = PathBuf::from("agent-password");
        let shown = format!("{:?}", AgentPassword::from_file(file.clone()));
        assert_eq!(
            shown,
            r#"AgentPassword { value: None, file: Some("agent-password") }"#
        );
        let shown = format!("{:?}", InstallationKey::from_file(file));
        assert_eq!(
            shown,
            r#"InstallationKey { value: None, file: Some("***") }"#
        );
    }

    #[test]
    fn a_secret_comes_from_its_variable_or_from_its_file_trimmed() {
        let dir = dir();
        let file = dir.join("imap-url");
        std::fs::write(&file, "imaps://helpdesk:p%40ss@mail.example.com/INBOX\n").unwrap();

        assert_eq!(
            read("HD_IMAP_URL", Some("given".to_owned()), None, false).unwrap(),
            Some("given".to_owned())
        );
        assert_eq!(
            read("HD_IMAP_URL", None, Some(&file), false).unwrap(),
            Some("imaps://helpdesk:p%40ss@mail.example.com/INBOX".to_owned())
        );
        assert_eq!(read("HD_IMAP_URL", None, None, false).unwrap(), None);
        assert_eq!(
            read("HD_IMAP_URL", Some(String::new()), None, false).unwrap(),
            None
        );
        assert_eq!(
            read("HD_IMAP_URL", Some(" \n".to_owned()), None, false).unwrap(),
            None
        );
        assert_eq!(
            read("HD_IMAP_URL", Some(" given\n".to_owned()), None, false).unwrap(),
            Some("given".to_owned())
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn giving_a_secret_and_its_file_is_refused_naming_both() {
        let dir = dir();
        let file = dir.join("smtp-url");
        std::fs::write(&file, "smtps://helpdesk:secret@mail.example.com").unwrap();

        let error = read("HD_SMTP_URL", Some("given".to_owned()), Some(&file), false)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("HD_SMTP_URL ") && error.contains("HD_SMTP_URL_FILE"),
            "{error}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_missing_or_empty_file_is_refused_naming_the_variable_and_the_path() {
        let dir = dir();
        let missing = dir.join("missing");
        let empty = dir.join("empty");
        std::fs::write(&empty, " \n").unwrap();

        for file in [&missing, &empty] {
            let error = format!(
                "{:#}",
                read("HD_DATABASE_URL", None, Some(file), false).unwrap_err()
            );
            assert!(
                error.contains("HD_DATABASE_URL_FILE")
                    && error.contains(&file.display().to_string()),
                "{error}"
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
