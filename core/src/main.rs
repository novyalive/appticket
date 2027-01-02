// The tests serve add-ons and identity providers of their own. Clippy looks at the core's own routes where
// it is built without the tests (core/clippy.toml).
#![cfg_attr(test, allow(clippy::disallowed_methods))]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};
use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::EnvFilter;

use crate::faults::Setting;

mod actor;
mod addon_runs;
mod addon_tickets;
mod addons;
mod address_mask;
mod advisory_locks;
mod agents;
mod announcements;
mod anonymising;
mod asset_kinds;
mod asset_link_proposals;
mod asset_states;
mod auth;
mod authenticator_app;
mod catalog;
mod cli;
mod clock;
mod conflicts;
mod connection_failure;
mod core_runs;
mod customer_access;
mod customers;
mod database;
mod drafts;
mod email_link;
mod error;
mod external_references;
mod faults;
mod figures_per_agent;
mod http;
mod http_client;
mod identities;
mod imap;
mod import;
mod inbox_time_limit;
mod installation_key;
mod key_requesters;
mod known_browsers;
mod linked_addons;
mod live_details;
mod local_sign_in;
mod long_reads;
mod mail;
mod mail_status;
mod migrations;
mod name_lists;
mod new_ticket_limit;
mod oidc;
mod outbound;
mod pages;
mod parents;
mod password_links;
mod passwords;
mod personal_data_export;
mod portal;
mod portal_tickets;
mod postgres_version;
mod proposals;
mod remote_access;
mod removed_passages;
mod requesters;
mod roles;
mod secret;
mod security_record;
mod sentences;
mod sign_in_limits;
mod sign_in_under_way;
mod sites;
mod slas;
mod snapshot;
mod solution;
mod spreadsheet;
mod statistics;
mod supplied_assets;
#[cfg(test)]
mod testing;
mod ticket_deadlines;
mod ticket_history;
mod tickets;
mod tls;
mod topics;
mod triage;
mod two_step_sign_in;
mod waiting;
mod way_to_sign_in;
mod working_time;

#[derive(Parser)]
#[command(about = "Help desk core")]
struct Cli {
    #[command(flatten)]
    database: database::Settings,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Apply pending database migrations and serve the HTTP API.
    Serve {
        /// Address the HTTP API listens on.
        #[arg(long, env = "HD_LISTEN", default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
        #[command(flatten)]
        imap_url: secret::ImapUrl,
        #[command(flatten)]
        smtp_url: Box<secret::SmtpUrl>,
        /// PEM file of extra certificate authorities to trust for the mail servers.
        #[arg(long, env = "HD_MAIL_CA_FILE")]
        mail_ca_file: Option<std::path::PathBuf>,
        /// The help desk's own address, which replies are sent from. Without it the help
        /// desk sends no mail: agents cannot reply, and resolve tickets with an internal note.
        #[arg(long, env = "HD_MAIL_FROM")]
        mail_from: Option<String>,
        #[command(flatten)]
        help_desk: cli::HelpDeskName,
        /// Import the mail already in the mailbox on the first read. By default only mail that
        /// arrives after the first read becomes tickets.
        #[arg(long, env = "HD_IMAP_IMPORT_EXISTING")]
        imap_import_existing: bool,
        /// Seconds between two reads of the mailbox.
        #[arg(long, env = "HD_IMAP_POLL_SECONDS", default_value_t = 30)]
        imap_poll_seconds: u64,
        /// The largest message read whole, in bytes. A larger one is kept with its sender, its
        /// subject and a line saying that it was too large, without its body being downloaded.
        #[arg(long, env = "HD_MAIL_MAX_MESSAGE_BYTES",
            default_value_t = imap::DEFAULT_MAX_MESSAGE_BYTES,
            value_parser = imap::parse_max_message_bytes, allow_negative_numbers = true)]
        mail_max_message_bytes: u64,
        /// The built UI (`web/dist`) to serve next to the API. Without it only the API is
        /// served, as in development, where Vite serves the UI.
        #[arg(long, env = "HD_WEB_DIR")]
        web_dir: Option<PathBuf>,
        /// Other web sites that may show the help desk in a frame, as origins separated by commas
        /// (https://intranet.example.com). Without them none can.
        #[arg(long, env = "HD_FRAME_ANCESTORS", default_value = "", hide_default_value = true,
            value_parser = http::parse_frame_ancestors)]
        frame_ancestors: http::FrameAncestors,
        /// Failed sign-ins within the window, for an account or from an address, after which
        /// attempts are slowed: the next four wait 1, 2, 4 and 8 seconds, and attempts after
        /// those are refused until a window has passed since the last failure.
        #[arg(long, env = "HD_SIGN_IN_FAILURES", default_value_t = 5,
            value_parser = clap::value_parser!(u32).range(1..=100))]
        sign_in_failures: u32,
        /// Seconds over which failed sign-ins are counted, and that a refusal lasts.
        #[arg(long, env = "HD_SIGN_IN_WINDOW_SECONDS", default_value_t = 900,
            value_parser = clap::value_parser!(u64).range(1..=86_400))]
        sign_in_window_seconds: u64,
        /// Links to sign in to the portal sent within the window to addresses of one registered
        /// domain that lead to no requester yet, after which no more are sent to such addresses
        /// until the oldest has left the window. A requester's addresses are never counted.
        #[arg(long, env = "HD_SIGN_IN_LINKS_PER_DOMAIN",
            default_value_t = sign_in_limits::DEFAULT_LINKS_PER_DOMAIN,
            value_parser = clap::value_parser!(u32).range(1..=10_000))]
        sign_in_links_per_domain: u32,
        /// Reverse proxies, as addresses or networks separated by commas (192.0.2.10,
        /// 198.51.100.0/24), whose X-Forwarded-For gives the address a sign-in counts under.
        /// Without them the header is ignored and a sign-in counts under its connection's address.
        #[arg(long, env = "HD_TRUSTED_PROXIES", default_value = "", hide_default_value = true,
            value_parser = http::parse_proxies)]
        trusted_proxies: http::TrustedProxies,
        #[command(flatten)]
        session_limits: auth::SessionLimitSettings,
        #[command(flatten)]
        installation_key: Box<secret::InstallationKey>,
        /// The address agents open the help desk at, such as https://helpdesk.example.com:
        /// https:// unless on this machine. The identity providers send agents and requesters
        /// back to it after they sign in; needed with an identity provider. A browser that names
        /// only the address of the page a change starts from (Origin) must name this one.
        #[arg(long, env = "HD_PUBLIC_URL")]
        public_url: Option<String>,
        #[command(flatten)]
        identity_provider: Box<oidc::Settings>,
        #[command(flatten)]
        portal_identity_provider: Box<oidc::PortalSettings>,
    },
    /// Apply pending database migrations and exit; a new database gets the asset kinds and the
    /// topics a help desk starts with.
    Migrate,
    /// Manage customers.
    #[command(subcommand)]
    Customer(cli::CustomerCommand),
    /// Anonymise requesters who left their customer.
    #[command(subcommand)]
    Requester(cli::RequesterCommand),
    /// What is kept of people, and for how long.
    #[command(subcommand)]
    PersonalData(cli::PersonalDataCommand),
    /// Manage agents.
    #[command(subcommand)]
    Agent(cli::AgentCommand),
    /// Manage roles and their permissions.
    #[command(subcommand)]
    Role(cli::RoleCommand),
    /// Manage add-ons.
    #[command(subcommand)]
    Addon(cli::AddonCommand),
    /// How agents and requesters sign in: switch local sign-in and the portal's e-mail link off
    /// and on, and check the identity provider.
    #[command(subcommand)]
    SignIn(cli::SignInCommand),
    /// Show whether the installation has the key that encrypts the secrets of agents' apps, or replace
    /// one that is lost.
    InstallationKey(cli::InstallationKeyArgs),
    /// Import customers, sites, requesters and assets from CSV files: shows what it would do,
    /// and does it with --apply (--help lists the columns).
    Import(cli::ImportArgs),
    /// Print the OpenAPI specification of the HTTP API (needs no database).
    Openapi,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // A missing .env file is fine: the variables can come from the environment.
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_env("HD_LOG").unwrap_or_else(|_| EnvFilter::new("info,sqlx=warn")),
        )
        // On standard error, so that a command's output holds only what it prints, such as an
        // add-on's token. Colours only on a terminal: container logs stay plain text.
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();

    // Before parsing, which would refuse the flag in its own words, not naming what replaced it.
    refuse_removed_settings(std::env::args_os())?;
    let cli = Cli::parse();
    // The commands that need no database, so that they work before anything else is set up.
    let command = match cli.command {
        Command::Openapi => {
            println!("{}", http::openapi().to_pretty_json()?);
            return Ok(());
        }
        Command::SignIn(cli::SignInCommand::Check { provider }) => {
            return cli::sign_in_check(*provider, &mut std::io::stdout()).await;
        }
        command => command,
    };
    let (database, tls_warning) = cli.database.connect_options()?;
    // The server warns at every start; a one-off command such as `hd agent add` does not repeat
    // it.
    if let (Some(warning), Command::Serve { .. }) = (&tls_warning, &command) {
        tracing::warn!("{warning}");
    }
    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect_with(database)
        .await
        .context("connecting to the database")?;
    postgres_version::check(&db).await?;
    let before = migrations::apply(&db).await?;
    let by_clock = clock::Clock::system();
    let serves = matches!(command, Command::Serve { .. });
    let recording = if serves {
        security_record::Recording::core(&by_clock)
    } else {
        security_record::Recording::command_line()
    };
    core_runs::upgraded(&db, recording, core_runs::VERSION, before, serves)
        .await
        .context("recording the upgrade")?;

    match command {
        Command::Migrate | Command::Openapi => Ok(()),
        Command::Customer(command) => {
            let (input, out) = (&mut std::io::stdin().lock(), &mut std::io::stdout());
            cli::customer(&db, command, input, out).await
        }
        Command::Requester(command) => {
            let terminal = std::io::IsTerminal::is_terminal(&std::io::stdout());
            cli::refuse_a_file_on_a_terminal(&command, terminal)?;
            let (input, out) = (&mut std::io::stdin().lock(), &mut std::io::stdout());
            cli::requester(&db, command, input, out).await
        }
        Command::PersonalData(command) => {
            let (input, out) = (&mut std::io::stdin().lock(), &mut std::io::stdout());
            cli::personal_data(&db, command, input, out).await
        }
        Command::Agent(command) => cli::agent(&db, command, &mut std::io::stdout()).await,
        Command::Role(command) => cli::role(&db, command).await,
        Command::Addon(command) => cli::addon(&db, command, &mut std::io::stdout()).await,
        Command::SignIn(command) => cli::sign_in(&db, command, &mut std::io::stdout()).await,
        Command::InstallationKey(args) => {
            cli::installation_key(&db, args, &mut std::io::stdout()).await
        }
        Command::Import(args) => cli::import(&db, args, &mut std::io::stdout()).await,
        Command::Serve {
            listen,
            imap_url,
            smtp_url,
            mail_ca_file,
            mail_from,
            help_desk: cli::HelpDeskName { mail_from_name },
            imap_import_existing,
            imap_poll_seconds,
            mail_max_message_bytes,
            web_dir,
            frame_ancestors,
            sign_in_failures,
            sign_in_window_seconds,
            sign_in_links_per_domain,
            trusted_proxies,
            session_limits,
            installation_key,
            public_url,
            identity_provider,
            portal_identity_provider,
        } => {
            let session_limits = session_limits.limits()?;
            // One that is no key stops the core; a missing one, or another than before, does not.
            let installation_key = installation_key::InstallationKey::read(*installation_key)?;
            // A provider configured in part stops the core; one that is down at startup does not,
            // since it is asked only when an agent signs in through it.
            let (identity_provider, identity_provider_activity) = match oidc::Config::from_settings(
                *identity_provider,
                public_url.as_deref(),
            )? {
                Some(config) => {
                    tracing::info!(issuer = %config.issuer.as_str(), "agents can sign in through the OpenID Connect identity provider");
                    let (provider, activity) = http::connect_identity_provider(config)?;
                    (Some(provider), Some(activity))
                }
                None => (None, None),
            };
            // The same for the identity provider for requesters, which only the portal uses.
            let portal_identity_provider = match oidc::Config::from_portal_settings(
                *portal_identity_provider,
                public_url.as_deref(),
            )? {
                Some(config) => {
                    tracing::info!(issuer = %config.issuer.as_str(), "requesters can sign in to the portal through the OpenID Connect identity provider for requesters");
                    Some(oidc::Provider::new(config)?)
                }
                None => None,
            };
            let core = security_record::Recording::core(&by_clock);
            let limits = &session_limits;
            local_sign_in::at_startup(&db, core, limits, identity_provider.is_some())
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            email_link::at_startup(&db, core, limits, portal_identity_provider.is_some())
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            if let Some(dir) = &web_dir
                && !dir.join("index.html").is_file()
            {
                anyhow::bail!(
                    "HD_WEB_DIR is {}, which has no index.html: point it at the built UI (web/dist)",
                    dir.display()
                );
            }
            let sender = mail_from
                .map(|address| outbound::Sender::new(&address, &mail_from_name))
                .transpose()?;
            if sender.is_none() {
                tracing::warn!(
                    "HD_MAIL_FROM is not set: the help desk sends no mail, so agents cannot reply, and resolve tickets with an internal note"
                );
            }
            let smtp_url = smtp_url.read()?;
            let imap_url = imap_url.read()?;
            let settings = settings_needed(&SettingsGiven {
                imap: imap_url.is_some(),
                smtp: smtp_url.is_some(),
                sender: sender.is_some(),
                public_url: public_url.as_deref(),
                trusted_proxies: !trusted_proxies.is_empty(),
                installation_key: installation_key.is_given(),
            });
            let set = faults::Set {
                reads_mail: imap_url.is_some(),
                sends_mail: smtp_url.is_some(),
                settings: &settings,
            };
            faults::at_startup(&db, &by_clock, &set)
                .await
                .context("recording the settings that are missing")?;
            installation_key
                .at_startup(&db, &by_clock)
                .await
                .context("checking the installation's key")?;
            let links = link_settings(public_url.as_deref(), sender.as_ref(), smtp_url.is_some());
            let portal_links =
                links.map(|(url, sender)| portal::LinkSender::new(url, sender.clone()));
            let mut mailbox_user = None;
            let mut mail = mail_status::MailStatus::default();
            match imap_url {
                Some(url) => {
                    let mut config = imap::MailboxConfig::from_url(&url, mail_ca_file.clone())?;
                    config.import_existing = imap_import_existing;
                    config.max_message_bytes = mail_max_message_bytes;
                    tracing::info!(host = %config.host, tls = config.tls, mailbox = %config.mailbox, "reading mail");
                    let tracker = mail_status::Tracker::new(
                        format!("{}:{} ({})", config.host, config.port, config.mailbox),
                        vec![config.password.clone()],
                    );
                    mail.reading = Some(tracker.clone());
                    mailbox_user = Some(config.user.clone());
                    tokio::spawn(imap::poll(
                        db.clone(),
                        config,
                        Duration::from_secs(imap_poll_seconds.max(1)),
                        tracker,
                        clock::Clock::system(),
                    ));
                }
                None => tracing::warn!("HD_IMAP_URL is not set: no mail will be read"),
            }
            let password_links = links.map(|(url, sender)| {
                password_links::PasswordLinkSender::new(
                    url,
                    sender.clone(),
                    mailbox_user.as_deref(),
                )
            });
            match smtp_url {
                Some(url) => {
                    let transport = outbound::transport(&url, mail_ca_file.as_ref())?;
                    let tracker = outbound::tracker(&url)?;
                    mail.sending = Some(tracker.clone());
                    tokio::spawn(outbound::look_for_it_back(
                        db.clone(),
                        transport.clone(),
                        clock::Clock::system(),
                        faults::LOOKING,
                    ));
                    tokio::spawn(outbound::deliver(
                        db.clone(),
                        transport,
                        Duration::from_secs(5),
                        tracker,
                        clock::Clock::system(),
                    ));
                }
                None => tracing::warn!("HD_SMTP_URL is not set: replies stay in the outbox"),
            }
            let addon_client = addons::http_client()?;
            tokio::spawn(addons::deliver(
                db.clone(),
                addon_client.clone(),
                clock::Clock::system(),
                Duration::from_secs(5),
            ));
            tokio::spawn(asset_states::look_for_those_back(
                db.clone(),
                addon_client.clone(),
                clock::Clock::system(),
                faults::LOOKING,
            ));
            tokio::spawn(addons::removal::remove_ended_every(
                db.clone(),
                clock::Clock::system(),
                Duration::from_secs(600),
            ));
            tokio::spawn(addon_runs::tell_every(
                db.clone(),
                clock::Clock::system(),
                Duration::from_secs(10),
            ));
            tokio::spawn(auth::forget_ended_every(
                db.clone(),
                session_limits.clone(),
                Duration::from_secs(60),
            ));
            tokio::spawn(security_record::retention::remove_past_every(
                db.clone(),
                clock::Clock::system(),
                Duration::from_secs(60),
            ));
            tokio::spawn(anonymising::by_time::anonymise_past_every(
                db.clone(),
                clock::Clock::system(),
                Duration::from_secs(60),
            ));
            tokio::spawn(anonymising::customers::go_on_every(
                db.clone(),
                clock::Clock::system(),
                Duration::from_secs(10),
            ));
            let stop = tokio_util::sync::CancellationToken::new();
            let forwarder = security_record::forwarding::Forwarder::new(
                db.clone(),
                clock::Clock::system(),
                public_url.as_deref(),
            );
            let forwarding =
                tokio::spawn(forwarder.forward_every(Duration::from_secs(5), stop.clone()));
            if trusted_proxies.is_empty() {
                let consequence = "HD_TRUSTED_PROXIES is not set: X-Forwarded-For is ignored, so \
                    behind a reverse proxy everyone counts under the proxy's one address, and a \
                    few failed sign-ins hold back everybody's";
                if behind_a_proxy(public_url.as_deref()) {
                    tracing::warn!("{consequence}: set it to the proxy's addresses");
                } else {
                    tracing::info!("{consequence}");
                }
            }
            // Whatever stops a start has by now.
            let listener = http::listener(listen).await?;
            let run = core_runs::Run::start(db.clone(), clock::Clock::system(), core_runs::VERSION)
                .await
                .context("recording the start")?;
            let stop_running = tokio_util::sync::CancellationToken::new();
            let running = tokio::spawn(run.until(stop_running.clone()));
            let state = http::AppState {
                db,
                sender,
                mail,
                passwords: passwords::Passwords::new(&mail_from_name),
                sign_in_limits: sign_in_limits::SignInLimits::new(
                    sign_in_failures,
                    Duration::from_secs(sign_in_window_seconds),
                    sign_in_links_per_domain,
                ),
                session_limits,
                installation_key,
                trusted_proxies,
                own_origin: http::OwnOrigin::of(public_url.as_deref()),
                syslog_hostname: security_record::hostname(public_url.as_deref()),
                identity_provider,
                identity_provider_activity,
                portal_identity_provider,
                addon_client,
                clock: clock::Clock::system(),
                asset_states: asset_states::Cache::default(),
                portal_links,
                password_links,
                after_answer: tokio_util::task::TaskTracker::new(),
                exports: Default::default(),
                what_ifs: Default::default(),
                syslog_tries: Default::default(),
                token_uses: Default::default(),
            };
            let served = http::serve(state, listener, web_dir, frame_ancestors).await;
            // One that ends for an error has not stopped, as the next one then tells.
            if served.is_ok() {
                stop_running.cancel();
                let _ = tokio::time::timeout(core_runs::STOPPING, running).await;
            }
            // Whatever is not sent by then waits in the database for the next core.
            stop.cancel();
            let limit = security_record::forwarding::STOPPING + Duration::from_secs(1);
            let _ = tokio::time::timeout(limit, forwarding).await;
            served
        }
    }
}

/// Which of the settings that the record tells of the core was given; `public_url` is HD_PUBLIC_URL.
struct SettingsGiven<'a> {
    imap: bool,
    smtp: bool,
    sender: bool,
    public_url: Option<&'a str>,
    trusted_proxies: bool,
    installation_key: bool,
}

/// Each of those settings by its name: given, missing or not needed.
fn settings_needed(given: &SettingsGiven) -> [(&'static str, Setting); 6] {
    let public_url = given.public_url.is_some_and(|url| !url.trim().is_empty());
    // Only what stands in front of the core for certain has it need the proxy's addresses.
    let trusted_proxies = match given.trusted_proxies {
        false if !behind_a_proxy(given.public_url) => Setting::NotNeeded,
        given => Setting::needed(given),
    };
    [
        ("HD_IMAP_URL", Setting::needed(given.imap)),
        ("HD_SMTP_URL", Setting::needed(given.smtp)),
        ("HD_MAIL_FROM", Setting::needed(given.sender)),
        ("HD_PUBLIC_URL", Setting::needed(public_url)),
        ("HD_TRUSTED_PROXIES", trusted_proxies),
        (
            installation_key::SETTING,
            Setting::needed(given.installation_key),
        ),
    ]
}

/// Whether a reverse proxy stands in front of the core for certain: the core itself serves plain
/// HTTP, so that something else serves a `public_url` (HD_PUBLIC_URL) that is https://.
fn behind_a_proxy(public_url: Option<&str>) -> bool {
    public_url
        .and_then(|url| url::Url::parse(url.trim()).ok())
        .is_some_and(|url| url.scheme() == "https")
}

/// Where the links sent by e-mail lead and who sends them, those of requesters to sign in to the portal
/// and those of agents to choose a new password: under `public_url` (HD_PUBLIC_URL), from `sender`
/// (HD_MAIL_FROM), through the mail server when `smtp` says one is set (HD_SMTP_URL). Without any of
/// them, or with a public address that is not https:// away from this machine, over which a link would
/// travel in clear, no links are sent, as the log says; the rest of the help desk works as before.
fn link_settings<'a>(
    public_url: Option<&'a str>,
    sender: Option<&'a outbound::Sender>,
    smtp: bool,
) -> Option<(&'a str, &'a outbound::Sender)> {
    let why_not = match (
        public_url.map(str::trim).filter(|url| !url.is_empty()),
        sender,
    ) {
        (None, _) => "HD_PUBLIC_URL is not set".to_owned(),
        (_, None) => "HD_MAIL_FROM is not set".to_owned(),
        _ if !smtp => "HD_SMTP_URL is not set".to_owned(),
        (Some(url), Some(sender)) => match oidc::secure_unless_local(url, "HD_PUBLIC_URL") {
            Ok(()) => return Some((url, sender)),
            Err(error) => format!("{error:#}"),
        },
    };
    tracing::warn!(
        "{why_not}: requesters cannot get links to sign in to the portal, nor agents links to choose a new \
         password"
    );
    None
}

/// Refuses a setting that is gone, rather than giving the deployment another session length than
/// it asked for: sessions last the same however the agent signs in (ADR 0013). It was the
/// variable HD_OIDC_SESSION_HOURS or the flag --oidc-session-hours of `args`; the variable set to
/// nothing, as a Compose file passes along a variable .env does not set, is no setting.
fn refuse_removed_settings(
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> anyhow::Result<()> {
    const FLAG: &str = "--oidc-session-hours";
    let flag = args.into_iter().any(|arg| {
        arg.to_str()
            .is_some_and(|arg| arg == FLAG || arg.starts_with(&format!("{FLAG}=")))
    });
    let variable =
        std::env::var("HD_OIDC_SESSION_HOURS").is_ok_and(|value| !value.trim().is_empty());
    let removed = if flag {
        FLAG
    } else if variable {
        "HD_OIDC_SESSION_HOURS"
    } else {
        return Ok(());
    };
    anyhow::bail!(
        "{removed} is no longer read, as sessions now last the same however the agent signs in: \
         remove it, and set HD_SESSION_MAX_HOURS or --session-max-hours (1 to 24 hours from the \
         sign-in, 10 by default) and HD_SESSION_IDLE_MINUTES or --session-idle-minutes (5 to 480 \
         minutes without activity, 60 by default) if the defaults do not suit; in the chart, \
         core.session.maxHours and core.session.idleMinutes"
    )
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, FromArgMatches, Parser};

    use super::{Cli, Command, Setting};
    use crate::cli::{AddonCommand, AgentCommand, CustomerCommand, RoleCommand};
    use crate::database::Database;

    /// The links sent by e-mail need the help desk's public address, its own address and a mail server to
    /// send them through; they travel in clear only on this machine.
    #[test]
    fn links_are_sent_only_with_both_addresses_a_mail_server_and_https() {
        let sender = crate::testing::sender();
        let links = |url| super::link_settings(url, Some(&sender), true).is_some();
        assert!(links(Some("https://helpdesk.example.com")));
        assert!(links(Some("http://localhost:5173")));
        assert!(!links(Some("http://helpdesk.example.com")));
        assert!(!links(Some("not a url")));
        assert!(!links(Some("  ")));
        assert!(!links(None));
        let public = Some("https://helpdesk.example.com");
        assert!(super::link_settings(public, None, true).is_none());
        assert!(super::link_settings(public, Some(&sender), false).is_none());
    }

    /// The core serves plain HTTP: something in front of it serves an https:// address, and it
    /// cannot tell about any other.
    #[test]
    fn a_proxy_stands_in_front_of_the_core_when_its_address_is_https() {
        for url in [
            "https://helpdesk.example.com",
            " HTTPS://helpdesk.example.com/ ",
        ] {
            assert!(super::behind_a_proxy(Some(url)), "{url}");
        }
        for url in [
            "http://localhost:5173",
            "http://192.0.2.10",
            "not a url",
            "",
        ] {
            assert!(!super::behind_a_proxy(Some(url)), "{url}");
        }
        assert!(!super::behind_a_proxy(None));
    }

    /// The proxy's addresses are missing only while the public address says that there is a proxy.
    #[test]
    fn the_proxy_s_addresses_are_needed_only_behind_one() {
        let of = |public_url, trusted_proxies| {
            let given = super::SettingsGiven {
                imap: true,
                smtp: true,
                sender: true,
                public_url,
                trusted_proxies,
                installation_key: true,
            };
            let [.., public_url, proxies, _] = super::settings_needed(&given);
            assert_eq!(proxies.0, "HD_TRUSTED_PROXIES");
            (public_url.1, proxies.1)
        };
        let (https, http) = (
            Some("https://helpdesk.example.com"),
            Some("http://192.0.2.10"),
        );
        assert_eq!(of(https, false), (Setting::Given, Setting::Missing));
        assert_eq!(of(https, true), (Setting::Given, Setting::Given));
        assert_eq!(of(http, false), (Setting::Given, Setting::NotNeeded));
        assert_eq!(of(http, true), (Setting::Given, Setting::Given));
        assert_eq!(of(None, false), (Setting::Missing, Setting::NotNeeded));
        assert_eq!(of(Some(" "), false), (Setting::Missing, Setting::NotNeeded));
    }

    /// The command line `args` give, with the environment of the tests (such as CI's
    /// HD_DATABASE_URL) left out.
    pub(crate) fn parse(args: &[&str]) -> anyhow::Result<Cli> {
        let mut command = Cli::command();
        let ids: Vec<_> = command
            .get_arguments()
            .filter(|arg| arg.get_env().is_some())
            .map(|arg| arg.get_id().clone())
            .collect();
        for id in ids {
            command = command.mut_arg(id, |arg| arg.env(None::<&'static str>));
        }
        let matches = command.try_get_matches_from(args)?;
        Ok(Cli::from_arg_matches(&matches)?)
    }

    /// The database `args` give on the command line, with the environment of the tests left out.
    fn database(args: &[&str]) -> anyhow::Result<Database> {
        parse(args)?.database.read()
    }

    const DATABASE_URL: &str = "postgres://helpdesk:secret@db.example.com/helpdesk";

    #[test]
    fn a_customer_keeps_its_name_beside_a_database_url() {
        let cli = parse(&[
            "hd",
            "--database-url",
            DATABASE_URL,
            "customer",
            "add",
            "Northgate Studio",
        ])
        .unwrap();
        let Command::Customer(CustomerCommand::Add { name, .. }) = cli.command else {
            panic!("not `customer add`");
        };
        assert_eq!(name, "Northgate Studio");
        assert_eq!(
            cli.database.read().unwrap(),
            Database::Url(DATABASE_URL.to_owned())
        );
    }

    #[test]
    fn an_agent_keeps_its_name_beside_a_database_url() {
        let cli = parse(&[
            "hd",
            "--database-url",
            DATABASE_URL,
            "agent",
            "add",
            "ada@example.com",
            "--name",
            "Ada Agent",
        ])
        .unwrap();
        let Command::Agent(AgentCommand::Add { email, name, .. }) = cli.command else {
            panic!("not `agent add`");
        };
        assert_eq!(
            (email.as_str(), name.as_str()),
            ("ada@example.com", "Ada Agent")
        );
        assert_eq!(
            cli.database.read().unwrap(),
            Database::Url(DATABASE_URL.to_owned())
        );
    }

    #[test]
    fn a_role_keeps_its_name_beside_a_database_url() {
        let cli = parse(&[
            "hd",
            "role",
            "rename",
            "Front Desk",
            "First Line",
            "--database-url",
            DATABASE_URL,
        ])
        .unwrap();
        let Command::Role(RoleCommand::Rename { name, new_name }) = cli.command else {
            panic!("not `role rename`");
        };
        assert_eq!(
            (name.as_str(), new_name.as_str()),
            ("Front Desk", "First Line")
        );
        assert_eq!(
            cli.database.read().unwrap(),
            Database::Url(DATABASE_URL.to_owned())
        );
    }

    #[test]
    fn an_addon_keeps_its_name_beside_a_database_url() {
        let cli = parse(&[
            "hd",
            "--database-url",
            DATABASE_URL,
            "addon",
            "enable",
            "probe-monitor",
        ])
        .unwrap();
        let Command::Addon(AddonCommand::Enable { name }) = cli.command else {
            panic!("not `addon enable`");
        };
        assert_eq!(name, "probe-monitor");
        assert_eq!(
            cli.database.read().unwrap(),
            Database::Url(DATABASE_URL.to_owned())
        );
    }

    #[test]
    fn an_addon_s_new_url_and_new_token_take_its_name() {
        let cli = parse(&[
            "hd",
            "addon",
            "set-url",
            "probe-monitor",
            "http://192.0.2.10:8091",
            "--database-url",
            DATABASE_URL,
        ])
        .unwrap();
        let Command::Addon(AddonCommand::SetUrl { name, url }) = cli.command else {
            panic!("not `addon set-url`");
        };
        assert_eq!(
            (name.as_str(), url.as_str()),
            ("probe-monitor", "http://192.0.2.10:8091")
        );
        let cli = parse(&["hd", "addon", "new-token", "probe-monitor"]).unwrap();
        let Command::Addon(AddonCommand::NewToken { name, token_ends }) = cli.command else {
            panic!("not `addon new-token`");
        };
        assert_eq!((name.as_str(), token_ends), ("probe-monitor", None));
    }

    /// Checks that the help of `command` and of every command under it lists each of `options`.
    fn help_lists(command: &mut clap::Command, path: &str, options: &[String]) {
        let help = command.render_help().to_string();
        for option in options {
            assert!(
                help.contains(option),
                "`{path} --help` lacks {option}:\n{help}"
            );
        }
        // Clap's own `help` command prints the others' help and takes no options.
        for subcommand in command
            .get_subcommands_mut()
            .filter(|subcommand| subcommand.get_name() != "help")
        {
            let path = format!("{path} {}", subcommand.get_name());
            help_lists(subcommand, &path, options);
        }
    }

    #[test]
    fn every_command_lists_the_database_options_in_its_help() {
        let mut command = Cli::command();
        command.build();
        let options: Vec<String> = command
            .get_arguments()
            .filter(|arg| arg.is_global_set())
            .filter_map(|arg| arg.get_long())
            // Each takes a value: `--database-url <` is not found in `--database-url-file <`.
            .map(|long| format!("--{long} <"))
            .collect();
        assert!(
            options.iter().any(|o| o == "--database-name <"),
            "{options:?}"
        );
        help_lists(&mut command, "hd", &options);
    }

    #[test]
    fn the_separate_database_parameters_are_options_of_every_command() {
        assert_eq!(
            database(&[
                "hd",
                "role",
                "list",
                "--database-host",
                "db.example.com",
                "--database-port",
                "6543",
                "--database-name",
                "helpdesk",
                "--database-user",
                "helpdesk_core",
                "--database-password",
                "p@ss/w:rd",
            ])
            .unwrap(),
            Database::Parameters {
                host: "db.example.com".to_owned(),
                port: 6543,
                name: "helpdesk".to_owned(),
                user: "helpdesk_core".to_owned(),
                password: "p@ss/w:rd".to_owned(),
            }
        );
    }

    #[test]
    fn a_database_url_option_with_a_separate_parameter_is_refused_naming_both() {
        let error = database(&[
            "hd",
            "--database-url",
            "postgres://helpdesk:secret@db.example.com/helpdesk",
            "migrate",
            "--database-port",
            "5432",
        ])
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("HD_DATABASE_URL") && error.contains("HD_DATABASE_PORT"),
            "{error}"
        );
    }

    #[test]
    fn database_options_given_in_part_are_refused_naming_what_is_missing() {
        let error = database(&[
            "hd",
            "--database-host",
            "db.example.com",
            "migrate",
            "--database-user",
            "helpdesk_core",
        ])
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("HD_DATABASE_NAME") && error.contains("HD_DATABASE_PASSWORD"),
            "{error}"
        );
        for given in ["HD_DATABASE_HOST", "HD_DATABASE_USER", "HD_DATABASE_PORT"] {
            assert!(!error.contains(given), "{given}: {error}");
        }
    }

    #[test]
    fn the_database_password_option_and_its_file_together_are_refused() {
        let error = database(&[
            "hd",
            "migrate",
            "--database-host",
            "db.example.com",
            "--database-name",
            "helpdesk",
            "--database-user",
            "helpdesk_core",
            "--database-password",
            "p@ss/w:rd",
            "--database-password-file",
            "database-password",
        ])
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("HD_DATABASE_PASSWORD ") && error.contains("HD_DATABASE_PASSWORD_FILE"),
            "{error}"
        );
    }

    /// The secrets of every command, by variable, each checked to have its `_FILE` variant.
    fn secrets(command: &clap::Command, path: &str, found: &mut Vec<String>) {
        let variables: Vec<String> = command
            .get_arguments()
            .filter_map(|arg| arg.get_env())
            .map(|env| env.to_string_lossy().into_owned())
            .collect();
        for arg in command.get_arguments() {
            let Some(env) = arg.get_env().filter(|_| arg.is_hide_env_values_set()) else {
                continue;
            };
            let variable = env.to_string_lossy().into_owned();
            // The file of a secret that hides its path too.
            if variable.ends_with("_FILE") {
                continue;
            }
            assert!(
                variables.contains(&format!("{variable}_FILE")),
                "`{path}` reads the secret {variable} but not {variable}_FILE"
            );
            found.push(variable);
        }
        for subcommand in command.get_subcommands() {
            secrets(
                subcommand,
                &format!("{path} {}", subcommand.get_name()),
                found,
            );
        }
    }

    /// Clap's own checks of the command line, such as every argument of a command having a name
    /// of its own, which it makes only once a command is used.
    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    /// The help, which has what the environment gives, has neither the installation's key nor what is given as
    /// the path of its file, in whose place somebody may have put the key.
    #[test]
    fn the_help_hides_the_installation_key_and_the_path_of_its_file() {
        let mut command = Cli::command();
        command.build();
        for of in ["serve", "installation-key"] {
            let of = command.find_subcommand(of).unwrap();
            for name in ["HD_INSTALLATION_KEY", "HD_INSTALLATION_KEY_FILE"] {
                let arg = of.get_arguments().find(|arg| arg.get_id() == name);
                assert!(arg.unwrap().is_hide_env_values_set(), "{name}");
            }
        }
    }

    /// The key to put in the place of the one in use is the one given, before `replace` or after it.
    #[test]
    fn the_installation_key_is_taken_on_both_sides_of_replace() {
        let digits = "0f1e2d3c4b5a69788796a5b4c3d2e1f0".repeat(2);
        let given = ["--installation-key", &digits];
        for command in [
            [&["hd", "installation-key"][..], &given, &["replace"]].concat(),
            [&["hd", "installation-key", "replace"][..], &given].concat(),
        ] {
            let Command::InstallationKey(args) = Cli::try_parse_from(command).unwrap().command
            else {
                unreachable!("not `hd installation-key`");
            };
            assert!(args.change.is_some());
            assert_eq!(args.key.read().unwrap().as_ref(), Some(&digits));
        }
    }

    /// `hd serve` with `value` as the largest message read whole: what it is taken for, or how
    /// it is refused.
    fn max_message_bytes(value: Option<&str>) -> Result<u64, String> {
        let given = value.map(|v| format!("--mail-max-message-bytes={v}"));
        let command = ["hd", "serve"].into_iter().map(str::to_owned).chain(given);
        match Cli::try_parse_from(command)
            .map_err(|e| e.to_string())?
            .command
        {
            Command::Serve {
                mail_max_message_bytes,
                ..
            } => Ok(mail_max_message_bytes),
            _ => unreachable!("not `hd serve`"),
        }
    }

    /// The limit is 25 MiB by default; a value that is no positive number, empty as Compose
    /// passes a line without a value, or more than the core reads, stops the start with a sentence
    /// naming the variable.
    #[test]
    fn a_message_limit_that_is_not_a_positive_number_stops_the_core() {
        assert_eq!(max_message_bytes(None), Ok(26_214_400));
        assert_eq!(max_message_bytes(Some("1")), Ok(1));
        assert_eq!(max_message_bytes(Some("268435456")), Ok(268_435_456));
        for refused in ["0", "-1", "25MB", "2.5", "", "268435457"] {
            let error = max_message_bytes(Some(refused)).unwrap_err();
            assert!(
                error.contains(
                    "HD_MAIL_MAX_MESSAGE_BYTES must be a positive number of bytes, at most \
                     268435456, such as 26214400"
                ),
                "{refused:?}: {error}"
            );
        }
    }

    /// `hd serve` with `value` as the sites that may show the help desk in a frame: accepted, or
    /// how it is refused.
    fn frame_ancestors(value: &str) -> Result<(), String> {
        let given = format!("--frame-ancestors={value}");
        Cli::try_parse_from(["hd", "serve", &given])
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// No site, as Compose passes a line without a value, or a list of origins; anything else
    /// stops the start with a sentence naming the variable and the entry.
    #[test]
    fn sites_to_be_framed_by_that_are_not_origins_stop_the_core() {
        for accepted in [
            "",
            " ",
            "https://intranet.example.com",
            "https://intranet.example.com, http://192.0.2.10:8080,",
        ] {
            assert_eq!(frame_ancestors(accepted), Ok(()), "{accepted:?}");
        }
        for refused in [
            "intranet.example.com",
            "*",
            "https://*.example.com",
            "https:",
            "https://",
            "ftp://intranet.example.com",
            "https://intranet.example.com/",
            "https://intranet.example.com/wiki",
            "https://intranet.example.com?a=b",
            "https://ada@intranet.example.com",
            "https://intranet.example.com:",
            "https://intranet.example.com:0",
            "https://intranet.example.com:+443",
            "https://intranet.example.com:65536",
            "https://intranet..example.com",
            "https://[2001:db8::1]",
            "https://b\u{fc}ro.example.com",
            "'self'",
            "https://intranet.example.com https://wiki.example.com",
            "https://intranet.example.com; script-src *",
            "https://intranet.example.com\r\nX-Test: 1",
        ] {
            let error =
                frame_ancestors(&format!("https://wiki.example.com,{refused}")).unwrap_err();
            assert!(
                error.contains("HD_FRAME_ANCESTORS must be a list of origins separated by commas")
                    && error.contains(&format!("{refused:?} is not one")),
                "{refused:?}: {error}"
            );
        }
    }

    #[test]
    fn every_secret_can_be_read_from_a_file() {
        let mut found = Vec::new();
        secrets(&Cli::command(), "hd", &mut found);
        // A secret missing here is one the walk above no longer sees: its value is not hidden.
        for secret in [
            "HD_DATABASE_URL",
            "HD_DATABASE_PASSWORD",
            "HD_IMAP_URL",
            "HD_SMTP_URL",
            "HD_AGENT_PASSWORD",
            "HD_OIDC_CLIENT_SECRET",
            "HD_PORTAL_OIDC_CLIENT_SECRET",
        ] {
            assert!(
                found.iter().any(|f| f == secret),
                "{secret} is not a secret: {found:?}"
            );
        }
    }
}
