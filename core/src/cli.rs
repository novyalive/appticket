//! Administrative commands run from the command line.

use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::Subcommand;
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::addons::token::parse_end;
use crate::agents;
use crate::anonymising::Confirmed;
use crate::anonymising::repeated::{self, Outcome, Whom};
use crate::auth::SessionLimitSettings;
use crate::installation_key::InstallationKey;
use crate::passwords::Passwords;
use crate::personal_data_export::{COMMAND_MEGABYTES, FileLimits, MOST_MEGABYTES};
use crate::roles::{self, Permission};
use crate::secret;
use crate::security_record::{Concerned, Recording, What, record_and_commit};
use crate::spreadsheet::Language;

#[derive(Subcommand)]
pub enum CustomerCommand {
    /// Add a customer, optionally with the mail domains that identify its requesters.
    Add {
        /// The customer's name.
        name: String,
        /// A mail domain of the customer's requesters; repeat for several.
        #[arg(long = "domain")]
        domains: Vec<String>,
        /// Mark this customer as the help desk's own organization (only one can be).
        #[arg(long)]
        help_desk: bool,
    },
    /// List customers.
    List,
    /// Anonymise an offboarded customer with all its requesters and its tickets, which have to be closed: what it
    /// is called, its details, sites and assets, who its requesters were and every text of its tickets go for good.
    /// It shows first what goes and what stays, and asks for the name. Should it be interrupted once it began, the
    /// core goes on, and so does this command.
    Anonymise {
        /// The customer's name, or its identifier.
        customer: String,
        /// Its name, to confirm it without being asked.
        #[arg(long)]
        name: Option<String>,
    },
}

pub async fn customer(
    db: &PgPool,
    command: CustomerCommand,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    match command {
        CustomerCommand::Anonymise { customer, name } => {
            anonymise_customer(db, &customer, name, input, out).await
        }
        CustomerCommand::Add {
            name,
            domains,
            help_desk,
        } => {
            let name = crate::customers::clean_name(&name).map_err(|e| anyhow::anyhow!("{e}"))?;
            let mut tx = db.begin().await?;
            let id = Uuid::new_v4();
            sqlx::query("INSERT INTO customers (id, name, is_help_desk) VALUES ($1, $2, $3)")
                .bind(id)
                .bind(name)
                .bind(help_desk)
                .execute(&mut *tx)
                .await
                .context("adding the customer (is there already a help desk customer?)")?;
            if help_desk {
                crate::catalog::help_desk_uses_every_service(&mut tx, id)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
            }
            for domain in &domains {
                sqlx::query("INSERT INTO customer_domains (domain, customer_id) VALUES ($1, $2)")
                    .bind(domain.trim().to_lowercase())
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .with_context(|| format!("registering domain {domain}"))?;
            }
            let created = What::CustomerCreated(crate::customers::fields_given(&domains));
            record_and_commit(
                tx,
                Recording::command_line(),
                created,
                &Concerned::Customer(id),
            )
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("{id}");
            Ok(())
        }
        CustomerCommand::List => {
            let rows: Vec<(Uuid, String, bool, Option<String>)> = sqlx::query_as(
                "SELECT c.id, c.name, c.is_help_desk, string_agg(d.domain, ', ' ORDER BY d.domain)
                 FROM customers c LEFT JOIN customer_domains d ON d.customer_id = c.id
                 GROUP BY c.id ORDER BY c.name",
            )
            .fetch_all(db)
            .await?;
            for (id, name, help_desk, domains) in rows {
                let mark = if help_desk { " (help desk)" } else { "" };
                println!("{id}  {name}{mark}  {}", domains.unwrap_or_default());
            }
            Ok(())
        }
    }
}

/// The name the help desk writes with, the same for `serve` as for the commands that set a password.
#[derive(clap::Args)]
pub struct HelpDeskName {
    /// The help desk's display name, which goes with HD_MAIL_FROM. No agent's password may contain
    /// it.
    #[arg(long, env = "HD_MAIL_FROM_NAME", default_value = "Help desk")]
    pub mail_from_name: String,
}

#[cfg(test)]
impl HelpDeskName {
    pub fn for_tests() -> HelpDeskName {
        HelpDeskName {
            mail_from_name: "Help desk".to_owned(),
        }
    }
}

#[derive(Subcommand)]
pub enum RequesterCommand {
    /// Anonymise a requester who departed from their customer, with all their tickets, which have to be
    /// closed: who they were and every text of their tickets go for good, and the statistics stay. Shows
    /// what it concerns first, and asks for their name to go on.
    Anonymise {
        /// One of their addresses, or their identifier: the last part of their page's address in the UI.
        requester: String,
        /// Their name, as the command shows it, to go on without being asked, as in a script.
        #[arg(long)]
        name: Option<String>,
    },
    /// Make a copy of what is kept about a requester, to be given to them: a ZIP file with a page to read, the same
    /// as JSON and, apart, the internal notes, to be checked before they are sent. Also of one who departed, and
    /// not of one who is anonymised.
    Export {
        /// One of their addresses, or their identifier: the last part of their page's address in the UI.
        requester: String,
        /// The file to write, which is not to be there yet; `-` writes it to the standard output.
        #[arg(long)]
        output: PathBuf,
        /// The language when they never chose one in the portal: `en` or `it`.
        #[arg(long, default_value = "en", value_parser = language)]
        language: Language,
        /// The largest file to make, in megabytes. It is held in memory: the command, and the core beside it in the
        /// same container, need that much.
        #[arg(long, default_value_t = COMMAND_MEGABYTES,
            value_parser = clap::value_parser!(u32).range(1..=i64::from(MOST_MEGABYTES)))]
        max_megabytes: u32,
    },
}

fn language(tag: &str) -> Result<Language, String> {
    Language::named(tag).ok_or_else(|| {
        let known = Language::ALL.map(Language::tag).join(" or ");
        format!("the language must be {known}")
    })
}

/// Refuses a command that would write a file to the standard output when that is a terminal, which would show
/// what nobody can read and may change it on the way, as `kubectl exec -t` does.
pub fn refuse_a_file_on_a_terminal(
    command: &RequesterCommand,
    terminal: bool,
) -> anyhow::Result<()> {
    match command {
        RequesterCommand::Export { output, .. } if terminal && is_standard_output(output) => {
            anyhow::bail!(
                "the standard output is a terminal, and this is a file: send it to one with `>`, without a \
                 terminal in between (`kubectl exec` without -t, `docker compose exec` with -T)"
            )
        }
        _ => Ok(()),
    }
}

fn is_standard_output(path: &Path) -> bool {
    path.as_os_str() == "-"
}

#[derive(Subcommand)]
pub enum PersonalDataCommand {
    /// Show whether closed tickets, departed requesters and discarded messages are anonymised by themselves, and
    /// after how long. Who manages personal data changes it in Administration.
    Retention,
    /// After a backup was restored, anonymise again the requesters and the customers that were anonymised by hand
    /// since it was made, by the identifiers that the activity record gave: in the core's log, on the syslog server
    /// or in an export. It asks for no name and cannot be undone. What the core anonymises by itself it does again by
    /// itself. Run twice, the second time changes nothing. It fails when somebody is left to anonymise.
    AnonymiseAgain(AnonymiseAgainArgs),
}

#[derive(clap::Args)]
// Not the group that the struct makes by itself, which has the option too.
#[command(group(clap::ArgGroup::new("whom").required(true).multiple(true).args(["requesters", "customers", "file"])))]
pub struct AnonymiseAgainArgs {
    /// The identifier of a requester; repeat for several.
    #[arg(long = "requester", value_name = "IDENTIFIER")]
    requesters: Vec<Uuid>,
    /// The identifier of a customer, with which its requesters and tickets go; repeat for several.
    #[arg(long = "customer", value_name = "IDENTIFIER")]
    customers: Vec<Uuid>,
    /// A file that lists them, one a line, as `requester IDENTIFIER` or `customer IDENTIFIER`; `-` reads it from the
    /// standard input. With a line that is neither nothing is changed.
    #[arg(long)]
    file: Option<PathBuf>,
    /// Also those that the backup has as they were before: mark the requesters as departed, offboard the customers
    /// and close their tickets, sending no e-mail, and then anonymise them. Without it they are left as they are,
    /// and listed with why.
    #[arg(long)]
    end_first: bool,
}

impl AnonymiseAgainArgs {
    /// Whom it is asked for, each once and the customers first.
    fn whom(&self, input: &mut impl Read) -> anyhow::Result<Vec<Whom>> {
        let given = self.requesters.iter().copied().map(Whom::Requester);
        let mut all: Vec<Whom> = given
            .chain(self.customers.iter().copied().map(Whom::Customer))
            .collect();
        if let Some(file) = &self.file {
            let mut text = String::new();
            if file.as_os_str() == "-" {
                input.read_to_string(&mut text)
            } else {
                std::fs::File::open(file).and_then(|mut file| file.read_to_string(&mut text))
            }
            .with_context(|| format!("reading {}, which has to be UTF-8 text", file.display()))?;
            let listed = repeated::listed(&text).map_err(|wrong| {
                let first: Vec<String> = wrong.iter().take(10).map(usize::to_string).collect();
                let more = if wrong.len() > 10 { ", …" } else { "" };
                // Not what the lines say: whoever gives another file by mistake may have names in it.
                anyhow::anyhow!(
                    "nothing was changed: each line of the list is `requester` or `customer`, a space and an \
                     identifier, and these are not: {}{more}",
                    first.join(", ")
                )
            })?;
            all.extend(listed);
        }
        all.sort_unstable();
        all.dedup();
        if all.is_empty() {
            anyhow::bail!("nothing was changed: the list has no identifier");
        }
        Ok(all)
    }
}

/// `hd personal-data anonymise-again`, which says what came of each and fails when somebody is left to anonymise.
async fn anonymise_again(
    db: &PgPool,
    args: AnonymiseAgainArgs,
    input: &mut impl Read,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let all = args.whom(input)?;
    let (mut done, mut already, mut unknown, mut left) = (0, 0, 0, 0);
    let mut not_ready = false;
    for &whom in &all {
        let recording = Recording::command_line();
        let outcome = repeated::anonymise(db, recording, whom, args.end_first)
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "stopped at {whom}, and nothing was done for those after it: run the command again. {}",
                    repeated::told(&e)
                )
            })?;
        writeln!(out, "{whom}: {outcome}")?;
        out.flush()?;
        match &outcome {
            Outcome::Anonymised(_) => done += 1,
            Outcome::Already => already += 1,
            Outcome::Unknown => unknown += 1,
            outcome => {
                left += 1;
                not_ready |= matches!(outcome, Outcome::NotReady { .. });
            }
        }
    }
    writeln!(
        out,
        "{done} anonymised, {already} already, {unknown} skipped, {left} left"
    )?;
    if left == 0 {
        return Ok(());
    }
    let how = if not_ready {
        "; those that are not ready are of when the backup was made: with --end-first their tickets are closed, \
         and they depart or are offboarded, with no e-mail to anybody"
    } else {
        ""
    };
    anyhow::bail!(
        "{left} of {} left to anonymise, as said above{how}",
        all.len()
    )
}

/// `hd personal-data`, which reads a list from `input` when it is told to.
pub async fn personal_data(
    db: &PgPool,
    command: PersonalDataCommand,
    input: &mut impl Read,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    use crate::anonymising::retention::{PersonalDataSet, current, in_days};
    use crate::security_record::retention::in_months;
    if let PersonalDataCommand::AnonymiseAgain(args) = command {
        return anonymise_again(db, args, input, out).await;
    }
    let PersonalDataSet {
        tickets_and_requesters: kept,
        discarded_messages: discarded,
        upgrade_step_due,
        ..
    } = current(db).await.map_err(|e| anyhow::anyhow!("{e}"))?;
    if upgrade_step_due {
        writeln!(
            out,
            "nothing is removed by itself yet: this installation was upgraded, and somebody who manages personal data \
             has to choose first, in the guided step in Administration, Personal data"
        )?;
        return Ok(());
    }
    let months = in_months(kept.months);
    if kept.waits_to_be_confirmed {
        writeln!(
            out,
            "anonymising by itself waits to be confirmed in Administration: it is on since this installation was \
             made, and there are older tickets or requesters; nothing is anonymised until then, and after it a \
             ticket {months} after it was closed, and a requester {months} after they departed"
        )?;
    } else if kept.on {
        writeln!(
            out,
            "anonymising by itself is on: a ticket {months} after it was closed, and a requester {months} \
             after they departed, once no ticket of theirs has texts left"
        )?;
    } else {
        writeln!(
            out,
            "anonymising by itself is off: closed tickets and departed requesters keep their data; the \
             retention time that is set, {months}, counts once it is turned on in Administration"
        )?;
    }
    let days = in_days(discarded.days);
    if discarded.waits_to_be_confirmed {
        writeln!(
            out,
            "anonymising discarded messages waits to be confirmed in Administration: it is on since this installation \
             was made, and some were discarded before; after it a discarded message is anonymised {days} after it was \
             discarded"
        )?;
    } else if discarded.on {
        writeln!(
            out,
            "a discarded message is anonymised {days} after it was discarded"
        )?;
    } else {
        writeln!(
            out,
            "discarded messages are not anonymised by themselves; the retention time that is set, {days}, counts once \
             it is turned on in Administration"
        )?;
    }
    Ok(())
}

/// `hd customer anonymise`, which reads the name that confirms it from `input`.
async fn anonymise_customer(
    db: &PgPool,
    named: &str,
    name: Option<String>,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    use crate::anonymising::customers;
    let fail = |e: crate::error::Error| match e {
        crate::error::Error::NotFound(_) => {
            anyhow::anyhow!("customer not found: give its name or its identifier")
        }
        e => anyhow::anyhow!("{e}"),
    };
    let id = customers::named(db, named).await.map_err(fail)?;
    let extent = customers::extent(db, id).await.map_err(fail)?;
    if let Some(since) = extent.anonymised_at {
        let since = since.date();
        writeln!(out, "already anonymised, on {since}: nothing was changed")?;
        return Ok(());
    }
    if extent.anonymising_since.is_none() {
        extent.require_ready().map_err(fail)?;
        writeln!(out, "{extent}")?;
        let name = match name {
            Some(name) => name,
            None => typed_name(input, out, "its")?,
        };
        customers::begin(
            db,
            Recording::command_line(),
            id,
            Confirmed::ByName(&name),
            None,
        )
        .await
        .map_err(fail)?;
    }
    writeln!(out, "under way: nothing can be added to it any more")?;
    out.flush()?;
    let (clock, mut rounds) = (crate::clock::Clock::system(), Default::default());
    if !customers::finish_or_tell(db, &clock, id, &mut rounds).await {
        anyhow::bail!(
            "something of it is left, as the log says: the core goes on by itself, and so does this command when \
             it is run again"
        );
    }
    writeln!(out, "anonymised")?;
    Ok(())
}

/// Asks for the name that confirms what cannot be undone, and reads it.
fn typed_name(
    input: &mut impl BufRead,
    out: &mut impl Write,
    whose: &str,
) -> anyhow::Result<String> {
    write!(out, "This cannot be undone. To go on, type {whose} name: ")?;
    out.flush()?;
    let mut typed = String::new();
    if input.read_line(&mut typed).context("reading the name")? == 0 {
        anyhow::bail!(
            "nobody can type the name here: run the command in a terminal, or give the name with \
             --name; nothing was changed"
        );
    }
    Ok(typed)
}

/// As the command line says what went wrong with the requester it was given.
fn no_requester(e: crate::error::Error) -> anyhow::Error {
    match e {
        crate::error::Error::NotFound(_) => {
            anyhow::anyhow!("requester not found: give one of their addresses or their identifier")
        }
        e => anyhow::anyhow!("{e}"),
    }
}

/// `hd requester export`. The file is made before anything is exported, so that one that is there already, or that
/// cannot be written, is refused with no entry in the activity record; what is left of it goes when the export
/// fails.
async fn export_requester(
    db: &PgPool,
    requester: Uuid,
    output: &Path,
    language: Language,
    limits: FileLimits,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let file = match is_standard_output(output) {
        true => None,
        false => Some(new_private_file(output)?),
    };
    let exported = async {
        let recording = Recording::command_line();
        let saved = crate::personal_data_export::export(db, recording, requester, language, limits)
            .await
            .map_err(no_requester)?;
        for part in saved.content {
            match &file {
                Some(file) => (&*file).write_all(&part),
                None => out.write_all(&part),
            }
            .with_context(|| format!("writing {}", output.display()))?;
        }
        match &file {
            Some(file) => file.sync_all(),
            None => out.flush(),
        }
        .with_context(|| format!("writing {}", output.display()))
    }
    .await;
    if let Err(why) = exported {
        if file.is_some() {
            // Windows removes no file that is open.
            drop(file);
            std::fs::remove_file(output).with_context(|| {
                format!(
                    "{why}; {} is not whole, and could not be removed",
                    output.display()
                )
            })?;
        }
        return Err(why);
    }
    if file.is_some() {
        writeln!(
            out,
            "written to {}: read the internal notes in it, if there are any, before you send it",
            output.display()
        )?;
    }
    Ok(())
}

/// Makes the file `path`, which whoever runs the command alone can read where the system has such permissions, and
/// never takes one that is there.
fn new_private_file(path: &Path) -> anyhow::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path).map_err(|why| match why.kind() {
        std::io::ErrorKind::AlreadyExists => anyhow::anyhow!(
            "{} is there already, and is not written over: give the name of a new file",
            path.display()
        ),
        _ => anyhow::Error::new(why).context(format!("making {}", path.display())),
    })
}

/// `hd requester`, which reads the name that confirms it from `input`.
pub async fn requester(
    db: &PgPool,
    command: RequesterCommand,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let (RequesterCommand::Anonymise { requester, .. }
    | RequesterCommand::Export { requester, .. }) = &command;
    let id = crate::requesters::named(db, requester)
        .await
        .map_err(no_requester)?;
    let name = match command {
        RequesterCommand::Anonymise { name, .. } => name,
        RequesterCommand::Export {
            output,
            language,
            max_megabytes,
            ..
        } => {
            let limits = FileLimits::command_line(max_megabytes);
            return export_requester(db, id, &output, language, limits, out).await;
        }
    };
    let extent = crate::anonymising::extent(db, id)
        .await
        .map_err(no_requester)?;
    if let Some(since) = extent.anonymised_at {
        writeln!(
            out,
            "already anonymised, on {}: nothing was changed",
            since.date()
        )?;
        return Ok(());
    }
    extent.require_ready().map_err(no_requester)?;
    writeln!(out, "{extent}")?;
    let name = match name {
        Some(name) => name,
        None => typed_name(input, out, "their")?,
    };
    let done = crate::anonymising::requester(
        db,
        Recording::command_line(),
        id,
        Confirmed::ByName(&name),
        None,
    )
    .await
    .map_err(no_requester)?;
    writeln!(
        out,
        "{}",
        match done {
            crate::anonymising::Done::Anonymised => "anonymised",
            crate::anonymising::Done::Already => "already anonymised: nothing was changed",
        }
    )?;
    Ok(())
}

#[derive(Subcommand)]
pub enum AgentCommand {
    /// Add an agent. The password is read from HD_AGENT_PASSWORD or HD_AGENT_PASSWORD_FILE, or
    /// generated and printed once when neither is set; the agent replaces it at their first sign-in.
    /// Without --role, the very first agent gets the Administrator role and later ones the default
    /// role.
    Add {
        /// The agent's e-mail address, used to sign in.
        email: String,
        /// The agent's display name.
        #[arg(long)]
        name: String,
        /// The role's name.
        #[arg(long)]
        role: Option<String>,
        #[command(flatten)]
        password: crate::secret::AgentPassword,
        #[command(flatten)]
        help_desk: HelpDeskName,
    },
    /// List agents with their roles.
    List,
    /// Give an agent another role, such as Administrator.
    SetRole {
        /// The agent's e-mail address.
        email: String,
        /// The role's name.
        role: String,
    },
    /// Set an agent's password, from HD_AGENT_PASSWORD or HD_AGENT_PASSWORD_FILE or generated
    /// and printed once, and end the agent's sessions. The agent replaces it at their first sign-in
    /// with it.
    SetPassword {
        /// The agent's e-mail address.
        email: String,
        #[command(flatten)]
        password: crate::secret::AgentPassword,
        #[command(flatten)]
        help_desk: HelpDeskName,
    },
    /// Reset an agent's two-step sign-in, as when they have lost their phone and their recovery codes, and end their
    /// sessions and known browsers: the password, if they have a local one, alone signs them in until they set it up
    /// again. It changes no password, and does not need the installation's key.
    ResetTwoStep {
        /// The agent's e-mail address.
        email: String,
    },
    /// Deactivate an agent who left the help desk: they can no longer sign in, and their tickets
    /// that are not closed lose their assignee.
    Deactivate {
        /// The agent's e-mail address.
        email: String,
    },
    /// Let a deactivated agent sign in again.
    Reactivate {
        /// The agent's e-mail address.
        email: String,
    },
}

/// Runs an agent command. `add` and `set-password` generate and print a password when none is
/// given.
pub async fn agent(db: &PgPool, command: AgentCommand, out: &mut impl Write) -> anyhow::Result<()> {
    let fail = |e: crate::error::Error| anyhow::anyhow!("{e}");
    let recording = Recording::command_line();
    match command {
        AgentCommand::Add {
            email,
            name,
            role,
            password,
            help_desk,
        } => {
            let turn = Passwords::new(&help_desk.mail_from_name).turn().await?;
            let password = password.read()?;
            let role = match role {
                Some(role) => Some(roles::id_by_name(db, &role).await.map_err(fail)?),
                None => None,
            };
            let added = agents::add(
                db,
                turn,
                recording,
                &email,
                &name,
                role,
                password.as_deref(),
            )
            .await
            .map_err(fail)?;
            writeln!(out, "{}", added.id)?;
            if let Some(password) = added.generated_password {
                writeln!(out, "password: {password}")?;
            }
        }
        AgentCommand::List => {
            for a in agents::list(db).await.map_err(fail)? {
                let state = if a.deactivated_at.is_some() {
                    "  (deactivated)"
                } else {
                    ""
                };
                writeln!(
                    out,
                    "{}  {}  {}  {}{state}",
                    a.id, a.name, a.email, a.role_name
                )?;
            }
        }
        AgentCommand::SetRole { email, role } => {
            let agent = agents::id_by_email(db, &email).await.map_err(fail)?;
            let role = roles::id_by_name(db, &role).await.map_err(fail)?;
            agents::set_role(db, recording, agent, role)
                .await
                .map_err(fail)?;
        }
        AgentCommand::SetPassword {
            email,
            password,
            help_desk,
        } => {
            let turn = Passwords::new(&help_desk.mail_from_name).turn().await?;
            let password = password.read()?;
            let agent = agents::id_by_email(db, &email).await.map_err(fail)?;
            // No acting agent: whoever runs the server sets anyone's password.
            let generated = agents::reset_password(db, turn, recording, agent, password.as_deref())
                .await
                .map_err(fail)?;
            if let Some(generated) = generated {
                writeln!(out, "password: {generated}")?;
            }
        }
        AgentCommand::ResetTwoStep { email } => {
            let agent = agents::id_by_email(db, &email).await.map_err(fail)?;
            // No acting agent, as for the password.
            let reset = agents::reset_two_step_sign_in(db, recording, agent)
                .await
                .map_err(fail)?;
            let said = match reset {
                Some(reset) if reset.has_local_password => {
                    "two-step sign-in reset, and the agent's sessions and known browsers ended: their password \
                     alone signs them in until they set it up again"
                }
                Some(_) => {
                    "two-step sign-in reset, and the agent's sessions and known browsers ended: they have no local \
                     password, and sign in as they did"
                }
                None => {
                    "the agent has no two-step sign-in: there was nothing to reset, and nothing was changed"
                }
            };
            writeln!(out, "{said}")?;
        }
        AgentCommand::Deactivate { email } => {
            let agent = agents::id_by_email(db, &email).await.map_err(fail)?;
            let unassigned = agents::deactivate(db, recording, agent)
                .await
                .map_err(fail)?;
            writeln!(
                out,
                "deactivated; {unassigned} ticket(s) lost their assignee"
            )?;
        }
        AgentCommand::Reactivate { email } => {
            let agent = agents::id_by_email(db, &email).await.map_err(fail)?;
            agents::reactivate(db, recording, agent)
                .await
                .map_err(fail)?;
        }
    }
    Ok(())
}

const LOCAL_SIGN_IN_HELP: &str = "\
Local sign-in is on until switched off. Switching it off ends every session opened with a local
password and keeps those opened through the identity provider; the sign-in page then offers only
the identity provider. It is refused while no identity provider is configured: run the command
with the core's environment (HD_OIDC_ISSUER, HD_OIDC_CLIENT_ID, HD_OIDC_CLIENT_SECRET or
HD_OIDC_CLIENT_SECRET_FILE, HD_PUBLIC_URL), such as inside the core's container.

Switching it on needs nothing but the database. When the identity provider cannot be reached
while local sign-in is off:

  hd sign-in local on
  hd agent set-password <e-mail>     # generated and printed, or from HD_AGENT_PASSWORD

and that agent signs in with the password, and chooses one of their own.";

const EMAIL_LINK_HELP: &str = "\
The e-mail link is on until switched off. Switching it off voids the links sent and not yet
followed and ends every portal session opened with one, keeping those opened through the identity
provider for requesters; the portal's sign-in page then offers only that provider, and the core
refuses links. It is refused while no identity provider for requesters is configured: run the
command with the core's environment (HD_PORTAL_OIDC_ISSUER, HD_PORTAL_OIDC_CLIENT_ID,
HD_PORTAL_OIDC_CLIENT_SECRET or HD_PORTAL_OIDC_CLIENT_SECRET_FILE, HD_PUBLIC_URL), such as inside
the core's container.

Should the identity provider for requesters later be gone from the core's configuration, requesters
sign in with e-mail links all the same, and the core's log says so at every start; the switch
stays off, for when a provider is configured again. Run with the core's environment too, the
command without on or off says so as well. When the provider cannot be reached:

  hd sign-in email-link on

and requesters ask for links again.";

const SIGN_IN_CHECK_HELP: &str = "\
Reads the identity provider's configuration and keys from <issuer>/.well-known/openid-configuration
as a sign-in does, then asks its token endpoint, with the client id and secret, to exchange a code
it never issued: a provider that checks the client first, as Keycloak does, and accepts it refuses
only the code (invalid_grant); with other providers, sign in once to confirm. It needs
no database, and fails, exiting with 1, when the provider cannot be reached, answers for another
issuer or for none, rejects the client, or answers in a way that says neither; also when no
identity provider is configured. The secret is never shown. The provider may log the code it
refused as a failed sign-in.

Not checked: that the provider accepts the redirect URI, and what its ID tokens hold (the e-mail,
whether it is verified, the authorized group's claim); signing in once shows those.";

const INSTALLATION_KEY_HELP: &str = "\
Without a subcommand it says whether the key given is the one in use, and fails, exiting with 1 and
saying what to do, when there is none or it is another one. The key is never shown.

`replace` has the key given now take the place of the one in use. It is for a key that is lost for
good: what was encrypted with that one is not read any more, unless the same command puts it back.";

#[derive(clap::Args)]
#[command(after_long_help = INSTALLATION_KEY_HELP)]
pub struct InstallationKeyArgs {
    #[command(flatten)]
    pub key: secret::InstallationKey,
    #[command(subcommand)]
    pub change: Option<InstallationKeyChange>,
}

#[derive(Subcommand)]
pub enum InstallationKeyChange {
    /// Use the key given now in place of the one used before, which is lost: what was encrypted with that one
    /// is not read any more.
    Replace,
}

/// `hd installation-key`.
pub async fn installation_key(
    db: &PgPool,
    args: InstallationKeyArgs,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let key = InstallationKey::read(args.key)?;
    if let Some(InstallationKeyChange::Replace) = args.change {
        let replaced = key.replace(db, Recording::command_line()).await;
        let said = if replaced.map_err(|e| anyhow::anyhow!("{e}"))? {
            "the key given is the installation's from now on: what was encrypted with the one before is not \
             read any more"
        } else {
            "the key given is the one in use already: nothing changed"
        };
        writeln!(out, "{said}")?;
        return Ok(());
    }
    if let Some(trouble) = key.state(db).await?.trouble() {
        anyhow::bail!(trouble);
    }
    writeln!(out, "the installation has its key")?;
    Ok(())
}

#[derive(Subcommand)]
pub enum SignInCommand {
    /// Show whether agents can sign in with a local password, or switch it on or off (--help
    /// says how to recover when the identity provider cannot be reached).
    #[command(after_long_help = LOCAL_SIGN_IN_HELP)]
    Local {
        #[command(subcommand)]
        switch: Option<LocalSignIn>,
    },
    /// Show whether requesters can sign in to the portal with a link sent by e-mail, or switch it
    /// on or off (off only with an identity provider for requesters).
    #[command(name = "email-link", after_long_help = EMAIL_LINK_HELP)]
    EmailLink {
        /// Read to say whether links work while the switch is off.
        #[command(flatten)]
        provider: Box<PortalIdentityProviderArgs>,
        #[command(subcommand)]
        switch: Option<EmailLinkSwitch>,
    },
    /// Check that the configured identity provider answers and accepts the client, before any
    /// agent signs in through it (needs no database).
    #[command(after_long_help = SIGN_IN_CHECK_HELP)]
    Check {
        #[command(flatten)]
        provider: Box<IdentityProviderArgs>,
    },
}

#[derive(Subcommand)]
pub enum LocalSignIn {
    /// Let agents sign in with their local password again.
    On,
    /// Agents sign in only through the identity provider; every session opened with a local
    /// password ends. Refused while no identity provider is configured.
    Off {
        #[command(flatten)]
        session_limits: SessionLimitSettings,
        #[command(flatten)]
        provider: Box<IdentityProviderArgs>,
    },
}

#[derive(Subcommand)]
pub enum EmailLinkSwitch {
    /// Let requesters sign in to the portal with a link sent by e-mail again.
    On,
    /// Requesters sign in to the portal only through the identity provider for requesters; the
    /// links not yet followed are void, and every session opened with one ends. Refused while no
    /// identity provider for requesters is configured.
    Off {
        #[command(flatten)]
        session_limits: SessionLimitSettings,
        #[command(flatten)]
        provider: Box<PortalIdentityProviderArgs>,
    },
}

/// The identity provider for requesters' settings as `serve` takes them, with the core's public
/// URL they need.
#[derive(clap::Args, Debug)]
pub struct PortalIdentityProviderArgs {
    #[command(
        flatten,
        next_help_heading = "Identity provider for requesters (as for serve)"
    )]
    pub identity_provider: crate::oidc::PortalSettings,
    /// The core's public URL, as for serve.
    #[arg(long, env = "HD_PUBLIC_URL")]
    pub public_url: Option<String>,
}

impl PortalIdentityProviderArgs {
    /// The identity provider for requesters these settings configure, if any.
    fn config(self) -> anyhow::Result<Option<crate::oidc::Config>> {
        crate::oidc::Config::from_portal_settings(
            self.identity_provider,
            self.public_url.as_deref(),
        )
    }
}

/// The identity provider's settings as `serve` takes them, with the core's public URL they need.
#[derive(clap::Args, Debug)]
pub struct IdentityProviderArgs {
    #[command(flatten, next_help_heading = "Identity provider (as for serve)")]
    pub identity_provider: crate::oidc::Settings,
    /// The core's public URL, as for serve.
    #[arg(long, env = "HD_PUBLIC_URL")]
    pub public_url: Option<String>,
}

impl IdentityProviderArgs {
    /// The provider these settings configure, if any, checked as `serve` checks them.
    fn config(self) -> anyhow::Result<Option<crate::oidc::Config>> {
        crate::oidc::Config::from_settings(self.identity_provider, self.public_url.as_deref())
    }
}

pub async fn sign_in(
    db: &PgPool,
    command: SignInCommand,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let fail = |e: crate::error::Error| anyhow::anyhow!("{e}");
    let recording = Recording::command_line();
    let switch = match command {
        SignInCommand::Local { switch } => switch,
        SignInCommand::EmailLink { provider, switch } => {
            return email_link(db, *provider, switch, out).await;
        }
        SignInCommand::Check { provider } => return sign_in_check(*provider, out).await,
    };
    match switch {
        None => {
            let on = crate::local_sign_in::is_on(db).await.map_err(fail)?;
            writeln!(out, "local sign-in is {}", if on { "on" } else { "off" })?;
        }
        Some(LocalSignIn::On) => {
            crate::local_sign_in::switch_on(db, recording)
                .await
                .map_err(fail)?;
            writeln!(out, "local sign-in is on")?;
        }
        Some(LocalSignIn::Off {
            session_limits,
            provider,
        }) => {
            let (limits, config) = (session_limits.limits()?, provider.config()?);
            let ended = crate::local_sign_in::switch_off(db, recording, &limits, config.is_some())
                .await
                .map_err(fail)?;
            let sessions = if ended == 1 { "session" } else { "sessions" };
            writeln!(
                out,
                "local sign-in is off; {ended} {sessions} opened with a local password ended"
            )?;
        }
    }
    Ok(())
}

/// `hd sign-in email-link`: shows whether requesters can sign in to the portal with an e-mail link,
/// or switches it.
async fn email_link(
    db: &PgPool,
    provider: PortalIdentityProviderArgs,
    switch: Option<EmailLinkSwitch>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let fail = |e: crate::error::Error| anyhow::anyhow!("{e}");
    let recording = Recording::command_line();
    match switch {
        None => {
            let on = crate::email_link::switched_on(db).await.map_err(fail)?;
            if on {
                writeln!(out, "the portal's e-mail link is on")?;
            } else if provider.config()?.is_some() {
                writeln!(out, "the portal's e-mail link is off")?;
            } else {
                writeln!(
                    out,
                    "the portal's e-mail link is switched off, but no identity provider for \
                     requesters is configured, so requesters sign in with e-mail links"
                )?;
            }
        }
        Some(EmailLinkSwitch::On) => {
            crate::email_link::switch_on(db, recording)
                .await
                .map_err(fail)?;
            writeln!(out, "the portal's e-mail link is on")?;
        }
        Some(EmailLinkSwitch::Off {
            session_limits,
            provider,
        }) => {
            let (limits, config) = (session_limits.limits()?, provider.config()?);
            let ended = crate::email_link::switch_off(db, recording, &limits, config.is_some())
                .await
                .map_err(fail)?;
            let sessions = if ended == 1 { "session" } else { "sessions" };
            writeln!(
                out,
                "the portal's e-mail link is off; {ended} {sessions} opened with an e-mail link \
                 ended"
            )?;
        }
    }
    Ok(())
}

/// `hd sign-in check`: whether the identity provider the settings configure answers and accepts
/// the client. Needs no database.
pub async fn sign_in_check(
    provider: IdentityProviderArgs,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let Some(config) = provider.config()? else {
        anyhow::bail!(
            "no identity provider is configured, so there is nothing to check: set \
             HD_OIDC_ISSUER, HD_OIDC_CLIENT_ID, HD_OIDC_CLIENT_SECRET (or \
             HD_OIDC_CLIENT_SECRET_FILE) and HD_PUBLIC_URL as for serve, or run the command \
             where the core runs, such as in its container"
        );
    };
    let client_id = config.client_id.as_str().to_owned();
    let redirect = config.redirect.as_str().to_owned();
    let checked = crate::oidc::Provider::new(config)?.check().await?;
    writeln!(
        out,
        "issuer {}: configuration and keys read",
        checked.issuer
    )?;
    writeln!(
        out,
        "client {client_id}: accepted by {}",
        checked.token_endpoint
    )?;
    writeln!(
        out,
        "accepted holds for a provider that checks the client before the code, as Keycloak does; \
         with another, sign in once to confirm"
    )?;
    writeln!(
        out,
        "not checked: that the provider accepts the redirect URI {redirect}, and the claims its \
         ID tokens hold; sign in once to see those"
    )?;
    Ok(())
}

#[derive(Subcommand)]
pub enum RoleCommand {
    /// List roles with their permissions.
    List,
    /// List the permissions a role can hold.
    Permissions,
    /// Create a role.
    Add {
        /// The role's name.
        name: String,
        /// A permission, such as tickets.reply; repeat for several.
        #[arg(long = "permission")]
        permissions: Vec<String>,
    },
    /// Replace a role's permissions.
    Set {
        /// The role's name.
        name: String,
        /// A permission, such as tickets.reply; repeat for several, none for a role that only reads.
        #[arg(long = "permission")]
        permissions: Vec<String>,
    },
    /// Rename a role.
    Rename { name: String, new_name: String },
    /// Make a role the one new agents get when none is named.
    Default { name: String },
    /// Remove a role no agent has.
    Remove { name: String },
}

fn parse_permissions(names: &[String]) -> anyhow::Result<Vec<Permission>> {
    names
        .iter()
        .map(|name| {
            Permission::parse(name.trim()).ok_or_else(|| {
                anyhow::anyhow!("unknown permission {name:?}: see `hd role permissions`")
            })
        })
        .collect()
}

pub async fn role(db: &PgPool, command: RoleCommand) -> anyhow::Result<()> {
    let fail = |e: crate::error::Error| anyhow::anyhow!("{e}");
    let recording = Recording::command_line();
    match command {
        RoleCommand::List => {
            for r in roles::list(db).await.map_err(fail)? {
                let mut marks = Vec::new();
                if r.default {
                    marks.push("default");
                }
                let permissions = if r.administrator {
                    "every permission".to_owned()
                } else {
                    r.permissions
                        .iter()
                        .map(|p| p.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                };
                let marks = if marks.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", marks.join(", "))
                };
                println!("{}{marks}  agents: {}  {permissions}", r.name, r.agents);
            }
        }
        RoleCommand::Permissions => {
            let width = Permission::ALL
                .iter()
                .map(|p| p.as_str().len())
                .max()
                .unwrap_or(0)
                + 2;
            for p in Permission::ALL {
                println!("{:<width$}{}", p.as_str(), p.doing());
            }
        }
        RoleCommand::Add { name, permissions } => {
            let permissions = parse_permissions(&permissions)?;
            let id = roles::create(db, recording, &name, &permissions)
                .await
                .map_err(fail)?;
            println!("{id}");
        }
        RoleCommand::Set { name, permissions } => {
            let permissions = parse_permissions(&permissions)?;
            let id = roles::id_by_name(db, &name).await.map_err(fail)?;
            let current = roles::list(db).await.map_err(fail)?;
            let name = current
                .iter()
                .find(|r| r.id == id)
                .map(|r| r.name.clone())
                .unwrap_or(name);
            roles::update(db, recording, id, &name, &permissions)
                .await
                .map_err(fail)?;
        }
        RoleCommand::Rename { name, new_name } => {
            let id = roles::id_by_name(db, &name).await.map_err(fail)?;
            let current = roles::list(db).await.map_err(fail)?;
            let permissions = current
                .iter()
                .find(|r| r.id == id)
                .map(|r| r.permissions.clone())
                .unwrap_or_default();
            roles::update(db, recording, id, &new_name, &permissions)
                .await
                .map_err(fail)?;
        }
        RoleCommand::Default { name } => {
            let id = roles::id_by_name(db, &name).await.map_err(fail)?;
            roles::make_default(db, recording, id).await.map_err(fail)?;
        }
        RoleCommand::Remove { name } => {
            let id = roles::id_by_name(db, &name).await.map_err(fail)?;
            roles::remove(db, recording, id).await.map_err(fail)?;
        }
    }
    Ok(())
}

#[derive(Subcommand)]
pub enum AddonCommand {
    /// Register an add-on. Prints its token and event secret once: store them in the add-on.
    Add {
        /// A short name: lowercase letters, digits and dashes.
        name: String,
        /// The add-on's base URL; events are sent to <url>/events.
        #[arg(long)]
        url: String,
        /// An event kind the add-on receives; repeat for several.
        #[arg(long = "event")]
        events: Vec<String>,
        /// Something the add-on's token may do; repeat for several.
        #[arg(long = "scope")]
        scopes: Vec<String>,
        /// When the token ends, with the difference from UTC, such as 2027-06-30T18:00:00+02:00, or
        /// 2027-06-30T16:00:00Z for a time in UTC: from then on it is refused [default: it has no end].
        #[arg(long, value_name = "WHEN", value_parser = parse_end)]
        token_ends: Option<OffsetDateTime>,
    },
    /// List add-ons with their undelivered events.
    List,
    /// Switch an add-on on: its token works and its waiting events are delivered.
    Enable { name: String },
    /// Switch an add-on off: its token is refused and its events wait.
    Disable { name: String },
    /// Change the URL the core reaches an add-on at, for its events and live details; its
    /// undelivered events are retried there at once.
    SetUrl {
        name: String,
        /// The add-on's new base URL; events are sent to <url>/events.
        url: String,
    },
    /// Issue an add-on a new token and event secret, printed once as `add` prints them: the old
    /// token is refused from then on, and its undelivered events, retried at once, go out signed
    /// with the new event secret. Disable the add-on first, and enable it once it has them.
    NewToken {
        name: String,
        /// When the new token ends, with the difference from UTC, such as 2027-06-30T18:00:00+02:00, or
        /// 2027-06-30T16:00:00Z for a time in UTC: from then on it is refused [default: it has no end, also
        /// if the old one had].
        #[arg(long, value_name = "WHEN", value_parser = parse_end)]
        token_ends: Option<OffsetDateTime>,
    },
}

/// The add-on's id, token and event secret, one per line: the lines the guides read the token and
/// event secret from, the same after `add` and `new-token`. Then the token's end, if it has one.
fn print_credentials(
    out: &mut impl Write,
    credentials: &crate::addons::Registered,
    token_ends: Option<OffsetDateTime>,
) -> std::io::Result<()> {
    writeln!(out, "{}", credentials.id)?;
    writeln!(out, "token: {}", credentials.token)?;
    writeln!(out, "event secret: {}", credentials.event_secret)?;
    if let Some(end) = token_ends {
        writeln!(
            out,
            "token ends: {}",
            crate::addons::token::rfc3339_utc(end)
        )?;
    }
    Ok(())
}

pub async fn addon(db: &PgPool, command: AddonCommand, out: &mut impl Write) -> anyhow::Result<()> {
    let fail = |e: crate::error::Error| anyhow::anyhow!("{e}");
    let recording = Recording::command_line();
    // The refusal of a name no add-on has, with the name and where the names are.
    let unknown = |name: &str| {
        let name = name.to_owned();
        move |e: crate::error::Error| match e {
            crate::error::Error::NotFound(_) => {
                anyhow::anyhow!("there is no add-on called {name} (`hd addon list` lists them)")
            }
            other => fail(other),
        }
    };
    match command {
        AddonCommand::Add {
            name,
            url,
            events,
            scopes,
            token_ends,
        } => {
            let added =
                crate::addons::register(db, recording, &name, &url, &events, &scopes, token_ends)
                    .await
                    .map_err(fail)?;
            print_credentials(out, &added, token_ends)?;
        }
        AddonCommand::List => {
            for a in crate::addons::list(db, recording.clock.now())
                .await
                .map_err(fail)?
            {
                writeln!(
                    out,
                    "{}  {}  {}  events: {}  scopes: {}  undelivered: {}",
                    a.name,
                    if a.enabled { "on" } else { "off" },
                    a.url,
                    a.events.join(","),
                    a.scopes.join(","),
                    a.pending
                )?;
            }
        }
        AddonCommand::Enable { name } => crate::addons::set_enabled(db, recording, &name, true)
            .await
            .map_err(unknown(&name))?,
        AddonCommand::Disable { name } => crate::addons::set_enabled(db, recording, &name, false)
            .await
            .map_err(unknown(&name))?,
        AddonCommand::SetUrl { name, url } => crate::addons::set_url(db, recording, &name, &url)
            .await
            .map_err(unknown(&name))?,
        AddonCommand::NewToken { name, token_ends } => {
            let issued = crate::addons::new_token(db, recording, &name, token_ends)
                .await
                .map_err(unknown(&name))?;
            print_credentials(out, &issued, token_ends)?;
        }
    }
    Ok(())
}

/// The columns of the import files, shown by `hd import --help`.
pub const IMPORT_HELP: &str = "\
Each file is CSV in UTF-8 (Excel: \"CSV UTF-8\"), separated by commas or semicolons, with a
header row of these column names, in any order; only the required ones must be there. A filled
cell sets a value, an empty one leaves it as it is. An import never deletes, retires or
offboards anything, nor brings anything back. A file may also have an `error` column, as the
rows left out come back with: it is ignored, as are columns without a name whose cells are all
empty.

Customers file (--customers); a customer is recognised by its external reference, else by its
name, ignoring case:
  name                The customer's name (required column; required to create a customer).
  external_system     The system of an external reference, such as a monitoring tool.
  external_name       The name that system uses for the customer. With external_system, it
                      recognises the customer, or is added to it.
  legal_name          The legal name.
  tax_id              The tax identifier, such as a VAT number; it needs its country.
  tax_country         The country of the tax identifier: two letters of ISO 3166-1, such as IT.
  address             The postal address; it can span several lines.
  phone               A phone number.
  website             An http or https address; https:// is added when there is none.
  notes               Internal notes, seen only by agents; they replace the ones there.

Sites file (--sites); a site is recognised by its name within its customer, ignoring case:
  customer            The site's customer, by name.
  customer_external_system
  customer_external_name
                      Or by one of its external references, a system and a name in it.
                      A sites file has the customer column, these two, or all three.
  name                The site's name (required column and value).
  address             The site's address (required column; required to create a site).

Requesters file (--requesters); a requester is recognised by any of their e-mail addresses.
A row is about one requester of its customer who has not departed: a row with an address of
another customer's requester, of a departed requester, or of two requesters is left out. An
import moves, merges and brings back no one, and marks no one departed:
  customer            The requester's customer, by name.
  customer_external_system
  customer_external_name
                      Or by one of its external references, as in the sites file.
  email_addresses     The requester's e-mail addresses (required column and value), separated
                      by commas, semicolons, spaces or line ends; those the requester does not
                      have are added, none is taken away.
  name                The requester's name.
  phone_numbers       Phone numbers, separated by semicolons or line ends; those the requester
                      does not have are added.
  job_title           The job title.
  site                The requester's site, by name: one of the customer's that is not retired.
  notes               Internal notes, seen only by agents; they replace the ones there.

Assets file (--assets); an asset is recognised by its serial number within its customer, else
by its name, ignoring case. A row is about one asset entered by hand and not retired: a row
matching an asset an add-on is the source of, a retired asset, or two assets, is left out, as
is a row found by name whose asset has another serial number. An import replaces no serial
number, and never retires or brings back an asset:
  customer            The asset's customer, by name.
  customer_external_system
  customer_external_name
                      Or by one of its external references, as in the sites file.
  name                The asset's name (required column; required to create an asset).
  serial_number       The serial number.
  kind                The asset kind, by name: one of the list the help desk manages (required
                      column; required to create an asset).
  site                The asset's own site, by name: one of the customer's that is not retired.
  holder              The requester the asset is given to, by one of their e-mail addresses: a
                      requester of the customer who has not departed.

The files are taken customers first, then sites, then requesters, then assets, so that a row
can refer to something an earlier file creates. A row that breaks a rule is left out with its
reason, as are the sites, requesters and assets of a customer row left out, the requesters and
assets of a site row left out and the assets of a requester row left out; the rest is
imported. The rows left out are written to <kind>-left-out.csv, with the same
columns and an error column, ready to correct and import again; never over a file being
imported.";

/// Import customers, sites, requesters and assets from CSV files: shows what it would do, and
/// does it with --apply.
#[derive(clap::Args)]
#[command(after_long_help = IMPORT_HELP)]
pub struct ImportArgs {
    /// A customers file; `-` reads it from standard input.
    #[arg(long)]
    customers: Option<PathBuf>,
    /// A sites file; `-` reads it from standard input.
    #[arg(long)]
    sites: Option<PathBuf>,
    /// A requesters file; `-` reads it from standard input.
    #[arg(long)]
    requesters: Option<PathBuf>,
    /// An assets file; `-` reads it from standard input.
    #[arg(long)]
    assets: Option<PathBuf>,
    /// Import; without it nothing changes, and the command only shows what it would do.
    #[arg(long)]
    apply: bool,
    /// The folder the rows left out are written to (default: the folder of each file; none
    /// for a file read from standard input).
    #[arg(long, value_name = "DIR")]
    left_out: Option<PathBuf>,
}

pub async fn import(db: &PgPool, args: ImportArgs, out: &mut impl Write) -> anyhow::Result<()> {
    use crate::import::{File, Kind, Mode, Outcome};
    let mut files = Vec::new();
    let mut paths = Vec::new();
    for (kind, path) in [
        (Kind::Customers, args.customers),
        (Kind::Sites, args.sites),
        (Kind::Requesters, args.requesters),
        (Kind::Assets, args.assets),
    ] {
        let Some(path) = path else { continue };
        let content = if path.as_os_str() == "-" {
            let mut content = Vec::new();
            std::io::Read::read_to_end(&mut std::io::stdin(), &mut content)
                .context("reading standard input")?;
            content
        } else {
            std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?
        };
        files.push(File { kind, content });
        paths.push((kind, path));
    }
    if files.is_empty() {
        anyhow::bail!(
            "name a file to import: --customers, --sites, --requesters, --assets (see hd import \
             --help)"
        );
    }
    if paths.iter().filter(|(_, p)| p.as_os_str() == "-").count() > 1 {
        anyhow::bail!("only one file can be read from standard input");
    }
    // Where the rows left out of each file go, decided before anything is imported: never over
    // a file being imported, which may hold the corrections.
    let mut targets = Vec::new();
    for (kind, path) in &paths {
        let dir = match (&args.left_out, path.as_os_str() == "-") {
            (Some(dir), _) => dir.clone(),
            (None, false) => path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map_or_else(|| PathBuf::from("."), PathBuf::from),
            (None, true) => continue,
        };
        let target = dir.join(format!("{}-left-out.csv", kind.as_str()));
        if paths
            .iter()
            .any(|(_, input)| input.as_os_str() != "-" && same_file(input, &target))
        {
            anyhow::bail!(
                "the rows left out would be written over {}, a file being imported: \
                 rename that file, or pass --left-out with another folder",
                target.display()
            );
        }
        targets.push((*kind, target));
    }
    let mode = if args.apply {
        Mode::Apply
    } else {
        Mode::Preview
    };
    let report = crate::import::run(db, Recording::command_line(), files, mode)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    for file in &report.files {
        let count = |outcome| file.rows.iter().filter(|r| r.outcome == outcome).count();
        let (would, did) = if report.applied {
            ("", "d")
        } else {
            ("to ", "")
        };
        writeln!(
            out,
            "{} file: {} {would}create{did}, {} {would}update{did}, {} unchanged, {} left out",
            file.kind.as_str(),
            count(Outcome::Create),
            count(Outcome::Update),
            count(Outcome::Unchanged),
            count(Outcome::LeftOut),
        )?;
        for row in &file.rows {
            let outcome = match row.outcome {
                Outcome::Create => "create",
                Outcome::Update => "update",
                Outcome::Unchanged => "unchanged",
                Outcome::LeftOut => "left out",
            };
            let detail = match (&row.reason, row.changes.is_empty()) {
                (Some(why), _) => format!(": {why}"),
                (None, false) => format!(" ({})", row.changes.join(", ")),
                (None, true) => String::new(),
            };
            writeln!(
                out,
                "  line {}  {outcome:<9}  {}{detail}",
                row.line, row.label
            )?;
        }
        let Some(left_out) = &file.left_out else {
            continue;
        };
        match targets.iter().find(|(kind, _)| *kind == file.kind) {
            Some((_, written)) => {
                std::fs::write(written, left_out)
                    .with_context(|| format!("writing {}", written.display()))?;
                writeln!(out, "  rows left out written to {}", written.display())?;
            }
            None => writeln!(
                out,
                "  pass --left-out DIR to get the rows left out as a file"
            )?,
        }
    }
    if report.applied {
        writeln!(out, "Imported.")?;
    } else {
        writeln!(out, "Nothing changed: run again with --apply to import.")?;
    }
    Ok(())
}

/// Whether two paths name the same file; a file that does not exist yet is compared by its
/// folder and name.
fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    fn resolved(path: &std::path::Path) -> Option<PathBuf> {
        if let Ok(path) = path.canonicalize() {
            return Some(path);
        }
        let dir = match path.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(dir) => dir.canonicalize().ok()?,
            None => std::env::current_dir().ok()?.canonicalize().ok()?,
        };
        Some(dir.join(path.file_name()?))
    }
    match (resolved(a), resolved(b)) {
        (Some(a), Some(b)) => a == b,
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::OpenedWith;
    use crate::clock::Clock;
    use crate::customer_access::CustomerAccess;

    #[test]
    fn the_import_help_describes_every_column() {
        for column in crate::import::CUSTOMER_COLUMNS
            .iter()
            .chain(crate::import::SITE_COLUMNS)
            .chain(crate::import::REQUESTER_COLUMNS)
            .chain(crate::import::ASSET_COLUMNS)
        {
            assert!(
                IMPORT_HELP
                    .lines()
                    .any(|l| l.starts_with("  ") && l.split_whitespace().next() == Some(column)),
                "{column} is not described"
            );
        }
    }

    /// The identity provider's settings as the deployment gives them: none, some, or all.
    fn provider_settings(given: &[&str]) -> IdentityProviderArgs {
        let has = |name: &str| given.contains(&name);
        let identity_provider = crate::oidc::Settings {
            issuer: has("issuer").then(|| "https://login.example.com/realms/staff".to_owned()),
            client_id: has("client_id").then(|| "helpdesk".to_owned()),
            client_secret: if has("client_secret") {
                crate::secret::OidcClientSecret::given("invented-secret")
            } else {
                Default::default()
            },
            label: None,
            authorized_group: None,
            group_claim: "groups".to_owned(),
        };
        let public_url = has("public_url").then(|| "https://helpdesk.example.com".to_owned());
        IdentityProviderArgs {
            identity_provider,
            public_url,
        }
    }

    fn off(given: &[&str]) -> SignInCommand {
        SignInCommand::Local {
            switch: Some(LocalSignIn::Off {
                session_limits: SessionLimitSettings::for_tests(),
                provider: Box::new(provider_settings(given)),
            }),
        }
    }

    async fn run_sign_in(db: &PgPool, command: SignInCommand) -> anyhow::Result<String> {
        let mut out = Vec::new();
        sign_in(db, command, &mut out).await?;
        Ok(String::from_utf8(out).unwrap())
    }

    const ALL: &[&str] = &["issuer", "client_id", "client_secret", "public_url"];

    #[sqlx::test]
    async fn local_sign_in_is_switched_off_and_on_from_the_command_line(db: PgPool) {
        let status = || SignInCommand::Local { switch: None };
        let shown = run_sign_in(&db, status()).await.unwrap();
        assert_eq!(shown, "local sign-in is on\n");

        let agent = crate::testing::agent(&db, "ada@northgate.test").await;
        for opened_with in [OpenedWith::Password, OpenedWith::OpenIdConnect] {
            crate::auth::tests::open_session(&db, agent, opened_with, Clock::system().now())
                .await
                .unwrap();
        }
        let shown = run_sign_in(&db, off(ALL)).await.unwrap();
        assert_eq!(
            shown,
            "local sign-in is off; 1 session opened with a local password ended\n"
        );
        let shown = run_sign_in(&db, status()).await.unwrap();
        assert_eq!(shown, "local sign-in is off\n");

        let on = SignInCommand::Local {
            switch: Some(LocalSignIn::On),
        };
        let shown = run_sign_in(&db, on).await.unwrap();
        assert_eq!(shown, "local sign-in is on\n");
        assert!(crate::local_sign_in::is_on(&db).await.unwrap());
    }

    #[sqlx::test]
    async fn the_command_line_keeps_local_sign_in_on_without_an_identity_provider(db: PgPool) {
        let why = run_sign_in(&db, off(&[])).await.unwrap_err().to_string();
        assert!(why.contains("no identity provider is configured"), "{why}");
        // One configured in part is no identity provider either, and the message says what is
        // missing.
        let why = run_sign_in(&db, off(&["issuer", "client_id", "client_secret"]))
            .await
            .unwrap_err()
            .to_string();
        assert!(why.contains("HD_PUBLIC_URL"), "{why}");
        assert!(crate::local_sign_in::is_on(&db).await.unwrap());
    }

    /// The identity provider for requesters' settings as the deployment gives them: none, some,
    /// or all.
    fn portal_provider_settings(given: &[&str]) -> PortalIdentityProviderArgs {
        let has = |name: &str| given.contains(&name);
        let identity_provider = crate::oidc::PortalSettings {
            issuer: has("issuer").then(|| "https://login.example.com/realms/customers".to_owned()),
            client_id: has("client_id").then(|| "portal".to_owned()),
            client_secret: if has("client_secret") {
                crate::secret::PortalOidcClientSecret::given("invented-secret")
            } else {
                Default::default()
            },
            label: None,
            authorized_group: None,
            group_claim: "groups".to_owned(),
        };
        let public_url = has("public_url").then(|| "https://helpdesk.example.com".to_owned());
        PortalIdentityProviderArgs {
            identity_provider,
            public_url,
        }
    }

    fn email_link_off(given: &[&str]) -> SignInCommand {
        SignInCommand::EmailLink {
            provider: Box::new(portal_provider_settings(&[])),
            switch: Some(EmailLinkSwitch::Off {
                session_limits: SessionLimitSettings::for_tests(),
                provider: Box::new(portal_provider_settings(given)),
            }),
        }
    }

    /// `hd sign-in email-link`, with the provider's settings `given`, or `on`.
    fn email_link(given: &[&str], switch: Option<EmailLinkSwitch>) -> SignInCommand {
        SignInCommand::EmailLink {
            provider: Box::new(portal_provider_settings(given)),
            switch,
        }
    }

    /// Brightfield's requester Ada, signed in to the portal with a link: her session's token.
    async fn ada_by_link(db: &PgPool) -> String {
        let brightfield = crate::testing::customer(db, "Brightfield").await;
        let ada = crate::testing::requester(db, brightfield, "ada@brightfield.test").await;
        let now = Clock::system().now();
        crate::portal::open_session(db, ada, "ada@brightfield.test", now)
            .await
            .unwrap()
    }

    /// Whether the portal session `token` is open, as the portal sees it.
    async fn signed_in(db: &PgPool, token: &str) -> bool {
        let limits = crate::auth::SessionLimits::for_tests();
        let activity = crate::auth::Activity::OwnRefresh;
        crate::portal::requester_for(db, token, &limits, activity)
            .await
            .unwrap()
            .is_some()
    }

    #[sqlx::test]
    async fn the_e_mail_link_is_switched_off_and_on_from_the_command_line(db: PgPool) {
        let status = || email_link(ALL, None);
        let shown = run_sign_in(&db, status()).await.unwrap();
        assert_eq!(shown, "the portal's e-mail link is on\n");
        let ada = ada_by_link(&db).await;
        assert!(signed_in(&db, &ada).await);

        let shown = run_sign_in(&db, email_link_off(ALL)).await.unwrap();
        assert_eq!(
            shown,
            "the portal's e-mail link is off; 1 session opened with an e-mail link ended\n"
        );
        assert!(!signed_in(&db, &ada).await);
        let shown = run_sign_in(&db, status()).await.unwrap();
        assert_eq!(shown, "the portal's e-mail link is off\n");
        // Agents' local sign-in is another switch.
        let shown = run_sign_in(&db, SignInCommand::Local { switch: None }).await;
        assert_eq!(shown.unwrap(), "local sign-in is on\n");

        let shown = run_sign_in(&db, email_link(&[], Some(EmailLinkSwitch::On)))
            .await
            .unwrap();
        assert_eq!(shown, "the portal's e-mail link is on\n");
        let shown = run_sign_in(&db, status()).await.unwrap();
        assert_eq!(shown, "the portal's e-mail link is on\n");
    }

    #[sqlx::test]
    async fn the_command_line_keeps_the_e_mail_link_on_without_a_provider_for_requesters(
        db: PgPool,
    ) {
        let ada = ada_by_link(&db).await;
        let why = run_sign_in(&db, email_link_off(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            why.contains("no identity provider for requesters is configured"),
            "{why}"
        );
        // One configured in part is no identity provider either, and the message says what is
        // missing; the agents' provider does not count.
        let why = run_sign_in(
            &db,
            email_link_off(&["issuer", "client_secret", "public_url"]),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(why.contains("HD_PORTAL_OIDC_CLIENT_ID"), "{why}");
        let shown = run_sign_in(&db, email_link(&[], None)).await;
        assert_eq!(shown.unwrap(), "the portal's e-mail link is on\n");
        assert!(signed_in(&db, &ada).await);
    }

    /// Switched off, and the provider for requesters since gone from the core's configuration, the
    /// e-mail link is said to be switched off but working, as the portal and Administration have it.
    #[sqlx::test]
    async fn the_command_line_says_links_work_while_switched_off_without_a_provider(db: PgPool) {
        run_sign_in(&db, email_link_off(ALL)).await.unwrap();
        let shown = run_sign_in(&db, email_link(ALL, None)).await.unwrap();
        assert_eq!(shown, "the portal's e-mail link is off\n");
        let shown = run_sign_in(&db, email_link(&[], None)).await.unwrap();
        assert_eq!(
            shown,
            "the portal's e-mail link is switched off, but no identity provider for requesters is \
             configured, so requesters sign in with e-mail links\n"
        );
    }

    /// What `hd sign-in check` prints, or the error `hd` would print, as main prints it.
    async fn run_check(identity_provider: crate::oidc::Settings, public_url: &str) -> String {
        let provider = IdentityProviderArgs {
            identity_provider,
            public_url: Some(public_url.to_owned()),
        };
        let mut out = Vec::new();
        let done = sign_in_check(provider, &mut out).await;
        let mut said = String::from_utf8(out).unwrap();
        if let Err(error) = done {
            said.push_str(&format!("Error: {error:?}"));
        }
        said
    }

    fn keycloak(secret: &str) -> crate::oidc::Settings {
        crate::oidc::keycloak::settings(crate::oidc::keycloak::ISSUER, "hd-core", secret)
    }

    #[tokio::test]
    async fn the_sign_in_check_says_when_no_identity_provider_is_configured() {
        let mut out = Vec::new();
        let error = sign_in_check(provider_settings(&[]), &mut out)
            .await
            .unwrap_err();
        let error = error.to_string();
        assert!(
            error.contains("no identity provider is configured"),
            "{error}"
        );
        assert!(error.contains("HD_OIDC_ISSUER"), "{error}");
        assert!(out.is_empty());
        // One configured in part says what is missing, as serve does.
        let some = provider_settings(&["issuer", "client_id", "client_secret"]);
        let error = sign_in_check(some, &mut out).await.unwrap_err();
        assert!(error.to_string().contains("HD_PUBLIC_URL"), "{error}");
    }

    #[tokio::test]
    #[ignore = "needs the development Keycloak (podman compose up -d keycloak)"]
    async fn the_sign_in_check_reports_keycloak_and_the_client_it_accepts() {
        let said = run_check(
            keycloak(crate::oidc::keycloak::SECRET),
            "http://127.0.0.1:8080",
        )
        .await;
        assert_eq!(
            said,
            "issuer http://127.0.0.1:25080/realms/helpdesk: configuration and keys read\n\
             client hd-core: accepted by \
             http://127.0.0.1:25080/realms/helpdesk/protocol/openid-connect/token\n\
             accepted holds for a provider that checks the client before the code, as Keycloak \
             does; with another, sign in once to confirm\n\
             not checked: that the provider accepts the redirect URI \
             http://127.0.0.1:8080/api/session/identity-provider/callback, and the claims its \
             ID tokens hold; sign in once to see those\n"
        );
        assert!(!said.contains("dev-only-client-secret"));
    }

    #[tokio::test]
    #[ignore = "needs the development Keycloak (podman compose up -d keycloak)"]
    async fn the_sign_in_check_fails_on_a_rejected_client_without_showing_the_secret() {
        let said = run_check(keycloak("invented-wrong-secret"), "http://127.0.0.1:8080").await;
        assert!(
            said.starts_with("Error: the identity provider rejected the client hd-core"),
            "{said}"
        );
        assert!(!said.contains("invented-wrong-secret"), "{said}");
    }

    #[sqlx::test]
    async fn the_rows_left_out_are_never_written_over_a_file_imported(db: PgPool) {
        let dir = std::env::temp_dir().join(format!("hd-import-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let corrected = dir.join("customers-left-out.csv");
        let content = "name,tax_country,error\nHarbor Lane,ITA,an old reason\n";
        std::fs::write(&corrected, content).unwrap();
        for left_out in [None, Some(dir.clone())] {
            let args = ImportArgs {
                customers: Some(corrected.clone()),
                sites: None,
                requesters: None,
                assets: None,
                apply: true,
                left_out,
            };
            let why = import(&db, args, &mut Vec::new())
                .await
                .unwrap_err()
                .to_string();
            assert!(why.contains("--left-out"), "{why}");
        }
        assert_eq!(std::fs::read_to_string(&corrected).unwrap(), content);
        assert!(
            crate::customers::list(&db, &CustomerAccess::All)
                .await
                .unwrap()
                .is_empty()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[sqlx::test]
    async fn an_import_is_previewed_then_applied_from_the_command_line(db: PgPool) {
        let dir = std::env::temp_dir().join(format!("hd-import-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let customers = dir.join("customers.csv");
        std::fs::write(
            &customers,
            "name;tax_country\nBrightfield;\nHarbor Lane;ITA\n",
        )
        .unwrap();
        let sites = dir.join("sites.csv");
        std::fs::write(
            &sites,
            "customer,name,address\nBrightfield,Lab,Via del Glicine 3\n",
        )
        .unwrap();
        let args = |apply| ImportArgs {
            customers: Some(customers.clone()),
            sites: Some(sites.clone()),
            requesters: None,
            assets: None,
            apply,
            left_out: None,
        };

        let mut out = Vec::new();
        import(&db, args(false), &mut out).await.unwrap();
        let shown = String::from_utf8(out).unwrap();
        assert!(shown.contains("line 2  create     Brightfield"), "{shown}");
        assert!(
            shown.contains("line 3  left out   Harbor Lane: "),
            "{shown}"
        );
        assert!(shown.contains("--apply"), "{shown}");
        assert!(
            crate::customers::list(&db, &CustomerAccess::All)
                .await
                .unwrap()
                .is_empty()
        );
        let left_out = std::fs::read_to_string(dir.join("customers-left-out.csv")).unwrap();
        assert!(
            left_out.starts_with("name;tax_country;error\r\nHarbor Lane;ITA;"),
            "{left_out}"
        );
        assert!(!dir.join("sites-left-out.csv").exists());

        let mut out = Vec::new();
        import(&db, args(true), &mut out).await.unwrap();
        let shown = String::from_utf8(out).unwrap();
        assert!(shown.contains("Imported"), "{shown}");
        let names: Vec<String> = crate::customers::list(&db, &CustomerAccess::All)
            .await
            .unwrap()
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert_eq!(names, ["Brightfield"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[sqlx::test]
    async fn requesters_are_imported_from_the_command_line(db: PgPool) {
        let dir = std::env::temp_dir().join(format!("hd-import-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let customers = dir.join("customers.csv");
        std::fs::write(&customers, "name\nBrightfield\n").unwrap();
        let requesters = dir.join("requesters.csv");
        std::fs::write(
            &requesters,
            "customer;email_addresses;name\n\
             Brightfield;ada@brightfield.test;Ada Ferrini\n\
             Nowhere;bo@nowhere.test;Bo Vale\n",
        )
        .unwrap();
        let args = ImportArgs {
            customers: Some(customers),
            sites: None,
            requesters: Some(requesters),
            assets: None,
            apply: true,
            left_out: None,
        };

        let mut out = Vec::new();
        import(&db, args, &mut out).await.unwrap();
        let shown = String::from_utf8(out).unwrap();
        assert!(
            shown.contains("requesters file: 1 created, 0 updated, 0 unchanged, 1 left out"),
            "{shown}"
        );
        assert!(
            shown.contains("line 2  create     Brightfield / Ada Ferrini (ada@brightfield.test)"),
            "{shown}"
        );
        let left_out = std::fs::read_to_string(dir.join("requesters-left-out.csv")).unwrap();
        assert!(
            left_out.starts_with(
                "customer;email_addresses;name;error\r\nNowhere;bo@nowhere.test;Bo Vale;"
            ),
            "{left_out}"
        );
        let brightfield = crate::customers::list(&db, &CustomerAccess::All)
            .await
            .unwrap()[0]
            .id;
        let shown = crate::customers::detail(&db, brightfield).await.unwrap();
        assert_eq!(shown.requester_list[0].addresses, ["ada@brightfield.test"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[sqlx::test]
    async fn assets_are_imported_from_the_command_line(db: PgPool) {
        crate::testing::asset_kind(&db, "Laptop").await;
        let dir = std::env::temp_dir().join(format!("hd-import-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let customers = dir.join("customers.csv");
        std::fs::write(&customers, "name\nBrightfield\n").unwrap();
        let assets = dir.join("assets.csv");
        std::fs::write(
            &assets,
            "customer;name;serial_number;kind\n\
             Brightfield;PC-0042;SN-0042;laptop\n\
             Brightfield;PC-0043;;Tablet\n",
        )
        .unwrap();
        let args = ImportArgs {
            customers: Some(customers),
            sites: None,
            requesters: None,
            assets: Some(assets),
            apply: true,
            left_out: None,
        };

        let mut out = Vec::new();
        import(&db, args, &mut out).await.unwrap();
        let shown = String::from_utf8(out).unwrap();
        assert!(
            shown.contains("assets file: 1 created, 0 updated, 0 unchanged, 1 left out"),
            "{shown}"
        );
        assert!(
            shown.contains("line 2  create     Brightfield / PC-0042 (SN-0042)"),
            "{shown}"
        );
        let left_out = std::fs::read_to_string(dir.join("assets-left-out.csv")).unwrap();
        assert!(
            left_out.starts_with(
                "customer;name;serial_number;kind;error\r\nBrightfield;PC-0043;;Tablet;there is no asset kind"
            ),
            "{left_out}"
        );
        let brightfield = crate::customers::list(&db, &CustomerAccess::All)
            .await
            .unwrap()[0]
            .id;
        let assets = crate::catalog::assets_of(&db, brightfield).await.unwrap();
        assert_eq!(
            assets
                .iter()
                .map(|a| (a.name.as_str(), a.kind.as_str()))
                .collect::<Vec<_>>(),
            [("PC-0042", "Laptop")]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
