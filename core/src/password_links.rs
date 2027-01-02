//! A link by e-mail for an agent who has forgotten their password, to choose another
//! (docs/domain-rules.md, "Signing in"). It opens no session, and leaves two-step sign-in as it is.

use sqlx::{PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::agents;
use crate::auth::token_hash;
use crate::error::Result;
use crate::outbound::{self, Links, Sender};
use crate::passwords::{Owner, Turn};
use crate::portal::Language;
use crate::security_record::{Recording, What};
use crate::sign_in_under_way;

mod taken_in;

pub(crate) use taken_in::{end, links_in};

/// What comes in a link before its token, in the part of the address after the `#`.
const PAGE: &str = "new-password";

/// How long a link works after it was asked for.
pub const LASTS: Duration = Duration::minutes(30);

/// How many passwords are tried with one link, as many as in a sign-in under way: a password that the rule
/// refuses does not use the link up, and the work each asks for has an end.
const MOST_TRIES: i32 = 20;

/// What the links need: the help desk's public address (HD_PUBLIC_URL), which they lead to, its own address,
/// which they are sent from, and where it reads mail. Built only from the deployment's settings, never from a
/// request, so that nobody can have a link sent that leads elsewhere.
#[derive(Debug, Clone)]
pub struct PasswordLinkSender {
    help_desk: String,
    sender: Sender,
    /// The addresses whose mail the help desk reads, as its settings say.
    read: Vec<String>,
}

impl PasswordLinkSender {
    /// `mailbox_user` is whom the help desk signs in to its mailbox as (HD_IMAP_URL), when it reads one.
    pub fn new(public_url: &str, sender: Sender, mailbox_user: Option<&str>) -> PasswordLinkSender {
        let mailbox = mailbox_user.map(|user| match (user.contains('@'), sender.domain()) {
            (true, _) => user.to_owned(),
            // A server that takes the name alone has it at the domain the help desk writes from.
            (false, domain) => format!("{user}@{domain}"),
        });
        PasswordLinkSender {
            help_desk: public_url.trim_end_matches('/').to_owned(),
            read: mailbox
                .into_iter()
                .chain([sender.address.clone()])
                .collect(),
            sender,
        }
    }

    /// The link with `token`, in the part of the address after `#`, which the browser keeps to itself: neither
    /// the core nor a proxy before it sees it in a request's address, nor does another site as the referrer.
    fn link(&self, token: &str) -> String {
        format!("{}/#/{PAGE}/{token}", self.help_desk)
    }
}

/// Sends a link to choose a new password to `email`, normalized, when it is the address of an active agent with
/// a local password, local sign-in is on and the help desk is not known to read the mail that goes there;
/// otherwise it does nothing. The link voids the one sent to the agent before, and its e-mail if still queued.
/// The e-mail is written in `language`, and queued for the loop that delivers the outbox. `recording` is of
/// nobody known, from where the link was asked for.
pub async fn send(
    db: &PgPool,
    links: &PasswordLinkSender,
    recording: Recording<'_>,
    email: &str,
    language: Language,
    now: OffsetDateTime,
) -> Result<()> {
    // The addresses it reads by its settings, and those it wrote from until they changed: the mail that still
    // goes there, the answers to what it wrote, is meant to be read by it.
    let found: Option<(Uuid, bool)> = sqlx::query_as(
        "SELECT a.id, EXISTS (SELECT 1 FROM unnest($2::text[]) AS read (address)
                              WHERE mailbox_of(read.address) = mailbox_of(a.email))
                   OR EXISTS (SELECT 1 FROM messages m
                              WHERE m.direction = 'outbound'
                                AND mailbox_of(m.from_address) = mailbox_of(a.email))
         FROM agents a
         WHERE a.email = $1 AND a.deactivated_at IS NULL AND a.password_hash IS NOT NULL",
    )
    .bind(email)
    .bind(&links.read)
    .fetch_optional(db)
    .await?;
    let Some((agent, is_read)) = found else {
        return Ok(());
    };
    if is_read {
        // Every agent would find the link in the inbox.
        tracing::warn!(
            %agent,
            "no link to choose a new password was sent: the help desk reads the mail of the agent's address"
        );
        return Ok(());
    }
    let mut tx = db.begin().await?;
    // Of two links asked for at once the last one voids the other; a change of the agent made meanwhile is
    // seen here, and one that comes later voids the link (migration 0120).
    let held: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM agents
         WHERE id = $1 AND email = $2 AND deactivated_at IS NULL AND password_hash IS NOT NULL
         FOR NO KEY UPDATE",
    )
    .bind(agent)
    .bind(email)
    .fetch_optional(&mut *tx)
    .await?;
    if held.is_none() || !local_sign_in_held(&mut tx).await? {
        return Ok(());
    }
    sqlx::query("DELETE FROM agent_password_links WHERE agent_id = $1")
        .bind(agent)
        .execute(&mut *tx)
        .await?;
    let token = crate::secret::random();
    let hash = token_hash(&token);
    sqlx::query(
        "INSERT INTO agent_password_links (token_hash, agent_id, created_at, ends_at)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&hash)
    .bind(agent)
    .bind(now)
    .bind(now + LASTS)
    .execute(&mut *tx)
    .await?;
    let mail = mail(language, &links.sender.name, &links.link(&token));
    outbound::queue_link(
        &mut tx,
        Links::ToNewPassword,
        &hash,
        &links.sender,
        email,
        mail,
        now,
    )
    .await?;
    let what = What::AgentPasswordLinkSent;
    let entry = agents::write_entry_of_agent(&mut tx, recording, what, agent).await?;
    tx.commit().await?;
    entry.log();
    Ok(())
}

/// Whether local sign-in is on, with the setting held until `tx` ends: a switch made meanwhile is seen here,
/// and one that comes later voids the link, or comes after the password was chosen.
async fn local_sign_in_held(tx: &mut PgConnection) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT local_sign_in FROM installation_settings FOR SHARE")
        .fetch_one(tx)
        .await
}

/// The subject and text of the e-mail with a link, in `language`, from the help desk whose sender is called
/// `help_desk`. It greets everyone alike, without the agent's name.
fn mail(language: Language, help_desk: &str, link: &str) -> (String, String) {
    let minutes = LASTS.whole_minutes();
    match language {
        Language::En => {
            let help_desk = if help_desk.is_empty() {
                "the help desk"
            } else {
                help_desk
            };
            (
                format!("Choose a new password for {help_desk}"),
                format!(
                    "Hello,\n\nto choose a new password for {help_desk}, open this link:\n\n{link}\n\n\
                     It works once, within {minutes} minutes. Then sign in as usual, with the new \
                     password.\n\n\
                     If you did not ask for it, ignore this e-mail: nothing has changed.\n\n\
                     This is an automatic e-mail: there is no need to answer it.\n"
                ),
            )
        }
        Language::It => {
            let help_desk = if help_desk.is_empty() {
                "l'help desk"
            } else {
                help_desk
            };
            (
                format!("Scegli una nuova password per {help_desk}"),
                format!(
                    "Ciao,\n\nper scegliere una nuova password per {help_desk}, apri questo link:\n\n\
                     {link}\n\n\
                     Funziona una volta sola, entro {minutes} minuti. Poi accedi come al solito, con la \
                     nuova password.\n\n\
                     Se non l'hai chiesto tu, ignora questa e-mail: non è cambiato niente.\n\n\
                     Questa è un'e-mail automatica: non serve rispondere.\n"
                ),
            )
        }
    }
}

/// The agent whom a link that works leads to, as they were when a password was tried with it.
#[derive(sqlx::FromRow)]
pub struct Tried {
    id: Uuid,
    name: String,
    email: String,
    password_hash: Option<String>,
    password_to_replace: bool,
}

/// Counts a password tried with the link that has `token`, before the work it asks for. None when the link does
/// not work, whatever the reason.
pub async fn count_try(
    db: &PgPool,
    token: &str,
    now: OffsetDateTime,
) -> sqlx::Result<Option<Tried>> {
    sqlx::query_as(
        "UPDATE agent_password_links l SET tries = l.tries + 1
         FROM agents a
         WHERE l.token_hash = $1 AND l.ends_at > $2 AND l.tries < $3 AND a.id = l.agent_id
         RETURNING a.id, a.name, a.email, a.password_hash, a.password_to_replace",
    )
    .bind(token_hash(token))
    .bind(now)
    .bind(MOST_TRIES)
    .fetch_optional(db)
    .await
}

/// Keeps `new`, which the rule must take, as the password that `tried` chose with the link that has `token`,
/// and uses the link up. Their sessions end, with their sign-ins under way and known browsers, as with any change
/// of the password; none is opened. The tries at the steps of their sign-ins stay counted: the link proves nothing
/// of the app that a code is asked for. Returns the agent; none, and nothing
/// changes, when the link no longer works, judged with the agent held: of two requests at once only one finds it.
pub async fn choose(
    db: &PgPool,
    turn: Turn,
    recording: Recording<'_>,
    token: &str,
    tried: Tried,
    new: &str,
    now: OffsetDateTime,
) -> Result<Option<Uuid>> {
    let owner = Owner {
        name: &tried.name,
        email: &tried.email,
    };
    // One that somebody else gave them is not to be kept, here as at a sign-in with it.
    let given = tried.password_hash.as_deref();
    let given = given.filter(|_| tried.password_to_replace);
    let hash = agents::hash_of_chosen(db, &turn, owner, new, given).await?;
    drop(turn);

    let mut tx = db.begin().await?;
    // The agent, then the setting, then the link, as whoever sends one takes them.
    let active: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM agents WHERE id = $1 AND deactivated_at IS NULL FOR NO KEY UPDATE",
    )
    .bind(tried.id)
    .fetch_optional(&mut *tx)
    .await?;
    if active.is_none() || !local_sign_in_held(&mut tx).await? {
        return Ok(None);
    }
    // Whatever else voids a link has deleted it by now: a newer one, or a change of the agent (migration 0120).
    let used = sqlx::query(
        "DELETE FROM agent_password_links WHERE token_hash = $1 AND agent_id = $2 AND ends_at > $3",
    )
    .bind(token_hash(token))
    .bind(tried.id)
    .bind(now)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    if !used {
        return Ok(None);
    }
    // They would begin again with the password, as where somebody else has set it.
    let tries = sign_in_under_way::set_aside_tries(&mut tx, tried.id, now).await?;
    let by = &recording.by.as_agent(tried.id);
    let recording = Recording { by, ..recording };
    let what = What::AgentPasswordChosenWithLink;
    let entry =
        agents::keep_chosen_password(&mut tx, recording, tried.id, &hash, what, None).await?;
    sign_in_under_way::put_back_tries(&mut tx, tried.id, tries).await?;
    tx.commit().await?;
    entry.log();
    Ok(Some(tried.id))
}
