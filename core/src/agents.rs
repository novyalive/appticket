//! Managing agents: adding them, their roles, customer access, passwords, how they sign in and
//! deactivation (ADR 0007, ADR 0012).

use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::actor::Actor;
use crate::auth;
use crate::clock::Clock;
use crate::customer_access::{
    CustomerAccess, CustomerAccessChange, CustomerAccessView, DefaultCustomerAccess,
};
use crate::error::{Error, Result, rule};
use crate::known_browsers::{self, Marks};
use crate::passwords::{Owner, PasswordRefused, Turn};
use crate::roles::{self, Grant, Permission};
use crate::security_record::{self, Concerned, NameAndEmail, NamedRole, Recording, What, Written};
use crate::ticket_history::NewAssignee;
use crate::two_step_sign_in;

/// An agent as those who manage agents see them.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct AgentAccount {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub role_id: Uuid,
    pub role_name: String,
    /// Whether the agent's role is the Administrator role.
    pub administrator: bool,
    /// When the agent was deactivated; empty while they work at the help desk.
    #[serde(with = "time::serde::rfc3339::option")]
    pub deactivated_at: Option<OffsetDateTime>,
    /// Whether the agent has a local password.
    pub has_local_password: bool,
    /// Whether the agent has an identity of an identity provider linked to them.
    pub has_linked_identity: bool,
    /// Whether the agent has set up two-step sign-in.
    pub has_two_step_sign_in: bool,
    /// When the agent last signed in, with a local password or through the identity provider;
    /// empty if they never did.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_signed_in_at: Option<OffsetDateTime>,
    /// The customers the agent may see and act on.
    #[sqlx(json)]
    pub customer_access: CustomerAccessView,
}

/// Every agent: active ones first, then by name.
pub async fn list(db: &PgPool) -> Result<Vec<AgentAccount>> {
    Ok(sqlx::query_as(
        "SELECT a.id, a.email, a.name, a.role_id, r.name AS role_name,
                r.is_administrator AS administrator, a.deactivated_at,
                a.password_hash IS NOT NULL AS has_local_password,
                EXISTS (SELECT 1 FROM agent_identities i WHERE i.agent_id = a.id)
                    AS has_linked_identity,
                EXISTS (SELECT 1 FROM agent_sign_in_methods m WHERE m.agent_id = a.id)
                    AS has_two_step_sign_in,
                a.last_signed_in_at,
                CASE WHEN a.all_customers THEN jsonb_build_object('kind', 'all')
                ELSE jsonb_build_object('kind', 'list', 'customers', coalesce(
                    (SELECT jsonb_agg(jsonb_build_object('id', c.id, 'name', c.name,
                                                         'is_help_desk', c.is_help_desk)
                                      ORDER BY lower(c.name), c.id)
                     FROM agent_customers ac JOIN customers c ON c.id = ac.customer_id
                     WHERE ac.agent_id = a.id),
                    '[]'::jsonb))
                END AS customer_access
         FROM agents a JOIN roles r ON r.id = a.role_id
         ORDER BY a.deactivated_at IS NOT NULL, lower(a.name)",
    )
    .fetch_all(db)
    .await?)
}

/// An e-mail address as agents' addresses are kept: trimmed and in lower case.
pub fn normalized_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// Whether an agent other than `except` has the (normalized) address `email`.
pub async fn email_taken(
    db: impl sqlx::PgExecutor<'_>,
    email: &str,
    except: Option<Uuid>,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agents WHERE email = $1 AND id IS DISTINCT FROM $2)",
    )
    .bind(email)
    .bind(except)
    .fetch_one(db)
    .await
}

pub async fn id_by_email(db: &PgPool, email: &str) -> Result<Uuid> {
    sqlx::query_scalar("SELECT id FROM agents WHERE email = $1")
        .bind(normalized_email(email))
        .fetch_optional(db)
        .await?
        .ok_or(Error::NotFound("agent"))
}

/// The hash to keep of the password set for `owner`: of the one given, which the rule must take, or of a
/// generated one, returned with it. `turn` ends here, before the caller takes a connection of its own.
async fn given_or_generated(
    db: &PgPool,
    turn: Turn,
    owner: Owner<'_>,
    given: Option<&str>,
) -> Result<(Option<String>, String)> {
    match given {
        Some(password) => Ok((None, turn.hash(db, owner, password).await?)),
        None => {
            let (password, hash) = turn.generated().await?;
            Ok((Some(password), hash))
        }
    }
}

/// A new agent; the password, when the caller gave none, is generated and returned once.
pub struct Added {
    pub id: Uuid,
    pub generated_password: Option<String>,
}

/// Adds an agent with `role`, or else the Administrator role for the very first agent and the
/// default role for later ones. Whoever adds them must hold every permission the role has, and still
/// manage agents once the password has had its `turn`.
pub async fn add(
    db: &PgPool,
    turn: Turn,
    recording: Recording<'_>,
    email: &str,
    name: &str,
    role: Option<Uuid>,
    password: Option<&str>,
) -> Result<Added> {
    let by = recording.by;
    by.grant().require(Permission::ManageAgents)?;
    let (email, name) = email_and_name(email, name)?;
    let owner = Owner {
        name,
        email: &email,
    };
    let (generated_password, hash) = given_or_generated(db, turn, owner, password).await?;
    let mut tx = db.begin().await?;
    let allowed = still_managing_agents(&mut tx, by, None).await?;
    let role = match role {
        Some(role) => role,
        None => {
            let first: bool = sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM agents)")
                .fetch_one(&mut *tx)
                .await?;
            if first {
                roles::administrator_id(&mut tx).await?
            } else {
                default_role(&mut tx).await?
            }
        }
    };
    let (grant, _) = roles::grant_of(&mut tx, role).await?;
    allowed.require_covers(&grant, "give a role")?;
    let (id, entry) = insert(&mut tx, recording, &email, name, role, Some(&hash)).await?;
    tx.commit().await?;
    entry.log();
    Ok(Added {
        id,
        generated_password,
    })
}

/// The role new agents get when none is named.
pub(crate) async fn default_role(tx: &mut Transaction<'_, Postgres>) -> Result<Uuid> {
    let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM roles WHERE is_default")
        .fetch_optional(&mut **tx)
        .await?;
    id.ok_or_else(|| Error::Rule("there is no default role for new agents: name one".into()))
}

/// The customer access new agents get, beside the default role.
pub async fn default_customer_access(db: &PgPool) -> Result<DefaultCustomerAccess> {
    let all: bool =
        sqlx::query_scalar("SELECT new_agents_have_all_customers FROM installation_settings")
            .fetch_one(db)
            .await?;
    Ok(if all {
        DefaultCustomerAccess::All
    } else {
        DefaultCustomerAccess::NoCustomer
    })
}

/// Sets the customer access new agents get; the agents there already keep theirs. The caller
/// checks that whoever does it has access to all customers.
pub async fn set_default_customer_access(
    db: &PgPool,
    recording: Recording<'_>,
    access: DefaultCustomerAccess,
) -> Result<()> {
    recording.by.grant().require(Permission::ManageAgents)?;
    let mut tx = db.begin().await?;
    // The statement compares, so that of two at once only the one that changes it has an entry.
    let changed = sqlx::query(
        "UPDATE installation_settings SET new_agents_have_all_customers = $1
         WHERE new_agents_have_all_customers <> $1",
    )
    .bind(access == DefaultCustomerAccess::All)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed == 0 {
        return Ok(());
    }
    let what = What::NewAgentsCustomerAccessChanged {
        before: match access {
            DefaultCustomerAccess::All => DefaultCustomerAccess::NoCustomer,
            DefaultCustomerAccess::NoCustomer => DefaultCustomerAccess::All,
        },
        after: access,
    };
    let entry = security_record::write(&mut *tx, recording, what, &Concerned::NewAgents).await?;
    tx.commit().await?;
    entry.log();
    Ok(())
}

/// Inserts an agent with `role`, and with the hash of their local password or none: every new
/// agent goes through here, whoever makes them, so that a password is always one given to them, which they
/// replace at their first sign-in with it. The address and the name are kept as every
/// agent's are, and no other agent may have the address. The agent gets the installation's default
/// customer access, or access to all customers with the Administrator role. Returns them with their
/// entry in the security record, to log once `tx` is committed.
pub(crate) async fn insert(
    tx: &mut Transaction<'_, Postgres>,
    recording: Recording<'_>,
    email: &str,
    name: &str,
    role: Uuid,
    password_hash: Option<&str>,
) -> Result<(Uuid, Written)> {
    let (email, name) = email_and_name(email, name)?;
    if email_taken(&mut **tx, &email, None).await? {
        return rule(format!(
            "there is already an agent with the address {email}"
        ));
    }
    let id = Uuid::new_v4();
    let all_customers: bool = sqlx::query_scalar(
        "INSERT INTO agents
             (id, email, name, password_hash, password_to_replace, role_id, all_customers)
         SELECT $1, $2, $3, $4, $4 IS NOT NULL, $5, s.new_agents_have_all_customers
             OR EXISTS (SELECT 1 FROM roles WHERE id = $5 AND is_administrator)
         FROM installation_settings s
         RETURNING all_customers",
    )
    .bind(id)
    .bind(&email)
    .bind(name)
    .bind(password_hash)
    .bind(role)
    .fetch_one(&mut **tx)
    .await?;
    let what = What::AgentAdded {
        email: &email,
        role: &roles::named(tx, role).await?,
        customer_access: &CustomerAccess::from_stored(all_customers, Vec::new()),
        has_local_password: password_hash.is_some(),
    };
    let name = name.to_owned();
    let agent = Concerned::Agent { id, name };
    let entry = security_record::write(&mut **tx, recording, what, &agent).await?;
    Ok((id, entry))
}

/// Whether a (normalized) address can be an agent's: something on both sides of an `@`.
pub fn is_address(email: &str) -> bool {
    email.contains('@') && !email.starts_with('@') && !email.ends_with('@')
}

/// The e-mail address, in lower case, and the name, trimmed, of an agent.
fn email_and_name<'a>(email: &str, name: &'a str) -> Result<(String, &'a str)> {
    let email = normalized_email(email);
    if !is_address(&email) {
        return rule("an agent needs an e-mail address");
    }
    let name = name.trim();
    if name.is_empty() {
        return rule("an agent needs a name");
    }
    Ok((email, name))
}

/// Changes an agent's e-mail address and name. Those of an agent linked to an identity
/// provider come from it and are not edited here. An agent with a local password changes their own address with
/// [`edit_own`].
pub async fn edit(
    db: &PgPool,
    recording: Recording<'_>,
    agent: Uuid,
    email: &str,
    name: &str,
) -> Result<()> {
    edit_with(db, recording, agent, email, name, None).await
}

/// Changes the e-mail address and the name of the agent who asks for it, as [`edit`] does, when `current` is their
/// password. `None`, and nothing changes, when it is not.
pub async fn edit_own(
    db: &PgPool,
    turn: Turn,
    recording: Recording<'_>,
    current: &str,
    email: &str,
    name: &str,
) -> Result<Option<()>> {
    let agent = recording.by.require_agent("change their own e-mail")?;
    recording.by.grant().require(Permission::ManageAgents)?;
    let proved: Option<String> =
        sqlx::query_scalar("SELECT password_hash FROM agents WHERE id = $1")
            .bind(agent)
            .fetch_optional(db)
            .await?
            .ok_or(Error::NotFound("agent"))?;
    if !turn.matches(current, proved.as_deref()).await? {
        return Ok(None);
    }
    drop(turn);
    edit_with(db, recording, agent, email, name, proved.as_deref())
        .await
        .map(Some)
}

/// `proved` is the hash of the password that whoever asks has just given as theirs, if they were asked for it.
async fn edit_with(
    db: &PgPool,
    recording: Recording<'_>,
    agent: Uuid,
    email: &str,
    name: &str,
    proved: Option<&str>,
) -> Result<()> {
    let by = recording.by;
    by.grant().require(Permission::ManageAgents)?;
    let (email, name) = email_and_name(email, name)?;
    let mut tx = db.begin().await?;
    lock_for_change(
        &mut tx,
        by.grant(),
        agent,
        "change the name and e-mail of this agent",
    )
    .await?;
    let (linked, email_now, password_hash): (bool, String, Option<String>) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM agent_identities WHERE agent_id = $1), email, password_hash
         FROM agents WHERE id = $1",
    )
    .bind(agent)
    .fetch_one(&mut *tx)
    .await?;
    if linked {
        return rule(
            "this agent signs in through the identity provider, which their name and e-mail \
             come from",
        );
    }
    // A link to choose another password goes to the address.
    if by.is(agent)
        && email != email_now
        && password_hash.is_some()
        && password_hash.as_deref() != proved
    {
        return Err(Error::CurrentPasswordNeeded);
    }
    if email_taken(&mut *tx, &email, Some(agent)).await? {
        return rule(format!(
            "there is already an agent with the address {email}"
        ));
    }
    let details = NameAndEmail {
        name,
        email: &email,
    };
    let entry = change_details(&mut tx, recording, agent, details).await?;
    tx.commit().await?;
    security_record::log(entry);
    Ok(())
}

/// Gives the agent, whom the caller locked, the name and the e-mail address of `details`. Returns the
/// entry, to log once `tx` is committed; none when they have both already.
pub(crate) async fn change_details(
    tx: &mut Transaction<'_, Postgres>,
    recording: Recording<'_>,
    agent: Uuid,
    details: NameAndEmail<'_>,
) -> sqlx::Result<Option<Written>> {
    let (name, email): (String, String) =
        sqlx::query_as("SELECT name, email FROM agents WHERE id = $1")
            .bind(agent)
            .fetch_one(&mut **tx)
            .await?;
    let before = NameAndEmail {
        name: &name,
        email: &email,
    };
    if before == details {
        return Ok(None);
    }
    let what = What::AgentEdited {
        before,
        after: details,
    };
    let concerned = Concerned::Agent {
        id: agent,
        name: name.clone(),
    };
    // Before the change, so that who edits themselves is there by the name they had too.
    let entry = security_record::write(&mut **tx, recording, what, &concerned).await?;
    sqlx::query("UPDATE agents SET email = $2, name = $3 WHERE id = $1")
        .bind(agent)
        .bind(details.email)
        .bind(details.name)
        .execute(&mut **tx)
        .await?;
    Ok(Some(entry))
}

/// Locks the Administrator role, so that two changes cannot each think the other leaves an
/// Administrator in place, and checks that whoever makes the change, `allowed` that, holds everything
/// the agent's role allows, which it returns.
async fn lock_for_change(
    tx: &mut Transaction<'_, Postgres>,
    allowed: &Grant,
    agent: Uuid,
    what: &str,
) -> Result<Grant> {
    roles::lock_administrator_role(tx).await?;
    let role: Option<Uuid> =
        sqlx::query_scalar("SELECT role_id FROM agents WHERE id = $1 FOR UPDATE")
            .bind(agent)
            .fetch_optional(&mut **tx)
            .await?;
    let role = role.ok_or(Error::NotFound("agent"))?;
    let (grant, _) = roles::grant_of(tx, role).await?;
    allowed.require_covers(&grant, what)?;
    Ok(grant)
}

/// Fails when `agent`'s session with this hash of its token has ended. A statement of its own, which sees
/// what whoever had the agent locked before the caller has done.
pub(crate) async fn require_session(
    tx: &mut Transaction<'_, Postgres>,
    agent: Uuid,
    token_hash: &[u8],
) -> Result<()> {
    let signed_in: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agent_sessions WHERE agent_id = $1 AND token_hash = $2)",
    )
    .bind(agent)
    .bind(token_hash)
    .fetch_one(&mut **tx)
    .await?;
    if signed_in {
        Ok(())
    } else {
        Err(Error::SessionEnded)
    }
}

/// What `by` is allowed now, for a change that begins some time after the request that asks for it: an
/// agent must still be active and signed in, with access to all customers and a role that manages agents.
/// Locks them, and `agent`, whom they change, as [`lock_acting_on`] does.
async fn still_managing_agents(
    tx: &mut Transaction<'_, Postgres>,
    by: &Actor,
    agent: Option<Uuid>,
) -> Result<Grant> {
    let Some(acting_agent) = by.agent_id() else {
        return Ok(by.grant().clone());
    };
    match agent {
        Some(agent) => lock_acting_on(tx, acting_agent, agent).await?,
        None => {
            roles::lock_administrator_role(tx).await?;
            lock_signed_in(tx, acting_agent)
                .await?
                .require_all("manage agents")?;
        }
    }
    allowed_now(tx, by, acting_agent, Permission::ManageAgents).await
}

/// Fails unless `by`, when it is an agent, may still make a change that needs `permission` and access to all
/// customers, and that may have waited since they asked for it: they must be active and signed in. Locks them,
/// before any ticket. `what` is as for [`CustomerAccess::require_all`].
pub(crate) async fn require_still(
    tx: &mut Transaction<'_, Postgres>,
    by: &Actor,
    permission: Permission,
    what: &str,
) -> Result<()> {
    let Some(agent) = by.agent_id() else {
        return Ok(());
    };
    lock_signed_in(tx, agent).await?.require_all(what)?;
    allowed_now(tx, by, agent, permission).await?;
    Ok(())
}

/// What the role of the agent `acting_agent`, who is `by` and whom the caller locked, allows now. Fails when it
/// does not allow `permission`, or when the session they asked from has ended.
async fn allowed_now(
    tx: &mut Transaction<'_, Postgres>,
    by: &Actor,
    acting_agent: Uuid,
    permission: Permission,
) -> Result<Grant> {
    if let Some(session) = by.session() {
        require_session(tx, acting_agent, session).await?;
    }
    let (administrator, permissions): (bool, Vec<String>) = sqlx::query_as(
        "SELECT r.is_administrator, r.permissions
         FROM agents a JOIN roles r ON r.id = a.role_id WHERE a.id = $1",
    )
    .bind(acting_agent)
    .fetch_one(&mut **tx)
    .await?;
    let allowed = Grant::from_stored(administrator, &permissions);
    allowed.require(permission)?;
    Ok(allowed)
}

/// Refuses a change that leaves no active agent with the Administrator role.
async fn an_administrator_remains(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agents a JOIN roles r ON r.id = a.role_id
         WHERE r.is_administrator AND a.deactivated_at IS NULL",
    )
    .fetch_one(&mut **tx)
    .await?;
    if remaining == 0 {
        return rule("at least one active agent must keep the Administrator role");
    }
    Ok(())
}

/// Gives the agent another role. The Administrator role comes with access to all customers.
pub async fn set_role(
    db: &PgPool,
    recording: Recording<'_>,
    agent: Uuid,
    role: Uuid,
) -> Result<()> {
    let by = recording.by;
    by.grant().require(Permission::ManageAgents)?;
    let mut tx = db.begin().await?;
    lock_for_change(&mut tx, by.grant(), agent, "change the role of this agent").await?;
    let (grant, _) = roles::grant_of(&mut tx, role).await?;
    by.grant().require_covers(&grant, "give this role")?;
    let before: NamedRole = sqlx::query_as(
        "SELECT r.id, r.name FROM agents a JOIN roles r ON r.id = a.role_id WHERE a.id = $1",
    )
    .bind(agent)
    .fetch_one(&mut *tx)
    .await?;
    let (_, access) = stored_access(&mut tx, agent).await?;
    sqlx::query(
        "UPDATE agents SET role_id = $2, all_customers = all_customers OR $3 WHERE id = $1",
    )
    .bind(agent)
    .bind(role)
    .bind(grant.administrator)
    .execute(&mut *tx)
    .await?;
    an_administrator_remains(&mut tx).await?;
    let mut entries = Vec::new();
    if before.id != role {
        let what = What::AgentRoleChanged {
            before: &before,
            after: &roles::named(&mut tx, role).await?,
        };
        entries.push(write_entry_of_agent(&mut tx, recording, what, agent).await?);
    }
    if grant.administrator && !access.is_all() {
        let what = What::AgentCustomerAccessChanged {
            before: &access,
            after: &CustomerAccess::All,
        };
        entries.push(write_entry_of_agent(&mut tx, recording, what, agent).await?);
    }
    tx.commit().await?;
    security_record::log(entries);
    Ok(())
}

/// Gives another agent access to all customers or to a list of them, which applies from their next
/// request. The Administrator always has access to all customers, so a list is refused for them.
/// The tickets assigned to the agent that are not closed lose their assignee unless their customer
/// is on the list, as when the agent is deactivated, which their history says; returns how many did.
/// Only an agent makes the change, who needs access to all customers and whom that history names.
pub async fn set_customer_access(
    db: &PgPool,
    recording: Recording<'_>,
    agent: Uuid,
    access: &CustomerAccessChange,
) -> Result<u64> {
    let by = recording.by;
    by.grant().require(Permission::ManageAgents)?;
    let acting_agent = by.require_agent("change the customer access of an agent")?;
    if by.is(agent) {
        return rule(
            "you cannot change your own customer access: another agent who manages agents can",
        );
    }
    let mut tx = db.begin().await?;
    if let CustomerAccessChange::List { customer_ids } = access {
        // The list refers to its customers: they are taken before the agent, as by every change to
        // a customer that then records the agent who makes it.
        crate::customers::lock_to_refer_to(&mut tx, customer_ids).await?;
    }
    lock_acting_on(&mut tx, acting_agent, agent).await?;
    let role = lock_for_change(
        &mut tx,
        by.grant(),
        agent,
        "change the customer access of this agent",
    )
    .await?;
    let (_, before) = stored_access(&mut tx, agent).await?;
    let (after, unassigned) = match access {
        CustomerAccessChange::All => {
            // The database clears the list (migration 0040).
            sqlx::query("UPDATE agents SET all_customers = true WHERE id = $1")
                .bind(agent)
                .execute(&mut *tx)
                .await?;
            (CustomerAccess::All, 0)
        }
        CustomerAccessChange::List { customer_ids } => {
            if role.administrator {
                return rule(
                    "an Administrator always has access to all customers: give them another role \
                     first",
                );
            }
            let mut wanted = customer_ids.clone();
            wanted.sort_unstable();
            wanted.dedup();
            // Offboarded customers count: an agent may keep access to their history.
            let known: i64 =
                sqlx::query_scalar("SELECT count(*) FROM customers WHERE id = ANY($1)")
                    .bind(&wanted)
                    .fetch_one(&mut *tx)
                    .await?;
            if usize::try_from(known).ok() != Some(wanted.len()) {
                return Err(Error::NotFound("customer"));
            }
            sqlx::query("UPDATE agents SET all_customers = false WHERE id = $1")
                .bind(agent)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM agent_customers WHERE agent_id = $1")
                .bind(agent)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "INSERT INTO agent_customers (agent_id, customer_id) SELECT $1, unnest($2::uuid[])",
            )
            .bind(agent)
            .bind(&wanted)
            .execute(&mut *tx)
            .await?;
            let lost = NewAssignee::CustomerAccessChanged { by: acting_agent };
            let unassigned = unassign(&mut tx, recording.clock, agent, &wanted, lost).await?;
            (CustomerAccess::Only(wanted), unassigned)
        }
    };
    let mut entries = Vec::new();
    if before != after {
        let what = What::AgentCustomerAccessChanged {
            before: &before,
            after: &after,
        };
        entries.push(write_entry_of_agent(&mut tx, recording, what, agent).await?);
    }
    tx.commit().await?;
    security_record::log(entries);
    Ok(unassigned)
}

/// Takes the agent off the tickets assigned to them that are not closed, but those of the
/// customers in `keep`: every one of them when `keep` is empty. Their history says it as
/// `lost`, whose maker the caller locked as it did `agent`. Returns how many.
async fn unassign(
    tx: &mut Transaction<'_, Postgres>,
    clock: &Clock,
    agent: Uuid,
    keep: &[Uuid],
    lost: NewAssignee,
) -> Result<u64> {
    // By number, as linking an asset into another by hand takes the ones it changes.
    let tickets: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM tickets
         WHERE assignee_id = $1 AND state <> 'closed' AND NOT customer_id = ANY($2)
         ORDER BY number
         FOR NO KEY UPDATE",
    )
    .bind(agent)
    .bind(keep)
    .fetch_all(&mut **tx)
    .await?;
    crate::ticket_history::record_assignee(tx, &tickets, lost, clock.now()).await?;
    Ok(
        sqlx::query("UPDATE tickets SET assignee_id = NULL, updated_at = now() WHERE id = ANY($1)")
            .bind(&tickets)
            .execute(&mut **tx)
            .await?
            .rows_affected(),
    )
}

/// Locks `acting_agent`, who makes a change to `agent` that the history of tickets records them for,
/// and `agent`, in the one order of agents, after the Administrator role as [`lock_for_change`] does,
/// which then finds them locked. The session of `acting_agent` has ended when they were deactivated
/// meanwhile, and they may no longer manage agents without access to all customers.
async fn lock_acting_on(
    tx: &mut Transaction<'_, Postgres>,
    acting_agent: Uuid,
    agent: Uuid,
) -> Result<()> {
    roles::lock_administrator_role(tx).await?;
    // Only the one who changes is held against what merely refers to them.
    for id in [acting_agent.min(agent), acting_agent.max(agent)] {
        if id == agent {
            sqlx::query("SELECT 1 FROM agents WHERE id = $1 FOR UPDATE")
                .bind(id)
                .execute(&mut **tx)
                .await?;
        } else {
            crate::tickets::lock_agents(tx, &[id]).await?;
        }
    }
    lock_signed_in(tx, acting_agent)
        .await?
        .require_all("manage agents")
}

/// Locks the agent making a change to the customer, before its tickets, and checks that they still
/// may: their session has ended when they were deactivated meanwhile, and `what` is not found when
/// the customer is no longer within their access.
pub(crate) async fn lock_acting(
    tx: &mut Transaction<'_, Postgres>,
    agent: Uuid,
    customer: Uuid,
    what: &'static str,
) -> Result<()> {
    lock_signed_in(tx, agent)
        .await?
        .require_customer(customer, what)
}

/// Locks the agent making a change that records them, before the tickets it changes, as
/// deactivating them and changing their customer access do, and gives their access as it is now:
/// their session has ended when they were deactivated meanwhile.
pub(crate) async fn lock_signed_in(
    tx: &mut Transaction<'_, Postgres>,
    agent: Uuid,
) -> Result<CustomerAccess> {
    crate::tickets::lock_agents(tx, &[agent]).await?;
    let (active, access) = stored_access(tx, agent).await?;
    if !active {
        return Err(Error::SessionEnded);
    }
    Ok(access)
}

/// Whether the agent, whom the caller locked, is active, and their customer access, a list in the
/// order of the customers' identifiers.
async fn stored_access(
    tx: &mut Transaction<'_, Postgres>,
    agent: Uuid,
) -> Result<(bool, CustomerAccess)> {
    let (active, all, list): (bool, bool, Vec<Uuid>) = sqlx::query_as(
        "SELECT deactivated_at IS NULL, all_customers,
                ARRAY(SELECT customer_id FROM agent_customers WHERE agent_id = agents.id
                      ORDER BY customer_id)
         FROM agents WHERE id = $1",
    )
    .bind(agent)
    .fetch_one(&mut **tx)
    .await?;
    Ok((active, CustomerAccess::from_stored(all, list)))
}

/// Sets another agent's password, the given one or a generated one (returned), and ends all of
/// that agent's sessions. The agent replaces it at their first sign-in with it. An agent changes their
/// own password with [`change_own_password`] instead; the command line sets anyone's. Whoever resets it
/// must still manage agents once the password has had its `turn`.
pub async fn reset_password(
    db: &PgPool,
    turn: Turn,
    recording: Recording<'_>,
    agent: Uuid,
    password: Option<&str>,
) -> Result<Option<String>> {
    let by = recording.by;
    by.grant().require(Permission::ManageAgents)?;
    if by.is(agent) {
        return rule(
            "you cannot reset your own password: change it from your account, giving the current \
             one, or another agent who manages agents can reset it",
        );
    }
    let (name, email): (String, String) =
        sqlx::query_as("SELECT name, email FROM agents WHERE id = $1")
            .bind(agent)
            .fetch_optional(db)
            .await?
            .ok_or(Error::NotFound("agent"))?;
    let owner = Owner {
        name: &name,
        email: &email,
    };
    let (generated, hash) = given_or_generated(db, turn, owner, password).await?;
    let mut tx = db.begin().await?;
    let allowed = still_managing_agents(&mut tx, by, Some(agent)).await?;
    lock_for_change(&mut tx, &allowed, agent, "reset the password of this agent").await?;
    let (had_one, _) = ways_to_sign_in(&mut tx, agent).await?;
    sqlx::query("UPDATE agents SET password_hash = $2, password_to_replace = true WHERE id = $1")
        .bind(agent)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM agent_sessions WHERE agent_id = $1")
        .bind(agent)
        .execute(&mut *tx)
        .await?;
    let entry = write_entry_of_agent(
        &mut tx,
        recording,
        What::AgentPasswordReset { had_one },
        agent,
    )
    .await?;
    tx.commit().await?;
    entry.log();
    Ok(generated)
}

/// An agent's two-step sign-in, taken away.
pub struct TwoStepReset {
    /// Whether they have a local password, which alone signs them in from then on.
    pub has_local_password: bool,
}

/// Takes another agent's two-step sign-in away, so that they sign in with the password alone until they set it up
/// again, and ends their sessions, their sign-ins under way and their known browsers; their password stays. It reads
/// nothing of the app, and so needs no installation's key. An agent changes or removes their own from their
/// account, with a code; the command line resets anyone's. `None`, and nothing changes, when they have none.
pub async fn reset_two_step_sign_in(
    db: &PgPool,
    recording: Recording<'_>,
    agent: Uuid,
) -> Result<Option<TwoStepReset>> {
    let by = recording.by;
    by.grant().require(Permission::ManageAgents)?;
    if by.is(agent) {
        return rule(
            "you cannot reset your own two-step sign-in: move it to another app or remove it from your \
             account, giving a code, or another agent who manages agents can reset it",
        );
    }
    let mut tx = db.begin().await?;
    let allowed = still_managing_agents(&mut tx, by, Some(agent)).await?;
    let what = "reset the two-step sign-in of this agent";
    lock_for_change(&mut tx, &allowed, agent, what).await?;
    if !two_step_sign_in::standing(&mut *tx, agent).await?.on() {
        return Ok(None);
    }
    let (has_local_password, _) = ways_to_sign_in(&mut tx, agent).await?;
    for of_agent in [
        "DELETE FROM agent_known_browsers WHERE agent_id = $1",
        "DELETE FROM agent_sign_ins_under_way WHERE agent_id = $1",
        "DELETE FROM agent_sign_in_tries WHERE agent_id = $1",
        // With what was being set up in them.
        "DELETE FROM agent_sessions WHERE agent_id = $1",
    ] {
        sqlx::query(of_agent).bind(agent).execute(&mut *tx).await?;
    }
    two_step_sign_in::turn_off(&mut tx, agent).await?;
    let entry = write_entry_of_agent(&mut tx, recording, What::AgentTwoStepReset, agent).await?;
    tx.commit().await?;
    entry.log();
    Ok(Some(TwoStepReset { has_local_password }))
}

/// The refusal of changing one's own password by an agent who has no local password.
pub fn no_local_password() -> Error {
    Error::Rule(
        "you have no local password: you sign in through the identity provider, and an \
         administrator can give you a password"
            .into(),
    )
}

/// What a change of one's own password comes to, before it is made.
struct OwnChange {
    /// The hash of the password there was, which the current one given was checked against.
    before: Option<String>,
    /// The hash to keep of the new password; none when the current one given is wrong.
    after: Result<Option<String>>,
}

/// The hash to keep of `new`, which an agent chooses for themselves: the rule must take it, and it differs
/// in at least one character from the one they were `given` by someone else, if it is one they replace.
/// Compared first, so that the one given costs no more than finding out.
pub(crate) async fn hash_of_chosen(
    db: &PgPool,
    turn: &Turn,
    owner: Owner<'_>,
    new: &str,
    given: Option<&str>,
) -> Result<String> {
    if given.is_some() && turn.matches(new, given).await? {
        return Err(PasswordRefused::SameAsGiven.into());
    }
    turn.hash(db, owner, new).await
}

/// Keeps `hash` as the password that `agent`, whom `tx` holds, chose for themselves, with the entry of `what`
/// in the security record: their sessions end, but the one that `keep_session` opens. Returns the entry, to log
/// once `tx` is committed.
pub(crate) async fn keep_chosen_password(
    tx: &mut Transaction<'_, Postgres>,
    recording: Recording<'_>,
    agent: Uuid,
    hash: &str,
    what: What<'_>,
    keep_session: Option<&str>,
) -> sqlx::Result<Written> {
    sqlx::query("UPDATE agents SET password_hash = $2, password_to_replace = false WHERE id = $1")
        .bind(agent)
        .bind(hash)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "DELETE FROM agent_sessions WHERE agent_id = $1 AND token_hash IS DISTINCT FROM $2",
    )
    .bind(agent)
    .bind(keep_session.map(auth::token_hash))
    .execute(&mut **tx)
    .await?;
    write_entry_of_agent(tx, recording, what, agent).await
}

/// Works out the change of `agent`'s own password from `current` to `new`, which the rule must take.
/// `turn` ends here, before the caller locks the agent.
async fn work_out_own_change(
    db: &PgPool,
    turn: Turn,
    agent: Uuid,
    current: &str,
    new: &str,
) -> Result<OwnChange> {
    let (name, email, before, given): (String, String, Option<String>, bool) = sqlx::query_as(
        "SELECT name, email, password_hash, password_to_replace FROM agents WHERE id = $1",
    )
    .bind(agent)
    .fetch_optional(db)
    .await?
    .ok_or(Error::NotFound("agent"))?;
    let after = match before.as_deref() {
        None => Err(no_local_password()),
        Some(kept) if turn.matches(current, Some(kept)).await? => {
            let owner = Owner {
                name: &name,
                email: &email,
            };
            let given = given.then_some(kept);
            hash_of_chosen(db, &turn, owner, new, given).await.map(Some)
        }
        Some(_) => Ok(None),
    };
    Ok(OwnChange { before, after })
}

/// An agent's own password, changed.
pub struct OwnPasswordChanged {
    /// The marks of the browser they changed it in from now on, when it is a known one of theirs.
    pub marks: Option<Marks>,
}

/// An agent changes their own password; every session but `keep_session`, the one they ask from,
/// ends, and so does every known browser of theirs but the one they ask from, which has `marks` and gets
/// others. `None`, and nothing changes, when `current` is not their password, also when another change
/// went first. An agent without a local password has none to change. Refused when `keep_session` has
/// ended, as it does when another agent resets the password or deactivates the agent: judged with the
/// agent locked, so that the change never undoes theirs.
pub async fn change_own_password(
    db: &PgPool,
    turn: Turn,
    recording: Recording<'_>,
    keep_session: &str,
    marks: &Marks,
    current: &str,
    new: &str,
) -> Result<Option<OwnPasswordChanged>> {
    let agent = recording.by.require_agent("change their own password")?;
    let change = work_out_own_change(db, turn, agent, current, new).await?;
    let mut tx = db.begin().await?;
    let hash_now: Option<String> =
        sqlx::query_scalar("SELECT password_hash FROM agents WHERE id = $1 FOR UPDATE")
            .bind(agent)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(Error::NotFound("agent"))?;
    require_session(&mut tx, agent, &auth::token_hash(keep_session)).await?;
    if hash_now.is_none() {
        return Err(no_local_password());
    }
    if hash_now != change.before {
        // Another change from this same session went first, and `current` is no longer the password.
        return Ok(None);
    }
    let Some(hash) = change.after? else {
        return Ok(None);
    };
    let this_browser = known_browsers::set_aside(&mut tx, marks).await?;
    let what = What::AgentPasswordChanged;
    let entry =
        keep_chosen_password(&mut tx, recording, agent, &hash, what, Some(keep_session)).await?;
    let marks = known_browsers::put_back(&mut tx, agent, marks, this_browser).await?;
    tx.commit().await?;
    entry.log();
    Ok(Some(OwnPasswordChanged { marks }))
}

/// Whether the shortcuts that are a single key are on for `agent`.
pub async fn single_key_shortcuts(db: &PgPool, agent: Uuid) -> Result<bool> {
    let on = sqlx::query_scalar("SELECT single_key_shortcuts FROM agents WHERE id = $1")
        .bind(agent)
        .fetch_one(db)
        .await?;
    Ok(on)
}

/// Switches the shortcuts that are a single key on or off for `agent`, who asks for it themselves:
/// nobody chooses for another.
pub async fn switch_own_single_key_shortcuts(db: &PgPool, agent: Uuid, on: bool) -> Result<()> {
    sqlx::query("UPDATE agents SET single_key_shortcuts = $2 WHERE id = $1")
        .bind(agent)
        .bind(on)
        .execute(db)
        .await?;
    Ok(())
}

/// Deactivates an agent, who leaves the help desk: their sessions end and the tickets assigned to
/// them that are not closed lose their assignee, which their history says. Returns how many tickets
/// did. An agent who makes the change needs access to all customers.
pub async fn deactivate(db: &PgPool, recording: Recording<'_>, agent: Uuid) -> Result<u64> {
    let by = recording.by;
    by.grant().require(Permission::ManageAgents)?;
    let mut tx = db.begin().await?;
    let acting_agent = by.agent_id();
    if let Some(acting_agent) = acting_agent {
        lock_acting_on(&mut tx, acting_agent, agent).await?;
    }
    lock_for_change(&mut tx, by.grant(), agent, "deactivate this agent").await?;
    let (active, _) = stored_access(&mut tx, agent).await?;
    sqlx::query("UPDATE agents SET deactivated_at = coalesce(deactivated_at, now()) WHERE id = $1")
        .bind(agent)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM agent_sessions WHERE agent_id = $1")
        .bind(agent)
        .execute(&mut *tx)
        .await?;
    let lost = NewAssignee::AgentDeactivated { by: acting_agent };
    let unassigned = unassign(&mut tx, recording.clock, agent, &[], lost).await?;
    an_administrator_remains(&mut tx).await?;
    let mut entries = Vec::new();
    if active {
        entries
            .push(write_entry_of_agent(&mut tx, recording, What::AgentDeactivated, agent).await?);
    }
    tx.commit().await?;
    security_record::log(entries);
    Ok(unassigned)
}

/// Writes the entry of `what`, done to `agent` in `tx`, to log once that is committed.
pub(crate) async fn write_entry_of_agent(
    tx: &mut Transaction<'_, Postgres>,
    recording: Recording<'_>,
    what: What<'_>,
    agent: Uuid,
) -> sqlx::Result<Written> {
    let concerned = Concerned::of_agent(&mut **tx, agent).await?;
    security_record::write(&mut **tx, recording, what, &concerned).await
}

/// Refuses a change of how an agent signs in made by that agent: another agent who manages
/// agents makes it, so that nobody takes away the way they are signed in with by mistake.
fn not_oneself(by: &Actor, agent: Uuid) -> Result<()> {
    if by.is(agent) {
        return rule(
            "you cannot change how you sign in yourself: another agent who manages agents can",
        );
    }
    Ok(())
}

/// How the agent, whom the caller locked, can sign in: whether they have a local password, and the
/// issuers of the identity providers whose identities are linked to them, in order.
pub(crate) async fn ways_to_sign_in(
    tx: &mut Transaction<'_, Postgres>,
    agent: Uuid,
) -> Result<(bool, Vec<String>)> {
    let has_local_password: bool =
        sqlx::query_scalar("SELECT password_hash IS NOT NULL FROM agents WHERE id = $1")
            .bind(agent)
            .fetch_one(&mut **tx)
            .await?;
    let issuers: Vec<String> = sqlx::query_scalar(
        "SELECT issuer FROM agent_identities WHERE agent_id = $1 ORDER BY issuer",
    )
    .bind(agent)
    .fetch_all(&mut **tx)
    .await?;
    Ok((has_local_password, issuers))
}

/// Unlinks the agent's identities, which ends the sessions they opened through the identity
/// provider. Refused unless the agent has a local password: linking again at their next sign-in
/// needs the provider to vouch for their e-mail and the authorized group to let them in, so
/// without a password they could be left with no way to sign in.
pub async fn unlink_identity(db: &PgPool, recording: Recording<'_>, agent: Uuid) -> Result<()> {
    let by = recording.by;
    by.grant().require(Permission::ManageAgents)?;
    not_oneself(by, agent)?;
    let mut tx = db.begin().await?;
    lock_for_change(
        &mut tx,
        by.grant(),
        agent,
        "unlink the identity of this agent",
    )
    .await?;
    let (has_local_password, issuers) = ways_to_sign_in(&mut tx, agent).await?;
    if issuers.is_empty() {
        return rule("this agent has no identity of an identity provider linked to them");
    }
    if !has_local_password {
        return rule(
            "this agent has no local password: unlinked, they might not be able to sign in at \
             all: reset their password first",
        );
    }
    // The database ends the sessions opened through the identity provider (migration 0030).
    sqlx::query("DELETE FROM agent_identities WHERE agent_id = $1")
        .bind(agent)
        .execute(&mut *tx)
        .await?;
    let what = What::AgentIdentityUnlinked { before: &issuers };
    let entry = write_entry_of_agent(&mut tx, recording, what, agent).await?;
    tx.commit().await?;
    entry.log();
    Ok(())
}

/// Removes the agent's local password, which ends the sessions they opened with it. `provider`
/// is the issuer of the identity provider configured now, if any. Refused unless an identity of
/// that provider is linked to the agent: without it they could not sign in at all.
pub async fn remove_local_password(
    db: &PgPool,
    recording: Recording<'_>,
    agent: Uuid,
    provider: Option<&str>,
) -> Result<()> {
    let by = recording.by;
    by.grant().require(Permission::ManageAgents)?;
    not_oneself(by, agent)?;
    let mut tx = db.begin().await?;
    lock_for_change(
        &mut tx,
        by.grant(),
        agent,
        "remove the local password of this agent",
    )
    .await?;
    let (has_local_password, issuers) = ways_to_sign_in(&mut tx, agent).await?;
    if !has_local_password {
        return rule("this agent has no local password");
    }
    if !provider.is_some_and(|provider| issuers.iter().any(|issuer| issuer == provider)) {
        return rule(
            "this agent has not signed in through the identity provider configured now: without \
             their local password they could not sign in at all",
        );
    }
    // The database ends the sessions opened with the password (migration 0030).
    sqlx::query(
        "UPDATE agents SET password_hash = NULL, password_to_replace = false WHERE id = $1",
    )
    .bind(agent)
    .execute(&mut *tx)
    .await?;
    let entry = write_entry_of_agent(&mut tx, recording, What::AgentPasswordRemoved, agent).await?;
    tx.commit().await?;
    entry.log();
    Ok(())
}

/// Lets a deactivated agent sign in and be assigned again.
pub async fn reactivate(db: &PgPool, recording: Recording<'_>, agent: Uuid) -> Result<()> {
    let by = recording.by;
    by.grant().require(Permission::ManageAgents)?;
    let mut tx = db.begin().await?;
    lock_for_change(&mut tx, by.grant(), agent, "reactivate this agent").await?;
    let (active, _) = stored_access(&mut tx, agent).await?;
    if active {
        return Ok(());
    }
    sqlx::query("UPDATE agents SET deactivated_at = NULL WHERE id = $1")
        .bind(agent)
        .execute(&mut *tx)
        .await?;
    let entry = write_entry_of_agent(&mut tx, recording, What::AgentReactivated, agent).await?;
    tx.commit().await?;
    entry.log();
    Ok(())
}

/// Counts the password given to the agent with the address `email`, if there is one, as chosen by them, for
/// the tests of what comes after.
#[cfg(test)]
pub async fn count_password_as_chosen(db: &PgPool, email: &str) {
    sqlx::query("UPDATE agents SET password_to_replace = false WHERE email = $1")
        .bind(email.trim().to_lowercase())
        .execute(db)
        .await
        .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::passwords::turn_for_tests;
    use crate::testing;

    fn grant(permissions: &[Permission]) -> Grant {
        Grant {
            administrator: false,
            permissions: permissions.to_vec(),
        }
    }

    /// The agent `id`, an Administrator, who makes a change.
    fn acting(id: Uuid) -> Actor {
        Actor::for_tests(id, Grant::command_line())
    }

    async fn role_named(db: &PgPool, name: &str) -> Uuid {
        roles::id_by_name(db, name).await.unwrap()
    }

    #[sqlx::test]
    async fn the_first_agent_is_an_administrator_and_later_ones_get_the_default(db: PgPool) {
        let cli = Recording::command_line();
        let first = add(
            &db,
            turn_for_tests().await,
            cli,
            "Ada@Helpdesk.test",
            "Ada",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(first.generated_password.as_ref().map(String::len), Some(64));
        let second = add(
            &db,
            turn_for_tests().await,
            cli,
            "bo@helpdesk.test",
            "Bo",
            None,
            Some("a blue kettle on the shelf"),
        )
        .await
        .unwrap();
        assert!(second.generated_password.is_none());
        let agents = list(&db).await.unwrap();
        let ada = agents.iter().find(|a| a.id == first.id).unwrap();
        assert_eq!(ada.email, "ada@helpdesk.test");
        assert!(ada.administrator);
        let bo = agents.iter().find(|a| a.id == second.id).unwrap();
        assert_eq!(bo.role_name, "Agent");
        assert!(matches!(
            add(
                &db,
                turn_for_tests().await,
                cli,
                "bo@helpdesk.test",
                "Bo",
                None,
                None
            )
            .await,
            Err(Error::Rule(_))
        ));
        assert!(matches!(
            add(
                &db,
                turn_for_tests().await,
                cli,
                "cy@helpdesk.test",
                "Cy",
                None,
                Some("short")
            )
            .await,
            Err(Error::Password(PasswordRefused::TooShort))
        ));
    }

    #[sqlx::test]
    async fn the_last_administrator_stays(db: PgPool) {
        let cli = Recording::command_line();
        let ada = add(
            &db,
            turn_for_tests().await,
            cli,
            "ada@helpdesk.test",
            "Ada",
            None,
            None,
        )
        .await
        .unwrap()
        .id;
        let agent = role_named(&db, "Agent").await;
        assert!(matches!(
            set_role(&db, cli, ada, agent).await,
            Err(Error::Rule(_))
        ));
        assert!(matches!(
            testing::deactivate(&db, ada).await,
            Err(Error::Rule(_))
        ));

        let admin = role_named(&db, "Administrator").await;
        let bo = add(
            &db,
            turn_for_tests().await,
            cli,
            "bo@helpdesk.test",
            "Bo",
            Some(admin),
            None,
        )
        .await
        .unwrap()
        .id;
        testing::deactivate(&db, bo).await.unwrap();
        // A deactivated Administrator does not count.
        assert!(matches!(
            set_role(&db, cli, ada, agent).await,
            Err(Error::Rule(_))
        ));
        reactivate(&db, cli, bo).await.unwrap();
        set_role(&db, cli, ada, agent).await.unwrap();
    }

    #[sqlx::test]
    async fn nobody_hands_out_more_than_they_hold(db: PgPool) {
        let cli = Recording::command_line();
        add(
            &db,
            turn_for_tests().await,
            cli,
            "ada@helpdesk.test",
            "Ada",
            None,
            None,
        )
        .await
        .unwrap();
        let admin = role_named(&db, "Administrator").await;
        let agent = role_named(&db, "Agent").await;
        let workers = roles::create(&db, cli, "Workers", &[Permission::WorkTickets])
            .await
            .unwrap();
        let managers = [Permission::ManageAgents, Permission::WorkTickets];
        let managers = roles::create(&db, cli, "Managers", &managers)
            .await
            .unwrap();
        let max = add(
            &db,
            turn_for_tests().await,
            cli,
            "max@helpdesk.test",
            "Max",
            Some(managers),
            None,
        )
        .await
        .unwrap()
        .id;
        let manager = grant(&[Permission::ManageAgents, Permission::WorkTickets]);
        let manager = Actor::for_tests(max, manager);
        let manager = testing::recording(&manager);

        // The default role also allows replying, which the manager does not hold.
        assert!(matches!(
            add(
                &db,
                turn_for_tests().await,
                manager,
                "bo@helpdesk.test",
                "Bo",
                None,
                None
            )
            .await,
            Err(Error::Forbidden(_))
        ));
        assert!(matches!(
            add(
                &db,
                turn_for_tests().await,
                manager,
                "bo@helpdesk.test",
                "Bo",
                Some(admin),
                None
            )
            .await,
            Err(Error::Forbidden(_))
        ));
        let bo = add(
            &db,
            turn_for_tests().await,
            manager,
            "bo@helpdesk.test",
            "Bo",
            Some(workers),
            None,
        )
        .await
        .unwrap()
        .id;
        assert!(matches!(
            set_role(&db, manager, bo, agent).await,
            Err(Error::Forbidden(_))
        ));
        let ada = id_by_email(&db, "ada@helpdesk.test").await.unwrap();
        assert!(matches!(
            reset_password(&db, turn_for_tests().await, manager, ada, None).await,
            Err(Error::Forbidden(_))
        ));
        assert!(matches!(
            deactivate(&db, manager, ada).await,
            Err(Error::Forbidden(_))
        ));
        reset_password(&db, turn_for_tests().await, manager, bo, None)
            .await
            .unwrap();
        assert!(matches!(
            deactivate(
                &db,
                testing::recording(&Actor::for_tests(max, grant(&[Permission::WorkTickets]))),
                bo
            )
            .await,
            Err(Error::Forbidden(_))
        ));
    }

    #[sqlx::test]
    async fn deactivating_ends_sessions_and_unassigns_open_tickets(db: PgPool) {
        let cli = Recording::command_line();
        add(
            &db,
            turn_for_tests().await,
            cli,
            "ada@helpdesk.test",
            "Ada",
            None,
            None,
        )
        .await
        .unwrap();
        let bo = add(
            &db,
            turn_for_tests().await,
            cli,
            "bo@helpdesk.test",
            "Bo",
            None,
            Some("a blue kettle on the shelf"),
        )
        .await
        .unwrap()
        .id;
        let token = auth::tests::sign_in(
            &db,
            "bo@helpdesk.test",
            "a blue kettle on the shelf",
            auth::tests::now(),
        )
        .await
        .unwrap()
        .unwrap();
        let customer = testing::customer(&db, "Brightfield").await;
        let open = testing::ticket(&db, customer, None, "<a@brightfield.test>").await;
        let closed = testing::ticket(&db, customer, None, "<b@brightfield.test>").await;
        for number in [open, closed] {
            testing::assign(&db, number, Some(bo)).await.unwrap();
        }
        testing::set_state(&db, closed, crate::tickets::TicketState::Closed)
            .await
            .unwrap();

        assert_eq!(testing::deactivate(&db, bo).await.unwrap(), 1);
        assert!(!auth::tests::works(&db, &token).await);
        assert!(
            auth::tests::sign_in(
                &db,
                "bo@helpdesk.test",
                "a blue kettle on the shelf",
                auth::tests::now()
            )
            .await
            .unwrap()
            .is_none()
        );
        assert!(matches!(
            testing::assign(&db, open, Some(bo)).await,
            Err(Error::Rule(_))
        ));
        let assignee = |number: i64| {
            sqlx::query_scalar::<_, Option<Uuid>>(
                "SELECT assignee_id FROM tickets WHERE number = $1",
            )
            .bind(number)
            .fetch_one(&db)
        };
        assert_eq!(assignee(open).await.unwrap(), None);
        assert_eq!(assignee(closed).await.unwrap(), Some(bo));

        reactivate(&db, cli, bo).await.unwrap();
        assert!(
            auth::tests::sign_in(
                &db,
                "bo@helpdesk.test",
                "a blue kettle on the shelf",
                auth::tests::now()
            )
            .await
            .unwrap()
            .is_some()
        );
    }

    #[sqlx::test]
    async fn changing_ones_own_password_needs_the_current_one(db: PgPool) {
        let ada = add(
            &db,
            turn_for_tests().await,
            Recording::command_line(),
            "ada@helpdesk.test",
            "Ada",
            None,
            Some("the first tram of the day"),
        )
        .await
        .unwrap()
        .id;
        let by_ada = acting(ada);
        let by_ada = testing::recording(&by_ada);
        let here = auth::tests::sign_in(
            &db,
            "ada@helpdesk.test",
            "the first tram of the day",
            auth::tests::now(),
        )
        .await
        .unwrap()
        .unwrap();
        let elsewhere = auth::tests::sign_in(
            &db,
            "ada@helpdesk.test",
            "the first tram of the day",
            auth::tests::now(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            change_own_password(
                &db,
                turn_for_tests().await,
                by_ada,
                &here,
                &Marks::default(),
                "wrong password",
                "the second tram of the day"
            )
            .await
            .unwrap()
            .is_none()
        );
        assert!(matches!(
            change_own_password(
                &db,
                turn_for_tests().await,
                by_ada,
                &here,
                &Marks::default(),
                "the first tram of the day",
                "short"
            )
            .await,
            Err(Error::Password(PasswordRefused::TooShort))
        ));
        assert!(
            change_own_password(
                &db,
                turn_for_tests().await,
                by_ada,
                &here,
                &Marks::default(),
                "the first tram of the day",
                "the second tram of the day"
            )
            .await
            .unwrap()
            .is_some()
        );
        assert!(auth::tests::works(&db, &here).await);
        assert!(!auth::tests::works(&db, &elsewhere).await);
        assert!(
            auth::tests::sign_in(
                &db,
                "ada@helpdesk.test",
                "the second tram of the day",
                auth::tests::now()
            )
            .await
            .unwrap()
            .is_some()
        );
    }

    /// An agent without a local password has none to change; whoever manages agents, or the
    /// command line, can give them one.
    #[sqlx::test]
    async fn an_agent_without_a_local_password_is_given_one_by_who_manages_agents(db: PgPool) {
        let cli = Recording::command_line();
        add(
            &db,
            turn_for_tests().await,
            cli,
            "ada@helpdesk.test",
            "Ada",
            None,
            None,
        )
        .await
        .unwrap();
        let vera = auth::tests::agent_without_local_password(&db, "vera.lind@example.com").await;
        let session = auth::tests::open_session(
            &db,
            vera,
            auth::OpenedWith::OpenIdConnect,
            auth::tests::now(),
        )
        .await
        .unwrap();
        assert!(matches!(
            change_own_password(
                &db,
                turn_for_tests().await,
                testing::recording(&acting(vera)),
                &session,
                &Marks::default(),
                "",
                "a new umbrella by the door"
            )
            .await,
            Err(Error::Rule(_))
        ));
        assert!(
            auth::tests::sign_in(
                &db,
                "vera.lind@example.com",
                "a new umbrella by the door",
                auth::tests::now()
            )
            .await
            .unwrap()
            .is_none()
        );
        assert!(list(&db).await.unwrap().iter().any(|a| a.id == vera));

        reset_password(
            &db,
            turn_for_tests().await,
            cli,
            vera,
            Some("the violin under the stairs"),
        )
        .await
        .unwrap();
        assert!(
            auth::tests::sign_in(
                &db,
                "vera.lind@example.com",
                "the violin under the stairs",
                auth::tests::now()
            )
            .await
            .unwrap()
            .is_some()
        );
    }

    fn identity_of(subject: &str, email: &str) -> crate::identities::Identity {
        crate::identities::Identity {
            issuer: ISSUER.to_owned(),
            subject: subject.to_owned(),
            email: Some(email.to_owned()),
            email_verified: true,
            name: None,
            authorized_group: crate::identities::AuthorizedGroup::NotConfigured,
            id_token: None,
        }
    }

    const ISSUER: &str = "https://login.example.com/realms/staff";

    /// Signs the agent with `email` in through the identity provider, linking them the first
    /// time; the session's token.
    async fn through_provider(db: &PgPool, subject: &str, email: &str) -> String {
        crate::identities::tests::sign_in(
            db,
            &Actor::core(),
            &identity_of(subject, email),
            auth::tests::now(),
        )
        .await
        .unwrap()
        .unwrap()
        .token
    }

    fn listed(agents: &[AgentAccount], id: Uuid) -> &AgentAccount {
        agents.iter().find(|a| a.id == id).unwrap()
    }

    #[sqlx::test]
    async fn the_list_shows_how_each_agent_signs_in_and_when_they_last_did(db: PgPool) {
        let cli = Recording::command_line();
        let ada = add(
            &db,
            turn_for_tests().await,
            cli,
            "ada@helpdesk.test",
            "Ada",
            None,
            Some("nine quiet boats at dawn"),
        )
        .await
        .unwrap()
        .id;
        let lena = add(
            &db,
            turn_for_tests().await,
            cli,
            "lena.marsh@example.com",
            "Lena",
            None,
            None,
        )
        .await
        .unwrap()
        .id;
        let vera = auth::tests::agent_without_local_password(&db, "vera.lind@example.com").await;

        let agents = list(&db).await.unwrap();
        let ada_listed = listed(&agents, ada);
        assert!(ada_listed.has_local_password && !ada_listed.has_linked_identity);
        assert_eq!(ada_listed.last_signed_in_at, None);
        let vera_listed = listed(&agents, vera);
        assert!(!vera_listed.has_local_password && !vera_listed.has_linked_identity);

        let token = auth::tests::sign_in(
            &db,
            "ada@helpdesk.test",
            "nine quiet boats at dawn",
            auth::tests::now(),
        )
        .await
        .unwrap()
        .unwrap();
        through_provider(&db, "sub-lena", "lena.marsh@example.com").await;
        // Signing out ends the session, not the record of the sign-in.
        let limits = auth::SessionLimits::for_tests();
        let recording = crate::security_record::Recording {
            by: &acting(ada),
            clock: limits.clock(),
        };
        auth::sign_out(&db, recording, &token, &limits)
            .await
            .unwrap();

        let agents = list(&db).await.unwrap();
        assert!(listed(&agents, ada).last_signed_in_at.is_some());
        let lena_listed = listed(&agents, lena);
        assert!(lena_listed.has_local_password && lena_listed.has_linked_identity);
        assert!(lena_listed.last_signed_in_at.is_some());
        assert_eq!(listed(&agents, vera).last_signed_in_at, None);
    }

    /// Every session opened counts as a sign-in, however it is opened: the database keeps the
    /// time, so that no way of opening one forgets it.
    #[sqlx::test]
    async fn the_database_records_every_sign_in(db: PgPool) {
        let vera = auth::tests::agent_without_local_password(&db, "vera.lind@example.com").await;
        sqlx::query(
            "INSERT INTO agent_sessions (token_hash, agent_id, opened_with, last_active_at)
             VALUES ('\\x01', $1, 'openid_connect', now())",
        )
        .bind(vera)
        .execute(&db)
        .await
        .unwrap();
        let (last, opened): (Option<OffsetDateTime>, OffsetDateTime) = sqlx::query_as(
            "SELECT a.last_signed_in_at, s.created_at
             FROM agents a JOIN agent_sessions s ON s.agent_id = a.id WHERE a.id = $1",
        )
        .bind(vera)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(last, Some(opened));
    }

    /// Ada, the first agent and an Administrator, who acts; and Lena, with a local password and
    /// an identity of the provider, signed in both ways: her two sessions' tokens.
    async fn lena_signed_in_both_ways(db: &PgPool) -> (Uuid, Uuid, String, String) {
        let cli = Recording::command_line();
        let ada = add(
            db,
            turn_for_tests().await,
            cli,
            "ada@helpdesk.test",
            "Ada",
            None,
            None,
        )
        .await
        .unwrap()
        .id;
        let lena = add(
            db,
            turn_for_tests().await,
            cli,
            "lena.marsh@example.com",
            "Lena",
            None,
            Some("three wet umbrellas inside"),
        )
        .await
        .unwrap()
        .id;
        let with_password = auth::tests::sign_in(
            db,
            "lena.marsh@example.com",
            "three wet umbrellas inside",
            auth::tests::now(),
        )
        .await
        .unwrap()
        .unwrap();
        let through_provider = through_provider(db, "sub-lena", "lena.marsh@example.com").await;
        (ada, lena, with_password, through_provider)
    }

    #[sqlx::test]
    async fn unlinking_an_identity_ends_the_sessions_opened_through_it(db: PgPool) {
        let (ada, lena, with_password, through) = lena_signed_in_both_ways(&db).await;
        unlink_identity(&db, testing::recording(&acting(ada)), lena)
            .await
            .unwrap();
        assert!(!auth::tests::works(&db, &through).await);
        assert!(auth::tests::works(&db, &with_password).await);
        assert!(!listed(&list(&db).await.unwrap(), lena).has_linked_identity);
        assert!(matches!(
            unlink_identity(&db, testing::recording(&acting(ada)), lena).await,
            Err(Error::Rule(_))
        ));
    }

    #[sqlx::test]
    async fn removing_a_local_password_ends_the_sessions_opened_with_it(db: PgPool) {
        let (ada, lena, with_password, through) = lena_signed_in_both_ways(&db).await;
        remove_local_password(&db, testing::recording(&acting(ada)), lena, Some(ISSUER))
            .await
            .unwrap();
        assert!(!auth::tests::works(&db, &with_password).await);
        assert!(auth::tests::works(&db, &through).await);
        assert!(!listed(&list(&db).await.unwrap(), lena).has_local_password);
        assert!(
            auth::tests::sign_in(
                &db,
                "lena.marsh@example.com",
                "three wet umbrellas inside",
                auth::tests::now()
            )
            .await
            .unwrap()
            .is_none()
        );
        assert!(matches!(
            remove_local_password(&db, testing::recording(&acting(ada)), lena, Some(ISSUER)).await,
            Err(Error::Rule(_))
        ));
    }

    /// Neither change may leave the agent without a sure way to sign in: a local password needs
    /// an identity linked at the identity provider configured now to be removed, and an identity
    /// needs a local password to be unlinked, since linking again depends on the provider.
    #[sqlx::test]
    async fn an_agent_keeps_a_way_to_sign_in(db: PgPool) {
        let cli = Recording::command_line();
        let (ada, lena, _, _) = lena_signed_in_both_ways(&db).await;
        let by_ada = acting(ada);
        let by_ada = testing::recording(&by_ada);
        let bo = add(
            &db,
            turn_for_tests().await,
            cli,
            "bo@helpdesk.test",
            "Bo",
            None,
            None,
        )
        .await
        .unwrap()
        .id;
        assert!(matches!(
            remove_local_password(&db, by_ada, bo, Some(ISSUER)).await,
            Err(Error::Rule(_))
        ));
        let elsewhere = Some("https://login.example.com/realms/other");
        for provider in [None, elsewhere] {
            assert!(matches!(
                remove_local_password(&db, by_ada, lena, provider).await,
                Err(Error::Rule(_))
            ));
        }
        remove_local_password(&db, by_ada, lena, Some(ISSUER))
            .await
            .unwrap();
        assert!(matches!(
            unlink_identity(&db, by_ada, lena).await,
            Err(Error::Rule(_))
        ));
        assert!(listed(&list(&db).await.unwrap(), lena).has_linked_identity);
        // With a password again, she can be unlinked; she links again by her verified address at
        // her next sign-in.
        reset_password(
            &db,
            turn_for_tests().await,
            cli,
            lena,
            Some("seven red bricks by the wall"),
        )
        .await
        .unwrap();
        unlink_identity(&db, by_ada, lena).await.unwrap();
        through_provider(&db, "sub-lena", "lena.marsh@example.com").await;
        assert!(listed(&list(&db).await.unwrap(), lena).has_linked_identity);
    }

    /// The rules for acting on an agent: managing agents, every permission of their role, only
    /// an Administrator on an Administrator; and nobody on themselves.
    #[sqlx::test]
    async fn sign_in_is_administered_under_the_rules_for_acting_on_an_agent(db: PgPool) {
        let cli = Recording::command_line();
        let (ada, lena, _, _) = lena_signed_in_both_ways(&db).await;
        let workers = roles::create(&db, cli, "Workers", &[Permission::WorkTickets])
            .await
            .unwrap();
        let piet = add(
            &db,
            turn_for_tests().await,
            cli,
            "piet@example.com",
            "Piet",
            Some(workers),
            Some("the old clock in the hall"),
        )
        .await
        .unwrap()
        .id;
        through_provider(&db, "sub-piet", "piet@example.com").await;
        let managers = [Permission::ManageAgents, Permission::WorkTickets];
        let managers = roles::create(&db, cli, "Managers", &managers)
            .await
            .unwrap();
        let manager_id = add(
            &db,
            turn_for_tests().await,
            cli,
            "max@helpdesk.test",
            "Max",
            Some(managers),
            None,
        )
        .await
        .unwrap()
        .id;

        let manager = grant(&[Permission::ManageAgents, Permission::WorkTickets]);
        let manager = Actor::for_tests(manager_id, manager);
        let manager = testing::recording(&manager);

        // Lena's role, the default, allows replying, which the manager does not hold.
        assert!(matches!(
            unlink_identity(&db, manager, lena).await,
            Err(Error::Forbidden(_))
        ));
        assert!(matches!(
            remove_local_password(&db, manager, lena, Some(ISSUER)).await,
            Err(Error::Forbidden(_))
        ));
        let worker = Actor::for_tests(manager_id, grant(&[Permission::WorkTickets]));
        let worker = testing::recording(&worker);
        assert!(matches!(
            unlink_identity(&db, worker, piet).await,
            Err(Error::Forbidden(_))
        ));
        assert!(matches!(
            remove_local_password(&db, worker, piet, Some(ISSUER)).await,
            Err(Error::Forbidden(_))
        ));
        // Only an Administrator acts on an Administrator.
        assert!(matches!(
            unlink_identity(&db, manager, ada).await,
            Err(Error::Forbidden(_))
        ));
        assert!(matches!(
            remove_local_password(&db, manager, ada, Some(ISSUER)).await,
            Err(Error::Forbidden(_))
        ));
        assert!(matches!(
            unlink_identity(&db, testing::recording(&acting(ada)), Uuid::new_v4()).await,
            Err(Error::NotFound(_))
        ));
        // Not on oneself: another agent who manages agents does it.
        assert!(matches!(
            unlink_identity(&db, testing::recording(&acting(lena)), lena).await,
            Err(Error::Rule(_))
        ));
        assert!(matches!(
            remove_local_password(&db, testing::recording(&acting(lena)), lena, Some(ISSUER)).await,
            Err(Error::Rule(_))
        ));

        remove_local_password(&db, manager, piet, Some(ISSUER))
            .await
            .unwrap();
        let new = Some("some fresh bread and salt");
        reset_password(&db, turn_for_tests().await, manager, piet, new)
            .await
            .unwrap();
        unlink_identity(&db, manager, piet).await.unwrap();
        assert!(matches!(
            unlink_identity(&db, testing::recording(&acting(ada)), lena).await,
            Ok(())
        ));
    }

    /// The database ends the sessions of a way to sign in that is taken away, however it is.
    #[sqlx::test]
    async fn the_database_ends_the_sessions_of_a_way_to_sign_in_taken_away(db: PgPool) {
        let (_, lena, with_password, through) = lena_signed_in_both_ways(&db).await;
        sqlx::query("DELETE FROM agent_identities WHERE agent_id = $1")
            .bind(lena)
            .execute(&db)
            .await
            .unwrap();
        assert!(!auth::tests::works(&db, &through).await);
        assert!(auth::tests::works(&db, &with_password).await);

        let through = through_provider(&db, "sub-lena", "lena.marsh@example.com").await;
        sqlx::query("UPDATE agents SET password_hash = NULL WHERE id = $1")
            .bind(lena)
            .execute(&db)
            .await
            .unwrap();
        assert!(!auth::tests::works(&db, &with_password).await);
        assert!(auth::tests::works(&db, &through).await);
    }

    #[sqlx::test]
    async fn a_linked_agents_name_and_email_are_not_edited(db: PgPool) {
        let cli = Recording::command_line();
        add(
            &db,
            turn_for_tests().await,
            cli,
            "ada@helpdesk.test",
            "Ada",
            None,
            None,
        )
        .await
        .unwrap();
        let bo = add(
            &db,
            turn_for_tests().await,
            cli,
            "bo@example.com",
            "Bo",
            None,
            None,
        )
        .await
        .unwrap()
        .id;
        let lena = add(
            &db,
            turn_for_tests().await,
            cli,
            "lena.marsh@example.com",
            "Lena",
            None,
            None,
        )
        .await
        .unwrap()
        .id;

        edit(&db, cli, bo, " Bo.Lund@Example.com ", " Bo Lund ")
            .await
            .unwrap();
        let bo_now = list(&db).await.unwrap().into_iter().find(|a| a.id == bo);
        let bo_now = bo_now.unwrap();
        assert_eq!(
            (bo_now.email.as_str(), bo_now.name.as_str()),
            ("bo.lund@example.com", "Bo Lund")
        );
        assert!(matches!(
            edit(&db, cli, bo, "ada@helpdesk.test", "Bo Lund").await,
            Err(Error::Rule(_))
        ));
        assert!(matches!(
            edit(
                &db,
                testing::recording(&Actor::for_tests(lena, grant(&[Permission::WorkTickets]))),
                bo,
                "bo@example.com",
                "Bo"
            )
            .await,
            Err(Error::Forbidden(_))
        ));

        let at_provider = crate::identities::Identity {
            issuer: "https://login.example.com/realms/staff".to_owned(),
            subject: "sub-lena".to_owned(),
            email: Some("lena.marsh@example.com".to_owned()),
            email_verified: true,
            name: Some("Lena Marsh".to_owned()),
            authorized_group: crate::identities::AuthorizedGroup::NotConfigured,
            id_token: None,
        };
        crate::identities::tests::sign_in(
            &db,
            &Actor::core(),
            &at_provider,
            crate::auth::tests::now(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(
            edit(&db, cli, lena, "lena.marsh@example.com", "Lena M.").await,
            Err(Error::Rule(_))
        ));
    }
}
