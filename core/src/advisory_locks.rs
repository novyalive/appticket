//! The classes of the core's advisory locks, the first of the two keys `pg_advisory_xact_lock` takes:
//! one for each thing that takes its turn, listed here together so that none is given twice and
//! no two of them wait for each other. (An add-on's ticket references take their turn under a single
//! 64-bit key instead, which PostgreSQL keeps apart from these.)
//!
//! # The order of locks
//!
//! Two changes made at the same moment never each wait for the other as long as both take what they
//! lock, advisory locks and rows, in one order. A change skips the steps it does not need, and never
//! goes back to an earlier one:
//!
//! 1. The turns taken before anything else: the sign-in counts ([`SIGN_INS_OF_ACCOUNT`] before
//!    [`SIGN_INS_FROM_ADDRESS`], and so [`LINK_REQUESTS_OF_ACCOUNT`] before
//!    [`LINK_REQUESTS_FROM_ADDRESS`] and [`PASSWORD_LINK_REQUESTS_OF_ACCOUNT`] before
//!    [`PASSWORD_LINK_REQUESTS_FROM_ADDRESS`]), then the failures they count, and
//!    [`PROVIDER_SIGN_INS_FROM_ADDRESS`], each in a transaction that takes nothing else but the
//!    entry it may write in the activity record; the tries at the steps of an agent's sign-ins under way, in
//!    a statement that takes nothing else; an add-on's ticket reference as it opens a ticket;
//!    [`NEW_TICKETS_FROM_ADDRESS`], for an e-mail as it is read;
//!    [`ADDON_NAMES`], then the add-ons and their undelivered events; an add-on's list of names or of
//!    conflicts, taken with nothing else.
//! 2. The settings of the installation (`installation_settings`): whoever changes them, and a core that
//!    starts, takes after them only the sign-ins under way, sessions, portal links and links to choose a
//!    new password that end then, so that a session being opened reads them when it is written, after whose
//!    it is, and a sign-in under way being used before it is taken, after whose it is too. The retention
//!    time of the security record is changed as a session is opened: the agent who changes it is taken
//!    first, and nothing after the settings.
//! 3. The message of the inbox an agent sorts, or several, by id.
//! 4. Customers, the one the message is attributed to included: one, or several after
//!    [`SEVERAL_CUSTOMERS`], by id, or in its files' order for an import, which takes that turn before
//!    anything else and sorts no message; then their external references and mail domains, a domain
//!    read for a new address after that address.
//! 5. Requesters with their addresses, after [`PORTAL_LINKS_TO_ONE`] when a portal link is sent to
//!    them; then their portal links, after [`PORTAL_LINKS_TO_DOMAIN`], and portal sessions; then key
//!    requesters.
//! 6. An asset link proposal being decided; sites and assets. A change to several of them holds their
//!    customer `FOR UPDATE`, under which their order among themselves is free; one to an asset alone,
//!    such as retiring it by hand, takes only that asset after sharing its customer `FOR KEY SHARE`, and one
//!    that only refers to an asset takes it here, before any ticket.
//! 7. The Administrator role, for a change that takes an agent and roles, or several roles
//!    (`roles::lock_administrator_role`); then agents, by id, after [`FIRST_SIGN_INS`] when one signs in through
//!    an identity provider for the first time; then their roles, sign-ins under way, sessions and
//!    identities. An agent whom a change records, as the author of what they write or in the ticket's
//!    history, is taken here too (`agents::lock_signed_in`), and so are the assignees a change takes off
//!    tickets, whom the history names. One given to a ticket while its move waited for it is taken after
//!    the ticket, but not waited for: the move is refused instead (`tickets::hold_assignees`).
//!    An agent's known browsers have no place among the rows of theirs: they go before the sign-ins under
//!    way when the password changes, two-step sign-in is reset or the agent is deactivated, and are written
//!    after the sessions.
//!    Whoever changes them holds the agent, but for the statement that deletes those whose time has
//!    passed, which waits for nobody and takes nothing else. So it is for the agent's two-step sign-in: how
//!    they sign in beside the password, their recovery codes and what is being set up or made, which goes with
//!    the session it is of. And so for the link to choose a new password sent to them, which whoever sends or uses it
//!    takes after the settings, with the e-mail that carries it, and so are those of the portal: the outbox takes
//!    such an e-mail alone, and holds nothing while a mail server takes it. Whoever uses it holds the tries at the
//!    steps of the agent's sign-ins under way too. An e-mail being taken in ends the link that is in it last of
//!    all, before the mailbox's cursor: as it holds what comes after, it waits less than the database takes to look
//!    for a circle (0.5 seconds), and then leaves the link there.
//! 8. Tickets, by number (their numbers follow the order they were opened in), a parent and its
//!    children included.
//! 9. What is written on tickets or after them: their history, deadlines, services, topics (of two
//!    changes of the list of topics that cross, one is refused, to be tried again), an add-on's
//!    references to assets, proposals closed with the change, the author's draft; the list of SLAs
//!    ([`SLAS`]), then the SLAs and their versions, or one SLA alone, shared, as it is chosen for a
//!    customer taken before; [`FIGURES_PER_AGENT`], with nothing else after the agent who turns
//!    them on or off; the mailbox's cursor, after the message read; last of all the installation's key
//!    (`installation_key`), shared by who encrypts a secret. A core that starts and who replaces the key take
//!    it `FOR UPDATE`, with nothing else but the entry.
//!
//! Whoever writes the history of a ticket, opens one or writes on it shares [`TICKET_WORK_RECORDING`] just
//! after, to read whether that is recorded. An Administrator who turns the recording on or off is taken
//! first, then that turn, alone, then the settings, and nothing after. As work under way may still wait for
//! other work, which would then wait behind the Administrator, that turn is waited for less than it takes the
//! database to look for a circle (0.8 seconds), and given up. So are the settings, which another change of
//! them may hold: new work waits behind the Administrator for about 1.6 seconds at most, the two together.
//!
//! A passage being removed takes the messages of the inbox that answer the conversation, the agent, the
//! tickets of the conversation `FOR UPDATE`, so that nothing is written on them meanwhile, then their
//! messages (one being sent is waited for: the outbox holds nothing else), notes, drafts and proposals, and
//! last the events that say what the messages said.
//!
//! Requesters and tickets being anonymised take the messages of the inbox from them, or that answer theirs,
//! the requesters' customers, their addresses and the requesters, whose links, failures and sessions they
//! remove, the agent who asks for it, and their tickets and those of others with messages from or to their
//! addresses `FOR UPDATE`; then the messages that go or wait to be sent to them, by id, and what else is
//! written on the tickets, as a passage being removed does, the announcements' recipients among it, and last
//! the events and their deliveries. The failures are counted by nobody who takes anything of this.
//!
//! Those whose retention time has passed, discarded messages too, are anonymised by one core at a time, which takes
//! [`ANONYMISING_BY_TIME`], without waiting for it, then the row that says whether and after how long
//! (`personal_data_retention`), and then goes on as above, with no agent, before its count in that row. It waits
//! for what somebody else holds, such as a message being sent, for a few seconds and then lets go of everything.
//! The originals of e-mails are removed in the same turn, in transactions of their own, which take nothing after that
//! row but messages that nobody holds. Whoever changes that row, in the guided step after an upgrade too, is taken
//! first, and nothing after it but the entry; whoever tells of how many were anonymised takes it with nothing else
//! but the entry.
//!
//! A customer whose anonymising begins is taken after its messages of the inbox, and then its external references and
//! domains, its requesters with their addresses, those of its assets that have a holder and the agent who asks for
//! it, before the add-ons' lists of names and of conflicts that have a name of it, the proposals about it and the
//! messages that stay and say whom they were of: from or to its requesters, or on no ticket from its domains. These
//! are not locked in an order of theirs, so that they can cross with who changes several of them: PostgreSQL then
//! stops one of the two, which changes nothing and is told to try again. What is left is anonymised in turn with
//! those past their retention time: its tickets and requesters as above, with that turn waited for and without the
//! row of the time, and last the customer alone, with its sites and assets. Whatever adds something to a customer, or
//! changes something of it, holds it at least `FOR KEY SHARE` while it looks whether it is being anonymised.
//!
//! A ticket being opened takes no lock on the SLAs, and nor does one that moves to another customer or
//! changes priority: it reads its customer's, or its own, in the statement that writes the ticket
//! (`tickets::insert_opened`), and refers to a version, which nothing locks more than that.
//!
//! An entry of the activity record refers to nothing and waits for nobody: it is written wherever what
//! it tells of is. Those whose retention time has passed are removed by one core at a time, which
//! takes [`SECURITY_RECORD_REMOVAL`], without waiting for it, then a shared lock on the settings, which
//! say that time, and last the count of those removed (`entries_removed`). The syslog server they go to is set up, changed and removed by one
//! agent at a time: the agent is taken first, then [`SYSLOG_SERVER`], then its row, then the entries that
//! wait to be sent and are not to be any more, which it deletes: all of them by a removal, those of a
//! category that is left out by a change. Writing an entry reads that row without a lock
//! and adds the entry to those. The core that sends them deletes them too, with that row taken first and
//! nothing else, so that it and an agent wait for one another at the row alone. It takes its turn in the
//! same row, in a statement of its own, and holds nothing while it sends. Nor does a change of the server
//! while the server until then is told of it: it takes the row for itself in the same way, and any other
//! change that finds it so is refused.
//!
//! The events for add-ons that have ended are removed by one core at a time as well, which takes
//! [`ADDON_EVENTS_REMOVAL`], without waiting for it, then the add-ons whose count grows, by id, then of
//! their deliveries and of the events those that nobody holds. A delivery holds itself while it is sent,
//! and once made takes its event, alone: whoever holds an event waits for nothing more.
//! Whether the add-on answered is kept in its row after that, in a statement of its own.
//!
//! What the activity record tells of how the product runs is kept in rows of its own, taken last: whoever
//! holds them takes nothing more, but for the entry. What fails (`faults`) is changed by one at a time, which
//! holds the whole table, after the add-on when it is of one: held shared, or by the change that switches it
//! off, which has written its own entry by then. A core takes the version there was (`installed_version`)
//! first, when the database was out of reach, as an upgrade takes it alone; then its run (`core_runs`), and
//! those of the cores lost without waiting for one that another holds. What an add-on changes of its assets is
//! counted in its row of `addon_runs` once the change is made; whoever tells of a run that is over passes by a
//! row that another holds. How many entries were removed (`entries_removed`) is taken with the turn to remove
//! them, as they are, and without it by whoever tells of them, alone. The fault of the syslog server is in
//! the server's row.
//!
//! Writing a row that refers to another one locks that one too (`FOR KEY SHARE`), which waits only for
//! whoever holds it `FOR UPDATE`: what is written after the tickets refers to rows taken before
//! them. An update does so only for the references it changes, but the second update of a row in one
//! transaction does so for all of them: a ticket's customer, requester, assignee, parent and topic.
//! So **a ticket is written once** by a change that has not taken those: `worked_on_by_agent` is set
//! by the statement that changes the ticket, before the note or message that would set it.
//!
//! What is known to depart from this order still, where the database ends a circle by failing one of
//! the changes in it:
//!
//! - moving a ticket on its own takes its parent after the ticket, as it writes the ticket more
//!   than once;
//! - a ticket being closed takes the sites it keeps after it;
//! - an e-mail that opens a ticket, or is held back in place of it, takes the requester, then their customer;
//! - an address passing from a requester who departed from another customer is taken after the customer
//!   it passes to;
//! - discarding a proposal takes the proposal, then the agent;
//! - an import goes back to customers row by row, after the requesters, sites and assets of the rows
//!   before; when it is the one that fails, it is refused, to be run again.

use sqlx::PgConnection;

/// Password sign-ins as one account, in one of its counts: a known browser's, or that of all others.
pub const SIGN_INS_OF_ACCOUNT: i32 = 1;
/// Password sign-ins from one network address.
pub const SIGN_INS_FROM_ADDRESS: i32 = 2;
/// Sign-ins through an identity provider setting out from one network address.
pub const PROVIDER_SIGN_INS_FROM_ADDRESS: i32 = 3;
/// First sign-ins through an identity provider.
pub const FIRST_SIGN_INS: i32 = 4;
/// Portal sign-in links to one e-mail address or requester.
pub const PORTAL_LINKS_TO_ONE: i32 = 5;
/// Requests for portal sign-in links for one account.
pub const LINK_REQUESTS_OF_ACCOUNT: i32 = 6;
/// Requests for portal sign-in links from one network address.
pub const LINK_REQUESTS_FROM_ADDRESS: i32 = 7;
/// Portal sign-in links to new addresses of one domain.
pub const PORTAL_LINKS_TO_DOMAIN: i32 = 8;
/// The names of add-ons: display names given and registrations.
pub const ADDON_NAMES: i32 = 9;
/// An import, alone, and the changes that lock several customers, together: these do not wait for one
/// another, only for the import, and it for them.
pub const SEVERAL_CUSTOMERS: i32 = 10;
/// The SLAs: every change of one, making, renaming, editing, making the default and retiring, so
/// that each reads the SLAs as the change before it left them. That is what keeps exactly one
/// default while any SLA exists, makes a name another SLA has just taken a refusal rather than an
/// error of the database, and gives the versions of an SLA their numbers one after the other.
pub const SLAS: i32 = 11;
/// Turning figures per agent on and off, so that each finds them as the one before it left them and
/// the record has no two in a row that did the same.
pub const FIGURES_PER_AGENT: i32 = 12;
/// Removing the entries of the activity record whose retention time has passed: a core that finds
/// another at it leaves it to that one ([`try_the_turn`]).
pub const SECURITY_RECORD_REMOVAL: i32 = 13;
/// Setting up, changing and removing the syslog server, so that each finds it as the one before left it.
pub const SYSLOG_SERVER: i32 = 14;
/// Removing the events for add-ons that are delivered or have ended undelivered: as for the security
/// record, a core that finds another at it leaves it to that one ([`try_the_turn`]).
pub const ADDON_EVENTS_REMOVAL: i32 = 15;
/// Whether the work on tickets is recorded: whoever writes the history of a ticket shares the turn
/// ([`share_the_turn`]), and whoever turns the recording on or off takes it alone, so that no work under
/// way is recorded in part.
pub const TICKET_WORK_RECORDING: i32 = 16;
/// Anonymising the closed tickets and the departed requesters whose retention time has passed: as for the
/// security record, a core that finds another at it leaves it to that one ([`try_the_turn`]). Each step that
/// anonymises a customer under way waits for it.
pub const ANONYMISING_BY_TIME: i32 = 17;
/// The new tickets that one sender's address opens by e-mail: its messages are read one at a time, whatever
/// mailbox and core each comes through, so that each finds the tickets of those before it.
pub const NEW_TICKETS_FROM_ADDRESS: i32 = 18;
/// Requests for links to choose a new password for one account.
pub const PASSWORD_LINK_REQUESTS_OF_ACCOUNT: i32 = 19;
/// Requests for links to choose a new password from one network address.
pub const PASSWORD_LINK_REQUESTS_FROM_ADDRESS: i32 = 20;

/// Takes the turn of the class `class`, which has one for everything, until the transaction of `tx`
/// ends.
pub(crate) async fn take_the_turn(tx: &mut PgConnection, class: i32) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1, 0)")
        .bind(class)
        .execute(tx)
        .await?;
    Ok(())
}

/// Shares the turn of the class `class` until the transaction of `tx` ends: with all others that share it,
/// and with nobody who takes it ([`take_the_turn`]).
pub(crate) async fn share_the_turn(tx: &mut PgConnection, class: i32) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock_shared($1, 0)")
        .bind(class)
        .execute(tx)
        .await?;
    Ok(())
}

/// Takes the turn of the class `class` as [`take_the_turn`] does, unless another transaction has it:
/// whether it was taken.
pub(crate) async fn try_the_turn(tx: &mut PgConnection, class: i32) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1, 0)")
        .bind(class)
        .fetch_one(tx)
        .await
}

/// Takes the turn of `key` among those of the class `class` until the transaction of `tx` ends.
pub(crate) async fn take_turn(tx: &mut PgConnection, class: i32, key: &str) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
        .bind(class)
        .bind(key)
        .execute(tx)
        .await?;
    Ok(())
}
