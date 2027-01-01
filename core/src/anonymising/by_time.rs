//! The run that anonymises closed tickets, departed requesters and discarded messages once their retention time has
//! passed, as the switches and the times say ([`super::retention`]; docs/domain-rules.md, "Anonymising"; ADR 0022). It
//! goes as the one that removes the entries of the activity record (`security_record::retention`): in batches, each on
//! its own, one core at a time. It also removes the originals of e-mails still stored, once the guided step after an
//! upgrade is confirmed ([`super::upgrade_step`]); until then it does nothing at all.
//!
//! It cannot be undone and nobody looks on, so each batch looks at its conditions again once it holds what it
//! anonymises and the row that says the switch and the time: what changed first is not anonymised, and what
//! changes after finds it done.
//!
//! What the database refuses to anonymise holds up nothing else: a batch it refuses is tried again in smaller parts,
//! down to the one that is left aside.
//!
//! The tickets and the requesters of a customer being anonymised ([`super::customers`]) go by the same batches,
//! whatever the switch and the time say, and whether or not that step is confirmed: somebody confirmed this one.

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::retention::{
    discarded_wait, due_message, due_requester, due_ticket, passed, upgrade_step_due, waits,
};
use crate::actor::Actor;
use crate::advisory_locks::{ANONYMISING_BY_TIME, take_the_turn, try_the_turn};
use crate::clock::Clock;
use crate::error::{Error, Result, crossed_another_change};
use crate::security_record::retention::is_told_again;
use crate::security_record::{self, Concerned, Recording, What};

/// How many tickets are anonymised at once, in a transaction of their own. Every message is read once for each
/// batch, so that few tickets take nearly as long as many: a second or two with half a million messages. Only
/// who writes on one of these tickets waits for it, and who changes the switch or the time.
pub(crate) const TICKETS_AT_ONCE: i64 = 500;

/// How many discarded messages: for each batch every message is read as for tickets, so as many as these.
const DISCARDED_AT_ONCE: i64 = 500;

/// How many originals of e-mails are removed at once, when they are small: a batch ends with the one that brings it to
/// [`ORIGINALS_BYTES_AT_ONCE`]. Nobody waits for it but who sorts one of these messages, or writes on it.
pub(crate) const ORIGINALS_AT_ONCE: i64 = 500;

/// How much room the originals removed at once take, in bytes.
const ORIGINALS_BYTES_AT_ONCE: i64 = 64 * 1024 * 1024;

/// How many requesters: fewer, as what comes for their customers waits for the batch. Of those who wrote on the
/// tickets of others it takes about a second with half a million messages, nearly all of it to read these once,
/// however few the requesters are.
const REQUESTERS_AT_ONCE: i64 = 50;

/// How many tickets are left aside in a round before it goes on with the requesters, how many requesters before it
/// goes on with the messages, and so on, should the database refuse them all: the next goes on with others.
const LEFT_ASIDE_AT_ONCE: usize = 20;

/// How long after a round that left so many aside and anonymised none of their kind the next one begins.
const PAUSE: time::Duration = time::Duration::HOUR;

/// How long a batch waits for what somebody else holds, such as an e-mail being sent, before it lets go of all it holds
/// itself: whoever waits for that waits no longer than this for somebody else's sake.
const WAIT_FOR_OTHERS: &str = "SET LOCAL lock_timeout = '3s'";

/// After how many rounds in a row that anonymised nothing, as something stayed held, the log says so, once: about five
/// minutes, longer than an e-mail usually takes to be sent or given up.
const HELD_ROUNDS: u32 = 5;

/// How often in a row a batch is begun again because something of it has just changed.
const BEGUN_AGAIN: usize = 5;

/// What a core remembers of its rounds from one to the next, so that it tries and says each thing once in a while
/// and not at every round.
#[derive(Debug, Default)]
pub struct Rounds {
    /// The tickets, the requesters and the messages that the database refused to anonymise, and when: tried again after
    /// as long as an entry of the runs is ([`is_told_again`]).
    left_aside: HashMap<Uuid, OffsetDateTime>,
    /// Since when it pauses, the database having refused everything.
    paused_at: Option<OffsetDateTime>,
    /// How many in a row ended with [`Batch::Held`] and nothing anonymised.
    held: u32,
    /// What the log has said that it waits for.
    told_it_waits: Option<Waits>,
}

/// What somebody has to do before anything goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Waits {
    /// To go through the guided step after an upgrade.
    Step,
    /// To confirm it, as it is on by default alone and there is something older than that.
    Confirmation,
}

impl Waits {
    fn in_the_log(self) -> &'static str {
        match self {
            Waits::Step => {
                "nothing is anonymised by itself, and the originals of e-mails still stored stay, until somebody who \
                 manages personal data chooses in Administration, in the guided step after the upgrade"
            }
            Waits::Confirmation => {
                "tickets and requesters, or discarded messages, past their retention time are not anonymised: some are \
                 older than this installation, so somebody who manages personal data has to confirm it first, in \
                 Administration"
            }
        }
    }
}

/// Anonymises what is past its retention time, again and again, `every` so often.
pub async fn anonymise_past_every(db: PgPool, clock: Clock, every: Duration) {
    let mut rounds = Rounds::default();
    loop {
        anonymise_past(&db, &clock, &mut rounds).await;
        tokio::time::sleep(every).await;
    }
}

/// How many were anonymised, and how many originals of e-mails were removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AnonymisedByTime {
    pub tickets: i64,
    pub requesters: i64,
    /// Discarded messages; left out of an entry of the record when there were none, as the originals are.
    #[serde(skip_serializing_if = "is_none")]
    pub discarded_messages: i64,
    #[serde(skip_serializing_if = "is_none")]
    pub originals: i64,
}

fn is_none(count: &i64) -> bool {
    *count == 0
}

impl AnonymisedByTime {
    fn of(stage: Stage, count: i64) -> AnonymisedByTime {
        let mut done = AnonymisedByTime::default();
        *match stage {
            Stage::Originals => &mut done.originals,
            Stage::Tickets => &mut done.tickets,
            Stage::Requesters => &mut done.requesters,
            Stage::Messages => &mut done.discarded_messages,
        } = count;
        done
    }

    fn add(&mut self, more: AnonymisedByTime) {
        self.tickets += more.tickets;
        self.requesters += more.requesters;
        self.discarded_messages += more.discarded_messages;
        self.originals += more.originals;
    }

    fn all(self) -> i64 {
        self.tickets + self.requesters + self.discarded_messages + self.originals
    }
}

/// Whose tickets and requesters a run anonymises.
#[derive(Debug, Clone, Copy)]
pub(super) enum Whose {
    /// Those whose retention time has passed, while it is switched on, with the discarded messages.
    PastTheirTime,
    /// All of a customer that is being anonymised.
    Customer(Uuid),
}

impl Whose {
    fn customer(self) -> Option<Uuid> {
        match self {
            Whose::PastTheirTime => None,
            Whose::Customer(id) => Some(id),
        }
    }

    /// What there is to do, in this order: the originals first, as those of the tickets would go with these and be
    /// counted by nobody, and the requesters after their tickets. The messages on no ticket of a customer went as its
    /// anonymising began, and the originals of its messages go with them.
    const fn stages(self) -> &'static [Stage] {
        match self {
            Whose::PastTheirTime => &[
                Stage::Originals,
                Stage::Tickets,
                Stage::Requesters,
                Stage::Messages,
            ],
            Whose::Customer(_) => &[Stage::Tickets, Stage::Requesters],
        }
    }
}

/// As the log has it.
impl fmt::Display for Whose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Whose::PastTheirTime => {
                "tickets, requesters and discarded messages past their retention time"
            }
            Whose::Customer(_) => "tickets and requesters of a customer being anonymised",
        })
    }
}

/// What a batch is of ([`Whose::stages`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Originals,
    Tickets,
    Requesters,
    Messages,
}

fn count(ids: &[Uuid]) -> i64 {
    i64::try_from(ids.len()).unwrap_or(i64::MAX)
}

/// What came of a batch.
enum Batch {
    Anonymised(AnonymisedByTime),
    /// Nothing is left to anonymise, or it is switched off.
    NothingLeft,
    /// Another core is at it.
    AnothersTurn,
    /// Nothing goes until somebody does this.
    Waits(Waits),
    /// Something of it has just changed: nothing was anonymised, and it is to be found anew.
    Changed,
    /// Something of it stayed held by somebody else ([`WAIT_FOR_OTHERS`]): nothing was anonymised, and the next round
    /// finds it anew.
    Held,
    /// The database refused to anonymise something of these: nothing was anonymised.
    Refused(Vec<Uuid>, Refusal),
}

/// Why the database refused what it was given, without its words, which may have some of a text in them.
#[derive(Debug)]
pub(super) struct Refusal {
    code: String,
    constraint: Option<String>,
}

impl Refusal {
    /// None for what is no fault of the rows, such as a connection that is lost or a disk that is full: the others
    /// would go the same way. What is of the rows are the classes of a wrong cardinality or value, of a constraint,
    /// of a limit, of an exception of a function, and of data that cannot be read.
    pub(super) fn of(error: &Error) -> Option<Refusal> {
        let error = of_the_database(error)?;
        let code = error.code()?;
        ["21", "22", "23", "44", "54", "P0", "XX"]
            .iter()
            .any(|class| code.starts_with(class))
            .then(|| Refusal {
                code: code.into_owned(),
                constraint: error.constraint().map(str::to_owned),
            })
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "code {}", self.code)?;
        match &self.constraint {
            Some(constraint) => write!(f, ", constraint {constraint}"),
            None => Ok(()),
        }
    }
}

/// `error` without the words of the database, as a [`Refusal`].
pub fn told(error: &Error) -> String {
    let Some(database) = of_the_database(error) else {
        return error.to_string();
    };
    let refusal = Refusal {
        code: database.code().unwrap_or_default().into_owned(),
        constraint: database.constraint().map(str::to_owned),
    };
    format!("the database answered with an error ({refusal})")
}

fn of_the_database(error: &Error) -> Option<&dyn sqlx::error::DatabaseError> {
    match error {
        Error::Internal(error) => error.downcast_ref::<sqlx::Error>()?.as_database_error(),
        _ => None,
    }
}

/// Anonymises the closed tickets, the departed requesters and the discarded messages whose retention time has passed,
/// while it is switched on, and removes the originals still stored once that is confirmed ([`anonymise_all`]), and
/// writes the entry of how many they were. One core does this at a time: one that comes upon another's batch leaves the
/// rest to it, and the entry too.
pub async fn anonymise_past(db: &PgPool, clock: &Clock, rounds: &mut Rounds) {
    if !anonymise_all(db, clock, rounds, Whose::PastTheirTime).await {
        return;
    }
    if let Err(error) = tell_of_the_anonymised(db, clock).await {
        tracing::warn!(%error, "recording how many were anonymised failed: trying again later");
    }
}

/// Does all there is to do of `whose`, a batch at a time: what was done stays so when a later batch fails or the core
/// stops, and the next call goes on from there. A failure is only logged. Whether it had its turn.
///
/// Of a batch that the database refuses the first half is tried, and so on, which finds the first that it refuses:
/// that one is left aside, and the others go on. When it refuses them all, the tickets do not keep the requesters
/// from their turn, nor these the messages, and the next round is not a minute later but after a [`PAUSE`].
pub(super) async fn anonymise_all(
    db: &PgPool,
    clock: &Clock,
    rounds: &mut Rounds,
    whose: Whose,
) -> bool {
    let now = clock.now();
    let customer = whose.customer().map(tracing::field::display);
    // Not when the clock was put back since.
    if rounds
        .paused_at
        .is_some_and(|since| (since..since + PAUSE).contains(&now))
    {
        return false;
    }
    rounds.paused_at = None;
    rounds
        .left_aside
        .retain(|_, tried_at| !is_told_again(Some(*tried_at), now));
    let mut done = AnonymisedByTime::default();
    let mut waits = None;
    let mut ended = Ok(Batch::NothingLeft);
    for stage in whose.stages() {
        let (batches, last) = anonymise_stage(db, clock, rounds, whose, *stage, now).await;
        done.add(batches);
        match last {
            Ok(Batch::NothingLeft) => {}
            Ok(Batch::Waits(for_this)) => waits = Some(for_this),
            last => {
                ended = last;
                break;
            }
        }
    }
    if done.originals > 0 {
        tracing::info!(
            originals = done.originals,
            "removed stored originals of e-mails"
        );
    }
    if done.all() > done.originals {
        tracing::info!(
            customer,
            tickets = done.tickets,
            requesters = done.requesters,
            discarded_messages = done.discarded_messages,
            "anonymised {whose}"
        );
    }
    if rounds.paused_at.is_some() {
        tracing::warn!(
            customer,
            "every ticket, every requester or every message that was to be anonymised was refused by the database: \
             trying again in an hour"
        );
    }
    if done != AnonymisedByTime::default() {
        rounds.held = 0;
    } else if matches!(ended, Ok(Batch::Held)) {
        rounds.held += 1;
        if rounds.held == HELD_ROUNDS {
            tracing::warn!(
                customer,
                "no {whose} were anonymised in the last {HELD_ROUNDS} rounds, as a ticket, a requester or a message is \
                 held by something else, such as a message being sent: trying again at every round"
            );
        }
    }
    if let Some(waits) = waits.filter(|waits| rounds.told_it_waits != Some(*waits)) {
        tracing::warn!("{}", waits.in_the_log());
    }
    match ended {
        Ok(Batch::AnothersTurn) => return false,
        Ok(ended) => {
            rounds.told_it_waits = waits;
            if !matches!(ended, Batch::Held) {
                rounds.held = 0;
            }
        }
        Err(error) => {
            tracing::warn!(customer, %error, "anonymising {whose} failed: trying again later");
        }
    }
    true
}

/// Does all there is of `stage` of `whose`, a batch at a time, for the round that began at `now`: how many, and how its last
/// batch ended. Once it left too many aside it ends as if nothing were left, and when it did nothing else the rounds
/// pause.
async fn anonymise_stage(
    db: &PgPool,
    clock: &Clock,
    rounds: &mut Rounds,
    whose: Whose,
    stage: Stage,
    now: OffsetDateTime,
) -> (AnonymisedByTime, Result<Batch>) {
    let mut done = AnonymisedByTime::default();
    // Among how many of the next ones there is one to leave aside.
    let mut among: Option<i64> = None;
    let (mut aside, mut changed) = (0, 0);
    let ended = loop {
        let at_most = among.map_or(i64::MAX, |among| (among / 2).max(1));
        let batch = anonymise_batch(db, clock, rounds, whose, stage, at_most).await;
        changed = if matches!(batch, Ok(Batch::Changed)) {
            changed + 1
        } else {
            0
        };
        match batch {
            Ok(Batch::Anonymised(batch)) => {
                done.add(batch);
                among = among
                    .map(|among| among - batch.all())
                    .filter(|among| *among > 0);
            }
            Ok(Batch::Changed) if changed < BEGUN_AGAIN => {}
            Ok(Batch::Refused(due, _)) if due.len() > 1 => among = Some(count(&due)),
            Ok(Batch::Refused(due, refusal)) => {
                among = None;
                rounds.left_aside.extend(due.iter().map(|id| (*id, now)));
                tell_of_the_refused(db, whose, stage, &due, &refusal).await;
                aside += due.len();
                if aside == LEFT_ASIDE_AT_ONCE {
                    if done == AnonymisedByTime::default() {
                        rounds.paused_at = Some(now);
                    }
                    break Ok(Batch::NothingLeft);
                }
            }
            ended => break ended,
        }
    };
    (done, ended)
}

/// Says in the log which ticket, requester or message, the only one of `due`, is left aside for now.
async fn tell_of_the_refused(
    db: &PgPool,
    whose: Whose,
    stage: Stage,
    due: &[Uuid],
    Refusal { code, constraint }: &Refusal,
) {
    let id = due.first().map(tracing::field::display);
    let (mut ticket, mut requester, mut message) = (None::<i64>, None, None);
    match stage {
        Stage::Tickets => {
            ticket = sqlx::query_scalar("SELECT number FROM tickets WHERE id = ANY($1)")
                .bind(due)
                .fetch_optional(db)
                .await
                .unwrap_or_default();
        }
        Stage::Requesters => requester = id,
        Stage::Originals | Stage::Messages => message = id,
    }
    let constraint = constraint.as_deref();
    tracing::warn!(
        ticket,
        requester,
        // `message` is what tracing calls the line itself.
        message_id = message,
        code,
        constraint,
        "the database refused to anonymise one of the {whose}, or to remove an original of an e-mail: going on with the \
         others, and trying it again in a day"
    );
}

/// How a batch finds it all set, in the row it holds.
#[derive(sqlx::FromRow)]
struct AllSet {
    upgrade_step_due: bool,
    removes_originals: bool,
    anonymises: bool,
    months: i32,
    anonymises_discarded: bool,
    discarded_days: i32,
}

/// Does `at_most` so many of `stage` of `whose`, those that are first in turn. Those that `rounds` leaves aside are left
/// out, and so are the requesters of tickets that are still to go.
async fn anonymise_batch(
    db: &PgPool,
    clock: &Clock,
    rounds: &Rounds,
    whose: Whose,
    stage: Stage,
    at_most: i64,
) -> Result<Batch> {
    let tx = db.begin().await?;
    let now = clock.now();
    let left_aside: Vec<Uuid> = rounds.left_aside.keys().copied().collect();
    match whose {
        Whose::PastTheirTime => past_their_time(tx, now, &left_aside, stage, at_most).await,
        Whose::Customer(id) => of_a_customer(tx, id, now, &left_aside, stage, at_most).await,
    }
}

/// What a batch looks at again once it holds what it anonymises.
#[derive(Debug, Clone, Copy)]
enum StillDue {
    /// That their retention time has passed, in months, or in days for discarded messages.
    After(i32),
    /// That they are of the customer being anonymised.
    OfCustomer(Uuid),
}

/// The next batch of those that are first to have passed their time, or of the originals, with their count in the same
/// transaction. It takes the turn, and holds the switches and the times.
async fn past_their_time(
    mut tx: Transaction<'_, Postgres>,
    now: OffsetDateTime,
    left_aside: &[Uuid],
    stage: Stage,
    at_most: i64,
) -> Result<Batch> {
    if !try_the_turn(&mut tx, ANONYMISING_BY_TIME).await? {
        return Ok(Batch::AnothersTurn);
    }
    let set: AllSet = sqlx::query_as(concat!(
        "SELECT ",
        upgrade_step_due!(),
        " AS upgrade_step_due, removes_originals, anonymises, months, anonymises_discarded, discarded_days
         FROM personal_data_retention FOR UPDATE"
    ))
    .fetch_one(&mut *tx)
    .await?;
    if set.upgrade_step_due {
        return nothing_of(tx, Batch::Waits(Waits::Step)).await;
    }
    let (on, time, query, at_once) = match stage {
        Stage::Originals => {
            if !set.removes_originals {
                return nothing_of(tx, Batch::NothingLeft).await;
            }
            return remove_originals(tx, now, left_aside, at_most).await;
        }
        Stage::Tickets => (
            set.anonymises,
            set.months,
            concat!(
                "SELECT t.id FROM tickets t WHERE ",
                due_ticket!(),
                " AND t.id <> ALL($4) ORDER BY t.turn_since LIMIT $3"
            ),
            TICKETS_AT_ONCE,
        ),
        Stage::Requesters => (
            set.anonymises,
            set.months,
            concat!(
                "SELECT r.id FROM requesters r WHERE ",
                due_requester!(),
                " AND r.id <> ALL($4)
                  AND NOT EXISTS (SELECT 1 FROM tickets t WHERE t.requester_id = r.id AND t.anonymised_at IS NULL)
                  ORDER BY r.departed_at LIMIT $3"
            ),
            REQUESTERS_AT_ONCE,
        ),
        Stage::Messages => (
            set.anonymises_discarded,
            set.discarded_days,
            concat!(
                "SELECT m.id FROM messages m WHERE ",
                due_message!(),
                " AND m.id <> ALL($4) ORDER BY m.discarded_at LIMIT $3"
            ),
            DISCARDED_AT_ONCE,
        ),
    };
    if !on {
        return nothing_of(tx, Batch::NothingLeft).await;
    }
    let due: Vec<Uuid> = sqlx::query_scalar(query)
        .bind(time)
        .bind(now)
        .bind(at_once.min(at_most))
        .bind(left_aside)
        .persistent(false)
        .fetch_all(&mut *tx)
        .await?;
    if due.is_empty() {
        return nothing_of(tx, Batch::NothingLeft).await;
    }
    // Only now: it may read every ticket, and most rounds have nothing to do.
    let waits = match stage {
        Stage::Messages => concat!(
            "SELECT ",
            discarded_wait!(),
            " FROM personal_data_retention"
        ),
        _ => concat!("SELECT ", waits!(), " FROM personal_data_retention"),
    };
    if sqlx::query_scalar(waits).fetch_one(&mut *tx).await? {
        return nothing_of(tx, Batch::Waits(Waits::Confirmation)).await;
    }
    sqlx::query(WAIT_FOR_OTHERS).execute(&mut *tx).await?;
    let done = anonymise_due(&mut tx, stage, &due, StillDue::After(time), now).await;
    ended(tx, due, done).await
}

/// The next batch of the tickets, and then of the requesters, of the customer `id`, which is being anonymised. It waits
/// for the turn, and no batch holds it for long.
async fn of_a_customer(
    mut tx: Transaction<'_, Postgres>,
    id: Uuid,
    now: OffsetDateTime,
    left_aside: &[Uuid],
    stage: Stage,
    at_most: i64,
) -> Result<Batch> {
    take_the_turn(&mut tx, ANONYMISING_BY_TIME).await?;
    let (query, at_once) = match stage {
        Stage::Tickets => (
            "SELECT id FROM tickets WHERE customer_id = $1 AND anonymised_at IS NULL AND id <> ALL($3)
             ORDER BY turn_since LIMIT $2",
            TICKETS_AT_ONCE,
        ),
        Stage::Requesters => (
            "SELECT r.id FROM requesters r
             WHERE r.customer_id = $1 AND r.anonymised_at IS NULL AND r.id <> ALL($3)
               AND NOT EXISTS (SELECT 1 FROM tickets t WHERE t.requester_id = r.id AND t.anonymised_at IS NULL)
             ORDER BY r.created_at LIMIT $2",
            REQUESTERS_AT_ONCE,
        ),
        Stage::Originals | Stage::Messages => return nothing_of(tx, Batch::NothingLeft).await,
    };
    let due: Vec<Uuid> = sqlx::query_scalar(query)
        .bind(id)
        .bind(at_once.min(at_most))
        .bind(left_aside)
        .fetch_all(&mut *tx)
        .await?;
    if due.is_empty() {
        return nothing_of(tx, Batch::NothingLeft).await;
    }
    sqlx::query(WAIT_FOR_OTHERS).execute(&mut *tx).await?;
    let done = anonymise_due(&mut tx, stage, &due, StillDue::OfCustomer(id), now).await;
    ended(tx, due, done).await
}

/// Ends the transaction of a batch in which there was nothing to do. Waited for, as it ends the turn: the next stage
/// would take it for another core's.
async fn nothing_of(tx: Transaction<'_, Postgres>, batch: Batch) -> Result<Batch> {
    tx.rollback().await?;
    Ok(batch)
}

/// Ends the transaction of a batch of `due`, of which so many were `done`: none when one of them is not to be
/// anonymised any more.
async fn ended(
    tx: Transaction<'_, Postgres>,
    due: Vec<Uuid>,
    done: Result<Option<AnonymisedByTime>>,
) -> Result<Batch> {
    let done = match done {
        Ok(Some(batch)) => tx.commit().await.map(|()| Some(batch)).map_err(Error::from),
        nothing => {
            // Waited for, as in `nothing_of`.
            tx.rollback().await?;
            nothing
        }
    };
    let code = done
        .as_ref()
        .err()
        .and_then(of_the_database)
        .and_then(|e| e.code());
    if code.as_deref() == Some("55P03") {
        return Ok(Batch::Held);
    }
    match done {
        Ok(Some(batch)) => Ok(Batch::Anonymised(batch)),
        // Found to have changed once it is held: departed or closed no more, or about to be.
        Ok(None) | Err(Error::Rule(_)) => Ok(Batch::Changed),
        Err(error) if of_the_database(&error).is_some_and(crossed_another_change) => {
            Ok(Batch::Changed)
        }
        Err(error) => match Refusal::of(&error) {
            Some(refusal) => Ok(Batch::Refused(due, refusal)),
            None => Err(error),
        },
    }
}

/// Removes the next originals still stored, `at_most` so many and about as many as
/// [`ORIGINALS_BYTES_AT_ONCE`] hold, without reading them. Those of messages that somebody holds are left for later.
/// Once none is left at all, that is written down.
async fn remove_originals(
    mut tx: Transaction<'_, Postgres>,
    now: OffsetDateTime,
    left_aside: &[Uuid],
    at_most: i64,
) -> Result<Batch> {
    let next: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT id, pg_column_size(raw)::bigint FROM messages
         WHERE raw IS NOT NULL AND id <> ALL($1) ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED",
    )
    .bind(left_aside)
    .bind(ORIGINALS_AT_ONCE.min(at_most))
    .persistent(false)
    .fetch_all(&mut *tx)
    .await?;
    let mut room = ORIGINALS_BYTES_AT_ONCE;
    let due: Vec<Uuid> = next
        .into_iter()
        .take_while(|(_, size)| {
            let fits = room > 0;
            room -= size;
            fits
        })
        .map(|(id, _)| id)
        .collect();
    if due.is_empty() {
        sqlx::query(
            "UPDATE personal_data_retention SET removes_originals = false, originals_removed_at = $1
             WHERE NOT EXISTS (SELECT 1 FROM messages WHERE raw IS NOT NULL)",
        )
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(Batch::NothingLeft);
    }
    let removed = forget_originals(&mut tx, &due).await;
    ended(tx, due, removed).await
}

async fn forget_originals(
    tx: &mut Transaction<'_, Postgres>,
    due: &[Uuid],
) -> Result<Option<AnonymisedByTime>> {
    sqlx::query("UPDATE messages SET raw = NULL WHERE id = ANY($1)")
        .bind(due)
        .execute(&mut **tx)
        .await?;
    let batch = AnonymisedByTime::of(Stage::Originals, count(due));
    count_untold(tx, batch).await?;
    Ok(Some(batch))
}

/// Anonymises `due`, of `stage`, which the caller commits; none when one of them is not to be anonymised any more: a
/// requester who came back, or wrote, or got a ticket, between being found and being held, or what somebody
/// anonymised by hand.
async fn anonymise_due(
    tx: &mut Transaction<'_, Postgres>,
    stage: Stage,
    due: &[Uuid],
    still_due: StillDue,
    now: OffsetDateTime,
) -> Result<Option<AnonymisedByTime>> {
    let of = |this: Stage| if stage == this { due } else { &[] };
    let (tickets, requesters) = (of(Stage::Tickets), of(Stage::Requesters));
    let messages = of(Stage::Messages);
    let held =
        super::hold_and_end_sign_ins(tx, &Actor::core(), requesters, tickets, messages).await?;
    let Some(held) = held else {
        return Ok(None);
    };
    let all_due: bool = match still_due {
        StillDue::After(time) => {
            sqlx::query_scalar(concat!(
                "SELECT NOT EXISTS (SELECT 1 FROM tickets t WHERE t.id = ANY($3) AND NOT ",
                due_ticket!(),
                ") AND NOT EXISTS (SELECT 1 FROM requesters r WHERE r.id = ANY($4) AND NOT ",
                due_requester!(),
                ") AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.id = ANY($5) AND NOT ",
                due_message!(),
                ")"
            ))
            .bind(time)
            .bind(now)
            .bind(&held.own)
            .bind(&held.theirs.requesters)
            .bind(messages)
            .persistent(false)
            .fetch_one(&mut **tx)
            .await?
        }
        // It stays so from when it begins, and so does whose they are; the database holds both.
        StillDue::OfCustomer(id) => {
            sqlx::query_scalar(
                "SELECT NOT EXISTS (SELECT 1 FROM tickets WHERE id = ANY($2) AND customer_id <> $1)
                    AND NOT EXISTS (SELECT 1 FROM requesters WHERE id = ANY($3) AND customer_id <> $1)
                    AND EXISTS (SELECT 1 FROM customers WHERE id = $1 AND anonymising_since IS NOT NULL)",
            )
            .bind(id)
            .bind(&held.own)
            .bind(&held.theirs.requesters)
            .fetch_one(&mut **tx)
            .await?
        }
    };
    if !all_due {
        return Ok(None);
    }
    let batch = AnonymisedByTime {
        tickets: count(&held.own),
        requesters: count(&held.theirs.requesters),
        discarded_messages: count(messages),
        ..AnonymisedByTime::default()
    };
    super::empty(tx, now, held).await?;
    // Of a customer it is told that it was anonymised, and not how many they were.
    if let StillDue::After(_) = still_due {
        count_untold(tx, batch).await?;
    }
    Ok(Some(batch))
}

/// Counts a batch among those that no entry has told of yet.
async fn count_untold(tx: &mut Transaction<'_, Postgres>, batch: AnonymisedByTime) -> Result<()> {
    sqlx::query(
        "UPDATE personal_data_retention
         SET tickets_untold = tickets_untold + $1, requesters_untold = requesters_untold + $2,
             discarded_untold = discarded_untold + $3, originals_untold = originals_untold + $4",
    )
    .bind(batch.tickets)
    .bind(batch.requesters)
    .bind(batch.discarded_messages)
    .bind(batch.originals)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Writes the entry of how many were anonymised since the last one of its kind, at most once in a while
/// ([`is_told_again`]), as some may be at every round, unless the switch or the time was changed since: what each
/// batch did was counted in its own transaction, so that none is lost or told twice.
async fn tell_of_the_anonymised(db: &PgPool, clock: &Clock) -> sqlx::Result<()> {
    let some = "SELECT tickets_untold + requesters_untold + discarded_untold + originals_untold > 0
                FROM personal_data_retention";
    if !sqlx::query_scalar(some).fetch_one(db).await? {
        return Ok(());
    }
    let now = clock.now();
    let mut tx = db.begin().await?;
    let (tickets, requesters, discarded_messages, originals, told_at) = sqlx::query_as(
        "SELECT tickets_untold, requesters_untold, discarded_untold, originals_untold, told_at
         FROM personal_data_retention FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await?;
    let done = AnonymisedByTime {
        tickets,
        requesters,
        discarded_messages,
        originals,
    };
    if done == AnonymisedByTime::default() || !is_told_again(told_at, now) {
        return Ok(());
    }
    sqlx::query(
        "UPDATE personal_data_retention
         SET tickets_untold = 0, requesters_untold = 0, discarded_untold = 0, originals_untold = 0, told_at = $1",
    )
    .bind(now)
    .execute(&mut *tx)
    .await?;
    let what = What::AnonymisedByTime(done);
    let recording = Recording::core(clock);
    let entry = security_record::write(&mut *tx, recording, what, &Concerned::PersonalData).await?;
    tx.commit().await?;
    entry.log();
    Ok(())
}
