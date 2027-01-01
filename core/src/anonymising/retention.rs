//! Closed tickets and departed requesters anonymised by themselves once their retention time has passed
//! (docs/domain-rules.md, "Anonymising"; ADR 0022): the switch and the time, and the run, which goes as the one
//! that removes the entries of the activity record (`security_record::retention`): in batches, each on its own,
//! one core at a time.
//!
//! It cannot be undone and nobody looks on, so each batch looks at its conditions again once it holds what it
//! anonymises and the row that says the switch and the time: what changed first is not anonymised, and what
//! changes after finds it done. As there, a time has passed by the core's clock and by the database's. It counts
//! from what was written at the closing or the departure, by the one clock that dated it: no other was written down.
//!
//! What the database refuses to empty holds up nothing else: a batch it refuses is tried again in smaller parts,
//! down to the one that is left aside.
//!
//! The tickets and the requesters of a customer being anonymised ([`super::customers`]) go by the same batches,
//! whatever the switch and the time say.

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::{PgExecutor, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::actor::Actor;
use crate::advisory_locks::{ANONYMISING_BY_TIME, take_the_turn, try_the_turn};
use crate::clock::Clock;
use crate::error::{Error, Result, crossed_another_change, rule};
use crate::roles::Permission;
use crate::security_record::retention::{in_months, is_told_again};
use crate::security_record::{self, Concerned, Recording, What};

/// What only who manages the personal data of every customer does, as its refusals say it.
pub const CHANGE: &str =
    "change whether and when tickets and requesters are anonymised by themselves";

/// The shortest and the longest retention time, in months; the database holds them too.
const LIMITS: std::ops::RangeInclusive<i32> = 1..=120;

/// How many tickets are anonymised at once, in a transaction of their own. Every message is read once for each
/// batch, so that few tickets take nearly as long as many: a second or two with half a million messages. Only
/// who writes on one of these tickets waits for it, and who changes the switch or the time.
pub(crate) const TICKETS_AT_ONCE: i64 = 500;

/// How many requesters: fewer, as what comes for their customers waits for the batch. Of those who wrote on the
/// tickets of others it takes about a second with half a million messages, nearly all of it to read these once,
/// however few the requesters are.
const REQUESTERS_AT_ONCE: i64 = 50;

/// How many tickets are left aside in a round before it goes on with the requesters, and how many requesters before
/// it ends, should the database refuse them all: the next goes on with others.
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

/// Whether tickets and requesters are anonymised by themselves, and after how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema, sqlx::FromRow)]
pub struct PersonalDataRetention {
    /// Whether they are: from the start in a new installation, and not until somebody turns it on in one that
    /// was upgraded.
    #[sqlx(rename = "anonymises")]
    pub on: bool,
    /// The retention time in calendar months, from 1 to 120, 12 unless it was changed: of a ticket since it was
    /// closed, and of a requester since they departed. It passes on the same day and hour, by UTC, so many
    /// months later, or on the last day of a month that has no such day.
    pub months: i32,
    /// Whether nothing is anonymised all the same until somebody confirms it, by turning it on: it is on only
    /// because a new installation starts so, and there are tickets or requesters older than that, put there from
    /// elsewhere, as from a backup. A shorter time, whose numbers are confirmed too, ends it as well, and turning it
    /// off does.
    #[sqlx(rename = "waits")]
    pub waits_to_be_confirmed: bool,
}

/// What of it is to change, and what whoever asks knows that it concerns.
#[derive(Debug, Clone, Copy, Default, Deserialize, ToSchema)]
pub struct ChangePersonalDataRetention {
    /// Whether closed tickets and departed requesters are anonymised by themselves from now on. Without it, as
    /// they are.
    pub on: Option<bool>,
    /// The retention time, in calendar months, from 1 to 120. Without it, the one there is.
    pub months: Option<i32>,
    /// To turn it on, also when it is on and waits to be confirmed, or for a shorter time than now: how whoever asks
    /// knows that it is set, and what they know that the change concerns. Not needed to turn it off nor for a longer
    /// time.
    pub confirmed: Option<PersonalDataConfirmed>,
}

/// What whoever confirms a change was shown: when it is not so any more, nothing changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
pub struct PersonalDataConfirmed {
    /// Whether it was on, before the change, as `GET /api/admin/personal-data/retention` says.
    pub on: bool,
    /// The retention time in months there was, before the change, as the same says.
    pub months: i32,
    /// The closed tickets that the change concerns at once, as `GET /api/admin/personal-data/retention/{months}`
    /// says of the time there is to be.
    pub tickets: i64,
    /// The departed requesters, as the same says.
    pub requesters: i64,
}

impl PersonalDataConfirmed {
    fn is_of(self, set: PersonalDataRetention) -> bool {
        (self.on, self.months) == (set.on, set.months)
    }
}

/// How many tickets and requesters a retention time concerns at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema, sqlx::FromRow)]
pub struct PersonalDataConcerned {
    /// The closed tickets whose retention time would have passed, and which still have their texts.
    pub tickets: i64,
    /// The requesters who departed that long ago, with no ticket that keeps its texts and no message waiting in
    /// the inbox.
    pub requesters: i64,
}

/// Why the switch or the time was not changed: what was confirmed is not how it is set, or not what it concerns.
#[derive(Debug)]
pub struct AnonymisingNotConfirmed {
    now: PersonalDataRetention,
    after: PersonalDataRetention,
    concerned: PersonalDataConcerned,
}

impl fmt::Display for AnonymisingNotConfirmed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let AnonymisingNotConfirmed {
            now,
            after: PersonalDataRetention { on, months, .. },
            concerned:
                PersonalDataConcerned {
                    tickets,
                    requesters,
                },
        } = self;
        let when = if *on { "" } else { ", once it is turned on" };
        write!(
            f,
            "nothing was changed: it is {}, with a retention time of {}; with one of {} the closed tickets and the \
             departed requesters that are older are anonymised{when} ({tickets} and {requesters} at this moment), \
             which cannot be undone; to confirm it, send those numbers in confirmed, with on and months as they \
             are now",
            if now.on { "on" } else { "off" },
            in_months(now.months),
            in_months(*months)
        )
    }
}

/// The SQL condition that it is on by default alone and there is something older than that. It may read every ticket.
/// Expands to a literal, to put into `concat!`.
macro_rules! waits {
    () => {
        "(default_since IS NOT NULL
          AND (EXISTS (SELECT 1 FROM tickets WHERE created_at < default_since)
               OR EXISTS (SELECT 1 FROM requesters WHERE created_at < default_since)))"
    };
}

/// Reads how it is set, under a lock or without one. Expands to a literal, to put into `concat!`.
macro_rules! set {
    () => {
        concat!(
            "SELECT anonymises, months, ",
            waits!(),
            " AS waits FROM personal_data_retention"
        )
    };
}

/// The SQL condition that the retention time of what began at `$since` has passed: `$1` is the time, in months,
/// and `$2` the core's instant. Expands to a literal, to put into `concat!`.
macro_rules! passed {
    ($since:literal) => {
        concat!("retention_passed(", $since, ", $1, least($2, now()))")
    };
}

/// The SQL condition that the ticket `t` is to be anonymised, bound as in [`passed`]. `turn_since` of a closed
/// ticket is when it was closed or, closed before the core kept that, when it last changed, which is no earlier
/// (migration 0072). Expands to a literal, to put into `concat!`.
macro_rules! due_ticket {
    () => {
        concat!(
            "(t.state = 'closed' AND t.anonymised_at IS NULL AND ",
            passed!("t.turn_since"),
            ")"
        )
    };
}

/// The SQL condition that the requester `r` is to be anonymised, bound as in [`passed`]: with the tickets that
/// are, if any. One whose message waits in the inbox is not until an agent sorts it, as it would be discarded
/// unread. Expands to a literal, to put into `concat!`.
macro_rules! due_requester {
    () => {
        concat!(
            "(r.departed_at IS NOT NULL AND r.anonymised_at IS NULL AND ",
            passed!("r.departed_at"),
            " AND NOT EXISTS (SELECT 1 FROM tickets t
                              WHERE t.requester_id = r.id AND t.anonymised_at IS NULL AND NOT ",
            due_ticket!(),
            ") AND NOT EXISTS (SELECT 1 FROM requester_address_periods p JOIN messages m
                                   ON CASE m.direction WHEN 'inbound' THEN m.from_address
                                                       ELSE m.to_address END = p.address
                               WHERE p.requester_id = r.id AND m.direction = 'inbound'
                                 AND m.ticket_id IS NULL AND m.discarded_at IS NULL))"
        )
    };
}

/// The SQL condition that the ticket `t` was resolved, and never closed, longer ago than `$months` at the core's
/// instant `$now`. Expands to a literal, to put into `concat!`.
macro_rules! resolved_past_retention {
    ($months:literal, $now:literal) => {
        concat!(
            "(t.state = 'resolved' AND t.anonymised_at IS NULL AND retention_passed(t.turn_since, ",
            $months,
            ", least(",
            $now,
            ", now())))"
        )
    };
}
pub(crate) use resolved_past_retention;

/// Whether they are anonymised by themselves now, and after how long.
pub async fn current(db: impl PgExecutor<'_>) -> Result<PersonalDataRetention> {
    Ok(sqlx::query_as(set!()).fetch_one(db).await?)
}

/// The retention time alone.
pub(crate) async fn months(db: impl PgExecutor<'_>) -> Result<i32> {
    let months = "SELECT months FROM personal_data_retention";
    Ok(sqlx::query_scalar(months).fetch_one(db).await?)
}

/// Turns it on by default in a new help desk's database, as [`crate::migrations::apply`] makes it: since now, by
/// the earlier of the two clocks, as tickets are dated by the core's and requesters by the database's. Of several
/// cores that start at once the first does it.
pub(crate) async fn on_from_the_start(db: &PgPool, clock: &Clock) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE personal_data_retention SET anonymises = true, default_since = least($1, now())
         WHERE NOT anonymises",
    )
    .bind(clock.now())
    .execute(db)
    .await?;
    Ok(())
}

fn check(months: i32) -> Result<()> {
    if LIMITS.contains(&months) {
        return Ok(());
    }
    let (shortest, longest) = (LIMITS.start(), LIMITS.end());
    rule(format!(
        "the retention time of tickets and requesters is from {shortest} to {longest} months"
    ))
}

/// What a retention time of `months` concerns at `now`, in the whole help desk.
pub async fn concerned(
    db: impl PgExecutor<'_>,
    months: i32,
    now: OffsetDateTime,
) -> Result<PersonalDataConcerned> {
    check(months)?;
    Ok(sqlx::query_as(concat!(
        "SELECT (SELECT count(*) FROM tickets t WHERE ",
        due_ticket!(),
        ") AS tickets, (SELECT count(*) FROM requesters r WHERE ",
        due_requester!(),
        ") AS requesters"
    ))
    .bind(months)
    .bind(now)
    .persistent(false)
    .fetch_one(db)
    .await?)
}

/// How many resolved tickets were never closed and are older than `months` at `now`, since they were resolved: they
/// keep their texts until somebody closes them. Those that the ticket list gives for `resolved_past_retention`.
pub async fn never_closed(
    db: impl PgExecutor<'_>,
    months: i32,
    now: OffsetDateTime,
) -> Result<i64> {
    Ok(sqlx::query_scalar(concat!(
        "SELECT count(*) FROM tickets t WHERE ",
        resolved_past_retention!("$1", "$2")
    ))
    .bind(months)
    .bind(now)
    .persistent(false)
    .fetch_one(db)
    .await?)
}

/// Changes what is `asked` of the switch and the time, and nothing else, with the entry of the change; as they are
/// already changes nothing and has none. Turning it on, also to confirm it while it waits for that, and a shorter
/// time take `confirmed`: with none, or with other numbers than those of now, nothing changes. Turning it off and a
/// longer time never do. What is confirmed of a switch or a time that are others by now changes nothing either,
/// whatever it asks. The caller checks the agent's role and access, which are looked at again here once nothing else
/// is changing them.
pub async fn change(
    db: &PgPool,
    recording: Recording<'_>,
    asked: ChangePersonalDataRetention,
) -> Result<()> {
    recording.by.require_agent(CHANGE)?;
    if let Some(months) = asked.months {
        check(months)?;
    }
    let mut tx = db.begin().await?;
    // Whether they still may, as it may have waited.
    let needs = Permission::ManagePersonalData;
    crate::agents::require_still(&mut tx, recording.by, needs, CHANGE).await?;
    // A batch under way ends first. Nobody else reads this row under a lock, so it is held while it counts.
    let before: PersonalDataRetention = sqlx::query_as(concat!(set!(), " FOR UPDATE"))
        .fetch_one(&mut *tx)
        .await?;
    let on = asked.on.unwrap_or(before.on);
    let months = asked.months.unwrap_or(before.months);
    let turned_on = asked.on == Some(true) && (!before.on || before.waits_to_be_confirmed);
    let confirms = turned_on || months < before.months;
    let after = PersonalDataRetention {
        on,
        months,
        waits_to_be_confirmed: on && before.waits_to_be_confirmed && !confirms,
    };
    let was_otherwise = asked.confirmed.is_some_and(|shown| !shown.is_of(before));
    if after == before && !was_otherwise {
        return Ok(());
    }
    if confirms || was_otherwise {
        let concerned = concerned(&mut *tx, months, recording.clock.now()).await?;
        let of_now = PersonalDataConfirmed {
            on: before.on,
            months: before.months,
            tickets: concerned.tickets,
            requesters: concerned.requesters,
        };
        if asked.confirmed != Some(of_now) {
            return Err(Error::AnonymisingNotConfirmed(AnonymisingNotConfirmed {
                now: before,
                after,
                concerned,
            }));
        }
    }
    // What the next run does is told by an entry of its own, however lately there was another.
    sqlx::query(
        "UPDATE personal_data_retention
         SET anonymises = $1, months = $2, default_since = CASE WHEN $3 THEN default_since END, told_at = NULL",
    )
    .bind(on)
    .bind(months)
    .bind(on && !confirms)
    .execute(&mut *tx)
    .await?;
    let what = What::PersonalDataRetentionChanged { before, after };
    security_record::record_and_commit(tx, recording, what, &Concerned::PersonalData).await
}

/// What a core remembers of its rounds from one to the next, so that it tries and says each thing once in a while
/// and not at every round.
#[derive(Debug, Default)]
pub struct Rounds {
    /// The tickets and the requesters that the database refused to empty, and when: tried again after as long as an
    /// entry of the runs is ([`is_told_again`]).
    left_aside: HashMap<Uuid, OffsetDateTime>,
    /// Since when it pauses, the database having refused everything.
    paused_at: Option<OffsetDateTime>,
    /// How many in a row ended with [`Batch::Held`] and nothing anonymised.
    held: u32,
    /// Whether the log has said that it waits to be confirmed.
    told_it_waits: bool,
}

/// Anonymises what is past its retention time, again and again, `every` so often.
pub async fn anonymise_past_every(db: PgPool, clock: Clock, every: Duration) {
    let mut rounds = Rounds::default();
    loop {
        anonymise_past(&db, &clock, &mut rounds).await;
        tokio::time::sleep(every).await;
    }
}

/// How many were anonymised.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AnonymisedByTime {
    pub tickets: i64,
    pub requesters: i64,
}

/// Whose tickets and requesters a run anonymises.
#[derive(Debug, Clone, Copy)]
pub(super) enum Whose {
    /// Those whose retention time has passed, while it is switched on.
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
}

/// As the log has it, after "tickets and requesters".
impl fmt::Display for Whose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Whose::PastTheirTime => "past their retention time",
            Whose::Customer(_) => "of a customer being anonymised",
        })
    }
}

/// What a batch is to anonymise: tickets or, once none is left, requesters.
#[derive(Debug)]
struct Due {
    tickets: Vec<Uuid>,
    requesters: Vec<Uuid>,
}

impl Due {
    fn count(&self) -> i64 {
        count(&self.tickets) + count(&self.requesters)
    }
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
    /// It is on by default alone, and there is something older than that.
    Waits,
    /// Something of it has just changed: nothing was anonymised, and it is to be found anew.
    Changed,
    /// Something of it stayed held by somebody else ([`WAIT_FOR_OTHERS`]): nothing was anonymised, and the next round
    /// finds it anew.
    Held,
    /// The database refused to empty something of it: nothing was anonymised.
    Refused(Due, Refusal),
}

/// Why the database refused what it was given, without its words, which may have some of a text in them.
#[derive(Debug)]
struct Refusal {
    code: String,
    constraint: Option<String>,
}

impl Refusal {
    /// None for what is no fault of the rows, such as a connection that is lost or a disk that is full: the others
    /// would go the same way. What is of the rows are the classes of a wrong cardinality or value, of a constraint,
    /// of a limit, of an exception of a function, and of data that cannot be read.
    fn of(error: &Error) -> Option<Refusal> {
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

fn of_the_database(error: &Error) -> Option<&dyn sqlx::error::DatabaseError> {
    match error {
        Error::Internal(error) => error.downcast_ref::<sqlx::Error>()?.as_database_error(),
        _ => None,
    }
}

/// Anonymises the closed tickets and the departed requesters whose retention time has passed, while it is switched
/// on ([`anonymise_all`]), and writes the entry of how many they were. One core does this at a time: one that comes
/// upon another's batch leaves the rest to it, and the entry too.
pub async fn anonymise_past(db: &PgPool, clock: &Clock, rounds: &mut Rounds) {
    if !anonymise_all(db, clock, rounds, Whose::PastTheirTime).await {
        return;
    }
    if let Err(error) = tell_of_the_anonymised(db, clock).await {
        tracing::warn!(%error, "recording how many tickets and requesters were anonymised failed: trying again later");
    }
}

/// Anonymises the tickets and the requesters of `whose`, a batch at a time: what was done stays so when a later batch
/// fails or the core stops, and the next call goes on from there. A failure is only logged. Whether it had its turn.
///
/// Of a batch that the database refuses the first half is tried, and so on, which finds the first that it refuses:
/// that one is left aside, and the others go on. When it refuses them all, the tickets do not keep the requesters
/// from their turn, and the next round is not a minute later but after a [`PAUSE`].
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
    // Among how many of the next ones there is one to leave aside.
    let mut among: Option<i64> = None;
    let (mut tickets_aside, mut requesters_aside, mut changed) = (0, 0, 0);
    let ended = loop {
        let at_most = among.map_or(i64::MAX, |among| (among / 2).max(1));
        let with_tickets = tickets_aside < LEFT_ASIDE_AT_ONCE;
        let batch = anonymise_batch(db, clock, rounds, whose, with_tickets, at_most).await;
        changed = if matches!(batch, Ok(Batch::Changed)) {
            changed + 1
        } else {
            0
        };
        match batch {
            Ok(Batch::Anonymised(batch)) => {
                done.tickets += batch.tickets;
                done.requesters += batch.requesters;
                among = among
                    .map(|among| among - batch.tickets - batch.requesters)
                    .filter(|among| *among > 0);
            }
            Ok(Batch::Changed) if changed < BEGUN_AGAIN => {}
            Ok(Batch::Refused(due, _)) if due.count() > 1 => among = Some(due.count()),
            Ok(Batch::Refused(due, refusal)) => {
                among = None;
                rounds.left_aside.extend(
                    due.tickets
                        .iter()
                        .chain(&due.requesters)
                        .map(|id| (*id, now)),
                );
                tell_of_the_refused(db, whose, &due, &refusal).await;
                tickets_aside += due.tickets.len();
                requesters_aside += due.requesters.len();
                if requesters_aside == LEFT_ASIDE_AT_ONCE {
                    break Ok(Batch::NothingLeft);
                }
            }
            ended => break ended,
        }
    };
    if done != AnonymisedByTime::default() {
        tracing::info!(
            customer,
            tickets = done.tickets,
            requesters = done.requesters,
            "anonymised tickets and requesters {whose}"
        );
    }
    if (tickets_aside == LEFT_ASIDE_AT_ONCE && done.tickets == 0)
        || (requesters_aside == LEFT_ASIDE_AT_ONCE && done.requesters == 0)
    {
        rounds.paused_at = Some(now);
        tracing::warn!(
            customer,
            "every ticket or every requester that was to be anonymised was refused by the database: trying again in an hour"
        );
    }
    if done != AnonymisedByTime::default() {
        rounds.held = 0;
    } else if matches!(ended, Ok(Batch::Held)) {
        rounds.held += 1;
        if rounds.held == HELD_ROUNDS {
            tracing::warn!(
                customer,
                "no tickets and requesters {whose} were anonymised in the last {HELD_ROUNDS} rounds, as a ticket or a \
                 requester is held by something else, such as a message being sent: trying again at every round"
            );
        }
    }
    let waits = matches!(ended, Ok(Batch::Waits));
    if waits && !rounds.told_it_waits {
        tracing::warn!(
            "tickets and requesters past their retention time are not anonymised: some are older than this \
             installation, so somebody who manages personal data has to confirm it first, in Administration"
        );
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
            tracing::warn!(customer, %error, "anonymising tickets and requesters {whose} failed: trying again later");
        }
    }
    true
}

/// Says in the log which ticket or requester, the only one of `due`, is left aside for now.
async fn tell_of_the_refused(
    db: &PgPool,
    whose: Whose,
    due: &Due,
    Refusal { code, constraint }: &Refusal,
) {
    let ticket: Option<i64> = sqlx::query_scalar("SELECT number FROM tickets WHERE id = ANY($1)")
        .bind(&due.tickets)
        .fetch_optional(db)
        .await
        .unwrap_or_default();
    let requester = due.requesters.first().map(tracing::field::display);
    let constraint = constraint.as_deref();
    tracing::warn!(
        ticket,
        requester,
        code,
        constraint,
        "the database refused to anonymise one of the tickets and requesters {whose}: going on with the others, and \
         trying it again in a day"
    );
}

/// Anonymises the closed tickets of `whose` that were closed first or, once none is left or not
/// `with_tickets`, the requesters, `at_most` so many, with their count in the same transaction. Those that `rounds`
/// leaves aside are left out, and so are the requesters of tickets that are still to go.
async fn anonymise_batch(
    db: &PgPool,
    clock: &Clock,
    rounds: &Rounds,
    whose: Whose,
    with_tickets: bool,
    at_most: i64,
) -> Result<Batch> {
    let mut tx = db.begin().await?;
    let found = match whose {
        Whose::PastTheirTime => {
            past_their_time(&mut tx, clock, rounds, with_tickets, at_most).await?
        }
        Whose::Customer(id) => of_a_customer(&mut tx, id, rounds, with_tickets, at_most).await?,
    };
    let (due, still_due) = match found {
        Ok(found) => found,
        Err(ended) => return Ok(ended),
    };
    sqlx::query(WAIT_FOR_OTHERS).execute(&mut *tx).await?;
    let done = match anonymise_due(&mut tx, &due, still_due, clock.now()).await {
        Ok(Some(batch)) => tx.commit().await.map(|()| Some(batch)).map_err(Error::from),
        nothing => {
            // Waited for, as it ends the turn: the next batch would take it for another core's.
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

/// What a batch looks at again once it holds what it anonymises.
#[derive(Debug, Clone, Copy)]
enum StillDue {
    /// That their retention time, in months, has passed.
    AfterMonths(i32),
    /// That they are of the customer being anonymised.
    OfCustomer(Uuid),
}

/// The next batch of those past their retention time, or why there is none. It takes the turn, and holds the switch
/// and the time.
async fn past_their_time(
    tx: &mut Transaction<'_, Postgres>,
    clock: &Clock,
    rounds: &Rounds,
    with_tickets: bool,
    at_most: i64,
) -> Result<std::result::Result<(Due, StillDue), Batch>> {
    if !try_the_turn(&mut *tx, ANONYMISING_BY_TIME).await? {
        return Ok(Err(Batch::AnothersTurn));
    }
    let (on, months): (bool, i32) =
        sqlx::query_as("SELECT anonymises, months FROM personal_data_retention FOR UPDATE")
            .fetch_one(&mut **tx)
            .await?;
    if !on {
        return Ok(Err(Batch::NothingLeft));
    }
    let now = clock.now();
    let left_aside: Vec<Uuid> = rounds.left_aside.keys().copied().collect();
    let mut first = async |query: &'static str, at_once: i64| -> sqlx::Result<Vec<Uuid>> {
        sqlx::query_scalar(query)
            .bind(months)
            .bind(now)
            .bind(at_once.min(at_most))
            .bind(&left_aside)
            .persistent(false)
            .fetch_all(&mut **tx)
            .await
    };
    let tickets = if with_tickets {
        let tickets = concat!(
            "SELECT t.id FROM tickets t WHERE ",
            due_ticket!(),
            " AND t.id <> ALL($4) ORDER BY t.turn_since LIMIT $3"
        );
        first(tickets, TICKETS_AT_ONCE).await?
    } else {
        Vec::new()
    };
    let requesters = if tickets.is_empty() {
        let requesters = concat!(
            "SELECT r.id FROM requesters r WHERE ",
            due_requester!(),
            " AND r.id <> ALL($4)
              AND NOT EXISTS (SELECT 1 FROM tickets t WHERE t.requester_id = r.id AND t.anonymised_at IS NULL)
              ORDER BY r.departed_at LIMIT $3"
        );
        first(requesters, REQUESTERS_AT_ONCE).await?
    } else {
        Vec::new()
    };
    let due = Due {
        tickets,
        requesters,
    };
    if due.count() == 0 {
        return Ok(Err(Batch::NothingLeft));
    }
    // Only now: it may read every ticket, and most rounds have nothing to do.
    let waits = concat!("SELECT ", waits!(), " FROM personal_data_retention");
    if sqlx::query_scalar(waits).fetch_one(&mut **tx).await? {
        return Ok(Err(Batch::Waits));
    }
    Ok(Ok((due, StillDue::AfterMonths(months))))
}

/// The next batch of the tickets, and then of the requesters, of the customer `id`, which is being anonymised, or why
/// there is none. It waits for the turn, and no batch holds it for long.
async fn of_a_customer(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    rounds: &Rounds,
    with_tickets: bool,
    at_most: i64,
) -> Result<std::result::Result<(Due, StillDue), Batch>> {
    take_the_turn(&mut *tx, ANONYMISING_BY_TIME).await?;
    let left_aside: Vec<Uuid> = rounds.left_aside.keys().copied().collect();
    let mut first = async |query: &'static str, at_once: i64| -> sqlx::Result<Vec<Uuid>> {
        sqlx::query_scalar(query)
            .bind(id)
            .bind(at_once.min(at_most))
            .bind(&left_aside)
            .fetch_all(&mut **tx)
            .await
    };
    let tickets = if with_tickets {
        first(
            "SELECT id FROM tickets WHERE customer_id = $1 AND anonymised_at IS NULL AND id <> ALL($3)
             ORDER BY turn_since LIMIT $2",
            TICKETS_AT_ONCE,
        )
        .await?
    } else {
        Vec::new()
    };
    let requesters = if tickets.is_empty() {
        first(
            "SELECT r.id FROM requesters r
             WHERE r.customer_id = $1 AND r.anonymised_at IS NULL AND r.id <> ALL($3)
               AND NOT EXISTS (SELECT 1 FROM tickets t WHERE t.requester_id = r.id AND t.anonymised_at IS NULL)
             ORDER BY r.created_at LIMIT $2",
            REQUESTERS_AT_ONCE,
        )
        .await?
    } else {
        Vec::new()
    };
    let due = Due {
        tickets,
        requesters,
    };
    if due.count() == 0 {
        return Ok(Err(Batch::NothingLeft));
    }
    Ok(Ok((due, StillDue::OfCustomer(id))))
}

/// Anonymises `due`, which the caller commits; none when one of them is not to be anonymised any more: a requester
/// who came back, or wrote, or got a ticket, between being found and being held.
async fn anonymise_due(
    tx: &mut Transaction<'_, Postgres>,
    due: &Due,
    still_due: StillDue,
    now: OffsetDateTime,
) -> Result<Option<AnonymisedByTime>> {
    let held =
        super::hold_and_end_sign_ins(tx, &Actor::core(), &due.requesters, &due.tickets).await?;
    let Some(held) = held else {
        return Ok(None);
    };
    let all_due: bool = match still_due {
        StillDue::AfterMonths(months) => {
            sqlx::query_scalar(concat!(
        "SELECT NOT EXISTS (SELECT 1 FROM tickets t WHERE t.id = ANY($3) AND NOT ",
        due_ticket!(),
        ") AND NOT EXISTS (SELECT 1 FROM requesters r WHERE r.id = ANY($4) AND NOT ",
        due_requester!(),
        ")"
    ))
    .bind(months)
    .bind(now)
    .bind(&held.own)
    .bind(&held.theirs.requesters)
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
    };
    super::empty(tx, now, held).await?;
    // Of a customer it is told that it was anonymised, and not how many they were.
    if let StillDue::OfCustomer(_) = still_due {
        return Ok(Some(batch));
    }
    sqlx::query(
        "UPDATE personal_data_retention
         SET tickets_untold = tickets_untold + $1, requesters_untold = requesters_untold + $2",
    )
    .bind(batch.tickets)
    .bind(batch.requesters)
    .execute(&mut **tx)
    .await?;
    Ok(Some(batch))
}

/// Writes the entry of how many were anonymised since the last one of its kind, at most once in a while
/// ([`is_told_again`]), as some may be at every round, unless the switch or the time was changed since: what each
/// batch did was counted in its own transaction, so that none is lost or told twice.
async fn tell_of_the_anonymised(db: &PgPool, clock: &Clock) -> sqlx::Result<()> {
    let some = "SELECT tickets_untold + requesters_untold > 0 FROM personal_data_retention";
    if !sqlx::query_scalar(some).fetch_one(db).await? {
        return Ok(());
    }
    let now = clock.now();
    let mut tx = db.begin().await?;
    let (tickets, requesters, told_at): (i64, i64, Option<OffsetDateTime>) = sqlx::query_as(
        "SELECT tickets_untold, requesters_untold, told_at FROM personal_data_retention FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await?;
    let done = AnonymisedByTime {
        tickets,
        requesters,
    };
    if done == AnonymisedByTime::default() || !is_told_again(told_at, now) {
        return Ok(());
    }
    sqlx::query(
        "UPDATE personal_data_retention SET tickets_untold = 0, requesters_untold = 0, told_at = $1",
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
