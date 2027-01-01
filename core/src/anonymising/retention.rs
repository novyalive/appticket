//! Whether and when closed tickets, departed requesters and discarded messages are anonymised by themselves
//! (docs/domain-rules.md, "Anonymising"; ADR 0022): the two switches and their times, what they concern, and the SQL
//! conditions that say whose time has passed. The run that does it is [`super::by_time`]; until the guided step after
//! an upgrade is confirmed ([`super::upgrade_step`]) neither switch changes.
//!
//! A time has passed by the core's clock and by the database's. It counts from what was written at the closing or the
//! departure, by the one clock that dated it: no other was written down.

use std::fmt;

use serde::{Deserialize, Serialize};
use sqlx::{PgExecutor, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::clock::Clock;
use crate::error::{Error, Result, rule};
use crate::roles::Permission;
use crate::security_record::retention::in_months;
use crate::security_record::{self, Concerned, Recording, What};

/// What only who manages the personal data of every customer does, as its refusals say it.
pub const CHANGE: &str = "change whether and when personal data is anonymised by itself";

/// Whether tickets and requesters are anonymised by themselves, and after how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct PersonalDataRetention {
    /// Whether they are: from the start in a new installation, and not until somebody turns it on in one that
    /// was upgraded.
    pub on: bool,
    /// The retention time in calendar months, from 1 to 120, 12 unless it was changed: of a ticket since it was
    /// closed, and of a requester since they departed. It passes on the same day and hour, by UTC, so many
    /// months later, or on the last day of a month that has no such day.
    pub months: i32,
    /// Whether nothing is anonymised all the same until somebody confirms it, by turning it on: it is on only
    /// because a new installation starts so, and there are tickets or requesters older than that, put there from
    /// elsewhere, as from a backup. A shorter time, whose numbers are confirmed too, ends it as well, and turning it
    /// off does.
    pub waits_to_be_confirmed: bool,
}

/// Whether discarded messages are anonymised by themselves, and after how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct DiscardedMessagesRetention {
    /// Whether they are, as `on` of tickets and requesters says.
    pub on: bool,
    /// The retention time in days of 24 hours since a message was discarded, from 1 to 365, 30 unless it was changed.
    pub days: i32,
    /// Whether none is all the same until somebody confirms it, as `waits_to_be_confirmed` of tickets and
    /// requesters says: there are messages that were discarded before the installation was made.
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
#[derive(Debug, Clone, Copy, Deserialize, ToSchema)]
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

/// How many tickets and requesters a retention time concerns at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct PersonalDataConcerned {
    /// The closed tickets whose retention time would have passed, and which still have their texts.
    pub tickets: i64,
    /// The requesters who departed that long ago, with no ticket that keeps its texts and no message waiting in
    /// the inbox.
    pub requesters: i64,
}

/// What of anonymising discarded messages is to change, as [`ChangePersonalDataRetention`] says it of tickets and
/// requesters.
#[derive(Debug, Clone, Copy, Default, Deserialize, ToSchema)]
pub struct ChangeDiscardedMessagesRetention {
    /// Whether discarded messages are anonymised by themselves from now on. Without it, as they are.
    pub on: Option<bool>,
    /// The retention time, in days, from 1 to 365. Without it, the one there is.
    pub days: Option<i32>,
    /// To turn it on, also when it is on and waits to be confirmed, or for a shorter time than now: how whoever asks
    /// knows that it is set, and how many they know that the change concerns. Not needed to turn it off nor for a
    /// longer time.
    pub confirmed: Option<DiscardedMessagesConfirmed>,
}

/// What whoever confirms a change of it was shown: when it is not so any more, nothing changes.
#[derive(Debug, Clone, Copy, Deserialize, ToSchema)]
pub struct DiscardedMessagesConfirmed {
    /// Whether it was on, before the change, as `GET /api/admin/personal-data/retention` says.
    pub on: bool,
    /// The retention time in days there was, before the change, as the same says.
    pub days: i32,
    /// The discarded messages that the change concerns at once, as
    /// `GET /api/admin/personal-data/discarded-messages/{days}` says of the time there is to be.
    pub messages: i64,
}

/// How many discarded messages a retention time concerns at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct DiscardedMessagesConcerned {
    /// Those whose retention time would have passed, and which still have their texts.
    pub messages: i64,
}

/// One of the two switches, each with a time of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Switch {
    TicketsAndRequesters,
    DiscardedMessages,
}

/// How one of them is set, with its time in its own unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
struct Set {
    on: bool,
    time: i32,
    waits: bool,
}

impl From<Set> for PersonalDataRetention {
    fn from(set: Set) -> PersonalDataRetention {
        PersonalDataRetention {
            on: set.on,
            months: set.time,
            waits_to_be_confirmed: set.waits,
        }
    }
}

impl From<Set> for DiscardedMessagesRetention {
    fn from(set: Set) -> DiscardedMessagesRetention {
        DiscardedMessagesRetention {
            on: set.on,
            days: set.time,
            waits_to_be_confirmed: set.waits,
        }
    }
}

/// What a time of one of them concerns at once: nothing of what is the other's.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Numbers {
    pub(super) tickets: i64,
    pub(super) requesters: i64,
    pub(super) messages: i64,
}

/// What of one of them is to change, as it is asked.
#[derive(Debug, Clone, Copy)]
struct Asked {
    on: Option<bool>,
    time: Option<i32>,
    confirmed: Option<Confirmed>,
}

/// What whoever confirms it was shown: whether it was on, its time, and what the change concerns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Confirmed {
    on: bool,
    time: i32,
    concerned: Numbers,
}

impl From<ChangePersonalDataRetention> for Asked {
    fn from(asked: ChangePersonalDataRetention) -> Asked {
        Asked {
            on: asked.on,
            time: asked.months,
            confirmed: asked.confirmed.map(|shown| Confirmed {
                on: shown.on,
                time: shown.months,
                concerned: Numbers {
                    tickets: shown.tickets,
                    requesters: shown.requesters,
                    messages: 0,
                },
            }),
        }
    }
}

impl From<ChangeDiscardedMessagesRetention> for Asked {
    fn from(asked: ChangeDiscardedMessagesRetention) -> Asked {
        Asked {
            on: asked.on,
            time: asked.days,
            confirmed: asked.confirmed.map(|shown| Confirmed {
                on: shown.on,
                time: shown.days,
                concerned: Numbers {
                    messages: shown.messages,
                    ..Numbers::default()
                },
            }),
        }
    }
}

/// How anonymising by itself is set: both switches, and what an upgrade left to do.
#[derive(Debug, Clone, Copy)]
pub struct PersonalDataSet {
    pub tickets_and_requesters: PersonalDataRetention,
    pub discarded_messages: DiscardedMessagesRetention,
    /// Whether nothing is removed by itself, whatever the two say, until the guided step is confirmed.
    pub upgrade_step_due: bool,
    /// Whether the originals of e-mails still stored are being removed.
    pub removes_originals: bool,
    /// Since when none is left, once they were removed.
    pub originals_removed_at: Option<OffsetDateTime>,
}

/// Why a switch or a time was not changed: what was confirmed is not how it is set, or not what it concerns.
#[derive(Debug)]
struct NotConfirmed {
    of: Switch,
    now: Set,
    after: Set,
    concerned: Numbers,
}

impl fmt::Display for NotConfirmed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let NotConfirmed {
            of,
            now,
            after: Set { on, time, .. },
            concerned:
                Numbers {
                    tickets,
                    requesters,
                    messages,
                },
        } = self;
        let when = if *on { "" } else { ", once it is turned on" };
        let (what, these) = match of {
            Switch::TicketsAndRequesters => (
                "the closed tickets and the departed requesters that are older are anonymised",
                format!("{tickets} and {requesters}"),
            ),
            Switch::DiscardedMessages => (
                "the messages discarded before are anonymised",
                messages.to_string(),
            ),
        };
        write!(
            f,
            "nothing was changed: it is {}, with a retention time of {}; with one of {} {what}{when} ({these} at \
             this moment), which cannot be undone; to confirm it, send those numbers in confirmed, with on and {} \
             as they are now",
            if now.on { "on" } else { "off" },
            of.in_words(now.time),
            of.in_words(*time),
            of.unit()
        )
    }
}

/// The SQL condition that anonymising tickets and requesters is on by default alone and there is something older than
/// that. It may read every ticket. Expands to a literal, to put into `concat!`.
macro_rules! waits {
    () => {
        "(default_since IS NOT NULL
          AND (EXISTS (SELECT 1 FROM tickets WHERE created_at < default_since)
               OR EXISTS (SELECT 1 FROM requesters WHERE created_at < default_since)))"
    };
}
pub(super) use waits;

/// The same of anonymising the discarded messages: there are some that were discarded before. Expands to a literal, to
/// put into `concat!`.
macro_rules! discarded_wait {
    () => {
        "(discarded_default_since IS NOT NULL
          AND EXISTS (SELECT 1 FROM messages
                      WHERE discarded_at < discarded_default_since AND anonymised_at IS NULL))"
    };
}
pub(super) use discarded_wait;

/// The SQL condition that nothing is removed by itself until the guided step is confirmed: in an installation that was
/// upgraded, and in one into which e-mails with their originals were loaded since, as from an older one. Expands to a
/// literal, to put into `concat!`.
macro_rules! upgrade_step_due {
    () => {
        "(upgrade_step_due
          OR (NOT removes_originals AND EXISTS (SELECT 1 FROM messages WHERE raw IS NOT NULL)))"
    };
}
pub(super) use upgrade_step_due;

/// The SQL condition that the retention time of what began at `$since` has passed: `$1` is the time, in months,
/// and `$2` the core's instant. Expands to a literal, to put into `concat!`.
macro_rules! passed {
    ($since:literal) => {
        concat!("retention_passed(", $since, ", $1, least($2, now()))")
    };
}
pub(super) use passed;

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
pub(super) use due_ticket;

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
pub(super) use due_requester;

/// The SQL condition that the message `m` is to be anonymised: it was discarded `$1` days before the core's instant
/// `$2`. A message is discarded once, and never comes back. Expands to a literal, to put into `concat!`.
macro_rules! due_message {
    () => {
        "(m.discarded_at <= least($2, now()) - make_interval(hours => 24 * $1) AND m.anonymised_at IS NULL)"
    };
}
pub(super) use due_message;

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

/// How it is set now.
pub async fn current(db: impl PgExecutor<'_>) -> Result<PersonalDataSet> {
    let (on, months, waits, discarded_on, days, discarded_wait, due, removes, removed_at) =
        sqlx::query_as(concat!(
            "SELECT anonymises, months, ",
            waits!(),
            ", anonymises_discarded, discarded_days, ",
            discarded_wait!(),
            ", ",
            upgrade_step_due!(),
            ", removes_originals, originals_removed_at FROM personal_data_retention"
        ))
        .fetch_one(db)
        .await?;
    Ok(PersonalDataSet {
        tickets_and_requesters: PersonalDataRetention {
            on,
            months,
            waits_to_be_confirmed: waits,
        },
        discarded_messages: DiscardedMessagesRetention {
            on: discarded_on,
            days,
            waits_to_be_confirmed: discarded_wait,
        },
        upgrade_step_due: due,
        removes_originals: removes,
        originals_removed_at: removed_at,
    })
}

/// The retention time alone.
pub(crate) async fn months(db: impl PgExecutor<'_>) -> Result<i32> {
    let months = "SELECT months FROM personal_data_retention";
    Ok(sqlx::query_scalar(months).fetch_one(db).await?)
}

/// Turns both on by default in a new help desk's database, as [`crate::migrations::apply`] makes it: since now, by
/// the earlier of the two clocks, as tickets are dated by the core's and requesters by the database's. That the guided
/// step is not to be done the migration has said already. Of several cores that start at once the first does it.
pub(crate) async fn on_from_the_start(db: &PgPool, clock: &Clock) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE personal_data_retention
         SET anonymises = true, default_since = least($1, now()),
             anonymises_discarded = true, discarded_default_since = least($1, now())
         WHERE NOT anonymises",
    )
    .bind(clock.now())
    .execute(db)
    .await?;
    Ok(())
}

impl Switch {
    /// The shortest and the longest time; the database holds them too.
    fn limits(self) -> std::ops::RangeInclusive<i32> {
        match self {
            Switch::TicketsAndRequesters => 1..=120,
            Switch::DiscardedMessages => 1..=365,
        }
    }

    fn unit(self) -> &'static str {
        match self {
            Switch::TicketsAndRequesters => "months",
            Switch::DiscardedMessages => "days",
        }
    }

    fn in_words(self, time: i32) -> String {
        match self {
            Switch::TicketsAndRequesters => in_months(time),
            Switch::DiscardedMessages => in_days(time),
        }
    }

    fn check(self, time: i32) -> Result<()> {
        if self.limits().contains(&time) {
            return Ok(());
        }
        let of = match self {
            Switch::TicketsAndRequesters => "tickets and requesters",
            Switch::DiscardedMessages => "discarded messages",
        };
        let (limits, unit) = (self.limits(), self.unit());
        let (shortest, longest) = (limits.start(), limits.end());
        rule(format!(
            "the retention time of {of} is from {shortest} to {longest} {unit}"
        ))
    }

    /// Holds the row that says both, which ends a batch under way first, and reads how this one is set.
    async fn hold(self, tx: &mut Transaction<'_, Postgres>) -> Result<Set> {
        let query = match self {
            Switch::TicketsAndRequesters => concat!(
                "SELECT anonymises AS on, months AS time, ",
                waits!(),
                " AS waits FROM personal_data_retention FOR UPDATE"
            ),
            Switch::DiscardedMessages => concat!(
                "SELECT anonymises_discarded AS on, discarded_days AS time, ",
                discarded_wait!(),
                " AS waits FROM personal_data_retention FOR UPDATE"
            ),
        };
        Ok(sqlx::query_as(query).fetch_one(&mut **tx).await?)
    }

    /// What a time of `time` concerns at `now`, in the whole help desk.
    async fn concerned(
        self,
        db: impl PgExecutor<'_>,
        time: i32,
        now: OffsetDateTime,
    ) -> Result<Numbers> {
        self.check(time)?;
        let query = match self {
            Switch::TicketsAndRequesters => concat!(
                "SELECT (SELECT count(*) FROM tickets t WHERE ",
                due_ticket!(),
                "), (SELECT count(*) FROM requesters r WHERE ",
                due_requester!(),
                "), 0::bigint"
            ),
            Switch::DiscardedMessages => concat!(
                "SELECT 0::bigint, 0::bigint, count(*) FROM messages m WHERE ",
                due_message!()
            ),
        };
        let (tickets, requesters, messages) = sqlx::query_as(query)
            .bind(time)
            .bind(now)
            .persistent(false)
            .fetch_one(db)
            .await?;
        Ok(Numbers {
            tickets,
            requesters,
            messages,
        })
    }

    /// Writes how it is set from now on: by nobody's choice any more, unless `by_default`. What the next run does is
    /// told by an entry of its own, however lately there was another.
    async fn write(
        self,
        tx: &mut Transaction<'_, Postgres>,
        Set { on, time, .. }: Set,
        by_default: bool,
    ) -> Result<()> {
        let query = match self {
            Switch::TicketsAndRequesters => {
                "UPDATE personal_data_retention
                 SET anonymises = $1, months = $2, default_since = CASE WHEN $3 THEN default_since END,
                     told_at = NULL"
            }
            Switch::DiscardedMessages => {
                "UPDATE personal_data_retention
                 SET anonymises_discarded = $1, discarded_days = $2,
                     discarded_default_since = CASE WHEN $3 THEN discarded_default_since END, told_at = NULL"
            }
        };
        sqlx::query(query)
            .bind(on)
            .bind(time)
            .bind(by_default)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }
}

/// A retention time as a sentence says it.
pub(crate) fn in_days(days: i32) -> String {
    format!("{days} {}", if days == 1 { "day" } else { "days" })
}

/// What a retention time of `months` concerns at `now`, in the whole help desk.
pub async fn concerned(
    db: impl PgExecutor<'_>,
    months: i32,
    now: OffsetDateTime,
) -> Result<PersonalDataConcerned> {
    let of = Switch::TicketsAndRequesters;
    let concerned = of.concerned(db, months, now).await?;
    Ok(PersonalDataConcerned {
        tickets: concerned.tickets,
        requesters: concerned.requesters,
    })
}

/// How many discarded messages one of `days` concerns at `now`.
pub async fn discarded_concerned(
    db: impl PgExecutor<'_>,
    days: i32,
    now: OffsetDateTime,
) -> Result<DiscardedMessagesConcerned> {
    let of = Switch::DiscardedMessages;
    let messages = of.concerned(db, days, now).await?.messages;
    Ok(DiscardedMessagesConcerned { messages })
}

/// Refuses a time out of its limits that somebody chooses in the guided step.
pub(super) fn check_chosen(months: Option<i32>, days: Option<i32>) -> Result<()> {
    if let Some(months) = months {
        Switch::TicketsAndRequesters.check(months)?;
    }
    if let Some(days) = days {
        Switch::DiscardedMessages.check(days)?;
    }
    Ok(())
}

/// What the two times that somebody chooses in the guided step concern together, none for a switch that stays off.
pub(super) async fn chosen_concern(
    tx: &mut Transaction<'_, Postgres>,
    months: Option<i32>,
    days: Option<i32>,
    now: OffsetDateTime,
) -> Result<Numbers> {
    let mut all = Numbers::default();
    if let Some(months) = months {
        all = Switch::TicketsAndRequesters
            .concerned(&mut **tx, months, now)
            .await?;
    }
    if let Some(days) = days {
        let of = Switch::DiscardedMessages;
        all.messages = of.concerned(&mut **tx, days, now).await?.messages;
    }
    Ok(all)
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

/// Changes what is `asked` of anonymising tickets and requesters ([`change_one`]).
pub async fn change(
    db: &PgPool,
    recording: Recording<'_>,
    asked: ChangePersonalDataRetention,
) -> Result<()> {
    change_one(db, recording, Switch::TicketsAndRequesters, asked.into()).await
}

/// Changes what is `asked` of anonymising the discarded messages ([`change_one`]).
pub async fn change_discarded(
    db: &PgPool,
    recording: Recording<'_>,
    asked: ChangeDiscardedMessagesRetention,
) -> Result<()> {
    change_one(db, recording, Switch::DiscardedMessages, asked.into()).await
}

/// Changes what is `asked` of one switch and its time, and nothing else, with the entry of the change; as they are
/// already changes nothing and has none. Turning it on, also to confirm it while it waits for that, and a shorter
/// time take `confirmed`: with none, or with other numbers than those of now, nothing changes. Turning it off and a
/// longer time never do. What is confirmed of a switch or a time that are others by now changes nothing either,
/// whatever it asks. Until the guided step after an upgrade is done neither changes: that is where they are chosen.
/// The caller checks the agent's role and access, which are looked at again here once nothing else is changing them.
async fn change_one(db: &PgPool, recording: Recording<'_>, of: Switch, asked: Asked) -> Result<()> {
    recording.by.require_agent(CHANGE)?;
    if let Some(time) = asked.time {
        of.check(time)?;
    }
    let mut tx = db.begin().await?;
    // Whether they still may, as it may have waited.
    let needs = Permission::ManagePersonalData;
    crate::agents::require_still(&mut tx, recording.by, needs, CHANGE).await?;
    // A batch under way ends first. Nobody else reads this row under a lock, so it is held while it counts.
    let before = of.hold(&mut tx).await?;
    if super::upgrade_step::is_due(&mut *tx).await? {
        return Err(Error::UpgradeStepDue);
    }
    let on = asked.on.unwrap_or(before.on);
    let time = asked.time.unwrap_or(before.time);
    let turned_on = asked.on == Some(true) && (!before.on || before.waits);
    let confirms = turned_on || time < before.time;
    let after = Set {
        on,
        time,
        waits: on && before.waits && !confirms,
    };
    let was_otherwise = asked
        .confirmed
        .is_some_and(|shown| (shown.on, shown.time) != (before.on, before.time));
    if after == before && !was_otherwise {
        return Ok(());
    }
    if confirms || was_otherwise {
        let concerned = of.concerned(&mut *tx, time, recording.clock.now()).await?;
        let of_now = Confirmed {
            on: before.on,
            time: before.time,
            concerned,
        };
        if asked.confirmed != Some(of_now) {
            let why = NotConfirmed {
                of,
                now: before,
                after,
                concerned,
            };
            return Err(Error::AnonymisingNotConfirmed(why.to_string()));
        }
    }
    of.write(&mut tx, after, on && !confirms).await?;
    let what = match of {
        Switch::TicketsAndRequesters => What::PersonalDataRetentionChanged {
            before: before.into(),
            after: after.into(),
        },
        Switch::DiscardedMessages => What::DiscardedMessagesRetentionChanged {
            before: before.into(),
            after: after.into(),
        },
    };
    security_record::record_and_commit(tx, recording, what, &Concerned::PersonalData).await
}
