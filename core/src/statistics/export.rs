//! The tickets opened in the period as a CSV file (docs/domain-rules.md, "Statistics"; ADR 0021): one
//! row for each, under the same rules as the page it comes from. Each time and each outcome is what the
//! page counts of the ticket.

use std::borrow::Cow;
use std::collections::HashMap;

use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;
use uuid::Uuid;

use super::times::{Change, Counters, Hours, TicketRow, counting_in, to_solution};
use super::{Asked, CountedFrom, Filters, Period, Reader, begin_read};
use crate::anonymising::customers::Numbered;
use crate::customer_access::CustomerAccess;
use crate::error::Result;
use crate::long_reads::{SHORTER, limit_each_query, next_row, or_took_too_long};
use crate::migrations;
use crate::parents::ticket_is_parent;
use crate::sentences::PerLanguage;
use crate::spreadsheet::{self, CsvFile, Language, Saved, as_text};
use crate::tickets::{Priority, TicketOrigin, TicketState, is_a_reply};
// `ticket_counts!` expands to the last.
use crate::topics::{self, TicketTopic, topic_or_under};
use crate::waiting::WaitingReason;
use crate::working_time::TimeZone;

/// The columns, the assignee's apart. They are named, as the values with a name of their own are, with
/// the words of the API whatever the agent's language, as the columns of an import are, so that what is
/// made out of one file in a spreadsheet holds for the next.
const COLUMNS: [&str; 22] = [
    "number",
    "title",
    "opened_at",
    "customer",
    "topic",
    "priority",
    "origin",
    "asset",
    "state",
    "first_response_at",
    "first_response_hours",
    "first_response_sla_hours",
    "first_response_outcome",
    "solution_at",
    "solution_hours",
    "solution_hours_without_waiting",
    "solution_sla_hours",
    "solution_due_at",
    "solution_outcome",
    "replies",
    "reopened",
    "priority_changed",
];

/// The last column, where there is one: only in a file filtered on an agent. Elsewhere it is left out
/// rather than empty, which would read as no ticket being assigned.
const ASSIGNEE: &str = "assignee";

/// The most characters of a customer's name in the name of a file.
const MAX_NAMED: usize = 60;

/// What an export of the statistics covers, for its entry in the security record (docs/domain-rules.md,
/// "Security record"): the period and what it was asked for with. A customer is there by its identifier
/// only; the topic and the agent also have the name of that moment, when there are any.
#[derive(Debug, Serialize)]
pub struct ExportCovered {
    #[serde(flatten)]
    period: Period,
    customer_id: Option<Uuid>,
    /// The customers it could tell of, by the access of the agent who made it; none when it is filtered
    /// on one of those, which says it already.
    customer_access: Option<CustomerAccess>,
    topic_id: Option<Uuid>,
    topic_path: Option<PerLanguage>,
    priority: Option<Priority>,
    origin: Option<TicketOrigin>,
    agent_id: Option<Uuid>,
    agent_name: Option<String>,
    hours: Hours,
    /// `true`, or none: whether it is the report for the customer.
    for_customer: Option<bool>,
    form: Form,
}

/// What the statistics are exported as.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
enum Form {
    /// The tickets, in a file that the core makes.
    Csv,
    /// The figures of the page, which the browser prints.
    Pdf,
}

/// A ticket of the file.
#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    number: i64,
    title: String,
    /// None also where the title is not to be told.
    anonymised_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
    customer_id: Uuid,
    customer: String,
    topic_id: Option<Uuid>,
    priority: Priority,
    origin: String,
    asset: Option<String>,
    state: String,
    version: Option<Uuid>,
    /// None on a ticket whose requester awaits no first response.
    replied_at: Option<OffsetDateTime>,
    first_response_given: Option<i64>,
    first_response_outcome: Option<String>,
    solved_at: Option<OffsetDateTime>,
    solution_given: Option<i64>,
    solution_due_at: Option<OffsetDateTime>,
    solution_outcome: Option<String>,
    replies: i64,
    reopened: bool,
    priority_changed: bool,
    /// None also when the file is not to say it.
    assignee: Option<String>,
}

impl Row {
    /// The ticket as it is told where times and deadlines are not. Every field is here, so that a new one
    /// does not compile until it is said which it is.
    fn without_times(self) -> Row {
        Row {
            id: self.id,
            number: self.number,
            title: self.title,
            anonymised_at: self.anonymised_at,
            created_at: self.created_at,
            customer_id: self.customer_id,
            customer: self.customer,
            topic_id: self.topic_id,
            priority: self.priority,
            origin: self.origin,
            asset: self.asset,
            state: self.state,
            version: self.version,
            replied_at: None,
            first_response_given: None,
            first_response_outcome: None,
            solved_at: None,
            solution_given: None,
            solution_due_at: None,
            solution_outcome: None,
            replies: self.replies,
            reopened: self.reopened,
            priority_changed: self.priority_changed,
            assignee: self.assignee,
        }
    }
}

/// A ticket with one of the changes of its state or waiting reason before its solution, if any.
#[derive(sqlx::FromRow)]
struct ChangeRow {
    #[sqlx(flatten)]
    ticket: Row,
    changed_at: Option<OffsetDateTime>,
    new_state: Option<TicketState>,
    new_waiting_reason: Option<WaitingReason>,
}

/// The SQL of the deadline of `$kind` that the ticket `t` is told with, `$9` being now: the last that did
/// not end as neither met nor missed, or else the last. It gives its time, its due instant and how it
/// ended, one past due and not ended counting as missed. Of one that had ended when the ticket last moved
/// to another customer it says what the ticket itself tells the agents of the customer it has now
/// ([`crate::ticket_deadlines::of_tickets`]): not the time, which the other customer's SLA gave, and
/// nothing at all when it ended as neither. Expands to a literal, to put into `concat!`.
macro_rules! last_deadline {
    ($kind:literal) => {
        concat!(
            "SELECT CASE WHEN since_the_move.it_ran THEN d.working_seconds END AS working_seconds,
                    d.due_at,
                    coalesce(d.outcome, CASE WHEN d.due_at < $9 THEN 'missed' END) AS outcome
             FROM ticket_deadlines d
             CROSS JOIN LATERAL (
                 SELECT d.ended_at IS NULL OR NOT EXISTS (
                     SELECT 1 FROM ticket_history h
                     WHERE h.ticket_id = t.id AND h.new_customer_id IS NOT NULL
                       AND h.changed_at >= d.ended_at) AS it_ran) since_the_move
             WHERE d.ticket_id = t.id
               AND (since_the_move.it_ran OR d.outcome IS DISTINCT FROM 'neither')
               AND d.kind = '",
            $kind,
            "' ORDER BY d.outcome IS NOT DISTINCT FROM 'neither', d.id DESC LIMIT 1"
        )
    };
}

/// How a file is made.
pub struct Making {
    /// The hours its times are counted in.
    pub hours: Hours,
    /// The language of who reads it.
    pub language: Language,
    /// Whether it goes to the customer it is filtered on: it then names no agent, and leaves empty the
    /// title of a parent ticket, which requesters never see and can name other customers, and the due
    /// instant of a deadline that has no outcome yet or that another customer's SLA gave.
    pub for_customer: bool,
    /// How long the database may take over the tickets before it gives the query up.
    pub for_the_database: std::time::Duration,
}

/// The file of the tickets opened in the period that the customer access and the filters leave, and what
/// it covers.
pub async fn tickets_file(
    db: &PgPool,
    reader: Reader<'_>,
    asked: Asked,
    filters: Filters,
    making: Making,
    now: OffsetDateTime,
) -> Result<(Saved, ExportCovered)> {
    let (mut tx, span) =
        begin_read(db, reader, asked, filters, CountedFrom::AlwaysKept, now).await?;
    let times_told = span.covered.times_told;
    // Never beside the times, from which those of each agent could be added up. They are left out only
    // of a file filtered on an agent, which `begin_read` refuses while figures per agent are off.
    // The route refuses that filter on a file for the customer: here it is only a guard.
    let with_assignee = !times_told && reader.sees_others() && !making.for_customer;
    limit_each_query(&mut tx, making.for_the_database).await?;
    // A ticket of the period can be replied to and resolved after it.
    let (hours, counters) = counting_in(&mut tx, making.hours, span.end.max(now)).await?;
    let mut file = File {
        topics: topics::by_id(&mut *tx).await?,
        states_since: migrations::state_changes_kept_since(&mut *tx).await?,
        priorities_since: migrations::priority_changes_kept_since(&mut *tx).await?,
        zone: span.zone,
        language: making.language,
        counters,
        times_told,
        with_assignee,
        csv: CsvFile::new(COLUMNS.into_iter().chain(with_assignee.then_some(ASSIGNEE)))?,
    };
    let query = sqlx::query_as(concat!(
        "SELECT s.*, e.changed_at, e.new_state, e.new_waiting_reason
         FROM (
             SELECT t.id, t.number, told.title, told.anonymised_at, t.created_at, t.customer_id, c.name AS customer,
                    t.topic_id, t.priority, t.origin, t.state,
                    t.sla_version_id AS version,
                    -- The first as the ticket lists them.
                    (SELECT a.name FROM ticket_assets l JOIN assets a ON a.id = l.asset_id
                     JOIN asset_kinds k ON k.id = a.kind_id
                     WHERE l.ticket_id = t.id ORDER BY lower(k.name), a.name, a.id LIMIT 1) AS asset,
                    CASE WHEN t.origin IN ('mail', 'portal') THEN
                        (SELECT min(m.created_at) FROM messages m WHERE m.ticket_id = t.id AND ",
        is_a_reply!("m"),
        ") END AS replied_at,
                    first.working_seconds AS first_response_given,
                    first.outcome AS first_response_outcome,
                    solved.id AS solution, solved.changed_at AS solved_at,
                    due.working_seconds AS solution_given,
                    -- Without its time, it is of another customer's SLA.
                    CASE WHEN NOT $11 OR (due.outcome IS NOT NULL AND due.working_seconds IS NOT NULL)
                         THEN due.due_at END AS solution_due_at,
                    due.outcome AS solution_outcome,
                    -- A reply to several key requesters is one, in a message each of the same instant.
                    (SELECT count(DISTINCT m.created_at) FROM messages m
                     WHERE m.ticket_id = t.id
                       AND (solved.id IS NULL OR m.created_at <= solved.changed_at) AND ",
        is_a_reply!("m"),
        ") AS replies,
                    EXISTS (SELECT 1 FROM ticket_history h
                            WHERE h.ticket_id = t.id AND h.old_state = 'resolved' AND ",
        still_open!("h.new_state"),
        ") AS reopened,
                    EXISTS (SELECT 1 FROM ticket_history h
                            WHERE h.ticket_id = t.id AND h.new_priority IS NOT NULL) AS priority_changed,
                    g.name AS assignee
             FROM tickets t JOIN customers c ON c.id = t.customer_id
             CROSS JOIN LATERAL (
                 SELECT CASE WHEN hidden THEN '' ELSE t.title END AS title,
                        CASE WHEN NOT hidden THEN t.anonymised_at END AS anonymised_at
                 FROM (SELECT $11 AND ",
        ticket_is_parent!(),
        " AS hidden) one) told
             LEFT JOIN agents g ON $10 AND g.id = t.assignee_id
             LEFT JOIN LATERAL (",
        last_deadline!("first_response"),
        ") first ON true
             LEFT JOIN LATERAL (",
        last_deadline!("solution"),
        ") due ON true
             LEFT JOIN LATERAL (SELECT h.id, h.changed_at FROM ticket_history h
                                WHERE h.ticket_id = t.id AND ",
        solution_stands!(),
        ") solved ON true
             WHERE t.created_at >= $7 AND t.created_at < $8 AND ",
        ticket_counts!(),
        ") s LEFT JOIN ticket_history e
             ON e.ticket_id = s.id AND e.id < s.solution
                AND (e.new_state IS NOT NULL OR e.new_waiting_reason IS NOT NULL)
         ORDER BY s.number, e.id"
    ));
    let mut rows = counting!(query, reader.access, filters)
        .bind(span.starts[0])
        .bind(span.end)
        .bind(now)
        .bind(with_assignee)
        .bind(making.for_customer)
        .fetch(&mut *tx);
    let mut ticket: Option<(Row, Vec<Change>)> = None;
    while let Some(row) = or_took_too_long(next_row::<ChangeRow>(&mut rows).await, SHORTER)? {
        let change = row.changed_at.map(|changed_at| Change {
            changed_at,
            new_state: row.new_state,
            new_waiting_reason: row.new_waiting_reason,
        });
        match &mut ticket {
            Some((ticket, changes)) if ticket.id == row.ticket.id => changes.extend(change),
            _ => {
                let next = (row.ticket, change.into_iter().collect());
                if let Some((before, changes)) = ticket.replace(next) {
                    file.write(before, &changes)?;
                }
            }
        }
    }
    drop(rows);
    if let Some((last, changes)) = ticket {
        file.write(last, &changes)?;
    }
    // A customer outside the access is not named, as one that does not exist.
    let customer = filters.customer.filter(|_| making.for_customer);
    let customer: Option<String> = match customer.filter(|id| reader.access.includes(*id)) {
        Some(id) => {
            sqlx::query_scalar("SELECT name FROM customers WHERE id = $1")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?
        }
        None => None,
    };
    let days = span.covered.period;
    let period = format!("{}_{}", days.from, days.to);
    let (counted, for_customer) = (hours.counted, making.for_customer);
    let covered = covered(
        &mut tx,
        reader,
        days,
        filters,
        counted,
        for_customer,
        Form::Csv,
    )
    .await?;
    tx.commit().await?;
    // Two files of one period differ by the hours their times are counted in. One without times says so,
    // as its empty columns would read as tickets that took none and had no deadline.
    let of_times = match hours.counted {
        _ if !times_told => "_without-times-and-deadlines",
        Hours::Sla => "",
        Hours::Clock => "_clock-hours",
    };
    // The one for a customer says whose it is, and is told from the agents' own.
    let for_customer = if making.for_customer {
        format!("_for-{}", in_a_file_name(customer.as_deref().unwrap_or("")))
    } else {
        String::new()
    };
    let file = Saved {
        name: format!("tickets_{period}{of_times}{for_customer}.csv"),
        content: vec![file.csv.content()?],
    };
    Ok((file, covered))
}

/// What a PDF of the figures of the page covers, which the browser prints. It is refused as the CSV file
/// asked for in the same way is.
pub async fn pdf_covered(
    db: &PgPool,
    reader: Reader<'_>,
    asked: Asked,
    filters: Filters,
    hours: Hours,
    for_customer: bool,
    now: OffsetDateTime,
) -> Result<ExportCovered> {
    let (mut tx, span) =
        begin_read(db, reader, asked, filters, CountedFrom::AlwaysKept, now).await?;
    let (hours, _) = counting_in(&mut tx, hours, span.end.max(now)).await?;
    let (days, counted) = (span.covered.period, hours.counted);
    let covered = covered(
        &mut tx,
        reader,
        days,
        filters,
        counted,
        for_customer,
        Form::Pdf,
    )
    .await?;
    tx.commit().await?;
    Ok(covered)
}

async fn covered(
    db: &mut PgConnection,
    reader: Reader<'_>,
    period: Period,
    filters: Filters,
    hours: Hours,
    for_customer: bool,
    form: Form,
) -> Result<ExportCovered> {
    let within = |customer| reader.access.includes(customer);
    let topic_path = match filters.topic {
        Some(id) => topics::by_id(&mut *db).await?.remove(&id),
        None => None,
    };
    let agent_name = match filters.agent {
        Some(id) => {
            sqlx::query_scalar("SELECT name FROM agents WHERE id = $1")
                .bind(id)
                .fetch_optional(db)
                .await?
        }
        None => None,
    };
    Ok(ExportCovered {
        period,
        customer_id: filters.customer,
        customer_access: (!filters.customer.is_some_and(within)).then(|| reader.access.clone()),
        topic_id: filters.topic,
        topic_path: topic_path.map(|topic| topic.path),
        priority: filters.priority,
        origin: filters.origin,
        agent_id: filters.agent,
        agent_name,
        hours,
        for_customer: for_customer.then_some(true),
        form,
    })
}

/// A customer's name as the name of a file has it, where every program takes it: its ASCII letters and
/// digits, without accents, and a hyphen for what stands between them. `the-customer` for a name of none.
fn in_a_file_name(name: &str) -> String {
    let plain: String = name.nfd().filter(|c| !is_combining_mark(*c)).collect();
    let words = plain.split(|c: char| !c.is_ascii_alphanumeric());
    let words: Vec<&str> = words.filter(|word| !word.is_empty()).collect();
    let mut named = words.join("-");
    named.truncate(MAX_NAMED);
    match named.trim_end_matches('-') {
        "" => "the-customer".into(),
        named => named.into(),
    }
}

/// The file as it is written.
struct File {
    topics: HashMap<Uuid, TicketTopic>,
    /// Since when the core keeps every change of a ticket's state, and of its priority.
    states_since: Option<OffsetDateTime>,
    priorities_since: Option<OffsetDateTime>,
    zone: TimeZone,
    language: Language,
    counters: Counters,
    /// Whether it says how long the tickets took and how their deadlines went: else those columns are
    /// empty, and so are the instants of its first response and of its solution, which beside that of
    /// its opening tell how long they took.
    times_told: bool,
    with_assignee: bool,
    csv: CsvFile,
}

impl File {
    /// Writes the row of `ticket`, whose state and waiting reason went through `changes` before its
    /// solution.
    fn write(&mut self, mut ticket: Row, changes: &[Change]) -> Result<()> {
        if !self.times_told {
            ticket = ticket.without_times();
        }
        let older_than =
            |since: Option<OffsetDateTime>| since.is_some_and(|since| ticket.created_at < since);
        // Its times are in no figure, though its instants are told where there are any.
        let before_history = older_than(self.states_since);
        let counted = |at: Option<OffsetDateTime>| {
            at.filter(|_| !before_history).map(|at| TicketRow {
                id: ticket.id,
                in_period: true,
                before_history,
                customer_id: ticket.customer_id,
                priority: ticket.priority,
                topic_id: ticket.topic_id,
                version: ticket.version,
                created_at: ticket.created_at,
                at,
            })
        };
        let wait = counted(ticket.replied_at).and_then(|ticket| self.counters.wait(&ticket));
        let solution = counted(ticket.solved_at)
            .and_then(|ticket| to_solution(ticket, changes, &mut self.counters));
        let instant = |at: Option<OffsetDateTime>| match at {
            Some(at) => spreadsheet::instant(&self.zone, at),
            None => Ok(String::new()),
        };
        let title = match ticket.anonymised_at {
            Some(at) => anonymised_on(self.language, self.zone.local(at)?.date()),
            None => as_text(&ticket.title),
        };
        let time = |time: Option<Duration>| self.hours(time.map(Duration::whole_seconds));
        let topic = ticket.topic_id.and_then(|id| self.topics.get(&id));
        let topic = topic.and_then(|topic| topic.path.get(self.language.tag()));
        let mut cells = vec![
            ticket.number.to_string(),
            title,
            instant(Some(ticket.created_at))?,
            as_text(&named(self.language, &ticket.customer)),
            as_text(topic.map_or("", String::as_str)),
            word_of(ticket.priority).to_owned(),
            ticket.origin,
            as_text(&named(self.language, ticket.asset.as_deref().unwrap_or(""))),
            ticket.state,
            instant(ticket.replied_at)?,
            time(wait),
            self.hours(ticket.first_response_given),
            ticket.first_response_outcome.unwrap_or_default(),
            instant(ticket.solved_at)?,
            time(solution.as_ref().map(|solution| solution.whole)),
            time(solution.as_ref().map(|solution| solution.worked_on)),
            self.hours(ticket.solution_given),
            instant(ticket.solution_due_at)?,
            ticket.solution_outcome.unwrap_or_default(),
            ticket.replies.to_string(),
            happened(ticket.reopened, before_history),
            happened(ticket.priority_changed, older_than(self.priorities_since)),
        ];
        if self.with_assignee {
            cells.push(as_text(ticket.assignee.as_deref().unwrap_or("")));
        }
        self.csv.write(&cells, "filter the tickets")
    }

    /// Seconds in hours, with the decimals that tell each second from the next.
    fn hours(&self, seconds: Option<i64>) -> String {
        let Some(seconds) = seconds else {
            return String::new();
        };
        let ten_thousandths = (seconds * 10_000 + 1_800) / 3_600;
        format!(
            "{}{}{:04}",
            ten_thousandths / 10_000,
            self.language.decimal_separator(),
            ten_thousandths % 10_000
        )
    }
}

/// What stands for the title of a ticket anonymised on `day`, in the language of whoever reads the file.
fn anonymised_on(language: Language, day: time::Date) -> String {
    match language {
        Language::En => format!("Anonymised on {day}"),
        Language::It => format!("Anonimizzato il {day}"),
    }
}

/// The name of a customer, a site or an asset, in the language of whoever reads the file when it was anonymised: the
/// database then has it in English, with a number.
fn named(language: Language, name: &str) -> Cow<'_, str> {
    match (language, Numbered::of(name)) {
        (Language::En, _) | (_, None) => Cow::Borrowed(name),
        (Language::It, Some((what, number))) => {
            let called = match what {
                Numbered::Customer => "Cliente anonimizzato",
                Numbered::Site => "Sede anonimizzata",
                Numbered::Asset => "Asset anonimizzato",
            };
            Cow::Owned(format!("{called} {number}"))
        }
    }
}

/// The API's word for `priority`.
fn word_of(priority: Priority) -> &'static str {
    match priority {
        Priority::Low => "low",
        Priority::Normal => "normal",
        Priority::High => "high",
        Priority::Urgent => "urgent",
    }
}

/// `yes`, or `no`, or nothing where a ticket is older than the record of such changes and has none in it:
/// it may have had one.
fn happened(recorded: bool, older_than_the_record: bool) -> String {
    match (recorded, older_than_the_record) {
        (true, _) => "yes",
        (false, false) => "no",
        (false, true) => "",
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_customer_is_named_in_a_file_name_by_plain_letters_and_digits() {
        for (name, named) in [
            ("Brightfield", "Brightfield"),
            ("  Città & Co. / Nord 2 ", "Citta-Co-Nord-2"),
            ("..\\\"x\"; y=1\r\n", "x-y-1"),
            ("Δέλτα", "the-customer"),
            ("", "the-customer"),
        ] {
            assert_eq!(in_a_file_name(name), named, "{name:?}");
        }
        assert_eq!(in_a_file_name(&"a".repeat(200)).len(), MAX_NAMED);
        assert_eq!(
            in_a_file_name(&format!("{} b", "a".repeat(59))),
            "a".repeat(59)
        );
    }
}
