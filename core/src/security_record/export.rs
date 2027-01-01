//! The activity record as a CSV file (docs/domain-rules.md, "Security record"): the entries that the
//! filters leave, all of them, written as the file of the statistics is and within the same limits.

use std::collections::HashMap;

use serde::Serialize;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::categories::{Category, SyslogSeverity};
use super::filters::{About, By, Filters, choices, entry_is_filtered, filtering};
use super::{ByWhom, Concerns, Exported, Kind, SecurityRecordEntry};
use crate::error::Result;
use crate::long_reads::{SHORTER, limit_each_query, next_row, one_moment, or_took_too_long};
use crate::slas::{self, written_day};
use crate::spreadsheet::{self, CsvFile, Language, Saved, as_text};
use crate::working_time::TimeZone;

/// The columns, named with the words of the API as an entry has them.
const COLUMNS: [&str; 17] = [
    "at",
    "category",
    "severity",
    "kind",
    "by_whom",
    "by_name",
    "by_agent_id",
    "address",
    "concerns",
    "concerns_name",
    "concerns_id",
    "sign_in_method",
    "refused_for",
    "known_browser",
    "before",
    "after",
    "id",
];

/// What an export of the record covered, for its entry: the filters it was asked for with. Agents and
/// roles have the name of that moment, when there are any.
#[derive(Debug, Default, Serialize)]
pub struct RecordCovered {
    from: Option<String>,
    to: Option<String>,
    by_agent_id: Option<Uuid>,
    by_name: Option<String>,
    by_whom: Option<ByWhom>,
    concerns_id: Option<Uuid>,
    concerns_name: Option<String>,
    concerns: Option<Concerns>,
    kind: Option<Kind>,
    category: Option<Category>,
    severity: Option<SyslogSeverity>,
}

/// The file of the entries that `filters` leave, the most recent first, and what it covers.
/// `for_the_database` is how long that may take over them before it gives the query up.
pub async fn file(
    db: &PgPool,
    filters: &Filters,
    language: Language,
    for_the_database: std::time::Duration,
) -> Result<(Saved, Exported)> {
    let mut tx = one_moment(db).await?;
    let bound = filters.bound(&mut tx).await?;
    limit_each_query(&mut tx, for_the_database).await?;
    let words = Words {
        zone: slas::installation_time_zone(&mut *tx).await?,
        language,
        customers: sqlx::query_as("SELECT id, name FROM customers")
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect(),
    };
    let mut csv = CsvFile::new(COLUMNS)?;
    let query = sqlx::query_as(concat!(
        "SELECT ",
        entry_columns!(),
        " FROM security_record WHERE ",
        entry_is_filtered!(),
        " ORDER BY at DESC, id DESC"
    ));
    let mut entries = filtering!(query, bound).fetch(&mut *tx);
    while let Some(entry) = or_took_too_long(next_row(&mut entries).await, SHORTER)? {
        csv.write(&words.cells(entry)?, "filter the entries")?;
    }
    drop(entries);
    let covered = covered(&mut tx, filters).await?;
    tx.commit().await?;
    let period = match (&covered.from, &covered.to) {
        (None, None) => String::new(),
        (Some(from), None) => format!("_from-{from}"),
        (None, Some(to)) => format!("_to-{to}"),
        (Some(from), Some(to)) => format!("_{from}_{to}"),
    };
    let file = Saved {
        name: format!("security-record{period}.csv"),
        content: vec![csv.content()?],
    };
    Ok((file, Exported::Record(covered)))
}

/// The filters as the entry of the export holds them.
async fn covered(db: &mut PgConnection, filters: &Filters) -> Result<RecordCovered> {
    let mut covered = RecordCovered {
        from: filters.from.map(written_day),
        to: filters.to.map(written_day),
        kind: filters.kind,
        category: filters.category,
        severity: filters.severity,
        ..RecordCovered::default()
    };
    match filters.by {
        Some(By::ThisAgent(agent)) => covered.by_agent_id = Some(agent),
        Some(By::Any(whom)) => covered.by_whom = Some(whom),
        None => {}
    }
    match filters.concerns {
        Some(About::This(id)) => covered.concerns_id = Some(id),
        Some(About::Any(concerns)) => covered.concerns = Some(concerns),
        None => {}
    }
    if covered.by_agent_id.is_some() || covered.concerns_id.is_some() {
        let choices = choices(db).await?;
        let agents = choices
            .agents
            .into_iter()
            .map(|agent| (agent.id, agent.name));
        let roles = choices.roles.into_iter().map(|role| (role.id, role.name));
        let agents: HashMap<Uuid, String> = agents.collect();
        let roles: HashMap<Uuid, String> = roles.collect();
        let name = |id: Uuid| agents.get(&id).or_else(|| roles.get(&id)).cloned();
        covered.by_name = covered.by_agent_id.and_then(name);
        covered.concerns_name = covered.concerns_id.and_then(name);
    }
    Ok(covered)
}

/// What the cells are told with.
struct Words {
    zone: TimeZone,
    language: Language,
    /// The customers by the name they have now.
    customers: HashMap<Uuid, String>,
}

impl Words {
    fn cells(&self, entry: SecurityRecordEntry) -> Result<[String; COLUMNS.len()]> {
        let id = |id: Option<Uuid>| id.map(|id| id.to_string()).unwrap_or_default();
        let name = |name: Option<String>| as_text(name.as_deref().unwrap_or(""));
        Ok([
            spreadsheet::instant(&self.zone, entry.at)?,
            word(entry.category)?,
            word(entry.severity)?,
            word(entry.kind)?,
            word(entry.by_whom)?,
            name(entry.by_name),
            id(entry.by_agent_id),
            entry.address.unwrap_or_default(),
            word(entry.concerns)?,
            name(entry.concerns_name),
            id(entry.concerns_id),
            word(entry.sign_in_method)?,
            word(entry.refused_for)?,
            word(entry.known_browser)?,
            as_text(&self.values(entry.before)),
            as_text(&self.values(entry.after)),
            entry.id.to_string(),
        ])
    }

    /// The values of an entry by their names in the API, `name: value`, but for a customer, who is named
    /// instead of its identifier, unless it is no longer there. What could be read in another way is in
    /// quotation marks ([`quoted`]).
    fn values(&self, values: Option<Value>) -> String {
        let Some(Value::Object(values)) = values else {
            return String::new();
        };
        let told = values.iter().map(|(name, value)| {
            let (name, value) = match (name.as_str(), value) {
                ("customer_id", id) => ("customer", self.customer(id)),
                ("customer_access", access) => ("customer_access", self.customer_access(access)),
                ("topic_path", path) => (
                    "topic_path",
                    // Of the filters of an export, the path in each language; of a change of a ticket's
                    // topic, the one the entry names it by, alone.
                    plain(
                        path.get(self.language.tag())
                            .or(path.get("en"))
                            .unwrap_or(path),
                    ),
                ),
                (name, value) => (name, plain(value)),
            };
            format!("{name}: {value}")
        });
        told.collect::<Vec<_>>().join("; ")
    }

    fn customer(&self, id: &Value) -> String {
        let id = plain(id);
        let known = id.parse().ok().and_then(|id| self.customers.get(&id));
        match known {
            // As what else stands in the place of a name.
            Some(name) if matches!(name.as_str(), "all" | "none") || is_id(name) => in_quotes(name),
            Some(name) => quoted(name),
            None => id,
        }
    }

    fn customer_access(&self, access: &Value) -> String {
        match access["customer_ids"].as_array() {
            Some(ids) if ids.is_empty() => "none".into(),
            Some(ids) => {
                let named = ids.iter().map(|id| self.customer(id));
                named.collect::<Vec<_>>().join(", ")
            }
            None => plain(&access["kind"]),
        }
    }
}

fn is_id(text: &str) -> bool {
    Uuid::parse_str(text).is_ok()
}

/// `text` among the other values of a cell: in quotation marks, those in it doubled, when it is empty, has
/// one, has what ends a value or an item of a list, or starts or ends with a blank.
fn quoted(text: &str) -> String {
    let ends_a_value = |c: char| matches!(c, ';' | ',' | '"') || c.is_control();
    if text.is_empty() || text.trim() != text || text.contains(ends_a_value) {
        in_quotes(text)
    } else {
        text.to_owned()
    }
}

fn in_quotes(text: &str) -> String {
    format!("\"{}\"", text.replace('"', "\"\""))
}

/// A word of the API as it writes it; nothing for none.
fn word(value: impl Serialize) -> Result<String> {
    Ok(plain(&serde_json::to_value(value)?))
}

/// A value without the signs of JSON, but for texts that need them ([`quoted`]): a list with commas, and
/// nothing for none. One that has values of its own has them in round brackets.
fn plain(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => quoted(text),
        Value::Array(values) => values.iter().map(plain).collect::<Vec<_>>().join(", "),
        Value::Object(values) => {
            let told = values.iter().map(|(name, value)| match value {
                Value::String(text) if text.contains(['(', ')']) => {
                    format!("{name}: {}", in_quotes(text))
                }
                value => format!("{name}: {}", plain(value)),
            });
            format!("({})", told.collect::<Vec<_>>().join(", "))
        }
        other => other.to_string(),
    }
}
