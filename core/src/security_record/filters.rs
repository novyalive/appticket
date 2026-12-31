//! What the activity record is filtered by (docs/domain-rules.md, "Security record"): the same filters
//! for the page and for the file, and the agents and the roles there are to choose among.

use serde::Serialize;
use sqlx::PgConnection;
use time::{Date, OffsetDateTime};
use utoipa::ToSchema;
use uuid::Uuid;

use super::categories::{Category, SyslogSeverity};
use super::{ByWhom, Concerns, Kind};
use crate::error::{Result, rule};
use crate::slas;
use crate::statistics::check_days;

/// Which entries are read: together, all the filters apply.
#[derive(Debug, Clone, Copy, Default)]
pub struct Filters {
    /// The first and the last day, both included, in the installation's time zone.
    pub from: Option<Date>,
    pub to: Option<Date>,
    pub by: Option<By>,
    pub concerns: Option<About>,
    pub kind: Option<Kind>,
    pub category: Option<Category>,
    pub severity: Option<SyslogSeverity>,
}

/// Who acted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    ThisAgent(Uuid),
    /// Whoever is of this sort, such as any agent.
    Any(ByWhom),
}

/// Whom or what an entry concerns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum About {
    /// This agent or this role, or whatever else has an identifier.
    This(Uuid),
    /// Whatever is of this sort, such as any role.
    Any(Concerns),
}

/// The [`Filters`] as [`filtering`] binds them.
pub(super) struct Bound {
    /// The first instant of the first day, and that of the day after the last.
    pub(super) from: Option<OffsetDateTime>,
    pub(super) end: Option<OffsetDateTime>,
    pub(super) by_agent: Option<Uuid>,
    pub(super) by_whom: Option<ByWhom>,
    pub(super) concerns_id: Option<Uuid>,
    pub(super) concerns: Option<Concerns>,
    pub(super) kind: Option<Kind>,
    pub(super) category: Option<Category>,
    /// The kinds of the severity asked for.
    pub(super) of_severity: Option<Vec<Kind>>,
}

impl Filters {
    /// Refuses days that make no period.
    pub(super) async fn bound(&self, db: &mut PgConnection) -> Result<Bound> {
        check_days(self.from, self.to)?;
        let zone = slas::installation_time_zone(db).await?;
        let after = match self.to.map(Date::next_day) {
            Some(None) => return rule("a period ends on a day that has another after it"),
            Some(after) => after,
            None => None,
        };
        let (by_agent, by_whom) = match self.by {
            Some(By::ThisAgent(agent)) => (Some(agent), None),
            Some(By::Any(whom)) => (None, Some(whom)),
            None => (None, None),
        };
        let (concerns_id, concerns) = match self.concerns {
            Some(About::This(id)) => (Some(id), None),
            Some(About::Any(concerns)) => (None, Some(concerns)),
            None => (None, None),
        };
        Ok(Bound {
            from: self.from.map(|day| zone.start_of(day)).transpose()?,
            end: after.map(|day| zone.start_of(day)).transpose()?,
            by_agent,
            by_whom,
            concerns_id,
            concerns,
            kind: self.kind,
            // A kind is of one category, whose entries an index finds.
            category: self.category.or(self.kind.map(Kind::category)),
            of_severity: self.severity.map(Kind::of_severity),
        })
    }
}

/// The SQL condition that an entry is among those of the [`Filters`], as [`filtering`] binds them.
/// Expands to a literal, to put into `concat!`.
macro_rules! entry_is_filtered {
    () => {
        "($1::timestamptz IS NULL OR at >= $1) AND ($2::timestamptz IS NULL OR at < $2)
         AND ($3::uuid IS NULL OR by_agent_id = $3) AND ($4::text IS NULL OR by_whom = $4)
         AND ($5::uuid IS NULL OR concerns_id = $5) AND ($6::text IS NULL OR concerns = $6)
         AND ($7::text IS NULL OR kind = $7) AND ($8::text IS NULL OR category = $8)
         AND ($9::text[] IS NULL OR kind = ANY($9))"
    };
}
pub(super) use entry_is_filtered;

/// A query with the parameters of `entry_is_filtered!` bound; its own start at `$10`.
///
/// It is planned each time it runs, not kept prepared on its connection, as those of the statistics:
/// one plan for any filters would use no index of any.
macro_rules! filtering {
    ($query:expr, $bound:expr) => {
        $query
            .bind($bound.from)
            .bind($bound.end)
            .bind($bound.by_agent)
            .bind($bound.by_whom)
            .bind($bound.concerns_id)
            .bind($bound.concerns)
            .bind($bound.kind)
            .bind($bound.category)
            .bind($bound.of_severity)
            .persistent(false)
    };
}
pub(super) use filtering;

/// The agents and the roles that the activity record can be filtered on.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecurityRecordChoices {
    /// By the name they have now, deactivated ones included.
    pub agents: Vec<SecurityRecordAgent>,
    /// By the name they have now, and the removed ones whose removal is in the record by the last they
    /// had.
    pub roles: Vec<SecurityRecordRole>,
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct SecurityRecordAgent {
    pub id: Uuid,
    pub name: String,
    pub deactivated: bool,
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct SecurityRecordRole {
    pub id: Uuid,
    pub name: String,
    pub removed: bool,
}

/// The agents and the roles there are to filter on, by name.
pub async fn choices(db: &mut PgConnection) -> Result<SecurityRecordChoices> {
    Ok(SecurityRecordChoices {
        agents: sqlx::query_as(
            "SELECT id, name, deactivated_at IS NOT NULL AS deactivated FROM agents
             ORDER BY lower(name), id",
        )
        .fetch_all(&mut *db)
        .await?,
        roles: sqlx::query_as(
            "SELECT id, name, removed FROM (
                 SELECT id, name, false AS removed FROM roles
                 UNION ALL
                 SELECT concerns_id, concerns_name, true FROM security_record
                 WHERE kind = 'role.removed' AND category = 'security'
             ) r ORDER BY lower(name), id",
        )
        .fetch_all(db)
        .await?,
    })
}
