//! The guided step of an installation that was upgraded (docs/domain-rules.md, "Anonymising"; ADR 0022): nothing is
//! removed by itself there until somebody who manages personal data has read how much there is, chosen the two times,
//! or to leave a switch off, and confirmed it. The run ([`super::by_time`]) then goes by what they chose, and
//! removes the originals of e-mails still stored, which the core no longer stores nor reads.

use serde::{Deserialize, Serialize};
use sqlx::{PgExecutor, PgPool};
use utoipa::ToSchema;

use super::retention::{self, CHANGE, Numbers, upgrade_step_due};
use crate::error::{Error, Result};
use crate::roles::Permission;
use crate::security_record::{self, Concerned, Recording, What};

/// Whether the guided step is to be done, and what it says of the originals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema, sqlx::FromRow)]
pub struct UpgradeStep {
    /// Whether nothing is removed by itself until it is confirmed: after an upgrade, and once e-mails with their
    /// originals are loaded from an older installation.
    pub due: bool,
    /// How many e-mails have their original still stored.
    pub originals: i64,
    /// About how much room these take in the database, in bytes.
    pub originals_bytes: i64,
    /// How many of them are of a message that could not be read, whose whole content is only there.
    pub originals_unreadable: i64,
}

/// What somebody chooses in the guided step, and the numbers they were shown.
#[derive(Debug, Clone, Copy, Deserialize, ToSchema)]
pub struct ConfirmUpgradeStep {
    /// The retention time of closed tickets and departed requesters, from 1 to 120 months, to have them anonymised by
    /// themselves. Without it they are not.
    pub months: Option<i32>,
    /// The retention time of discarded messages, from 1 to 365 days, to have them anonymised by themselves. Without it
    /// they are not.
    pub days: Option<i32>,
    pub confirmed: UpgradeStepConfirmed,
}

/// What whoever confirms the guided step was shown: when something else would go by now, nothing changes.
#[derive(Debug, Clone, Copy, Deserialize, ToSchema)]
pub struct UpgradeStepConfirmed {
    /// The closed tickets concerned at once, as `GET /api/admin/personal-data/retention/{months}` says. Of a switch
    /// left off the numbers are not looked at.
    pub tickets: i64,
    /// The departed requesters, as the same says.
    pub requesters: i64,
    /// The discarded messages, as `GET /api/admin/personal-data/discarded-messages/{days}` says.
    pub messages: i64,
    /// The originals still stored, as `GET /api/admin/personal-data/upgrade-step` says.
    pub originals: i64,
}

/// How both switches and their times are, for the entry of the step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct Choice {
    on: bool,
    retention_months: i32,
    discarded_on: bool,
    discarded_retention_days: i32,
}

/// Whether it is still to be done.
pub(super) async fn is_due(db: impl PgExecutor<'_>) -> Result<bool> {
    let due = concat!(
        "SELECT ",
        upgrade_step_due!(),
        " FROM personal_data_retention"
    );
    Ok(sqlx::query_scalar(due).fetch_one(db).await?)
}

/// Whether it is to be done, and what it says of the originals: their sizes are read, and not the originals.
pub async fn read(db: impl PgExecutor<'_>) -> Result<UpgradeStep> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        upgrade_step_due!(),
        " AS due, count(raw) AS originals, coalesce(sum(pg_column_size(raw)), 0)::bigint AS originals_bytes,
                count(raw) FILTER (WHERE text_not_kept->>'why' = 'unreadable') AS originals_unreadable
         FROM personal_data_retention LEFT JOIN messages ON raw IS NOT NULL
         GROUP BY personal_data_retention.only_one"
    ))
    .fetch_one(db)
    .await?)
}

/// How many originals are still stored.
pub async fn originals_left(db: impl PgExecutor<'_>) -> Result<i64> {
    let left = "SELECT count(*) FROM messages WHERE raw IS NOT NULL";
    Ok(sqlx::query_scalar(left).fetch_one(db).await?)
}

/// Does the step as it is `asked`, once: both switches and times are as chosen from then on, and the originals begin
/// to be removed. Nothing changes when what goes at once is not what was confirmed, nor when somebody else did it
/// meanwhile. The caller checks the agent's role and access, which are looked at again here.
pub async fn confirm(
    db: &PgPool,
    recording: Recording<'_>,
    asked: ConfirmUpgradeStep,
) -> Result<()> {
    recording.by.require_agent(CHANGE)?;
    let ConfirmUpgradeStep {
        months,
        days,
        confirmed,
    } = asked;
    retention::check_chosen(months, days)?;
    let mut tx = db.begin().await?;
    let needs = Permission::ManagePersonalData;
    crate::agents::require_still(&mut tx, recording.by, needs, CHANGE).await?;
    let before: Choice = sqlx::query_as(
        "SELECT anonymises AS on, months AS retention_months, anonymises_discarded AS discarded_on,
                discarded_days AS discarded_retention_days
         FROM personal_data_retention FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await?;
    if !is_due(&mut *tx).await? {
        return Err(Error::UpgradeStepDone);
    }
    let now = recording.clock.now();
    let concerned = retention::chosen_concern(&mut tx, months, days, now).await?;
    let originals = originals_left(&mut *tx).await?;
    let shown = Numbers {
        tickets: months.map_or(0, |_| confirmed.tickets),
        requesters: months.map_or(0, |_| confirmed.requesters),
        messages: days.map_or(0, |_| confirmed.messages),
    };
    if (shown, confirmed.originals) != (concerned, originals) {
        let Numbers {
            tickets,
            requesters,
            messages,
        } = concerned;
        return Err(Error::AnonymisingNotConfirmed(format!(
            "nothing was changed: what was chosen concerns at this moment {tickets} closed tickets, {requesters} \
             departed requesters, {messages} discarded messages and {originals} stored originals of e-mails, which \
             goes for good; to confirm it, send those numbers in confirmed"
        )));
    }
    let after: Choice = sqlx::query_as(
        "UPDATE personal_data_retention
         SET anonymises = $1::integer IS NOT NULL, months = coalesce($1, months), default_since = NULL,
             anonymises_discarded = $2::integer IS NOT NULL, discarded_days = coalesce($2, discarded_days),
             discarded_default_since = NULL,
             upgrade_step_due = false, removes_originals = $3, told_at = NULL
         RETURNING anonymises AS on, months AS retention_months, anonymises_discarded AS discarded_on,
                   discarded_days AS discarded_retention_days",
    )
    .bind(months)
    .bind(days)
    .bind(originals > 0)
    .fetch_one(&mut *tx)
    .await?;
    let what = What::UpgradeStepConfirmed {
        before,
        after,
        originals,
    };
    security_record::record_and_commit(tx, recording, what, &Concerned::PersonalData).await
}
