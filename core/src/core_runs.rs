//! The core at work, as the activity record tells it (docs/domain-rules.md, "Security record"): its start
//! and its stop with its version, another version or new migrations, and the time in which it cannot reach
//! the database.
//!
//! # A stop that was none
//!
//! A core that starts has a row, which it says every [`BEAT`] that it is still at work in, and takes away as
//! it stops. One that is killed leaves it there: the next core finds it, and tells of it when it was not
//! seen for [`LOST_AFTER`], at its start or up to that long after it. It waits because the row alone does not
//! say whether the other has ended: where a second core runs beside the first, neither's start nor its stop
//! says anything of the other. When a core was last seen goes by the database's clock, the one they share,
//! and each is told of once, also when it was only held still and goes on.
//!
//! # The database out of reach
//!
//! Nothing can be recorded then. The core keeps in memory since when, says it in its own log, and writes
//! the two entries, of the beginning and of the end, once it reaches the database again. A core that ends
//! meanwhile takes that along: what is left is that it ended without stopping, and when it was last seen.

use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::clock::Clock;
use crate::connection_failure::{ConnectionFailure, of_no_answer};
use crate::faults::{Answered, EndedBy, FaultOf, Reason, is_a_fault};
use crate::security_record::{self, Concerned, Core, Recording, What, Written};

/// The version of this core.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// How often a core says that it is at work, which is also how often it looks whether the database answers.
pub const BEAT: Duration = Duration::from_secs(15);

/// How long the database has to answer.
const ANSWERS_WITHIN: Duration = Duration::from_secs(10);

/// How long a core that stops waits for the database to take its last entry.
const STOPS_WITHIN: Duration = Duration::from_secs(5);

/// How long a core that stops waits for all of that: a look at the database may be under way.
pub const STOPPING: Duration = Duration::from_secs(10);

/// How long after a core was last seen it is said to have ended: some beats, by the database's clock.
pub const LOST_AFTER: Duration = Duration::from_secs(120);

/// Tells of the migrations that `hd` has just applied, and, for a core that starts (`serves`), of a version
/// that is not the one before: once, whichever of several cores or commands comes first, and also when the
/// one that applied them ended before it could. `before` is the last migration the database had, and none
/// for a new one, which is no upgrade.
pub async fn upgraded(
    db: &PgPool,
    recording: Recording<'_>,
    version: &str,
    before: Option<i64>,
    serves: bool,
) -> sqlx::Result<()> {
    let mut tx = db.begin().await?;
    let (known, last_told) = sqlx::query_as::<_, (Option<String>, i64)>(
        "SELECT version, last_migration FROM installed_version FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await?;
    let mut migrations: Vec<i64> = sqlx::query_scalar(
        "SELECT version FROM _sqlx_migrations WHERE success AND version > $1 ORDER BY version",
    )
    .bind(before.map_or(last_told, |before| before.min(last_told)))
    .fetch_all(&mut *tx)
    .await?;
    if migrations.last().is_none_or(|last| *last <= last_told) {
        // Another one has told of them.
        migrations.clear();
    }
    let another = known.as_deref() != Some(version);
    if migrations.is_empty() && !(serves && another) {
        return Ok(());
    }
    let last = migrations.last().copied().unwrap_or(last_told);
    sqlx::query("UPDATE installed_version SET version = $1, last_migration = $2")
        .bind(version)
        .bind(last)
        .execute(&mut *tx)
        .await?;
    // A new help desk is no upgrade, nor is the first start of one whose version nobody has kept.
    let tells = before.is_some() && (!migrations.is_empty() || known.is_some());
    let entry = if tells {
        let what = What::CoreUpgraded {
            before: known.as_deref(),
            after: version,
            migrations: &migrations,
        };
        Some(security_record::write(&mut *tx, recording, what, &Concerned::Core).await?)
    } else {
        None
    };
    tx.commit().await?;
    security_record::log(entry);
    Ok(())
}

/// The database out of reach.
#[derive(Debug, Clone, Copy)]
struct OutOfReach {
    since: OffsetDateTime,
    attempts: i32,
    /// When it became a fault, and why the last attempt had failed then.
    began: Option<(OffsetDateTime, Reason)>,
}

/// This core at work, from its start to its stop.
pub struct Run {
    db: PgPool,
    clock: Clock,
    version: String,
    id: Uuid,
    out_of_reach: Option<OutOfReach>,
    /// Until when this core tells of no other that it is lost: after the database was out of reach, the
    /// others have had no way to say that they are at work either.
    trusts_the_others_until: Option<OffsetDateTime>,
}

impl Run {
    /// Tells that this core has started, and of those before it that ended without stopping.
    pub async fn start(db: PgPool, clock: Clock, version: &str) -> sqlx::Result<Run> {
        let run = Run {
            db,
            clock,
            version: version.to_owned(),
            id: Uuid::new_v4(),
            out_of_reach: None,
            trusts_the_others_until: None,
        };
        let mut tx = run.db.begin().await?;
        let mut entries = run.tell_of_the_lost(&mut tx).await?;
        run.seen(&mut tx).await?;
        entries.push(run.write(&mut tx, What::CoreStarted(run.as_core())).await?);
        tx.commit().await?;
        security_record::log(entries);
        Ok(run)
    }

    /// Beats every [`BEAT`] until `stop`, and then tells that this core has stopped.
    pub async fn until(mut self, stop: CancellationToken) {
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                () = tokio::time::sleep(BEAT) => self.beat().await,
            }
        }
        self.stop().await;
    }

    /// Says that this core is at work, and looks at the others and at whether the database answers.
    pub async fn beat(&mut self) {
        let asked = self.clock.now();
        let answered = tokio::time::timeout(ANSWERS_WITHIN, self.say_it_is_at_work()).await;
        let reason = match answered {
            Ok(Ok(entries)) => {
                security_record::log(entries);
                self.out_of_reach = None;
                return;
            }
            Ok(Err(error)) => {
                let reason = why(&error);
                tracing::warn!(%error, "the database does not answer the core");
                reason
            }
            Err(_) => {
                tracing::warn!("the database does not answer the core in time");
                ConnectionFailure::NoAnswer.into()
            }
        };
        let now = self.clock.now();
        let known = self.out_of_reach.get_or_insert(OutOfReach {
            since: asked,
            attempts: 0,
            began: None,
        });
        known.attempts = known.attempts.saturating_add(1);
        if known.began.is_none() && is_a_fault(known.attempts, known.since, now) {
            known.began = Some((now, reason));
            tracing::error!(
                since = %known.since,
                "the database cannot be reached: nobody can use the help desk, and nothing is recorded \
                 until it is back"
            );
        }
    }

    /// Tells that this core has stopped as it was asked to. When the database does not take that, the log
    /// says so, and the next core tells that this one ended without stopping.
    pub async fn stop(self) {
        let stopped = async || -> sqlx::Result<Vec<Written>> {
            let mut tx = self.db.begin().await?;
            let mut entries = self.tell_of_the_database(&mut tx).await?;
            sqlx::query("DELETE FROM core_runs WHERE id = $1")
                .bind(self.id)
                .execute(&mut *tx)
                .await?;
            entries.push(
                self.write(&mut tx, What::CoreStopped(self.as_core()))
                    .await?,
            );
            tx.commit().await?;
            Ok(entries)
        };
        let error = match tokio::time::timeout(STOPS_WITHIN, stopped()).await {
            Ok(Ok(entries)) => return security_record::log(entries),
            Ok(Err(error)) => error.to_string(),
            Err(_) => "no answer in time".to_owned(),
        };
        tracing::warn!(
            error,
            "recording that the core stops did not work: the next one will say that it ended without stopping"
        );
    }

    fn as_core(&self) -> Core<'_> {
        Core {
            id: self.id,
            version: &self.version,
        }
    }

    async fn write(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        what: What<'_>,
    ) -> sqlx::Result<Written> {
        let recording = Recording::core(&self.clock);
        security_record::write(&mut **tx, recording, what, &Concerned::Core).await
    }

    async fn say_it_is_at_work(&mut self) -> sqlx::Result<Vec<Written>> {
        let now = self.clock.now();
        if self.out_of_reach.is_some() {
            self.trusts_the_others_until = Some(now + LOST_AFTER);
        }
        let mut tx = self.db.begin().await?;
        let mut entries = self.tell_of_the_database(&mut tx).await?;
        self.seen(&mut tx).await?;
        if self.trusts_the_others_until.is_none_or(|until| now > until) {
            self.trusts_the_others_until = None;
            entries.extend(self.tell_of_the_lost(&mut tx).await?);
        }
        tx.commit().await?;
        Ok(entries)
    }

    /// Keeps that this core is at work now, by the database's clock.
    async fn seen(&self, tx: &mut Transaction<'_, Postgres>) -> sqlx::Result<()> {
        sqlx::query(
            "INSERT INTO core_runs (id, version, last_seen_at) VALUES ($1, $2, now())
             ON CONFLICT (id) DO UPDATE SET last_seen_at = now()",
        )
        .bind(self.id)
        .bind(&self.version)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// The entries of the cores that ended without stopping: each is told by one core, once.
    async fn tell_of_the_lost(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> sqlx::Result<Vec<Written>> {
        // Those told of long ago do not go on any more, and one whose row is held is at work.
        sqlx::query(
            "DELETE FROM core_runs
             WHERE id IN (
                 SELECT id FROM core_runs
                 WHERE id <> $1 AND told_as_lost AND last_seen_at < now() - interval '30 days'
                 FOR UPDATE SKIP LOCKED)",
        )
        .bind(self.id)
        .execute(&mut **tx)
        .await?;
        let lost: Vec<(Uuid, String, OffsetDateTime)> = sqlx::query_as(
            "UPDATE core_runs SET told_as_lost = true
             WHERE id IN (
                 SELECT id FROM core_runs
                 WHERE id <> $1 AND NOT told_as_lost
                   AND last_seen_at < now() - make_interval(secs => $2)
                 FOR UPDATE SKIP LOCKED)
             RETURNING id, version, last_seen_at",
        )
        .bind(self.id)
        .bind(LOST_AFTER.as_secs_f64())
        .fetch_all(&mut **tx)
        .await?;
        let mut entries = Vec::with_capacity(lost.len());
        for (id, version, last_seen_at) in lost {
            let core = Core {
                id,
                version: &version,
            };
            let what = What::CoreStoppedUnexpectedly { core, last_seen_at };
            entries.push(self.write(tx, what).await?);
        }
        Ok(entries)
    }

    /// The entries of the time in which the database was out of reach, if it was a fault: the first dated
    /// when it began. Of several cores that found it so, one tells of it.
    async fn tell_of_the_database(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> sqlx::Result<Vec<Written>> {
        let Some(OutOfReach {
            since,
            began: Some((began, reason)),
            ..
        }) = self.out_of_reach
        else {
            return Ok(Vec::new());
        };
        // Whoever comes second waits here, and then finds the entries of the first.
        sqlx::query("SELECT FROM installed_version FOR UPDATE")
            .execute(&mut **tx)
            .await?;
        let told: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM security_record
                 WHERE category = 'operation' AND kind = 'database.fault_ended' AND at >= $1)",
        )
        .bind(since)
        .fetch_one(&mut **tx)
        .await?;
        if told {
            return Ok(Vec::new());
        }
        let (of, recording) = (FaultOf::Database, Recording::core(&self.clock));
        let (what, concerned) = (What::FaultBegan { of, since, reason }, &Concerned::Database);
        let first = security_record::write_late(began, &mut **tx, recording, what, concerned);
        let first = first.await?;
        let what = What::FaultEnded {
            of,
            since,
            until: self.clock.now(),
            by: EndedBy::WorksAgain,
        };
        let last = security_record::write(&mut **tx, recording, what, concerned).await?;
        Ok(vec![first, last])
    }
}

/// Why the database did not do what it was asked.
fn why(error: &sqlx::Error) -> Reason {
    match error {
        // Class 28 of PostgreSQL's codes: the user or the password.
        sqlx::Error::Database(refused) => match refused.code().as_deref() {
            Some(code) if code.starts_with("28") => Answered::CredentialsRefused.into(),
            _ => Answered::ServerRefused.into(),
        },
        sqlx::Error::PoolTimedOut => ConnectionFailure::NoAnswer.into(),
        other => of_no_answer(other).into(),
    }
}
