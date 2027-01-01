//! Reads that can go through many rows, as those of the statistics and of the files the core makes: all of
//! one moment, each query held to a time, and the rows taken as they come.

use futures_util::{Stream, TryStreamExt};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use tokio::task::coop::consume_budget;

use crate::error::{Error, Result, rule};

/// How the database says that it gave up a query over its time limit.
pub const GIVEN_UP: &str = "57014";

/// A transaction whose reads are all of one moment, and which joins without parallel hash tables:
/// over years of tickets one that the parallel workers share takes more shared memory than a container
/// gives the database unless told to, 64 MB, and the read would fail. Each worker can still make its own.
pub async fn one_moment(db: &PgPool) -> Result<Transaction<'static, Postgres>> {
    let mut tx = db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL enable_parallel_hash = off")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// How long the database may take over each query of the transaction from here on.
pub async fn limit_each_query(
    tx: &mut PgConnection,
    limit: std::time::Duration,
) -> sqlx::Result<()> {
    // As SET LOCAL, which takes no parameter.
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(limit.as_millis().to_string())
        .execute(tx)
        .await?;
    Ok(())
}

/// The next of the `rows` of a file; none after the last. The file is refused when the database gives the
/// query up.
pub async fn next_row<T>(
    rows: &mut (impl Stream<Item = sqlx::Result<T>> + Unpin),
) -> Result<Option<T>> {
    let row = match rows.try_next().await {
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some(GIVEN_UP) => {
            return took_too_long();
        }
        row => row?,
    };
    // Rows that are there already do not make the task wait: it lets others run every so many.
    consume_budget().await;
    Ok(row)
}

/// `read`, refused as [`next_row`] refuses when it ended as the database gave a query up: for what reads in many
/// queries, each held to [`limit_each_query`].
pub fn or_took_too_long<T>(read: Result<T>) -> Result<T> {
    let given_up = matches!(&read, Err(Error::Internal(why)) if matches!(
        why.downcast_ref(),
        Some(sqlx::Error::Database(e)) if e.code().as_deref() == Some(GIVEN_UP)
    ));
    if given_up { took_too_long() } else { read }
}

/// The refusal of a file that is given up as it takes too long.
pub fn took_too_long<T>() -> Result<T> {
    rule(
        "the file took longer to make than the help desk waits for one: try again, with a shorter \
         period or a filter",
    )
}
