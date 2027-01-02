//! What was there when a number was shown, for a change of many rows that the agent confirms after seeing how
//! many they are: those that came since are not among them.
//!
//! No time and no identifier of the rows tells it. The clocks of two replicas differ, several rows have the same
//! instant, and a row can be written before the number is read and saved only after: it was not counted, though
//! whatever it is ordered by comes before. PostgreSQL itself says which transactions a statement saw the work of,
//! its snapshot, and each row says which one wrote it. So the statement that counts gives its snapshot too, the
//! agent's confirmation carries it back, and the change asks it about each row.

use std::fmt;
use std::str::FromStr;

use sqlx::PgPool;

/// Which transactions' work a statement saw, as `pg_current_snapshot()` writes it: the first one still under way,
/// the first one not begun yet, and those under way between the two. It says nothing of any row, so that one made
/// up lets nobody reach more than what they can without it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot(String);

impl Snapshot {
    /// Whether it tells of transactions that the database has not come to yet: it is then of before the database
    /// went back, as when a backup is restored, and would count what came since among what was there.
    pub async fn is_ahead_of(&self, db: &PgPool) -> sqlx::Result<bool> {
        sqlx::query_scalar(
            "SELECT pg_snapshot_xmax($1::text::pg_snapshot) > pg_snapshot_xmax(pg_current_snapshot())",
        )
        .bind(&self.0)
        .fetch_one(db)
        .await
    }
}

impl fmt::Display for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Snapshot {
    type Err = ();

    /// Only what PostgreSQL would read, so that nothing else gets to it as an error of the database.
    fn from_str(written: &str) -> Result<Snapshot, ()> {
        let transaction = |id: &str| {
            let digits = !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit());
            id.parse::<u64>().ok().filter(|_| digits).ok_or(())
        };
        let mut parts = written.split(':');
        let (Some(first), Some(end), Some(between), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(());
        };
        let (first, end) = (transaction(first)?, transaction(end)?);
        if first == 0 || end < first {
            return Err(());
        }
        let mut from = first;
        for id in between.split(',').filter(|_| !between.is_empty()) {
            let id = transaction(id)?;
            if !(from..end).contains(&id) {
                return Err(());
            }
            from = id;
        }
        Ok(Snapshot(written.to_owned()))
    }
}

/// The SQL condition that the row `$row` was there, as it is now, in the snapshot of the parameter `$snapshot`.
/// Expands to a literal, to put into `concat!`.
///
/// A row that was changed since counts as one that came since. A row keeps the last 32 bits of its
/// transaction's number, and the snapshot has all 64: the others are those of the latest number with such an end
/// that was given already. Of a transaction with savepoints a row can have a number that the snapshot does not
/// list: what is asked about here is not written after one.
macro_rules! there_in_snapshot {
    ($row:literal, $snapshot:literal) => {
        concat!(
            "pg_visible_in_snapshot(
                 ((SELECT pg_snapshot_xmax(pg_current_snapshot())::text::bigint)
                  - ((SELECT pg_snapshot_xmax(pg_current_snapshot())::text::bigint) - ",
            $row,
            ".xmin::text::bigint) % 4294967296)::text::xid8, ",
            $snapshot,
            "::text::pg_snapshot)"
        )
    };
}
pub(crate) use there_in_snapshot;

#[cfg(test)]
mod tests {
    use super::*;

    /// PostgreSQL reads every snapshot that is read here, and what it gives as one is read.
    #[sqlx::test]
    async fn a_snapshot_is_one_that_the_database_reads(db: PgPool) {
        let now: String = sqlx::query_scalar("SELECT pg_current_snapshot()::text")
            .fetch_one(&db)
            .await
            .unwrap();
        for written in [
            "1:1:",
            "10:20:",
            "10:20:10,14,19",
            "10:20:14,14",
            "1:18446744073709551615:",
            &now,
        ] {
            let snapshot: Snapshot = written.parse().unwrap();
            let read: bool = sqlx::query_scalar("SELECT pg_input_is_valid($1, 'pg_snapshot')")
                .bind(snapshot.to_string())
                .fetch_one(&db)
                .await
                .unwrap();
            assert!(read, "{written}");
        }
        for written in [
            "",
            "10",
            "10:20",
            "10:20:30:40",
            "0:5:",
            "20:10:",
            "10:20:9",
            "10:20:20",
            "10:20:14,12",
            "10:20:14,",
            "10:20:,14",
            "-1:20:",
            "+1:20:",
            "1:18446744073709551616:",
            "a:b:c",
            "10:20:\0",
        ] {
            assert!(written.parse::<Snapshot>().is_err(), "{written:?}");
        }
    }
}
