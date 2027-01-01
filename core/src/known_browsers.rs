//! The browsers an agent has signed in with (docs/domain-rules.md, "Signing in"): a completed sign-in with
//! a password marks the browser, for that agent, with a random value in a cookie, kept here as a hash. It
//! only says which count a failed sign-in goes in ([`crate::sign_in_limits`]), and lets nobody in.

use sqlx::{PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::auth::token_hash;

/// Name of the cookie that carries the marks of a browser.
pub const COOKIE: &str = "hd_known_browser";

/// How long a browser stays known after the agent's last sign-in there.
pub const LASTS: Duration = Duration::days(90);

/// How many agents a browser is known for at once: one more takes the place of the one who signed in there
/// the longest ago. It bounds the cookie, and the work that an invented one asks for.
const MOST_AGENTS: usize = 10;

/// How many browsers an agent has at once, the latest they signed in from: a script that signs in without
/// keeping the cookie makes one each time.
const MOST_BROWSERS: i64 = 50;

/// What stands between two marks in the cookie.
const BETWEEN: char = '.';

/// The marks of a browser as its cookie has them, one for each agent who signed in there, the latest first.
/// Whether one is true is for the database to say.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Marks(Vec<String>);

impl Marks {
    /// Those in the value of the cookie, when there is one; no more are read than it is ever given.
    pub fn read(cookie: Option<&str>) -> Marks {
        let marks = cookie.into_iter().flat_map(|value| value.split(BETWEEN));
        Marks(marks.take(MOST_AGENTS).map(str::to_owned).collect())
    }

    /// The value of the cookie.
    pub fn written(&self) -> String {
        self.0.join(&BETWEEN.to_string())
    }

    fn hashes(&self) -> Vec<Vec<u8>> {
        self.0.iter().map(|mark| token_hash(mark)).collect()
    }
}

/// The known browser that `marks` make of a browser for the agent with `email`, by its identifier, which stays
/// the same while it is known. `None` without a mark of theirs: none, one of another agent, one that has ended
/// or one made up, and also when no agent has that address. Whichever it is, the database is asked the same.
pub async fn known_to(
    db: &PgPool,
    email: &str,
    marks: &Marks,
    now: OffsetDateTime,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "SELECT k.id FROM agent_known_browsers k JOIN agents a ON a.id = k.agent_id
         WHERE k.mark_hash = ANY($1) AND k.signed_in_at > $2 AND a.email = $3
         ORDER BY k.signed_in_at DESC, k.id LIMIT 1",
    )
    .bind(marks.hashes())
    .bind(now - LASTS)
    .bind(email.trim().to_lowercase())
    .fetch_optional(db)
    .await
}

/// Marks the browser that has `marks` as one of `agent`, whom `tx` holds and who signs in there at `now`.
/// The mark is a new one at every sign-in, so that one somebody else had a copy of, or put there, serves no
/// more. Returns the marks the browser has from now on: this one, then those of other agents that still hold.
pub async fn mark(
    tx: &mut PgConnection,
    agent: Uuid,
    marks: &Marks,
    now: OffsetDateTime,
) -> sqlx::Result<Marks> {
    let hashes = marks.hashes();
    let of_others: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT mark_hash FROM agent_known_browsers
         WHERE mark_hash = ANY($1) AND signed_in_at > $2 AND agent_id <> $3",
    )
    .bind(&hashes)
    .bind(now - LASTS)
    .bind(agent)
    .fetch_all(&mut *tx)
    .await?;

    let mark = crate::secret::random();
    let renewed = sqlx::query(
        "UPDATE agent_known_browsers SET mark_hash = $1, signed_in_at = $2
         WHERE id = (SELECT id FROM agent_known_browsers
                     WHERE mark_hash = ANY($3) AND signed_in_at > $4 AND agent_id = $5
                     ORDER BY signed_in_at DESC, id LIMIT 1)",
    )
    .bind(token_hash(&mark))
    .bind(now)
    .bind(&hashes)
    .bind(now - LASTS)
    .bind(agent)
    .execute(&mut *tx)
    .await?;
    if renewed.rows_affected() == 0 {
        sqlx::query(
            "INSERT INTO agent_known_browsers (id, agent_id, mark_hash, signed_in_at)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::new_v4())
        .bind(agent)
        .bind(token_hash(&mark))
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM agent_known_browsers WHERE id IN (
                 SELECT id FROM agent_known_browsers WHERE agent_id = $1
                 ORDER BY signed_in_at DESC, id OFFSET $2)",
        )
        .bind(agent)
        .bind(MOST_BROWSERS)
        .execute(&mut *tx)
        .await?;
    }
    let others = (marks.0.iter().zip(&hashes))
        .filter(|(_, hash)| of_others.contains(hash))
        .map(|(mark, _)| mark.clone());
    Ok(Marks(
        std::iter::once(mark)
            .chain(others)
            .take(MOST_AGENTS)
            .collect(),
    ))
}

/// A known browser set aside while its agent changes their password there.
#[derive(sqlx::FromRow)]
pub struct Kept {
    id: Uuid,
    agent_id: Uuid,
    mark_hash: Vec<u8>,
    signed_in_at: OffsetDateTime,
}

/// The known browser that `marks` make of a browser for `agent`, whom `tx` holds, to be put back
/// ([`put_back`]) once their password has changed: the database ends them all then (migration 0109). One
/// whose time has passed comes back as it was, and is known no more than before.
pub async fn set_aside(
    tx: &mut PgConnection,
    agent: Uuid,
    marks: &Marks,
) -> sqlx::Result<Option<Kept>> {
    sqlx::query_as(
        "SELECT id, agent_id, mark_hash, signed_in_at FROM agent_known_browsers
         WHERE mark_hash = ANY($1) AND agent_id = $2
         ORDER BY signed_in_at DESC, id LIMIT 1",
    )
    .bind(marks.hashes())
    .bind(agent)
    .fetch_optional(tx)
    .await
}

/// Puts back what [`set_aside`] gave: its time goes on from the last sign-in there.
pub async fn put_back(tx: &mut PgConnection, kept: Option<Kept>) -> sqlx::Result<()> {
    let Some(kept) = kept else { return Ok(()) };
    sqlx::query(
        "INSERT INTO agent_known_browsers (id, agent_id, mark_hash, signed_in_at)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(kept.id)
    .bind(kept.agent_id)
    .bind(kept.mark_hash)
    .bind(kept.signed_in_at)
    .execute(tx)
    .await?;
    Ok(())
}

/// Deletes those whose time has passed; rows another request holds go with a later call. A failure is only
/// logged.
pub async fn forget_ended(db: &PgPool, now: OffsetDateTime) {
    let deleted = sqlx::query(
        "DELETE FROM agent_known_browsers WHERE id IN (
             SELECT id FROM agent_known_browsers WHERE signed_in_at <= $1
             LIMIT 1000 FOR UPDATE SKIP LOCKED)",
    )
    .bind(now - LASTS)
    .execute(db)
    .await;
    if let Err(error) = deleted {
        tracing::warn!(%error, "deleting the browsers known no more");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The time of the `n`th sign-in of a test.
    fn at(n: i64) -> OffsetDateTime {
        crate::auth::tests::now() + Duration::seconds(n)
    }

    /// Signs `agent` in at the `n`th time, in the browser that has `marks`.
    async fn signs_in(db: &PgPool, agent: Uuid, marks: &Marks, n: i64) -> Marks {
        let mut tx = db.begin().await.unwrap();
        let marks = mark(&mut tx, agent, marks, at(n)).await.unwrap();
        tx.commit().await.unwrap();
        marks
    }

    async fn known(db: &PgPool, n: usize, marks: &Marks) -> bool {
        known_to(db, &email(n), marks, at(100))
            .await
            .unwrap()
            .is_some()
    }

    fn email(n: usize) -> String {
        format!("agent{n}@northgate.test")
    }

    /// An eleventh agent takes the place of the one who signed in the longest ago, so that the cookie has an
    /// end; whoever signs in again is the latest, and the marks that hold no more make room.
    #[sqlx::test]
    async fn a_browser_is_known_for_the_ten_agents_who_signed_in_last(db: PgPool) {
        let mut agents = Vec::new();
        for n in 0..11 {
            agents.push(crate::testing::agent(&db, &email(n)).await);
        }
        let mut marks = Marks::default();
        for (n, agent) in agents[..10].iter().enumerate() {
            marks = signs_in(&db, *agent, &marks, n as i64).await;
        }
        marks = signs_in(&db, agents[0], &marks, 10).await;
        marks = signs_in(&db, agents[10], &marks, 11).await;
        for n in 0..11 {
            assert_eq!(known(&db, n, &marks).await, n != 1, "{n}");
        }
        let cookie = marks.written();
        assert_eq!(cookie.len(), 10 * 64 + 9);
        assert_eq!(Marks::read(Some(&cookie)), marks);

        crate::testing::deactivate(&db, agents[5]).await.unwrap();
        marks = signs_in(&db, agents[1], &marks, 12).await;
        for n in 0..11 {
            assert_eq!(known(&db, n, &marks).await, n != 5, "{n}");
        }
    }

    /// An agent's fifty-first browser takes the place of the one they signed in from the longest ago.
    #[sqlx::test]
    async fn an_agent_has_the_fifty_browsers_they_signed_in_from_last(db: PgPool) {
        let agent = crate::testing::agent(&db, &email(0)).await;
        let another = crate::testing::agent(&db, &email(1)).await;
        let others = signs_in(&db, another, &Marks::default(), 0).await;
        let mut browsers = Vec::new();
        for n in 0..50 {
            browsers.push(signs_in(&db, agent, &Marks::default(), n).await);
        }
        browsers[0] = signs_in(&db, agent, &browsers[0], 50).await;
        browsers.push(signs_in(&db, agent, &Marks::default(), 51).await);
        for (n, marks) in browsers.iter().enumerate() {
            assert_eq!(known(&db, 0, marks).await, n != 1, "{n}");
        }
        assert!(known(&db, 1, &others).await);
    }

    /// Those whose time has passed are deleted, and the others stay.
    #[sqlx::test]
    async fn browsers_known_no_more_are_deleted(db: PgPool) {
        let agent = crate::testing::agent(&db, &email(0)).await;
        signs_in(&db, agent, &Marks::default(), 0).await;
        let later = signs_in(&db, agent, &Marks::default(), 1).await;
        forget_ended(&db, at(0) + LASTS).await;
        let left: Vec<OffsetDateTime> =
            sqlx::query_scalar("SELECT signed_in_at FROM agent_known_browsers")
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(left, [at(1)]);
        assert!(known(&db, 0, &later).await);
    }
}
