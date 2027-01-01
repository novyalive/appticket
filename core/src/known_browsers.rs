//! The browsers an agent has signed in with (docs/domain-rules.md, "Signing in"): a completed sign-in with
//! a password marks the browser, for that agent, with a random value in a cookie, kept here as a hash. It
//! only says which count a failed sign-in goes in ([`crate::sign_in_limits`]), and lets nobody in.

use sqlx::{PgConnection, PgExecutor, PgPool};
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

/// How many browsers an agent has at once. A script that signs in without keeping the cookie makes one each
/// time, so those signed in from only once are the first to go: a browser the agent comes back to before
/// they have signed in from fifty others stays known from then on.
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

/// A known browser of an agent, as it is kept.
#[derive(sqlx::FromRow)]
struct KnownBrowser {
    /// Stays while the browser is known, whatever its mark.
    id: Uuid,
    agent_id: Uuid,
    mark_hash: Vec<u8>,
    signed_in_at: OffsetDateTime,
    /// Whether the agent has come back to it, and signed in there more than once.
    signed_in_again: bool,
}

impl KnownBrowser {
    fn holds(&self, now: OffsetDateTime) -> bool {
        self.signed_in_at > now - LASTS
    }

    /// Keeps it as it is now, in `tx`, which holds its agent.
    async fn keep(&self, tx: &mut PgConnection) -> sqlx::Result<()> {
        sqlx::query(
            "INSERT INTO agent_known_browsers
                 (id, agent_id, mark_hash, signed_in_at, signed_in_again)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (id) DO UPDATE
             SET mark_hash = excluded.mark_hash, signed_in_at = excluded.signed_in_at,
                 signed_in_again = excluded.signed_in_again",
        )
        .bind(self.id)
        .bind(self.agent_id)
        .bind(&self.mark_hash)
        .bind(self.signed_in_at)
        .bind(self.signed_in_again)
        .execute(tx)
        .await?;
        Ok(())
    }
}

/// One that a mark of a browser makes known, and to whom.
#[derive(sqlx::FromRow)]
pub struct OfMark {
    /// The agent's address now.
    email: String,
    #[sqlx(flatten)]
    browser: KnownBrowser,
}

/// The browser that has `marks`, as each of their agents knows it, the latest who signed in there first; also
/// where its time has passed and it is not deleted yet. It is asked by the marks alone, so that what the
/// database does for it depends on nothing but what was sent.
async fn of_marks(db: impl PgExecutor<'_>, marks: &Marks) -> sqlx::Result<Vec<OfMark>> {
    sqlx::query_as(
        "SELECT k.id, k.agent_id, a.email, k.mark_hash, k.signed_in_at, k.signed_in_again
         FROM agent_known_browsers k JOIN agents a ON a.id = k.agent_id
         WHERE k.mark_hash = ANY($1)
         ORDER BY k.signed_in_at DESC, k.id",
    )
    .bind(marks.hashes())
    .fetch_all(db)
    .await
}

/// The known browser that `marks` make of a browser for the agent whose account is `email`, as whoever signs in
/// types it, by its identifier. `None` without a mark of theirs: none, one of another agent, one that has ended
/// or one made up, and also when no agent has that address.
pub async fn known_to(
    db: &PgPool,
    email: &str,
    marks: &Marks,
    now: OffsetDateTime,
) -> sqlx::Result<Option<Uuid>> {
    // As the account itself is looked up, in `auth::sign_in`.
    let email = email.trim().to_lowercase();
    let known = of_marks(db, marks).await?;
    Ok((known.iter())
        .find(|one| one.browser.holds(now) && one.email == email)
        .map(|one| one.browser.id))
}

/// The marks a browser has from now on, where `mark` is the one just given to `agent`: that one, then those it
/// had of other agents that are still among `kept`.
fn with_new(mark: String, agent: Uuid, marks: &Marks, kept: &[OfMark]) -> Marks {
    let others = (marks.0.iter()).filter(|mark| {
        let hash = token_hash(mark);
        (kept.iter()).any(|one| one.browser.agent_id != agent && one.browser.mark_hash == hash)
    });
    Marks(
        std::iter::once(mark)
            .chain(others.cloned())
            .take(MOST_AGENTS)
            .collect(),
    )
}

/// Marks the browser that has `marks` as one of `agent`, whom `tx` holds and who signs in there at `now`.
/// The mark is a new one at every sign-in, so that one somebody else had a copy of, or put there, serves no
/// more. Returns the marks the browser has from now on.
pub async fn mark(
    tx: &mut PgConnection,
    agent: Uuid,
    marks: &Marks,
    now: OffsetDateTime,
) -> sqlx::Result<Marks> {
    let mut kept = of_marks(&mut *tx, marks).await?;
    kept.retain(|one| one.browser.holds(now));
    let known = kept.iter().find(|one| one.browser.agent_id == agent);
    let mark = crate::secret::random();
    let browser = KnownBrowser {
        id: known.map_or_else(Uuid::new_v4, |one| one.browser.id),
        agent_id: agent,
        mark_hash: token_hash(&mark),
        signed_in_at: now,
        signed_in_again: known.is_some(),
    };
    browser.keep(&mut *tx).await?;
    if known.is_none() {
        sqlx::query(
            "DELETE FROM agent_known_browsers WHERE id IN (
                 SELECT id FROM agent_known_browsers WHERE agent_id = $1 AND id <> $2
                 ORDER BY signed_in_again DESC, signed_in_at DESC, id OFFSET $3)",
        )
        .bind(agent)
        .bind(browser.id)
        .bind(MOST_BROWSERS - 1)
        .execute(tx)
        .await?;
    }
    Ok(with_new(mark, agent, marks, &kept))
}

/// Sets aside the browser that has `marks` while `agent`, whom `tx` holds, changes their password there, to be
/// put back once it has changed ([`put_back`]): the database ends the agent's known browsers then
/// (migration 0109).
pub async fn set_aside(tx: &mut PgConnection, marks: &Marks) -> sqlx::Result<Vec<OfMark>> {
    of_marks(tx, marks).await
}

/// Puts back the browser `aside` when it is one of `agent`, with a new mark: whoever had a copy of the one before
/// has the browser no more. Its time goes on from the last sign-in there, and has passed if it had. Returns the
/// marks the browser has from now on, or `None` when it was not a known one of theirs, and is none now.
pub async fn put_back(
    tx: &mut PgConnection,
    agent: Uuid,
    marks: &Marks,
    mut aside: Vec<OfMark>,
) -> sqlx::Result<Option<Marks>> {
    let Some(known) = (aside.iter_mut()).find(|one| one.browser.agent_id == agent) else {
        return Ok(None);
    };
    let mark = crate::secret::random();
    known.browser.mark_hash = token_hash(&mark);
    known.browser.keep(tx).await?;
    Ok(Some(with_new(mark, agent, marks, &aside)))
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

    /// An agent's fifty-first browser takes the place of the oldest of those they signed in from only once.
    #[sqlx::test]
    async fn a_fifty_first_browser_ends_the_oldest_signed_in_from_once(db: PgPool) {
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

    /// However many browsers an agent signs in from once, as a script that keeps no cookie does, one they came
    /// back to before fifty others stays known; only when all are of those does the oldest go, and never the
    /// one just marked.
    #[sqlx::test]
    async fn the_browsers_signed_in_from_once_go_first(db: PgPool) {
        let agent = crate::testing::agent(&db, &email(0)).await;
        let first = signs_in(&db, agent, &Marks::default(), 0).await;
        let first = signs_in(&db, agent, &first, 1).await;
        let once = signs_in(&db, agent, &Marks::default(), 2).await;
        for n in 3..=52 {
            signs_in(&db, agent, &Marks::default(), n).await;
        }
        assert!(known(&db, 0, &first).await);
        assert!(!known(&db, 0, &once).await);

        for n in 53..=101 {
            let marks = signs_in(&db, agent, &Marks::default(), n).await;
            signs_in(&db, agent, &marks, n).await;
        }
        assert!(known(&db, 0, &first).await);
        let latest = signs_in(&db, agent, &Marks::default(), 102).await;
        assert!(known(&db, 0, &latest).await);
        assert!(!known(&db, 0, &first).await);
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
