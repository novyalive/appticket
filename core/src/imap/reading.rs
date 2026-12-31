//! How far the mailbox was read, and which of its messages were read before once the mail server numbers it
//! anew (docs/domain-rules.md, "Incoming messages").

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::task::Poll;

use anyhow::Context;
use async_imap::Session;
use async_imap::imap_proto::AttributeValue;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc2822;

use super::{
    Connection, Fetched, LISTING_ARRIVALS, MailboxConfig, Refused, STORING, TimedOut,
    fetch_message, step, uid_fetch,
};
use crate::clock::Clock;
use crate::connection_failure::of_connection;
use crate::mail;

/// How many messages the server is asked at once when they arrived.
const ARRIVALS_AT_ONCE: usize = 500;

/// How long the mail waits, while a mailbox numbered anew is read again, for a server that does not say when
/// the messages arrived.
const ARRIVALS_AWAITED_FOR: time::Duration = time::Duration::HOUR;

/// How far a mailbox was read.
#[derive(Debug, sqlx::FromRow)]
pub(super) struct Cursor {
    pub uidvalidity: i64,
    pub last_uid: i64,
    /// When the latest message read arrived. While a mailbox numbered anew is read again, that of the
    /// latest read until then.
    latest_arrival: Option<OffsetDateTime>,
    /// The latest of a reading that was interrupted: `latest_arrival` once all is read.
    arrival_so_far: Option<OffsetDateTime>,
    /// The user name of the account it is of; none until the server was asked for `latest_arrival`.
    account: Option<String>,
    /// The last message the mailbox had when it was found numbered anew; 0 when it had none, or never was.
    numbered_anew_to: i64,
    /// Since when the server does not say, while the mailbox is read again, when its messages arrived.
    arrivals_awaited_since: Option<OffsetDateTime>,
}

impl Cursor {
    /// The one stored for `mailbox`; none when it was never read.
    pub async fn stored(db: &PgPool, mailbox: &str) -> sqlx::Result<Option<Cursor>> {
        sqlx::query_as(
            "SELECT uidvalidity, last_uid, latest_arrival, arrival_so_far, account, numbered_anew_to,
                    arrivals_awaited_since
             FROM mailbox_cursors WHERE mailbox = $1",
        )
        .bind(mailbox)
        .fetch_optional(db)
        .await
    }

    /// Where the reading of `account`'s mailbox starts, `stored` being where the last one ended: at the first
    /// message, when there was none, or when the server has numbered the mailbox anew since, as the old
    /// numbers mean nothing then. Another account's messages were not read before, whenever they arrived.
    pub fn to_start_from(stored: Option<Cursor>, uidvalidity: i64, account: &str) -> Cursor {
        let anew = Cursor {
            uidvalidity,
            last_uid: 0,
            latest_arrival: None,
            arrival_so_far: None,
            account: Some(account.to_owned()),
            numbered_anew_to: 0,
            arrivals_awaited_since: None,
        };
        match stored {
            Some(cursor) if cursor.uidvalidity == uidvalidity => cursor,
            Some(old) => Cursor {
                latest_arrival: old.latest_arrival.filter(|_| old.account == anew.account),
                arrivals_awaited_since: old.arrivals_awaited_since,
                ..anew
            },
            None => anew,
        }
    }

    pub async fn save(&self, db: &mut PgConnection, mailbox: &str) -> sqlx::Result<()> {
        self.store(db, mailbox, true).await
    }

    /// Stores where a mailbox never read starts, unless another core has begun to read it meanwhile, whose
    /// cursor stays: this one would skip what that one has not read yet.
    pub async fn start(&self, db: &mut PgConnection, mailbox: &str) -> sqlx::Result<()> {
        self.store(db, mailbox, false).await
    }

    async fn store(&self, db: &mut PgConnection, mailbox: &str, over: bool) -> sqlx::Result<()> {
        sqlx::query(
            "INSERT INTO mailbox_cursors
                 (mailbox, uidvalidity, last_uid, latest_arrival, account, numbered_anew_to,
                  arrival_so_far, arrivals_awaited_since)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (mailbox) DO UPDATE SET uidvalidity = $2, last_uid = $3, latest_arrival = $4,
                 account = $5, numbered_anew_to = $6, arrival_so_far = $7, arrivals_awaited_since = $8
             WHERE $9",
        )
        .bind(mailbox)
        .bind(self.uidvalidity)
        .bind(self.last_uid)
        .bind(self.latest_arrival)
        .bind(&self.account)
        .bind(self.numbered_anew_to)
        .bind(self.arrival_so_far)
        .bind(self.arrivals_awaited_since)
        .bind(over)
        .execute(db)
        .await?;
        Ok(())
    }

    /// Moves `latest_arrival` on once all that the server listed is read. Not before: until then a message
    /// that arrived earlier may not have been.
    pub async fn close(&self, db: &PgPool, config: &MailboxConfig) -> sqlx::Result<()> {
        let as_it_was = self.arrival_so_far <= self.latest_arrival
            && self.account.as_ref() == Some(&config.user)
            && self.arrivals_awaited_since.is_none();
        if as_it_was {
            return Ok(());
        }
        sqlx::query(
            "UPDATE mailbox_cursors
             SET latest_arrival = greatest(latest_arrival, $3), account = $4, arrivals_awaited_since = NULL
             WHERE mailbox = $1 AND uidvalidity = $2",
        )
        .bind(&config.mailbox)
        .bind(self.uidvalidity)
        .bind(self.arrival_so_far)
        .bind(&config.user)
        .execute(db)
        .await?;
        Ok(())
    }
}

/// A reading of the mailbox, as far as it went, also when it failed on the way.
pub(super) struct Reading {
    pub cursor: Cursor,
    /// Whether the server is asked when messages arrived: not again in a reading once it refused.
    ask_arrivals: bool,
    /// When the reading started. A message dated later counts as arrived then, so that it does not make
    /// those that come meanwhile look like read before.
    started: OffsetDateTime,
    /// How many messages were stored.
    pub read: usize,
    /// How many messages were skipped by when they arrived, whose identifiers are not known here.
    pub skipped_unknown: usize,
}

/// A message as [`list_arrivals`] has it.
#[derive(Default)]
struct Arrived {
    at: Option<OffsetDateTime>,
    /// Its Message-ID, when asked for.
    identifier: Option<String>,
}

impl Reading {
    pub fn from(cursor: Cursor, clock: &Clock, ask_arrivals: bool) -> anyhow::Result<Reading> {
        Ok(Reading {
            cursor,
            ask_arrivals,
            // An INTERNALDATE has whole seconds: what arrives later in this one has the same.
            started: clock.now().replace_nanosecond(0)?,
            read: 0,
            skipped_unknown: 0,
        })
    }

    /// Leaves alone the messages up to `last_uid`, there at the first read of the mailbox.
    pub async fn leave_alone<S: Connection>(
        &mut self,
        session: &mut Session<S>,
        config: &MailboxConfig,
        last_uid: i64,
    ) -> anyhow::Result<()> {
        self.cursor.last_uid = last_uid;
        self.learn_of_the_last(session, config).await?;
        self.cursor.latest_arrival = self.cursor.arrival_so_far;
        Ok(())
    }

    /// Takes the messages `new` as those of a mailbox that the server has numbered anew.
    pub async fn numbered_anew(
        &mut self,
        db: &PgPool,
        config: &MailboxConfig,
        new: &[(i64, Option<u64>)],
    ) -> anyhow::Result<()> {
        self.cursor.numbered_anew_to = new.last().map_or(0, |(uid, _)| *uid);
        // At once, also when there is nothing to read: what comes from now on is new, whatever its date.
        let mut db = db.acquire().await?;
        Ok(self.cursor.save(&mut db, &config.mailbox).await?)
    }

    /// Asks when the last messages read arrived, for a mailbox read before that was kept.
    pub async fn learn_if_not_known<S: Connection>(
        &mut self,
        session: &mut Session<S>,
        config: &MailboxConfig,
    ) -> anyhow::Result<()> {
        if self.cursor.account.is_none() {
            self.learn_of_the_last(session, config).await?;
        }
        Ok(())
    }

    /// Learns when the latest of the messages up to the cursor arrived, of those with the last numbers: the
    /// last one may be gone, or may have been moved there with an old date.
    async fn learn_of_the_last<S: Connection>(
        &mut self,
        session: &mut Session<S>,
        config: &MailboxConfig,
    ) -> anyhow::Result<()> {
        let last_uid = self.cursor.last_uid;
        if last_uid > 0 && self.ask_arrivals {
            let from = (last_uid - ARRIVALS_AT_ONCE as i64 + 1).max(1);
            match list_arrivals(session, config, (from, last_uid), false).await {
                Ok(arrived) => self.note(&arrived),
                Err(error) => self.go_on_without_arrivals(error)?,
            }
        }
        Ok(())
    }

    /// Reads the messages `new` one at a time: each is stored, and the cursor moved past it, before the next
    /// is fetched, so that no more than one is in memory and an error keeps those before it.
    pub async fn read_messages<S: Connection>(
        &mut self,
        db: &PgPool,
        clock: &Clock,
        config: &MailboxConfig,
        session: &mut Session<S>,
        new: Vec<(i64, Option<u64>)>,
    ) -> anyhow::Result<()> {
        for range in new.chunks(ARRIVALS_AT_ONCE) {
            let uids = (range[0].0, range[range.len() - 1].0);
            let anew_to = self.cursor.numbered_anew_to;
            let cut = self.cursor.latest_arrival.filter(|_| uids.0 <= anew_to);
            let arrived = self
                .arrivals(db, clock, config, session, uids, cut.is_some())
                .await?;
            // Whether it arrived before the latest read when the mailbox was found numbered anew. One of the
            // same instant may not have been read: its identifier tells.
            let read_before = |uid: i64| {
                let at = arrived.get(&uid).and_then(|message| message.at);
                uid <= anew_to && at.is_some_and(|at| cut.is_some_and(|cut| at < cut))
            };
            let (skipped, to_read): (Vec<_>, Vec<_>) =
                range.iter().partition(|(uid, _)| read_before(*uid));
            let done = self.read_range(db, clock, config, session, to_read).await;
            if done.is_ok()
                && let Some((last, _)) = skipped.last()
                && *last > self.cursor.last_uid
            {
                self.cursor.last_uid = *last;
                let mut db = db.acquire().await?;
                self.cursor.save(&mut db, &config.mailbox).await?;
            }
            // Those the cursor is not past are listed again at the next read.
            let past = skipped
                .iter()
                .filter(|(uid, _)| *uid <= self.cursor.last_uid);
            let past: Vec<&Arrived> = past.map(|(uid, _)| &arrived[uid]).collect();
            self.skipped_unknown += past.len() - how_many_known(db, &past).await?;
            done?;
        }
        Ok(())
    }

    /// Reads and stores the messages `to_read`, one at a time.
    async fn read_range<S: Connection>(
        &mut self,
        db: &PgPool,
        clock: &Clock,
        config: &MailboxConfig,
        session: &mut Session<S>,
        to_read: Vec<(i64, Option<u64>)>,
    ) -> anyhow::Result<()> {
        for (uid, size) in to_read {
            let Some(message) = fetch_message(session, config, uid, size).await? else {
                tracing::warn!(uid, "a message was gone before it was read; skipped");
                continue;
            };
            let mut tx = db.begin().await?;
            let made = match message {
                Fetched::Whole(raw) => mail::store(&mut tx, clock, uid, &raw)
                    .await
                    .context(STORING)?,
                Fetched::Headers(headers, why) => {
                    tracing::warn!(uid, ?why, "a message kept without its body");
                    mail::store_headers(&mut tx, clock, uid, &headers, why)
                        .await
                        .context(STORING)?
                }
            };
            self.cursor.last_uid = uid;
            self.cursor.save(&mut tx, &config.mailbox).await?;
            tx.commit().await?;
            crate::security_record::log(made);
            self.read += 1;
        }
        Ok(())
    }

    /// When the messages `uids` arrived, by UID; none once the server is not asked, which stops no reading.
    /// `read_before` when some of them were read before: then they wait for the server, for a time.
    async fn arrivals<S: Connection>(
        &mut self,
        db: &PgPool,
        clock: &Clock,
        config: &MailboxConfig,
        session: &mut Session<S>,
        uids: (i64, i64),
        read_before: bool,
    ) -> anyhow::Result<HashMap<i64, Arrived>> {
        if !self.ask_arrivals {
            return Ok(HashMap::new());
        }
        match list_arrivals(session, config, uids, read_before).await {
            Ok(arrived) => {
                self.note(&arrived);
                if self.cursor.arrivals_awaited_since.take().is_some() {
                    let mut db = db.acquire().await?;
                    self.cursor.save(&mut db, &config.mailbox).await?;
                }
                Ok(arrived)
            }
            // Without their instants, those whose identifiers are gone would be stored again.
            Err(error)
                if read_before
                    && may_answer_later(&error)
                    && self.awaits_arrivals(db, clock, config).await? =>
            {
                Err(error.context("reading again a mailbox numbered anew"))
            }
            Err(error) => {
                self.go_on_without_arrivals(error)?;
                Ok(HashMap::new())
            }
        }
    }

    /// Whether the mail still waits for the server to say when the messages arrived. It waits from the first
    /// time that it did not, which is kept: mail is never held for good.
    async fn awaits_arrivals(
        &mut self,
        db: &PgPool,
        clock: &Clock,
        config: &MailboxConfig,
    ) -> anyhow::Result<bool> {
        let now = clock.now();
        if let Some(since) = self.cursor.arrivals_awaited_since {
            return Ok(now - since < ARRIVALS_AWAITED_FOR);
        }
        self.cursor.arrivals_awaited_since = Some(now);
        let mut db = db.acquire().await?;
        self.cursor.save(&mut db, &config.mailbox).await?;
        Ok(true)
    }

    /// Asks no more when messages arrived after a refusal, which leaves the session as it is; any other
    /// `error` does not, and is given back for a new one.
    fn go_on_without_arrivals(&mut self, error: anyhow::Error) -> anyhow::Result<()> {
        if !error.is::<Refused>() {
            return Err(error);
        }
        warn_without_arrivals(&error);
        self.ask_arrivals = false;
        Ok(())
    }

    fn note(&mut self, arrived: &HashMap<i64, Arrived>) {
        let latest = arrived.values().filter_map(|message| message.at).max();
        let latest = latest.map(|at| at.min(self.started));
        self.cursor.arrival_so_far = self.cursor.arrival_so_far.max(latest);
    }
}

/// Says that the mail is read without knowing when it arrived.
pub(super) fn warn_without_arrivals(error: &anyhow::Error) {
    // What the client says of an answer it cannot read quotes it, with the messages' identifiers.
    let why = if may_answer_later(error) {
        format!("{error:#}")
    } else {
        "the answer could not be read".to_owned()
    };
    tracing::warn!(
        error = why,
        "the mail server did not say when the messages arrived: once it numbers the mailbox anew, only their \
         identifiers tell those read before"
    );
}

/// Whether the server refused, broke off or was silent, rather than answering what the core cannot read.
fn may_answer_later(error: &anyhow::Error) -> bool {
    of_connection(error.as_ref()).is_some()
        || error.chain().any(|cause| {
            cause.is::<TimedOut>()
                || cause.is::<Refused>()
                || matches!(
                    cause.downcast_ref(),
                    Some(async_imap::error::Error::ConnectionLost)
                )
        })
}

/// When the messages `from` to `to` arrived, by UID, and their identifiers if `identifiers`. One whose
/// instant is not given is without it.
async fn list_arrivals<S: Connection>(
    session: &mut Session<S>,
    config: &MailboxConfig,
    (from, to): (i64, i64),
    identifiers: bool,
) -> anyhow::Result<HashMap<i64, Arrived>> {
    let identifier = if identifiers {
        " BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]"
    } else {
        ""
    };
    let query = format!("{from}:{to} (UID INTERNALDATE{identifier})");
    let mut arrived = HashMap::new();
    let listing = uid_fetch(session, &query, |attributes| {
        let mut uid = None;
        let mut message = Arrived::default();
        for attribute in attributes {
            match attribute {
                AttributeValue::Uid(n) => uid = Some(i64::from(*n)),
                AttributeValue::InternalDate(text) => message.at = arrival(text),
                AttributeValue::BodySection {
                    data: Some(data), ..
                } => message.identifier = mail::identifier_in(data),
                _ => {}
            }
        }
        if let Some(uid) = uid.filter(|uid| (from..=to).contains(uid)) {
            arrived.insert(uid, message);
        }
    });
    let listing = without_panic(listing);
    step(LISTING_ARRIVALS, config.timeouts.step, listing).await?;
    Ok(arrived)
}

/// The instant an INTERNALDATE says, such as `17-Jul-2026 02:44:25 +0200`, whose day may start with a space.
fn arrival(text: &str) -> Option<OffsetDateTime> {
    let (date, rest) = text.trim().split_once(' ')?;
    let (day, month_and_year) = date.split_once('-')?;
    let (month, year) = month_and_year.split_once('-')?;
    // As a mail header writes it, but for the hyphens.
    let day: u8 = day.parse().ok()?;
    OffsetDateTime::parse(&format!("{day:02} {month} {year} {rest}"), &Rfc2822).ok()
}

/// `work`, whose panic is an error: the IMAP client panics on an INTERNALDATE that is NIL.
async fn without_panic<T>(work: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
    let mut work = pin!(work);
    std::future::poll_fn(|cx| {
        catch_unwind(AssertUnwindSafe(|| work.as_mut().poll(cx))).unwrap_or_else(|_| {
            Poll::Ready(Err(anyhow::anyhow!(
                "the IMAP client could not read the answer"
            )))
        })
    })
    .await
}

/// How many of `messages` have an identifier that a message here has.
async fn how_many_known(db: &PgPool, messages: &[&Arrived]) -> anyhow::Result<usize> {
    let identifiers = messages
        .iter()
        .filter_map(|message| message.identifier.as_deref());
    let identifiers: Vec<&str> = identifiers.collect();
    if identifiers.is_empty() {
        return Ok(0);
    }
    let known: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM unnest($1::text[]) AS asked (identifier)
         WHERE EXISTS (SELECT 1 FROM messages WHERE rfc_message_id = asked.identifier)",
    )
    .bind(identifiers)
    .fetch_one(db)
    .await?;
    Ok(usize::try_from(known)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two cores read a mailbox for the first time at once: the one that comes second leaves the cursor
    /// where the other has it, and skips nothing.
    #[sqlx::test]
    async fn a_first_read_leaves_the_cursor_of_another_core(db: PgPool) {
        let mut db = db.acquire().await.unwrap();
        let at = |last_uid| Cursor {
            last_uid,
            ..Cursor::to_start_from(None, 7, "helpdesk")
        };
        at(3).start(&mut db, "INBOX").await.unwrap();
        at(5).start(&mut db, "INBOX").await.unwrap();
        let mut kept = async || -> i64 {
            sqlx::query_scalar("SELECT last_uid FROM mailbox_cursors")
                .fetch_one(&mut *db)
                .await
                .unwrap()
        };
        assert_eq!(kept().await, 3);
    }
}
