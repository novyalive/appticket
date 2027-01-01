//! Removing a passage from a message or a note (docs/domain-rules.md, "Removing a passage"; ADR 0022): for
//! good, from every copy the core keeps of that text, with a mark in its place ([`text`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Postgres, Transaction};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{Error, Result, rule};
use crate::security_record::{self, Concerned, Recording, What};
use crate::sentences::PerLanguage;

mod text;

use text::{Passage, Stored};
pub use text::{REMOVED, read_in, show, word_in};

/// What a passage is removed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrittenOn {
    Message(Uuid),
    Note(Uuid),
}

/// What someone writes on a ticket.
#[derive(Debug, Clone, Copy)]
pub struct Text<'a> {
    pub body: &'a str,
    /// The ticket's `removals` when it was begun; none for what does not say it, which is taken as written
    /// after whatever was removed.
    pub removals: Option<i32>,
}

impl<'a> From<&'a str> for Text<'a> {
    fn from(body: &'a str) -> Self {
        Text {
            body,
            removals: None,
        }
    }
}

impl Text<'_> {
    /// Holds the ticket, so that a removal under way ends before, and refuses the text when it was begun
    /// before a passage was removed there: it may have the passage still, and would bring it back. Nothing
    /// is written on an anonymised ticket, nor on one of a customer that is being anonymised.
    pub async fn hold_for(&self, tx: &mut Transaction<'_, Postgres>, ticket: Uuid) -> Result<()> {
        let (now, anonymised): (i32, bool) = sqlx::query_as(
            "SELECT t.removals, coalesce(t.anonymised_at, c.anonymising_since) IS NOT NULL
             FROM tickets t JOIN customers c ON c.id = t.customer_id WHERE t.id = $1 FOR KEY SHARE OF t",
        )
        .bind(ticket)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound("ticket"))?;
        if anonymised {
            return crate::anonymising::nothing_is_added();
        }
        match self.removals {
            Some(begun) if begun < now => Err(Error::PassageRemoved),
            _ => Ok(()),
        }
    }
}

/// Completes "only an agent with access to all customers can …": the passage goes from the copies of the
/// text on other customers' tickets too.
pub const REMOVE: &str = "remove passages from messages and notes";

/// A passage of a message or a note, as the API gives its text.
#[derive(Debug)]
pub struct ToRemove {
    pub ticket: i64,
    pub from: WrittenOn,
    /// Where it starts, in characters from 0.
    pub start: usize,
    pub passage: String,
}

/// A place that still has the words of a removed passage, which is no copy of the text it was removed
/// from.
#[derive(Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct StillIn {
    /// None for the inbox, whose messages are on no ticket yet.
    pub ticket_number: Option<i64>,
    pub place: Place,
    /// How many such places the ticket, or the inbox, has.
    pub count: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    /// The ticket's title, which nobody changes.
    Title,
    /// The subject of a message, which nobody changes.
    Subject,
    Message,
    Note,
    /// A message waiting in the inbox, from which it is removed once it is on a ticket.
    Inbox,
    /// An announcement sent from the ticket, which stays as it was sent.
    Announcement,
}

/// What a passage goes from, but for drafts and proposals, which are read once the tickets are held.
#[derive(Debug, PartialEq, Eq)]
struct Scope {
    /// Where the same agent wrote the same text at the same moment: a reply to several people, or the
    /// solution of several children of one parent, is kept once for each.
    same_messages: Vec<Uuid>,
    same_notes: Vec<Uuid>,
    /// The tickets with one of those, and those that follow them or that they follow, whose messages may
    /// quote theirs: by number.
    tickets: Vec<(i64, Uuid)>,
    /// The messages on no ticket, waiting in the inbox or discarded, that answer one of those tickets'.
    /// By id.
    inbox: Vec<Uuid>,
}

/// A text of a message or a note, as it is stored.
#[derive(sqlx::FromRow)]
struct Source {
    ticket_id: Uuid,
    author_id: Option<Uuid>,
    body: String,
    removed_passages: Vec<i32>,
    created_at: OffsetDateTime,
    anonymised: bool,
}

impl Source {
    /// The text `from` on the ticket `number`. The message of an announcement is not one of the ticket: it
    /// stays as it was sent. Refused when it is anonymised: nothing is left of it.
    async fn read(
        tx: &mut Transaction<'_, Postgres>,
        number: i64,
        from: WrittenOn,
    ) -> Result<Source> {
        let (query, id, what) = match from {
            WrittenOn::Message(id) => (
                "SELECT m.ticket_id, m.author_id, m.body_text AS body, m.removed_passages,
                        m.created_at, m.anonymised_at IS NOT NULL AS anonymised
                 FROM messages m JOIN tickets t ON t.id = m.ticket_id
                 WHERE m.id = $1 AND t.number = $2 AND m.announcement_id IS NULL",
                id,
                "message",
            ),
            WrittenOn::Note(id) => (
                "SELECT n.ticket_id, n.author_id, n.body, n.removed_passages, n.created_at,
                        n.anonymised_at IS NOT NULL AS anonymised
                 FROM notes n JOIN tickets t ON t.id = n.ticket_id
                 WHERE n.id = $1 AND t.number = $2",
                id,
                "note",
            ),
        };
        let source: Source = sqlx::query_as(query)
            .bind(id)
            .bind(number)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(Error::NotFound(what))?;
        if source.anonymised {
            return rule(format!(
                "the {what} is anonymised: no passage is left to remove"
            ));
        }
        Ok(source)
    }
}

impl Scope {
    async fn of(
        tx: &mut Transaction<'_, Postgres>,
        from: WrittenOn,
        source: &Source,
    ) -> Result<Scope> {
        // The copies of one text written by an agent have their author and their text in common and are
        // made in one go, each at its ticket's instant (`ticket_history::instant_on`).
        let same = async |tx: &mut Transaction<'_, Postgres>, query: &'static str| {
            sqlx::query_as::<_, (Uuid, Uuid)>(query)
                .bind(source.author_id)
                .bind(&source.body)
                .bind(&source.removed_passages)
                .bind(source.created_at)
                .fetch_all(&mut **tx)
                .await
        };
        let mut messages = same(
            tx,
            "SELECT id, ticket_id FROM messages
             WHERE direction = 'outbound' AND announcement_id IS NULL AND author_id = $1
               AND anonymised_at IS NULL
               AND created_at BETWEEN $4 - interval '1 minute' AND $4 + interval '1 minute'
               AND body_text = $2 AND removed_passages = $3 ORDER BY id",
        )
        .await?;
        let mut notes = same(
            tx,
            "SELECT id, ticket_id FROM notes
             WHERE author_id = $1 AND anonymised_at IS NULL
               AND created_at BETWEEN $4 - interval '1 minute' AND $4 + interval '1 minute'
               AND body = $2 AND removed_passages = $3 ORDER BY id",
        )
        .await?;
        // What an agent did not write has no such copies: it is the one there is.
        match from {
            WrittenOn::Message(id) if messages.iter().all(|&(message, _)| message != id) => {
                messages.push((id, source.ticket_id));
            }
            WrittenOn::Note(id) if notes.iter().all(|&(note, _)| note != id) => {
                notes.push((id, source.ticket_id));
            }
            _ => {}
        }
        let on: Vec<Uuid> = messages.iter().chain(&notes).map(|&(_, on)| on).collect();
        let tickets: Vec<(i64, Uuid)> = sqlx::query_as(
            "WITH RECURSIVE thread (id) AS (
                 SELECT unnest($1::uuid[])
                 UNION
                 SELECT near.id FROM thread, LATERAL (
                     SELECT id FROM tickets WHERE follows_id = thread.id
                     UNION ALL
                     SELECT follows_id FROM tickets WHERE id = thread.id AND follows_id IS NOT NULL
                 ) near
             )
             SELECT t.number, t.id FROM tickets t JOIN thread ON thread.id = t.id ORDER BY t.number",
        )
        .bind(&on)
        .fetch_all(&mut **tx)
        .await?;
        let ids: Vec<Uuid> = tickets.iter().map(|&(_, id)| id).collect();
        let inbox = sqlx::query_scalar(
            "SELECT m.id FROM messages m
             WHERE m.ticket_id IS NULL
               AND array_remove(ARRAY[m.in_reply_to], NULL) || m.\"references\"
                   && ARRAY(SELECT rfc_message_id FROM messages
                            WHERE ticket_id = ANY($1) AND rfc_message_id IS NOT NULL)
             ORDER BY m.id",
        )
        .bind(&ids)
        .fetch_all(&mut **tx)
        .await?;
        Ok(Scope {
            same_messages: messages.into_iter().map(|(id, _)| id).collect(),
            same_notes: notes.into_iter().map(|(id, _)| id).collect(),
            tickets,
            inbox,
        })
    }

    fn ticket_ids(&self) -> Vec<Uuid> {
        self.tickets.iter().map(|&(_, id)| id).collect()
    }
}

/// Removes the passage for good: from the text, from the copies of that text and where another one of the
/// same conversation quotes it ([`Passage::repeated_in`]), from the drafts and the proposals on those
/// tickets that say it, and from the events that add-ons have not had yet. The original of an e-mail
/// goes whole, since nothing in it can be changed, with the passage of its text or when only it says the
/// passage. Refused, with nothing
/// changed, when the text does not have the passage there any more. The tickets stay as they are, but for
/// how many times passages were removed there ([`Text::hold_for`]). Returns where the words still are.
pub async fn remove(
    db: &sqlx::PgPool,
    recording: Recording<'_>,
    by: Uuid,
    asked: &ToRemove,
) -> Result<Vec<StillIn>> {
    let mut tx = db.begin().await?;
    // What is locked is known by reading it first, and read again once it is held.
    let source = Source::read(&mut tx, asked.ticket, asked.from).await?;
    let scope = Scope::of(&mut tx, asked.from, &source).await?;
    // In the order of `advisory_locks`: the messages of the inbox, the agent, the tickets.
    sqlx::query("SELECT 1 FROM messages WHERE id = ANY($1) ORDER BY id FOR UPDATE")
        .bind(&scope.inbox)
        .execute(&mut *tx)
        .await?;
    crate::agents::lock_signed_in(&mut tx, by)
        .await?
        .require_all(REMOVE)?;
    // So nothing is written on them meanwhile, a first draft included.
    sqlx::query("SELECT 1 FROM tickets WHERE id = ANY($1) ORDER BY number FOR UPDATE")
        .bind(scope.ticket_ids())
        .execute(&mut *tx)
        .await?;
    let source = Source::read(&mut tx, asked.ticket, asked.from).await?;
    let text = Stored::new(&source.body, source.removed_passages.clone());
    let Some(place) = text.find(asked.start, &asked.passage) else {
        return Err(Error::PassageChanged);
    };
    if !text.has_words(&place) {
        return rule("select the words to remove");
    }
    let passage = Passage::of(&text, &place);
    if Scope::of(&mut tx, asked.from, &source).await? != scope {
        return Err(Error::PassageChanged);
    }
    sqlx::query("UPDATE tickets SET removals = removals + 1 WHERE id = ANY($1)")
        .bind(scope.ticket_ids())
        .execute(&mut *tx)
        .await?;

    let mut work = Removing {
        left: text.without(std::slice::from_ref(&place)),
        passage,
        tickets: scope.tickets.iter().map(|&(n, id)| (id, n)).collect(),
        changed: Vec::new(),
        still_in: BTreeMap::new(),
    };
    let received = work.take_from_messages(&mut tx, &scope).await?;
    work.take_from_notes(&mut tx, &scope).await?;
    work.look_in_what_stays(&mut tx).await?;
    work.take_from_drafts(&mut tx).await?;
    work.take_from_proposals(&mut tx, &scope).await?;
    take_from_events(&mut tx, received).await?;

    let source_ticket = source.ticket_id;
    let mut also_on: Vec<i64> = work.changed.iter().map(|id| work.tickets[id]).collect();
    also_on.retain(|&number| number != asked.ticket);
    also_on.sort_unstable();
    also_on.dedup();
    let concerned = Concerned::Ticket {
        id: source_ticket,
        number: asked.ticket.to_string(),
    };
    let what = What::PassageRemoved {
        from: asked.from,
        also_on: &also_on,
    };
    security_record::record_and_commit(tx, recording, what, &concerned).await?;
    let still_in = work.still_in.into_iter();
    Ok(still_in
        .map(|((ticket_number, place), count)| StillIn {
            ticket_number,
            place,
            count,
        })
        .collect())
}

/// A removal under way, with everything it changes held.
struct Removing {
    /// The text the passage was selected in, without it: that of its copies too.
    left: Stored,
    passage: Passage,
    /// The numbers of the tickets looked at, by id.
    tickets: BTreeMap<Uuid, i64>,
    /// The tickets whose messages or notes lost the passage.
    changed: Vec<Uuid>,
    still_in: BTreeMap<(Option<i64>, Place), i64>,
}

#[derive(sqlx::FromRow)]
struct MessageText {
    ticket_id: Option<Uuid>,
    discarded: bool,
    direction: crate::tickets::Direction,
    subject: String,
    body_text: String,
    removed_passages: Vec<i32>,
    has_original: bool,
    written_in_portal: bool,
}

impl Removing {
    /// The text without the passage, if it repeats it.
    fn without(&self, text: &Stored) -> Option<Stored> {
        let places = self.passage.repeated_in(text);
        (!places.is_empty()).then(|| text.without(&places))
    }

    /// The text without the passage wherever it says it, if it does.
    fn without_any(&self, text: &Stored) -> Option<Stored> {
        let places = self.passage.said_in(text);
        (!places.is_empty()).then(|| text.without(&places))
    }

    /// Keeps that `place` of the ticket, or of the inbox, has the words in `text`, if it does.
    fn look(&mut self, ticket: Option<Uuid>, place: Place, text: &Stored) {
        if !self.passage.said_in(text).is_empty() {
            self.tell(ticket, place);
        }
    }

    fn tell(&mut self, ticket: Option<Uuid>, place: Place) {
        let on = ticket.map(|id| self.tickets[&id]);
        *self.still_in.entry((on, place)).or_default() += 1;
    }

    /// Returns the messages received that lost it, with the texts they have now.
    async fn take_from_messages(
        &mut self,
        tx: &mut Transaction<'_, Postgres>,
        scope: &Scope,
    ) -> Result<Vec<(Uuid, Stored)>> {
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM messages
             WHERE ((ticket_id = ANY($1) AND announcement_id IS NULL) OR id = ANY($2))
               AND anonymised_at IS NULL
             ORDER BY id",
        )
        .bind(scope.ticket_ids())
        .bind(&scope.inbox)
        .fetch_all(&mut **tx)
        .await?;
        let mut left = Vec::new();
        // One at a time: a text may be long. A message being sent is waited for, and stays as it was sent.
        for id in ids {
            let message: MessageText = sqlx::query_as(
                "SELECT ticket_id, discarded_at IS NOT NULL AS discarded, direction, subject, body_text, removed_passages,
                        raw IS NOT NULL AS has_original, written_in_portal
                 FROM messages WHERE id = $1 FOR UPDATE",
            )
            .bind(id)
            .fetch_one(&mut **tx)
            .await?;
            let text = Stored::new(&message.body_text, message.removed_passages);
            let without = if scope.same_messages.contains(&id) {
                Some(self.left.clone())
            } else if message.discarded {
                // Nobody reads it any more, to judge it.
                self.without_any(&text)
            } else {
                self.without(&text)
            };
            let now = without.as_ref().unwrap_or(&text);
            let received = message.direction == crate::tickets::Direction::Inbound
                && !message.written_in_portal;
            let said = !self.passage.said_in(now).is_empty();
            // The text made of the HTML of an e-mail joins the words of two cells or blocks.
            let joined = received && !said && self.passage.is_inside(now);
            let in_original = message.has_original
                && !said
                && (joined || without.is_none())
                && self.is_in_original(tx, id).await?;
            // Without its original nobody can tell a joined word from a longer one.
            let told = said || joined && (in_original || !message.has_original);
            if told {
                let place = message.ticket_id.map_or(Place::Inbox, |_| Place::Message);
                self.tell(message.ticket_id, place);
            }
            if message.ticket_id.is_some() {
                let subject = Stored::new(&message.subject, Vec::new());
                self.look(message.ticket_id, Place::Subject, &subject);
            }
            let Some(without) = without else {
                // An original goes with the words of its text: while those stay, and are told, so does it.
                // From a discarded message nobody can remove them any more.
                if in_original && (!told || message.discarded) {
                    sqlx::query("UPDATE messages SET raw = NULL WHERE id = $1")
                        .bind(id)
                        .execute(&mut **tx)
                        .await?;
                }
                continue;
            };
            sqlx::query(
                "UPDATE messages SET body_text = $2, removed_passages = $3, raw = NULL
                 WHERE id = $1",
            )
            .bind(id)
            .bind(without.text())
            .bind(without.marks())
            .execute(&mut **tx)
            .await?;
            self.changed.extend(message.ticket_id);
            if message.direction == crate::tickets::Direction::Inbound {
                left.push((id, without));
            }
        }
        Ok(left)
    }

    /// Whether the original of the message says the passage, though the text the core reads from it does
    /// not have it, such as the HTML that a sender's program wrote apart.
    async fn is_in_original(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        message: Uuid,
    ) -> Result<bool> {
        let original: Vec<u8> = sqlx::query_scalar("SELECT raw FROM messages WHERE id = $1")
            .bind(message)
            .fetch_one(&mut **tx)
            .await?;
        let passage = self.passage.clone();
        // It may be tens of megabytes: not on a thread that answers requests.
        Ok(tokio::task::spawn_blocking(move || passage.said_in_original(&original)).await?)
    }

    async fn take_from_notes(
        &mut self,
        tx: &mut Transaction<'_, Postgres>,
        scope: &Scope,
    ) -> Result<()> {
        let notes: Vec<(Uuid, Uuid, String, Vec<i32>)> = sqlx::query_as(
            "SELECT id, ticket_id, body, removed_passages FROM notes
             WHERE ticket_id = ANY($1) AND anonymised_at IS NULL
             ORDER BY id FOR UPDATE",
        )
        .bind(scope.ticket_ids())
        .fetch_all(&mut **tx)
        .await?;
        for (id, ticket, body, marks) in notes {
            let text = Stored::new(&body, marks);
            let without = if scope.same_notes.contains(&id) {
                Some(self.left.clone())
            } else {
                self.without(&text)
            };
            self.look(Some(ticket), Place::Note, without.as_ref().unwrap_or(&text));
            let Some(without) = without else { continue };
            sqlx::query("UPDATE notes SET body = $2, removed_passages = $3 WHERE id = $1")
                .bind(id)
                .bind(without.text())
                .bind(without.marks())
                .execute(&mut **tx)
                .await?;
            self.changed.push(ticket);
        }
        Ok(())
    }

    /// Looks for the words in what nobody changes: titles and announcements.
    async fn look_in_what_stays(&mut self, tx: &mut Transaction<'_, Postgres>) -> Result<()> {
        let tickets: Vec<Uuid> = self.tickets.keys().copied().collect();
        for (query, place) in [
            (
                "SELECT id, title FROM tickets WHERE id = ANY($1) AND anonymised_at IS NULL",
                Place::Title,
            ),
            (
                "SELECT ticket_id, subject || E'\\n' || body FROM announcements
                 WHERE ticket_id = ANY($1)",
                Place::Announcement,
            ),
        ] {
            let texts: Vec<(Uuid, String)> = sqlx::query_as(query)
                .bind(&tickets)
                .fetch_all(&mut **tx)
                .await?;
            for (ticket, text) in texts {
                self.look(Some(ticket), place, &Stored::new(&text, Vec::new()));
            }
        }
        Ok(())
    }

    /// The drafts agents have on the tickets. When they last changed them stays.
    async fn take_from_drafts(&self, tx: &mut Transaction<'_, Postgres>) -> Result<()> {
        let tickets: Vec<Uuid> = self.tickets.keys().copied().collect();
        // One being saved is waited for, and read as it was saved.
        let drafts: Vec<(Uuid, Uuid, String, Vec<i32>)> = sqlx::query_as(
            "SELECT ticket_id, agent_id, body, removed_passages FROM drafts
             WHERE ticket_id = ANY($1) ORDER BY ticket_id, agent_id FOR UPDATE",
        )
        .bind(&tickets)
        .fetch_all(&mut **tx)
        .await?;
        for (ticket, agent, body, marks) in drafts {
            let Some(without) = self.without_any(&Stored::new(&body, marks)) else {
                continue;
            };
            sqlx::query(
                "UPDATE drafts SET body = $3, removed_passages = $4
                 WHERE ticket_id = $1 AND agent_id = $2",
            )
            .bind(ticket)
            .bind(agent)
            .bind(without.text())
            .bind(without.marks())
            .execute(&mut **tx)
            .await?;
        }
        Ok(())
    }

    /// What add-ons propose on the tickets and on their messages, decided on or not: a draft reply and the
    /// reasons they give.
    async fn take_from_proposals(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope: &Scope,
    ) -> Result<()> {
        type Proposal = (
            Uuid,
            Option<String>,
            Vec<i32>,
            sqlx::types::Json<PerLanguage>,
        );
        let proposals: Vec<Proposal> = sqlx::query_as(
            "SELECT id, CASE WHEN kind = 'reply' THEN content ->> 'body' END, removed_passages,
                    rationale
             FROM proposals
             WHERE ticket_id = ANY($1) OR message_id = ANY($2)
                OR message_id IN (SELECT id FROM messages WHERE ticket_id = ANY($1))
             ORDER BY id FOR UPDATE",
        )
        .bind(scope.ticket_ids())
        .bind(&scope.inbox)
        .fetch_all(&mut **tx)
        .await?;
        for (id, reply, marks, sqlx::types::Json(mut rationale)) in proposals {
            let reply = reply.and_then(|reply| self.without_any(&Stored::new(&reply, marks)));
            let mut reason_changed = false;
            for (language, reason) in &mut rationale {
                if let Some(without) = self.without_any(&Stored::new(reason, Vec::new())) {
                    // One is written for each language, so the mark is said in it.
                    *reason = read_in(language, &without.text(), without.marks());
                    reason_changed = true;
                }
            }
            if reply.is_none() && !reason_changed {
                continue;
            }
            sqlx::query(
                "UPDATE proposals SET rationale = $2,
                        content = CASE WHEN $3::text IS NULL THEN content
                                       ELSE jsonb_set(content, '{body}', to_jsonb($3::text)) END,
                        removed_passages = coalesce($4, removed_passages)
                 WHERE id = $1",
            )
            .bind(id)
            .bind(sqlx::types::Json(&rationale))
            .bind(reply.as_ref().map(Stored::text))
            .bind(reply.as_ref().map(|reply| reply.marks().to_vec()))
            .execute(&mut **tx)
            .await?;
        }
        Ok(())
    }
}

/// Changes the events that say `messages` were received, those that add-ons still have to get, to the texts
/// they have now, as the API gives them. One on its way stays as it was sent, and is sent again as it is now.
async fn take_from_events(
    tx: &mut Transaction<'_, Postgres>,
    messages: Vec<(Uuid, Stored)>,
) -> Result<()> {
    if messages.is_empty() {
        return Ok(());
    }
    let ids: Vec<String> = messages.iter().map(|(id, _)| id.to_string()).collect();
    let events: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, data ->> 'message_id' FROM events
         WHERE kind = $1 AND data ->> 'message_id' = ANY($2) ORDER BY id",
    )
    .bind(crate::addons::MESSAGE_RECEIVED)
    .bind(&ids)
    .fetch_all(&mut **tx)
    .await?;
    for (event, message) in events {
        let Some((_, text)) = messages.iter().find(|(id, _)| id.to_string() == message) else {
            continue;
        };
        let (mut body, mut marks) = (text.text(), text.marks().to_vec());
        show(&mut body, &mut marks);
        sqlx::query("UPDATE events SET data = data || $2 WHERE id = $1")
            .bind(event)
            .bind(json!({"body_text": body, "removed_passages": marks}))
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}
