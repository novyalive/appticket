//! Drafts: what an agent is writing on a ticket and has not sent yet. The core keeps one draft per
//! agent and ticket, so that leaving the page or changing computer loses nothing; sending a reply
//! or a note clears it.

use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::removed_passages::{self, Text};

/// Whether the draft is a reply to the requester or an internal note.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "lowercase")]
#[sqlx(type_name = "text", rename_all = "lowercase")]
pub enum DraftMode {
    Reply,
    Note,
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct Draft {
    pub mode: DraftMode,
    pub body: String,
    /// Where a removed passage is marked in `body`: the place of each mark, in characters (Unicode code
    /// points) from 0. The text reads `[removed]` there, to be shown in the reader's language; anywhere
    /// else, somebody wrote it.
    pub removed_passages: Vec<i32>,
    /// The ticket's `removals` as the draft was read: what goes on from it says it, saved or sent.
    pub removals: i32,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

async fn ticket_id(db: &PgPool, number: i64) -> Result<Uuid> {
    sqlx::query_scalar("SELECT id FROM tickets WHERE number = $1")
        .bind(number)
        .fetch_optional(db)
        .await?
        .ok_or(Error::NotFound("ticket"))
}

/// The agent's draft on the ticket, if any.
pub async fn get(db: &PgPool, number: i64, agent: Uuid) -> Result<Option<Draft>> {
    let ticket = ticket_id(db, number).await?;
    let mut draft: Option<Draft> = sqlx::query_as(
        "SELECT d.mode, d.body, d.removed_passages, t.removals, d.updated_at
         FROM drafts d JOIN tickets t ON t.id = d.ticket_id
         WHERE d.ticket_id = $1 AND d.agent_id = $2",
    )
    .bind(ticket)
    .bind(agent)
    .fetch_optional(db)
    .await?;
    if let Some(draft) = &mut draft {
        removed_passages::show(&mut draft.body, &mut draft.removed_passages);
    }
    Ok(draft)
}

/// Saves the agent's draft; an empty body removes it. One saved while the agent is deactivated, or
/// loses the ticket's customer, is refused once that is done; so is one begun before a passage was
/// removed from the ticket ([`Text::hold_for`]).
pub async fn save(
    db: &PgPool,
    number: i64,
    agent: Uuid,
    mode: DraftMode,
    text: impl Into<Text<'_>>,
) -> Result<()> {
    let text = text.into();
    let ticket = ticket_id(db, number).await?;
    if text.body.trim().is_empty() {
        sqlx::query("DELETE FROM drafts WHERE ticket_id = $1 AND agent_id = $2")
            .bind(ticket)
            .bind(agent)
            .execute(db)
            .await?;
        return Ok(());
    }
    let mut tx = db.begin().await?;
    // A first draft refers to the ticket and to the agent, who is taken first.
    let access = crate::agents::lock_signed_in(&mut tx, agent).await?;
    crate::tickets::require_within(&mut *tx, number, &access).await?;
    text.hold_for(&mut tx, ticket).await?;
    sqlx::query(
        "INSERT INTO drafts (ticket_id, agent_id, mode, body) VALUES ($1, $2, $3, $4)
         ON CONFLICT (ticket_id, agent_id)
         DO UPDATE SET mode = $3, body = $4, removed_passages = '{}', updated_at = now()",
    )
    .bind(ticket)
    .bind(agent)
    .bind(mode)
    .bind(text.body)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Makes the draft reply of the proposal `proposal`, on the ticket, the agent's draft there, in the place
/// of the one they had, and returns it. It is read once the ticket is held, so that no passage removed
/// meanwhile comes back with it.
pub(crate) async fn save_proposed(
    db: &PgPool,
    number: i64,
    agent: Uuid,
    proposal: Uuid,
) -> Result<Draft> {
    let mut tx = db.begin().await?;
    let access = crate::agents::lock_signed_in(&mut tx, agent).await?;
    crate::tickets::require_within(&mut *tx, number, &access).await?;
    let (removals, anonymised): (i32, bool) = sqlx::query_as(
        "SELECT removals, anonymised_at IS NOT NULL FROM tickets WHERE number = $1 FOR KEY SHARE",
    )
    .bind(number)
    .fetch_one(&mut *tx)
    .await?;
    if anonymised {
        return crate::anonymising::nothing_is_added();
    }
    let mut draft: Draft = sqlx::query_as(
        "INSERT INTO drafts (ticket_id, agent_id, mode, body, removed_passages)
         SELECT p.ticket_id, $2, 'reply', p.content ->> 'body', p.removed_passages
         FROM proposals p WHERE p.id = $1
         ON CONFLICT (ticket_id, agent_id)
         DO UPDATE SET mode = excluded.mode, body = excluded.body,
                       removed_passages = excluded.removed_passages, updated_at = now()
         RETURNING mode, body, removed_passages, $3::integer AS removals, updated_at",
    )
    .bind(proposal)
    .bind(agent)
    .bind(removals)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    removed_passages::show(&mut draft.body, &mut draft.removed_passages);
    Ok(draft)
}

/// Clears the agent's draft once they sent a reply or a note on the ticket.
pub async fn clear(tx: &mut Transaction<'_, Postgres>, ticket: Uuid, agent: Uuid) -> Result<()> {
    sqlx::query("DELETE FROM drafts WHERE ticket_id = $1 AND agent_id = $2")
        .bind(ticket)
        .bind(agent)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;
    use crate::tickets::{self, TicketState};

    #[sqlx::test]
    async fn a_draft_is_per_agent_and_cleared_by_sending(db: PgPool) {
        let c = testing::customer(&db, "Brightfield").await;
        let r = testing::requester(&db, c, "ada@brightfield.test").await;
        let marco = testing::agent(&db, "marco@northgate.test").await;
        let sara = testing::agent(&db, "sara@northgate.test").await;
        let n = testing::ticket(&db, c, Some(r), "a@brightfield.test").await;

        save(&db, n, marco, DraftMode::Reply, "Buongiorno Ada,")
            .await
            .unwrap();
        save(&db, n, sara, DraftMode::Note, "Check the PSU")
            .await
            .unwrap();
        assert_eq!(
            get(&db, n, marco).await.unwrap().unwrap().body,
            "Buongiorno Ada,"
        );
        save(&db, n, marco, DraftMode::Reply, "Buongiorno Ada, grazie")
            .await
            .unwrap();
        assert_eq!(
            get(&db, n, marco).await.unwrap().unwrap().body,
            "Buongiorno Ada, grazie"
        );

        tickets::reply(
            &db,
            &crate::clock::Clock::system(),
            &testing::sender(),
            n,
            &tickets::Reply {
                author: marco,
                body: "Buongiorno Ada, grazie",
                removals: None,
                then: TicketState::Waiting,
                works: true,
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            get(&db, n, marco).await.unwrap().is_none(),
            "sending clears it"
        );
        assert!(
            get(&db, n, sara).await.unwrap().is_some(),
            "another agent's draft stays"
        );
        tickets::add_note(&db, &crate::clock::Clock::system(), n, sara, "PSU replaced")
            .await
            .unwrap();
        assert!(get(&db, n, sara).await.unwrap().is_none());

        save(&db, n, marco, DraftMode::Note, "x").await.unwrap();
        save(&db, n, marco, DraftMode::Note, "  ").await.unwrap();
        assert!(
            get(&db, n, marco).await.unwrap().is_none(),
            "an empty draft is removed"
        );
        assert!(matches!(
            get(&db, 9999, marco).await,
            Err(Error::NotFound(_))
        ));
    }
}
