//! What an entry has by its identifier alone, named as it is when the entry is read: entries never change,
//! while who and what they tell of does.

use std::collections::HashMap;

use serde::Serialize;
use sqlx::PgPool;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{Concerns, SecurityRecordEntry};
use crate::error::Result;

/// What an entry has by its identifier alone, as it is when the entry is read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema, sqlx::FromRow)]
pub struct Mentioned {
    /// As the entry has it.
    pub id: Uuid,
    /// The name it has now. A requester without a name has their first address, and is null when they have
    /// none left either. One merged into another since has the name of that one.
    pub name: Option<String>,
    /// The customer a requester, a site or an asset is of now; null for the others.
    pub customer_name: Option<String>,
    /// What became of it; null while it is in use.
    pub became: Option<Became>,
    /// Since when a requester, or the one they were merged into, is anonymised, which the name says; null
    /// while they are not, and for anything else.
    #[serde(with = "time::serde::rfc3339::option")]
    pub anonymised_at: Option<OffsetDateTime>,
}

/// What became of a customer, a requester, a site, an asset or a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum Became {
    /// A customer offboarded.
    Offboarded,
    /// A requester who left their customer.
    Departed,
    /// A requester merged into another.
    Merged,
    /// A site, an asset or a service retired.
    Retired,
}

/// What an entry has by its identifier alone, but for the customers of its values: what it concerns, and the
/// requesters and the assets its values hold.
fn mentioned_in(entry: &SecurityRecordEntry) -> Vec<Uuid> {
    let concerned = match entry.concerns {
        Concerns::Customer
        | Concerns::Requester
        | Concerns::Site
        | Concerns::Asset
        | Concerns::Service => entry.concerns_id,
        _ => None,
    };
    let values = [
        "address_from_requester_id",
        "merged_requester_id",
        "asset_id",
        "into_asset_id",
    ];
    let held = values.into_iter().filter_map(|name| {
        let id = entry.after.as_ref()?.get(name)?;
        id.as_str()?.parse().ok()
    });
    concerned.into_iter().chain(held).collect()
}

/// Gives each entry what it mentions, as it is now.
pub(super) async fn find(db: &PgPool, entries: &mut [SecurityRecordEntry]) -> Result<()> {
    let all: Vec<Uuid> = entries.iter().flat_map(mentioned_in).collect();
    if all.is_empty() {
        return Ok(());
    }
    // No identifier is of two of these: each is random. A merge leads to the requester who remains, also
    // after more of them (`requesters::merge`).
    let found: Vec<Mentioned> = sqlx::query_as(
        "SELECT id, name, NULL AS customer_name,
                CASE WHEN offboarded_at IS NOT NULL THEN 'offboarded' END AS became,
                NULL::timestamptz AS anonymised_at
         FROM customers WHERE id = ANY($1)
         UNION ALL
         SELECT r.id, coalesce(r.name, requester_first_address(r.id)), c.name,
                CASE WHEN r.departed_at IS NOT NULL THEN 'departed' END, r.anonymised_at
         FROM requesters r JOIN customers c ON c.id = r.customer_id WHERE r.id = ANY($1)
         UNION ALL
         SELECT m.merged_id, coalesce(r.name, requester_first_address(r.id)), c.name, 'merged',
                r.anonymised_at
         FROM requester_merges m JOIN requesters r ON r.id = m.kept_id
         JOIN customers c ON c.id = r.customer_id WHERE m.merged_id = ANY($1)
         UNION ALL
         SELECT s.id, s.name, c.name, CASE WHEN s.retired_at IS NOT NULL THEN 'retired' END, NULL
         FROM sites s JOIN customers c ON c.id = s.customer_id WHERE s.id = ANY($1)
         UNION ALL
         SELECT a.id, a.name, c.name, CASE WHEN a.retired_at IS NOT NULL THEN 'retired' END, NULL
         FROM assets a JOIN customers c ON c.id = a.customer_id WHERE a.id = ANY($1)
         UNION ALL
         SELECT id, name, NULL, CASE WHEN retired_at IS NOT NULL THEN 'retired' END, NULL
         FROM services WHERE id = ANY($1)",
    )
    .bind(&all)
    .fetch_all(db)
    .await?;
    let found: HashMap<Uuid, Mentioned> = found.into_iter().map(|it| (it.id, it)).collect();
    for entry in entries {
        entry.mentioned = mentioned_in(entry)
            .iter()
            .filter_map(|id| found.get(id).cloned())
            .collect();
    }
    Ok(())
}
