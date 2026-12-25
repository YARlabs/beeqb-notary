//! Who a key is and what it may see.

use notary_core::Timestamp;
use notary_core::types::{CommitmentPayload, SignedMandate};
use serde_json::{Value, json};
use sqlx::{PgExecutor, PgPool};

use crate::error::ApiError;

#[derive(sqlx::FromRow)]
pub struct KeyState {
    pub rotated_to: Option<String>,
    pub revoked_at: Option<Timestamp>,
}

impl KeyState {
    pub fn require_not_revoked(&self, key_id: &str) -> Result<(), ApiError> {
        if self.revoked_at.is_some() {
            return Err(ApiError::forbidden(
                "key_revoked",
                format!("Key {key_id} has been revoked"),
            ));
        }
        Ok(())
    }

    /// Neither revoked nor replaced. A rotated-out key still reads and reports on what it signed
    /// before, but takes on nothing new.
    pub fn require_current(&self, key_id: &str) -> Result<(), ApiError> {
        self.require_not_revoked(key_id)?;
        if let Some(next) = &self.rotated_to {
            return Err(ApiError::forbidden(
                "key_rotated",
                format!("Key {key_id} was replaced by {next}; use the new key"),
            )
            .with_details(json!({ "rotated_to": next })));
        }
        Ok(())
    }
}

pub async fn key_state(
    db: impl PgExecutor<'_>,
    key_id: &str,
) -> Result<Option<KeyState>, ApiError> {
    Ok(
        sqlx::query_as("SELECT rotated_to, revoked_at FROM keys WHERE key_id = $1")
            .bind(key_id)
            .fetch_optional(db)
            .await?,
    )
}

/// A key that ever accepted a mandate is an agent key for good: if it became an ordinary key
/// again once its mandate ended, revoking the mandate would lift the limits instead.
pub async fn is_agent_key(db: impl PgExecutor<'_>, key_id: &str) -> Result<bool, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM mandates WHERE agent_key_id = $1 AND accepted_at IS NOT NULL)",
    )
    .bind(key_id)
    .fetch_one(db)
    .await?)
}

/// Accepted, unrevoked mandates of `principal` for agents that are parties of `commitment`, as
/// far as they cover it.
pub async fn agent_mandates(
    db: impl PgExecutor<'_>,
    principal: &str,
    commitment: &CommitmentPayload,
) -> Result<Vec<SignedMandate>, ApiError> {
    let parties: Vec<&str> = commitment
        .parties
        .iter()
        .map(|p| p.key_id.as_str())
        .collect();
    let rows: Vec<Value> = sqlx::query_scalar(
        "SELECT payload_json FROM mandates
         WHERE principal_key_id = $1 AND agent_key_id = ANY($2)
           AND accepted_at IS NOT NULL AND revoked_at IS NULL
         ORDER BY created_at DESC",
    )
    .bind(principal)
    .bind(parties)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|v| serde_json::from_value::<SignedMandate>(v).ok())
        .filter(|m| m.payload.check_scope(commitment).is_ok())
        .collect())
}

/// `key_id` and every key it replaced.
pub async fn key_lineage(pool: &PgPool, key_id: &str) -> Result<Vec<String>, ApiError> {
    Ok(sqlx::query_scalar(
        "WITH RECURSIVE lineage(key_id) AS (
            SELECT $1::text
            UNION
            SELECT k.key_id FROM keys k JOIN lineage l ON k.rotated_to = l.key_id
         ) SELECT key_id FROM lineage",
    )
    .bind(key_id)
    .fetch_all(pool)
    .await?)
}

/// A restricted commitment is readable by its parties (also with the key that replaced theirs),
/// by a principal who signed or whose agent signed it, and by a principal whose agent still has
/// to sign it.
pub async fn can_read_commitment(
    pool: &PgPool,
    caller: &str,
    commitment_id: &str,
    commitment: &CommitmentPayload,
) -> Result<bool, ApiError> {
    let keys = key_lineage(pool, caller).await?;
    if commitment.parties.iter().any(|p| keys.contains(&p.key_id)) {
        return Ok(true);
    }
    let signed_for: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM signatures s JOIN mandates m ON m.principal_key_id = s.principal_key_id AND m.agent_key_id = s.party_key_id
          WHERE s.commitment_id = $1 AND s.principal_key_id = ANY($2) AND m.accepted_at IS NOT NULL)",
    )
    .bind(commitment_id)
    .bind(&keys)
    .fetch_one(pool)
    .await?;
    if signed_for {
        return Ok(true);
    }
    let signed: Vec<String> =
        sqlx::query_scalar("SELECT party_key_id FROM signatures WHERE commitment_id = $1")
            .bind(commitment_id)
            .fetch_all(pool)
            .await?;
    Ok(agent_mandates(pool, caller, commitment)
        .await?
        .iter()
        .any(|m| !signed.contains(&m.payload.agent)))
}
