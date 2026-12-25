//! Reading commitments, their signatures and receipts back from the projection and the log.

use std::sync::RwLock;

use notary_core::Timestamp;
use notary_core::merkle::{MerkleTree, hash_leaf};
use notary_core::types::{
    Checkpoint, CheckpointPayload, CommitmentPayload, IdentityLevel, LogEntryPayload,
    PROTOCOL_VERSION, PartySignatureRecord, Receipt, SignedBy,
};
use serde_json::{Value, json};
use sqlx::{PgExecutor, PgPool};

use crate::error::ApiError;
use crate::log_store::LogReader;
use crate::signer::NotarySigner;

pub const CHECKPOINT_COLUMNS: &str = "tree_size, notary_id, root_hash, timestamp, notary_key_id, signature, witness_cosignatures_json, anchors_json";

#[derive(sqlx::FromRow, serde::Deserialize)]
pub struct CheckpointRow {
    pub tree_size: i64,
    notary_id: String,
    root_hash: String,
    timestamp: Timestamp,
    notary_key_id: String,
    signature: String,
    witness_cosignatures_json: Value,
    anchors_json: Value,
}

impl From<CheckpointRow> for Checkpoint {
    fn from(row: CheckpointRow) -> Self {
        Checkpoint {
            payload: CheckpointPayload {
                version: PROTOCOL_VERSION,
                notary_id: row.notary_id,
                notary_key_id: row.notary_key_id,
                tree_size: row.tree_size as u64,
                root_hash: row.root_hash,
                timestamp: row.timestamp,
            },
            signature: row.signature,
            witness_cosignatures: serde_json::from_value(row.witness_cosignatures_json)
                .unwrap_or_default(),
            timestamp_anchors: serde_json::from_value(row.anchors_json).unwrap_or_default(),
        }
    }
}

pub fn commitment_not_found(id: &str) -> ApiError {
    ApiError::not_found("commitment_not_found", format!("Commitment {id} not found"))
}

/// The commitment and its stored status (which does not know about a passed `valid_until`).
pub async fn load_commitment(
    db: impl PgExecutor<'_>,
    id: &str,
) -> Result<(CommitmentPayload, String), ApiError> {
    let row: Option<(Value, String)> =
        sqlx::query_as("SELECT payload_json, status FROM commitments WHERE commitment_id = $1")
            .bind(id)
            .fetch_optional(db)
            .await?;
    let (payload, status) = row.ok_or_else(|| commitment_not_found(id))?;
    let commitment =
        serde_json::from_value(payload).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((commitment, status))
}

#[derive(sqlx::FromRow)]
struct SignatureRow {
    party_key_id: String,
    signed_by_role: String,
    mandate_id: Option<String>,
    principal_key_id: Option<String>,
    signature: String,
    created_at: Timestamp,
    identity_level: Option<String>,
    attested_by: Option<String>,
}

/// Signatures of a commitment in log order.
pub async fn load_signatures(
    db: impl PgExecutor<'_>,
    commitment_id: &str,
) -> Result<Vec<PartySignatureRecord>, ApiError> {
    let rows: Vec<SignatureRow> = sqlx::query_as(
        "SELECT s.party_key_id, s.signed_by_role, s.mandate_id, s.principal_key_id, s.signature, s.created_at, k.identity_level, k.attested_by
         FROM signatures s LEFT JOIN keys k ON k.key_id = s.party_key_id
         WHERE s.commitment_id = $1 ORDER BY s.leaf_index",
    )
    .bind(commitment_id)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| PartySignatureRecord {
            party_key_id: r.party_key_id,
            signed_by: if r.signed_by_role == "agent" {
                SignedBy::Agent
            } else {
                SignedBy::Human
            },
            mandate_id: r.mandate_id,
            principal: r.principal_key_id,
            signature: r.signature,
            attested_by: r.attested_by,
            identity_level: r
                .identity_level
                .and_then(|l| serde_json::from_value(json!(l)).ok())
                .unwrap_or(IdentityLevel::L0),
            signed_at: r.created_at,
        })
        .collect())
}

/// What a receipt says happened, as recorded in its leaf.
fn event_name(entry: &LogEntryPayload) -> &'static str {
    match entry {
        LogEntryPayload::CommitmentCreated { .. } => "created",
        LogEntryPayload::SignatureAdded { .. } => "signed",
        LogEntryPayload::CommitmentActivated { .. } => "activated",
        LogEntryPayload::CommitmentAmended { .. } => "amended",
        LogEntryPayload::EventRecorded { event_type, .. } => event_type.as_str(),
        _ => "recorded",
    }
}

pub fn build_receipt(
    tree: &RwLock<MerkleTree>,
    commitment_id: &str,
    leaf_index: u64,
    leaf_payload: LogEntryPayload,
    leaf_hash: [u8; 32],
    signatures: Vec<PartySignatureRecord>,
    checkpoint: Checkpoint,
) -> Result<Receipt, ApiError> {
    let inclusion_proof = tree
        .read()
        .unwrap()
        .inclusion_proof(leaf_index, checkpoint.payload.tree_size)?
        .into_iter()
        .map(|h| format!("sha256:{}", hex::encode(h)))
        .collect();
    Ok(Receipt {
        version: PROTOCOL_VERSION,
        notary_id: checkpoint.payload.notary_id.clone(),
        notary_key_id: checkpoint.payload.notary_key_id.clone(),
        commitment_id: commitment_id.to_string(),
        event: event_name(&leaf_payload).to_string(),
        leaf_index,
        leaf_hash: format!("sha256:{}", hex::encode(leaf_hash)),
        leaf_payload,
        inclusion_proof,
        witness_cosignatures: checkpoint.witness_cosignatures.clone(),
        timestamp_anchors: checkpoint.timestamp_anchors.clone(),
        checkpoint,
        signatures,
    })
}

/// The latest receipt of a commitment: its last lifecycle event, else its activation, else its
/// last signature, else its creation.
pub async fn fetch_receipt_for_commitment(
    pool: &PgPool,
    log: &LogReader,
    tree: &RwLock<MerkleTree>,
    signer: &dyn NotarySigner,
    commitment_id: &str,
) -> Result<Receipt, ApiError> {
    let leaf: Option<(i64,)> = sqlx::query_as(
        "SELECT COALESCE(
            (SELECT MAX(leaf_index) FROM events WHERE commitment_id = c.commitment_id),
            activated_leaf_index,
            (SELECT MAX(leaf_index) FROM signatures WHERE commitment_id = c.commitment_id),
            created_leaf_index)
         FROM commitments c WHERE commitment_id = $1",
    )
    .bind(commitment_id)
    .fetch_optional(pool)
    .await?;
    let leaf_index = leaf.ok_or_else(|| commitment_not_found(commitment_id))?.0 as u64;

    let (_, raw) = log
        .read_range(leaf_index, leaf_index + 1)?
        .pop()
        .ok_or_else(|| ApiError::internal("log entry missing for receipt"))?;
    let leaf_payload: LogEntryPayload =
        serde_json::from_slice(&raw).map_err(|e| ApiError::internal(e.to_string()))?;

    // The best checkpoint that covers the leaf: cosigned by witnesses, then timestamped, then
    // the latest. Each branch reads one index entry.
    let witnessed = "witness_cosignatures_json <> '[]'::jsonb";
    let anchored = "anchors_json <> '[]'::jsonb";
    let branches = [
        format!("{witnessed} AND {anchored}"),
        witnessed.to_string(),
        anchored.to_string(),
        "TRUE".to_string(),
    ]
    .iter()
    .enumerate()
    .map(|(rank, cond)| {
        format!(
            "(SELECT {rank} AS rank, {CHECKPOINT_COLUMNS} FROM checkpoints WHERE tree_size > $1 AND {cond} ORDER BY tree_size DESC LIMIT 1)"
        )
    })
    .collect::<Vec<_>>()
    .join(" UNION ALL ");
    let row: Option<CheckpointRow> = sqlx::query_as(&format!(
        "SELECT {CHECKPOINT_COLUMNS} FROM ({branches}) q ORDER BY rank LIMIT 1"
    ))
    .bind(leaf_index as i64)
    .fetch_optional(pool)
    .await?;
    let checkpoint = match row {
        Some(row) => row.into(),
        None => {
            let (size, root) = {
                let tree = tree.read().unwrap();
                (tree.len(), format!("sha256:{}", hex::encode(tree.root())))
            };
            signer.sign_checkpoint(size, root).await?
        }
    };
    build_receipt(
        tree,
        commitment_id,
        leaf_index,
        leaf_payload,
        hash_leaf(&raw),
        load_signatures(pool, commitment_id).await?,
        checkpoint,
    )
}
