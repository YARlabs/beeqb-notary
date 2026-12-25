//! The public side of the log: checkpoints, proofs and entries.

use axum::extract::{Query, State};
use axum::http::{HeaderName, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use notary_core::c2sp::{
    C2SP_KEY_TYPE_ED25519, c2sp_verifier_key, format_c2sp_checkpoint_body, format_c2sp_signed_note,
};
use notary_core::merkle::hash_leaf;
use notary_core::types::{Checkpoint, PROTOCOL_VERSION, WellKnownNotary};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::receipts::{CHECKPOINT_COLUMNS, CheckpointRow};

use super::AppState;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/.well-known/notary", get(well_known_notary))
        .route("/v1/log/checkpoint", get(get_checkpoint))
        .route("/v1/log/checkpoint.txt", get(get_checkpoint_c2sp))
        .route("/v1/log/proof/inclusion", get(get_inclusion_proof))
        .route("/v1/log/proof/consistency", get(get_consistency_proof))
        .route("/v1/log/entries", get(get_log_entries))
}

async fn well_known_notary(State(state): State<AppState>) -> Json<WellKnownNotary> {
    Json(WellKnownNotary {
        version: PROTOCOL_VERSION,
        notary_id: state.signer.notary_id().to_string(),
        notary_key_id: state.signer.active_key_id(),
        public_keys: state.signer.public_keys(),
        supported_versions: vec![1],
        default_storage_mode: state.config.default_storage_mode,
        max_clock_skew_sec: state.config.max_clock_skew_sec,
        rate_limits: json!({ "requests_per_min": state.config.rate_limit_per_min }),
        witness_cosignatures: Vec::new(),
        timestamp_anchors: Vec::new(),
    })
}

async fn get_checkpoint(State(state): State<AppState>) -> Result<Json<Checkpoint>, ApiError> {
    let row: Option<CheckpointRow> = sqlx::query_as(&format!(
        "SELECT {CHECKPOINT_COLUMNS} FROM checkpoints ORDER BY tree_size DESC LIMIT 1"
    ))
    .fetch_optional(&state.pool)
    .await?;
    if let Some(row) = row {
        return Ok(Json(row.into()));
    }
    let (ts, rhash) = {
        let g = state.sequencer.tree.read().unwrap();
        (g.len(), format!("sha256:{}", hex::encode(g.root())))
    };
    Ok(Json(state.signer.sign_checkpoint(ts, rhash).await?))
}

async fn get_checkpoint_c2sp(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let Json(cp) = get_checkpoint(State(state.clone())).await?;
    let body = format_c2sp_checkpoint_body(
        &cp.payload.notary_id,
        cp.payload.tree_size,
        &cp.payload.root_hash,
    )?;
    let mut sig_lines = vec![state.signer.sign_c2sp_note(&body).await?];
    for cosig in &cp.witness_cosignatures {
        if let Some(ref line) = cosig.c2sp_signature {
            sig_lines.push(line.clone());
        }
    }
    let vkey = c2sp_verifier_key(
        &cp.payload.notary_id,
        &cp.payload.notary_key_id,
        C2SP_KEY_TYPE_ED25519,
    )?;
    Ok((
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "text/plain; charset=utf-8".to_string(),
            ),
            (HeaderName::from_static("x-notary-c2sp-vkey"), vkey),
        ],
        format_c2sp_signed_note(&body, &sig_lines),
    ))
}

#[derive(Deserialize)]
struct InclusionQuery {
    leaf: u64,
    tree_size: Option<u64>,
}

async fn get_inclusion_proof(
    State(state): State<AppState>,
    Query(q): Query<InclusionQuery>,
) -> Result<Json<Value>, ApiError> {
    let guard = state.sequencer.tree.read().unwrap();
    let size = q.tree_size.unwrap_or_else(|| guard.len());
    let proof: Vec<String> = guard
        .inclusion_proof(q.leaf, size)?
        .into_iter()
        .map(|h| format!("sha256:{}", hex::encode(h)))
        .collect();
    let root = format!("sha256:{}", hex::encode(guard.root_at(size)?));
    Ok(Json(json!({
        "leaf_index": q.leaf,
        "tree_size": size,
        "root_hash": root,
        "inclusion_proof": proof,
    })))
}

#[derive(Deserialize)]
struct ConsistencyQuery {
    from: u64,
    to: u64,
}

async fn get_consistency_proof(
    State(state): State<AppState>,
    Query(q): Query<ConsistencyQuery>,
) -> Result<Json<Value>, ApiError> {
    let guard = state.sequencer.tree.read().unwrap();
    let proof: Vec<String> = guard
        .consistency_proof(q.from, q.to)?
        .into_iter()
        .map(|h| format!("sha256:{}", hex::encode(h)))
        .collect();
    Ok(Json(json!({
        "from": q.from,
        "to": q.to,
        "first_root": format!("sha256:{}", hex::encode(guard.root_at(q.from)?)),
        "second_root": format!("sha256:{}", hex::encode(guard.root_at(q.to)?)),
        "consistency_proof": proof,
    })))
}

#[derive(Deserialize)]
struct EntriesQuery {
    from: Option<u64>,
    to: Option<u64>,
}

/// One page of the log.
const MAX_ENTRIES: u64 = 1000;

const MAX_ENTRIES_BYTES: usize = 4 * 1024 * 1024;

#[derive(Serialize)]
struct LogEntryItem {
    leaf_index: u64,
    /// The hash in the Merkle tree, over the entry as it was recorded.
    leaf_hash: String,
    entry: Value,
    /// `entry` lacks `commitment.meta`: the commitment is not public.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    redacted: bool,
}

/// The public log, a page at a time: `next` is where the following page starts.
async fn get_log_entries(
    State(state): State<AppState>,
    Query(q): Query<EntriesQuery>,
) -> Result<Json<Value>, ApiError> {
    let len = state.sequencer.tree.read().unwrap().len();
    let to = q.to.unwrap_or(len).min(len);
    let from = q.from.unwrap_or(0).min(to);
    let log = state.log_store.clone();
    let rows = tokio::task::spawn_blocking(move || {
        log.read_limited(from, to.min(from + MAX_ENTRIES), MAX_ENTRIES_BYTES)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))??;
    let end = from + rows.len() as u64;
    let entries = rows
        .into_iter()
        .map(|(leaf_index, raw)| {
            let mut entry: Value =
                serde_json::from_slice(&raw).map_err(|e| ApiError::internal(e.to_string()))?;
            let redacted = redact(&mut entry);
            Ok(LogEntryItem {
                leaf_index,
                leaf_hash: format!("sha256:{}", hex::encode(hash_leaf(&raw))),
                entry,
                redacted,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(Json(json!({
        "from": from,
        "to": end,
        "next": (end < to).then_some(end),
        "tree_size": len,
        "entries": entries,
    })))
}

/// `meta` is free text of the parties. Only they read it, unless the commitment is public.
fn redact(entry: &mut Value) -> bool {
    if entry["entry_type"] != "commitment_created"
        || entry["commitment"]["storage_mode"] == "public"
    {
        return false;
    }
    entry["commitment"]
        .as_object_mut()
        .and_then(|c| c.remove("meta"))
        .is_some_and(|meta| !meta.is_null())
}
