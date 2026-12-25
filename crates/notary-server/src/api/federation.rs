//! Other notaries: their checkpoints and their receipts.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use notary_core::Timestamp;
use notary_core::jcs::canonicalize_struct;
use notary_core::keys::{ed25519_pubkey_from_key_id, verify_checkpoint_signature};
use notary_core::merkle::DisclosureProof;
use notary_core::types::{
    Checkpoint, CommitmentPayload, PROTOCOL_VERSION, Receipt, SignedMandate, WellKnownNotary,
    WitnessCosignature,
};
use notary_core::verify_federated_receipt;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::outbound::check_webhook_url;
use crate::sequencer::Command;
use crate::witness_worker::worth_anchoring;
use crate::witnessing::observe;

use super::{AppState, check_admin_token};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/federation/peers",
            get(list_federation_peers).post(register_federation_peer),
        )
        .route("/v1/federation/cosign", post(federation_cosign))
        .route(
            "/v1/federation/verify-receipt",
            post(federation_verify_receipt),
        )
}

#[derive(Deserialize)]
struct RegisterPeerReq {
    well_known: WellKnownNotary,
    endpoint_url: Option<String>,
}

async fn register_federation_peer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterPeerReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    check_admin_token(&state, &headers)?;
    if req.well_known.notary_id.trim().is_empty()
        || req.well_known.notary_id == state.signer.notary_id()
    {
        return Err(ApiError::bad_request(
            "invalid_peer",
            "notary_id must be the ID of another notary",
        ));
    }
    for k in &req.well_known.public_keys {
        ed25519_pubkey_from_key_id(&k.pubkey)?;
    }
    // Peers may live in a private network: only the administrator can add one.
    if let Some(url) = req.endpoint_url.as_deref().filter(|u| !u.is_empty()) {
        check_webhook_url(url, true)?;
    }
    let now = Timestamp::now();
    sqlx::query(
        "INSERT INTO federation_peers (notary_id, endpoint_url, well_known_json, created_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (notary_id) DO UPDATE SET well_known_json = EXCLUDED.well_known_json, endpoint_url = EXCLUDED.endpoint_url",
    )
    .bind(&req.well_known.notary_id)
    .bind(&req.endpoint_url)
    .bind(json!(req.well_known))
    .bind(now)
    .execute(&state.pool)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "notary_id": req.well_known.notary_id })),
    ))
}

type PeerRow = (String, Option<String>, i64, Option<String>, Value);

async fn list_federation_peers(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let rows: Vec<PeerRow> = sqlx::query_as(
        "SELECT p.notary_id, p.endpoint_url, GREATEST(p.last_tree_size, s.tree_size),
                CASE WHEN s.tree_size > p.last_tree_size THEN s.root_hash ELSE p.last_root_hash END,
                p.well_known_json
         FROM federation_peers p LEFT JOIN seen_checkpoints s USING (notary_id)
         ORDER BY p.created_at ASC",
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({
        "peers": rows.into_iter().map(|(nid, url, ts, rh, wk)| json!({
            "notary_id": nid,
            "endpoint_url": url,
            "last_tree_size": ts,
            "last_root_hash": rh,
            "well_known": wk,
        })).collect::<Vec<_>>()
    })))
}

#[derive(Deserialize)]
struct FederationCosignReq {
    checkpoint: Checkpoint,
    #[serde(default)]
    consistency_proof: Option<Vec<String>>,
}

async fn federation_cosign(
    State(state): State<AppState>,
    Json(req): Json<FederationCosignReq>,
) -> Result<Json<WitnessCosignature>, ApiError> {
    let peer_id = &req.checkpoint.payload.notary_id;
    let row: Option<(Value, i64, Option<String>)> = sqlx::query_as(
        "SELECT well_known_json, last_tree_size, endpoint_url FROM federation_peers WHERE notary_id = $1",
    )
    .bind(peer_id)
    .fetch_optional(&state.pool)
    .await?;
    let (wk_val, last_size, endpoint_url) = row.ok_or_else(|| {
        ApiError::not_found(
            "peer_not_found",
            format!("Federation peer '{peer_id}' not found"),
        )
    })?;
    let wk: WellKnownNotary =
        serde_json::from_value(wk_val).map_err(|e| ApiError::internal(e.to_string()))?;

    let pk = wk
        .public_keys
        .iter()
        .find(|k| k.notary_key_id == req.checkpoint.payload.notary_key_id)
        .ok_or_else(|| ApiError::unauthorized("invalid_signature", "Unknown peer notary_key_id"))?;
    let cp_jcs = canonicalize_struct(&req.checkpoint.payload)?;
    verify_checkpoint_signature(&pk.pubkey, &cp_jcs, &req.checkpoint.signature)?;

    observe(
        &state.pool,
        &req.checkpoint.payload,
        req.consistency_proof.as_deref(),
    )
    .await?;

    let cosig = state.signer.sign_federation_cosignature(&cp_jcs).await?;
    let response = WitnessCosignature {
        witness_id: state.signer.notary_id().to_string(),
        witness_key_id: state.signer.active_key_id(),
        timestamp: Timestamp::now().trunc_micros(),
        signature: cosig.clone(),
        c2sp_signature: None,
    };
    let size = req.checkpoint.payload.tree_size;
    if size <= last_size as u64
        || !worth_anchoring(
            &state.pool,
            peer_id,
            endpoint_url.as_deref(),
            last_size as u64,
            size,
        )
        .await?
    {
        return Ok(Json(response));
    }
    state
        .sequencer
        .write(Command::AnchorPeerCheckpoint {
            peer_notary_id: peer_id.clone(),
            proven_from: last_size as u64,
            peer_tree_size: req.checkpoint.payload.tree_size,
            peer_root_hash: req.checkpoint.payload.root_hash.clone(),
            cosignature: cosig,
        })
        .await?;
    Ok(Json(response))
}

#[derive(Deserialize)]
struct FederationVerifyReq {
    receipt: Receipt,
    commitment: CommitmentPayload,
    #[serde(default)]
    mandates: Vec<SignedMandate>,
    #[serde(default)]
    disclosure: Option<DisclosureProof>,
}

async fn federation_verify_receipt(
    State(state): State<AppState>,
    Json(req): Json<FederationVerifyReq>,
) -> Result<Json<Value>, ApiError> {
    let rows: Vec<(Value,)> = sqlx::query_as("SELECT well_known_json FROM federation_peers")
        .fetch_all(&state.pool)
        .await?;
    let mut peers: Vec<WellKnownNotary> = rows
        .into_iter()
        .filter_map(|(v,)| serde_json::from_value(v).ok())
        .collect();

    // Include self so receipts cosigned by us also validate
    peers.push(WellKnownNotary {
        version: PROTOCOL_VERSION,
        notary_id: state.signer.notary_id().to_string(),
        notary_key_id: state.signer.active_key_id(),
        public_keys: state.signer.public_keys(),
        supported_versions: vec![1],
        default_storage_mode: state.config.default_storage_mode,
        max_clock_skew_sec: state.config.max_clock_skew_sec,
        rate_limits: json!({}),
        witness_cosignatures: Vec::new(),
        timestamp_anchors: Vec::new(),
    });

    let report = verify_federated_receipt(
        &req.receipt,
        &req.commitment,
        &peers,
        &req.mandates,
        req.disclosure.as_ref(),
    )?;
    Ok(Json(json!(report)))
}
