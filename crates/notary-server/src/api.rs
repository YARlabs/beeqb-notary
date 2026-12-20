use std::convert::Infallible;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderName, StatusCode, Uri, header};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Redirect};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, SubsecRound, Utc};
use futures_util_or_tokio_stream::Stream;
use notary_core::c2sp::{
    C2SP_KEY_TYPE_ED25519, c2sp_verifier_key, format_c2sp_checkpoint_body, format_c2sp_signed_note,
    verify_c2sp_cosignature_v1,
};
use notary_core::envelope::SealedEnvelope;
use notary_core::jcs::{canonicalize_struct, parse_sha256_prefixed};
use notary_core::keys::{
    ed25519_pubkey_from_key_id, verify_checkpoint_signature, verify_federation_cosignature,
    verify_identity_attestation, verify_witness_checkpoint_at,
};
use notary_core::merkle::{DisclosureProof, verify_consistency_proof, verify_disclosure_proof};
use notary_core::types::{
    Checkpoint, CheckpointPayload, CommitmentPayload, EventType, IdentityLevel, MoneyAmount,
    PROTOCOL_VERSION, Receipt, SignedBy, SignedMandate, StorageMode, TrustedWitness,
    WellKnownNotary, WitnessCosignature,
};
use notary_core::verify_federated_receipt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

use crate::auth::verify_signed_http;
use crate::config::ServerConfig;
use crate::error::ApiError;
use crate::evidence_store::EvidenceStore;
use crate::log_store::LogStore;
use crate::rate_limit::RateLimiter;
use crate::sequencer::{SequencerCommand, SequencerHandle, fetch_receipt_for_commitment};
use crate::signer::NotarySigner;

mod futures_util_or_tokio_stream {
    pub use tokio_stream::Stream;
}

#[derive(Clone)]
pub struct AppState {
    pub config: ServerConfig,
    pub pool: PgPool,
    pub sequencer: Arc<SequencerHandle>,
    pub log_store: Arc<LogStore>,
    pub evidence_store: Arc<dyn EvidenceStore>,
    pub signer: Arc<dyn NotarySigner>,
    pub rate_limiter: Arc<RateLimiter>,
}

pub fn build_app(state: AppState) -> Router {
    Router::new()
        .route("/", get(serve_landing))
        .route("/app", get(serve_console))
        .route("/ui", get(|| async { Redirect::permanent("/app") }))
        .route("/llm.txt", get(serve_llm_txt))
        .route("/llms.txt", get(serve_llm_txt))
        .route("/skills/notary/SKILL.md", get(serve_skill_md))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/.well-known/notary", get(well_known_notary))
        .route("/v1/keys", post(register_key))
        .route("/v1/keys/{id}/rotate", post(rotate_key))
        .route("/v1/keys/{id}/revoke", post(revoke_key))
        .route("/v1/keys/{id}/attest", post(attest_key))
        .route("/v1/identity/providers", post(register_identity_provider))
        .route(
            "/v1/federation/peers",
            get(list_federation_peers).post(register_federation_peer),
        )
        .route("/v1/federation/cosign", post(federation_cosign))
        .route(
            "/v1/federation/verify-receipt",
            post(federation_verify_receipt),
        )
        .route("/v1/mandates", get(list_mandates).post(register_mandate))
        .route("/v1/mandates/{id}/revoke", post(revoke_mandate))
        .route("/v1/approvals/pending", get(list_pending_approvals))
        .route("/v1/commitments", post(create_commitment))
        .route("/v1/commitments/{id}", get(get_commitment))
        .route("/v1/commitments/{id}/receipt", get(get_receipt))
        .route("/v1/commitments/{id}/chain", get(get_chain))
        .route("/v1/commitments/{id}/signatures", post(add_signature))
        .route("/v1/commitments/{id}/events", post(record_event))
        .route(
            "/v1/commitments/{id}/webhooks",
            get(list_webhooks).post(register_webhook),
        )
        .route(
            "/v1/commitments/{id}/verify-disclosure",
            post(verify_disclosure),
        )
        .route("/v1/commitments/{id}/stream", get(stream_commitment))
        .route(
            "/v1/evidence/{id}",
            get(get_evidence)
                .put(put_evidence)
                .layer(DefaultBodyLimit::max(50 * 1024 * 1024)),
        )
        .route("/v1/log/checkpoint", get(get_checkpoint))
        .route("/v1/log/checkpoint.txt", get(get_checkpoint_c2sp))
        .route("/v1/log/witness", post(post_witness_cosignature))
        .route(
            "/v1/log/witnesses",
            get(list_witnesses).post(register_witness),
        )
        .route("/v1/log/witnesses/{id}", delete(revoke_witness))
        .route("/v1/log/proof/inclusion", get(get_inclusion_proof))
        .route("/v1/log/proof/consistency", get(get_consistency_proof))
        .route("/v1/log/entries", get(get_log_entries))
        .with_state(state)
}

async fn serve_landing() -> Html<&'static str> {
    Html(include_str!("../ui/landing.html"))
}

async fn serve_console() -> Html<&'static str> {
    Html(include_str!("../ui/index.html"))
}

async fn serve_llm_txt() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        include_str!("../ui/llm.txt"),
    )
}

async fn serve_skill_md() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
        include_str!("../../../skills/notary/SKILL.md"),
    )
}

async fn healthz(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "notary_id": state.signer.notary_id(),
        "version": PROTOCOL_VERSION,
    }))
}

async fn readyz(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    sqlx::query("SELECT 1")
        .execute(&state.pool)
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "not_ready",
                format!("database unavailable: {e}"),
            )
        })?;
    let tree_size = state.sequencer.tree.read().unwrap().len();
    Ok(Json(json!({
        "status": "ready",
        "tree_size": tree_size,
    })))
}

async fn metrics(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let tree_size = state.sequencer.tree.read().unwrap().len();
    let commitments_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM commitments")
        .fetch_one(&state.pool)
        .await?;
    let pending_commitments: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM commitments WHERE status = 'pending'")
            .fetch_one(&state.pool)
            .await?;
    let keys_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM keys")
        .fetch_one(&state.pool)
        .await?;
    let mandates_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mandates")
        .fetch_one(&state.pool)
        .await?;
    let peers_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM federation_peers")
        .fetch_one(&state.pool)
        .await?;
    let witnesses_total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM witnesses WHERE active = TRUE")
            .fetch_one(&state.pool)
            .await?;

    let body = format!(
        "# HELP notary_log_tree_size Current number of leaves in the Merkle log\n\
         # TYPE notary_log_tree_size gauge\n\
         notary_log_tree_size {tree_size}\n\
         # HELP notary_commitments_total Total commitments recorded\n\
         # TYPE notary_commitments_total gauge\n\
         notary_commitments_total {commitments_total}\n\
         # HELP notary_pending_commitments Commitments currently in pending state\n\
         # TYPE notary_pending_commitments gauge\n\
         notary_pending_commitments {pending_commitments}\n\
         # HELP notary_keys_total Total registered party keys\n\
         # TYPE notary_keys_total gauge\n\
         notary_keys_total {keys_total}\n\
         # HELP notary_mandates_total Total registered agent mandates\n\
         # TYPE notary_mandates_total gauge\n\
         notary_mandates_total {mandates_total}\n\
         # HELP notary_federation_peers_total Total registered federation peers\n\
         # TYPE notary_federation_peers_total gauge\n\
         notary_federation_peers_total {peers_total}\n\
         # HELP notary_witnesses_total Total active authorized witnesses\n\
         # TYPE notary_witnesses_total gauge\n\
         notary_witnesses_total {witnesses_total}\n"
    );

    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    ))
}

/// Admin operations (identity providers, federation peers) fail closed: with no
/// `NOTARY_ADMIN_TOKEN` configured they are disabled, never open to everyone.
fn check_admin_token(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let Some(expected) = state
        .config
        .admin_token
        .as_deref()
        .filter(|t| !t.trim().is_empty())
    else {
        return Err(ApiError::forbidden(
            "admin_disabled",
            "Admin operations are disabled: set NOTARY_ADMIN_TOKEN",
        ));
    };
    let provided = headers
        .get("x-notary-admin-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        return Err(ApiError::unauthorized(
            "invalid_signature",
            "Missing or invalid X-Notary-Admin-Token",
        ));
    }
    Ok(())
}

/// Compares secrets without leaking the position of the first difference through timing.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    method: &str,
    uri: &Uri,
    body: &[u8],
    allow_unregistered: bool,
) -> Result<String, ApiError> {
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or(uri.path());
    let auth = verify_signed_http(
        &state.pool,
        headers,
        method,
        path_and_query,
        body,
        state.config.max_clock_skew_sec,
        allow_unregistered,
    )
    .await?;
    state.rate_limiter.check(&auth.key_id)?;
    Ok(auth.key_id)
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

#[derive(Deserialize)]
struct RegisterKeyReq {
    key_id: String,
    pubkey: String,
    enc_pubkey: Option<String>,
    #[serde(default)]
    identity_level: IdentityLevel,
    attested_by: Option<String>,
}

async fn register_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, true).await?;
    let req: RegisterKeyReq = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("invalid_canonical_json", e.to_string()))?;
    if caller != req.key_id {
        return Err(ApiError::unauthorized(
            "invalid_signature",
            "X-Notary-Key must match key_id being registered",
        ));
    }
    let res = state
        .sequencer
        .send(|reply| SequencerCommand::RegisterKey {
            key_id: req.key_id,
            pubkey: req.pubkey,
            enc_pubkey: req.enc_pubkey,
            identity_level: req.identity_level,
            attested_by: req.attested_by,
            reply,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(res)))
}

#[derive(Deserialize)]
struct RotateKeyReq {
    new_key_id: String,
    new_pubkey: String,
    new_enc_pubkey: Option<String>,
    signature: String,
}

async fn rotate_key(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, false).await?;
    if caller != id {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Can only rotate own key",
        ));
    }
    let req: RotateKeyReq = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("invalid_canonical_json", e.to_string()))?;
    let res = state
        .sequencer
        .send(|reply| SequencerCommand::RotateKey {
            old_key_id: id,
            new_key_id: req.new_key_id,
            new_pubkey: req.new_pubkey,
            new_enc_pubkey: req.new_enc_pubkey,
            signature: req.signature,
            reply,
        })
        .await?;
    Ok(Json(res))
}

#[derive(Deserialize)]
struct RevokeReq {
    signature: String,
}

async fn revoke_key(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, false).await?;
    if caller != id {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Can only revoke own key",
        ));
    }
    let req: RevokeReq = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("invalid_canonical_json", e.to_string()))?;
    let res = state
        .sequencer
        .send(|reply| SequencerCommand::RevokeKey {
            key_id: id,
            signature: req.signature,
            reply,
        })
        .await?;
    Ok(Json(res))
}

async fn register_mandate(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, false).await?;
    let mandate: SignedMandate = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("invalid_canonical_json", e.to_string()))?;
    if caller != mandate.payload.principal {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Only principal can register a mandate",
        ));
    }
    let res = state
        .sequencer
        .send(|reply| SequencerCommand::RegisterMandate { mandate, reply })
        .await?;
    Ok((StatusCode::CREATED, Json(res)))
}

async fn revoke_mandate(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, false).await?;
    let req: RevokeReq = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("invalid_canonical_json", e.to_string()))?;
    let res = state
        .sequencer
        .send(|reply| SequencerCommand::RevokeMandate {
            mandate_id: id,
            actor_key_id: caller,
            signature: req.signature,
            reply,
        })
        .await?;
    Ok(Json(res))
}

#[derive(Deserialize)]
struct CreateCommitmentReq {
    commitment: CommitmentPayload,
    signature: String,
    #[serde(default = "default_human")]
    signed_by: SignedBy,
    mandate_id: Option<String>,
    amount: Option<MoneyAmount>,
}

fn default_human() -> SignedBy {
    SignedBy::Human
}

async fn create_commitment(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(StatusCode, Json<notary_core::types::Receipt>), ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, false).await?;
    let req: CreateCommitmentReq = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("invalid_canonical_json", e.to_string()))?;
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let request_hash = hex::encode(Sha256::digest(&body));

    let receipt = state
        .sequencer
        .send(|reply| SequencerCommand::CreateCommitment {
            actor_key_id: caller,
            commitment: req.commitment,
            signature: req.signature,
            signed_by: req.signed_by,
            mandate_id: req.mandate_id,
            amount: req.amount,
            idempotency_key,
            request_hash,
            reply,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(receipt)))
}

#[derive(Deserialize)]
struct AddSignatureReq {
    signature: String,
    #[serde(default = "default_human")]
    signed_by: SignedBy,
    mandate_id: Option<String>,
    amount: Option<MoneyAmount>,
}

async fn add_signature(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Json<notary_core::types::Receipt>, ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, false).await?;
    let req: AddSignatureReq = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("invalid_canonical_json", e.to_string()))?;
    let receipt = state
        .sequencer
        .send(|reply| SequencerCommand::AddSignature {
            commitment_id: id,
            actor_key_id: caller,
            signature: req.signature,
            signed_by: req.signed_by,
            mandate_id: req.mandate_id,
            amount: req.amount,
            reply,
        })
        .await?;
    Ok(Json(receipt))
}

#[derive(Deserialize)]
struct RecordEventReq {
    event_type: EventType,
    payload_hash: Option<String>,
    signature: String,
}

async fn record_event(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Json<notary_core::types::Receipt>, ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, false).await?;
    let req: RecordEventReq = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("invalid_canonical_json", e.to_string()))?;
    let receipt = state
        .sequencer
        .send(|reply| SequencerCommand::RecordEvent {
            commitment_id: id,
            actor_key_id: caller,
            event_type: req.event_type,
            payload_hash: req.payload_hash,
            signature: req.signature,
            reply,
        })
        .await?;
    Ok(Json(receipt))
}

async fn authorize_commitment_read(
    state: &AppState,
    headers: &HeaderMap,
    uri: &Uri,
    commitment: &CommitmentPayload,
) -> Result<(), ApiError> {
    if commitment.storage_mode == StorageMode::Public {
        return Ok(());
    }
    let caller = authenticate(state, headers, "GET", uri, b"", false).await?;
    if commitment.parties.iter().any(|p| p.key_id == caller) {
        return Ok(());
    }
    // Also allow principal of any agent party
    for p in &commitment.parties {
        let is_principal: Option<(String,)> = sqlx::query_as(
            "SELECT mandate_id FROM mandates WHERE principal_key_id = $1 AND agent_key_id = $2 LIMIT 1",
        )
        .bind(&caller)
        .bind(&p.key_id)
        .fetch_optional(&state.pool)
        .await?;
        if is_principal.is_some() {
            return Ok(());
        }
    }
    Err(ApiError::forbidden(
        "scope_denied",
        "Commitment details are restricted to parties",
    ))
}

/// The amendment chain a commitment belongs to (SPEC §5, `prev`): from the original
/// commitment to the one in force now (`head`), plus amendments of the head still collecting
/// signatures. Readable by whoever may read the requested commitment.
async fn get_chain(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, ApiError> {
    const MAX_LINKS: usize = 1000;
    type Row = (Value, String, DateTime<Utc>, Option<String>);
    let load = |cid: String| {
        let pool = state.pool.clone();
        async move {
            sqlx::query_as::<_, Row>(
                "SELECT payload_json, CASE WHEN status IN ('pending', 'active') AND valid_until IS NOT NULL AND valid_until < NOW() THEN 'expired' ELSE status END, created_at, prev_id FROM commitments WHERE commitment_id = $1",
            )
            .bind(cid)
            .fetch_optional(&pool)
            .await
        }
    };
    let (payload_val, ..) = load(id.clone()).await?.ok_or_else(|| {
        ApiError::not_found("commitment_not_found", format!("Commitment {id} not found"))
    })?;
    let commitment: CommitmentPayload =
        serde_json::from_value(payload_val).map_err(|e| ApiError::internal(e.to_string()))?;
    authorize_commitment_read(&state, &headers, &uri, &commitment).await?;

    let link = |cid: &str, status: &str, created_at: DateTime<Utc>| json!({"commitment_id": cid, "status": status, "created_at": created_at});
    // Up to the original.
    let mut back = Vec::new();
    let mut cur = Some(id.clone());
    while let Some(cid) = cur.take() {
        if back.len() >= MAX_LINKS {
            return Err(ApiError::internal("amendment chain too long"));
        }
        let Some((_, status, created_at, prev)) = load(cid.clone()).await? else {
            break;
        };
        back.push(link(&cid, &status, created_at));
        cur = prev;
    }
    back.reverse();
    // Down to the commitment in force: each link is the amendment recorded on the previous one.
    let mut chain = back;
    let mut tip = id.clone();
    loop {
        if chain.len() >= MAX_LINKS {
            return Err(ApiError::internal("amendment chain too long"));
        }
        let next: Option<String> = sqlx::query_scalar(
            "SELECT payload_hash FROM events WHERE commitment_id = $1 AND event_type = 'amended' ORDER BY leaf_index DESC LIMIT 1",
        )
        .bind(&tip)
        .fetch_optional(&state.pool)
        .await?
        .flatten();
        let Some(next) = next else { break };
        let Some((_, status, created_at, _)) = load(next.clone()).await? else {
            break;
        };
        chain.push(link(&next, &status, created_at));
        tip = next;
    }
    let pending: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT commitment_id, created_at FROM commitments WHERE prev_id = $1 AND status = 'pending' AND (valid_until IS NULL OR valid_until > NOW()) ORDER BY created_at ASC",
    )
    .bind(&tip)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({
        "commitment_id": id,
        "root": chain.first().map(|c| c["commitment_id"].clone()),
        "head": tip,
        "chain": chain,
        "pending_amendments": pending.into_iter().map(|(c, t)| link(&c, "pending", t)).collect::<Vec<_>>(),
    })))
}

// Status columns are stored when the log changes; a deadline can pass with no new entry,
// so reads report `expired` for pending/active commitments past `valid_until`.
async fn get_commitment(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, ApiError> {
    let row: Option<(Value, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT payload_json, CASE WHEN status IN ('pending', 'active') AND valid_until IS NOT NULL AND valid_until < NOW() THEN 'expired' ELSE status END, created_at FROM commitments WHERE commitment_id = $1",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await?;
    let (payload_val, status, created_at) = row.ok_or_else(|| {
        ApiError::not_found("commitment_not_found", format!("Commitment {id} not found"))
    })?;
    let commitment: CommitmentPayload =
        serde_json::from_value(payload_val).map_err(|e| ApiError::internal(e.to_string()))?;

    authorize_commitment_read(&state, &headers, &uri, &commitment).await?;

    let sigs: Vec<(String, String, Option<String>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT party_key_id, signed_by_role, mandate_id, created_at FROM signatures WHERE commitment_id = $1 ORDER BY leaf_index ASC",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await?;

    let events: Vec<(String, String, Option<String>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT event_type, actor_key_id, payload_hash, created_at FROM events WHERE commitment_id = $1 ORDER BY leaf_index ASC",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(json!({
        "commitment_id": id,
        "status": status,
        "created_at": created_at,
        "commitment": commitment,
        "signatures": sigs.into_iter().map(|(k, r, m, t)| json!({
            "party_key_id": k, "signed_by": r, "mandate_id": m, "signed_at": t
        })).collect::<Vec<_>>(),
        "events": events.into_iter().map(|(e, a, p, t)| json!({
            "event_type": e, "actor_key_id": a, "payload_hash": p, "created_at": t
        })).collect::<Vec<_>>(),
    })))
}

async fn get_receipt(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<notary_core::types::Receipt>, ApiError> {
    let row: Option<(Value,)> =
        sqlx::query_as("SELECT payload_json FROM commitments WHERE commitment_id = $1")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await?;
    let (payload_val,) = row.ok_or_else(|| {
        ApiError::not_found("commitment_not_found", format!("Commitment {id} not found"))
    })?;
    let commitment: CommitmentPayload =
        serde_json::from_value(payload_val).map_err(|e| ApiError::internal(e.to_string()))?;

    authorize_commitment_read(&state, &headers, &uri, &commitment).await?;

    let receipt = fetch_receipt_for_commitment(
        &state.pool,
        &state.log_store,
        &state.sequencer.tree,
        state.signer.as_ref(),
        &id,
    )
    .await?;
    Ok(Json(receipt))
}

async fn verify_disclosure(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(proof): Json<DisclosureProof>,
) -> Result<Json<Value>, ApiError> {
    let row: Option<(Option<String>, String)> = sqlx::query_as(
        "SELECT evidence_root, terms_hash FROM commitments WHERE commitment_id = $1",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await?;
    let (ev_root_opt, terms_hash) = row.ok_or_else(|| {
        ApiError::not_found("commitment_not_found", format!("Commitment {id} not found"))
    })?;
    let expected_root = if ev_root_opt.as_deref() == Some(proof.evidence_root.as_str()) {
        proof.evidence_root.clone()
    } else if terms_hash == proof.evidence_root {
        terms_hash
    } else {
        ev_root_opt.unwrap_or(terms_hash)
    };
    verify_disclosure_proof(&proof, &expected_root)?;
    Ok(Json(json!({
        "valid": true,
        "commitment_id": id,
        "evidence_root": expected_root,
        "leaf_index": proof.leaf_index
    })))
}

async fn stream_commitment(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let rx = state.sequencer.sse_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(move |msg| match msg {
        Ok(ev) if ev.commitment_id == id => {
            let data = json!({
                "commitment_id": ev.commitment_id,
                "event_type": ev.event_type,
                "status": ev.status,
                "leaf_index": ev.leaf_index,
                "timestamp": ev.timestamp,
            });
            Some(Ok(SseEvent::default().data(data.to_string())))
        }
        _ => None,
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[derive(Deserialize)]
struct PutEvidenceReq {
    #[serde(default)]
    storage_mode: StorageMode,
    envelope: Option<SealedEnvelope>,
    public_bundle: Option<Value>,
}

async fn put_evidence(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let caller = authenticate(&state, &headers, "PUT", &uri, &body, false).await?;
    let req: PutEvidenceReq = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("invalid_canonical_json", e.to_string()))?;

    let (blob_bytes, wrapped_ceks) = match req.storage_mode {
        StorageMode::Public => {
            let pb = req.public_bundle.ok_or_else(|| {
                ApiError::bad_request("invalid_request", "public_bundle required for public mode")
            })?;
            (serde_json::to_vec(&pb).unwrap(), json!([]))
        }
        StorageMode::SelfOnly => {
            return Err(ApiError::bad_request(
                "invalid_request",
                "self storage_mode does not upload evidence to notary",
            ));
        }
        StorageMode::Sealed | StorageMode::Escrowed => {
            let env = req.envelope.ok_or_else(|| {
                ApiError::bad_request("invalid_request", "envelope required for sealed/escrowed")
            })?;
            if env.evidence_root != id {
                return Err(ApiError::bad_request(
                    "invalid_hash",
                    "envelope.evidence_root does not match URL id",
                ));
            }
            let ceks = serde_json::to_value(&env.wrapped_ceks).unwrap();
            (serde_json::to_vec(&env).unwrap(), ceks)
        }
    };

    let uri_str = state.evidence_store.put(&id, &blob_bytes).await?;
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO evidence_blobs (evidence_root, storage_mode, ciphertext_uri, wrapped_ceks_json, size_bytes, uploader_key_id, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (evidence_root) DO NOTHING",
    )
    .bind(&id)
    .bind(serde_json::to_value(req.storage_mode).unwrap().as_str().unwrap())
    .bind(&uri_str)
    .bind(wrapped_ceks)
    .bind(blob_bytes.len() as i64)
    .bind(&caller)
    .bind(now)
    .execute(&state.pool)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(
            json!({ "evidence_root": id, "storage_mode": req.storage_mode, "size_bytes": blob_bytes.len() }),
        ),
    ))
}

async fn get_evidence(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, ApiError> {
    let row: Option<(String, String, Value)> = sqlx::query_as(
        "SELECT storage_mode, uploader_key_id, wrapped_ceks_json FROM evidence_blobs WHERE evidence_root = $1",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await?;
    let (mode_str, uploader, wrapped_ceks) = row.ok_or_else(|| {
        ApiError::not_found("evidence_not_found", format!("Evidence {id} not found"))
    })?;

    if mode_str != "public" {
        let caller = authenticate(&state, &headers, "GET", &uri, b"", false).await?;
        let mut authorized = caller == uploader;
        if !authorized && let Some(arr) = wrapped_ceks.as_array() {
            authorized = arr.iter().any(|w| {
                w.get("recipient_key_id").and_then(|v| v.as_str()) == Some(caller.as_str())
            });
        }
        if !authorized {
            // Check if caller is a party on a commitment referencing this evidence_root
            let commitments: Vec<(Value,)> =
                sqlx::query_as("SELECT payload_json FROM commitments WHERE evidence_root = $1")
                    .bind(&id)
                    .fetch_all(&state.pool)
                    .await?;
            for (cval,) in commitments {
                if let Ok(c) = serde_json::from_value::<CommitmentPayload>(cval)
                    && c.parties.iter().any(|p| p.key_id == caller)
                {
                    authorized = true;
                    break;
                }
            }
        }
        if !authorized {
            return Err(ApiError::forbidden(
                "scope_denied",
                "Evidence access restricted to recipients and commitment parties",
            ));
        }
    }

    let bytes = state.evidence_store.get(&id).await?;
    let val: Value = serde_json::from_slice(&bytes)
        .map_err(|e| ApiError::internal(format!("corrupt evidence blob: {e}")))?;
    Ok(Json(val))
}

type CheckpointRow = (
    i64,
    String,
    String,
    DateTime<Utc>,
    String,
    String,
    Value,
    Value,
);

async fn get_checkpoint(State(state): State<AppState>) -> Result<Json<Checkpoint>, ApiError> {
    let row: Option<CheckpointRow> =
        sqlx::query_as(
            "SELECT tree_size, notary_id, root_hash, timestamp, notary_key_id, signature, witness_cosignatures_json, anchors_json
             FROM checkpoints ORDER BY tree_size DESC LIMIT 1",
        )
        .fetch_optional(&state.pool)
        .await?;

    if let Some((ts, nid, rhash, t, nkid, sig, w_json, a_json)) = row {
        return Ok(Json(Checkpoint {
            payload: CheckpointPayload {
                version: PROTOCOL_VERSION,
                notary_id: nid,
                notary_key_id: nkid,
                tree_size: ts as u64,
                root_hash: rhash,
                timestamp: t,
            },
            signature: sig,
            witness_cosignatures: serde_json::from_value(w_json).unwrap_or_default(),
            timestamp_anchors: serde_json::from_value(a_json).unwrap_or_default(),
        }));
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
struct RegisterWitnessReq {
    witness_id: String,
    pubkey: String,
    #[serde(default)]
    endpoint_url: Option<String>,
}

async fn register_witness(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterWitnessReq>,
) -> Result<(StatusCode, Json<TrustedWitness>), ApiError> {
    check_admin_token(&state, &headers)?;
    if req.witness_id.trim().is_empty() || req.witness_id.chars().any(char::is_whitespace) {
        return Err(ApiError::bad_request(
            "invalid_witness_id",
            "witness_id must be non-empty and contain no whitespace",
        ));
    }
    ed25519_pubkey_from_key_id(&req.pubkey)?;
    if let Some(ref url) = req.endpoint_url {
        check_webhook_url(url, state.config.webhook_allow_private)?;
    }
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO witnesses (witness_id, pubkey, endpoint_url, active, created_at, revoked_at)
         VALUES ($1, $2, $3, TRUE, $4, NULL)
         ON CONFLICT (witness_id) DO UPDATE SET
           pubkey = EXCLUDED.pubkey,
           endpoint_url = EXCLUDED.endpoint_url,
           active = TRUE,
           revoked_at = NULL",
    )
    .bind(&req.witness_id)
    .bind(&req.pubkey)
    .bind(&req.endpoint_url)
    .bind(now)
    .execute(&state.pool)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(TrustedWitness {
            witness_id: req.witness_id,
            pubkey: req.pubkey,
            endpoint_url: req.endpoint_url,
            active: true,
        }),
    ))
}

type WitnessRow = (String, String, Option<String>, bool);

async fn list_witnesses(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let rows: Vec<WitnessRow> = sqlx::query_as(
        "SELECT witness_id, pubkey, endpoint_url, active FROM witnesses ORDER BY created_at ASC",
    )
    .fetch_all(&state.pool)
    .await?;
    let witnesses: Vec<TrustedWitness> = rows
        .into_iter()
        .map(
            |(witness_id, pubkey, endpoint_url, active)| TrustedWitness {
                witness_id,
                pubkey,
                endpoint_url,
                active,
            },
        )
        .collect();
    Ok(Json(json!({ "witnesses": witnesses })))
}

async fn revoke_witness(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(witness_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    check_admin_token(&state, &headers)?;
    let affected = sqlx::query(
        "UPDATE witnesses SET active = FALSE, revoked_at = NOW() WHERE witness_id = $1",
    )
    .bind(&witness_id)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if affected == 0 {
        return Err(ApiError::not_found(
            "witness_not_found",
            format!("Witness '{witness_id}' not found"),
        ));
    }
    Ok(Json(json!({ "witness_id": witness_id, "active": false })))
}

#[derive(Deserialize)]
struct WitnessReq {
    tree_size: u64,
    witness_id: String,
    witness_key_id: String,
    timestamp: DateTime<Utc>,
    signature: String,
    #[serde(default)]
    c2sp_signature: Option<String>,
}

async fn post_witness_cosignature(
    State(state): State<AppState>,
    Json(req): Json<WitnessReq>,
) -> Result<Json<Checkpoint>, ApiError> {
    state
        .rate_limiter
        .check(&format!("witness:{}", req.witness_id))?;

    // Allowlist check: explicit `witnesses` table first, fallback to registered `federation_peers`.
    let explicit: Option<(String, bool)> =
        sqlx::query_as("SELECT pubkey, active FROM witnesses WHERE witness_id = $1")
            .bind(&req.witness_id)
            .fetch_optional(&state.pool)
            .await?;

    let is_peer_fallback = if let Some((pubkey, active)) = explicit {
        if !active {
            return Err(ApiError::forbidden(
                "witness_not_authorized",
                format!("Witness '{}' is revoked", req.witness_id),
            ));
        }
        if pubkey != req.witness_key_id {
            return Err(ApiError::forbidden(
                "witness_key_mismatch",
                format!(
                    "witness_key_id does not match registered key for '{}'",
                    req.witness_id
                ),
            ));
        }
        false
    } else {
        let peer_wk: Option<(Value,)> =
            sqlx::query_as("SELECT well_known_json FROM federation_peers WHERE notary_id = $1")
                .bind(&req.witness_id)
                .fetch_optional(&state.pool)
                .await?;
        let Some((wk_val,)) = peer_wk else {
            return Err(ApiError::forbidden(
                "witness_not_authorized",
                format!(
                    "Witness '{}' is not registered in allowlist",
                    req.witness_id
                ),
            ));
        };
        let wk: WellKnownNotary =
            serde_json::from_value(wk_val).map_err(|e| ApiError::internal(e.to_string()))?;
        if !wk
            .public_keys
            .iter()
            .any(|k| k.notary_key_id == req.witness_key_id)
        {
            return Err(ApiError::forbidden(
                "witness_key_mismatch",
                format!(
                    "witness_key_id does not match registered federation peer '{}'",
                    req.witness_id
                ),
            ));
        }
        true
    };

    // Enforce clock skew on witness timestamp
    let skew = (Utc::now() - req.timestamp).num_seconds().abs();
    if skew > state.config.max_clock_skew_sec as i64 {
        return Err(ApiError::unauthorized(
            "stale_timestamp",
            "Witness timestamp outside allowed clock skew",
        ));
    }
    let w_ts = req.timestamp.trunc_subsecs(6);

    let row: Option<CheckpointRow> = sqlx::query_as(
        "SELECT tree_size, notary_id, root_hash, timestamp, notary_key_id, signature, witness_cosignatures_json, anchors_json
         FROM checkpoints WHERE tree_size = $1",
    )
    .bind(req.tree_size as i64)
    .fetch_optional(&state.pool)
    .await?;

    let (ts, nid, rhash, t, nkid, sig, w_json, a_json) = row.ok_or_else(|| {
        ApiError::not_found(
            "checkpoint_not_found",
            format!("Checkpoint at tree_size {} not found", req.tree_size),
        )
    })?;

    let payload = CheckpointPayload {
        version: PROTOCOL_VERSION,
        notary_id: nid,
        notary_key_id: nkid,
        tree_size: ts as u64,
        root_hash: rhash,
        timestamp: t,
    };
    let jcs = canonicalize_struct(&payload)?;
    let sig_res = verify_witness_checkpoint_at(&req.witness_key_id, &jcs, w_ts, &req.signature);
    if sig_res.is_err() {
        if is_peer_fallback {
            verify_federation_cosignature(&req.witness_key_id, &jcs, &req.signature)?;
        } else {
            sig_res?;
        }
    }

    if let Some(ref c2sp_sig) = req.c2sp_signature {
        let body =
            format_c2sp_checkpoint_body(&payload.notary_id, payload.tree_size, &payload.root_hash)?;
        verify_c2sp_cosignature_v1(&req.witness_id, &req.witness_key_id, &body, c2sp_sig)?;
    }

    let mut witnesses: Vec<WitnessCosignature> = serde_json::from_value(w_json).unwrap_or_default();
    if !witnesses.iter().any(|w| w.witness_id == req.witness_id) {
        witnesses.push(WitnessCosignature {
            witness_id: req.witness_id,
            witness_key_id: req.witness_key_id,
            timestamp: w_ts,
            signature: req.signature,
            c2sp_signature: req.c2sp_signature,
        });
        sqlx::query("UPDATE checkpoints SET witness_cosignatures_json = $1 WHERE tree_size = $2")
            .bind(serde_json::to_value(&witnesses).unwrap())
            .bind(ts)
            .execute(&state.pool)
            .await?;
    }

    Ok(Json(Checkpoint {
        payload,
        signature: sig,
        witness_cosignatures: witnesses,
        timestamp_anchors: serde_json::from_value(a_json).unwrap_or_default(),
    }))
}

#[derive(Deserialize)]
struct RegisterWebhookReq {
    url: String,
}

/// The notary POSTs to webhook URLs from its own network, so a party must not be able to aim it
/// at internal services: only https to public hosts, unless explicitly allowed for development.
pub fn check_webhook_url(url: &str, allow_private: bool) -> Result<(), ApiError> {
    use std::net::IpAddr;
    let bad = |m: &str| ApiError::bad_request("invalid_webhook_url", m.to_string());
    let parsed = reqwest::Url::parse(url).map_err(|_| bad("webhook url is not a valid URL"))?;
    if allow_private {
        return match parsed.scheme() {
            "http" | "https" => Ok(()),
            _ => Err(bad("webhook url must use http or https")),
        };
    }
    if parsed.scheme() != "https" {
        return Err(bad("webhook url must use https"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(bad("webhook url must not contain credentials"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| bad("webhook url has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let local_names = [".localhost", ".local", ".internal", ".lan", ".home.arpa"];
    if host == "localhost"
        || local_names.iter().any(|s| host.ends_with(s))
        || (!host.contains('.') && host.parse::<IpAddr>().is_err())
    {
        return Err(bad("webhook url must point to a public host"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let private = match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_multicast()
                    || v4.is_documentation()
                    || o[0] == 0
                    || (o[0] == 100 && (64..128).contains(&o[1]))
                    || o[0] >= 240
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (s[0] & 0xfe00) == 0xfc00
                    || (s[0] & 0xffc0) == 0xfe80
                    || v6.to_ipv4_mapped().is_some()
            }
        };
        if private {
            return Err(bad("webhook url must point to a public address"));
        }
    }
    Ok(())
}

async fn register_webhook(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let row: Option<(Value,)> =
        sqlx::query_as("SELECT payload_json FROM commitments WHERE commitment_id = $1")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await?;
    let (payload_val,) = row.ok_or_else(|| {
        ApiError::not_found("commitment_not_found", format!("Commitment {id} not found"))
    })?;
    let commitment: CommitmentPayload =
        serde_json::from_value(payload_val).map_err(|e| ApiError::internal(e.to_string()))?;
    let caller = authenticate(&state, &headers, "POST", &uri, &body, false).await?;
    if !commitment.parties.iter().any(|p| p.key_id == caller) {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Only commitment parties can register webhooks",
        ));
    }
    let req: RegisterWebhookReq = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("invalid_canonical_json", e.to_string()))?;
    check_webhook_url(&req.url, state.config.webhook_allow_private)?;
    let wid = uuid::Uuid::new_v4().to_string();
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO webhooks (id, commitment_id, url, created_by, created_at) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&wid)
    .bind(&id)
    .bind(&req.url)
    .bind(&caller)
    .bind(now)
    .execute(&state.pool)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": wid, "commitment_id": id, "url": req.url, "created_at": now })),
    ))
}

async fn list_webhooks(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "GET", &uri, b"", false).await?;
    let rows: Vec<(String, String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, url, created_by, created_at FROM webhooks WHERE commitment_id = $1 AND created_by = $2",
    )
    .bind(&id)
    .bind(&caller)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({
        "webhooks": rows.into_iter().map(|(wid, url, by, ts)| json!({
            "id": wid, "url": url, "created_by": by, "created_at": ts
        })).collect::<Vec<_>>()
    })))
}

async fn list_mandates(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "GET", &uri, b"", false).await?;
    let rows: Vec<(Value, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT payload_json, revoked_at FROM mandates WHERE principal_key_id = $1 OR agent_key_id = $1 ORDER BY created_at DESC",
    )
    .bind(&caller)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({
        "mandates": rows.into_iter().map(|(p, rev)| json!({
            "mandate": p, "revoked_at": rev
        })).collect::<Vec<_>>()
    })))
}

async fn list_pending_approvals(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "GET", &uri, b"", false).await?;
    let agent_keys: Vec<String> = sqlx::query_scalar(
        "SELECT agent_key_id FROM mandates WHERE principal_key_id = $1 AND revoked_at IS NULL",
    )
    .bind(&caller)
    .fetch_all(&state.pool)
    .await?;

    let rows: Vec<(String, Value, DateTime<Utc>)> = sqlx::query_as(
        "SELECT commitment_id, payload_json, created_at FROM commitments WHERE status = 'pending' AND (valid_until IS NULL OR valid_until > NOW()) ORDER BY created_at DESC LIMIT 100",
    )
    .fetch_all(&state.pool)
    .await?;

    let mut pending = Vec::new();
    for (cid, pval, created_at) in rows {
        if let Ok(c) = serde_json::from_value::<CommitmentPayload>(pval.clone()) {
            let involves_caller = c
                .parties
                .iter()
                .any(|p| p.key_id == caller || agent_keys.contains(&p.key_id));
            if involves_caller {
                pending.push(json!({
                    "commitment_id": cid,
                    "commitment": pval,
                    "created_at": created_at,
                }));
            }
        }
    }
    Ok(Json(json!({ "pending": pending })))
}

// --- Phase 4: L1-L3 QES Identity Attestation & Multi-Notary Federation ---

fn level_rank(level: IdentityLevel) -> u8 {
    match level {
        IdentityLevel::L0 => 0,
        IdentityLevel::L1 => 1,
        IdentityLevel::L2 => 2,
        IdentityLevel::L3 => 3,
    }
}

#[derive(Deserialize)]
struct RegisterProviderReq {
    provider_id: String,
    pubkey: String,
    max_level: IdentityLevel,
}

async fn register_identity_provider(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    check_admin_token(&state, &headers)?;
    let caller = authenticate(&state, &headers, "POST", &uri, &body, true).await?;
    let req: RegisterProviderReq = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("invalid_canonical_json", e.to_string()))?;
    if caller != req.pubkey {
        return Err(ApiError::unauthorized(
            "invalid_signature",
            "X-Notary-Key must match provider pubkey",
        ));
    }
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO identity_providers (provider_id, pubkey, max_level, created_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (provider_id) DO UPDATE SET pubkey = EXCLUDED.pubkey, max_level = EXCLUDED.max_level",
    )
    .bind(&req.provider_id)
    .bind(&req.pubkey)
    .bind(format!("{:?}", req.max_level))
    .bind(now)
    .execute(&state.pool)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "provider_id": req.provider_id, "max_level": req.max_level })),
    ))
}

#[derive(Deserialize)]
struct AttestKeyReq {
    provider_id: String,
    identity_level: IdentityLevel,
    cert_fingerprint: String,
    provider_signature: String,
}

async fn attest_key(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, true).await?;
    let req: AttestKeyReq = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request("invalid_canonical_json", e.to_string()))?;

    let prow: Option<(String, String)> =
        sqlx::query_as("SELECT pubkey, max_level FROM identity_providers WHERE provider_id = $1")
            .bind(&req.provider_id)
            .fetch_optional(&state.pool)
            .await?;
    let (provider_pubkey, max_level_str) = prow.ok_or_else(|| {
        ApiError::not_found(
            "provider_not_found",
            format!("Identity provider '{}' not found", req.provider_id),
        )
    })?;
    if caller != provider_pubkey {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Only registered identity provider can attest keys",
        ));
    }
    let max_level: IdentityLevel =
        serde_json::from_value(json!(max_level_str)).unwrap_or(IdentityLevel::L0);
    if level_rank(req.identity_level) > level_rank(max_level) {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Requested identity_level exceeds provider max_level",
        ));
    }

    let level_str = format!("{:?}", req.identity_level);
    verify_identity_attestation(
        &provider_pubkey,
        &id,
        &level_str,
        &req.provider_id,
        &req.cert_fingerprint,
        &req.provider_signature,
    )?;

    let res = state
        .sequencer
        .send(|reply| SequencerCommand::AttestKey {
            key_id: id,
            identity_level: req.identity_level,
            attested_by: req.provider_id,
            cert_fingerprint: req.cert_fingerprint,
            provider_signature: req.provider_signature,
            reply,
        })
        .await?;
    Ok(Json(res))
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
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO federation_peers (notary_id, endpoint_url, well_known_json, created_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (notary_id) DO UPDATE SET well_known_json = EXCLUDED.well_known_json, endpoint_url = EXCLUDED.endpoint_url",
    )
    .bind(&req.well_known.notary_id)
    .bind(&req.endpoint_url)
    .bind(serde_json::to_value(&req.well_known).unwrap())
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
        "SELECT notary_id, endpoint_url, last_tree_size, last_root_hash, well_known_json FROM federation_peers ORDER BY created_at ASC",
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
        "SELECT well_known_json, last_tree_size, last_root_hash FROM federation_peers WHERE notary_id = $1",
    )
    .bind(peer_id)
    .fetch_optional(&state.pool)
    .await?;
    let (wk_val, last_size, last_root) = row.ok_or_else(|| {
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

    if last_size > 0 {
        let new_size = req.checkpoint.payload.tree_size as i64;
        if new_size < last_size {
            return Err(ApiError::conflict(
                "split_view_detected",
                "Peer checkpoint tree_size regressed (rollback detected)",
            ));
        }
        if new_size == last_size {
            if last_root.as_deref() != Some(req.checkpoint.payload.root_hash.as_str()) {
                return Err(ApiError::conflict(
                    "split_view_detected",
                    "Peer checkpoint root_hash differs at same tree_size (split-view detected)",
                ));
            }
        } else {
            let proof_strs = req.consistency_proof.ok_or_else(|| {
                ApiError::bad_request(
                    "consistency_proof_required",
                    format!(
                        "consistency_proof is required when advancing peer tree_size from {last_size} to {}",
                        req.checkpoint.payload.tree_size
                    ),
                )
            })?;
            let prev_root = last_root.ok_or_else(|| {
                ApiError::internal("stored federation peer last_root_hash is missing")
            })?;
            let r1 = parse_sha256_prefixed(&prev_root)?;
            let r2 = parse_sha256_prefixed(&req.checkpoint.payload.root_hash)?;
            let nodes: Vec<[u8; 32]> = proof_strs
                .iter()
                .map(|s| parse_sha256_prefixed(s))
                .collect::<Result<_, _>>()?;
            if verify_consistency_proof(
                last_size as u64,
                req.checkpoint.payload.tree_size,
                &r1,
                &r2,
                &nodes,
            )
            .is_err()
            {
                return Err(ApiError::conflict(
                    "commitment_conflict",
                    "Peer checkpoint failed consistency proof (split-view detected)",
                ));
            }
        }
    }

    let cosig = state.signer.sign_federation_cosignature(&cp_jcs).await?;
    state
        .sequencer
        .send(|reply| SequencerCommand::AnchorPeerCheckpoint {
            peer_notary_id: peer_id.clone(),
            peer_tree_size: req.checkpoint.payload.tree_size,
            peer_root_hash: req.checkpoint.payload.root_hash.clone(),
            cosignature: cosig.clone(),
            reply,
        })
        .await?;

    Ok(Json(WitnessCosignature {
        witness_id: state.signer.notary_id().to_string(),
        witness_key_id: state.signer.active_key_id(),
        timestamp: Utc::now().trunc_subsecs(6),
        signature: cosig,
        c2sp_signature: None,
    }))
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
    Ok(Json(serde_json::to_value(report).unwrap()))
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

#[derive(Serialize)]
struct LogEntryItem {
    leaf_index: u64,
    entry: Value,
}

async fn get_log_entries(
    State(state): State<AppState>,
    Query(q): Query<EntriesQuery>,
) -> Result<Json<Value>, ApiError> {
    let from = q.from.unwrap_or(0);
    let len = state.sequencer.tree.read().unwrap().len();
    let to = q.to.unwrap_or(len).min(len);
    let rows = state.log_store.read_range(from, to)?;
    let entries: Vec<LogEntryItem> = rows
        .into_iter()
        .filter_map(|(idx, raw)| {
            serde_json::from_slice::<Value>(&raw)
                .ok()
                .map(|entry| LogEntryItem {
                    leaf_index: idx,
                    entry,
                })
        })
        .collect();
    Ok(Json(json!({
        "from": from,
        "to": to,
        "tree_size": len,
        "entries": entries,
    })))
}
