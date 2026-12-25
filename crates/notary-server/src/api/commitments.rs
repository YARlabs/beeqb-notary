//! Commitments: signatures, events, receipts, and ways to follow them.

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use notary_core::Timestamp;
use notary_core::merkle::{DisclosureProof, verify_disclosure_proof};
use notary_core::types::{
    CommitmentPayload, CommitmentStatus, EventType, MoneyAmount, SignedBy, StorageMode,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tokio_stream::{Stream, StreamExt};

use crate::access::{can_read_commitment, key_lineage};
use crate::auth::KeyUse;
use crate::error::ApiError;
use crate::outbound::check_webhook_url;
use crate::receipts::{
    commitment_not_found, fetch_receipt_for_commitment, load_commitment, load_signatures,
};
use crate::sequencer::{Command, SignatureRequest};

use super::{AppState, authenticate, parse_body};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/commitments",
            get(list_commitments).post(create_commitment),
        )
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
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, KeyUse::Current).await?;
    let req: CreateCommitmentReq = parse_body(&body)?;
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    if idempotency_key.as_ref().is_some_and(|k| k.len() > 255) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Idempotency-Key must have at most 255 characters",
        ));
    }
    let request_hash = hex::encode(Sha256::digest(&body));

    let receipt = state
        .sequencer
        .write(Command::CreateCommitment {
            commitment: req.commitment,
            signature: SignatureRequest {
                actor_key_id: caller,
                signature: req.signature,
                signed_by: req.signed_by,
                mandate_id: req.mandate_id,
                amount: req.amount,
            },
            idempotency_key,
            request_hash,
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
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, KeyUse::Current).await?;
    let req: AddSignatureReq = parse_body(&body)?;
    let receipt = state
        .sequencer
        .write(Command::AddSignature {
            commitment_id: id,
            signature: SignatureRequest {
                actor_key_id: caller,
                signature: req.signature,
                signed_by: req.signed_by,
                mandate_id: req.mandate_id,
                amount: req.amount,
            },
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
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, KeyUse::Registered).await?;
    let req: RecordEventReq = parse_body(&body)?;
    let receipt = state
        .sequencer
        .write(Command::RecordEvent {
            commitment_id: id,
            actor_key_id: caller,
            event_type: req.event_type,
            payload_hash: req.payload_hash,
            signature: req.signature,
        })
        .await?;
    Ok(Json(receipt))
}

async fn authorize_commitment_read(
    state: &AppState,
    headers: &HeaderMap,
    uri: &Uri,
    id: &str,
    commitment: &CommitmentPayload,
) -> Result<(), ApiError> {
    if commitment.storage_mode == StorageMode::Public {
        return Ok(());
    }
    let caller = authenticate(state, headers, "GET", uri, b"", KeyUse::Registered).await?;
    if can_read_commitment(&state.pool, &caller, id, commitment).await? {
        return Ok(());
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
    type Row = (Value, String, Timestamp, Option<String>);
    let load = |cid: String| {
        let pool = state.pool.clone();
        async move {
            sqlx::query_as::<_, Row>(
                &format!("SELECT payload_json, {CURRENT_STATUS}, created_at, prev_id FROM commitments WHERE commitment_id = $1"),
            )
            .bind(cid)
            .fetch_optional(&pool)
            .await
        }
    };
    let (commitment, _) = load_commitment(&state.pool, &id).await?;
    authorize_commitment_read(&state, &headers, &uri, &id, &commitment).await?;

    let link = |cid: &str, status: &str, created_at: Timestamp| json!({"commitment_id": cid, "status": status, "created_at": created_at});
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
    let pending: Vec<(String, Timestamp)> = sqlx::query_as(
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

#[derive(Deserialize)]
struct ListQuery {
    status: Option<CommitmentStatus>,
    /// `next` of the previous page.
    before: Option<i64>,
    limit: Option<i64>,
}

/// Commitments of the caller, newest first: as a party, also with a key they replaced since, or
/// as the principal of an agent that signed. What still waits for a signature of an agent is in
/// `/v1/approvals/pending`.
async fn list_commitments(
    State(state): State<AppState>,
    Query(q): Query<ListQuery>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "GET", &uri, b"", KeyUse::Registered).await?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let keys = key_lineage(&state.pool, &caller).await?;
    let as_party: Vec<Value> = keys.iter().map(|k| json!([{ "key_id": k }])).collect();
    type Row = (String, i64, Value, String, Timestamp, Vec<String>);
    let mut rows: Vec<Row> = sqlx::query_as(&format!(
        "WITH own AS (
            SELECT c.commitment_id FROM unnest($1::jsonb[]) AS k(party)
              JOIN commitments c ON c.parties_json @> k.party
            UNION
            SELECT s.commitment_id FROM signatures s
              JOIN mandates m ON m.principal_key_id = s.principal_key_id AND m.agent_key_id = s.party_key_id
              WHERE s.principal_key_id = ANY($2) AND m.accepted_at IS NOT NULL
         ), listed AS (
            SELECT commitment_id, created_leaf_index, payload_json, {CURRENT_STATUS} AS status, created_at
            FROM commitments JOIN own USING (commitment_id)
         )
         SELECT l.*, ARRAY(SELECT party_key_id FROM signatures s
                           WHERE s.commitment_id = l.commitment_id ORDER BY s.leaf_index)
         FROM listed l
         WHERE ($3::bigint IS NULL OR created_leaf_index < $3) AND ($4::text IS NULL OR status = $4)
         ORDER BY created_leaf_index DESC LIMIT $5",
    ))
    .bind(as_party)
    .bind(&keys)
    .bind(q.before)
    .bind(q.status.and_then(|s| json!(s).as_str().map(str::to_string)))
    .bind(limit + 1)
    .fetch_all(&state.pool)
    .await?;
    let more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    Ok(Json(json!({
        "next": rows.last().filter(|_| more).map(|r| r.1),
        "commitments": rows.into_iter().map(|(id, _, commitment, status, created_at, signed)| json!({
            "commitment_id": id,
            "status": status,
            "created_at": created_at,
            "commitment": commitment,
            "signed_by": signed,
        })).collect::<Vec<_>>(),
    })))
}

/// Status columns are stored when the log changes; a deadline can pass with no new entry,
/// so reads report `expired` for pending/active commitments past `valid_until`.
const CURRENT_STATUS: &str = "CASE WHEN status IN ('pending', 'active') AND valid_until < NOW() THEN 'expired' ELSE status END";

async fn get_commitment(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, ApiError> {
    let row: Option<(Value, String, Timestamp)> = sqlx::query_as(
        &format!("SELECT payload_json, {CURRENT_STATUS}, created_at FROM commitments WHERE commitment_id = $1"),
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await?;
    let (payload_val, status, created_at) = row.ok_or_else(|| commitment_not_found(&id))?;
    let commitment: CommitmentPayload =
        serde_json::from_value(payload_val).map_err(|e| ApiError::internal(e.to_string()))?;

    authorize_commitment_read(&state, &headers, &uri, &id, &commitment).await?;

    let sigs = load_signatures(&state.pool, &id).await?;

    let events: Vec<(String, String, Option<String>, Timestamp)> = sqlx::query_as(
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
        "signatures": sigs.into_iter().map(|s| json!({
            "party_key_id": s.party_key_id, "signed_by": s.signed_by, "mandate_id": s.mandate_id,
            "principal": s.principal, "signed_at": s.signed_at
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
    let (commitment, _) = load_commitment(&state.pool, &id).await?;
    authorize_commitment_read(&state, &headers, &uri, &id, &commitment).await?;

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
    let (ev_root_opt, terms_hash) = row.ok_or_else(|| commitment_not_found(&id))?;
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
    headers: HeaderMap,
    uri: Uri,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    let (commitment, _) = load_commitment(&state.pool, &id).await?;
    authorize_commitment_read(&state, &headers, &uri, &id, &commitment).await?;
    let permit = Arc::clone(&state.streams)
        .try_acquire_owned()
        .map_err(|_| ApiError::unavailable("too many open event streams"))?;
    let stopping = Arc::clone(&state.stopping);
    let stream = BroadcastStream::new(state.sequencer.sse_tx.subscribe())
        .take_while(move |_| !stopping.load(Ordering::SeqCst))
        .filter_map(move |msg| {
            // Held as long as the stream is open.
            let _permit = &permit;
            match msg {
                Ok(ev) if ev.commitment_id == id => {
                    Some(Ok(SseEvent::default().data(ev.to_json().to_string())))
                }
                Ok(_) => None,
                // The client missed events: it has to read the commitment again.
                Err(BroadcastStreamRecvError::Lagged(n)) => Some(Ok(SseEvent::default()
                    .event("resync")
                    .data(json!({ "commitment_id": id, "missed": n }).to_string()))),
            }
        });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[derive(Deserialize)]
struct RegisterWebhookReq {
    url: String,
}

async fn register_webhook(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let (commitment, _) = load_commitment(&state.pool, &id).await?;
    let caller = authenticate(&state, &headers, "POST", &uri, &body, KeyUse::Current).await?;
    if !commitment.parties.iter().any(|p| p.key_id == caller) {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Only commitment parties can register webhooks",
        ));
    }
    let req: RegisterWebhookReq = parse_body(&body)?;
    check_webhook_url(&req.url, state.config.webhook_allow_private)?;
    let registered: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM webhooks WHERE commitment_id = $1 AND created_by = $2",
    )
    .bind(&id)
    .bind(&caller)
    .fetch_one(&state.pool)
    .await?;
    if registered >= 10 {
        return Err(ApiError::conflict(
            "too_many_webhooks",
            "A party can register at most 10 webhooks for a commitment",
        ));
    }
    let wid = uuid::Uuid::new_v4().to_string();
    let now = Timestamp::now();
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
    let caller = authenticate(&state, &headers, "GET", &uri, b"", KeyUse::Registered).await?;
    let rows: Vec<(String, String, String, Timestamp)> = sqlx::query_as(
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
