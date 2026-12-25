//! What an agent may sign for its principal, and what waits for a signature.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::{get, post};
use axum::{Json, Router};
use notary_core::Timestamp;
use notary_core::types::{CommitmentPayload, SignedMandate};
use serde_json::{Value, json};

use crate::auth::KeyUse;
use crate::error::ApiError;
use crate::sequencer::Command;

use super::{AppState, SignatureOnlyReq, authenticate, parse_body};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/mandates", get(list_mandates).post(register_mandate))
        .route("/v1/mandates/{id}/accept", post(accept_mandate))
        .route("/v1/mandates/{id}/revoke", post(revoke_mandate))
        .route("/v1/approvals/pending", get(list_pending_approvals))
}

async fn register_mandate(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, KeyUse::Current).await?;
    let mandate: SignedMandate = parse_body(&body)?;
    if caller != mandate.payload.principal {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Only principal can register a mandate",
        ));
    }
    let res = state
        .sequencer
        .write(Command::RegisterMandate(mandate))
        .await?;
    Ok((StatusCode::CREATED, Json(res)))
}

/// The agent agrees to a mandate its principal registered. Until then the mandate has no effect.
async fn accept_mandate(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, KeyUse::Current).await?;
    let req: SignatureOnlyReq = parse_body(&body)?;
    let res = state
        .sequencer
        .write(Command::AcceptMandate {
            mandate_id: id,
            actor_key_id: caller,
            signature: req.signature,
        })
        .await?;
    Ok(Json(res))
}

async fn revoke_mandate(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, KeyUse::Registered).await?;
    let req: SignatureOnlyReq = parse_body(&body)?;
    let res = state
        .sequencer
        .write(Command::RevokeMandate {
            mandate_id: id,
            actor_key_id: caller,
            signature: req.signature,
        })
        .await?;
    Ok(Json(res))
}

async fn list_mandates(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "GET", &uri, b"", KeyUse::Registered).await?;
    type Row = (Value, Option<Timestamp>, Option<Timestamp>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT payload_json, accepted_at, revoked_at FROM mandates WHERE principal_key_id = $1 OR agent_key_id = $1 ORDER BY created_at DESC",
    )
    .bind(&caller)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({
        "mandates": rows.into_iter().map(|(p, accepted, rev)| json!({
            "mandate": p, "accepted_at": accepted, "revoked_at": rev
        })).collect::<Vec<_>>()
    })))
}

/// Commitments that wait for a signature of the caller, or of an agent whose accepted mandate
/// covers them and whose principal is the caller.
async fn list_pending_approvals(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "GET", &uri, b"", KeyUse::Registered).await?;
    let mandates: Vec<SignedMandate> = sqlx::query_scalar::<_, Value>(
        "SELECT payload_json FROM mandates WHERE principal_key_id = $1
           AND accepted_at IS NOT NULL AND revoked_at IS NULL AND NOW() BETWEEN valid_from AND valid_until",
    )
    .bind(&caller)
    .fetch_all(&state.pool)
    .await?
    .into_iter()
    .filter_map(|v| serde_json::from_value(v).ok())
    .collect();
    let mut keys = vec![caller.clone()];
    keys.extend(mandates.iter().map(|m| m.payload.agent.clone()));
    let as_party: Vec<Value> = keys.iter().map(|k| json!([{ "key_id": k }])).collect();

    let rows: Vec<(String, Value, Timestamp, Vec<String>)> = sqlx::query_as(
        "SELECT commitment_id, payload_json, created_at,
                ARRAY(SELECT party_key_id FROM signatures s WHERE s.commitment_id = c.commitment_id)
         FROM commitments c
         WHERE status = 'pending' AND (valid_until IS NULL OR valid_until > NOW())
           AND parties_json @> ANY($1)
           AND EXISTS (SELECT 1 FROM jsonb_array_elements(parties_json) p
             WHERE p->>'key_id' = ANY($2) AND NOT EXISTS (SELECT 1 FROM signatures s
               WHERE s.commitment_id = c.commitment_id AND s.party_key_id = p->>'key_id'))
         ORDER BY created_at DESC LIMIT 200",
    )
    .bind(as_party)
    .bind(&keys)
    .fetch_all(&state.pool)
    .await?;

    let mut pending = Vec::new();
    for (cid, payload, created_at, signed) in rows {
        let Ok(c) = serde_json::from_value::<CommitmentPayload>(payload.clone()) else {
            continue;
        };
        let waits_for = |key: &str| {
            !signed.iter().any(|s| s == key) && c.parties.iter().any(|p| p.key_id == key)
        };
        if waits_for(&caller)
            || mandates
                .iter()
                .any(|m| waits_for(&m.payload.agent) && m.payload.check_scope(&c).is_ok())
        {
            pending.push(json!({
                "commitment_id": cid,
                "commitment": payload,
                "created_at": created_at,
            }));
        }
    }
    Ok(Json(json!({ "pending": pending })))
}
