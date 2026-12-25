//! Witnesses who cosign checkpoints.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use notary_core::Timestamp;
use notary_core::c2sp::{format_c2sp_checkpoint_body, verify_c2sp_cosignature_v1};
use notary_core::jcs::canonicalize_struct;
use notary_core::keys::{
    ed25519_pubkey_from_key_id, verify_federation_cosignature, verify_witness_checkpoint_at,
};
use notary_core::types::{Checkpoint, TrustedWitness, WellKnownNotary, WitnessCosignature};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::outbound::check_webhook_url;
use crate::receipts::{CHECKPOINT_COLUMNS, CheckpointRow};

use super::{AppState, check_admin_token};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/log/witness", post(post_witness_cosignature))
        .route(
            "/v1/log/witnesses",
            get(list_witnesses).post(register_witness),
        )
        .route("/v1/log/witnesses/{id}", delete(revoke_witness))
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
    let now = Timestamp::now();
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
    timestamp: Timestamp,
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
    let skew = Timestamp::now().seconds_since(req.timestamp).abs();
    if skew > state.config.max_clock_skew_sec as i64 {
        return Err(ApiError::unauthorized(
            "stale_timestamp",
            "Witness timestamp outside allowed clock skew",
        ));
    }
    let w_ts = req.timestamp.trunc_micros();

    let row: Option<CheckpointRow> = sqlx::query_as(&format!(
        "SELECT {CHECKPOINT_COLUMNS} FROM checkpoints WHERE tree_size = $1"
    ))
    .bind(i64::try_from(req.tree_size).unwrap_or(i64::MAX))
    .fetch_optional(&state.pool)
    .await?;
    let mut checkpoint: Checkpoint = row
        .ok_or_else(|| {
            ApiError::not_found(
                "checkpoint_not_found",
                format!("Checkpoint at tree_size {} not found", req.tree_size),
            )
        })?
        .into();
    let payload = &checkpoint.payload;
    let jcs = canonicalize_struct(payload)?;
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

    // One statement, so that two witnesses at the same time do not overwrite each other.
    let updated: Option<Value> = sqlx::query_scalar(
        "UPDATE checkpoints SET witness_cosignatures_json = witness_cosignatures_json || $1
         WHERE tree_size = $2 AND NOT witness_cosignatures_json @> $3
         RETURNING witness_cosignatures_json",
    )
    .bind(json!([WitnessCosignature {
        witness_id: req.witness_id.clone(),
        witness_key_id: req.witness_key_id,
        timestamp: w_ts,
        signature: req.signature,
        c2sp_signature: req.c2sp_signature,
    }]))
    .bind(checkpoint.payload.tree_size as i64)
    .bind(json!([{ "witness_id": req.witness_id }]))
    .fetch_optional(&state.pool)
    .await?;
    if let Some(witnesses) = updated {
        checkpoint.witness_cosignatures = serde_json::from_value(witnesses).unwrap_or_default();
    }
    Ok(Json(checkpoint))
}
