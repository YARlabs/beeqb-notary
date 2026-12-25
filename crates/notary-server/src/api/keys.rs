//! Keys of people and agents, and who vouches for them.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::post;
use axum::{Json, Router};
use notary_core::Timestamp;
use notary_core::keys::verify_identity_attestation;
use notary_core::types::IdentityLevel;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::KeyUse;
use crate::error::ApiError;
use crate::sequencer::Command;

use super::{AppState, SignatureOnlyReq, authenticate, check_admin_token, parse_body};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/keys", post(register_key))
        .route("/v1/keys/{id}/rotate", post(rotate_key))
        .route("/v1/keys/{id}/revoke", post(revoke_key))
        .route("/v1/keys/{id}/attest", post(attest_key))
        .route("/v1/identity/providers", post(register_identity_provider))
}

#[derive(Deserialize)]
struct RegisterKeyReq {
    key_id: String,
    pubkey: String,
    enc_pubkey: Option<String>,
}

async fn register_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, KeyUse::Unregistered).await?;
    let req: RegisterKeyReq = parse_body(&body)?;
    if caller != req.key_id {
        return Err(ApiError::unauthorized(
            "invalid_signature",
            "X-Notary-Key must match key_id being registered",
        ));
    }
    let res = state
        .sequencer
        .write(Command::RegisterKey {
            key_id: req.key_id,
            pubkey: req.pubkey,
            enc_pubkey: req.enc_pubkey,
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
    /// Made with the new key over both key IDs (`NOTARY-v1/key-rotate-accept`).
    new_key_signature: String,
}

async fn rotate_key(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, KeyUse::Current).await?;
    if caller != id {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Can only rotate own key",
        ));
    }
    let req: RotateKeyReq = parse_body(&body)?;
    let res = state
        .sequencer
        .write(Command::RotateKey {
            old_key_id: id,
            new_key_id: req.new_key_id,
            new_pubkey: req.new_pubkey,
            new_enc_pubkey: req.new_enc_pubkey,
            signature: req.signature,
            new_key_signature: req.new_key_signature,
        })
        .await?;
    Ok(Json(res))
}

async fn revoke_key(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let caller = authenticate(&state, &headers, "POST", &uri, &body, KeyUse::Registered).await?;
    if caller != id {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Can only revoke own key",
        ));
    }
    let req: SignatureOnlyReq = parse_body(&body)?;
    let res = state
        .sequencer
        .write(Command::RevokeKey {
            key_id: id,
            signature: req.signature,
        })
        .await?;
    Ok(Json(res))
}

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
    let caller = authenticate(&state, &headers, "POST", &uri, &body, KeyUse::Unregistered).await?;
    let req: RegisterProviderReq = parse_body(&body)?;
    if caller != req.pubkey {
        return Err(ApiError::unauthorized(
            "invalid_signature",
            "X-Notary-Key must match provider pubkey",
        ));
    }
    let now = Timestamp::now();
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
    let caller = authenticate(&state, &headers, "POST", &uri, &body, KeyUse::Unregistered).await?;
    let req: AttestKeyReq = parse_body(&body)?;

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
        .write(Command::AttestKey {
            key_id: id,
            identity_level: req.identity_level,
            attested_by: req.provider_id,
            cert_fingerprint: req.cert_fingerprint,
            provider_signature: req.provider_signature,
        })
        .await?;
    Ok(Json(res))
}
