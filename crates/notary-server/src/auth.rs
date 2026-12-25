use axum::http::HeaderMap;
use notary_core::Timestamp;
use notary_core::keys::verify_http_request_signature;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::access::key_state;
use crate::error::ApiError;

pub struct AuthenticatedRequest {
    pub key_id: String,
}

/// Which keys may make a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUse {
    /// Any key that is not revoked, registered or not (registration, identity providers).
    Unregistered,
    /// A registered key, also one that was replaced: it still reads, reports events on what it
    /// signed, and revokes.
    Registered,
    /// A registered key in use, for everything that creates an obligation.
    Current,
}

/// Verify `X-Notary-Key`, `X-Notary-Signature`, `X-Notary-Timestamp`, `X-Notary-Nonce`
/// against clock skew and `used_nonces` replay protection.
pub async fn verify_signed_http(
    pool: &PgPool,
    headers: &HeaderMap,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    max_clock_skew_sec: u64,
    key_use: KeyUse,
) -> Result<AuthenticatedRequest, ApiError> {
    let key_id = header_str(headers, "x-notary-key")?;
    let signature = header_str(headers, "x-notary-signature")?;
    let timestamp_str = header_str(headers, "x-notary-timestamp")?;
    let nonce = header_str(headers, "x-notary-nonce")?;

    let ts: Timestamp = if let Ok(secs) = timestamp_str.parse::<i64>() {
        Timestamp::from_unix(secs)
            .ok_or_else(|| ApiError::unauthorized("stale_timestamp", "Invalid unix timestamp"))?
    } else {
        timestamp_str
            .parse::<Timestamp>()
            .map_err(|_| ApiError::unauthorized("stale_timestamp", "Invalid ISO8601 timestamp"))?
    };

    let now = Timestamp::now();
    let skew = now.seconds_since(ts).unsigned_abs();
    if skew > max_clock_skew_sec {
        return Err(ApiError::unauthorized(
            "stale_timestamp",
            format!("Timestamp skew {skew}s exceeds max {max_clock_skew_sec}s"),
        ));
    }

    if nonce.is_empty() || nonce.len() > 128 {
        return Err(ApiError::unauthorized(
            "invalid_signature",
            "X-Notary-Nonce must have 1 to 128 characters",
        ));
    }

    let body_hash = hex::encode(Sha256::digest(body));
    verify_http_request_signature(
        &key_id,
        method,
        path_and_query,
        &timestamp_str,
        &nonce,
        &body_hash,
        &signature,
    )?;

    match key_state(pool, &key_id).await? {
        None if key_use == KeyUse::Unregistered => {}
        None => {
            return Err(ApiError::unauthorized(
                "unknown_key",
                format!("Key {key_id} is not registered"),
            ));
        }
        Some(state) if key_use == KeyUse::Current => state.require_current(&key_id)?,
        Some(state) => state.require_not_revoked(&key_id)?,
    }

    // Replay protection via used_nonces
    let expires_at = now + std::time::Duration::from_secs(max_clock_skew_sec * 2 + 1);
    let inserted = sqlx::query(
        "INSERT INTO used_nonces (key_id, nonce, expires_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(&key_id)
    .bind(&nonce)
    .bind(expires_at)
    .execute(pool)
    .await?;

    if inserted.rows_affected() == 0 {
        return Err(ApiError::unauthorized(
            "replay_nonce",
            "Nonce has already been used",
        ));
    }

    Ok(AuthenticatedRequest { key_id })
}

fn header_str(headers: &HeaderMap, name: &str) -> Result<String, ApiError> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .ok_or_else(|| {
            ApiError::unauthorized("invalid_signature", format!("Missing header: {name}"))
        })
}
