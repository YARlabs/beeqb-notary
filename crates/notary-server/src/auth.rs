use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use notary_core::keys::verify_http_request_signature;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::error::ApiError;

pub struct AuthenticatedRequest {
    pub key_id: String,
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
    allow_unregistered_key: bool,
) -> Result<AuthenticatedRequest, ApiError> {
    let key_id = header_str(headers, "x-notary-key")?;
    let signature = header_str(headers, "x-notary-signature")?;
    let timestamp_str = header_str(headers, "x-notary-timestamp")?;
    let nonce = header_str(headers, "x-notary-nonce")?;

    let ts: DateTime<Utc> = if let Ok(secs) = timestamp_str.parse::<i64>() {
        DateTime::from_timestamp(secs, 0)
            .ok_or_else(|| ApiError::unauthorized("stale_timestamp", "Invalid unix timestamp"))?
    } else {
        timestamp_str
            .parse::<DateTime<Utc>>()
            .map_err(|_| ApiError::unauthorized("stale_timestamp", "Invalid ISO8601 timestamp"))?
    };

    let now = Utc::now();
    let skew = (now - ts).num_seconds().unsigned_abs();
    if skew > max_clock_skew_sec {
        return Err(ApiError::unauthorized(
            "stale_timestamp",
            format!("Timestamp skew {skew}s exceeds max {max_clock_skew_sec}s"),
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

    if !allow_unregistered_key {
        let row: Option<(Option<DateTime<Utc>>,)> =
            sqlx::query_as("SELECT revoked_at FROM keys WHERE key_id = $1")
                .bind(&key_id)
                .fetch_optional(pool)
                .await?;
        match row {
            None => {
                return Err(ApiError::unauthorized(
                    "unknown_key",
                    format!("Key {key_id} is not registered"),
                ));
            }
            Some((Some(_),)) => {
                return Err(ApiError::forbidden(
                    "key_revoked",
                    format!("Key {key_id} has been revoked"),
                ));
            }
            Some((None,)) => {}
        }
    }

    // Replay protection via used_nonces
    let expires_at = now + chrono::Duration::seconds((max_clock_skew_sec * 2) as i64);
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
