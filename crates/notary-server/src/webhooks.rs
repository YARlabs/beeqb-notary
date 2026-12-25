//! Delivery of signed webhook notifications from the outbox table `webhook_deliveries`.

use std::sync::Arc;
use std::time::Duration;

use notary_core::Timestamp;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::task::JoinSet;

use crate::error::ApiError;
use crate::outbound::{self, check_webhook_url};
use crate::signer::NotarySigner;

/// Almost three hours of retries, then the delivery is given up.
const MAX_ATTEMPTS: i32 = 10;
const BATCH: i64 = 50;

#[derive(sqlx::FromRow)]
struct Delivery {
    id: i64,
    url: String,
    payload_json: Value,
    attempts: i32,
}

/// Deliver everything that is due. Deliveries of one webhook go out in order, one at a time;
/// different webhooks do not wait for each other. Returns how many were delivered.
pub async fn deliver_due(
    pool: &PgPool,
    signer: &Arc<dyn NotarySigner>,
    allow_private: bool,
) -> Result<usize, ApiError> {
    let client = outbound::client(Duration::from_secs(5), allow_private)?;
    let mut delivered = 0;
    loop {
        let due: Vec<Delivery> = sqlx::query_as(
            "SELECT id, url, payload_json, attempts FROM webhook_deliveries d
             WHERE delivered_at IS NULL AND failed_at IS NULL AND next_attempt_at <= NOW()
               AND NOT EXISTS (SELECT 1 FROM webhook_deliveries e
                 WHERE e.webhook_id = d.webhook_id AND e.id < d.id
                   AND e.delivered_at IS NULL AND e.failed_at IS NULL)
             ORDER BY next_attempt_at LIMIT $1",
        )
        .bind(BATCH)
        .fetch_all(pool)
        .await?;
        if due.is_empty() {
            return Ok(delivered);
        }
        let mut tasks = JoinSet::new();
        for d in due {
            let (client, signer) = (client.clone(), Arc::clone(signer));
            tasks.spawn(async move {
                let result = deliver(&client, signer.as_ref(), &d, allow_private).await;
                (d, result)
            });
        }
        while let Some(done) = tasks.join_next().await {
            let (d, result) = done.map_err(|e| ApiError::internal(e.to_string()))?;
            match result {
                Ok(()) => {
                    delivered += 1;
                    sqlx::query("UPDATE webhook_deliveries SET delivered_at = NOW(), attempts = attempts + 1, last_error = NULL WHERE id = $1")
                        .bind(d.id)
                        .execute(pool)
                        .await?;
                }
                Err(error) => {
                    let attempts = d.attempts + 1;
                    let gives_up = attempts >= MAX_ATTEMPTS;
                    let wait = 10u64 << attempts.min(9);
                    tracing::warn!(
                        delivery = d.id,
                        attempts,
                        gives_up,
                        error,
                        "webhook delivery failed"
                    );
                    sqlx::query(
                        "UPDATE webhook_deliveries SET attempts = $2, last_error = $3, next_attempt_at = $4,
                                failed_at = CASE WHEN $5 THEN NOW() END
                         WHERE id = $1",
                    )
                    .bind(d.id)
                    .bind(attempts)
                    .bind(error)
                    .bind(Timestamp::now() + std::time::Duration::from_secs(wait))
                    .bind(gives_up)
                    .execute(pool)
                    .await?;
                }
            }
        }
    }
}

async fn deliver(
    client: &reqwest::Client,
    signer: &dyn NotarySigner,
    d: &Delivery,
    allow_private: bool,
) -> Result<(), String> {
    check_webhook_url(&d.url, allow_private).map_err(|e| e.message)?;
    let url = reqwest::Url::parse(&d.url).map_err(|e| e.to_string())?;
    let body = serde_json::to_vec(&d.payload_json).map_err(|e| e.to_string())?;
    let timestamp = Timestamp::now().unix().to_string();
    let nonce = uuid::Uuid::new_v4().to_string();
    let signature = signer
        .sign_webhook(
            "POST",
            url.path(),
            &timestamp,
            &nonce,
            &hex::encode(Sha256::digest(&body)),
        )
        .await
        .map_err(|e| e.message)?;
    let resp = client
        .post(url)
        .header("content-type", "application/json")
        .header("x-notary-key", signer.active_key_id())
        .header("x-notary-signature", signature)
        .header("x-notary-timestamp", timestamp)
        .header("x-notary-nonce", nonce)
        // The same on every retry, so a receiver can tell a repeated delivery.
        .header("x-notary-delivery", d.id.to_string())
        .body(body)
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("HTTP {}", resp.status()))
    }
}
