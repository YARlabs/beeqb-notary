use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::sync::broadcast;

use crate::sequencer::SseCommitmentEvent;
use crate::signer::NotarySigner;

/// Spawns background delivery of Notary-signed webhook notifications for commitment events.
pub fn spawn_webhook_worker(
    pool: PgPool,
    signer: Arc<dyn NotarySigner>,
    mut rx: broadcast::Receiver<SseCommitmentEvent>,
) {
    tokio::spawn(async move {
        // No redirects: a public URL must not bounce the notary to an internal address.
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();

        while let Ok(ev) = rx.recv().await {
            let rows: Vec<(String,)> =
                sqlx::query_as("SELECT url FROM webhooks WHERE commitment_id = $1")
                    .bind(&ev.commitment_id)
                    .fetch_all(&pool)
                    .await
                    .unwrap_or_default();

            if rows.is_empty() {
                continue;
            }

            let payload = serde_json::json!({
                "notary_id": signer.notary_id(),
                "commitment_id": ev.commitment_id,
                "event_type": ev.event_type,
                "status": ev.status,
                "leaf_index": ev.leaf_index,
                "timestamp": ev.timestamp,
            });
            let body_bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let body_hash = hex::encode(Sha256::digest(&body_bytes));

            for (url,) in rows {
                let ts = Utc::now().timestamp().to_string();
                let nonce = uuid::Uuid::new_v4().to_string();
                let path = reqwest::Url::parse(&url)
                    .ok()
                    .map(|u| u.path().to_string())
                    .unwrap_or_else(|| "/".to_string());
                if let Ok(sig) = signer
                    .sign_webhook("POST", &path, &ts, &nonce, &body_hash)
                    .await
                {
                    let res = client
                        .post(&url)
                        .header("content-type", "application/json")
                        .header("x-notary-key", signer.active_key_id())
                        .header("x-notary-signature", sig)
                        .header("x-notary-timestamp", ts)
                        .header("x-notary-nonce", nonce)
                        .body(body_bytes.clone())
                        .send()
                        .await;
                    if let Err(e) = res {
                        tracing::warn!(%url, error = %e, "webhook delivery failed");
                    }
                }
            }
        }
    });
}
