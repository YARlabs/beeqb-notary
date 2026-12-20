use std::sync::Arc;
use std::time::Duration;

use chrono::{SubsecRound, Utc};
use notary_core::jcs::{canonicalize_struct, parse_sha256_prefixed};
use notary_core::keys::verify_checkpoint_signature;
use notary_core::merkle::verify_consistency_proof;
use notary_core::types::{Checkpoint, WellKnownNotary};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::error::ApiError;
use crate::sequencer::{SequencerCommand, SequencerHandle};
use crate::signer::NotarySigner;

type PeerSyncRow = (String, String, i64, Option<String>, Value);

/// Sync all configured federation peers once: fetch their latest checkpoint, verify its
/// signature and RFC 9162 consistency proof against previously anchored state, anchor it
/// in our own Merkle log, and best-effort POST our cosignature back to `{peer}/v1/log/witness`.
///
/// Returns the number of peer checkpoints newly anchored.
pub async fn sync_peers_once(
    pool: &PgPool,
    sequencer: &Arc<SequencerHandle>,
    signer: &Arc<dyn NotarySigner>,
) -> Result<usize, ApiError> {
    let rows: Vec<PeerSyncRow> = sqlx::query_as(
        "SELECT notary_id, endpoint_url, last_tree_size, last_root_hash, well_known_json
         FROM federation_peers
         WHERE endpoint_url IS NOT NULL AND endpoint_url <> ''",
    )
    .fetch_all(pool)
    .await?;

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| ApiError::internal(format!("failed to build HTTP client: {e}")))?;

    let mut synced = 0usize;

    for (peer_id, endpoint_url, last_size, last_root, wk_val) in rows {
        let base = endpoint_url.trim_end_matches('/');
        let wk: WellKnownNotary = match serde_json::from_value(wk_val) {
            Ok(w) => w,
            Err(e) => {
                tracing::warn!(peer = %peer_id, error = %e, "invalid peer well_known_json");
                continue;
            }
        };

        let cp_resp = match http.get(format!("{base}/v1/log/checkpoint")).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                tracing::warn!(peer = %peer_id, status = %r.status(), "peer checkpoint fetch failed");
                continue;
            }
            Err(e) => {
                tracing::warn!(peer = %peer_id, error = %e, "peer checkpoint fetch error");
                continue;
            }
        };
        let cp: Checkpoint = match cp_resp.json().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(peer = %peer_id, error = %e, "peer checkpoint parse failed");
                continue;
            }
        };

        if cp.payload.notary_id != peer_id {
            tracing::warn!(
                peer = %peer_id,
                claimed = %cp.payload.notary_id,
                "peer checkpoint notary_id mismatch"
            );
            continue;
        }
        if cp.payload.tree_size == 0 {
            continue;
        }

        let Some(pk) = wk
            .public_keys
            .iter()
            .find(|k| k.notary_key_id == cp.payload.notary_key_id)
        else {
            tracing::warn!(
                peer = %peer_id,
                key_id = %cp.payload.notary_key_id,
                "peer checkpoint signed by unknown notary_key_id"
            );
            continue;
        };

        let cp_jcs = canonicalize_struct(&cp.payload)?;
        if let Err(e) = verify_checkpoint_signature(&pk.pubkey, &cp_jcs, &cp.signature) {
            tracing::warn!(peer = %peer_id, error = %e, "peer checkpoint signature invalid");
            continue;
        }

        let cp_size_i64 = cp.payload.tree_size as i64;
        if last_size > 0 {
            if cp_size_i64 < last_size {
                tracing::error!(
                    peer = %peer_id,
                    last_size,
                    got = cp.payload.tree_size,
                    "peer checkpoint tree_size regressed (rollback detected)"
                );
                continue;
            }
            if cp_size_i64 == last_size {
                if last_root.as_deref() != Some(cp.payload.root_hash.as_str()) {
                    tracing::error!(
                        peer = %peer_id,
                        tree_size = cp.payload.tree_size,
                        "peer checkpoint root_hash mismatch at same tree_size (split-view detected)"
                    );
                }
                continue;
            }

            // Fetch and verify RFC 9162 consistency proof before anchoring
            let Some(prev_root_str) = last_root.as_deref() else {
                continue;
            };
            let proof_url = format!(
                "{base}/v1/log/proof/consistency?from={last_size}&to={}",
                cp.payload.tree_size
            );
            let proof_resp = match http.get(&proof_url).send().await {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    tracing::warn!(peer = %peer_id, status = %r.status(), "consistency proof fetch failed");
                    continue;
                }
                Err(e) => {
                    tracing::warn!(peer = %peer_id, error = %e, "consistency proof fetch error");
                    continue;
                }
            };
            let proof_val: Value = match proof_resp.json().await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(peer = %peer_id, error = %e, "consistency proof parse failed");
                    continue;
                }
            };
            let proof_strs: Vec<String> = proof_val
                .get("consistency_proof")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let r1 = match parse_sha256_prefixed(prev_root_str) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(peer = %peer_id, error = %e, "invalid stored prev_root");
                    continue;
                }
            };
            let r2 = match parse_sha256_prefixed(&cp.payload.root_hash) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(peer = %peer_id, error = %e, "invalid peer root_hash");
                    continue;
                }
            };
            let nodes: Vec<[u8; 32]> = match proof_strs
                .iter()
                .map(|s| parse_sha256_prefixed(s))
                .collect()
            {
                Ok(n) => n,
                Err(e) => {
                    tracing::warn!(peer = %peer_id, error = %e, "invalid proof node hash");
                    continue;
                }
            };
            if let Err(e) =
                verify_consistency_proof(last_size as u64, cp.payload.tree_size, &r1, &r2, &nodes)
            {
                tracing::error!(
                    peer = %peer_id,
                    error = %e,
                    "peer checkpoint failed consistency proof (split-view detected)"
                );
                continue;
            }
        }

        let cosig = signer.sign_federation_cosignature(&cp_jcs).await?;
        sequencer
            .send(|reply| SequencerCommand::AnchorPeerCheckpoint {
                peer_notary_id: peer_id.clone(),
                peer_tree_size: cp.payload.tree_size,
                peer_root_hash: cp.payload.root_hash.clone(),
                cosignature: cosig.clone(),
                reply,
            })
            .await?;

        // Best-effort push of a timestamp-bound witness cosignature back to peer's /v1/log/witness
        let w_ts = Utc::now().trunc_subsecs(6);
        let w_sig = signer.sign_witness_checkpoint_at(&cp_jcs, w_ts).await?;
        let push_body = json!({
            "tree_size": cp.payload.tree_size,
            "witness_id": signer.notary_id(),
            "witness_key_id": signer.active_key_id(),
            "timestamp": w_ts,
            "signature": w_sig,
        });
        match http
            .post(format!("{base}/v1/log/witness"))
            .json(&push_body)
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {
                tracing::info!(
                    peer = %peer_id,
                    tree_size = cp.payload.tree_size,
                    "anchored and pushed witness cosignature to peer"
                );
            }
            Ok(r) => {
                tracing::warn!(
                    peer = %peer_id,
                    status = %r.status(),
                    "peer rejected witness cosignature push (ensure we are registered in peer's /v1/log/witnesses)"
                );
            }
            Err(e) => {
                tracing::warn!(peer = %peer_id, error = %e, "failed pushing witness cosignature to peer");
            }
        }

        synced += 1;
    }

    Ok(synced)
}

pub fn spawn_federation_sync_worker(
    pool: PgPool,
    sequencer: Arc<SequencerHandle>,
    signer: Arc<dyn NotarySigner>,
    interval_sec: u64,
) {
    if interval_sec == 0 {
        return;
    }
    let secs = interval_sec.max(5);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(secs));
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Err(e) = sync_peers_once(&pool, &sequencer, &signer).await {
                tracing::warn!(error = %e.message, "federation peer sync failed");
            }
        }
    });
}
