use std::sync::Arc;
use std::time::Duration;

use notary_core::Timestamp;
use notary_core::jcs::{canonicalize_struct, parse_sha256_prefixed};
use notary_core::keys::verify_checkpoint_signature;
use notary_core::merkle::verify_consistency_proof;
use notary_core::types::{Checkpoint, WellKnownNotary};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::error::ApiError;
use crate::outbound::read_body;
use crate::sequencer::{Command, SequencerHandle};
use crate::signer::NotarySigner;

const MAX_PEER_RESPONSE: usize = 1024 * 1024;

#[derive(sqlx::FromRow)]
struct Peer {
    notary_id: String,
    endpoint_url: String,
    last_tree_size: i64,
    last_root_hash: Option<String>,
    well_known_json: Value,
}

/// Sync all configured federation peers once: fetch their latest checkpoint, verify its
/// signature and RFC 9162 consistency proof against previously anchored state, anchor it
/// in our own Merkle log, and best-effort POST our cosignature back to `{peer}/v1/log/witness`.
///
/// One peer's failure does not affect the others. Returns the number of peer checkpoints newly
/// anchored.
pub async fn sync_peers_once(
    pool: &PgPool,
    sequencer: &Arc<SequencerHandle>,
    signer: &Arc<dyn NotarySigner>,
) -> Result<usize, ApiError> {
    let peers: Vec<Peer> = sqlx::query_as(
        "SELECT notary_id, endpoint_url, last_tree_size, last_root_hash, well_known_json
         FROM federation_peers
         WHERE endpoint_url IS NOT NULL AND endpoint_url <> ''",
    )
    .fetch_all(pool)
    .await?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| ApiError::internal(format!("failed to build HTTP client: {e}")))?;

    let mut synced = 0;
    for peer in peers {
        match sync_peer(&http, &peer, sequencer, signer.as_ref()).await {
            Ok(true) => synced += 1,
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(peer = %peer.notary_id, error, "federation peer sync failed");
            }
        }
    }
    Ok(synced)
}

async fn get_json(http: &reqwest::Client, url: &str) -> Result<Value, String> {
    let resp = http.get(url).send().await.map_err(|e| e.to_string())?;
    let body = read_body(resp, MAX_PEER_RESPONSE)
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    serde_json::from_slice(&body).map_err(|e| format!("{url}: {e}"))
}

async fn sync_peer(
    http: &reqwest::Client,
    peer: &Peer,
    sequencer: &SequencerHandle,
    signer: &dyn NotarySigner,
) -> Result<bool, String> {
    let base = peer.endpoint_url.trim_end_matches('/');
    let known: WellKnownNotary = serde_json::from_value(peer.well_known_json.clone())
        .map_err(|e| format!("invalid well_known_json: {e}"))?;
    let cp: Checkpoint =
        serde_json::from_value(get_json(http, &format!("{base}/v1/log/checkpoint")).await?)
            .map_err(|e| format!("invalid checkpoint: {e}"))?;
    let (last_size, size) = (peer.last_tree_size as u64, cp.payload.tree_size);

    if cp.payload.notary_id != peer.notary_id {
        return Err(format!(
            "the checkpoint is of another notary, {}",
            cp.payload.notary_id
        ));
    }
    if size == 0 {
        return Ok(false);
    }
    let key = known
        .public_keys
        .iter()
        .find(|k| k.notary_key_id == cp.payload.notary_key_id)
        .ok_or("the checkpoint is signed by an unknown notary_key_id")?;
    let cp_jcs = canonicalize_struct(&cp.payload).map_err(|e| e.to_string())?;
    verify_checkpoint_signature(&key.pubkey, &cp_jcs, &cp.signature).map_err(|e| e.to_string())?;

    if last_size > 0 {
        if size < last_size {
            return Err(format!(
                "ROLLBACK: the log shrank from {last_size} to {size} entries"
            ));
        }
        let last_root = peer
            .last_root_hash
            .as_deref()
            .ok_or("the last anchored root is missing")?;
        if size == last_size {
            return if last_root == cp.payload.root_hash {
                Ok(false)
            } else {
                Err(format!("SPLIT VIEW: another root at size {size}"))
            };
        }
        let proof = get_json(
            http,
            &format!("{base}/v1/log/proof/consistency?from={last_size}&to={size}"),
        )
        .await?;
        let proof: Vec<String> =
            serde_json::from_value(proof["consistency_proof"].clone()).unwrap_or_default();
        let hash = |s: &str| parse_sha256_prefixed(s).map_err(|e| e.to_string());
        let nodes = proof
            .iter()
            .map(|s| hash(s))
            .collect::<Result<Vec<_>, _>>()?;
        verify_consistency_proof(
            last_size,
            size,
            &hash(last_root)?,
            &hash(&cp.payload.root_hash)?,
            &nodes,
        )
        .map_err(|e| format!("SPLIT VIEW: the consistency proof fails: {e}"))?;
    }

    let cosignature = signer
        .sign_federation_cosignature(&cp_jcs)
        .await
        .map_err(|e| e.message)?;
    sequencer
        .write(Command::AnchorPeerCheckpoint {
            peer_notary_id: peer.notary_id.clone(),
            proven_from: last_size,
            peer_tree_size: size,
            peer_root_hash: cp.payload.root_hash.clone(),
            cosignature,
        })
        .await
        .map_err(|e| e.message)?;

    // Best-effort push of a timestamp-bound witness cosignature back to the peer.
    if let Err(error) = push_cosignature(http, base, &cp, &cp_jcs, signer).await {
        tracing::warn!(peer = %peer.notary_id, error, "the peer did not take our witness cosignature (are we registered in its /v1/log/witnesses?)");
    }
    Ok(true)
}

async fn push_cosignature(
    http: &reqwest::Client,
    base: &str,
    cp: &Checkpoint,
    cp_jcs: &str,
    signer: &dyn NotarySigner,
) -> Result<(), String> {
    let timestamp = Timestamp::now().trunc_micros();
    let signature = signer
        .sign_witness_checkpoint_at(cp_jcs, timestamp)
        .await
        .map_err(|e| e.message)?;
    let resp = http
        .post(format!("{base}/v1/log/witness"))
        .json(&json!({
            "tree_size": cp.payload.tree_size,
            "witness_id": signer.notary_id(),
            "witness_key_id": signer.active_key_id(),
            "timestamp": timestamp,
            "signature": signature,
        }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("HTTP {}", resp.status()))
    }
}
