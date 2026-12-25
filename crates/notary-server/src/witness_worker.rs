use std::sync::Arc;
use std::time::Duration;

use notary_core::Timestamp;
use notary_core::jcs::canonicalize_struct;
use notary_core::keys::verify_checkpoint_signature;
use notary_core::types::{Checkpoint, WellKnownNotary};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::error::ApiError;
use crate::outbound::{self, read_body};
use crate::sequencer::{Command, SequencerHandle};
use crate::signer::NotarySigner;
use crate::witnessing::{last_seen, observe};

/// More than a full page of the log.
const MAX_PEER_RESPONSE: usize = 8 * 1024 * 1024;

#[derive(sqlx::FromRow)]
struct Peer {
    notary_id: String,
    endpoint_url: String,
    last_tree_size: i64,
    well_known_json: Value,
}

/// Sync all configured federation peers once: fetch their latest checkpoint, verify its
/// signature and RFC 9162 consistency proof against previously anchored state, anchor it
/// in our own Merkle log, and best-effort POST our cosignature back to `{peer}/v1/log/witness`.
///
/// One peer's failure does not affect the others. Returns the number of peer checkpoints newly
/// anchored; growth that consists of the peer's own anchors is cosigned but not anchored.
pub async fn sync_peers_once(
    pool: &PgPool,
    sequencer: &Arc<SequencerHandle>,
    signer: &Arc<dyn NotarySigner>,
) -> Result<usize, ApiError> {
    let peers: Vec<Peer> = sqlx::query_as(
        "SELECT notary_id, endpoint_url, last_tree_size, well_known_json
         FROM federation_peers
         WHERE endpoint_url IS NOT NULL AND endpoint_url <> ''",
    )
    .fetch_all(pool)
    .await?;
    let http = client()?;

    let mut synced = 0;
    for peer in peers {
        match sync_peer(&http, pool, &peer, sequencer, signer.as_ref()).await {
            Ok(true) => synced += 1,
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(peer = %peer.notary_id, error, "federation peer sync failed");
            }
        }
    }
    Ok(synced)
}

/// Only the administrator adds peers, and they may live in a private network.
fn client() -> Result<reqwest::Client, ApiError> {
    outbound::client(Duration::from_secs(10), true)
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
    pool: &PgPool,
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

    let seen = last_seen(pool, &peer.notary_id)
        .await
        .map_err(|e| e.message)?
        .map_or(0, |(size, _)| size);
    let proof: Option<Vec<String>> = if seen > 0 && size > seen {
        let url = format!("{base}/v1/log/proof/consistency?from={seen}&to={size}");
        let mut proof = get_json(http, &url).await?;
        Some(serde_json::from_value(proof["consistency_proof"].take()).unwrap_or_default())
    } else {
        None
    };
    observe(pool, &cp.payload, proof.as_deref())
        .await
        .map_err(|e| format!("{}: {}", e.code, e.message))?;

    let news = size > last_size
        && worth_anchoring(
            pool,
            &peer.notary_id,
            Some(&peer.endpoint_url),
            last_size,
            size,
        )
        .await
        .map_err(|e| e.message)?;
    if news {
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
    }

    // Best-effort push of a timestamp-bound witness cosignature back to the peer.
    let ours = signer.notary_id();
    if !cp.witness_cosignatures.iter().any(|c| c.witness_id == ours)
        && (news || size > seen)
        && let Err(error) = push_cosignature(http, base, &cp, &cp_jcs, signer).await
    {
        tracing::warn!(peer = %peer.notary_id, error, "the peer did not take our witness cosignature (are we registered in its /v1/log/witnesses?)");
    }
    Ok(news)
}

/// Whether the entries of a peer after `from` are more than its own notes about other notaries.
/// Two notaries that anchor each other would otherwise write an entry about each other's last
/// entry for ever. Only the peer can lie here, and then it goes without an anchor.
pub async fn worth_anchoring(
    pool: &PgPool,
    notary_id: &str,
    endpoint_url: Option<&str>,
    from: u64,
    to: u64,
) -> Result<bool, ApiError> {
    if let Some(url) = endpoint_url.filter(|url| !url.is_empty()) {
        match has_news(url.trim_end_matches('/'), from, to).await {
            Ok(news) => return Ok(news),
            Err(error) => tracing::warn!(peer = notary_id, error, "cannot read the peer's log"),
        }
    }
    // We cannot look into its log, so all that is left is to anchor it rarely.
    let recent: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM federation_cosignatures
                        WHERE peer_notary_id = $1 AND created_at > NOW() - INTERVAL '1 hour')",
    )
    .bind(notary_id)
    .fetch_one(pool)
    .await?;
    Ok(!recent)
}

async fn has_news(base: &str, mut from: u64, to: u64) -> Result<bool, String> {
    let http = client().map_err(|e| e.message)?;
    // A peer with more notes than this has not been anchored for long: do it.
    for _ in 0..10 {
        let page = get_json(&http, &format!("{base}/v1/log/entries?from={from}&to={to}")).await?;
        let entries = page["entries"].as_array().ok_or("no entries")?;
        if entries
            .iter()
            .any(|e| e["entry"]["entry_type"] != "peer_checkpoint_anchored")
        {
            return Ok(true);
        }
        from += entries.len() as u64;
        if from >= to {
            return Ok(false);
        }
        if entries.is_empty() {
            return Err("the log is shorter than its checkpoint".into());
        }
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
