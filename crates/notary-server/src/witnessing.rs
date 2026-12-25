//! Witnessing on request. One side asks (`NOTARY_WITNESS_URLS`), the other one agrees or not
//! (`NOTARY_WITNESS_POLICY`). The asking notary sends its checkpoints itself, and a cosignature
//! is no entry in the log of the witness, so two notaries may witness each other.

use std::sync::RwLock;
use std::time::Duration;

use notary_core::Timestamp;
use notary_core::jcs::{canonicalize_struct, parse_sha256_prefixed};
use notary_core::keys::{ed25519_pubkey_from_key_id, verify_witness_checkpoint_at};
use notary_core::merkle::{MerkleTree, verify_consistency_proof};
use notary_core::types::{Checkpoint, CheckpointPayload, WellKnownNotary, WitnessCosignature};
use reqwest::Url;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::config::ServerConfig;
use crate::error::ApiError;
use crate::outbound::{self, check_webhook_url, read_any_body, read_body};
use crate::receipts::{CHECKPOINT_COLUMNS, CheckpointRow};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE: usize = 256 * 1024;

/// The newest checkpoint of another notary that we vouched for: `(tree_size, root_hash)`.
pub async fn last_seen(pool: &PgPool, notary_id: &str) -> Result<Option<(u64, String)>, ApiError> {
    let row: Option<(i64, String)> = sqlx::query_as(
        "SELECT tree_size, root_hash FROM seen_checkpoints WHERE notary_id = $1
         UNION ALL
         SELECT last_tree_size, last_root_hash FROM federation_peers
         WHERE notary_id = $1 AND last_tree_size > 0 AND last_root_hash IS NOT NULL
         ORDER BY 1 DESC LIMIT 1",
    )
    .bind(notary_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(size, root)| (size as u64, root)))
}

/// Remember a checkpoint with a verified signature before anything is signed for it. It must
/// continue the last one seen of the same notary; `proof` shows that when the log has grown.
pub async fn observe(
    pool: &PgPool,
    checkpoint: &CheckpointPayload,
    proof: Option<&[String]>,
) -> Result<(), ApiError> {
    let (size, root) = (checkpoint.tree_size, &checkpoint.root_hash);
    let stored = i64::try_from(size)
        .ok()
        .filter(|size| *size > 0)
        .ok_or_else(|| ApiError::bad_request("invalid_checkpoint", "Invalid tree_size"))?;
    let new_root = parse_sha256_prefixed(root)?;
    let last = last_seen(pool, &checkpoint.notary_id).await?;
    let last_size = last.as_ref().map_or(0, |(size, _)| *size);
    if let Some((last_size, last_root)) = last {
        if size < last_size {
            return Err(ApiError::conflict(
                "split_view_detected",
                "Peer checkpoint tree_size regressed (rollback detected)",
            )
            .with_details(json!({ "last_tree_size": last_size })));
        }
        if size == last_size {
            return if last_root == *root {
                Ok(())
            } else {
                Err(ApiError::conflict(
                    "split_view_detected",
                    "Peer checkpoint root_hash differs at same tree_size (split-view detected)",
                ))
            };
        }
        let proof = proof.ok_or_else(|| {
            ApiError::bad_request(
                "consistency_proof_required",
                format!(
                    "consistency_proof is required when advancing peer tree_size from {last_size} to {size}"
                ),
            )
            .with_details(json!({ "last_tree_size": last_size }))
        })?;
        let nodes: Vec<[u8; 32]> = proof
            .iter()
            .map(|s| parse_sha256_prefixed(s))
            .collect::<Result<_, _>>()?;
        verify_consistency_proof(
            last_size,
            size,
            &parse_sha256_prefixed(&last_root)?,
            &new_root,
            &nodes,
        )
        .map_err(|_| {
            ApiError::conflict(
                "commitment_conflict",
                "Peer checkpoint failed consistency proof (split-view detected)",
            )
        })?;
    }
    // Two different continuations may arrive at the same time: only one of them is remembered.
    let remembered = sqlx::query(
        "INSERT INTO seen_checkpoints AS seen (notary_id, tree_size, root_hash, seen_at)
         VALUES ($1, $2, $3, NOW())
         ON CONFLICT (notary_id) DO UPDATE
         SET tree_size = EXCLUDED.tree_size, root_hash = EXCLUDED.root_hash, seen_at = NOW()
         WHERE seen.tree_size <= $4",
    )
    .bind(&checkpoint.notary_id)
    .bind(stored)
    .bind(root)
    .bind(last_size as i64)
    .execute(pool)
    .await?
    .rows_affected();
    if remembered == 0 {
        return Err(ApiError::conflict(
            "peer_advanced",
            "Another checkpoint of this notary was seen meanwhile; retry with a proof from it",
        ));
    }
    Ok(())
}

/// Attach a verified cosignature to our own checkpoint, once per witness. Returns all of them if
/// this one was new.
pub async fn attach_cosignature(
    pool: &PgPool,
    tree_size: u64,
    cosignature: &WitnessCosignature,
) -> Result<Option<Value>, ApiError> {
    // One statement, so that two witnesses at the same time do not overwrite each other.
    Ok(sqlx::query_scalar(
        "UPDATE checkpoints SET witness_cosignatures_json = witness_cosignatures_json || $1
         WHERE tree_size = $2 AND NOT witness_cosignatures_json @> $3
         RETURNING witness_cosignatures_json",
    )
    .bind(json!([cosignature]))
    .bind(tree_size as i64)
    .bind(json!([{ "witness_id": cosignature.witness_id }]))
    .fetch_optional(pool)
    .await?)
}

/// The address of a notary that wants a witness, without a path. Its host (and port, if it is
/// not the usual one) must be the `notary_id`: whoever answers there proves that the name is
/// theirs, and nobody can take the name of somebody else.
pub fn notary_address(url: &str, allow_private: bool) -> Result<(String, String), ApiError> {
    let bad = |m: String| ApiError::bad_request("invalid_url", m);
    check_webhook_url(url, allow_private)
        .map_err(|e| bad(e.message.replace("webhook url", "the address")))?;
    let url = Url::parse(url).map_err(|e| bad(e.to_string()))?;
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(bad(
            "the address must be the root of the notary, like https://notary.example".into(),
        ));
    }
    let host = url.host_str().unwrap_or_default();
    let name = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    Ok((url.origin().ascii_serialization(), name))
}

/// Read the keys of the notary at `url` and check that it goes by the name `name`.
pub async fn fetch_notary(
    url: &str,
    name: &str,
    allow_private: bool,
) -> Result<WellKnownNotary, ApiError> {
    let bad = |m: String| ApiError::bad_request("notary_unreachable", m);
    let http = outbound::client(TIMEOUT, allow_private)?;
    let body = get_json(&http, &format!("{url}/.well-known/notary"))
        .await
        .map_err(bad)?;
    let known: WellKnownNotary =
        serde_json::from_value(body).map_err(|e| bad(format!("{url}: {e}")))?;
    if !known.notary_id.eq_ignore_ascii_case(name) {
        return Err(ApiError::bad_request(
            "notary_id_mismatch",
            format!(
                "The notary at {url} calls itself '{}'; its NOTARY_ID must be '{name}'",
                known.notary_id
            ),
        ));
    }
    if known.public_keys.is_empty() {
        return Err(bad(format!("{url} publishes no keys")));
    }
    for key in &known.public_keys {
        ed25519_pubkey_from_key_id(&key.pubkey)?;
    }
    Ok(known)
}

async fn get_json(http: &reqwest::Client, url: &str) -> Result<Value, String> {
    let resp = http
        .get(url)
        .send()
        .await
        .map_err(|e| format!("{url}: {}", e.without_url()))?;
    let body = read_body(resp, MAX_RESPONSE)
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    serde_json::from_slice(&body).map_err(|e| format!("{url}: {e}"))
}

/// Have our newest checkpoint cosigned by every notary in `NOTARY_WITNESS_URLS`. One that fails
/// does not hold up the others.
pub async fn ask_witnesses_once(
    pool: &PgPool,
    tree: &RwLock<MerkleTree>,
    config: &ServerConfig,
) -> Result<(), String> {
    let row: Option<CheckpointRow> = sqlx::query_as(&format!(
        "SELECT {CHECKPOINT_COLUMNS} FROM checkpoints ORDER BY tree_size DESC LIMIT 1"
    ))
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;
    let Some(checkpoint) = row.map(Checkpoint::from) else {
        return Ok(());
    };
    // The administrator chose these addresses, so they may be in a private network.
    let http = outbound::client(TIMEOUT, true).map_err(|e| e.message)?;
    let mut failed = Vec::new();
    for url in &config.witness_urls {
        if let Err(error) = ask_witness(&http, pool, tree, config, url, &checkpoint).await {
            failed.push(format!("{url}: {error}"));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("; "))
    }
}

async fn ask_witness(
    http: &reqwest::Client,
    pool: &PgPool,
    tree: &RwLock<MerkleTree>,
    config: &ServerConfig,
    base: &str,
    checkpoint: &Checkpoint,
) -> Result<(), String> {
    let text = |e: ApiError| e.message;
    let ours = &checkpoint.payload;
    let has_cosigned = |id: &str| {
        let mut all = checkpoint.witness_cosignatures.iter();
        all.any(|c| c.witness_id == id)
    };
    let pinned: Option<(String, bool)> =
        sqlx::query_as("SELECT witness_id, active FROM witnesses WHERE endpoint_url = $1")
            .bind(base)
            .fetch_optional(pool)
            .await
            .map_err(|e| e.to_string())?;
    // A revoked witness is not asked, whatever the settings say.
    if pinned.is_some_and(|(id, active)| !active || has_cosigned(&id)) {
        return Ok(());
    }

    let known: WellKnownNotary =
        serde_json::from_value(get_json(http, &format!("{base}/.well-known/notary")).await?)
            .map_err(|e| e.to_string())?;
    if known.notary_id == ours.notary_id {
        return Err("a notary cannot be its own witness".into());
    }
    if !pin_witness(pool, base, &known).await? || has_cosigned(&known.notary_id) {
        return Ok(());
    }

    let asked = post_json(
        http,
        &format!("{base}/v1/witness/logs"),
        &json!({ "url": config.public_url() }),
    )
    .await?;
    if asked["status"] != "active" {
        return Err("waiting until the administrator of the witness agrees".into());
    }
    let seen = asked["tree_size"].as_u64().unwrap_or(0);
    if seen > ours.tree_size {
        return Err(format!(
            "ROLLBACK: the witness has seen {seen} entries of our log, it has {}",
            ours.tree_size
        ));
    }
    let proof: Option<Vec<String>> = if seen == 0 || seen == ours.tree_size {
        None
    } else {
        let proof = tree
            .read()
            .unwrap()
            .consistency_proof(seen, ours.tree_size)
            .map_err(|e| e.to_string())?;
        let text = |h: &[u8; 32]| format!("sha256:{}", hex::encode(h));
        Some(proof.iter().map(text).collect())
    };
    let answer = post_json(
        http,
        &format!("{base}/v1/witness/cosign"),
        &json!({ "checkpoint": checkpoint, "consistency_proof": proof }),
    )
    .await?;
    let cosignature: WitnessCosignature =
        serde_json::from_value(answer).map_err(|e| e.to_string())?;
    if cosignature.witness_id != known.notary_id
        || cosignature.witness_key_id != known.notary_key_id
    {
        return Err("the cosignature is of somebody else".into());
    }
    let jcs = canonicalize_struct(ours).map_err(|e| e.to_string())?;
    verify_witness_checkpoint_at(
        &cosignature.witness_key_id,
        &jcs,
        cosignature.timestamp,
        &cosignature.signature,
    )
    .map_err(|e| format!("invalid cosignature: {e}"))?;
    attach_cosignature(pool, ours.tree_size, &cosignature)
        .await
        .map_err(text)?;
    Ok(())
}

/// Put the witness on our list. Its key is pinned at the first contact; another one is taken
/// over only while the witness still publishes the pinned key, as it does after a rotation.
/// `false`: the administrator has revoked this witness.
async fn pin_witness(pool: &PgPool, base: &str, known: &WellKnownNotary) -> Result<bool, String> {
    let (id, key) = (&known.notary_id, &known.notary_key_id);
    let text = |e: sqlx::Error| e.to_string();
    ed25519_pubkey_from_key_id(key).map_err(|e| e.to_string())?;
    let row: Option<(String, bool)> =
        sqlx::query_as("SELECT pubkey, active FROM witnesses WHERE witness_id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await
            .map_err(text)?;
    match row {
        Some((_, false)) => return Ok(false),
        Some((pinned, true))
            if pinned != *key && !known.public_keys.iter().any(|k| k.pubkey == pinned) =>
        {
            return Err(format!(
                "'{id}' has another key than the pinned {pinned}; if that is right, save the witness again with {key}"
            ));
        }
        _ => {}
    }
    sqlx::query(
        "INSERT INTO witnesses (witness_id, pubkey, endpoint_url, active, created_at)
         VALUES ($1, $2, $3, TRUE, $4)
         ON CONFLICT (witness_id) DO UPDATE
         SET pubkey = EXCLUDED.pubkey, endpoint_url = EXCLUDED.endpoint_url",
    )
    .bind(id)
    .bind(key)
    .bind(base)
    .bind(Timestamp::now())
    .execute(pool)
    .await
    .map_err(text)?;
    Ok(true)
}

async fn post_json(http: &reqwest::Client, url: &str, body: &Value) -> Result<Value, String> {
    let resp = http
        .post(url)
        .json(body)
        .send()
        .await
        .map_err(|e| format!("{url}: {}", e.without_url()))?;
    let status = resp.status();
    let body = read_any_body(resp, MAX_RESPONSE)
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    if !status.is_success() {
        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
        let why = body["error"]["message"].as_str().unwrap_or("");
        return Err(format!("{url}: HTTP {status} {why}").trim_end().to_string());
    }
    serde_json::from_slice(&body).map_err(|e| format!("{url}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_gives_the_name() {
        let of = |url: &str| notary_address(url, false);
        assert_eq!(
            of("https://Notary.Example/").unwrap(),
            ("https://notary.example".into(), "notary.example".into())
        );
        assert_eq!(
            of("https://notary.example:8443").unwrap().1,
            "notary.example:8443"
        );
        for url in [
            "http://notary.example",
            "https://notary.example/path",
            "https://notary.example/?a=b",
            "https://user@notary.example",
            "https://127.0.0.1",
            "https://notary.internal",
            "notary.example",
        ] {
            assert!(of(url).is_err(), "{url}");
        }
    }
}
