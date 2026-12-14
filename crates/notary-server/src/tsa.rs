use std::time::Duration;

use anyhow::bail;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use notary_core::jcs::parse_sha256_prefixed;
use notary_core::types::TimestampAnchor;
use sqlx::PgPool;

/// Build a DER-encoded RFC 3161 `TimeStampReq` for a 32-byte SHA-256 `root_hash`.
///
/// ASN.1 structure:
/// ```text
/// TimeStampReq ::= SEQUENCE {
///   version        INTEGER { v1(1) },
///   messageImprint MessageImprint,
///   certReq        BOOLEAN DEFAULT FALSE -- TRUE (0xFF)
/// }
/// MessageImprint ::= SEQUENCE {
///   hashAlgorithm  AlgorithmIdentifier (SHA-256 OID 2.16.840.1.101.3.4.2.1 + NULL),
///   hashedMessage  OCTET STRING (32 bytes)
/// }
/// ```
pub fn build_rfc3161_timestamp_req(root_hash_bytes: &[u8; 32]) -> Vec<u8> {
    // AlgorithmIdentifier for SHA-256: SEQUENCE { OID 2.16.840.1.101.3.4.2.1, NULL }
    let sha256_oid_and_null: &[u8] = &[
        0x30, 0x0d, // SEQUENCE (13 bytes)
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, // OID SHA-256
        0x05, 0x00, // NULL
    ];

    // MessageImprint: SEQUENCE { sha256_oid_and_null (15), OCTET STRING(32) (34) } = 49 bytes
    let mut msg_imprint = Vec::with_capacity(51);
    msg_imprint.push(0x30);
    msg_imprint.push(49);
    msg_imprint.extend_from_slice(sha256_oid_and_null);
    msg_imprint.push(0x04);
    msg_imprint.push(32);
    msg_imprint.extend_from_slice(root_hash_bytes);

    // version INTEGER 1: [0x02, 0x01, 0x01] (3 bytes)
    // certReq BOOLEAN TRUE: [0x01, 0x01, 0xff] (3 bytes)
    let inner_len = 3 + msg_imprint.len() + 3;
    let mut req = Vec::with_capacity(2 + inner_len);
    req.push(0x30);
    req.push(inner_len as u8);
    req.extend_from_slice(&[0x02, 0x01, 0x01]);
    req.extend_from_slice(&msg_imprint);
    req.extend_from_slice(&[0x01, 0x01, 0xff]);
    req
}

/// Validate a DER-encoded RFC 3161 `TimeStampResp` (checks outer SEQUENCE and PKIStatus 0 or 1).
pub fn validate_rfc3161_resp(der: &[u8]) -> Result<(), anyhow::Error> {
    if der.len() < 9 || der[0] != 0x30 {
        bail!("invalid TimeStampResp: missing outer DER SEQUENCE");
    }
    // Skip outer SEQUENCE tag + length
    let idx = skip_tag_and_len(der, 0)?;
    // PKIStatusInfo ::= SEQUENCE { status INTEGER, ... }
    if idx >= der.len() || der[idx] != 0x30 {
        bail!("invalid TimeStampResp: missing PKIStatusInfo SEQUENCE");
    }
    let status_idx = skip_tag_and_len(der, idx)?;
    if status_idx + 2 >= der.len() || der[status_idx] != 0x02 {
        bail!("invalid TimeStampResp: missing PKIStatus INTEGER");
    }
    let len = der[status_idx + 1] as usize;
    if len != 1 || status_idx + 2 >= der.len() {
        bail!("invalid TimeStampResp: unexpected PKIStatus INTEGER length");
    }
    let pki_status = der[status_idx + 2];
    if pki_status != 0 && pki_status != 1 {
        bail!("RFC 3161 TSA rejected request with PKIStatus={pki_status}");
    }
    Ok(())
}

fn skip_tag_and_len(der: &[u8], pos: usize) -> Result<usize, anyhow::Error> {
    if pos + 2 > der.len() {
        bail!("truncated DER header");
    }
    let len_byte = der[pos + 1];
    if (len_byte & 0x80) == 0 {
        Ok(pos + 2)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || pos + 2 + num_octets > der.len() {
            bail!("invalid DER length");
        }
        Ok(pos + 2 + num_octets)
    }
}

/// Spawns an asynchronous background worker that periodically anchors the latest
/// `checkpoint.root_hash` to an external RFC 3161 TSA (if `NOTARY_TSA_URL` is configured)
/// without blocking receipt issuance.
pub fn spawn_tsa_worker(pool: PgPool, tsa_url: Option<String>) {
    let Some(url) = tsa_url else {
        return;
    };

    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        let mut interval = tokio::time::interval(Duration::from_secs(60));

        loop {
            interval.tick().await;
            if let Err(e) = anchor_latest_with_client(&pool, &client, &url).await {
                tracing::warn!(error = %e, "RFC 3161 TSA anchoring attempt failed");
            }
        }
    });
}

pub async fn anchor_latest_once(pool: &PgPool, tsa_url: &str) -> Result<bool, anyhow::Error> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    anchor_latest_with_client(pool, &client, tsa_url).await
}

async fn anchor_latest_with_client(
    pool: &PgPool,
    client: &reqwest::Client,
    tsa_url: &str,
) -> Result<bool, anyhow::Error> {
    let row: Option<(i64, String, serde_json::Value)> = sqlx::query_as(
        "SELECT tree_size, root_hash, anchors_json FROM checkpoints ORDER BY tree_size DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;

    let Some((tree_size, root_hash, anchors_json)) = row else {
        return Ok(false);
    };

    let existing: Vec<TimestampAnchor> = serde_json::from_value(anchors_json).unwrap_or_default();
    if existing.iter().any(|a| a.kind == "rfc3161") {
        return Ok(false);
    }

    let root_bytes = parse_sha256_prefixed(&root_hash)?;
    let der_req = build_rfc3161_timestamp_req(&root_bytes);

    let resp = client
        .post(tsa_url)
        .header("content-type", "application/timestamp-query")
        .body(der_req)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Ok(false);
    }
    let token_bytes = resp.bytes().await?;
    validate_rfc3161_resp(&token_bytes)?;

    let anchor = TimestampAnchor {
        kind: "rfc3161".to_string(),
        authority: tsa_url.to_string(),
        anchored_at: Utc::now(),
        token_b64: B64.encode(&token_bytes),
    };

    let mut updated = existing;
    updated.push(anchor);
    sqlx::query("UPDATE checkpoints SET anchors_json = $1 WHERE tree_size = $2")
        .bind(serde_json::to_value(updated)?)
        .bind(tree_size)
        .execute(pool)
        .await?;

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3161_der_req_and_resp_validation() {
        let hash = [0x42u8; 32];
        let req = build_rfc3161_timestamp_req(&hash);
        assert_eq!(req[0], 0x30); // SEQUENCE
        assert_eq!(&req[2..5], &[0x02, 0x01, 0x01]); // version = 1
        assert_eq!(&req[req.len() - 3..], &[0x01, 0x01, 0xff]); // certReq = TRUE
        assert!(req.windows(32).any(|w| w == hash));

        // Minimal valid DER TimeStampResp with PKIStatus = 0 (granted)
        let valid_resp = vec![0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00, 0x00, 0x00];
        validate_rfc3161_resp(&valid_resp).unwrap();

        // PKIStatus = 2 (rejection) must fail
        let rejected_resp = vec![0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02, 0x00, 0x00];
        assert!(validate_rfc3161_resp(&rejected_resp).is_err());
    }
}
