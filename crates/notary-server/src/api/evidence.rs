//! Evidence bundles, encrypted or public.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::get;
use axum::{Json, Router};
use notary_core::Timestamp;
use notary_core::envelope::SealedEnvelope;
use notary_core::jcs::{canonicalize_json, sha256_prefixed};
use notary_core::merkle::EvidenceBundle;
use notary_core::types::StorageMode;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::access::key_lineage;
use crate::auth::KeyUse;
use crate::error::ApiError;

use super::{AppState, authenticate, parse_body};

pub(super) fn routes() -> Router<AppState> {
    Router::new().route(
        "/v1/evidence/{id}",
        get(get_evidence)
            .put(put_evidence)
            .layer(DefaultBodyLimit::max(50 * 1024 * 1024)),
    )
}

#[derive(Deserialize)]
struct PutEvidenceReq {
    #[serde(default)]
    storage_mode: StorageMode,
    envelope: Option<SealedEnvelope>,
    public_bundle: Option<Value>,
}

/// `evidence_root` of a public bundle: the Merkle root of an `EvidenceBundle`, or the hash of its
/// canonical JSON for other documents.
fn public_bundle_matches(bundle: &Value, evidence_root: &str) -> Result<bool, ApiError> {
    if let Ok(b) = serde_json::from_value::<EvidenceBundle>(bundle.clone())
        && b.build_evidence_tree()?.0 == evidence_root
    {
        return Ok(true);
    }
    Ok(sha256_prefixed(canonicalize_json(bundle)?.as_bytes()) == evidence_root)
}

/// Whether the commitment that introduced this evidence names one of `keys` as a party; `None` if
/// no commitment refers to it yet. Only the first one counts: the root is public in the log, so
/// anybody can copy it into a commitment of their own.
async fn is_evidence_party(
    db: impl sqlx::PgExecutor<'_>,
    evidence_root: &str,
    keys: &[String],
) -> Result<Option<bool>, ApiError> {
    let parties: Option<Value> = sqlx::query_scalar(
        "SELECT parties_json FROM commitments WHERE evidence_root = $1 ORDER BY created_leaf_index LIMIT 1",
    )
    .bind(evidence_root)
    .fetch_optional(db)
    .await?;
    Ok(parties.map(|p| {
        p.as_array().into_iter().flatten().any(|party| {
            party["key_id"]
                .as_str()
                .is_some_and(|k| keys.iter().any(|own| own == k))
        })
    }))
}

async fn put_evidence(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let caller = authenticate(&state, &headers, "PUT", &uri, &body, KeyUse::Current).await?;
    let req: PutEvidenceReq = parse_body(&body)?;

    let (blob_bytes, wrapped_ceks) = match req.storage_mode {
        StorageMode::Public => {
            let pb = req.public_bundle.ok_or_else(|| {
                ApiError::bad_request("invalid_request", "public_bundle required for public mode")
            })?;
            if !public_bundle_matches(&pb, &id)? {
                return Err(ApiError::bad_request(
                    "invalid_hash",
                    "public_bundle does not hash to the evidence root in the URL",
                ));
            }
            (pb.to_string().into_bytes(), json!([]))
        }
        StorageMode::SelfOnly => {
            return Err(ApiError::bad_request(
                "invalid_request",
                "self storage_mode does not upload evidence to notary",
            ));
        }
        StorageMode::Sealed | StorageMode::Escrowed => {
            let env = req.envelope.ok_or_else(|| {
                ApiError::bad_request("invalid_request", "envelope required for sealed/escrowed")
            })?;
            if env.evidence_root != id {
                return Err(ApiError::bad_request(
                    "invalid_hash",
                    "envelope.evidence_root does not match URL id",
                ));
            }
            env.validate(req.storage_mode == StorageMode::Escrowed)
                .map_err(|e| ApiError::bad_request("invalid_envelope", e.to_string()))?;
            let to_json =
                |r: serde_json::Result<Value>| r.map_err(|e| ApiError::internal(e.to_string()));
            let ceks = to_json(serde_json::to_value(&env.wrapped_ceks))?;
            (
                to_json(serde_json::to_value(&env))?
                    .to_string()
                    .into_bytes(),
                ceks,
            )
        }
    };

    let _permit = state
        .uploads
        .acquire()
        .await
        .map_err(|_| ApiError::unavailable("the server is stopping"))?;
    // Evidence is written once: what a commitment refers to must not change afterwards. The lock
    // makes simultaneous uploads of the same evidence wait for each other.
    let mut tx = state.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    let keys = key_lineage(&state.pool, &caller).await?;
    if is_evidence_party(&mut *tx, &id, &keys).await? == Some(false) {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Only a party to the commitment can upload its evidence",
        ));
    }
    let stored: Option<(String, i64)> = sqlx::query_as(
        "SELECT storage_mode, size_bytes FROM evidence_blobs WHERE evidence_root = $1",
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((mode, size)) = stored {
        return Ok((
            StatusCode::OK,
            Json(json!({
                "evidence_root": id, "storage_mode": mode, "size_bytes": size, "status": "already_stored"
            })),
        ));
    }
    let uri_str = state.evidence_store.put(&id, &blob_bytes).await?;
    let now = Timestamp::now();
    sqlx::query(
        "INSERT INTO evidence_blobs (evidence_root, storage_mode, ciphertext_uri, wrapped_ceks_json, size_bytes, uploader_key_id, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (evidence_root) DO NOTHING",
    )
    .bind(&id)
    .bind(match req.storage_mode {
        StorageMode::Public => "public",
        StorageMode::Escrowed => "escrowed",
        StorageMode::Sealed | StorageMode::SelfOnly => "sealed",
    })
    .bind(&uri_str)
    .bind(wrapped_ceks)
    .bind(blob_bytes.len() as i64)
    .bind(&caller)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(
            json!({ "evidence_root": id, "storage_mode": req.storage_mode, "size_bytes": blob_bytes.len() }),
        ),
    ))
}

async fn get_evidence(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, ApiError> {
    let row: Option<(String, String, Value)> = sqlx::query_as(
        "SELECT storage_mode, uploader_key_id, wrapped_ceks_json FROM evidence_blobs WHERE evidence_root = $1",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await?;
    let (mode_str, uploader, wrapped_ceks) = row.ok_or_else(|| {
        ApiError::not_found("evidence_not_found", format!("Evidence {id} not found"))
    })?;

    if mode_str != "public" {
        let caller = authenticate(&state, &headers, "GET", &uri, b"", KeyUse::Registered).await?;
        let mut authorized = caller == uploader;
        if !authorized && let Some(arr) = wrapped_ceks.as_array() {
            authorized = arr.iter().any(|w| {
                w.get("recipient_key_id").and_then(|v| v.as_str()) == Some(caller.as_str())
            });
        }
        if !authorized {
            let keys = key_lineage(&state.pool, &caller).await?;
            authorized = is_evidence_party(&state.pool, &id, &keys).await? == Some(true);
        }
        if !authorized {
            return Err(ApiError::forbidden(
                "scope_denied",
                "Evidence access restricted to recipients and commitment parties",
            ));
        }
    }

    let bytes = state.evidence_store.get(&id).await?;
    let val: Value = serde_json::from_slice(&bytes)
        .map_err(|e| ApiError::internal(format!("corrupt evidence blob: {e}")))?;
    Ok(Json(val))
}
