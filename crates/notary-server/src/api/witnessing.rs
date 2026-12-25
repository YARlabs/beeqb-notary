//! Being the witness of other notaries, which ask for it themselves.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use notary_core::Timestamp;
use notary_core::jcs::canonicalize_struct;
use notary_core::keys::verify_checkpoint_signature;
use notary_core::types::{Checkpoint, WellKnownNotary, WitnessCosignature};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::WitnessPolicy;
use crate::error::ApiError;
use crate::witnessing::{fetch_notary, last_seen, notary_address, observe};

use super::{AppState, check_admin_token};

/// Anybody may ask when the policy is open, so there is an end to the list.
const MAX_LOGS: i64 = 10_000;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/witness/logs", get(list_logs).post(enroll_log))
        .route("/v1/witness/logs/{id}", get(get_log).post(set_log_status))
        .route("/v1/witness/cosign", post(cosign))
}

type LogRow = (
    String,
    String,
    String,
    Timestamp,
    Option<i64>,
    Option<Timestamp>,
);

const SELECT_LOGS: &str =
    "SELECT l.notary_id, l.url, l.status, l.created_at, s.tree_size, s.seen_at
     FROM witness_logs l LEFT JOIN seen_checkpoints s USING (notary_id)";

fn log_json((notary_id, url, status, created_at, tree_size, seen_at): LogRow) -> Value {
    json!({
        "notary_id": notary_id,
        "url": url,
        "status": status,
        "created_at": created_at,
        "tree_size": tree_size.unwrap_or(0),
        "seen_at": seen_at,
    })
}

async fn list_logs(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    // Those that wait for the administrator first, then the latest ones.
    let rows: Vec<LogRow> = sqlx::query_as(&format!(
        "{SELECT_LOGS} ORDER BY l.status = 'pending' DESC, l.created_at DESC LIMIT 1000"
    ))
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({
        "policy": state.config.witness_policy.as_str(),
        "witness_id": state.signer.notary_id(),
        "logs": rows.into_iter().map(log_json).collect::<Vec<_>>(),
    })))
}

async fn find_log(state: &AppState, id: &str) -> Result<Value, ApiError> {
    let row: Option<LogRow> = sqlx::query_as(&format!("{SELECT_LOGS} WHERE l.notary_id = $1"))
        .bind(id)
        .fetch_optional(&state.pool)
        .await?;
    let mut log = log_json(row.ok_or_else(not_enrolled)?);
    // Also what is known of it as a federation peer: the next proof must start there.
    if let Some((size, _)) = last_seen(&state.pool, id).await? {
        log["tree_size"] = json!(size);
    }
    Ok(log)
}

fn not_enrolled() -> ApiError {
    ApiError::not_found(
        "log_not_enrolled",
        "This notary has not asked us to be its witness: POST /v1/witness/logs",
    )
}

fn blocked() -> ApiError {
    ApiError::forbidden(
        "witnessing_refused",
        "The administrator of this witness has refused this notary",
    )
}

/// The policy decides; `None` when nobody is witnessed here.
fn status_by_policy(state: &AppState) -> Result<&'static str, ApiError> {
    match state.config.witness_policy {
        WitnessPolicy::Off => Err(ApiError::forbidden(
            "witnessing_disabled",
            "This notary is no witness of others (NOTARY_WITNESS_POLICY=off)",
        )),
        WitnessPolicy::Approval => Ok("pending"),
        WitnessPolicy::Open => Ok("active"),
    }
}

async fn get_log(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(find_log(&state, &id).await?))
}

#[derive(Deserialize)]
struct EnrollReq {
    url: String,
}

/// Ask this notary to be a witness. No account and no signature: we read the name and the keys
/// at the given address ourselves, and cosign only what is signed with those keys.
async fn enroll_log(
    State(state): State<AppState>,
    Json(req): Json<EnrollReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let wanted = status_by_policy(&state)?;
    let allow_private = state.config.webhook_allow_private;
    let (url, name) = notary_address(&req.url, allow_private)?;
    if name.eq_ignore_ascii_case(state.signer.notary_id()) {
        return Err(ApiError::bad_request(
            "invalid_url",
            "A notary cannot be its own witness",
        ));
    }
    let known: Option<(String, String)> =
        sqlx::query_as("SELECT notary_id, status FROM witness_logs WHERE url = $1")
            .bind(&url)
            .fetch_optional(&state.pool)
            .await?;
    match known {
        // Asking again costs nothing and is how the other side learns its status.
        Some((_, status)) if status == "blocked" => return Err(blocked()),
        Some((id, status)) if status == "active" || wanted == "pending" => {
            return Ok((StatusCode::OK, Json(find_log(&state, &id).await?)));
        }
        _ => {}
    }

    let known = read_notary(&state, &url, &name).await?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM witness_logs")
        .fetch_one(&state.pool)
        .await?;
    if count >= MAX_LOGS {
        return Err(ApiError::unavailable("This witness takes no more notaries"));
    }
    let status: String = sqlx::query_scalar(
        "INSERT INTO witness_logs AS l (notary_id, url, well_known_json, status, created_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (notary_id) DO UPDATE
         SET url = EXCLUDED.url, well_known_json = EXCLUDED.well_known_json,
             status = CASE WHEN l.status = 'pending' THEN EXCLUDED.status ELSE l.status END
         RETURNING status",
    )
    .bind(&known.notary_id)
    .bind(&url)
    .bind(json!(known))
    .bind(wanted)
    .bind(Timestamp::now())
    .fetch_one(&state.pool)
    .await?;
    if status == "blocked" {
        return Err(blocked());
    }
    tracing::info!(notary = %known.notary_id, status, "asked to be its witness");
    Ok((
        StatusCode::CREATED,
        Json(find_log(&state, &known.notary_id).await?),
    ))
}

/// Read the keys of another notary because a stranger asked for it: few at a time, and not
/// often from the same address.
async fn read_notary(state: &AppState, url: &str, name: &str) -> Result<WellKnownNotary, ApiError> {
    let _permit = state
        .notary_reads
        .try_acquire()
        .map_err(|_| ApiError::rate_limited())?;
    state.notary_read_limiter.check(name)?;
    fetch_notary(url, name, state.config.webhook_allow_private).await
}

#[derive(Deserialize)]
struct StatusReq {
    active: bool,
}

/// The administrator agrees to be the witness of a notary, or stops being one.
async fn set_log_status(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<StatusReq>,
) -> Result<Json<Value>, ApiError> {
    check_admin_token(&state, &headers)?;
    let updated = sqlx::query("UPDATE witness_logs SET status = $2 WHERE notary_id = $1")
        .bind(&id)
        .bind(if req.active { "active" } else { "blocked" })
        .execute(&state.pool)
        .await?
        .rows_affected();
    if updated == 0 {
        return Err(not_enrolled());
    }
    Ok(Json(find_log(&state, &id).await?))
}

#[derive(Deserialize)]
struct CosignReq {
    checkpoint: Checkpoint,
    #[serde(default)]
    consistency_proof: Option<Vec<String>>,
}

/// Cosign the checkpoint of an enrolled notary if it continues the last one we saw.
async fn cosign(
    State(state): State<AppState>,
    Json(req): Json<CosignReq>,
) -> Result<Json<WitnessCosignature>, ApiError> {
    status_by_policy(&state)?;
    let payload = &req.checkpoint.payload;
    let id = &payload.notary_id;
    let row: Option<(String, Value, String)> = sqlx::query_as(
        "SELECT url, well_known_json, status FROM witness_logs WHERE notary_id = $1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    let (url, known, status) = row.ok_or_else(not_enrolled)?;
    match status.as_str() {
        "active" => {}
        "pending" => {
            return Err(ApiError::forbidden(
                "witnessing_pending",
                "The administrator of this witness has not agreed yet",
            ));
        }
        _ => return Err(blocked()),
    }

    let mut known: WellKnownNotary =
        serde_json::from_value(known).map_err(|e| ApiError::internal(e.to_string()))?;
    let has_key = |known: &WellKnownNotary| {
        let mut keys = known.public_keys.iter();
        keys.any(|k| k.notary_key_id == payload.notary_key_id)
    };
    if !has_key(&known) {
        // A rotated key is published at the same address. The history stays under watch: the
        // checkpoint must continue the last one, whatever key signed that.
        known = read_notary(&state, &url, id).await?;
        sqlx::query("UPDATE witness_logs SET well_known_json = $2 WHERE notary_id = $1")
            .bind(id)
            .bind(json!(known))
            .execute(&state.pool)
            .await?;
    }
    let key = known
        .public_keys
        .iter()
        .find(|k| k.notary_key_id == payload.notary_key_id)
        .ok_or_else(|| ApiError::unauthorized("invalid_signature", "Unknown notary_key_id"))?;
    let jcs = canonicalize_struct(payload)?;
    verify_checkpoint_signature(&key.pubkey, &jcs, &req.checkpoint.signature)?;
    state.rate_limiter.check(&format!("witnessed:{id}"))?;

    observe(&state.pool, payload, req.consistency_proof.as_deref()).await?;
    let timestamp = Timestamp::now().trunc_micros();
    Ok(Json(WitnessCosignature {
        witness_id: state.signer.notary_id().to_string(),
        witness_key_id: state.signer.active_key_id(),
        timestamp,
        signature: state
            .signer
            .sign_witness_checkpoint_at(&jcs, timestamp)
            .await?,
        c2sp_signature: None,
    }))
}
