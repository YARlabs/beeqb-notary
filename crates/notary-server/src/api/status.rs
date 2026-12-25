//! Health checks and metrics.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use notary_core::types::PROTOCOL_VERSION;
use serde_json::{Value, json};

use crate::error::ApiError;

use super::AppState;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
}

/// Liveness: whether a restart would help. The database being away is a matter of readiness.
async fn healthz(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    if state.sequencer.is_stopped() {
        return Err(ApiError::unavailable("the log writer stopped"));
    }
    Ok(Json(json!({
        "status": "ok",
        "notary_id": state.signer.notary_id(),
        "version": PROTOCOL_VERSION,
    })))
}

async fn readyz(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let not_ready = |m: &str| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "not_ready", m);
    if state.sequencer.is_stopped() || state.stopping.load(Ordering::SeqCst) {
        return Err(not_ready("the log writer is stopped"));
    }
    sqlx::query("SELECT 1")
        .execute(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "readiness check failed");
            not_ready("database unavailable")
        })?;
    Ok(Json(json!({
        "status": "ready",
        "tree_size": state.log_store.len(),
        // A failing job does not stop the server from serving, so it is shown, not fatal.
        "workers": state.workers.status(),
    })))
}

async fn metrics(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    use std::fmt::Write;
    let mut out = String::new();
    let mut metric = |name: &str, kind: &str, help: &str, samples: &[(String, i64)]| {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
        for (labels, value) in samples {
            let _ = writeln!(out, "{name}{labels} {value}");
        }
    };
    let one = |v: i64| vec![(String::new(), v)];
    metric(
        "notary_log_tree_size",
        "gauge",
        "Current number of leaves in the Merkle log",
        &one(state.log_store.len() as i64),
    );
    metric(
        "notary_writer_up",
        "gauge",
        "Whether the log writer runs",
        &one(i64::from(!state.sequencer.is_stopped())),
    );
    metric(
        "notary_writer_queue",
        "gauge",
        "Commands waiting for the log writer",
        &one(state.sequencer.queue_len() as i64),
    );
    let workers = state.workers.status();
    let per_worker = |f: fn(&crate::workers::WorkerStatus) -> i64| -> Vec<(String, i64)> {
        workers
            .iter()
            .map(|(name, s)| (format!("{{worker=\"{name}\"}}"), f(s)))
            .collect()
    };
    metric(
        "notary_worker_failures_total",
        "counter",
        "Failed runs of a background job",
        &per_worker(|s| s.failures as i64),
    );
    metric(
        "notary_worker_failing_in_a_row",
        "gauge",
        "Failed runs of a background job since it last worked",
        &per_worker(|s| s.failing_in_a_row as i64),
    );
    metric(
        "notary_worker_last_ok_timestamp_seconds",
        "gauge",
        "When a background job last worked",
        &per_worker(|s| s.last_ok.map_or(0, |t| t.unix())),
    );
    state.sequencer.write_seconds.write(
        &mut out,
        "notary_write_seconds",
        "Time to put a group of commands into the log and the database",
    );
    state.http_metrics.write(&mut out);
    out.push_str(&database_metrics(&state).await?);
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        out,
    ))
}

/// Counting rows takes time on a large database, so the numbers are up to 30 seconds old.
async fn database_metrics(state: &AppState) -> Result<String, ApiError> {
    let mut cache = state.metrics_cache.lock().await;
    if let Some((at, text)) = cache.as_ref()
        && at.elapsed() < Duration::from_secs(30)
    {
        return Ok(text.clone());
    }
    type Row = (i64, i64, i64, i64, i64, i64, i64, i64, i64);
    let row: Row = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM commitments),
                (SELECT COUNT(*) FROM commitments WHERE status = 'pending'),
                (SELECT COUNT(*) FROM keys),
                (SELECT COUNT(*) FROM mandates),
                (SELECT COUNT(*) FROM federation_peers),
                (SELECT COUNT(*) FROM witnesses WHERE active),
                (SELECT COUNT(*) FROM webhook_deliveries WHERE delivered_at IS NULL AND failed_at IS NULL),
                (SELECT COUNT(*) FROM webhook_deliveries WHERE failed_at IS NOT NULL),
                (SELECT COUNT(*) FROM witness_logs WHERE status = 'active')",
    )
    .fetch_one(&state.pool)
    .await?;
    let mut text = String::new();
    for (name, help, value) in [
        (
            "notary_commitments_total",
            "Total commitments recorded",
            row.0,
        ),
        (
            "notary_pending_commitments",
            "Commitments currently in pending state",
            row.1,
        ),
        ("notary_keys_total", "Total registered party keys", row.2),
        (
            "notary_mandates_total",
            "Total registered agent mandates",
            row.3,
        ),
        (
            "notary_federation_peers_total",
            "Total registered federation peers",
            row.4,
        ),
        (
            "notary_witnesses_total",
            "Total active authorized witnesses",
            row.5,
        ),
        (
            "notary_webhooks_waiting",
            "Webhook deliveries waiting for their next attempt",
            row.6,
        ),
        (
            "notary_webhooks_given_up",
            "Webhook deliveries given up in the last week",
            row.7,
        ),
        (
            "notary_witnessed_logs_total",
            "Other notaries that this one is a witness of",
            row.8,
        ),
    ] {
        text.push_str(&format!(
            "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {value}\n"
        ));
    }
    *cache = Some((Instant::now(), text.clone()));
    Ok(text)
}
