//! The HTTP interface. Every module has the routes of one subject; what they share is here.

mod commitments;
mod evidence;
mod federation;
mod keys;
mod log;
mod mandates;
mod pages;
mod status;
mod witnesses;
mod witnessing;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{ConnectInfo, MatchedPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use notary_core::Timestamp;
use notary_core::types::CommitmentStatus;
use serde::Deserialize;
use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::{Mutex, Semaphore};

use crate::auth::{KeyUse, verify_signed_http};
use crate::config::ServerConfig;
use crate::error::ApiError;
use crate::evidence_store::EvidenceStore;
use crate::log_store::LogReader;
pub use crate::outbound::check_webhook_url;
use crate::projection::CommitmentEvent;
use crate::rate_limit::RateLimiter;
use crate::sequencer::SequencerHandle;
use crate::signer::NotarySigner;
use crate::telemetry::HttpMetrics;
use crate::workers::Workers;

#[derive(Clone)]
pub struct AppState {
    pub config: ServerConfig,
    pub pool: PgPool,
    pub sequencer: Arc<SequencerHandle>,
    pub log_store: LogReader,
    pub evidence_store: Arc<dyn EvidenceStore>,
    pub signer: Arc<dyn NotarySigner>,
    pub rate_limiter: Arc<RateLimiter>,
    pub ip_rate_limiter: Arc<RateLimiter>,
    pub workers: Arc<Workers>,
    pub uploads: Arc<Semaphore>,
    pub streams: Arc<Semaphore>,
    pub notary_reads: Arc<Semaphore>,
    pub notary_read_limiter: Arc<RateLimiter>,
    pub stopping: Arc<AtomicBool>,
    pub http_metrics: Arc<HttpMetrics>,
    pub metrics_cache: Arc<Mutex<Option<(Instant, String)>>>,
}

impl AppState {
    /// End the open event streams; they would keep a stopping server waiting.
    pub fn close_streams(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        // Wakes every stream up to see the flag.
        let _ = self.sequencer.sse_tx.send(CommitmentEvent {
            commitment_id: String::new(),
            event_type: String::new(),
            status: CommitmentStatus::Pending,
            leaf_index: 0,
            timestamp: Timestamp::now(),
        });
    }

    /// Stop the background jobs and the writer, and release the log.
    pub async fn shutdown(&self) {
        self.close_streams();
        self.workers.stop();
        self.sequencer.stop().await;
    }
}

pub fn build_app(state: AppState) -> Router {
    routes()
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

fn routes() -> Router<AppState> {
    [
        pages::routes(),
        status::routes(),
        keys::routes(),
        mandates::routes(),
        commitments::routes(),
        evidence::routes(),
        log::routes(),
        witnesses::routes(),
        witnessing::routes(),
        federation::routes(),
    ]
    .into_iter()
    .fold(Router::new(), Router::merge)
}

/// Limits requests per client address before any signature is checked or the database is asked,
/// measures them, and sets headers for the pages the server hosts.
async fn guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let started = Instant::now();
    let method = req.method().clone();
    let route = req.extensions().get::<MatchedPath>().cloned();
    let route = route.as_ref().map_or("other", MatchedPath::as_str);
    let mut resp = match check_address(&state, &req) {
        Ok(()) => next.run(req).await,
        Err(e) => e.into_response(),
    };
    let (status, took) = (resp.status().as_u16(), started.elapsed());
    // Anybody can invent a method.
    let known = matches!(method.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "HEAD");
    let name = if known { method.as_str() } else { "other" };
    state.http_metrics.observe(name, route, status, took);
    let took_ms = took.as_secs_f64() * 1000.0;
    tracing::debug!(%method, route, status, took_ms, "answered");
    if took > SLOW_REQUEST {
        tracing::warn!(%method, route, status, took_ms, "slow request");
    }
    let headers = resp.headers_mut();
    for (name, value) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    resp
}

const SLOW_REQUEST: Duration = Duration::from_secs(5);

fn check_address(state: &AppState, req: &Request) -> Result<(), ApiError> {
    let probe = matches!(req.uri().path(), "/healthz" | "/readyz" | "/metrics");
    if !probe && let Some(ip) = client_ip(req, state.config.trust_proxy) {
        state.ip_rate_limiter.check_ip(ip)?;
    }
    Ok(())
}

/// Behind a proxy, only the address the proxy itself added (the last one) can be trusted.
fn client_ip(req: &Request, trust_proxy: bool) -> Option<IpAddr> {
    let forwarded = req
        .headers()
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .filter(|_| trust_proxy)
        .and_then(|v| v.to_str().ok()?.rsplit(',').next()?.trim().parse().ok());
    forwarded.or_else(|| {
        req.extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip())
    })
}

fn parse_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    let invalid = |m: String| ApiError::bad_request("invalid_canonical_json", m);
    // PostgreSQL cannot store the character U+0000, and there is no use for it.
    if body.windows(6).any(|w| w == br"\u0000")
        && has_nul(&serde_json::from_slice(body).map_err(|e| invalid(e.to_string()))?)
    {
        return Err(invalid("the character U+0000 is not allowed".into()));
    }
    serde_json::from_slice(body).map_err(|e| invalid(e.to_string()))
}

fn has_nul(value: &Value) -> bool {
    match value {
        Value::String(s) => s.contains('\0'),
        Value::Array(items) => items.iter().any(has_nul),
        Value::Object(fields) => fields.iter().any(|(k, v)| k.contains('\0') || has_nul(v)),
        _ => false,
    }
}

/// Admin operations (identity providers, federation peers) fail closed: with no
/// `NOTARY_ADMIN_TOKEN` configured they are disabled, never open to everyone.
fn check_admin_token(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let Some(expected) = state
        .config
        .admin_token
        .as_deref()
        .filter(|t| !t.trim().is_empty())
    else {
        return Err(ApiError::forbidden(
            "admin_disabled",
            "Admin operations are disabled: set NOTARY_ADMIN_TOKEN",
        ));
    };
    let provided = headers
        .get("x-notary-admin-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        return Err(ApiError::unauthorized(
            "invalid_signature",
            "Missing or invalid X-Notary-Admin-Token",
        ));
    }
    Ok(())
}

/// Compares secrets without leaking the position of the first difference through timing.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    method: &str,
    uri: &Uri,
    body: &[u8],
    key_use: KeyUse,
) -> Result<String, ApiError> {
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or(uri.path());
    let auth = verify_signed_http(
        &state.pool,
        headers,
        method,
        path_and_query,
        body,
        state.config.max_clock_skew_sec,
        key_use,
    )
    .await?;
    state.rate_limiter.check(&auth.key_id)?;
    Ok(auth.key_id)
}

#[derive(Deserialize)]
struct SignatureOnlyReq {
    signature: String,
}
