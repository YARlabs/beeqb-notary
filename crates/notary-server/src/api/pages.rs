//! The landing page, the console and the texts for agents.

use axum::Router;
use axum::http::header;
use axum::response::{Html, IntoResponse, Redirect};
use axum::routing::get;

use super::AppState;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(serve_landing))
        .route("/app", get(serve_console))
        .route(
            "/app/console.mjs",
            get(|| script(include_str!("../../ui/console.mjs"))),
        )
        .route(
            "/app/crypto.mjs",
            get(|| script(include_str!("../../ui/crypto.mjs"))),
        )
        .route(
            "/app/page.mjs",
            get(|| script(include_str!("../../ui/page.mjs"))),
        )
        .route(
            "/app/verify.mjs",
            get(|| script(include_str!("../../ui/verify.mjs"))),
        )
        .route("/ui", get(|| async { Redirect::permanent("/app") }))
        .route("/llm.txt", get(serve_llm_txt))
        .route("/llms.txt", get(serve_llm_txt))
        .route("/skills/notary/SKILL.md", get(serve_skill_md))
        .route("/openapi.json", get(serve_openapi))
}

async fn serve_landing() -> Html<&'static str> {
    Html(include_str!("../../ui/landing.html"))
}

/// The console holds signing keys: it runs its own scripts only, talks to this server only and
/// opens in no frame.
const CONSOLE_POLICY: &str = "default-src 'none'; script-src 'self'; connect-src 'self'; \
    style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; \
    frame-ancestors 'none'";

async fn serve_console() -> impl IntoResponse {
    (
        [
            (header::CONTENT_SECURITY_POLICY, CONSOLE_POLICY),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        Html(include_str!("../../ui/index.html")),
    )
}

/// `no-cache`: after an update the page and its scripts must be of the same version.
async fn script(text: &'static str) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        text,
    )
}

async fn serve_llm_txt() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        include_str!("../../ui/llm.txt"),
    )
}

async fn serve_skill_md() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
        include_str!("../../../../skills/notary/SKILL.md"),
    )
}

async fn serve_openapi() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/json")],
        include_str!("../../ui/openapi.json"),
    )
}
