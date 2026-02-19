//! HTTP/JSON endpoint handlers — thin wrappers around shared query logic.
//!
//! Hot endpoints (snapshot, senses, ebpf, analysis, threads) serialize
//! directly from `Arc<T>` to bytes — single-pass, no intermediate
//! `serde_json::Value` allocation.

use axum::{
    Router,
    Json,
    extract::{State, Query},
    routing::get,
    response::IntoResponse,
    http::{header, StatusCode},
};
#[cfg(feature = "dashboard")]
use axum::http::Method;
use super::state::ServerState;
use super::queries;

/// Build the axum router with all endpoints.
pub fn router(state: ServerState) -> Router {
    let r = Router::new()
        .route("/", get(index))
        .route("/snapshot", get(snapshot))
        .route("/senses", get(senses))
        .route("/identity", get(identity))
        .route("/regions", get(regions))
        .route("/threads", get(threads))
        .route("/pmu", get(pmu))
        .route("/ebpf", get(ebpf))
        .route("/analysis", get(analysis))
        .route("/config", get(config))
        .route("/bench", get(bench));

    #[cfg(feature = "dashboard")]
    let r = r
        .route("/ui", get(dashboard_page))
        .route("/ui/tab/{tab}", get(dashboard_tab));

    // When the dashboard is enabled, add permissive CORS so the browser-served
    // UI can fetch JSON from the same server without being blocked.
    #[cfg(feature = "dashboard")]
    let r = r.layer(
        tower_http::cors::CorsLayer::new()
            .allow_origin(tower_http::cors::Any)
            .allow_methods([Method::GET])
            .allow_headers(tower_http::cors::Any),
    );

    r.with_state(state)
}

/// Serialize directly to JSON bytes, bypassing serde_json::Value.
/// This eliminates the intermediate allocation of a Value tree.
fn json_bytes<T: serde::Serialize>(val: &T) -> impl IntoResponse {
    match serde_json::to_vec(val) {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            bytes,
        ).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(header::CONTENT_TYPE, "application/json")],
            format!(r#"{{"error":"{}"}}"#, e).into_bytes(),
        ).into_response(),
    }
}

/// Query params for endpoints that support options.
#[derive(serde::Deserialize, Default)]
#[allow(dead_code)]
struct EbpfParams {
    #[serde(default)]
    resolve: bool,
}

async fn index(State(s): State<ServerState>) -> Json<serde_json::Value> {
    Json(queries::index(&s).unwrap_or_default())
}

/// Full snapshot — direct serialization from Arc<BenchSnapshot>.
async fn snapshot(State(s): State<ServerState>) -> impl IntoResponse {
    let cache = s.cached();
    json_bytes(cache.snapshot.as_ref())
}

/// Senses — direct serialization from Arc<SensorySnapshot>.
async fn senses(State(s): State<ServerState>) -> impl IntoResponse {
    let cache = s.cached();
    json_bytes(cache.senses.as_ref())
}

/// Identity — direct serialization from Arc<IdentitySense>.
async fn identity(State(s): State<ServerState>) -> impl IntoResponse {
    let cache = s.cached();
    json_bytes(cache.senses.identity.as_ref())
}

async fn regions() -> Json<serde_json::Value> {
    Json(queries::regions().unwrap_or_default())
}

/// Threads — direct serialization from cached thread_metrics.
async fn threads(State(s): State<ServerState>) -> axum::response::Response {
    let cache = s.cached();
    match cache.snapshot.thread_metrics {
        Some(ref tm) => json_bytes(tm).into_response(),
        None => json_bytes(&serde_json::json!({ "error": "no thread data available" })).into_response(),
    }
}

async fn pmu(State(s): State<ServerState>) -> Json<serde_json::Value> {
    Json(queries::pmu(&s).unwrap_or_default())
}

/// eBPF — direct serialization from Arc<EbpfSnapshot>.
async fn ebpf(
    State(s): State<ServerState>,
    Query(params): Query<EbpfParams>,
) -> impl IntoResponse {
    #[cfg(feature = "ebpf")]
    {
        let cache = s.cached();
        let snap = if params.resolve {
            &cache.ebpf_resolved
        } else {
            &cache.ebpf_raw
        };
        json_bytes(snap.as_ref())
    }
    #[cfg(not(feature = "ebpf"))]
    {
        let _ = (s, params);
        json_bytes(&serde_json::json!({ "error": "ebpf feature not enabled" }))
    }
}

/// Analysis — direct serialization from Arc<AnalysisCache>.
async fn analysis(State(s): State<ServerState>) -> impl IntoResponse {
    let cache = s.cached();
    json_bytes(cache.analysis.as_ref())
}

async fn config(State(s): State<ServerState>) -> Json<serde_json::Value> {
    Json(queries::config(&s).unwrap_or_default())
}

async fn bench(State(s): State<ServerState>) -> Json<serde_json::Value> {
    Json(queries::bench(&s).unwrap_or_default())
}

// ─── Dashboard routes (VS Code-like profiling UI) ─────────────────────────────

/// Full dashboard page — SSR HTML with all panels + embedded data.
#[cfg(feature = "dashboard")]
async fn dashboard_page(State(s): State<ServerState>) -> impl IntoResponse {
    let cache = s.cached();
    let data = crate::dashboard::DashboardData::from_cached(&cache, &s.name);
    let html = crate::dashboard::render_html(&data);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
}

/// Single panel tab HTML fragment — for auto-refresh polling.
#[cfg(feature = "dashboard")]
async fn dashboard_tab(
    State(s): State<ServerState>,
    axum::extract::Path(tab): axum::extract::Path<String>,
) -> impl IntoResponse {
    let cache = s.cached();
    match crate::dashboard::render_tab(&tab, &cache) {
        Some(html) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            html,
        ).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "text/plain")],
            format!("Unknown tab: {}", tab),
        ).into_response(),
    }
}
