//! HTTP/JSON endpoint handlers — thin wrappers around shared query logic.

use axum::{
    Router,
    Json,
    extract::{State, Query},
    routing::get,
};
use super::state::ServerState;
use super::queries;

/// Build the axum router with all endpoints.
pub fn router(state: ServerState) -> Router {
    Router::new()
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
        .route("/bench", get(bench))
        .with_state(state)
}

/// Query params for endpoints that support options.
#[derive(serde::Deserialize, Default)]
struct EbpfParams {
    #[serde(default)]
    resolve: bool,
}

async fn index(State(s): State<ServerState>) -> Json<serde_json::Value> {
    Json(queries::index(&s).unwrap_or_default())
}

async fn snapshot(State(s): State<ServerState>) -> Json<serde_json::Value> {
    Json(queries::snapshot(&s).unwrap_or_default())
}

async fn senses() -> Json<serde_json::Value> {
    Json(queries::senses().unwrap_or_default())
}

async fn identity() -> Json<serde_json::Value> {
    Json(queries::identity().unwrap_or_default())
}

async fn regions() -> Json<serde_json::Value> {
    Json(queries::regions().unwrap_or_default())
}

async fn threads(State(s): State<ServerState>) -> Json<serde_json::Value> {
    Json(queries::threads(&s).unwrap_or_default())
}

async fn pmu(State(s): State<ServerState>) -> Json<serde_json::Value> {
    Json(queries::pmu(&s).unwrap_or_default())
}

async fn ebpf(
    State(s): State<ServerState>,
    Query(params): Query<EbpfParams>,
) -> Json<serde_json::Value> {
    if params.resolve {
        Json(queries::ebpf_resolved(&s).unwrap_or_default())
    } else {
        Json(queries::ebpf(&s).unwrap_or_default())
    }
}

async fn analysis(State(s): State<ServerState>) -> Json<serde_json::Value> {
    Json(queries::analysis(&s).unwrap_or_default())
}

async fn config(State(s): State<ServerState>) -> Json<serde_json::Value> {
    Json(queries::config(&s).unwrap_or_default())
}

async fn bench(State(s): State<ServerState>) -> Json<serde_json::Value> {
    Json(queries::bench(&s).unwrap_or_default())
}
