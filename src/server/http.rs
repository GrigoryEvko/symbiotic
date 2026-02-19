//! HTTP/JSON endpoint handlers — the organism answers questions about itself.

use axum::{
    Router,
    Json,
    extract::State,
    routing::get,
};
use serde::Serialize;
use super::state::ServerState;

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
        .with_state(state)
}

// ── GET / ─────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct IndexResponse {
    name: String,
    status: &'static str,
    uptime_secs: f64,
    pid: u32,
    endpoints: Vec<&'static str>,
}

async fn index(State(s): State<ServerState>) -> Json<IndexResponse> {
    Json(IndexResponse {
        name: s.name.clone(),
        status: "profiling",
        uptime_secs: s.uptime_secs(),
        pid: std::process::id(),
        endpoints: vec![
            "/", "/snapshot", "/senses", "/identity", "/regions",
            "/threads", "/pmu", "/ebpf", "/analysis", "/config",
        ],
    })
}

// ── GET /snapshot (full organism state) ───────────────────────────────

async fn snapshot(State(s): State<ServerState>) -> Json<serde_json::Value> {
    // OS metrics from background sampling (lock-free read of latest sample)
    let mut snap = s.collector.lock().snapshot();

    // Process-wide PMU — lock-free via interior Mutex on 4 counters
    #[cfg(feature = "pmu")]
    if let Some(ref counters) = *s.process_counters {
        let wall_secs = s.uptime_secs();
        let end_stat = crate::pmu::process_wide::ProcSelfStat::read();
        let (cpu_secs, user_pct, sys_pct) = end_stat
            .map(|e| {
                let tps = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
                ((e.utime + e.stime) as f64 / tps, 0.0, 0.0)
            })
            .unwrap_or((0.0, 0.0, 0.0));
        snap.process_snapshot = Some(counters.read_snapshot(wall_secs, cpu_secs, user_pct, sys_pct));
    }

    // eBPF — lock-free via interior Mutex on symbolizer cache
    #[cfg(feature = "ebpf")]
    if let Some(ref ebpf) = *s.ebpf_profiler {
        snap.ebpf_snapshot = Some(ebpf.snapshot());
    }

    // Sensory system
    snap.sensory_snapshot = Some(crate::senses::SensorySnapshot::capture());

    Json(serde_json::to_value(&snap).unwrap_or_default())
}

// ── GET /senses (96 BPF counters, ~20ns read) ────────────────────────

async fn senses() -> Json<serde_json::Value> {
    let snapshot = crate::senses::SensorySnapshot::capture();
    Json(serde_json::to_value(&snapshot).unwrap_or_default())
}

// ── GET /identity (process identity) ──────────────────────────────────

async fn identity() -> Json<serde_json::Value> {
    let id = crate::senses::identity::IdentitySense::capture_fast();
    Json(serde_json::to_value(id.as_ref()).unwrap_or_default())
}

// ── GET /regions (merged region tree) ─────────────────────────────────

async fn regions() -> Json<serde_json::Value> {
    #[cfg(feature = "profiling")]
    {
        let tree = crate::RegionRegistry::global().merged_tree();
        Json(serde_json::to_value(&tree).unwrap_or_default())
    }
    #[cfg(not(feature = "profiling"))]
    {
        Json(serde_json::json!({ "error": "profiling feature not enabled" }))
    }
}

// ── GET /threads (thread pool status from latest sample) ──────────────

async fn threads(State(s): State<ServerState>) -> Json<serde_json::Value> {
    let snap = s.collector.lock().snapshot();
    match snap.thread_metrics {
        Some(ref tm) => Json(serde_json::to_value(tm).unwrap_or_default()),
        None => Json(serde_json::json!({ "error": "no thread data available" })),
    }
}

// ── GET /pmu (process-wide hardware counters) ─────────────────────────

async fn pmu(State(s): State<ServerState>) -> Json<serde_json::Value> {
    #[cfg(feature = "pmu")]
    {
        match *s.process_counters {
            Some(ref counters) => {
                let wall_secs = s.uptime_secs();
                let end_stat = crate::pmu::process_wide::ProcSelfStat::read();
                let (cpu_secs, user_pct, sys_pct) = end_stat
                    .map(|e| {
                let tps = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
                ((e.utime + e.stime) as f64 / tps, 0.0, 0.0)
            })
                    .unwrap_or((0.0, 0.0, 0.0));
                let ps = counters.read_snapshot(wall_secs, cpu_secs, user_pct, sys_pct);
                Json(serde_json::to_value(&ps).unwrap_or_default())
            }
            None => Json(serde_json::json!({ "error": "PMU counters not initialized" })),
        }
    }
    #[cfg(not(feature = "pmu"))]
    {
        let _ = s;
        Json(serde_json::json!({ "error": "pmu feature not enabled" }))
    }
}

// ── GET /ebpf (off-CPU, syscall latency, lock contention) ─────────────

async fn ebpf(State(s): State<ServerState>) -> Json<serde_json::Value> {
    #[cfg(feature = "ebpf")]
    {
        match *s.ebpf_profiler {
            Some(ref ebpf) => {
                let snap = ebpf.snapshot();
                Json(serde_json::to_value(&snap).unwrap_or_default())
            }
            None => Json(serde_json::json!({ "error": "eBPF profiler not initialized" })),
        }
    }
    #[cfg(not(feature = "ebpf"))]
    {
        let _ = s;
        Json(serde_json::json!({ "error": "ebpf feature not enabled" }))
    }
}

// ── GET /analysis (bottlenecks + insights) ────────────────────────────

async fn analysis(State(s): State<ServerState>) -> Json<serde_json::Value> {
    let snap = s.collector.lock().snapshot();

    let bottleneck_analyzer = crate::analysis::bottleneck::BottleneckAnalyzer::new();
    let bottlenecks = bottleneck_analyzer.analyze_from_metrics(
        snap.pipeline_metrics.as_ref(),
        snap.cache_metrics.as_ref(),
    );

    let engine = crate::analysis::insights::InsightEngine::new();
    let insights = engine.analyze_global(&snap);

    Json(serde_json::json!({
        "bottlenecks": bottlenecks,
        "insights": insights,
    }))
}

// ── GET /config (profiler configuration) ──────────────────────────────

#[derive(Serialize)]
struct ConfigResponse {
    sample_interval_ms: u64,
    enable_perf: bool,
    enable_jemalloc: bool,
    enable_threads: bool,
    features: Vec<&'static str>,
}

async fn config(State(s): State<ServerState>) -> Json<ConfigResponse> {
    let mut features = vec![];
    if cfg!(feature = "pmu") { features.push("pmu"); }
    if cfg!(feature = "profiling") { features.push("profiling"); }
    if cfg!(feature = "ebpf") { features.push("ebpf"); }
    if cfg!(feature = "line-profiler") { features.push("line-profiler"); }
    if cfg!(feature = "tui") { features.push("tui"); }
    if cfg!(feature = "server") { features.push("server"); }
    if cfg!(feature = "server-uds") { features.push("server-uds"); }
    if cfg!(feature = "server-grpc") { features.push("server-grpc"); }

    Json(ConfigResponse {
        sample_interval_ms: s.config.sample_interval_ms,
        enable_perf: s.config.enable_perf,
        enable_jemalloc: s.config.enable_jemalloc,
        enable_threads: s.config.enable_threads,
        features,
    })
}
