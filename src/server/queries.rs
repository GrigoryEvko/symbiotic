//! Shared query logic — called by both HTTP and gRPC handlers.
//!
//! Every query reads from the pre-computed `CachedState` via `Arc::clone()`
//! (~5ns pointer copy). No query ever blocks on /proc reads, BPF map
//! iterations, mutex contention, or analysis computation.
//!
//! The background task in `server_main` refreshes the cache every ~50ms.

use std::time::Instant;
use serde_json::Value;
use super::state::ServerState;

/// Dispatch a query by endpoint name.
pub fn dispatch(state: &ServerState, endpoint: &str) -> Result<Value, String> {
    match endpoint {
        "" | "index" => index(state),
        "snapshot" => snapshot(state),
        "senses" => senses(state),
        "identity" => identity(state),
        "regions" => regions(),
        "threads" => threads(state),
        "pmu" => pmu(state),
        "ebpf" => ebpf(state),
        "analysis" => analysis(state),
        "config" => config(state),
        "bench" => bench(state),
        other => Err(format!("unknown endpoint: {}", other)),
    }
}

/// Self-benchmark: time every endpoint and report latencies.
/// The organism measures its own reflexes.
pub fn bench(state: &ServerState) -> Result<Value, String> {
    const ENDPOINTS: &[&str] = &[
        "index", "config", "identity", "pmu", "regions",
        "threads", "analysis", "senses", "ebpf", "snapshot",
    ];

    let mut results = Vec::new();
    let mut total_us = 0u64;

    for &ep in ENDPOINTS {
        let t0 = Instant::now();
        let res = dispatch(state, ep);
        let elapsed = t0.elapsed();
        let us = elapsed.as_micros() as u64;
        total_us += us;

        let bytes = res.as_ref()
            .map(|v| serde_json::to_vec(v).map(|b| b.len()).unwrap_or(0))
            .unwrap_or(0);

        results.push(serde_json::json!({
            "endpoint": ep,
            "latency_us": us,
            "latency_ms": format!("{:.2}", us as f64 / 1000.0),
            "bytes": bytes,
            "ok": res.is_ok(),
        }));
    }

    // Sort by latency descending (hottest first)
    results.sort_by(|a, b| {
        let a_us = a["latency_us"].as_u64().unwrap_or(0);
        let b_us = b["latency_us"].as_u64().unwrap_or(0);
        b_us.cmp(&a_us)
    });

    // Cache age tells us how fresh the data is
    let cache = state.cached();
    let cache_age_us = cache.refreshed_at.elapsed().as_micros() as u64;

    Ok(serde_json::json!({
        "total_us": total_us,
        "total_ms": format!("{:.2}", total_us as f64 / 1000.0),
        "cache_age_us": cache_age_us,
        "endpoints": results,
        "note": "All endpoints read from pre-computed cache. Background refresh every 50ms.",
    }))
}

pub fn index(state: &ServerState) -> Result<Value, String> {
    Ok(serde_json::json!({
        "name": state.name,
        "status": "profiling",
        "uptime_secs": state.uptime_secs(),
        "pid": std::process::id(),
        "endpoints": [
            "/", "/snapshot", "/senses", "/identity", "/regions",
            "/threads", "/pmu", "/ebpf", "/ebpf?resolve=true",
            "/analysis", "/config", "/bench",
        ],
    }))
}

/// Full snapshot — reads from cache (~5ns Arc clone + serialization).
pub fn snapshot(state: &ServerState) -> Result<Value, String> {
    let cache = state.cached();
    serde_json::to_value(cache.snapshot.as_ref()).map_err(|e| e.to_string())
}

/// Sensory snapshot — reads from cache.
pub fn senses(state: &ServerState) -> Result<Value, String> {
    let cache = state.cached();
    serde_json::to_value(cache.senses.as_ref()).map_err(|e| e.to_string())
}

/// Identity — always fast (OnceLock-cached), reads from senses cache.
pub fn identity(state: &ServerState) -> Result<Value, String> {
    let cache = state.cached();
    serde_json::to_value(cache.senses.identity.as_ref()).map_err(|e| e.to_string())
}

pub fn regions() -> Result<Value, String> {
    #[cfg(feature = "profiling")]
    {
        let tree = crate::RegionRegistry::global().merged_tree();
        serde_json::to_value(&tree).map_err(|e| e.to_string())
    }
    #[cfg(not(feature = "profiling"))]
    {
        Ok(serde_json::json!({ "error": "profiling feature not enabled" }))
    }
}

/// Thread metrics — extracted from cached snapshot.
pub fn threads(state: &ServerState) -> Result<Value, String> {
    let cache = state.cached();
    match cache.snapshot.thread_metrics {
        Some(ref tm) => serde_json::to_value(tm).map_err(|e| e.to_string()),
        None => Ok(serde_json::json!({ "error": "no thread data available" })),
    }
}

/// PMU counters — reads from cache.
pub fn pmu(state: &ServerState) -> Result<Value, String> {
    #[cfg(feature = "pmu")]
    {
        let cache = state.cached();
        match cache.pmu.as_ref() {
            Some(ref ps) => serde_json::to_value(ps).map_err(|e| e.to_string()),
            None => Ok(serde_json::json!({ "error": "PMU counters not initialized" })),
        }
    }
    #[cfg(not(feature = "pmu"))]
    {
        let _ = state;
        Ok(serde_json::json!({ "error": "pmu feature not enabled" }))
    }
}

pub fn ebpf(state: &ServerState) -> Result<Value, String> {
    ebpf_inner(state, false)
}

#[allow(dead_code)]
pub fn ebpf_resolved(state: &ServerState) -> Result<Value, String> {
    ebpf_inner(state, true)
}

/// eBPF snapshot — reads from cache. Arc clone is ~5ns.
fn ebpf_inner(state: &ServerState, resolve: bool) -> Result<Value, String> {
    #[cfg(feature = "ebpf")]
    {
        let cache = state.cached();
        let snap = if resolve {
            &cache.ebpf_resolved
        } else {
            &cache.ebpf_raw
        };
        serde_json::to_value(snap.as_ref()).map_err(|e| e.to_string())
    }
    #[cfg(not(feature = "ebpf"))]
    {
        let _ = (state, resolve);
        Ok(serde_json::json!({ "error": "ebpf feature not enabled" }))
    }
}

/// Analysis — reads from cache. No re-computation per request.
pub fn analysis(state: &ServerState) -> Result<Value, String> {
    let cache = state.cached();
    serde_json::to_value(cache.analysis.as_ref()).map_err(|e| e.to_string())
}

pub fn config(state: &ServerState) -> Result<Value, String> {
    let mut features = vec![];
    if cfg!(feature = "pmu") { features.push("pmu"); }
    if cfg!(feature = "profiling") { features.push("profiling"); }
    if cfg!(feature = "ebpf") { features.push("ebpf"); }
    if cfg!(feature = "line-profiler") { features.push("line-profiler"); }
    if cfg!(feature = "tui") { features.push("tui"); }
    if cfg!(feature = "server") { features.push("server"); }
    if cfg!(feature = "server-uds") { features.push("server-uds"); }
    if cfg!(feature = "server-grpc") { features.push("server-grpc"); }

    Ok(serde_json::json!({
        "sample_interval_ms": state.config.sample_interval_ms,
        "enable_perf": state.config.enable_perf,
        "enable_jemalloc": state.config.enable_jemalloc,
        "enable_threads": state.config.enable_threads,
        "features": features,
    }))
}
