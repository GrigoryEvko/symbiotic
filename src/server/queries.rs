//! Shared query logic — called by both HTTP and gRPC handlers.
//!
//! Each function returns `serde_json::Value` so the transport layer
//! can serialize to JSON (HTTP) or bytes (gRPC) as needed.

use std::time::Instant;
use serde_json::Value;
use super::state::ServerState;

/// Dispatch a query by endpoint name.
pub fn dispatch(state: &ServerState, endpoint: &str) -> Result<Value, String> {
    match endpoint {
        "" | "index" => index(state),
        "snapshot" => snapshot(state),
        "senses" => senses(),
        "identity" => identity(),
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

    Ok(serde_json::json!({
        "total_us": total_us,
        "total_ms": format!("{:.2}", total_us as f64 / 1000.0),
        "endpoints": results,
        "note": "Without ebpf feature, /senses uses /proc fallback (~10ms). With ebpf: <1us.",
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

pub fn snapshot(state: &ServerState) -> Result<Value, String> {
    let mut snap = state.collector.lock().snapshot();

    #[cfg(feature = "pmu")]
    if let Some(ref counters) = *state.process_counters {
        let wall_secs = state.uptime_secs();
        let end_stat = crate::pmu::process_wide::ProcSelfStat::read();
        let (cpu_secs, user_pct, sys_pct) = end_stat
            .map(|e| {
                let tps = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
                ((e.utime + e.stime) as f64 / tps, 0.0, 0.0)
            })
            .unwrap_or((0.0, 0.0, 0.0));
        snap.process_snapshot = Some(counters.read_snapshot(wall_secs, cpu_secs, user_pct, sys_pct));
    }

    #[cfg(feature = "ebpf")]
    if let Some(ref ebpf) = *state.ebpf_profiler {
        snap.ebpf_snapshot = Some(ebpf.snapshot_raw());
    }

    snap.sensory_snapshot = Some(crate::senses::SensorySnapshot::capture());

    serde_json::to_value(&snap).map_err(|e| e.to_string())
}

pub fn senses() -> Result<Value, String> {
    let snapshot = crate::senses::SensorySnapshot::capture();
    serde_json::to_value(&snapshot).map_err(|e| e.to_string())
}

pub fn identity() -> Result<Value, String> {
    let id = crate::senses::identity::IdentitySense::capture_fast();
    serde_json::to_value(id.as_ref()).map_err(|e| e.to_string())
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

pub fn threads(state: &ServerState) -> Result<Value, String> {
    let snap = state.collector.lock().snapshot();
    match snap.thread_metrics {
        Some(ref tm) => serde_json::to_value(tm).map_err(|e| e.to_string()),
        None => Ok(serde_json::json!({ "error": "no thread data available" })),
    }
}

pub fn pmu(state: &ServerState) -> Result<Value, String> {
    #[cfg(feature = "pmu")]
    {
        match *state.process_counters {
            Some(ref counters) => {
                let wall_secs = state.uptime_secs();
                let end_stat = crate::pmu::process_wide::ProcSelfStat::read();
                let (cpu_secs, user_pct, sys_pct) = end_stat
                    .map(|e| {
                        let tps = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
                        ((e.utime + e.stime) as f64 / tps, 0.0, 0.0)
                    })
                    .unwrap_or((0.0, 0.0, 0.0));
                let ps = counters.read_snapshot(wall_secs, cpu_secs, user_pct, sys_pct);
                serde_json::to_value(&ps).map_err(|e| e.to_string())
            }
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

pub fn ebpf_resolved(state: &ServerState) -> Result<Value, String> {
    ebpf_inner(state, true)
}

fn ebpf_inner(state: &ServerState, resolve: bool) -> Result<Value, String> {
    #[cfg(feature = "ebpf")]
    {
        match *state.ebpf_profiler {
            Some(ref ebpf) => {
                let snap = if resolve {
                    ebpf.snapshot_resolved()
                } else {
                    ebpf.snapshot_raw()
                };
                serde_json::to_value(&snap).map_err(|e| e.to_string())
            }
            None => Ok(serde_json::json!({ "error": "eBPF profiler not initialized" })),
        }
    }
    #[cfg(not(feature = "ebpf"))]
    {
        let _ = (state, resolve);
        Ok(serde_json::json!({ "error": "ebpf feature not enabled" }))
    }
}

pub fn analysis(state: &ServerState) -> Result<Value, String> {
    let snap = state.collector.lock().snapshot();

    let bottleneck_analyzer = crate::analysis::bottleneck::BottleneckAnalyzer::new();
    let bottlenecks = bottleneck_analyzer.analyze_from_metrics(
        snap.pipeline_metrics.as_ref(),
        snap.cache_metrics.as_ref(),
    );

    let engine = crate::analysis::insights::InsightEngine::new();
    let insights = engine.analyze_global(&snap);

    Ok(serde_json::json!({
        "bottlenecks": bottlenecks,
        "insights": insights,
    }))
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
