//! Query server — ask the organism how it's doing, any time.
//!
//! Spawns a background thread with its own tokio runtime. Zero overhead
//! when no requests are active (blocks on accept). Available transports:
//!
//! - **HTTP/JSON** (`server` feature) — default, curl-friendly
//! - **Unix domain socket** (`server-uds` feature) — same API, local only
//! - **gRPC** (`server-grpc` feature) — proto-based, streaming capable
//!
//! ## Caching
//!
//! A background task refreshes all cached data every 50ms. Request handlers
//! read from cache via `Arc::clone()` (~5ns). No request ever blocks on
//! /proc reads, BPF map iterations, mutex contention, or analysis computation.
//!
//! # Usage
//!
//! ```rust,ignore
//! // Via environment:
//! // SYMBIOT_PORT=9876 cargo run --features server
//! // SYMBIOT_SOCK=/tmp/symbiot.sock cargo run --features server,server-uds
//! // SYMBIOT_GRPC_PORT=9877 cargo run --features server,server-grpc
//! ```

pub mod state;
mod queries;
mod http;
#[cfg(feature = "server-grpc")]
mod grpc;

pub use state::ServerState;

use crate::ProfilerConfig;
use colored::Colorize;

/// How often the background task refreshes cached data (ms).
/// 50ms gives ~20Hz refresh rate — fast enough for live monitoring,
/// slow enough to avoid wasting CPU on cache rebuilds.
const CACHE_REFRESH_MS: u64 = 50;

/// Try to spawn the query server based on config. Returns a shutdown sender if started.
pub fn try_spawn(
    state: ServerState,
    config: &ProfilerConfig,
) -> Option<tokio::sync::oneshot::Sender<()>> {
    let tcp_port = config.server_port;

    #[cfg(feature = "server-uds")]
    let uds_path = config.server_socket.clone();
    #[cfg(not(feature = "server-uds"))]
    let uds_path: Option<std::path::PathBuf> = None;

    #[cfg(feature = "server-grpc")]
    let grpc_port = config.server_grpc_port;
    #[cfg(not(feature = "server-grpc"))]
    let grpc_port: Option<u16> = None;

    if tcp_port.is_none() && uds_path.is_none() && grpc_port.is_none() {
        return None;
    }

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let name = state.name.clone();

    std::thread::Builder::new()
        .name("symbiot-server".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("symbiot-server: failed to build tokio runtime");

            rt.block_on(server_main(state, name, tcp_port, uds_path, grpc_port, shutdown_rx));
        })
        .expect("symbiot-server: failed to spawn thread");

    Some(shutdown_tx)
}

/// Main server loop — starts all configured transports and waits for shutdown.
async fn server_main(
    state: ServerState,
    name: String,
    tcp_port: Option<u16>,
    uds_path: Option<std::path::PathBuf>,
    #[allow(unused_variables)] grpc_port: Option<u16>,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) {
    let mut handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    // ── HTTP/JSON on TCP ────────────────────────────────────────────
    if let Some(port) = tcp_port {
        let addr = std::net::SocketAddr::from(([0, 0, 0, 0], port));
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                eprintln!("{} Query server: {} ({})",
                    "║".bright_cyan(),
                    format!("http://0.0.0.0:{}", port).bright_green(),
                    name,
                );
                #[cfg(feature = "dashboard")]
                eprintln!("{} Dashboard:    {}",
                    "║".bright_cyan(),
                    format!("http://localhost:{}/ui", port).bright_green(),
                );
                let router = http::router(state.clone());
                handles.push(tokio::spawn(async move {
                    axum::serve(listener, router).await.ok();
                }));
            }
            Err(e) => {
                eprintln!("{} Query server failed to bind :{} — {}",
                    "║".bright_cyan(), port, e);
            }
        }
    }

    // ── HTTP/JSON on Unix domain socket ─────────────────────────────
    #[cfg(feature = "server-uds")]
    if let Some(ref path) = uds_path {
        let _ = std::fs::remove_file(path);
        match tokio::net::UnixListener::bind(path) {
            Ok(listener) => {
                eprintln!("{} Query server (UDS): {}",
                    "║".bright_cyan(),
                    path.display().to_string().bright_green(),
                );
                let router = http::router(state.clone());
                handles.push(tokio::spawn(async move {
                    axum::serve(listener, router).await.ok();
                }));
            }
            Err(e) => {
                eprintln!("{} Query server (UDS) failed: {}",
                    "║".bright_cyan(), e);
            }
        }
    }
    let _ = &uds_path; // suppress unused warning when server-uds is off

    // ── gRPC on separate port ───────────────────────────────────────
    #[cfg(feature = "server-grpc")]
    if let Some(gport) = grpc_port {
        let gaddr: std::net::SocketAddr = ([0, 0, 0, 0], gport).into();
        eprintln!("{} gRPC server: {} ({})",
            "║".bright_cyan(),
            format!("grpc://0.0.0.0:{}", gport).bright_green(),
            name,
        );
        let grpc_svc = grpc::service(state.clone());
        handles.push(tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(grpc_svc)
                .serve(gaddr)
                .await
                .ok();
        }));
    }

    // ── Background cache + eBPF refresh ─────────────────────────────
    // Single task that refreshes ALL cached data at a fixed interval.
    // Also refreshes eBPF symbolized stacks (replaces the old separate task).
    {
        let cache_lock = std::sync::Arc::clone(&state.cache);
        let collector = std::sync::Arc::clone(&state.collector);
        let start_time = state.start_time;
        #[cfg(feature = "pmu")]
        let process_counters = std::sync::Arc::clone(&state.process_counters);
        #[cfg(feature = "ebpf")]
        let ebpf_profiler = std::sync::Arc::clone(&state.ebpf_profiler);

        // eBPF symbolization counter: resolve stacks every ~500ms (10 ticks)
        #[cfg(feature = "ebpf")]
        let ebpf_resolve_every = (500 / CACHE_REFRESH_MS).max(1) as u32;

        handles.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(
                std::time::Duration::from_millis(CACHE_REFRESH_MS),
            );
            #[cfg(feature = "ebpf")]
            let mut tick_count: u32 = 0;

            loop {
                interval.tick().await;

                // eBPF symbolization (expensive, every ~500ms)
                #[cfg(feature = "ebpf")]
                {
                    tick_count = tick_count.wrapping_add(1);
                    if tick_count % ebpf_resolve_every == 0 {
                        if let Some(ref profiler) = *ebpf_profiler {
                            profiler.refresh_resolved();
                        }
                    }
                }

                // Refresh all cached data
                let new_cache = state::CachedState::refresh(
                    &collector,
                    start_time,
                    #[cfg(feature = "pmu")]
                    &process_counters,
                    #[cfg(feature = "ebpf")]
                    &ebpf_profiler,
                );
                *cache_lock.write() = std::sync::Arc::new(new_cache);
            }
        }));
    }

    if handles.is_empty() {
        return;
    }

    // Wait for shutdown signal, then abort all server tasks
    let _ = shutdown_rx.await;
    for h in &handles {
        h.abort();
    }
}
