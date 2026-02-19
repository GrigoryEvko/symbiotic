//! Query server — ask the organism how it's doing, any time.
//!
//! Spawns a background thread with its own tokio runtime. Zero overhead
//! when no requests are active (blocks on accept). Available transports:
//!
//! - **HTTP/JSON** (`server` feature) — default, curl-friendly
//! - **Unix domain socket** (`server-uds` feature) — same API, local only
//! - **gRPC** (`server-grpc` feature) — proto-based, streaming capable
//!
//! # Usage
//!
//! ```rust,ignore
//! // Via config:
//! let config = ProfilerConfig { server_port: Some(9876), ..Default::default() };
//!
//! // Via environment:
//! // SYMBIOT_PORT=9876 cargo run --features server
//! // SYMBIOT_SOCK=/tmp/symbiot.sock cargo run --features server,server-uds
//! ```

mod state;
mod http;

pub use state::ServerState;

use crate::ProfilerConfig;
use colored::Colorize;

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

    if tcp_port.is_none() && uds_path.is_none() {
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

            rt.block_on(async move {
                let router = http::router(state);

                // Shared shutdown future
                let shutdown = async {
                    let _ = shutdown_rx.await;
                };

                // Spawn TCP listener
                if let Some(port) = tcp_port {
                    let addr = std::net::SocketAddr::from(([0, 0, 0, 0], port));
                    match tokio::net::TcpListener::bind(addr).await {
                        Ok(listener) => {
                            eprintln!("{} Query server: {} ({})",
                                "║".bright_cyan(),
                                format!("http://0.0.0.0:{}", port).bright_green(),
                                name,
                            );
                            let app = router.clone();
                            axum::serve(listener, app)
                                .with_graceful_shutdown(shutdown)
                                .await
                                .ok();
                        }
                        Err(e) => {
                            eprintln!("{} Query server failed to bind :{} — {}",
                                "║".bright_cyan(),
                                port,
                                e,
                            );
                        }
                    }
                }

                // Spawn UDS listener
                #[cfg(feature = "server-uds")]
                if let Some(ref path) = uds_path {
                    // Remove stale socket
                    let _ = std::fs::remove_file(path);
                    match tokio::net::UnixListener::bind(path) {
                        Ok(listener) => {
                            eprintln!("{} Query server (UDS): {}",
                                "║".bright_cyan(),
                                path.display().to_string().bright_green(),
                            );
                            let app = router;
                            axum::serve(listener, app)
                                .with_graceful_shutdown(async {
                                    // UDS shares the same shutdown with TCP,
                                    // but if TCP was already started it consumed
                                    // the future. So UDS just waits forever and
                                    // gets killed when the thread exits.
                                    std::future::pending::<()>().await;
                                })
                                .await
                                .ok();
                        }
                        Err(e) => {
                            eprintln!("{} Query server (UDS) failed: {}",
                                "║".bright_cyan(),
                                e,
                            );
                        }
                    }
                }
            });
        })
        .expect("symbiot-server: failed to spawn thread");

    Some(shutdown_tx)
}
