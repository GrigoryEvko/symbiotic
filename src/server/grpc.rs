//! gRPC service — same query engine, binary transport with streaming.
//!
//! Uses a generic JSON-in-protobuf approach: one `Query` RPC mirrors
//! the HTTP endpoints, one `Watch` RPC streams updates at a configurable
//! interval. No need to duplicate every Rust struct as a protobuf message.

use std::pin::Pin;
use std::time::Duration;
use tonic::{Request, Response, Status};
use super::state::ServerState;
use super::queries;

pub mod pb {
    tonic::include_proto!("symbiot");
}

use pb::symbiot_server::{Symbiot, SymbiotServer};
use pb::{QueryRequest, QueryResponse, WatchRequest};

/// Build a tonic gRPC service from shared state.
pub fn service(state: ServerState) -> SymbiotServer<SymbiotService> {
    SymbiotServer::new(SymbiotService { state })
}

pub struct SymbiotService {
    state: ServerState,
}

impl SymbiotService {
    fn execute_query(&self, endpoint: &str) -> Result<Vec<u8>, Status> {
        let value = queries::dispatch(&self.state, endpoint)
            .map_err(|e| Status::not_found(e))?;
        serde_json::to_vec(&value)
            .map_err(|e| Status::internal(e.to_string()))
    }
}

#[tonic::async_trait]
impl Symbiot for SymbiotService {
    async fn query(
        &self,
        request: Request<QueryRequest>,
    ) -> Result<Response<QueryResponse>, Status> {
        let endpoint = &request.get_ref().endpoint;
        let json = self.execute_query(endpoint)?;
        Ok(Response::new(QueryResponse {
            endpoint: endpoint.clone(),
            json,
            timestamp: self.state.uptime_secs(),
        }))
    }

    type WatchStream = Pin<Box<dyn futures_core::Stream<Item = Result<QueryResponse, Status>> + Send>>;

    async fn watch(
        &self,
        request: Request<WatchRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let interval_ms = request.get_ref().interval_ms.max(100) as u64;
        let endpoint = request.get_ref().endpoint.clone();
        let state = self.state.clone();

        let (tx, rx) = tokio::sync::mpsc::channel(8);

        tokio::spawn(async move {
            let svc = SymbiotService { state };
            let mut interval = tokio::time::interval(Duration::from_millis(interval_ms));

            loop {
                interval.tick().await;
                match svc.execute_query(&endpoint) {
                    Ok(json) => {
                        let resp = QueryResponse {
                            endpoint: endpoint.clone(),
                            json,
                            timestamp: svc.state.uptime_secs(),
                        };
                        if tx.send(Ok(resp)).await.is_err() {
                            break; // Client disconnected
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        break;
                    }
                }
            }
        });

        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }
}
