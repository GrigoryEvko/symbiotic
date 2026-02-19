//! Export profiling data to machine-readable formats.
//!
//! - **JSON**: Full region tree + bench snapshot via serde_json
//! - **Chrome Trace**: `[{"ph":"X","name":"sort",...}]` format openable
//!   in `chrome://tracing` or [Perfetto](https://ui.perfetto.dev/)

pub mod json;
pub mod chrome_trace;
#[cfg(feature = "profiling")]
pub mod flamegraph;
#[cfg(feature = "html-report")]
pub mod html;
pub mod svg_charts;
