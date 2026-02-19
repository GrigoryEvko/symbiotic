//! Global registry of captured function source text.
//!
//! Populated at first call to each `#[profile]`-annotated function.
//! Source text is captured at compile time by the proc macro and registered
//! at runtime via `std::sync::Once` (zero cost after first call).

use parking_lot::Mutex;
use once_cell::sync::Lazy;

/// A captured source entry from a `#[profile]`-annotated function.
#[derive(Clone, Debug)]
pub struct SourceEntry {
    pub function_name: String,
    pub file: String,
    pub start_line: u32,
    pub source_text: String,
}

static SOURCE_REGISTRY: Lazy<Mutex<Vec<SourceEntry>>> = Lazy::new(Default::default);

/// Register a function's source text (called by `#[profile]` macro).
pub fn register_source(name: &str, file: &str, line: u32, source: &str) {
    SOURCE_REGISTRY.lock().push(SourceEntry {
        function_name: name.to_string(),
        file: file.to_string(),
        start_line: line,
        source_text: source.to_string(),
    });
}

/// Get all registered source entries.
pub fn all_sources() -> Vec<SourceEntry> {
    SOURCE_REGISTRY.lock().clone()
}

/// Read source from filesystem for non-macro-captured functions.
pub fn read_source_range(path: &str, start_line: u32, end_line: u32) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let lines: Vec<&str> = content.lines().collect();
    let start = (start_line as usize).saturating_sub(1);
    let end = (end_line as usize).min(lines.len());
    if start >= end {
        return None;
    }
    Some(lines[start..end].join("\n"))
}

/// Clear the registry (useful for tests).
pub fn clear() {
    SOURCE_REGISTRY.lock().clear();
}
