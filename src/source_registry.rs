//! Global registry of captured function source text.
//!
//! Populated at first call to each `#[profile]`-annotated function.
//! Source text is captured at compile time by the proc macro and registered
//! at runtime via `std::sync::Once` (zero cost after first call).
//!
//! Provides two lookup dimensions:
//! - By function name (`get_by_function`) -- for multi-level bundle building
//! - By file path (`get_by_file`) -- for the dashboard source pane

use parking_lot::RwLock;
use once_cell::sync::Lazy;

/// A captured source entry from a `#[profile]`-annotated function.
#[derive(Clone, Debug)]
pub struct SourceEntry {
    pub function_name: String,
    pub file: String,
    pub start_line: u32,
    pub source_text: String,
}

static SOURCE_REGISTRY: Lazy<RwLock<Vec<SourceEntry>>> = Lazy::new(Default::default);

/// Register a function's source text (called by `#[profile]` macro).
///
/// Deduplicates by (function_name, file, start_line) -- generic functions
/// may register the same source from multiple monomorphizations.
pub fn register_source(name: &str, file: &str, line: u32, source: &str) {
    // Fast path: check if already registered (read lock, no contention)
    {
        let registry = SOURCE_REGISTRY.read();
        if registry.iter().any(|e| {
            e.function_name == name && e.file == file && e.start_line == line
        }) {
            return;
        }
    }

    // Slow path: acquire write lock and double-check
    let mut registry = SOURCE_REGISTRY.write();
    if registry.iter().any(|e| {
        e.function_name == name && e.file == file && e.start_line == line
    }) {
        return;
    }

    registry.push(SourceEntry {
        function_name: name.to_string(),
        file: file.to_string(),
        start_line: line,
        source_text: source.to_string(),
    });
}

/// Get all registered source entries (read lock, no contention with other readers).
pub fn all_sources() -> Vec<SourceEntry> {
    SOURCE_REGISTRY.read().clone()
}

/// Look up a source entry by function name.
///
/// Returns the first match (there should be at most one after dedup).
pub fn get_by_function(name: &str) -> Option<SourceEntry> {
    SOURCE_REGISTRY.read().iter().find(|e| e.function_name == name).cloned()
}

/// Get all source entries from a given file path.
///
/// Useful for the dashboard source pane to show all captured functions in a file.
pub fn get_by_file(path: &str) -> Vec<SourceEntry> {
    SOURCE_REGISTRY.read().iter().filter(|e| e.file == path).cloned().collect()
}

/// Get all unique file paths that have registered source entries.
pub fn registered_files() -> Vec<String> {
    let registry = SOURCE_REGISTRY.read();
    let mut files: Vec<String> = registry.iter().map(|e| e.file.clone()).collect();
    files.sort_unstable();
    files.dedup();
    files
}

/// Read source from filesystem for non-macro-captured functions.
///
/// Handles UTF-8 BOM prefix and returns lines `[start_line, end_line)` (1-based).
/// Returns `None` if the file cannot be read or the line range is empty/invalid.
pub fn read_source_range(path: &str, start_line: u32, end_line: u32) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    // Strip UTF-8 BOM if present
    let content = content.strip_prefix('\u{feff}').unwrap_or(&content);
    let lines: Vec<&str> = content.lines().collect();
    // Both start_line and end_line are 1-based; range is [start_line, end_line) exclusive.
    // Convert to 0-based: start_line N -> index N-1, end_line M exclusive -> index M-1 exclusive.
    let start = (start_line as usize).saturating_sub(1);
    let end = (end_line as usize).saturating_sub(1).min(lines.len());
    if start >= end {
        return None;
    }
    Some(lines[start..end].join("\n"))
}

/// Number of registered source entries.
pub fn count() -> usize {
    SOURCE_REGISTRY.read().len()
}

/// Clear the registry (useful for tests).
pub fn clear() {
    SOURCE_REGISTRY.write().clear();
}

// ---- Tests -------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Monotonic counter for generating unique test names across parallel tests.
    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Generate a unique prefix for this test invocation.
    fn unique_prefix() -> String {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        format!("__test_{id}_")
    }

    /// Generate a unique temp file path for this test.
    fn unique_tmp(label: &str) -> std::path::PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("symbiot_test_{label}_{id}.rs"))
    }

    #[test]
    fn register_and_retrieve() {
        let p = unique_prefix();
        let name = format!("{p}my_func");
        register_source(&name, "src/main.rs", 10, "fn my_func() { 42 }");
        let entry = get_by_function(&name).expect("should find registered entry");
        assert_eq!(entry.function_name, name);
        assert_eq!(entry.file, "src/main.rs");
        assert_eq!(entry.start_line, 10);
        assert_eq!(entry.source_text, "fn my_func() { 42 }");
    }

    #[test]
    fn deduplication() {
        let p = unique_prefix();
        let name = format!("{p}process");
        register_source(&name, &format!("{p}src/lib.rs"), 5, "fn process<T>() {}");
        register_source(&name, &format!("{p}src/lib.rs"), 5, "fn process<T>() {}");
        register_source(&name, &format!("{p}src/lib.rs"), 5, "fn process<T>() {}");
        let matching: Vec<_> = all_sources()
            .into_iter()
            .filter(|e| e.function_name == name)
            .collect();
        assert_eq!(matching.len(), 1, "duplicate registrations should be deduplicated");
    }

    #[test]
    fn same_name_different_file_not_deduplicated() {
        let p = unique_prefix();
        let name = format!("{p}init");
        register_source(&name, &format!("{p}src/a_unique.rs"), 1, "fn init() {}");
        register_source(&name, &format!("{p}src/b_unique.rs"), 1, "fn init() {}");
        // Same function name but different files should produce 2 entries
        let matching: Vec<_> = all_sources()
            .into_iter()
            .filter(|e| e.function_name == name)
            .collect();
        assert_eq!(matching.len(), 2, "same name in different files are distinct");
    }

    #[test]
    fn get_by_function_found() {
        let p = unique_prefix();
        let alpha = format!("{p}alpha");
        let beta = format!("{p}beta");
        let gamma = format!("{p}gamma");
        register_source(&alpha, "src/a.rs", 1, "fn alpha() {}");
        register_source(&beta, "src/b.rs", 10, "fn beta() {}");
        let entry = get_by_function(&alpha).expect("should find alpha");
        assert_eq!(entry.function_name, alpha);
        assert!(get_by_function(&gamma).is_none());
    }

    #[test]
    fn get_by_file_returns_all() {
        let p = unique_prefix();
        let file = format!("{p}src/lib.rs");
        let other = format!("{p}src/other.rs");
        register_source(&format!("{p}foo"), &file, 1, "fn foo() {}");
        register_source(&format!("{p}bar"), &file, 20, "fn bar() {}");
        register_source(&format!("{p}baz"), &other, 1, "fn baz() {}");
        let entries = get_by_file(&file);
        assert_eq!(entries.len(), 2);
        assert!(get_by_file(&format!("{p}src/nonexistent.rs")).is_empty());
    }

    #[test]
    fn registered_files_includes_our_entries() {
        let p = unique_prefix();
        let file_a = format!("{p}src/a.rs");
        let file_z = format!("{p}src/z.rs");
        register_source(&format!("{p}a"), &file_z, 1, "");
        register_source(&format!("{p}b"), &file_a, 1, "");
        register_source(&format!("{p}c"), &file_z, 10, "");
        let files = registered_files();
        assert!(files.contains(&file_a));
        assert!(files.contains(&file_z));
    }

    #[test]
    fn read_source_range_basic() {
        let tmp = unique_tmp("src");
        std::fs::write(&tmp, "line 1\nline 2\nline 3\nline 4\nline 5\n").unwrap();

        let text = read_source_range(tmp.to_str().unwrap(), 2, 4).unwrap();
        assert_eq!(text, "line 2\nline 3");

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn read_source_range_utf8_bom() {
        let tmp = unique_tmp("bom");
        let content = "\u{feff}fn main() {\n    println!(\"hello\");\n}\n";
        std::fs::write(&tmp, content).unwrap();

        let text = read_source_range(tmp.to_str().unwrap(), 1, 2).unwrap();
        assert_eq!(text, "fn main() {", "BOM should be stripped from first line");

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn read_source_range_no_trailing_newline() {
        let tmp = unique_tmp("notrail");
        std::fs::write(&tmp, "line 1\nline 2\nline 3").unwrap();

        let text = read_source_range(tmp.to_str().unwrap(), 3, 4).unwrap();
        assert_eq!(text, "line 3");

        let text = read_source_range(tmp.to_str().unwrap(), 3, 100).unwrap();
        assert_eq!(text, "line 3");

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn read_source_range_invalid_range() {
        let tmp = unique_tmp("invalid");
        std::fs::write(&tmp, "line 1\nline 2\n").unwrap();

        assert!(read_source_range(tmp.to_str().unwrap(), 5, 3).is_none());
        assert!(read_source_range(tmp.to_str().unwrap(), 100, 200).is_none());
        // start_line = 0 is invalid (lines are 1-based), returns None
        assert!(read_source_range(tmp.to_str().unwrap(), 0, 1).is_none());

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn read_source_range_nonexistent_file() {
        assert!(read_source_range("/nonexistent/file.rs", 1, 10).is_none());
    }

    #[test]
    fn read_source_range_crlf() {
        let tmp = unique_tmp("crlf");
        std::fs::write(&tmp, "line 1\r\nline 2\r\nline 3\r\n").unwrap();

        let text = read_source_range(tmp.to_str().unwrap(), 1, 3).unwrap();
        assert_eq!(text, "line 1\nline 2");

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn clear_does_not_panic() {
        // Only verify clear() doesn't panic. We cannot assert count() == 0
        // because other tests run concurrently and may re-add entries immediately.
        let p = unique_prefix();
        register_source(&format!("{p}cleartest"), "cleartest.rs", 1, "fn f() {}");
        clear();
    }

    #[test]
    fn concurrent_registration() {
        let p = unique_prefix();
        let handles: Vec<_> = (0..10)
            .map(|i| {
                let prefix = p.clone();
                std::thread::spawn(move || {
                    register_source(
                        &format!("{prefix}cfunc_{i}"),
                        &format!("{prefix}src/mod_{i}.rs"),
                        i as u32,
                        &format!("fn func_{i}() {{}}"),
                    );
                })
            })
            .collect();

        for h in handles {
            h.join().expect("thread panicked");
        }

        // Verify all 10 entries are findable by function name
        for i in 0..10 {
            assert!(
                get_by_function(&format!("{p}cfunc_{i}")).is_some(),
                "should find cfunc_{i}"
            );
        }
    }

    #[test]
    fn concurrent_dedup_registration() {
        let p = unique_prefix();
        let name = format!("{p}shared_fn");
        let file = format!("{p}src/lib.rs");

        let handles: Vec<_> = (0..10)
            .map(|_| {
                let n = name.clone();
                let f = file.clone();
                std::thread::spawn(move || {
                    register_source(&n, &f, 42, "fn shared_fn() {}");
                })
            })
            .collect();

        for h in handles {
            h.join().expect("thread panicked");
        }

        // Verify exactly one entry exists with this unique name
        let entries: Vec<_> = all_sources()
            .into_iter()
            .filter(|e| e.function_name == name)
            .collect();
        assert_eq!(entries.len(), 1, "concurrent duplicate registrations should dedup to 1");
    }
}
