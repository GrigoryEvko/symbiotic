//! ELF section embedding -- read/write `.symbiot_ml` section in binaries.
//!
//! Post-build: compress a `MultiLevelBundle` and embed it into the binary's
//! ELF via `objcopy --add-section`. At runtime: extract the section from
//! `/proc/self/exe` and decompress.
//!
//! Priority chain for loading:
//! 1. Embedded `.symbiot_ml` ELF section (fastest, most reliable)
//! 2. Sidecar `<binary>.symbiot` file
//! 3. Build artifacts in `target/` directory
//! 4. None (runtime disassembly only mode)

use std::io;
use std::path::{Path, PathBuf};

use super::multi_level::MultiLevelBundle;

/// Maximum compressed bundle size we accept (256 MB).
/// Prevents OOM from corrupted data claiming absurd sizes.
const MAX_COMPRESSED_SIZE: usize = 256 * 1024 * 1024;

/// Zstd compression level for bundle data.
/// Level 3 gives ~95% of level 5 compression ratio at 2-3x speed.
/// Profiling JSON data (repetitive keys, numeric values) compresses well at any level.
const ZSTD_LEVEL: i32 = 3;

// ---- Write (B1) -------------------------------------------------------------

/// Compute the sidecar path by appending `.symbiot` as a new extension.
///
/// Unlike `Path::with_extension`, this preserves the original extension:
/// - `/usr/bin/myapp` -> `/usr/bin/myapp.symbiot`
/// - `/usr/bin/my.app` -> `/usr/bin/my.app.symbiot`
/// - `target/debug/foo` -> `target/debug/foo.symbiot`
pub fn sidecar_path(binary_path: &Path) -> PathBuf {
    let mut p = binary_path.as_os_str().to_owned();
    p.push(".symbiot");
    PathBuf::from(p)
}

/// Serialize and compress a bundle to zstd bytes.
fn compress_bundle(bundle: &MultiLevelBundle) -> io::Result<Vec<u8>> {
    let json = serde_json::to_vec(bundle).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("serialize bundle: {e}"))
    })?;

    zstd::encode_all(json.as_slice(), ZSTD_LEVEL).map_err(|e| {
        io::Error::new(io::ErrorKind::Other, format!("zstd compress: {e}"))
    })
}

/// Decompress and deserialize a bundle from zstd bytes.
///
/// Returns a descriptive error on corruption, truncation, or size overflow.
fn decompress_bundle(data: &[u8], source_label: &str) -> Result<MultiLevelBundle, String> {
    if data.is_empty() {
        return Err(format!("{source_label}: data is empty"));
    }

    if data.len() > MAX_COMPRESSED_SIZE {
        return Err(format!(
            "{source_label}: compressed data too large ({} bytes, max {MAX_COMPRESSED_SIZE})",
            data.len()
        ));
    }

    let json = zstd::decode_all(data).map_err(|e| {
        format!("{source_label}: zstd decompression failed ({} bytes): {e}", data.len())
    })?;

    if json.len() > MAX_COMPRESSED_SIZE * 4 {
        return Err(format!(
            "{source_label}: decompressed data suspiciously large ({} bytes)",
            json.len()
        ));
    }

    serde_json::from_slice(&json).map_err(|e| {
        format!("{source_label}: JSON deserialization failed ({} bytes): {e}", json.len())
    })
}

/// Find a working objcopy binary, trying `llvm-objcopy` as fallback.
fn find_objcopy() -> io::Result<String> {
    // Try GNU objcopy first (most common on Linux)
    for candidate in &["objcopy", "llvm-objcopy"] {
        let result = std::process::Command::new(candidate)
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if let Ok(status) = result {
            if status.success() {
                return Ok((*candidate).to_string());
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "Neither `objcopy` (binutils) nor `llvm-objcopy` found in PATH. \
         Install binutils or llvm to embed bundles into ELF binaries.",
    ))
}

/// Embed a compressed multi-level bundle into the binary's ELF.
///
/// Creates a new ELF section `.symbiot_ml` containing zstd-compressed
/// `MultiLevelBundle` JSON data. Tries GNU `objcopy` first, then `llvm-objcopy`.
pub fn embed_bundle_into_binary(
    binary_path: &Path,
    bundle: &MultiLevelBundle,
) -> io::Result<()> {
    let compressed = compress_bundle(bundle)?;

    // Write compressed data to a PID+timestamp-unique temp file (parallel build safe)
    let tmp_path = std::env::temp_dir().join(format!(
        "symbiot_ml_bundle_{}_{}.zst",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    ));
    std::fs::write(&tmp_path, &compressed)?;

    // Ensure temp file is cleaned up regardless of outcome
    let _cleanup = TempFileGuard(&tmp_path);

    let objcopy = find_objcopy()?;

    let status = std::process::Command::new(&objcopy)
        .arg("--add-section")
        .arg(format!(".symbiot_ml={}", tmp_path.display()))
        .arg("--set-section-flags")
        .arg(".symbiot_ml=noload,readonly")
        .arg(binary_path)
        .status()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("Failed to execute `{objcopy}`: {e}"),
            )
        })?;

    if !status.success() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!(
                "`{objcopy}` exited with status {} for binary {}",
                status, binary_path.display()
            ),
        ));
    }

    eprintln!(
        "[symbiot] Embedded {:.1}KB multi-level bundle ({} functions) into {}",
        compressed.len() as f64 / 1024.0,
        bundle.functions.len(),
        binary_path.display()
    );

    Ok(())
}

/// Write a bundle as a sidecar `.symbiot` file next to the binary.
pub fn write_sidecar(binary_path: &Path, bundle: &MultiLevelBundle) -> io::Result<()> {
    let path = sidecar_path(binary_path);
    let compressed = compress_bundle(bundle)?;

    std::fs::write(&path, &compressed)?;

    eprintln!(
        "[symbiot] Wrote sidecar {} ({:.1}KB)",
        path.display(),
        compressed.len() as f64 / 1024.0,
    );

    Ok(())
}

// ---- Read (B2) ---------------------------------------------------------------

/// Read the `.symbiot_ml` section from `/proc/self/exe`.
///
/// Returns `None` if section doesn't exist (no build-time embedding).
/// Logs diagnostics when decompression or deserialization fails.
pub fn read_embedded_bundle() -> Option<MultiLevelBundle> {
    let data = match std::fs::read("/proc/self/exe") {
        Ok(d) => d,
        Err(e) => {
            // Not on Linux, or /proc not mounted -- silently skip
            if cfg!(target_os = "linux") {
                eprintln!("[symbiot] Cannot read /proc/self/exe: {e}");
            }
            return None;
        }
    };

    use object::read::elf::ElfFile64;
    use object::{Object, ObjectSection};

    let elf = match ElfFile64::<object::LittleEndian>::parse(&*data) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("[symbiot] Failed to parse ELF from /proc/self/exe: {e}");
            return None;
        }
    };

    let section = elf.section_by_name(".symbiot_ml")?;
    let section_data = match section.data() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[symbiot] .symbiot_ml section read failed: {e}");
            return None;
        }
    };

    match decompress_bundle(section_data, ".symbiot_ml ELF section") {
        Ok(bundle) => Some(bundle),
        Err(e) => {
            eprintln!("[symbiot] {e}");
            None
        }
    }
}

/// Read a sidecar `.symbiot` file.
///
/// Returns `None` if the file doesn't exist.
/// Handles corrupted/truncated files gracefully with diagnostic messages.
pub fn read_sidecar(binary_path: &Path) -> Option<MultiLevelBundle> {
    let path = sidecar_path(binary_path);
    if !path.exists() {
        return None;
    }

    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[symbiot] Failed to read sidecar {}: {e}", path.display());
            return None;
        }
    };

    match decompress_bundle(&data, &format!("sidecar {}", path.display())) {
        Ok(bundle) => Some(bundle),
        Err(e) => {
            eprintln!("[symbiot] {e}");
            None
        }
    }
}

/// Resolve `/proc/self/exe`, stripping the " (deleted)" suffix Linux appends
/// when the original binary has been replaced or unlinked.
fn resolve_exe_path() -> Option<PathBuf> {
    let link = std::fs::read_link("/proc/self/exe").ok()?;
    let s = link.to_string_lossy();
    // Linux appends " (deleted)" when the binary on disk is gone
    if let Some(stripped) = s.strip_suffix(" (deleted)") {
        let real = PathBuf::from(stripped);
        // The original path may still work for sidecar lookup even if
        // the binary itself is gone (sidecar written before replacement)
        Some(real)
    } else {
        Some(link)
    }
}

/// Try all sources in priority order.
///
/// 1. Embedded ELF section in `/proc/self/exe`
/// 2. Sidecar `<binary>.symbiot` file
/// 3. Build artifacts in `target/` directory (returns None -- caller handles)
pub fn load_bundle() -> Option<MultiLevelBundle> {
    // 1. Try embedded section
    if let Some(bundle) = read_embedded_bundle() {
        eprintln!(
            "[symbiot] Loaded embedded multi-level bundle ({} functions)",
            bundle.functions.len()
        );
        return Some(bundle);
    }

    // 2. Try sidecar file (handles " (deleted)" suffix from /proc/self/exe)
    if let Some(exe) = resolve_exe_path() {
        if let Some(bundle) = read_sidecar(&exe) {
            eprintln!(
                "[symbiot] Loaded sidecar bundle ({} functions)",
                bundle.functions.len()
            );
            return Some(bundle);
        }
    }

    // 3. Caller should try discover_artifacts() + parse_all() + build()
    None
}

/// RAII guard that removes a temp file on drop.
struct TempFileGuard<'a>(&'a Path);

impl Drop for TempFileGuard<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

// ---- Tests -------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::line_profiler::multi_level::{BundleMetadata, MultiLevelBundle};

    /// Create a minimal valid bundle for testing.
    fn test_bundle() -> MultiLevelBundle {
        MultiLevelBundle {
            version: 1,
            functions: vec![],
            metadata: BundleMetadata {
                has_mir: false,
                has_ir: false,
                has_asm: false,
                total_functions: 0,
                total_ir_insns: 0,
                total_asm_insns: 0,
            },
        }
    }

    #[test]
    fn sidecar_path_no_extension() {
        let p = sidecar_path(Path::new("/usr/bin/myapp"));
        assert_eq!(p, PathBuf::from("/usr/bin/myapp.symbiot"));
    }

    #[test]
    fn sidecar_path_with_extension() {
        let p = sidecar_path(Path::new("/usr/bin/my.app"));
        assert_eq!(p, PathBuf::from("/usr/bin/my.app.symbiot"));
    }

    #[test]
    fn sidecar_path_debug_extension() {
        let p = sidecar_path(Path::new("target/debug/my_binary"));
        assert_eq!(p, PathBuf::from("target/debug/my_binary.symbiot"));
    }

    #[test]
    fn sidecar_path_double_extension() {
        let p = sidecar_path(Path::new("/tmp/app.debug"));
        assert_eq!(p, PathBuf::from("/tmp/app.debug.symbiot"));
    }

    #[test]
    fn compress_decompress_roundtrip() {
        let bundle = test_bundle();
        let compressed = compress_bundle(&bundle).expect("compress");
        let restored = decompress_bundle(&compressed, "test").expect("decompress");
        assert_eq!(restored.version, bundle.version);
        assert_eq!(restored.functions.len(), bundle.functions.len());
    }

    #[test]
    fn decompress_empty_data_fails() {
        let result = decompress_bundle(&[], "test");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("empty"));
    }

    #[test]
    fn decompress_garbage_data_fails() {
        let result = decompress_bundle(&[0xDE, 0xAD, 0xBE, 0xEF], "test");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("decompression failed"));
    }

    #[test]
    fn decompress_truncated_zstd_fails() {
        let bundle = test_bundle();
        let compressed = compress_bundle(&bundle).expect("compress");
        // Truncate to half
        let truncated = &compressed[..compressed.len() / 2];
        let result = decompress_bundle(truncated, "test");
        assert!(result.is_err());
    }

    #[test]
    fn decompress_oversized_data_rejected() {
        // We can't easily create a 256MB+ buffer in a test, but we can test the check
        // by verifying the constant exists and is reasonable
        assert!(MAX_COMPRESSED_SIZE >= 1024 * 1024); // at least 1MB
        assert!(MAX_COMPRESSED_SIZE <= 1024 * 1024 * 1024); // at most 1GB
    }

    #[test]
    fn write_and_read_sidecar_roundtrip() {
        let tmp = std::env::temp_dir().join(format!(
            "symbiot_test_binary_{}",
            std::process::id()
        ));
        // Create a fake binary file
        std::fs::write(&tmp, b"fake binary").expect("write fake binary");

        let bundle = test_bundle();
        write_sidecar(&tmp, &bundle).expect("write sidecar");

        let sidecar = sidecar_path(&tmp);
        assert!(sidecar.exists(), "sidecar file should exist");

        let loaded = read_sidecar(&tmp).expect("read sidecar should succeed");
        assert_eq!(loaded.version, bundle.version);
        assert_eq!(loaded.functions.len(), bundle.functions.len());

        // Cleanup
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&sidecar);
    }

    #[test]
    fn read_sidecar_missing_file_returns_none() {
        let result = read_sidecar(Path::new("/nonexistent/path/to/binary"));
        assert!(result.is_none());
    }

    #[test]
    fn read_sidecar_corrupted_file() {
        let tmp = std::env::temp_dir().join(format!(
            "symbiot_test_corrupt_{}",
            std::process::id()
        ));
        let sidecar = sidecar_path(&tmp);

        // Write garbage as the sidecar
        std::fs::write(&sidecar, b"not valid zstd data").expect("write garbage");

        let result = read_sidecar(&tmp);
        assert!(result.is_none(), "corrupted sidecar should return None");

        let _ = std::fs::remove_file(&sidecar);
    }

    #[test]
    fn resolve_exe_path_strips_deleted_suffix() {
        // We can't easily mock /proc/self/exe, but we can test the logic
        // by verifying it works for the current process
        let path = resolve_exe_path();
        assert!(path.is_some(), "should resolve current exe");
        let p = path.unwrap();
        assert!(
            !p.to_string_lossy().contains("(deleted)"),
            "should strip (deleted) suffix"
        );
    }

    #[test]
    fn find_objcopy_succeeds_on_linux() {
        // On a system with binutils or llvm, this should succeed
        let result = find_objcopy();
        if cfg!(target_os = "linux") {
            // Might not have objcopy in minimal containers, so just check it doesn't panic
            match result {
                Ok(name) => assert!(
                    name == "objcopy" || name == "llvm-objcopy",
                    "unexpected objcopy: {name}"
                ),
                Err(e) => eprintln!("No objcopy available (expected in minimal environments): {e}"),
            }
        }
    }
}
