//! ELF section embedding — read/write `.symbiot_ml` section in binaries.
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
use std::path::Path;

use super::multi_level::MultiLevelBundle;

// ─── Write (B1) ───────────────────────────────────────────────────────────────

/// Embed a compressed multi-level bundle into the binary's ELF.
///
/// Creates a new ELF section `.symbiot_ml` containing zstd-compressed
/// `MultiLevelBundle` JSON data.
pub fn embed_bundle_into_binary(
    binary_path: &Path,
    bundle: &MultiLevelBundle,
) -> io::Result<()> {
    let json = serde_json::to_vec(bundle).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("serialize: {}", e))
    })?;

    let compressed = zstd::encode_all(json.as_slice(), 5).map_err(|e| {
        io::Error::new(io::ErrorKind::Other, format!("zstd compress: {}", e))
    })?;

    // Write compressed data to a unique temporary file (avoid races with parallel builds)
    let tmp_path = std::env::temp_dir().join(format!(
        "symbiot_ml_bundle_{}.zst",
        std::process::id()
    ));
    std::fs::write(&tmp_path, &compressed)?;

    // Use objcopy to add the section
    let status = std::process::Command::new("objcopy")
        .arg("--add-section")
        .arg(format!(".symbiot_ml={}", tmp_path.display()))
        .arg("--set-section-flags")
        .arg(".symbiot_ml=noload,readonly")
        .arg(binary_path)
        .status()?;

    // Clean up temp file
    let _ = std::fs::remove_file(&tmp_path);

    if !status.success() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            "objcopy failed — is binutils installed?",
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
    let sidecar_path = binary_path.with_extension("symbiot");

    let json = serde_json::to_vec(bundle).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("serialize: {}", e))
    })?;

    let compressed = zstd::encode_all(json.as_slice(), 5).map_err(|e| {
        io::Error::new(io::ErrorKind::Other, format!("zstd compress: {}", e))
    })?;

    std::fs::write(&sidecar_path, &compressed)?;

    eprintln!(
        "[symbiot] Wrote sidecar {} ({:.1}KB)",
        sidecar_path.display(),
        compressed.len() as f64 / 1024.0,
    );

    Ok(())
}

// ─── Read (B2) ─────────────────────────────────────────────────────────────────

/// Read the `.symbiot_ml` section from `/proc/self/exe`.
///
/// Returns `None` if section doesn't exist (no build-time embedding).
/// Logs diagnostics when decompression or deserialization fails.
pub fn read_embedded_bundle() -> Option<MultiLevelBundle> {
    let data = std::fs::read("/proc/self/exe").ok()?;

    // Use the object crate to find our custom section
    use object::read::elf::ElfFile64;
    use object::{Object, ObjectSection};

    let elf = ElfFile64::<object::LittleEndian>::parse(&*data).ok()?;
    let section = elf.section_by_name(".symbiot_ml")?;
    let section_data = match section.data() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[symbiot] .symbiot_ml section read failed: {}", e);
            return None;
        }
    };

    if section_data.is_empty() {
        eprintln!("[symbiot] .symbiot_ml section is empty");
        return None;
    }

    // Decompress
    let json = match zstd::decode_all(section_data) {
        Ok(j) => j,
        Err(e) => {
            eprintln!(
                "[symbiot] .symbiot_ml zstd decompression failed ({} bytes): {}",
                section_data.len(), e
            );
            return None;
        }
    };

    // Deserialize
    match serde_json::from_slice(&json) {
        Ok(bundle) => Some(bundle),
        Err(e) => {
            eprintln!(
                "[symbiot] .symbiot_ml JSON deserialization failed ({} bytes): {}",
                json.len(), e
            );
            None
        }
    }
}

/// Read a sidecar `.symbiot` file.
///
/// Returns `None` if the file doesn't exist.
/// Logs diagnostics when decompression or deserialization fails.
pub fn read_sidecar(binary_path: &Path) -> Option<MultiLevelBundle> {
    let sidecar_path = binary_path.with_extension("symbiot");
    if !sidecar_path.exists() {
        return None;
    }

    let data = match std::fs::read(&sidecar_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[symbiot] Failed to read sidecar {}: {}", sidecar_path.display(), e);
            return None;
        }
    };

    let json = match zstd::decode_all(data.as_slice()) {
        Ok(j) => j,
        Err(e) => {
            eprintln!(
                "[symbiot] Sidecar zstd decompression failed ({} bytes): {}",
                data.len(), e
            );
            return None;
        }
    };

    match serde_json::from_slice(&json) {
        Ok(bundle) => Some(bundle),
        Err(e) => {
            eprintln!(
                "[symbiot] Sidecar JSON deserialization failed ({} bytes): {}",
                json.len(), e
            );
            None
        }
    }
}

/// Try all sources in priority order.
///
/// 1. Embedded ELF section in `/proc/self/exe`
/// 2. Sidecar `<binary>.symbiot` file
/// 3. Build artifacts in `target/` directory (returns None — caller handles)
pub fn load_bundle() -> Option<MultiLevelBundle> {
    // 1. Try embedded section
    if let Some(bundle) = read_embedded_bundle() {
        eprintln!(
            "[symbiot] Loaded embedded multi-level bundle ({} functions)",
            bundle.functions.len()
        );
        return Some(bundle);
    }

    // 2. Try sidecar file
    if let Ok(exe) = std::fs::read_link("/proc/self/exe") {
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
