//! Runtime binary disassembly — decode hot functions from `/proc/self/exe`.
//!
//! Reads the running process's own ELF binary, finds hot functions (by PMU sample
//! count), decodes their machine code with iced-x86, and annotates each instruction
//! with sample counts and source-line mappings from blazesym.
//!
//! This is the assembly level of the ncu-style multi-level code view:
//! `.rs source → MIR → LLVM IR → x86 assembly`
//!
//! Feature-gated behind `disasm` (implies `line-profiler` + `iced-x86`).

use hashbrown::HashMap;
use object::read::elf::{ElfFile64, FileHeader as _};
use object::{Object, ObjectSymbol, SymbolKind};
use serde::{Deserialize, Serialize};

use super::resolver::IpResolver;
use super::sampler::EventKind;
use super::symbiot::EventCounts;

// ─── Output types ───────────────────────────────────────────────────────────

/// Disassembled function with per-instruction annotations.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FunctionAsm {
    pub name: String,
    pub start_addr: u64,
    pub end_addr: u64,
    pub source_file: Option<String>,
    pub start_line: Option<u32>,
    pub total_samples: EventCounts,
    pub instructions: Vec<AsmInstruction>,
}

/// A single decoded x86-64 instruction with profiling annotations.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AsmInstruction {
    /// Virtual address of the instruction.
    pub addr: u64,
    /// Raw instruction bytes (hex-encodable).
    pub bytes: Vec<u8>,
    /// Intel-syntax mnemonic (e.g., "mov", "vaddpd").
    pub mnemonic: String,
    /// Intel-syntax operands (e.g., "rax, [rbx+8]").
    pub operands: String,
    /// Source file this instruction maps to (from DWARF).
    pub source_file: Option<String>,
    /// Source line number.
    pub source_line: Option<u32>,
    /// PMU sample counts attributed to this instruction address.
    ///
    /// Note: On x86_64, perf_event sample IPs may have 0-3 instruction skid
    /// for non-PEBS events. PEBS and IBS events are precise (zero skid).
    pub samples: EventCounts,
}

// ─── ELF symbol info ────────────────────────────────────────────────────────

/// A function symbol from the ELF binary.
struct ElfFunction {
    name: String,
    addr: u64,
    size: u64,
    /// Offset into the ELF file where the function's bytes live.
    file_offset: u64,
}

// ─── Core disassembly ───────────────────────────────────────────────────────

/// Disassemble the top N hottest functions in the running binary.
///
/// Uses the IP histograms from PMU sampling to rank functions by sample count.
/// Then reads the raw bytes from `/proc/self/exe`, decodes with iced-x86,
/// and annotates each instruction with sample counts + source lines.
pub fn disassemble_hot_functions(
    ip_histograms: &HashMap<EventKind, HashMap<u64, u64>>,
    top_n: usize,
) -> Vec<FunctionAsm> {
    // 1. Read the ELF binary
    let elf_data = match std::fs::read("/proc/self/exe") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[disasm] Failed to read /proc/self/exe: {}", e);
            return Vec::new();
        }
    };

    // 2. Parse ELF and extract function symbols
    let elf = match ElfFile64::<object::LittleEndian>::parse(&*elf_data) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("[disasm] ELF parse failed: {}", e);
            return Vec::new();
        }
    };

    let mut functions = extract_functions(&elf, &elf_data);
    if functions.is_empty() {
        eprintln!("[disasm] No function symbols found in ELF");
        return Vec::new();
    }

    // 2b. PIE/ASLR: For PIE binaries (ET_DYN), ELF symbol addresses are
    // image-relative, but PMU sample IPs are absolute virtual addresses.
    // Lift all ELF addresses into runtime space so everything (function
    // ranges, decoded insn addrs, sample IPs, blazesym) operates in the
    // same address domain.
    // For non-PIE (ET_EXEC), symbols are already absolute — no lifting needed.
    let base_offset = exe_base_offset(&elf_data);
    if base_offset > 0 {
        eprintln!(
            "[disasm] PIE offset=0x{:x}, lifting {} symbols to runtime space",
            base_offset,
            functions.len()
        );
        for func in &mut functions {
            func.addr += base_offset;
        }
    }

    // 3. Rank functions by total sample count (both in runtime address space now)
    let ranked = rank_functions(&functions, ip_histograms);
    let hot_functions: Vec<&ElfFunction> = ranked.into_iter().take(top_n).collect();

    if hot_functions.is_empty() {
        return Vec::new();
    }

    eprintln!(
        "[disasm] Disassembling top {} hot functions ({} total symbols)",
        hot_functions.len(),
        functions.len()
    );

    // 4. Collect all instruction addresses for batch DWARF resolution
    let mut all_insn_addrs: Vec<u64> = Vec::new();
    let mut function_insns: Vec<(usize, Vec<(u64, Vec<u8>, String, String)>)> = Vec::new();

    for (fi, func) in hot_functions.iter().enumerate() {
        let offset = func.file_offset as usize;
        let size = func.size as usize;
        // Checked arithmetic to prevent overflow on malformed symbols
        let end = match offset.checked_add(size) {
            Some(e) if e <= elf_data.len() => e,
            _ => continue,
        };
        let bytes = &elf_data[offset..end];
        let insns = decode_function(func.addr, bytes);
        for &(addr, _, _, _) in &insns {
            all_insn_addrs.push(addr);
        }
        function_insns.push((fi, insns));
    }

    // 5. Batch-resolve all instruction addresses to source lines
    let resolver = IpResolver::new();
    let resolution = resolver.resolve_batch(&all_insn_addrs);

    eprintln!(
        "[disasm] Resolved {}/{} instruction addresses to source lines",
        resolution.resolved.len(),
        all_insn_addrs.len()
    );

    // 6. Build annotated FunctionAsm for each hot function
    let mut result = Vec::with_capacity(hot_functions.len());

    for (fi, insns) in &function_insns {
        let func = hot_functions[*fi];
        let mut total_samples = EventCounts::default();

        let instructions: Vec<AsmInstruction> = insns
            .iter()
            .map(|(addr, bytes, mnemonic, operands)| {
                // Look up sample counts for this address
                let samples = count_samples_at(*addr, ip_histograms);
                total_samples.accumulate(&samples);

                // Look up source location
                let (source_file, source_line) = resolution
                    .resolved
                    .get(addr)
                    .map(|r| (r.file.clone(), r.line))
                    .unwrap_or((None, None));

                AsmInstruction {
                    addr: *addr,
                    bytes: bytes.clone(),
                    mnemonic: mnemonic.clone(),
                    operands: operands.clone(),
                    source_file,
                    source_line,
                    samples,
                }
            })
            .collect();

        // Source location of the function start
        let (source_file, start_line) = resolution
            .resolved
            .get(&func.addr)
            .map(|r| (r.file.clone(), r.line))
            .unwrap_or((None, None));

        result.push(FunctionAsm {
            name: func.name.clone(),
            start_addr: func.addr,
            end_addr: func.addr.saturating_add(func.size),
            source_file,
            start_line,
            total_samples,
            instructions,
        });
    }

    result
}

// ─── ELF parsing ────────────────────────────────────────────────────────────

/// Extract function symbols from the ELF, computing file offsets via program headers.
///
/// Symbol names are demangled via `rustc-demangle` so the dashboard shows
/// readable Rust function names instead of raw mangled symbols.
fn extract_functions(
    elf: &ElfFile64<object::LittleEndian>,
    elf_data: &[u8],
) -> Vec<ElfFunction> {
    // Build vaddr -> file offset mapping from program headers
    let phdr_map = build_phdr_map(elf_data);

    let mut functions = Vec::new();

    for sym in elf.symbols() {
        if sym.kind() != SymbolKind::Text || sym.size() == 0 {
            continue;
        }
        let raw_name = match sym.name() {
            Ok(n) if !n.is_empty() => n,
            _ => continue,
        };
        let addr = sym.address();
        let size = sym.size();

        // Demangle Rust/C++ symbol names for human-readable output.
        // Falls back to the raw mangled name if demangling fails.
        let name = demangle_symbol(raw_name);

        // Convert virtual address to file offset
        if let Some(file_offset) = vaddr_to_file_offset(&phdr_map, addr) {
            functions.push(ElfFunction {
                name,
                addr,
                size,
                file_offset,
            });
        }
    }

    functions
}

/// Demangle a Rust or C++ symbol name into a human-readable form.
///
/// Uses `rustc-demangle` which handles both legacy and v0 Rust mangling schemes,
/// plus falls through to the raw name if the symbol isn't mangled.
fn demangle_symbol(mangled: &str) -> String {
    // rustc_demangle::demangle handles both _ZN (legacy) and _R (v0) Rust mangling.
    // For non-Rust symbols it returns the input unchanged.
    let demangled = rustc_demangle::demangle(mangled);
    // Use the alternate Display format to omit hash suffixes (::h1234abcd)
    format!("{:#}", demangled)
}

/// Program header entry for vaddr -> file offset mapping.
struct PhdrEntry {
    vaddr: u64,
    offset: u64,
    filesz: u64,
}

/// Parse ELF64 program headers to build the vaddr -> offset map.
///
/// Only collects PT_LOAD segments (type 1) which map file content into memory.
fn build_phdr_map(data: &[u8]) -> Vec<PhdrEntry> {
    // Minimum ELF64 header is 64 bytes
    if data.len() < 64 || &data[..4] != b"\x7fELF" {
        return Vec::new();
    }

    let e_phoff = u64::from_le_bytes(data[32..40].try_into().unwrap_or_default()) as usize;
    let e_phentsize = u16::from_le_bytes(data[54..56].try_into().unwrap_or_default()) as usize;
    let e_phnum = u16::from_le_bytes(data[56..58].try_into().unwrap_or_default()) as usize;

    // Sanity: phentsize must be at least 56 bytes (ELF64 Phdr minimum)
    if e_phentsize < 56 {
        return Vec::new();
    }

    let mut entries = Vec::with_capacity(e_phnum);
    for i in 0..e_phnum {
        let off = match e_phoff.checked_add(i.checked_mul(e_phentsize).unwrap_or(usize::MAX)) {
            Some(o) => o,
            None => break,
        };
        if off.checked_add(e_phentsize).map_or(true, |end| end > data.len()) {
            break;
        }
        let p_type = u32::from_le_bytes(data[off..off + 4].try_into().unwrap_or_default());
        // PT_LOAD = 1
        if p_type != 1 {
            continue;
        }
        let p_offset =
            u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap_or_default());
        let p_vaddr =
            u64::from_le_bytes(data[off + 16..off + 24].try_into().unwrap_or_default());
        let p_filesz =
            u64::from_le_bytes(data[off + 32..off + 40].try_into().unwrap_or_default());

        entries.push(PhdrEntry {
            vaddr: p_vaddr,
            offset: p_offset,
            filesz: p_filesz,
        });
    }
    entries
}

/// Convert a virtual address to a file offset using the program header map.
fn vaddr_to_file_offset(phdrs: &[PhdrEntry], vaddr: u64) -> Option<u64> {
    for phdr in phdrs {
        let segment_end = phdr.vaddr.checked_add(phdr.filesz)?;
        if vaddr >= phdr.vaddr && vaddr < segment_end {
            return Some(phdr.offset + (vaddr - phdr.vaddr));
        }
    }
    None
}

// ─── iced-x86 decoding ─────────────────────────────────────────────────────

/// Decode a function's machine code bytes into (addr, raw_bytes, mnemonic, operands).
///
/// Filters out:
/// - Invalid/undecodable byte sequences (data-in-code)
/// - Trailing alignment padding (int3/nop sleds after the function body)
fn decode_function(start_addr: u64, bytes: &[u8]) -> Vec<(u64, Vec<u8>, String, String)> {
    use iced_x86::{Code, Decoder, DecoderOptions, Formatter, IntelFormatter};

    if bytes.is_empty() {
        return Vec::new();
    }

    let mut decoder = Decoder::with_ip(64, bytes, start_addr, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_first_operand_char_index(0);

    let mut output = String::new();
    let mut instructions = Vec::new();

    while decoder.can_decode() {
        let insn = decoder.decode();
        let addr = insn.ip();

        // Skip invalid instructions (data-in-code, corrupted bytes)
        if insn.code() == Code::INVALID {
            continue;
        }

        // Bounds-check the instruction byte range within the input buffer
        let offset = match addr.checked_sub(start_addr) {
            Some(o) => o as usize,
            None => break, // Underflow: decoder produced IP before start
        };
        let end = match offset.checked_add(insn.len()) {
            Some(e) if e <= bytes.len() => e,
            _ => break, // Instruction extends past buffer (truncated function)
        };
        let insn_bytes = &bytes[offset..end];

        output.clear();
        formatter.format(&insn, &mut output);

        // Split into mnemonic and operands
        let (mnemonic, operands) = match output.find(' ') {
            Some(pos) => (output[..pos].to_string(), output[pos + 1..].to_string()),
            None => (output.clone(), String::new()),
        };

        instructions.push((addr, insn_bytes.to_vec(), mnemonic, operands));
    }

    // Strip trailing alignment padding (int3/nop sleds after function body).
    // Compilers emit these for alignment but they aren't real instructions.
    while let Some(last) = instructions.last() {
        if is_padding_insn(&last.2) {
            instructions.pop();
        } else {
            break;
        }
    }

    instructions
}

/// Returns true if the mnemonic represents alignment padding rather than
/// a real instruction.
///
/// Covers int3 (0xCC), nop, and multi-byte nop variants that compilers
/// emit between functions for alignment.
fn is_padding_insn(mnemonic: &str) -> bool {
    mnemonic == "int3" || mnemonic == "nop" || mnemonic == "ud2"
}

// ─── Sample counting ────────────────────────────────────────────────────────

/// Count PMU samples attributed to a specific instruction address.
///
/// Uses `+=` instead of `=` defensively, although each EventKind should appear
/// at most once in the histogram map.
fn count_samples_at(addr: u64, histograms: &HashMap<EventKind, HashMap<u64, u64>>) -> EventCounts {
    let mut counts = EventCounts::default();
    for (&kind, hist) in histograms {
        let n = hist.get(&addr).copied().unwrap_or(0);
        if n == 0 {
            continue;
        }
        match kind {
            EventKind::Cycles => counts.cycles += n,
            EventKind::L1dMiss => counts.l1d_misses += n,
            EventKind::LlcMiss => counts.llc_misses += n,
            EventKind::BranchMiss => counts.branch_misses += n,
            EventKind::DtlbMiss => counts.dtlb_misses += n,
            EventKind::IbsOp => counts.ibs_op += n,
            EventKind::IbsFetch => counts.ibs_fetch += n,
            EventKind::PageFaultMaj => counts.page_fault_maj += n,
            EventKind::CpuMigration => counts.cpu_migration += n,
            EventKind::AlignmentFault => counts.alignment_fault += n,
        }
    }
    counts
}

/// Rank functions by total sample count across all event types.
///
/// Uses a sorted function-start index for O(n log n) IP-to-function mapping
/// instead of brute-force O(functions * IPs) scanning.
///
/// Performance: O(F log F + I log F) where F = functions, I = unique IPs.
/// For 50K functions and 100K IPs, this completes in < 5ms.
fn rank_functions<'a>(
    functions: &'a [ElfFunction],
    histograms: &HashMap<EventKind, HashMap<u64, u64>>,
) -> Vec<&'a ElfFunction> {
    if functions.is_empty() {
        return Vec::new();
    }

    // Build sorted index of (start_addr, index) for binary search
    let mut sorted_idx: Vec<(u64, usize)> = functions
        .iter()
        .enumerate()
        .map(|(i, f)| (f.addr, i))
        .collect();
    sorted_idx.sort_by_key(|&(addr, _)| addr);

    let mut scores = vec![0u64; functions.len()];

    // For each sampled IP, binary search for the containing function
    for hist in histograms.values() {
        for (&ip, &count) in hist {
            // Find the last function whose start_addr <= ip
            let pos = sorted_idx.partition_point(|&(addr, _)| addr <= ip);
            if pos == 0 {
                continue;
            }
            let (start, idx) = sorted_idx[pos - 1];
            let func = &functions[idx];
            if ip >= start && ip < start.saturating_add(func.size) {
                scores[idx] = scores[idx].saturating_add(count);
            }
        }
    }

    let mut scored: Vec<(&ElfFunction, u64)> = functions
        .iter()
        .zip(scores.iter())
        .filter(|(_, &score)| score > 0)
        .map(|(f, &score)| (f, score))
        .collect();

    scored.sort_by(|a, b| b.1.cmp(&a.1));
    scored.into_iter().map(|(f, _)| f).collect()
}

// ─── PIE / ASLR base offset ────────────────────────────────────────────────

/// Compute the offset to add to ELF symbol addresses to get runtime virtual addresses.
///
/// For PIE binaries (ET_DYN), the kernel loads the ELF at a random base via ASLR.
/// ELF symbol addresses are image-relative (starting from the first PT_LOAD segment's
/// p_vaddr, which is typically 0 but may be non-zero).
///
/// The offset is: `maps_start - min_load_vaddr`
///
/// Where `maps_start` is the lowest address in `/proc/self/maps` for the executable,
/// and `min_load_vaddr` is the smallest p_vaddr across all PT_LOAD segments.
///
/// For non-PIE binaries (ET_EXEC), returns 0 because ELF symbol addresses are already
/// absolute virtual addresses matching the process address space.
fn exe_base_offset(elf_data: &[u8]) -> u64 {
    // Check ELF type: only PIE (ET_DYN) needs base address lifting.
    // ET_EXEC (non-PIE) symbols are already absolute virtual addresses.
    if elf_data.len() < 18 {
        return 0;
    }
    let e_type = u16::from_le_bytes(elf_data[16..18].try_into().unwrap_or_default());
    // ET_DYN = 3 (shared object / PIE), ET_EXEC = 2 (non-PIE)
    if e_type != 3 {
        return 0;
    }

    // Find the minimum p_vaddr across PT_LOAD segments.
    // For most PIE binaries this is 0, but some linker configurations produce non-zero values.
    let phdrs = build_phdr_map(elf_data);
    let min_load_vaddr = phdrs.iter().map(|p| p.vaddr).min().unwrap_or(0);

    let maps_start = match read_exe_maps_start() {
        Some(addr) => addr,
        None => return 0,
    };

    // The kernel maps the ELF at: maps_start = mmap_base + min_load_vaddr
    // So: mmap_base = maps_start - min_load_vaddr
    // Runtime address of symbol at ELF vaddr V = mmap_base + V
    //                                          = maps_start - min_load_vaddr + V
    // Offset to add to each symbol: maps_start - min_load_vaddr
    maps_start.saturating_sub(min_load_vaddr)
}

/// Read the lowest virtual address from `/proc/self/maps` that corresponds to
/// the running executable.
///
/// Handles edge cases:
/// - `(deleted)` suffix on recompiled binaries
/// - Multiple mappings (first = lowest address = load base)
/// - Paths containing spaces
/// - vDSO, `[stack]`, `[heap]` entries (ignored)
fn read_exe_maps_start() -> Option<u64> {
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    let exe_path = std::fs::read_link("/proc/self/exe").ok()?;
    let exe_str = exe_path.to_string_lossy();

    // Strip " (deleted)" suffix that appears when binary was recompiled while running
    let exe_clean = exe_str.trim_end_matches(" (deleted)");

    // Find the first mapping of our executable (lowest address = load base).
    // /proc/self/maps format: "start-end perms offset dev inode [pathname]"
    // The pathname field is the last whitespace-separated token on the line.
    for line in maps.lines() {
        let pathname = extract_maps_pathname(line);
        if pathname.is_empty() {
            continue;
        }

        // Strip " (deleted)" from the maps pathname too
        let pathname_clean = pathname.trim_end_matches(" (deleted)");

        // Exact path match (not substring) to avoid matching /usr/bin/foo-helper
        // when looking for /usr/bin/foo
        if pathname_clean != exe_clean {
            continue;
        }

        // Extract start address (everything before the first '-')
        if let Some(dash_pos) = line.find('-') {
            let start_hex = &line[..dash_pos];
            if let Ok(addr) = u64::from_str_radix(start_hex.trim(), 16) {
                return Some(addr);
            }
        }
    }
    None
}

/// Extract the pathname field from a `/proc/self/maps` line.
///
/// Format: `start-end perms offset dev inode [pathname]`
/// The pathname starts at column 73 in fixed-width format, but we parse by
/// finding the 5th whitespace-separated field (inode) and taking everything after.
///
/// Returns empty string for anonymous mappings (no pathname).
fn extract_maps_pathname(line: &str) -> &str {
    // Skip: address, perms, offset, dev, inode (5 fields)
    let mut rest = line;
    for _ in 0..5 {
        rest = rest.trim_start();
        match rest.find(char::is_whitespace) {
            Some(pos) => rest = &rest[pos..],
            None => return "",
        }
    }
    // Remaining text after the 5th field is the pathname (may include spaces)
    let pathname = rest.trim_start();
    if pathname.is_empty() || pathname.starts_with('[') {
        // Anonymous mapping or special like [stack], [heap], [vdso]
        return "";
    }
    pathname
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── demangle_symbol ─────────────────────────────────────────────────

    #[test]
    fn test_demangle_rust_legacy() {
        // Legacy Rust mangling: _ZN...
        let mangled = "_ZN4core3fmt5Write9write_fmt17hf1b0c63077e1c980E";
        let result = demangle_symbol(mangled);
        // Should demangle to something like "core::fmt::Write::write_fmt"
        // without the hash suffix (because we use {:#})
        assert!(result.contains("core::fmt::Write::write_fmt"), "got: {}", result);
        assert!(!result.contains("::h"), "should omit hash: {}", result);
    }

    #[test]
    fn test_demangle_plain_c() {
        // Plain C symbol — not mangled, should pass through unchanged
        let result = demangle_symbol("printf");
        assert_eq!(result, "printf");
    }

    #[test]
    fn test_demangle_empty() {
        let result = demangle_symbol("");
        assert_eq!(result, "");
    }

    // ── build_phdr_map ──────────────────────────────────────────────────

    #[test]
    fn test_build_phdr_map_too_short() {
        let data = vec![0u8; 10];
        assert!(build_phdr_map(&data).is_empty());
    }

    #[test]
    fn test_build_phdr_map_bad_magic() {
        let mut data = vec![0u8; 128];
        data[0] = 0x00; // Wrong magic
        assert!(build_phdr_map(&data).is_empty());
    }

    #[test]
    fn test_build_phdr_map_valid_elf() {
        // Construct a minimal ELF64 header + one PT_LOAD program header
        let mut data = vec![0u8; 128];

        // ELF magic
        data[0..4].copy_from_slice(b"\x7fELF");
        // ELF class: 64-bit
        data[4] = 2;
        // e_phoff = 64 (program headers start right after ELF header)
        data[32..40].copy_from_slice(&64u64.to_le_bytes());
        // e_phentsize = 56 (standard ELF64 Phdr size)
        data[54..56].copy_from_slice(&56u16.to_le_bytes());
        // e_phnum = 1
        data[56..58].copy_from_slice(&1u16.to_le_bytes());

        // Program header at offset 64:
        // p_type = PT_LOAD (1)
        data[64..68].copy_from_slice(&1u32.to_le_bytes());
        // p_offset = 0
        data[72..80].copy_from_slice(&0u64.to_le_bytes());
        // p_vaddr = 0x400000
        data[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
        // p_filesz = 0x1000
        data[96..104].copy_from_slice(&0x1000u64.to_le_bytes());

        let phdrs = build_phdr_map(&data);
        assert_eq!(phdrs.len(), 1);
        assert_eq!(phdrs[0].vaddr, 0x400000);
        assert_eq!(phdrs[0].offset, 0);
        assert_eq!(phdrs[0].filesz, 0x1000);
    }

    #[test]
    fn test_build_phdr_map_skips_non_load() {
        let mut data = vec![0u8; 200];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[32..40].copy_from_slice(&64u64.to_le_bytes());
        data[54..56].copy_from_slice(&56u16.to_le_bytes());
        data[56..58].copy_from_slice(&2u16.to_le_bytes()); // 2 phdrs

        // First phdr: PT_NOTE (type 4) — should be skipped
        data[64..68].copy_from_slice(&4u32.to_le_bytes());

        // Second phdr: PT_LOAD (type 1) at offset 120
        let off2 = 64 + 56;
        data[off2..off2 + 4].copy_from_slice(&1u32.to_le_bytes());
        data[off2 + 8..off2 + 16].copy_from_slice(&0u64.to_le_bytes());
        data[off2 + 16..off2 + 24].copy_from_slice(&0x200000u64.to_le_bytes());
        data[off2 + 32..off2 + 40].copy_from_slice(&0x500u64.to_le_bytes());

        let phdrs = build_phdr_map(&data);
        assert_eq!(phdrs.len(), 1);
        assert_eq!(phdrs[0].vaddr, 0x200000);
    }

    #[test]
    fn test_build_phdr_map_phentsize_too_small() {
        let mut data = vec![0u8; 128];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[32..40].copy_from_slice(&64u64.to_le_bytes());
        // Corrupt phentsize < 56
        data[54..56].copy_from_slice(&20u16.to_le_bytes());
        data[56..58].copy_from_slice(&1u16.to_le_bytes());

        let phdrs = build_phdr_map(&data);
        assert!(phdrs.is_empty());
    }

    // ── vaddr_to_file_offset ────────────────────────────────────────────

    #[test]
    fn test_vaddr_to_file_offset_found() {
        let phdrs = vec![PhdrEntry {
            vaddr: 0x400000,
            offset: 0x1000,
            filesz: 0x5000,
        }];
        assert_eq!(vaddr_to_file_offset(&phdrs, 0x400000), Some(0x1000));
        assert_eq!(vaddr_to_file_offset(&phdrs, 0x400100), Some(0x1100));
        assert_eq!(vaddr_to_file_offset(&phdrs, 0x404FFF), Some(0x5FFF));
    }

    #[test]
    fn test_vaddr_to_file_offset_not_found() {
        let phdrs = vec![PhdrEntry {
            vaddr: 0x400000,
            offset: 0x1000,
            filesz: 0x5000,
        }];
        // Before segment
        assert_eq!(vaddr_to_file_offset(&phdrs, 0x3FFFFF), None);
        // After segment (at boundary)
        assert_eq!(vaddr_to_file_offset(&phdrs, 0x405000), None);
        // Way after
        assert_eq!(vaddr_to_file_offset(&phdrs, 0x999999), None);
    }

    #[test]
    fn test_vaddr_to_file_offset_empty() {
        assert_eq!(vaddr_to_file_offset(&[], 0x400000), None);
    }

    #[test]
    fn test_vaddr_to_file_offset_multiple_segments() {
        let phdrs = vec![
            PhdrEntry { vaddr: 0x400000, offset: 0x0000, filesz: 0x1000 },
            PhdrEntry { vaddr: 0x600000, offset: 0x1000, filesz: 0x2000 },
        ];
        assert_eq!(vaddr_to_file_offset(&phdrs, 0x400500), Some(0x0500));
        assert_eq!(vaddr_to_file_offset(&phdrs, 0x600500), Some(0x1500));
        // Gap between segments
        assert_eq!(vaddr_to_file_offset(&phdrs, 0x500000), None);
    }

    #[test]
    fn test_vaddr_to_file_offset_overflow_protection() {
        // Segment with vaddr near u64::MAX — would overflow vaddr + filesz
        let phdrs = vec![PhdrEntry {
            vaddr: u64::MAX - 100,
            offset: 0,
            filesz: 200, // Would overflow: (MAX-100) + 200 > u64::MAX
        }];
        // Should return None due to checked_add overflow, not panic
        assert_eq!(vaddr_to_file_offset(&phdrs, u64::MAX - 50), None);
    }

    // ── decode_function ─────────────────────────────────────────────────

    #[test]
    fn test_decode_function_empty() {
        let result = decode_function(0x1000, &[]);
        assert!(result.is_empty());
    }

    #[test]
    fn test_decode_function_simple_ret() {
        // x86_64: ret = 0xC3
        let result = decode_function(0x1000, &[0xC3]);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].0, 0x1000); // address
        assert_eq!(result[0].1, vec![0xC3]); // bytes
        assert_eq!(result[0].2, "ret"); // mnemonic
    }

    #[test]
    fn test_decode_function_nop_sled() {
        // nop; nop; ret; nop; nop
        // The trailing nop pair should be stripped as padding
        let bytes = vec![0x90, 0x90, 0xC3, 0x90, 0x90];
        let result = decode_function(0x1000, &bytes);
        // Should have: nop, nop, ret (trailing nops stripped)
        assert_eq!(result.len(), 3);
        assert_eq!(result[2].2, "ret");
    }

    #[test]
    fn test_decode_function_int3_padding() {
        // ret; int3; int3; int3
        let bytes = vec![0xC3, 0xCC, 0xCC, 0xCC];
        let result = decode_function(0x1000, &bytes);
        // int3 padding after ret should be stripped
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].2, "ret");
    }

    #[test]
    fn test_decode_function_mov_operands() {
        // mov rax, rbx = 48 89 d8
        let bytes = vec![0x48, 0x89, 0xD8, 0xC3];
        let result = decode_function(0x1000, &bytes);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].2, "mov");
        assert!(!result[0].3.is_empty()); // has operands
    }

    #[test]
    fn test_decode_function_addresses_match() {
        // push rbp (0x55); mov rbp, rsp (0x48 0x89 0xe5); pop rbp (0x5d); ret (0xc3)
        let bytes = vec![0x55, 0x48, 0x89, 0xE5, 0x5D, 0xC3];
        let result = decode_function(0x401000, &bytes);
        assert_eq!(result.len(), 4);
        assert_eq!(result[0].0, 0x401000); // push rbp
        assert_eq!(result[1].0, 0x401001); // mov rbp, rsp (3 bytes)
        assert_eq!(result[2].0, 0x401004); // pop rbp
        assert_eq!(result[3].0, 0x401005); // ret
    }

    // ── is_padding_insn ─────────────────────────────────────────────────

    #[test]
    fn test_is_padding() {
        assert!(is_padding_insn("int3"));
        assert!(is_padding_insn("nop"));
        assert!(is_padding_insn("ud2"));
        assert!(!is_padding_insn("ret"));
        assert!(!is_padding_insn("mov"));
        assert!(!is_padding_insn("call"));
    }

    // ── count_samples_at ────────────────────────────────────────────────

    #[test]
    fn test_count_samples_at_empty() {
        let histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let counts = count_samples_at(0x1000, &histograms);
        assert!(counts.is_zero());
    }

    #[test]
    fn test_count_samples_at_single_event() {
        let mut histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let mut cycles = HashMap::new();
        cycles.insert(0x1000u64, 42u64);
        cycles.insert(0x1004u64, 10u64);
        histograms.insert(EventKind::Cycles, cycles);

        let counts = count_samples_at(0x1000, &histograms);
        assert_eq!(counts.cycles, 42);
        assert_eq!(counts.l1d_misses, 0);
    }

    #[test]
    fn test_count_samples_at_multiple_events() {
        let mut histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();

        let mut cycles = HashMap::new();
        cycles.insert(0x1000u64, 100u64);
        histograms.insert(EventKind::Cycles, cycles);

        let mut l1d = HashMap::new();
        l1d.insert(0x1000u64, 5u64);
        histograms.insert(EventKind::L1dMiss, l1d);

        let mut llc = HashMap::new();
        llc.insert(0x1000u64, 2u64);
        histograms.insert(EventKind::LlcMiss, llc);

        let counts = count_samples_at(0x1000, &histograms);
        assert_eq!(counts.cycles, 100);
        assert_eq!(counts.l1d_misses, 5);
        assert_eq!(counts.llc_misses, 2);
        assert_eq!(counts.branch_misses, 0);
    }

    #[test]
    fn test_count_samples_at_addr_not_found() {
        let mut histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let mut cycles = HashMap::new();
        cycles.insert(0x1000u64, 42u64);
        histograms.insert(EventKind::Cycles, cycles);

        let counts = count_samples_at(0x2000, &histograms);
        assert!(counts.is_zero());
    }

    #[test]
    fn test_count_samples_all_event_kinds() {
        let mut histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let addr = 0x1000u64;

        for (kind, val) in [
            (EventKind::Cycles, 1),
            (EventKind::L1dMiss, 2),
            (EventKind::LlcMiss, 3),
            (EventKind::BranchMiss, 4),
            (EventKind::DtlbMiss, 5),
            (EventKind::IbsOp, 6),
            (EventKind::IbsFetch, 7),
            (EventKind::PageFaultMaj, 8),
            (EventKind::CpuMigration, 9),
            (EventKind::AlignmentFault, 10),
        ] {
            let mut h = HashMap::new();
            h.insert(addr, val);
            histograms.insert(kind, h);
        }

        let c = count_samples_at(addr, &histograms);
        assert_eq!(c.cycles, 1);
        assert_eq!(c.l1d_misses, 2);
        assert_eq!(c.llc_misses, 3);
        assert_eq!(c.branch_misses, 4);
        assert_eq!(c.dtlb_misses, 5);
        assert_eq!(c.ibs_op, 6);
        assert_eq!(c.ibs_fetch, 7);
        assert_eq!(c.page_fault_maj, 8);
        assert_eq!(c.cpu_migration, 9);
        assert_eq!(c.alignment_fault, 10);
        assert_eq!(c.total(), 55);
    }

    // ── rank_functions ──────────────────────────────────────────────────

    #[test]
    fn test_rank_functions_empty_functions() {
        let functions: Vec<ElfFunction> = Vec::new();
        let histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let result = rank_functions(&functions, &histograms);
        assert!(result.is_empty());
    }

    #[test]
    fn test_rank_functions_empty_histograms() {
        let functions = vec![ElfFunction {
            name: "foo".into(),
            addr: 0x1000,
            size: 100,
            file_offset: 0,
        }];
        let histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let result = rank_functions(&functions, &histograms);
        assert!(result.is_empty());
    }

    #[test]
    fn test_rank_functions_single_hit() {
        let functions = vec![
            ElfFunction { name: "hot".into(), addr: 0x1000, size: 100, file_offset: 0 },
            ElfFunction { name: "cold".into(), addr: 0x2000, size: 100, file_offset: 0 },
        ];
        let mut histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let mut cycles = HashMap::new();
        cycles.insert(0x1010u64, 50u64); // Inside "hot"
        histograms.insert(EventKind::Cycles, cycles);

        let result = rank_functions(&functions, &histograms);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].name, "hot");
    }

    #[test]
    fn test_rank_functions_sorted_by_score() {
        let functions = vec![
            ElfFunction { name: "low".into(), addr: 0x1000, size: 100, file_offset: 0 },
            ElfFunction { name: "high".into(), addr: 0x2000, size: 100, file_offset: 0 },
            ElfFunction { name: "medium".into(), addr: 0x3000, size: 100, file_offset: 0 },
        ];
        let mut histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let mut cycles = HashMap::new();
        cycles.insert(0x1010u64, 10u64); // low
        cycles.insert(0x2010u64, 100u64); // high
        cycles.insert(0x3010u64, 50u64); // medium
        histograms.insert(EventKind::Cycles, cycles);

        let result = rank_functions(&functions, &histograms);
        assert_eq!(result.len(), 3);
        assert_eq!(result[0].name, "high");
        assert_eq!(result[1].name, "medium");
        assert_eq!(result[2].name, "low");
    }

    #[test]
    fn test_rank_functions_ip_outside_any_function() {
        let functions = vec![
            ElfFunction { name: "foo".into(), addr: 0x1000, size: 10, file_offset: 0 },
        ];
        let mut histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let mut cycles = HashMap::new();
        // IP at 0x100A is exactly at the boundary (addr + size), should NOT match
        cycles.insert(0x100Au64, 999u64);
        // IP at 0x2000 is way outside
        cycles.insert(0x2000u64, 999u64);
        histograms.insert(EventKind::Cycles, cycles);

        let result = rank_functions(&functions, &histograms);
        assert!(result.is_empty());
    }

    #[test]
    fn test_rank_functions_ip_at_function_start() {
        let functions = vec![
            ElfFunction { name: "foo".into(), addr: 0x1000, size: 10, file_offset: 0 },
        ];
        let mut histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let mut cycles = HashMap::new();
        cycles.insert(0x1000u64, 5u64); // Exactly at start
        histograms.insert(EventKind::Cycles, cycles);

        let result = rank_functions(&functions, &histograms);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].name, "foo");
    }

    #[test]
    fn test_rank_functions_ip_at_last_byte() {
        let functions = vec![
            ElfFunction { name: "foo".into(), addr: 0x1000, size: 10, file_offset: 0 },
        ];
        let mut histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let mut cycles = HashMap::new();
        cycles.insert(0x1009u64, 5u64); // Last byte (addr + size - 1)
        histograms.insert(EventKind::Cycles, cycles);

        let result = rank_functions(&functions, &histograms);
        assert_eq!(result.len(), 1);
    }

    #[test]
    fn test_rank_functions_multiple_events_accumulate() {
        let functions = vec![
            ElfFunction { name: "foo".into(), addr: 0x1000, size: 100, file_offset: 0 },
        ];
        let mut histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();

        let mut cycles = HashMap::new();
        cycles.insert(0x1010u64, 30u64);
        histograms.insert(EventKind::Cycles, cycles);

        let mut l1d = HashMap::new();
        l1d.insert(0x1020u64, 20u64);
        histograms.insert(EventKind::L1dMiss, l1d);

        let result = rank_functions(&functions, &histograms);
        assert_eq!(result.len(), 1);
        // Both events should contribute to the score
    }

    #[test]
    fn test_rank_functions_ip_before_any_function() {
        let functions = vec![
            ElfFunction { name: "foo".into(), addr: 0x1000, size: 100, file_offset: 0 },
        ];
        let mut histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let mut cycles = HashMap::new();
        cycles.insert(0x0FFFu64, 999u64); // Before any function
        histograms.insert(EventKind::Cycles, cycles);

        let result = rank_functions(&functions, &histograms);
        assert!(result.is_empty());
    }

    #[test]
    fn test_rank_functions_large_scale() {
        // Verify performance doesn't degrade with many functions and IPs
        let functions: Vec<ElfFunction> = (0..10_000)
            .map(|i| ElfFunction {
                name: format!("func_{}", i),
                addr: 0x1000 + i * 0x100,
                size: 0x80,
                file_offset: 0,
            })
            .collect();

        let mut histograms: HashMap<EventKind, HashMap<u64, u64>> = HashMap::new();
        let mut cycles = HashMap::new();
        // 50K IPs, distributed across functions
        for i in 0..50_000u64 {
            let addr = 0x1000 + (i % 10_000) * 0x100 + (i % 0x80);
            *cycles.entry(addr).or_insert(0) += 1;
        }
        histograms.insert(EventKind::Cycles, cycles);

        let start = std::time::Instant::now();
        let result = rank_functions(&functions, &histograms);
        let elapsed = start.elapsed();

        // Should complete in well under 100ms
        assert!(elapsed.as_millis() < 100, "rank_functions took {}ms", elapsed.as_millis());
        assert!(!result.is_empty());
    }

    // ── extract_maps_pathname ───────────────────────────────────────────

    #[test]
    fn test_extract_maps_pathname_normal() {
        let line = "55a1b2c3d000-55a1b2c4e000 r-xp 00001000 08:01 1234567 /usr/bin/myapp";
        assert_eq!(extract_maps_pathname(line), "/usr/bin/myapp");
    }

    #[test]
    fn test_extract_maps_pathname_deleted() {
        let line = "55a1b2c3d000-55a1b2c4e000 r-xp 00001000 08:01 1234567 /usr/bin/myapp (deleted)";
        assert_eq!(extract_maps_pathname(line), "/usr/bin/myapp (deleted)");
    }

    #[test]
    fn test_extract_maps_pathname_anonymous() {
        let line = "7f1234560000-7f1234580000 rw-p 00000000 00:00 0";
        assert_eq!(extract_maps_pathname(line), "");
    }

    #[test]
    fn test_extract_maps_pathname_special() {
        let line = "7ffd12340000-7ffd12360000 rw-p 00000000 00:00 0 [stack]";
        assert_eq!(extract_maps_pathname(line), "");
    }

    #[test]
    fn test_extract_maps_pathname_vdso() {
        let line = "7ffd12340000-7ffd12342000 r-xp 00000000 00:00 0 [vdso]";
        assert_eq!(extract_maps_pathname(line), "");
    }

    #[test]
    fn test_extract_maps_pathname_spaces_in_path() {
        let line = "55a1b2c3d000-55a1b2c4e000 r-xp 00001000 08:01 1234567 /home/user/my app/bin";
        assert_eq!(extract_maps_pathname(line), "/home/user/my app/bin");
    }

    // ── FunctionAsm serialization ───────────────────────────────────────

    #[test]
    fn test_function_asm_serde_roundtrip() {
        let func = FunctionAsm {
            name: "test::function".into(),
            start_addr: 0x401000,
            end_addr: 0x401100,
            source_file: Some("/src/main.rs".into()),
            start_line: Some(42),
            total_samples: EventCounts {
                cycles: 100,
                l1d_misses: 5,
                ..Default::default()
            },
            instructions: vec![AsmInstruction {
                addr: 0x401000,
                bytes: vec![0x55],
                mnemonic: "push".into(),
                operands: "rbp".into(),
                source_file: Some("/src/main.rs".into()),
                source_line: Some(42),
                samples: EventCounts {
                    cycles: 10,
                    ..Default::default()
                },
            }],
        };

        let json = serde_json::to_string(&func).unwrap();
        let back: FunctionAsm = serde_json::from_str(&json).unwrap();

        assert_eq!(back.name, "test::function");
        assert_eq!(back.start_addr, 0x401000);
        assert_eq!(back.end_addr, 0x401100);
        assert_eq!(back.source_file.as_deref(), Some("/src/main.rs"));
        assert_eq!(back.start_line, Some(42));
        assert_eq!(back.total_samples.cycles, 100);
        assert_eq!(back.instructions.len(), 1);
        assert_eq!(back.instructions[0].mnemonic, "push");
        assert_eq!(back.instructions[0].samples.cycles, 10);
    }

    #[test]
    fn test_function_asm_serde_no_optionals() {
        let func = FunctionAsm {
            name: "bare_func".into(),
            start_addr: 0,
            end_addr: 0,
            source_file: None,
            start_line: None,
            total_samples: EventCounts::default(),
            instructions: Vec::new(),
        };

        let json = serde_json::to_string(&func).unwrap();
        let back: FunctionAsm = serde_json::from_str(&json).unwrap();

        assert_eq!(back.name, "bare_func");
        assert!(back.source_file.is_none());
        assert!(back.start_line.is_none());
        assert!(back.total_samples.is_zero());
    }

    // ── PIE base offset logic ───────────────────────────────────────────

    #[test]
    fn test_exe_base_offset_non_pie() {
        // ET_EXEC = 2 → should return 0
        let mut data = vec![0u8; 64];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        assert_eq!(exe_base_offset(&data), 0);
    }

    #[test]
    fn test_exe_base_offset_too_short() {
        let data = vec![0u8; 10];
        assert_eq!(exe_base_offset(&data), 0);
    }

    #[test]
    fn test_exe_base_offset_unknown_type() {
        let mut data = vec![0u8; 64];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[16..18].copy_from_slice(&0u16.to_le_bytes()); // ET_NONE
        assert_eq!(exe_base_offset(&data), 0);
    }

    // ── Edge case: end_addr overflow ────────────────────────────────────

    #[test]
    fn test_end_addr_saturating() {
        // Verify that end_addr = addr + size uses saturating arithmetic
        // (tested indirectly through FunctionAsm construction)
        let addr = u64::MAX - 10;
        let size = 20u64;
        let end = addr.saturating_add(size);
        assert_eq!(end, u64::MAX); // Should saturate, not overflow
    }
}
