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
    let base_addr = exe_base_address(&elf_data);
    if base_addr > 0 {
        eprintln!("[disasm] PIE base=0x{:x}, lifting {} symbols to runtime space",
            base_addr, functions.len());
        for func in &mut functions {
            func.addr += base_addr;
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
        if offset + size > elf_data.len() {
            continue;
        }
        let bytes = &elf_data[offset..offset + size];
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
            end_addr: func.addr + func.size,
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
fn extract_functions(
    elf: &ElfFile64<object::LittleEndian>,
    elf_data: &[u8],
) -> Vec<ElfFunction> {
    // Build vaddr → file offset mapping from program headers
    let phdr_map = build_phdr_map(elf_data);

    let mut functions = Vec::new();

    for sym in elf.symbols() {
        if sym.kind() != SymbolKind::Text || sym.size() == 0 {
            continue;
        }
        let name = match sym.name() {
            Ok(n) if !n.is_empty() => n.to_string(),
            _ => continue,
        };
        let addr = sym.address();
        let size = sym.size();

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

/// Program header entry for vaddr → file offset mapping.
struct PhdrEntry {
    vaddr: u64,
    offset: u64,
    filesz: u64,
}

/// Parse ELF64 program headers to build the vaddr → offset map.
fn build_phdr_map(data: &[u8]) -> Vec<PhdrEntry> {
    if data.len() < 64 || &data[..4] != b"\x7fELF" {
        return Vec::new();
    }

    let e_phoff = u64::from_le_bytes(data[32..40].try_into().unwrap_or_default()) as usize;
    let e_phentsize = u16::from_le_bytes(data[54..56].try_into().unwrap_or_default()) as usize;
    let e_phnum = u16::from_le_bytes(data[56..58].try_into().unwrap_or_default()) as usize;

    let mut entries = Vec::with_capacity(e_phnum);
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if off + e_phentsize > data.len() {
            break;
        }
        let p_type = u32::from_le_bytes(data[off..off + 4].try_into().unwrap_or_default());
        // PT_LOAD = 1
        if p_type != 1 {
            continue;
        }
        let p_offset = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap_or_default());
        let p_vaddr = u64::from_le_bytes(data[off + 16..off + 24].try_into().unwrap_or_default());
        let p_filesz = u64::from_le_bytes(data[off + 32..off + 40].try_into().unwrap_or_default());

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
        if vaddr >= phdr.vaddr && vaddr < phdr.vaddr + phdr.filesz {
            return Some(phdr.offset + (vaddr - phdr.vaddr));
        }
    }
    None
}

// ─── iced-x86 decoding ─────────────────────────────────────────────────────

/// Decode a function's machine code bytes into (addr, raw_bytes, mnemonic, operands).
fn decode_function(start_addr: u64, bytes: &[u8]) -> Vec<(u64, Vec<u8>, String, String)> {
    use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};

    let mut decoder = Decoder::with_ip(64, bytes, start_addr, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_first_operand_char_index(0);

    let mut output = String::new();
    let mut instructions = Vec::new();

    while decoder.can_decode() {
        let insn = decoder.decode();
        let addr = insn.ip();

        // Bounds-check the instruction byte range within the input buffer
        let offset = match addr.checked_sub(start_addr) {
            Some(o) => o as usize,
            None => break, // Underflow: decoder produced IP before start
        };
        let end = offset + insn.len();
        if end > bytes.len() {
            break; // Instruction extends past buffer (truncated function)
        }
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

    instructions
}

// ─── Sample counting ────────────────────────────────────────────────────────

/// Count PMU samples attributed to a specific instruction address.
fn count_samples_at(addr: u64, histograms: &HashMap<EventKind, HashMap<u64, u64>>) -> EventCounts {
    let mut counts = EventCounts::default();
    for (&kind, hist) in histograms {
        let n = hist.get(&addr).copied().unwrap_or(0);
        match kind {
            EventKind::Cycles => counts.cycles = n,
            EventKind::L1dMiss => counts.l1d_misses = n,
            EventKind::LlcMiss => counts.llc_misses = n,
            EventKind::BranchMiss => counts.branch_misses = n,
            EventKind::DtlbMiss => counts.dtlb_misses = n,
            EventKind::IbsOp => counts.ibs_op = n,
            EventKind::IbsFetch => counts.ibs_fetch = n,
            EventKind::PageFaultMaj => counts.page_fault_maj = n,
            EventKind::CpuMigration => counts.cpu_migration = n,
            EventKind::AlignmentFault => counts.alignment_fault = n,
        }
    }
    counts
}

/// Rank functions by total sample count across all event types.
///
/// Uses a sorted function-start index for O(n log n) IP-to-function mapping
/// instead of brute-force O(functions * IPs) scanning.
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
            if ip >= start && ip < start + func.size {
                scores[idx] += count;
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

// ─── PIE / ASLR base address ─────────────────────────────────────────────

/// Read the executable's ASLR load offset from `/proc/self/maps`.
///
/// For PIE binaries (ET_DYN), ELF symbol addresses are image-relative (starting
/// near 0), and the kernel loads them at a random base via ASLR. We need this
/// offset to lift ELF addresses into the runtime virtual address space that PMU
/// samples use.
///
/// For non-PIE binaries (ET_EXEC), ELF symbol addresses are already absolute
/// virtual addresses matching the process address space, so returns 0.
///
/// Returns 0 if ELF type cannot be determined or for non-PIE binaries.
fn exe_base_address(elf_data: &[u8]) -> u64 {
    // Check ELF type: only PIE (ET_DYN) needs base address lifting.
    // ET_EXEC (non-PIE) symbols are already absolute virtual addresses.
    if elf_data.len() < 18 {
        return 0;
    }
    let e_type = u16::from_le_bytes(
        elf_data[16..18].try_into().unwrap_or_default(),
    );
    // ET_DYN = 3 (shared object / PIE), ET_EXEC = 2 (non-PIE)
    if e_type != 3 {
        return 0;
    }

    let maps = match std::fs::read_to_string("/proc/self/maps") {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let exe_path = match std::fs::read_link("/proc/self/exe") {
        Ok(p) => p.to_string_lossy().to_string(),
        Err(_) => return 0,
    };

    // Strip " (deleted)" suffix that appears when binary was recompiled while running
    let exe_path_clean = exe_path.trim_end_matches(" (deleted)");

    // Find the first mapping of our executable (lowest address = load base)
    for line in maps.lines() {
        // Match against both the full path and the cleaned path
        if !line.contains(exe_path_clean) {
            continue;
        }
        // Format: "start-end perms offset dev inode pathname"
        if let Some(start_hex) = line.split('-').next() {
            if let Ok(addr) = u64::from_str_radix(start_hex.trim(), 16) {
                return addr;
            }
        }
    }
    0
}
