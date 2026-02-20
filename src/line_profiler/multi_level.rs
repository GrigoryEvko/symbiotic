//! Multi-level code view — unified data model linking `.rs source → MIR → LLVM IR → x86 ASM`.
//!
//! This is the ncu-style multi-level code view data model. It links four
//! representations of the same function with bidirectional cross-references
//! and PMU sample attribution at every level.
//!
//! The universal join key is `(file, line, column)`. Precision decreases
//! through the compilation pipeline: MIR ~95%, IR ~85%, ASM ~80%.

use std::collections::{BTreeMap, HashMap};

use super::ir_parser::{self, IrFunction, InlineFrame};
use super::asm_parser::{self, AsmFunction, AsmLineKind};
use super::mir_parser::MirFunction;
use super::symbiot::EventCounts;

// ─── Multi-level function ─────────────────────────────────────────────────────

/// Complete multi-level representation of a function.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MultiLevelFunction {
    /// Demangled function name
    pub name: String,
    /// Mangled name (for ELF symbol lookup)
    pub mangled_name: String,
    /// Source code level
    pub source: Option<SourceLevel>,
    /// MIR level (nightly only)
    pub mir: Option<MirLevel>,
    /// LLVM IR level
    pub ir: Option<IrLevel>,
    /// x86 assembly level
    pub asm: Option<AsmLevel>,
    /// PMU sample counts per source line
    pub line_samples: BTreeMap<u32, EventCounts>,
    /// Cross-level links
    pub links: MultiLevelLinks,
}

/// Source code with embedded profiling annotations.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SourceLevel {
    pub file: String,
    pub start_line: u32,
    pub end_line: u32,
    /// Source text, one entry per line
    pub lines: BTreeMap<u32, String>,
    /// PMU samples per line
    pub samples: BTreeMap<u32, EventCounts>,
    /// Heat (0.0–1.0) per line relative to hottest line in function
    pub heat: BTreeMap<u32, f64>,
}

/// MIR representation.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MirLevel {
    pub raw: String,
    pub statements: Vec<MirAnnotatedStmt>,
}

/// MIR statement with cross-level links.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MirAnnotatedStmt {
    pub text: String,
    pub source_line: Option<u32>,
    pub source_col: Option<u32>,
    /// Source end line (MIR has full span info, unlike DWARF)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_end_line: Option<u32>,
    /// Source end column
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_end_col: Option<u32>,
    /// Indices into `IrLevel.instructions` this MIR statement maps to
    pub ir_indices: Vec<usize>,
}

/// LLVM IR representation.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct IrLevel {
    pub raw: String,
    pub instructions: Vec<IrAnnotatedInsn>,
}

/// IR instruction with cross-level links and attributed samples.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct IrAnnotatedInsn {
    pub text: String,
    pub opcode: String,
    pub source_line: Option<u32>,
    pub source_col: Option<u32>,
    pub inline_stack: Vec<InlineFrame>,
    /// Indices into `AsmLevel.instructions` this IR instruction maps to
    pub asm_indices: Vec<usize>,
    /// PMU samples attributed from ASM instructions
    pub attributed_samples: EventCounts,
}

/// Assembly representation.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct AsmLevel {
    pub instructions: Vec<AsmAnnotatedInsn>,
}

/// Assembly instruction with cross-level links and direct PMU samples.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct AsmAnnotatedInsn {
    pub addr: Option<u64>,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub source_line: Option<u32>,
    pub source_col: Option<u32>,
    pub inline_stack: Vec<InlineFrame>,
    /// Direct PMU sample counts at this address
    pub samples: EventCounts,
    /// Indices into `IrLevel.instructions` that produced this
    pub ir_indices: Vec<usize>,
}

// ─── Cross-level links ────────────────────────────────────────────────────────

/// Bidirectional cross-level references.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct MultiLevelLinks {
    /// source_line → MIR statement indices
    pub source_to_mir: BTreeMap<u32, Vec<usize>>,
    /// source_line → IR instruction indices
    pub source_to_ir: BTreeMap<u32, Vec<usize>>,
    /// source_line → ASM instruction indices
    pub source_to_asm: BTreeMap<u32, Vec<usize>>,
    /// IR instruction index → ASM instruction indices
    pub ir_to_asm: HashMap<usize, Vec<usize>>,
    /// ASM instruction index → IR instruction indices
    pub asm_to_ir: HashMap<usize, Vec<usize>>,
    /// MIR statement index → IR instruction indices
    pub mir_to_ir: HashMap<usize, Vec<usize>>,
}

// ─── Bundle ───────────────────────────────────────────────────────────────────

/// Complete multi-level bundle for all hot functions.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MultiLevelBundle {
    pub version: u32,
    pub functions: Vec<MultiLevelFunction>,
    pub metadata: BundleMetadata,
}

/// Build metadata.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct BundleMetadata {
    pub has_mir: bool,
    pub has_ir: bool,
    pub has_asm: bool,
    pub total_functions: usize,
    pub total_ir_insns: usize,
    pub total_asm_insns: usize,
}

// ─── Bundle builder (A1) ──────────────────────────────────────────────────────

impl MultiLevelBundle {
    /// Build from parsed artifacts + runtime disassembly data.
    pub fn build(
        ir_functions: &[IrFunction],
        asm_s_functions: &[AsmFunction],
        mir_functions: &[MirFunction],
        runtime_asm: &[super::disasm::FunctionAsm],
        source_entries: &[crate::source_registry::SourceEntry],
    ) -> Self {
        // Index artifacts by mangled name for matching
        let ir_by_name: HashMap<&str, &IrFunction> = ir_functions
            .iter()
            .map(|f| (f.mangled_name.as_str(), f))
            .collect();

        let asm_s_by_name: HashMap<&str, &AsmFunction> = asm_s_functions
            .iter()
            .map(|f| (f.mangled_name.as_str(), f))
            .collect();

        let mir_by_name: HashMap<&str, &MirFunction> = mir_functions
            .iter()
            .map(|f| (f.name.as_str(), f))
            .collect();

        let runtime_by_name: HashMap<&str, &super::disasm::FunctionAsm> = runtime_asm
            .iter()
            .map(|f| (f.name.as_str(), f))
            .collect();

        // Source entries indexed by function name
        let source_by_name: HashMap<&str, &crate::source_registry::SourceEntry> = source_entries
            .iter()
            .map(|e| (e.function_name.as_str(), e))
            .collect();

        let mut functions = Vec::new();
        let mut seen = std::collections::HashSet::new();

        // Iterate over all known function names across ALL levels (not just IR + runtime).
        // Include .s ASM functions to catch functions that only appear in assembly output.
        let all_names: Vec<&str> = ir_by_name
            .keys()
            .chain(runtime_by_name.keys())
            .chain(asm_s_by_name.keys())
            .copied()
            .collect();

        for name in all_names {
            if !seen.insert(name) {
                continue;
            }

            let ir_func = ir_by_name.get(name).copied();
            let asm_s_func = asm_s_by_name.get(name).copied();
            // MIR uses demangled names, so try both mangled and demangled lookups.
            // Also try the IR function's demangled name if available.
            let mir_func = mir_by_name.get(name).copied().or_else(|| {
                ir_func
                    .map(|f| f.demangled_name.as_str())
                    .and_then(|dn| mir_by_name.get(dn).copied())
            });
            let rt_asm = runtime_by_name.get(name).copied();

            // Build each level
            let ir_level = ir_func.map(build_ir_level);
            let asm_level = build_asm_level(asm_s_func, rt_asm);

            let source = build_source_level(ir_func, &source_by_name);
            let mir_level = mir_func.map(build_mir_level);

            // Build cross-level links (D2)
            let links = build_links(
                ir_level.as_ref(),
                asm_level.as_ref(),
                mir_level.as_ref(),
            );

            // Populate per-instruction cross-references and attributed samples.
            // The links map contains the bidirectional indices; we also write them
            // into the per-instruction structs so the dashboard JS can use them
            // without a separate lookup.
            let mut ir_level = ir_level;
            let mut asm_level = asm_level;
            if let (Some(ref mut ir), Some(ref mut asm)) = (&mut ir_level, &mut asm_level) {
                // IR → ASM: populate asm_indices on each IR insn + accumulate samples
                for (&ir_idx, asm_idxs) in &links.ir_to_asm {
                    if ir_idx < ir.instructions.len() {
                        ir.instructions[ir_idx].asm_indices = asm_idxs.clone();
                        for &asm_idx in asm_idxs {
                            if asm_idx < asm.instructions.len() {
                                let samples = &asm.instructions[asm_idx].samples;
                                ir.instructions[ir_idx].attributed_samples.accumulate(samples);
                            }
                        }
                    }
                }
                // ASM → IR: populate ir_indices on each ASM insn
                for (&asm_idx, ir_idxs) in &links.asm_to_ir {
                    if asm_idx < asm.instructions.len() {
                        asm.instructions[asm_idx].ir_indices = ir_idxs.clone();
                    }
                }
            }

            // MIR → IR: populate ir_indices on each MIR statement
            let mut mir_level = mir_level;
            if let Some(ref mut mir) = mir_level {
                for (&mir_idx, ir_idxs) in &links.mir_to_ir {
                    if mir_idx < mir.statements.len() {
                        mir.statements[mir_idx].ir_indices = ir_idxs.clone();
                    }
                }
            }

            // Attribute samples bottom-up through inline chains (D3)
            let line_samples = attribute_samples(
                asm_level.as_ref(),
                ir_func.and_then(|f| f.source_file.as_deref()),
            );

            // Compute heat map
            let source = source.map(|mut s| {
                s.samples = line_samples.clone();
                let max_cycles = line_samples
                    .values()
                    .map(|c| c.cycles)
                    .max()
                    .unwrap_or(1)
                    .max(1);
                for (&line, counts) in &line_samples {
                    s.heat.insert(line, counts.cycles as f64 / max_cycles as f64);
                }
                s
            });

            let demangled = ir_func
                .map(|f| f.demangled_name.clone())
                .or_else(|| rt_asm.map(|f| f.name.clone()))
                .unwrap_or_else(|| name.to_string());

            functions.push(MultiLevelFunction {
                name: demangled,
                mangled_name: name.to_string(),
                source,
                mir: mir_level,
                ir: ir_level,
                asm: asm_level,
                line_samples,
                links,
            });
        }

        // X3: Monomorphization deduplication — merge variants with same base name.
        // E.g., `Vec::push::<u8>::h12345` and `Vec::push::<u32>::habcde` get
        // their samples combined, keeping the hottest variant's levels.
        functions = dedup_monomorphizations(functions);

        // Sort by total cycle samples (hottest first)
        functions.sort_by(|a, b| {
            let sa: u64 = a.line_samples.values().map(|c| c.cycles).sum();
            let sb: u64 = b.line_samples.values().map(|c| c.cycles).sum();
            sb.cmp(&sa)
        });

        let total_ir: usize = functions
            .iter()
            .flat_map(|f| f.ir.as_ref())
            .map(|ir| ir.instructions.len())
            .sum();
        let total_asm: usize = functions
            .iter()
            .flat_map(|f| f.asm.as_ref())
            .map(|asm| asm.instructions.len())
            .sum();

        let metadata = BundleMetadata {
            has_mir: !mir_functions.is_empty(),
            has_ir: !ir_functions.is_empty(),
            has_asm: !asm_s_functions.is_empty() || !runtime_asm.is_empty(),
            total_functions: functions.len(),
            total_ir_insns: total_ir,
            total_asm_insns: total_asm,
        };

        Self {
            version: 1,
            functions,
            metadata,
        }
    }
}

// ─── Level builders ───────────────────────────────────────────────────────────

fn build_ir_level(func: &IrFunction) -> IrLevel {
    let instructions = func
        .instructions
        .iter()
        .map(|insn| IrAnnotatedInsn {
            text: insn.text.clone(),
            opcode: insn.opcode.clone(),
            source_line: insn.source_line,
            source_col: insn.source_col,
            inline_stack: insn.inline_stack.clone(),
            asm_indices: Vec::new(), // filled by build_links
            attributed_samples: EventCounts::default(), // filled by attribution
        })
        .collect();

    IrLevel {
        raw: func.raw_ir.clone(),
        instructions,
    }
}

fn build_asm_level(
    asm_s: Option<&AsmFunction>,
    runtime: Option<&super::disasm::FunctionAsm>,
) -> Option<AsmLevel> {
    // Prefer runtime disassembly (has actual addresses + PMU samples)
    if let Some(rt) = runtime {
        let instructions = rt
            .instructions
            .iter()
            .map(|insn| AsmAnnotatedInsn {
                addr: Some(insn.addr),
                bytes: insn.bytes.clone(),
                mnemonic: insn.mnemonic.clone(),
                operands: insn.operands.clone(),
                source_line: insn.source_line,
                source_col: None,
                inline_stack: Vec::new(),
                samples: insn.samples.clone(),
                ir_indices: Vec::new(),
            })
            .collect();

        return Some(AsmLevel { instructions });
    }

    // Fall back to .s file (no addresses, no PMU samples, but has .loc annotations)
    if let Some(s_func) = asm_s {
        let instructions = s_func
            .instructions
            .iter()
            .filter(|insn| {
                insn.kind == AsmLineKind::Instruction
                    || insn.kind == AsmLineKind::LabelledInstruction
            })
            .map(|insn| AsmAnnotatedInsn {
                addr: None,
                bytes: Vec::new(),
                mnemonic: insn.mnemonic.clone(),
                operands: insn.operands.clone(),
                source_line: insn.source_line,
                source_col: insn.source_col,
                inline_stack: Vec::new(),
                samples: EventCounts::default(),
                ir_indices: Vec::new(),
            })
            .collect();

        return Some(AsmLevel { instructions });
    }

    None
}

fn build_source_level(
    ir_func: Option<&IrFunction>,
    source_entries: &HashMap<&str, &crate::source_registry::SourceEntry>,
) -> Option<SourceLevel> {
    // Try proc-macro-captured source first
    let ir = ir_func?;
    let file = ir.source_file.as_ref()?;
    let start_line = ir.start_line?;

    // Check if we have captured source text
    if let Some(entry) = source_entries.get(ir.demangled_name.as_str()) {
        let lines: BTreeMap<u32, String> = entry
            .source_text
            .lines()
            .enumerate()
            .map(|(i, l)| (entry.start_line + i as u32, l.to_string()))
            .collect();
        let end_line = lines.keys().last().copied().unwrap_or(start_line);

        return Some(SourceLevel {
            file: entry.file.clone(),
            start_line: entry.start_line,
            end_line,
            lines,
            samples: BTreeMap::new(),
            heat: BTreeMap::new(),
        });
    }

    // Fall back to reading from filesystem
    let end_line = ir
        .instructions
        .iter()
        .filter_map(|i| i.source_line)
        .max()
        .unwrap_or(start_line + 20);

    let text = crate::source_registry::read_source_range(file, start_line, end_line + 1)?;
    let lines: BTreeMap<u32, String> = text
        .lines()
        .enumerate()
        .map(|(i, l)| (start_line + i as u32, l.to_string()))
        .collect();

    Some(SourceLevel {
        file: file.clone(),
        start_line,
        end_line,
        lines,
        samples: BTreeMap::new(),
        heat: BTreeMap::new(),
    })
}

fn build_mir_level(func: &MirFunction) -> MirLevel {
    let mut statements = Vec::new();

    for bb in &func.basic_blocks {
        for stmt in &bb.statements {
            statements.push(MirAnnotatedStmt {
                text: stmt.text.clone(),
                source_line: stmt.source_line,
                source_col: stmt.source_col,
                source_end_line: stmt.source_end_line,
                source_end_col: stmt.source_end_col,
                ir_indices: Vec::new(),
            });
        }
        if let Some(ref term) = bb.terminator {
            statements.push(MirAnnotatedStmt {
                text: term.text.clone(),
                source_line: term.source_line,
                source_col: term.source_col,
                source_end_line: term.source_end_line,
                source_end_col: term.source_end_col,
                ir_indices: Vec::new(),
            });
        }
    }

    MirLevel {
        raw: func.raw_mir.clone(),
        statements,
    }
}

// ─── Cross-level link builder (D2) with column-aware correlation (X1) ────────

/// Source location key for column-aware matching.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Loc {
    line: u32,
    col: Option<u32>,
}

fn build_links(
    ir: Option<&IrLevel>,
    asm: Option<&AsmLevel>,
    mir: Option<&MirLevel>,
) -> MultiLevelLinks {
    let mut links = MultiLevelLinks::default();

    // Step 1: Source ↔ IR (via !dbg metadata)
    if let Some(ir) = ir {
        for (i, insn) in ir.instructions.iter().enumerate() {
            if let Some(line) = insn.source_line {
                links.source_to_ir.entry(line).or_default().push(i);
            }
        }
    }

    // Step 2: Source ↔ ASM (via DWARF / .loc)
    if let Some(asm) = asm {
        for (j, insn) in asm.instructions.iter().enumerate() {
            if let Some(line) = insn.source_line {
                links.source_to_asm.entry(line).or_default().push(j);
            }
        }
    }

    // Step 3: IR ↔ ASM — column-aware (X1)
    //
    // When multiple IR instructions map to the same source line, use column
    // info to disambiguate which ASM instructions correspond to which IR.
    // Falls back to line-only when column is unavailable.
    if let Some(ir) = ir {
        if let Some(asm) = asm {
            // Build ASM index by (line, col) and line-only fallback
            let mut asm_by_loc: HashMap<Loc, Vec<usize>> = HashMap::new();
            let mut asm_by_line: HashMap<u32, Vec<usize>> = HashMap::new();

            for (j, insn) in asm.instructions.iter().enumerate() {
                if let Some(line) = insn.source_line {
                    asm_by_loc
                        .entry(Loc { line, col: insn.source_col })
                        .or_default()
                        .push(j);
                    asm_by_line.entry(line).or_default().push(j);
                }
            }

            for (i, insn) in ir.instructions.iter().enumerate() {
                if let Some(line) = insn.source_line {
                    // Try exact (line, col) match first
                    let loc = Loc { line, col: insn.source_col };
                    let matched = if insn.source_col.is_some() {
                        asm_by_loc.get(&loc)
                    } else {
                        None
                    };
                    // Fall back to line-only
                    let asm_indices = matched.or_else(|| asm_by_line.get(&line));

                    if let Some(indices) = asm_indices {
                        links.ir_to_asm.insert(i, indices.clone());
                        for &j in indices {
                            links.asm_to_ir.entry(j).or_default().push(i);
                        }
                    }
                }
            }
        }
    }

    // Step 4: Source ↔ MIR (via scope annotations)
    if let Some(mir) = mir {
        for (k, stmt) in mir.statements.iter().enumerate() {
            if let Some(line) = stmt.source_line {
                links.source_to_mir.entry(line).or_default().push(k);
            }
        }
    }

    // Step 5: MIR ↔ IR — scope-range-aware (X2)
    //
    // MIR scope annotations include both start AND end positions, giving us
    // range matching: IR insn at (39,12) falls within MIR span [39:5, 43:2].
    // This handles multi-line spans and is more precise than line-only matching
    // when multiple statements share the same source line.
    if let Some(mir) = mir {
        if let Some(ir) = ir {
            let mut ir_by_line: HashMap<u32, Vec<usize>> = HashMap::new();
            for (i, insn) in ir.instructions.iter().enumerate() {
                if let Some(line) = insn.source_line {
                    ir_by_line.entry(line).or_default().push(i);
                }
            }

            for (k, stmt) in mir.statements.iter().enumerate() {
                let Some(start_line) = stmt.source_line else { continue };
                let end_line = stmt.source_end_line.unwrap_or(start_line);

                // Collect IR instructions across all lines in the MIR span
                let mut candidates: Vec<usize> = Vec::new();
                for line in start_line..=end_line {
                    if let Some(ir_indices) = ir_by_line.get(&line) {
                        candidates.extend(ir_indices);
                    }
                }

                if candidates.is_empty() {
                    continue;
                }

                // When MIR has column info, filter by exact span containment
                let filtered: Vec<usize> = if stmt.source_col.is_some() {
                    candidates
                        .iter()
                        .copied()
                        .filter(|&i| mir_range_contains_ir(stmt, &ir.instructions[i]))
                        .collect()
                } else {
                    Vec::new()
                };

                // Use span-filtered if non-empty, else fall back to all candidates
                let indices = if filtered.is_empty() {
                    candidates
                } else {
                    filtered
                };
                links.mir_to_ir.insert(k, indices);
            }
        }
    }

    links
}

/// Check if an IR instruction's location falls within a MIR statement's source span.
///
/// Uses the MIR's full source span (start_line:start_col .. end_line:end_col)
/// when available. Falls back to start-column-only proximity when end info
/// is missing.
fn mir_range_contains_ir(mir: &MirAnnotatedStmt, ir: &IrAnnotatedInsn) -> bool {
    let Some(ir_line) = ir.source_line else {
        return true; // No line info on IR → accept
    };
    let Some(ir_col) = ir.source_col else {
        return true; // No column info on IR → accept (line match is sufficient)
    };
    let Some(mir_start_col) = mir.source_col else {
        return true; // No column info on MIR → accept
    };
    let mir_start_line = mir.source_line.unwrap_or(0);

    // Use full span when MIR end position is available
    if let (Some(mir_end_line), Some(mir_end_col)) = (mir.source_end_line, mir.source_end_col) {
        // Multi-line span check: (start_line:start_col) <= (ir_line:ir_col) <= (end_line:end_col)
        let after_start = ir_line > mir_start_line
            || (ir_line == mir_start_line && ir_col >= mir_start_col);
        let before_end = ir_line < mir_end_line
            || (ir_line == mir_end_line && ir_col <= mir_end_col);
        return after_start && before_end;
    }

    // Fallback: single-line proximity heuristic (start column + 40 chars max)
    ir_col >= mir_start_col && ir_col <= mir_start_col + 40
}

// ─── Inline-aware sample attribution (D3) ─────────────────────────────────────

/// Attribute PMU samples from ASM instructions to source lines.
///
/// Walks inline chains to find the first user-code frame. This ensures
/// that when `core::slice::iter::next` is inlined into the user's loop,
/// the samples get attributed to the user's call site, not the stdlib.
fn attribute_samples(
    asm: Option<&AsmLevel>,
    user_file: Option<&str>,
) -> BTreeMap<u32, EventCounts> {
    let mut result: BTreeMap<u32, EventCounts> = BTreeMap::new();

    let Some(asm) = asm else {
        return result;
    };

    for insn in &asm.instructions {
        if insn.samples.is_zero() {
            continue;
        }

        // Try inline chain first: find outermost user-code frame.
        // Use path-suffix matching to avoid false positives: "lib.rs" matching
        // "stdlib.rs". We check if the frame file ends with "/<user_file>" or
        // equals it exactly.
        let mut attributed = false;
        if let Some(user_file) = user_file {
            for frame in insn.inline_stack.iter().rev() {
                if file_path_matches(&frame.file, user_file) {
                    add_samples(&mut result, frame.line, &insn.samples);
                    attributed = true;
                    break;
                }
            }
        }

        // Fallback: use direct source_line
        if !attributed {
            if let Some(line) = insn.source_line {
                add_samples(&mut result, line, &insn.samples);
            }
        }
    }

    result
}

fn add_samples(
    map: &mut BTreeMap<u32, EventCounts>,
    line: u32,
    samples: &EventCounts,
) {
    let entry = map.entry(line).or_default();
    entry.accumulate(samples);
}

/// Check if `candidate` path matches `target` using path-suffix semantics.
///
/// Returns true if `candidate` ends with `target` at a path boundary (preceded
/// by `/` or at the start). This prevents "lib.rs" from matching "stdlib.rs".
fn file_path_matches(candidate: &str, target: &str) -> bool {
    if candidate == target {
        return true;
    }
    // Check if candidate ends with /target
    if let Some(prefix_end) = candidate.len().checked_sub(target.len()) {
        if candidate[prefix_end..] == *target {
            // Must be at a path boundary
            return prefix_end == 0
                || candidate.as_bytes().get(prefix_end - 1) == Some(&b'/');
        }
    }
    false
}

// ─── Monomorphization deduplication (X3) ──────────────────────────────────────

/// Strip the Rust hash suffix from a demangled name to get the base generic name.
///
/// `core::slice::<impl [T]>::iter::h1234abcd` → `core::slice::<impl [T]>::iter`
///
/// The hash suffix is exactly 16 lowercase hex characters preceded by `::h`.
/// We require the suffix to be exactly at the end of the name and be
/// 16 chars long to avoid stripping legitimate `::hash_*` methods.
fn base_name(name: &str) -> &str {
    if let Some(pos) = name.rfind("::h") {
        let suffix = &name[pos + 3..];
        // Rust's codegen hash is exactly 16 lowercase hex digits at the end
        if suffix.len() == 16 && suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return &name[..pos];
        }
    }
    name
}

/// Group monomorphized variants by base demangled name.
/// Keeps the hottest variant's code levels, merges samples across all variants.
fn dedup_monomorphizations(functions: Vec<MultiLevelFunction>) -> Vec<MultiLevelFunction> {
    let mut groups: HashMap<String, Vec<MultiLevelFunction>> = HashMap::new();

    for f in functions {
        let base = base_name(&f.name).to_string();
        groups.entry(base).or_default().push(f);
    }

    let mut result = Vec::with_capacity(groups.len());

    for (_, mut variants) in groups {
        if variants.len() == 1 {
            result.push(variants.pop().unwrap());
            continue;
        }

        // Find the hottest variant by total cycles
        let mut best_idx = 0;
        let mut best_cycles: u64 = 0;
        for (i, v) in variants.iter().enumerate() {
            let cy: u64 = v.line_samples.values().map(|c| c.cycles).sum();
            if cy > best_cycles {
                best_cycles = cy;
                best_idx = i;
            }
        }

        // Start with the hottest variant, merge samples from others
        let mut merged = variants.swap_remove(best_idx);

        for other in &variants {
            for (&line, samples) in &other.line_samples {
                add_samples(&mut merged.line_samples, line, samples);
            }
        }

        // Recompute heat map
        if let Some(ref mut src) = merged.source {
            src.samples = merged.line_samples.clone();
            let max_cy = merged
                .line_samples
                .values()
                .map(|c| c.cycles)
                .max()
                .unwrap_or(1)
                .max(1);
            src.heat.clear();
            for (&line, counts) in &merged.line_samples {
                src.heat.insert(line, counts.cycles as f64 / max_cy as f64);
            }
        }

        // Annotate name with variant count
        if variants.len() > 0 {
            merged.name = format!("{} [{}x mono]", merged.name, variants.len() + 1);
        }

        result.push(merged);
    }

    result
}

// ─── Artifact discovery ───────────────────────────────────────────────────────

/// Scan for build artifacts in standard locations.
///
/// Priority:
/// 1. `$SYMBIOT_IR_DIR` env var
/// 2. `./target/deep-profiling/deps/`  (recommended profile)
/// 3. `./target/release/deps/`
/// 4. `./target/profiling/deps/`
/// 5. `./target/debug/deps/`
pub fn discover_artifacts() -> DiscoveredArtifacts {
    let mut result = DiscoveredArtifacts::default();

    let dirs_to_scan: Vec<std::path::PathBuf> = std::env::var("SYMBIOT_IR_DIR")
        .ok()
        .map(std::path::PathBuf::from)
        .into_iter()
        .chain(
            [
                "target/deep-profiling/deps",
                "target/release/deps",
                "target/profiling/deps",
                "target/debug/deps",
            ]
            .iter()
            .map(std::path::PathBuf::from),
        )
        .collect();

    for dir in &dirs_to_scan {
        if !dir.exists() {
            continue;
        }

        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                match path.extension().and_then(|e| e.to_str()) {
                    Some("ll") => result.ll_files.push(path),
                    Some("s") => result.s_files.push(path),
                    _ => {}
                }
            }
        }

        // Check for MIR dump directory
        let mir_dir = dir.parent().unwrap_or(dir).join("mir_dump");
        if mir_dir.exists() {
            result.mir_dir = Some(mir_dir);
        }

        // Stop after first directory with artifacts
        if !result.ll_files.is_empty() || !result.s_files.is_empty() {
            break;
        }
    }

    result
}

/// Discovered build artifacts.
#[derive(Default)]
pub struct DiscoveredArtifacts {
    pub ll_files: Vec<std::path::PathBuf>,
    pub s_files: Vec<std::path::PathBuf>,
    pub mir_dir: Option<std::path::PathBuf>,
}

impl DiscoveredArtifacts {
    pub fn is_empty(&self) -> bool {
        self.ll_files.is_empty() && self.s_files.is_empty()
    }

    /// Parse all discovered artifacts.
    pub fn parse_all(&self) -> (Vec<IrFunction>, Vec<AsmFunction>, Vec<MirFunction>) {
        let mut ir_functions = Vec::new();
        let mut asm_functions = Vec::new();
        let mut mir_functions = Vec::new();

        for path in &self.ll_files {
            match ir_parser::parse_llvm_ir_file(path) {
                Ok(funcs) => {
                    eprintln!(
                        "[multi-level] Parsed {} IR functions from {}",
                        funcs.len(),
                        path.display()
                    );
                    ir_functions.extend(funcs);
                }
                Err(e) => {
                    eprintln!("[multi-level] Failed to parse {}: {}", path.display(), e);
                }
            }
        }

        for path in &self.s_files {
            match asm_parser::parse_asm_file(path) {
                Ok(funcs) => {
                    eprintln!(
                        "[multi-level] Parsed {} ASM functions from {}",
                        funcs.len(),
                        path.display()
                    );
                    asm_functions.extend(funcs);
                }
                Err(e) => {
                    eprintln!("[multi-level] Failed to parse {}: {}", path.display(), e);
                }
            }
        }

        if let Some(ref mir_dir) = self.mir_dir {
            match super::mir_parser::parse_mir_directory(mir_dir) {
                Ok(funcs) => {
                    eprintln!(
                        "[multi-level] Parsed {} MIR functions from {}",
                        funcs.len(),
                        mir_dir.display()
                    );
                    mir_functions.extend(funcs);
                }
                Err(e) => {
                    eprintln!(
                        "[multi-level] Failed to parse MIR dir {}: {}",
                        mir_dir.display(),
                        e
                    );
                }
            }
        }

        (ir_functions, asm_functions, mir_functions)
    }
}

// ─── Build helper (E1) ──────────────────────────────────────────────────────

/// Full workflow: discover → parse → build bundle → write sidecar.
///
/// Call this after a build with `RUSTFLAGS="--emit=llvm-ir --emit=asm"`.
/// Scans for `.ll` and `.s` artifacts, parses them, correlates with runtime
/// disassembly data, and writes a `.symbiot` sidecar file next to the binary.
///
/// Recommended Cargo profile:
/// ```toml
/// [profile.deep-profiling]
/// inherits = "release"
/// opt-level = 3
/// debug = 2           # Full DWARF for source mapping
/// strip = false        # Keep symbols for disassembly
/// lto = false          # LTO destroys IR file boundaries
/// codegen-units = 1    # Single .ll per crate = easier parsing
/// ```
///
/// Build command:
/// ```sh
/// RUSTFLAGS="--emit=llvm-ir --emit=asm" cargo build --profile deep-profiling
/// ```
pub fn collect_and_write_sidecar(
    binary_path: &std::path::Path,
    runtime_asm: &[super::disasm::FunctionAsm],
) -> Result<MultiLevelBundle, String> {
    let artifacts = discover_artifacts();
    if artifacts.is_empty() && runtime_asm.is_empty() {
        return Err("No artifacts found. Build with RUSTFLAGS=\"--emit=llvm-ir --emit=asm\"".into());
    }

    let (ir, asm_s, mir) = artifacts.parse_all();
    let sources = crate::source_registry::all_sources();

    let bundle = MultiLevelBundle::build(&ir, &asm_s, &mir, runtime_asm, &sources);

    eprintln!(
        "[multi-level] Bundle: {} functions ({} IR insns, {} ASM insns)",
        bundle.metadata.total_functions,
        bundle.metadata.total_ir_insns,
        bundle.metadata.total_asm_insns,
    );

    // Write sidecar (zstd-compressed JSON)
    super::embed::write_sidecar(binary_path, &bundle)
        .map_err(|e| format!("Failed to write sidecar: {}", e))?;

    Ok(bundle)
}

/// Try to load a previously-built multi-level bundle from all sources.
///
/// Priority chain:
/// 1. Embedded `.symbiot_ml` ELF section (fastest)
/// 2. Sidecar `<binary>.symbiot` file
/// 3. Scan and parse build artifacts on-the-fly (slowest)
pub fn load_or_build(
    runtime_asm: &[super::disasm::FunctionAsm],
) -> Option<MultiLevelBundle> {
    // 1. Try embedded / sidecar
    if let Some(bundle) = super::embed::load_bundle() {
        return Some(bundle);
    }

    // 2. Try building from artifacts
    let artifacts = discover_artifacts();
    if artifacts.is_empty() && runtime_asm.is_empty() {
        return None;
    }

    let (ir, asm_s, mir) = artifacts.parse_all();
    let sources = crate::source_registry::all_sources();
    let bundle = MultiLevelBundle::build(&ir, &asm_s, &mir, runtime_asm, &sources);

    if bundle.functions.is_empty() {
        return None;
    }

    eprintln!(
        "[multi-level] Built bundle on-the-fly: {} functions",
        bundle.functions.len(),
    );
    Some(bundle)
}
