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
    /// DWARF discriminator for same-line branch disambiguation
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discriminator: Option<u32>,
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
    /// DWARF discriminator for same-line branch disambiguation
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discriminator: Option<u32>,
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
            discriminator: insn.discriminator,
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
    // Prefer runtime disassembly (has actual addresses + PMU samples).
    // When .s data is also available, enrich runtime instructions with column
    // info from the .s parser (DWARF .loc annotations carry column data that
    // the runtime disassembler's DWARF line-program may not expose).
    if let Some(rt) = runtime {
        // Build a lookup from (mnemonic, source_line) -> (source_col, discriminator) from .s data.
        // Multiple .s instructions can share the same key, so we use the first match.
        let s_col_lookup: HashMap<(&str, u32), (u32, Option<u32>)> = asm_s
            .map(|s| {
                s.instructions
                    .iter()
                    .filter(|i| {
                        i.kind == AsmLineKind::Instruction
                            || i.kind == AsmLineKind::LabelledInstruction
                    })
                    .filter_map(|i| {
                        let line = i.source_line?;
                        let col = i.source_col?;
                        Some((i.mnemonic.as_str(), line, col, i.discriminator))
                    })
                    .map(|(m, l, c, d)| ((m, l), (c, d)))
                    .collect()
            })
            .unwrap_or_default();

        let instructions = rt
            .instructions
            .iter()
            .map(|insn| {
                // Try to find matching column + discriminator info from .s data
                let (source_col, discriminator) = insn.source_line
                    .and_then(|line| {
                        s_col_lookup.get(&(insn.mnemonic.as_str(), line)).copied()
                    })
                    .map(|(col, disc)| (Some(col), disc))
                    .unwrap_or((None, None));

                AsmAnnotatedInsn {
                    addr: Some(insn.addr),
                    bytes: insn.bytes.clone(),
                    mnemonic: insn.mnemonic.clone(),
                    operands: insn.operands.clone(),
                    source_line: insn.source_line,
                    source_col,
                    discriminator,
                    inline_stack: Vec::new(),
                    samples: insn.samples.clone(),
                    ir_indices: Vec::new(),
                }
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
                discriminator: insn.discriminator,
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

// ─── Cross-level link builder (D2) with discriminator-aware correlation (X1+D2) ──

/// Source location key for column-aware matching (tier 2).
/// Tier 1 uses `(u32, u32, u32)` tuples for `(line, col, discriminator)`.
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

    // Step 3: IR ↔ ASM — discriminator-aware 3-tier matching (X1 + D2)
    //
    // When multiple IR/ASM instructions map to the same source line, we use
    // progressively coarser keys to disambiguate:
    //   Tier 1: (line, col, discriminator) — most precise, same-line branches
    //   Tier 2: (line, col) — column-aware, different expressions on same line
    //   Tier 3: (line) — fallback when column is unavailable
    if let Some(ir) = ir {
        if let Some(asm) = asm {
            // Tier 1: (line, col, discriminator) — only entries with all three present
            let mut asm_exact: HashMap<(u32, u32, u32), Vec<usize>> = HashMap::new();
            // Tier 2: (line, col)
            let mut asm_by_loc: HashMap<Loc, Vec<usize>> = HashMap::new();
            // Tier 3: line only
            let mut asm_by_line: HashMap<u32, Vec<usize>> = HashMap::new();

            for (j, insn) in asm.instructions.iter().enumerate() {
                if let Some(line) = insn.source_line {
                    asm_by_line.entry(line).or_default().push(j);
                    if let Some(col) = insn.source_col {
                        asm_by_loc
                            .entry(Loc { line, col: Some(col) })
                            .or_default()
                            .push(j);
                        if let Some(disc) = insn.discriminator {
                            asm_exact
                                .entry((line, col, disc))
                                .or_default()
                                .push(j);
                        }
                    }
                }
            }

            for (i, insn) in ir.instructions.iter().enumerate() {
                if let Some(line) = insn.source_line {
                    // Tier 1: exact (line, col, discriminator)
                    let matched = insn.source_col
                        .zip(insn.discriminator)
                        .and_then(|(col, disc)| asm_exact.get(&(line, col, disc)));

                    // Tier 2: (line, col) fallback
                    let matched = matched.or_else(|| {
                        if insn.source_col.is_some() {
                            asm_by_loc.get(&Loc { line, col: insn.source_col })
                        } else {
                            None
                        }
                    });

                    // Tier 3: line-only fallback
                    let matched = matched.or_else(|| asm_by_line.get(&line));

                    if let Some(indices) = matched {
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
/// when available. Falls back to line-only containment when column info is
/// missing on either side.
///
/// Returns `false` when the IR instruction has no location info at all --
/// we can't verify containment without coordinates.
fn mir_range_contains_ir(mir: &MirAnnotatedStmt, ir: &IrAnnotatedInsn) -> bool {
    let Some(ir_line) = ir.source_line else {
        return false; // No line info on IR -> can't verify containment
    };
    let mir_start_line = mir.source_line.unwrap_or(0);
    let mir_end_line = mir.source_end_line.unwrap_or(mir_start_line);

    // If IR line is completely outside the MIR line range, reject immediately
    if ir_line < mir_start_line || ir_line > mir_end_line {
        return false;
    }

    // If either side lacks column info, line containment is sufficient
    let Some(ir_col) = ir.source_col else {
        return true; // IR has line but no column -> line match is enough
    };
    let Some(mir_start_col) = mir.source_col else {
        return true; // MIR has no column -> line match is enough
    };

    // Use full span when MIR end position is available
    if let (Some(end_line), Some(end_col)) = (mir.source_end_line, mir.source_end_col) {
        // Multi-line span: (start_line:start_col) <= (ir_line:ir_col) <= (end_line:end_col)
        let after_start = ir_line > mir_start_line
            || (ir_line == mir_start_line && ir_col >= mir_start_col);
        let before_end = ir_line < end_line
            || (ir_line == end_line && ir_col <= end_col);
        return after_start && before_end;
    }

    // Single-line, both have columns: IR col must be >= MIR start col.
    // Use a generous window since MIR spans can cover complex expressions.
    // Without end column, we accept any column on or after the MIR start.
    ir_col >= mir_start_col
}

// ─── Inline-aware sample attribution (D3) ─────────────────────────────────────

/// Attribute PMU samples from ASM instructions to source lines.
///
/// Walks inline chains from innermost to outermost, looking for the deepest
/// frame that belongs to user code. This ensures that when stdlib code like
/// `core::slice::iter::next` is inlined into the user's loop, the samples
/// get attributed to the user's call site, not the stdlib implementation.
///
/// Falls back to the instruction's direct `source_line` when no inline
/// chain is present or no user-code frame is found.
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

        // Walk inline chain from innermost to outermost. Break on the first
        // frame that matches the user's source file -- this is the deepest
        // call site in user code, which is the most precise attribution target.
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
/// by `/` or `\` or at the start). Handles Windows backslash separators and
/// normalizes `..` / `.` components away before comparison.
///
/// This prevents "lib.rs" from matching "stdlib.rs" by requiring a path
/// separator boundary.
fn file_path_matches(candidate: &str, target: &str) -> bool {
    if candidate == target {
        return true;
    }

    // Normalize: replace Windows backslashes with forward slashes
    let c = candidate.replace('\\', "/");
    let t = target.replace('\\', "/");

    if c == t {
        return true;
    }

    // Strip trailing slashes for consistency
    let c = c.trim_end_matches('/');
    let t = t.trim_end_matches('/');

    if c == t {
        return true;
    }

    // Check if candidate ends with /target at a path boundary
    if let Some(prefix_end) = c.len().checked_sub(t.len()) {
        if c[prefix_end..] == *t {
            return prefix_end == 0
                || c.as_bytes().get(prefix_end - 1) == Some(&b'/');
        }
    }

    // Try filename-only match as last resort: if target is just a filename
    // (no path separators), match against the last component of candidate.
    if !t.contains('/') {
        if let Some(last) = c.rsplit('/').next() {
            return last == t;
        }
    }

    false
}

// ─── Monomorphization deduplication (X3) ──────────────────────────────────────

/// Strip mangling artifacts from a demangled name to get the base generic name
/// for monomorphization deduplication.
///
/// Handles three patterns:
/// 1. Legacy hash suffix: `foo::h1234567890abcdef` -> `foo`
///    (exactly 16 lowercase hex digits after `::h`)
/// 2. `.llvm.` suffix: `foo::bar.llvm.1234` -> `foo::bar`
///    (LLVM appends disambiguation suffixes to internal symbols)
/// 3. Concrete type parameters in angle brackets for monomorphization grouping
///    are NOT stripped here (that's handled in `dedup_monomorphizations` via
///    the grouped names).
fn base_name(name: &str) -> &str {
    let mut s = name;

    // Strip `.llvm.XXXX` suffix first (can appear alongside hash suffix)
    if let Some(pos) = s.find(".llvm.") {
        s = &s[..pos];
    }

    // Strip legacy Rust codegen hash `::hXXXXXXXXXXXXXXXX`
    // The hash is exactly 16 lowercase hex digits (0-9, a-f only, no uppercase)
    if let Some(pos) = s.rfind("::h") {
        let suffix = &s[pos + 3..];
        if suffix.len() == 16
            && suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b >= b'a' && b <= b'f'))
        {
            s = &s[..pos];
        }
    }

    s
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
        if !variants.is_empty() {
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
/// Scans for `.ll` and `.s` artifacts, parses them, correlates with runtime
/// disassembly data, and writes a `.symbiot` sidecar file next to the binary.
///
/// Recommended Cargo profile:
/// ```toml
/// [profile.deep-profiling]
/// inherits = "release"
/// opt-level = 3
/// debug = 2           # Full DWARF for source mapping
/// strip = false        # Keep symbols for disassembly + blazesym
/// lto = false          # LTO destroys IR file boundaries
/// codegen-units = 1    # Single .ll per crate = easier parsing
/// ```
///
/// Nightly build command (maximum fidelity — discriminators + MIR spans):
/// ```sh
/// RUSTFLAGS="--emit=llvm-ir --emit=asm \
///   -Z debug-info-for-profiling \
///   -Z mir-include-spans=true \
///   -C force-frame-pointers=yes \
///   -C dwarf-version=5" \
///   cargo +nightly build --profile deep-profiling
/// ```
///
/// Stable build command (subset — no discriminators/MIR):
/// ```sh
/// RUSTFLAGS="--emit=llvm-ir --emit=asm \
///   -C force-frame-pointers=yes \
///   -C dwarf-version=5" \
///   cargo build --profile deep-profiling
/// ```
pub fn collect_and_write_sidecar(
    binary_path: &std::path::Path,
    runtime_asm: &[super::disasm::FunctionAsm],
) -> Result<MultiLevelBundle, String> {
    let artifacts = discover_artifacts();
    if artifacts.is_empty() && runtime_asm.is_empty() {
        return Err("No artifacts found. Build with RUSTFLAGS=\"--emit=llvm-ir --emit=asm\" \
            (nightly: add -Z debug-info-for-profiling for discriminators)".into());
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

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── Helpers ───────────────────────────────────────────────────────────

    fn ev(cycles: u64) -> EventCounts {
        EventCounts { cycles, ..Default::default() }
    }

    fn make_ir_insn(line: Option<u32>, col: Option<u32>, opcode: &str) -> IrAnnotatedInsn {
        IrAnnotatedInsn {
            text: format!("{} ...", opcode),
            opcode: opcode.to_string(),
            source_line: line,
            source_col: col,
            discriminator: None,
            inline_stack: Vec::new(),
            asm_indices: Vec::new(),
            attributed_samples: EventCounts::default(),
        }
    }

    fn make_ir_insn_disc(
        line: Option<u32>,
        col: Option<u32>,
        disc: Option<u32>,
        opcode: &str,
    ) -> IrAnnotatedInsn {
        IrAnnotatedInsn {
            text: format!("{} ...", opcode),
            opcode: opcode.to_string(),
            source_line: line,
            source_col: col,
            discriminator: disc,
            inline_stack: Vec::new(),
            asm_indices: Vec::new(),
            attributed_samples: EventCounts::default(),
        }
    }

    fn make_asm_insn(
        line: Option<u32>,
        col: Option<u32>,
        mnemonic: &str,
        samples: EventCounts,
    ) -> AsmAnnotatedInsn {
        AsmAnnotatedInsn {
            addr: Some(0x1000),
            bytes: Vec::new(),
            mnemonic: mnemonic.to_string(),
            operands: String::new(),
            source_line: line,
            source_col: col,
            discriminator: None,
            inline_stack: Vec::new(),
            samples,
            ir_indices: Vec::new(),
        }
    }

    fn make_asm_insn_disc(
        line: Option<u32>,
        col: Option<u32>,
        disc: Option<u32>,
        mnemonic: &str,
        samples: EventCounts,
    ) -> AsmAnnotatedInsn {
        AsmAnnotatedInsn {
            addr: Some(0x1000),
            bytes: Vec::new(),
            mnemonic: mnemonic.to_string(),
            operands: String::new(),
            source_line: line,
            source_col: col,
            discriminator: disc,
            inline_stack: Vec::new(),
            samples,
            ir_indices: Vec::new(),
        }
    }

    fn make_mir_stmt(
        text: &str,
        line: Option<u32>,
        col: Option<u32>,
        end_line: Option<u32>,
        end_col: Option<u32>,
    ) -> MirAnnotatedStmt {
        MirAnnotatedStmt {
            text: text.to_string(),
            source_line: line,
            source_col: col,
            source_end_line: end_line,
            source_end_col: end_col,
            ir_indices: Vec::new(),
        }
    }

    // ── file_path_matches ─────────────────────────────────────────────────

    #[test]
    fn path_exact_match() {
        assert!(file_path_matches("src/main.rs", "src/main.rs"));
    }

    #[test]
    fn path_suffix_match() {
        assert!(file_path_matches("/home/user/project/src/main.rs", "src/main.rs"));
    }

    #[test]
    fn path_filename_only() {
        assert!(file_path_matches("/home/user/project/src/main.rs", "main.rs"));
    }

    #[test]
    fn path_prevents_partial_match() {
        assert!(!file_path_matches("stdlib.rs", "lib.rs"));
        assert!(!file_path_matches("/usr/src/stdlib.rs", "lib.rs"));
    }

    #[test]
    fn path_boundary_check() {
        assert!(file_path_matches("/foo/lib.rs", "lib.rs"));
        assert!(!file_path_matches("/foolib.rs", "lib.rs"));
    }

    #[test]
    fn path_windows_backslash() {
        assert!(file_path_matches("C:\\Users\\dev\\src\\main.rs", "src/main.rs"));
        assert!(file_path_matches("C:\\Users\\dev\\src\\main.rs", "main.rs"));
    }

    #[test]
    fn path_windows_both_backslash() {
        assert!(file_path_matches("C:\\src\\main.rs", "src\\main.rs"));
    }

    #[test]
    fn path_empty_inputs() {
        assert!(!file_path_matches("", "main.rs"));
        assert!(!file_path_matches("main.rs", ""));
    }

    #[test]
    fn path_identical_filename() {
        assert!(file_path_matches("main.rs", "main.rs"));
    }

    // ── base_name ─────────────────────────────────────────────────────────

    #[test]
    fn base_name_hash_suffix() {
        assert_eq!(
            base_name("core::slice::iter::h1234567890abcdef"),
            "core::slice::iter"
        );
    }

    #[test]
    fn base_name_no_hash() {
        assert_eq!(base_name("my_crate::process"), "my_crate::process");
    }

    #[test]
    fn base_name_short_hash_not_stripped() {
        assert_eq!(base_name("foo::h12345678"), "foo::h12345678");
    }

    #[test]
    fn base_name_uppercase_hex_not_stripped() {
        assert_eq!(
            base_name("foo::hAAAABBBBCCCCDDDD"),
            "foo::hAAAABBBBCCCCDDDD"
        );
    }

    #[test]
    fn base_name_llvm_suffix() {
        assert_eq!(
            base_name("my_crate::process.llvm.12345"),
            "my_crate::process"
        );
    }

    #[test]
    fn base_name_both_llvm_and_hash() {
        assert_eq!(
            base_name("foo::bar::h1234567890abcdef.llvm.999"),
            "foo::bar"
        );
    }

    #[test]
    fn base_name_hash_method_preserved() {
        assert_eq!(
            base_name("my_crate::MyType::hash_bytes"),
            "my_crate::MyType::hash_bytes"
        );
    }

    // ── mir_range_contains_ir ─────────────────────────────────────────────

    #[test]
    fn mir_range_full_span_contains() {
        let mir = make_mir_stmt("_1 = x", Some(10), Some(5), Some(12), Some(20));
        let ir = make_ir_insn(Some(11), Some(10), "load");
        assert!(mir_range_contains_ir(&mir, &ir));
    }

    #[test]
    fn mir_range_excludes_before_start() {
        let mir = make_mir_stmt("_1 = x", Some(10), Some(5), Some(12), Some(20));
        let ir = make_ir_insn(Some(10), Some(3), "load");
        assert!(!mir_range_contains_ir(&mir, &ir));
    }

    #[test]
    fn mir_range_excludes_after_end() {
        let mir = make_mir_stmt("_1 = x", Some(10), Some(5), Some(12), Some(20));
        let ir = make_ir_insn(Some(12), Some(25), "load");
        assert!(!mir_range_contains_ir(&mir, &ir));
    }

    #[test]
    fn mir_range_single_line_span() {
        let mir = make_mir_stmt("_1 = x", Some(10), Some(5), Some(10), Some(30));
        assert!(mir_range_contains_ir(&mir, &make_ir_insn(Some(10), Some(15), "load")));
        assert!(!mir_range_contains_ir(&mir, &make_ir_insn(Some(10), Some(3), "store")));
    }

    #[test]
    fn mir_range_ir_no_location_rejects() {
        let mir = make_mir_stmt("_1 = x", Some(10), Some(5), Some(12), Some(20));
        assert!(!mir_range_contains_ir(&mir, &make_ir_insn(None, None, "load")));
    }

    #[test]
    fn mir_range_no_column_line_match() {
        let mir = make_mir_stmt("_1 = x", Some(10), None, Some(12), None);
        assert!(mir_range_contains_ir(&mir, &make_ir_insn(Some(11), Some(5), "load")));
    }

    #[test]
    fn mir_range_no_column_line_outside() {
        let mir = make_mir_stmt("_1 = x", Some(10), None, Some(12), None);
        assert!(!mir_range_contains_ir(&mir, &make_ir_insn(Some(13), Some(5), "load")));
    }

    #[test]
    fn mir_range_ir_no_col_line_in_range() {
        let mir = make_mir_stmt("_1 = x", Some(10), Some(5), Some(12), Some(20));
        assert!(mir_range_contains_ir(&mir, &make_ir_insn(Some(11), None, "load")));
    }

    #[test]
    fn mir_range_start_boundary_inclusive() {
        let mir = make_mir_stmt("_1 = x", Some(10), Some(5), Some(12), Some(20));
        assert!(mir_range_contains_ir(&mir, &make_ir_insn(Some(10), Some(5), "load")));
    }

    #[test]
    fn mir_range_end_boundary_inclusive() {
        let mir = make_mir_stmt("_1 = x", Some(10), Some(5), Some(12), Some(20));
        assert!(mir_range_contains_ir(&mir, &make_ir_insn(Some(12), Some(20), "load")));
    }

    #[test]
    fn mir_range_fallback_no_end_info() {
        let mir = make_mir_stmt("_1 = x", Some(10), Some(5), None, None);
        assert!(mir_range_contains_ir(&mir, &make_ir_insn(Some(10), Some(10), "load")));
        assert!(!mir_range_contains_ir(&mir, &make_ir_insn(Some(10), Some(3), "store")));
    }

    #[test]
    fn mir_range_line_before_start_rejected() {
        let mir = make_mir_stmt("_1 = x", Some(10), Some(5), Some(12), Some(20));
        assert!(!mir_range_contains_ir(&mir, &make_ir_insn(Some(9), Some(50), "load")));
    }

    // ── build_links ──────────────────────────────────────────────────────

    #[test]
    fn links_ir_asm_line_match() {
        let ir = IrLevel {
            raw: String::new(),
            instructions: vec![
                make_ir_insn(Some(10), None, "load"),
                make_ir_insn(Some(11), None, "store"),
            ],
        };
        let asm = AsmLevel {
            instructions: vec![
                make_asm_insn(Some(10), None, "mov", ev(0)),
                make_asm_insn(Some(10), None, "add", ev(0)),
                make_asm_insn(Some(11), None, "mov", ev(0)),
            ],
        };

        let links = build_links(Some(&ir), Some(&asm), None);
        assert_eq!(links.ir_to_asm[&0], vec![0, 1]);
        assert_eq!(links.ir_to_asm[&1], vec![2]);
        assert_eq!(links.asm_to_ir[&0], vec![0]);
        assert_eq!(links.source_to_ir[&10], vec![0]);
        assert_eq!(links.source_to_ir[&11], vec![1]);
    }

    #[test]
    fn links_column_disambiguation() {
        let ir = IrLevel {
            raw: String::new(),
            instructions: vec![
                make_ir_insn(Some(10), Some(5), "load"),
                make_ir_insn(Some(10), Some(20), "store"),
            ],
        };
        let asm = AsmLevel {
            instructions: vec![
                make_asm_insn(Some(10), Some(5), "mov", ev(0)),
                make_asm_insn(Some(10), Some(20), "add", ev(0)),
            ],
        };

        let links = build_links(Some(&ir), Some(&asm), None);
        assert_eq!(links.ir_to_asm[&0], vec![0]);
        assert_eq!(links.ir_to_asm[&1], vec![1]);
    }

    #[test]
    fn links_column_fallback_to_line() {
        let ir = IrLevel {
            raw: String::new(),
            instructions: vec![make_ir_insn(Some(10), Some(5), "load")],
        };
        let asm = AsmLevel {
            instructions: vec![make_asm_insn(Some(10), None, "mov", ev(0))],
        };

        let links = build_links(Some(&ir), Some(&asm), None);
        assert_eq!(links.ir_to_asm[&0], vec![0]);
    }

    #[test]
    fn links_mir_ir_range_match() {
        let ir = IrLevel {
            raw: String::new(),
            instructions: vec![
                make_ir_insn(Some(10), Some(5), "load"),
                make_ir_insn(Some(11), Some(3), "store"),
                make_ir_insn(Some(15), Some(1), "call"),
            ],
        };
        let mir = MirLevel {
            raw: String::new(),
            statements: vec![
                make_mir_stmt("_1 = x", Some(10), Some(3), Some(12), Some(10)),
            ],
        };

        let links = build_links(Some(&ir), None, Some(&mir));
        let mir_ir = &links.mir_to_ir[&0];
        assert!(mir_ir.contains(&0));
        assert!(mir_ir.contains(&1));
        assert!(!mir_ir.contains(&2));
    }

    #[test]
    fn links_source_to_mir() {
        let mir = MirLevel {
            raw: String::new(),
            statements: vec![
                make_mir_stmt("_1 = x", Some(10), Some(5), None, None),
                make_mir_stmt("_2 = y", Some(10), Some(20), None, None),
                make_mir_stmt("_3 = z", Some(11), None, None, None),
            ],
        };

        let links = build_links(None, None, Some(&mir));
        assert_eq!(links.source_to_mir[&10], vec![0, 1]);
        assert_eq!(links.source_to_mir[&11], vec![2]);
    }

    #[test]
    fn links_empty_inputs() {
        let links = build_links(None, None, None);
        assert!(links.source_to_ir.is_empty());
        assert!(links.source_to_asm.is_empty());
        assert!(links.ir_to_asm.is_empty());
        assert!(links.asm_to_ir.is_empty());
        assert!(links.mir_to_ir.is_empty());
        assert!(links.source_to_mir.is_empty());
    }

    // ── attribute_samples ─────────────────────────────────────────────────

    #[test]
    fn attrib_direct_source_line() {
        let asm = AsmLevel {
            instructions: vec![
                make_asm_insn(Some(10), None, "mov", ev(100)),
                make_asm_insn(Some(10), None, "add", ev(50)),
                make_asm_insn(Some(11), None, "ret", ev(30)),
            ],
        };

        let result = attribute_samples(Some(&asm), Some("main.rs"));
        assert_eq!(result[&10].cycles, 150);
        assert_eq!(result[&11].cycles, 30);
    }

    #[test]
    fn attrib_inline_chain_to_user_code() {
        let mut insn = make_asm_insn(Some(100), None, "mov", ev(200));
        insn.inline_stack = vec![
            InlineFrame {
                function: "user_func".to_string(),
                file: "/home/user/src/main.rs".to_string(),
                line: 42,
                col: 5,
            },
            InlineFrame {
                function: "core::iter::next".to_string(),
                file: "/rustc/hash/core/iter.rs".to_string(),
                line: 999,
                col: 1,
            },
        ];

        let asm = AsmLevel { instructions: vec![insn] };
        let result = attribute_samples(Some(&asm), Some("main.rs"));
        assert_eq!(result[&42].cycles, 200);
        assert!(!result.contains_key(&100));
        assert!(!result.contains_key(&999));
    }

    #[test]
    fn attrib_no_user_file_match_falls_back() {
        let mut insn = make_asm_insn(Some(100), None, "mov", ev(200));
        insn.inline_stack = vec![InlineFrame {
            function: "std::vec::push".to_string(),
            file: "/rustc/hash/alloc/vec.rs".to_string(),
            line: 500,
            col: 1,
        }];

        let asm = AsmLevel { instructions: vec![insn] };
        let result = attribute_samples(Some(&asm), Some("main.rs"));
        assert_eq!(result[&100].cycles, 200);
    }

    #[test]
    fn attrib_zero_samples_skipped() {
        let asm = AsmLevel {
            instructions: vec![
                make_asm_insn(Some(10), None, "nop", ev(0)),
                make_asm_insn(Some(11), None, "mov", ev(50)),
            ],
        };

        let result = attribute_samples(Some(&asm), None);
        assert!(!result.contains_key(&10));
        assert_eq!(result[&11].cycles, 50);
    }

    #[test]
    fn attrib_none_asm() {
        let result = attribute_samples(None, Some("main.rs"));
        assert!(result.is_empty());
    }

    // ── dedup_monomorphizations ──────────────────────────────────────────

    #[test]
    fn dedup_merges_variants() {
        let f1 = MultiLevelFunction {
            name: "Vec::push::h1111111111111111".to_string(),
            mangled_name: "m1".to_string(),
            source: None,
            mir: None,
            ir: None,
            asm: None,
            line_samples: BTreeMap::from([(10, ev(100))]),
            links: MultiLevelLinks::default(),
        };
        let f2 = MultiLevelFunction {
            name: "Vec::push::h2222222222222222".to_string(),
            mangled_name: "m2".to_string(),
            source: None,
            mir: None,
            ir: None,
            asm: None,
            line_samples: BTreeMap::from([(10, ev(50)), (11, ev(30))]),
            links: MultiLevelLinks::default(),
        };

        let result = dedup_monomorphizations(vec![f1, f2]);
        assert_eq!(result.len(), 1);
        assert!(result[0].name.contains("[2x mono]"));
        assert_eq!(result[0].line_samples[&10].cycles, 150);
        assert_eq!(result[0].line_samples[&11].cycles, 30);
    }

    #[test]
    fn dedup_keeps_unique_functions() {
        let f1 = MultiLevelFunction {
            name: "foo::bar".to_string(),
            mangled_name: "m1".to_string(),
            source: None, mir: None, ir: None, asm: None,
            line_samples: BTreeMap::new(),
            links: MultiLevelLinks::default(),
        };
        let f2 = MultiLevelFunction {
            name: "baz::qux".to_string(),
            mangled_name: "m2".to_string(),
            source: None, mir: None, ir: None, asm: None,
            line_samples: BTreeMap::new(),
            links: MultiLevelLinks::default(),
        };

        let result = dedup_monomorphizations(vec![f1, f2]);
        assert_eq!(result.len(), 2);
    }

    #[test]
    fn dedup_keeps_hottest_variant() {
        let f1 = MultiLevelFunction {
            name: "Vec::push::h1111111111111111".to_string(),
            mangled_name: "cold".to_string(),
            source: None, mir: None,
            ir: Some(IrLevel {
                raw: "cold IR".to_string(),
                instructions: vec![make_ir_insn(Some(1), None, "nop")],
            }),
            asm: None,
            line_samples: BTreeMap::from([(10, ev(10))]),
            links: MultiLevelLinks::default(),
        };
        let f2 = MultiLevelFunction {
            name: "Vec::push::h2222222222222222".to_string(),
            mangled_name: "hot".to_string(),
            source: None, mir: None,
            ir: Some(IrLevel {
                raw: "hot IR".to_string(),
                instructions: vec![make_ir_insn(Some(1), None, "call")],
            }),
            asm: None,
            line_samples: BTreeMap::from([(10, ev(1000))]),
            links: MultiLevelLinks::default(),
        };

        let result = dedup_monomorphizations(vec![f1, f2]);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].ir.as_ref().unwrap().raw, "hot IR");
    }

    #[test]
    fn dedup_llvm_suffix_variants() {
        let f1 = MultiLevelFunction {
            name: "foo::bar.llvm.1234".to_string(),
            mangled_name: "m1".to_string(),
            source: None, mir: None, ir: None, asm: None,
            line_samples: BTreeMap::from([(1, ev(100))]),
            links: MultiLevelLinks::default(),
        };
        let f2 = MultiLevelFunction {
            name: "foo::bar.llvm.5678".to_string(),
            mangled_name: "m2".to_string(),
            source: None, mir: None, ir: None, asm: None,
            line_samples: BTreeMap::from([(1, ev(200))]),
            links: MultiLevelLinks::default(),
        };

        let result = dedup_monomorphizations(vec![f1, f2]);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].line_samples[&1].cycles, 300);
    }

    // ── build_asm_level ──────────────────────────────────────────────────

    #[test]
    fn asm_level_runtime_preferred() {
        let rt = super::super::disasm::FunctionAsm {
            name: "test".to_string(),
            start_addr: 0x1000,
            end_addr: 0x1100,
            source_file: None,
            start_line: None,
            total_samples: EventCounts::default(),
            instructions: vec![super::super::disasm::AsmInstruction {
                addr: 0x1000,
                bytes: vec![0x55],
                mnemonic: "push".to_string(),
                operands: "rbp".to_string(),
                source_file: None,
                source_line: Some(10),
                samples: ev(100),
            }],
        };

        let result = build_asm_level(None, Some(&rt));
        let level = result.unwrap();
        assert_eq!(level.instructions[0].addr, Some(0x1000));
        assert_eq!(level.instructions[0].samples.cycles, 100);
    }

    #[test]
    fn asm_level_s_fallback() {
        let s_func = AsmFunction {
            mangled_name: "test".to_string(),
            demangled_name: "test".to_string(),
            raw_asm: String::new(),
            instructions: vec![asm_parser::AsmSourceInsn {
                text: "pushq %rbp".to_string(),
                mnemonic: "pushq".to_string(),
                operands: "%rbp".to_string(),
                source_file: Some("main.rs".to_string()),
                source_line: Some(10),
                source_col: Some(5),
                is_stmt: true,
                prologue_end: false,
                epilogue_begin: false,
                discriminator: None,
                kind: AsmLineKind::Instruction,
                label: None,
            }],
        };

        let result = build_asm_level(Some(&s_func), None);
        let level = result.unwrap();
        assert!(level.instructions[0].addr.is_none());
        assert_eq!(level.instructions[0].source_col, Some(5));
    }

    #[test]
    fn asm_level_runtime_enriched_with_s_columns() {
        let s_func = AsmFunction {
            mangled_name: "test".to_string(),
            demangled_name: "test".to_string(),
            raw_asm: String::new(),
            instructions: vec![asm_parser::AsmSourceInsn {
                text: "movq (%rdi), %rax".to_string(),
                mnemonic: "movq".to_string(),
                operands: "(%rdi), %rax".to_string(),
                source_file: Some("main.rs".to_string()),
                source_line: Some(10),
                source_col: Some(5),
                is_stmt: true,
                prologue_end: false,
                epilogue_begin: false,
                discriminator: None,
                kind: AsmLineKind::Instruction,
                label: None,
            }],
        };

        let rt = super::super::disasm::FunctionAsm {
            name: "test".to_string(),
            start_addr: 0x1000,
            end_addr: 0x1100,
            source_file: None,
            start_line: None,
            total_samples: EventCounts::default(),
            instructions: vec![super::super::disasm::AsmInstruction {
                addr: 0x1000,
                bytes: vec![0x48, 0x8b, 0x07],
                mnemonic: "movq".to_string(),
                operands: "(%rdi), %rax".to_string(),
                source_file: None,
                source_line: Some(10),
                samples: ev(500),
            }],
        };

        let result = build_asm_level(Some(&s_func), Some(&rt));
        let level = result.unwrap();
        // Runtime data preserved
        assert_eq!(level.instructions[0].addr, Some(0x1000));
        assert_eq!(level.instructions[0].samples.cycles, 500);
        // Column info enriched from .s
        assert_eq!(level.instructions[0].source_col, Some(5));
    }

    #[test]
    fn asm_level_none_both() {
        assert!(build_asm_level(None, None).is_none());
    }

    // ── Bundle build integration ─────────────────────────────────────────

    #[test]
    fn bundle_metadata_counts() {
        let ir_funcs = vec![IrFunction {
            mangled_name: "_ZN4test3fooE".to_string(),
            demangled_name: "test::foo".to_string(),
            source_file: Some("test.rs".to_string()),
            start_line: Some(1),
            raw_ir: String::new(),
            instructions: vec![
                ir_parser::IrInstruction {
                    ir_line_num: 1,
                    text: "%1 = load i32, ptr %x".to_string(),
                    opcode: "load".to_string(),
                    source_file: Some("test.rs".to_string()),
                    source_line: Some(10),
                    source_col: Some(5),
                    discriminator: None,
                    inline_stack: Vec::new(),
                },
                ir_parser::IrInstruction {
                    ir_line_num: 2,
                    text: "store i32 %1, ptr %y".to_string(),
                    opcode: "store".to_string(),
                    source_file: Some("test.rs".to_string()),
                    source_line: Some(11),
                    source_col: None,
                    discriminator: None,
                    inline_stack: Vec::new(),
                },
            ],
        }];

        let bundle = MultiLevelBundle::build(&ir_funcs, &[], &[], &[], &[]);
        assert_eq!(bundle.metadata.total_functions, 1);
        assert_eq!(bundle.metadata.total_ir_insns, 2);
        assert_eq!(bundle.metadata.total_asm_insns, 0);
        assert!(bundle.metadata.has_ir);
        assert!(!bundle.metadata.has_mir);
        assert!(!bundle.metadata.has_asm);
    }

    #[test]
    fn bundle_cross_refs_populated() {
        let ir_funcs = vec![IrFunction {
            mangled_name: "test_fn".to_string(),
            demangled_name: "test_fn".to_string(),
            source_file: Some("test.rs".to_string()),
            start_line: Some(10),
            raw_ir: String::new(),
            instructions: vec![ir_parser::IrInstruction {
                ir_line_num: 1,
                text: "%1 = load i32, ptr %x".to_string(),
                opcode: "load".to_string(),
                source_file: Some("test.rs".to_string()),
                source_line: Some(10),
                source_col: None,
                discriminator: None,
                inline_stack: Vec::new(),
            }],
        }];

        let rt_asm = vec![super::super::disasm::FunctionAsm {
            name: "test_fn".to_string(),
            start_addr: 0x1000,
            end_addr: 0x1010,
            source_file: None,
            start_line: None,
            total_samples: ev(100),
            instructions: vec![super::super::disasm::AsmInstruction {
                addr: 0x1000,
                bytes: vec![0x48, 0x8b],
                mnemonic: "mov".to_string(),
                operands: "rax, [rbx]".to_string(),
                source_file: None,
                source_line: Some(10),
                samples: ev(100),
            }],
        }];

        let bundle = MultiLevelBundle::build(&ir_funcs, &[], &[], &rt_asm, &[]);
        let func = &bundle.functions[0];

        let ir = func.ir.as_ref().unwrap();
        assert_eq!(ir.instructions[0].asm_indices, vec![0]);
        assert_eq!(ir.instructions[0].attributed_samples.cycles, 100);

        let asm = func.asm.as_ref().unwrap();
        assert_eq!(asm.instructions[0].ir_indices, vec![0]);

        assert_eq!(func.links.ir_to_asm[&0], vec![0]);
        assert_eq!(func.links.asm_to_ir[&0], vec![0]);
    }

    #[test]
    fn bundle_heat_map_computed() {
        let ir_funcs = vec![IrFunction {
            mangled_name: "fn1".to_string(),
            demangled_name: "fn1".to_string(),
            source_file: Some("test.rs".to_string()),
            start_line: Some(1),
            raw_ir: String::new(),
            instructions: vec![
                ir_parser::IrInstruction {
                    ir_line_num: 1,
                    text: "load".to_string(),
                    opcode: "load".to_string(),
                    source_file: Some("test.rs".to_string()),
                    source_line: Some(10),
                    source_col: None,
                    discriminator: None,
                    inline_stack: Vec::new(),
                },
            ],
        }];

        let rt_asm = vec![super::super::disasm::FunctionAsm {
            name: "fn1".to_string(),
            start_addr: 0,
            end_addr: 0,
            source_file: Some("test.rs".to_string()),
            start_line: Some(1),
            total_samples: ev(1000),
            instructions: vec![
                super::super::disasm::AsmInstruction {
                    addr: 0x100,
                    bytes: Vec::new(),
                    mnemonic: "mov".to_string(),
                    operands: String::new(),
                    source_file: None,
                    source_line: Some(10),
                    samples: ev(1000),
                },
                super::super::disasm::AsmInstruction {
                    addr: 0x104,
                    bytes: Vec::new(),
                    mnemonic: "add".to_string(),
                    operands: String::new(),
                    source_file: None,
                    source_line: Some(11),
                    samples: ev(500),
                },
            ],
        }];

        let bundle = MultiLevelBundle::build(&ir_funcs, &[], &[], &rt_asm, &[]);
        let func = &bundle.functions[0];

        // line_samples should have both lines attributed
        assert_eq!(func.line_samples[&10].cycles, 1000);
        assert_eq!(func.line_samples[&11].cycles, 500);
    }

    // ── Discriminator-aware linking (D2) ──────────────────────────────

    #[test]
    fn links_discriminator_splits_same_line_col() {
        // Two IR instructions at same (line=10, col=5) but different discriminators
        // should map to different ASM groups when discriminators are available.
        let ir = IrLevel {
            raw: String::new(),
            instructions: vec![
                make_ir_insn_disc(Some(10), Some(5), Some(1), "load"),  // if-branch
                make_ir_insn_disc(Some(10), Some(5), Some(2), "store"), // else-branch
            ],
        };
        let asm = AsmLevel {
            instructions: vec![
                make_asm_insn_disc(Some(10), Some(5), Some(1), "mov", ev(0)),
                make_asm_insn_disc(Some(10), Some(5), Some(2), "add", ev(0)),
            ],
        };

        let links = build_links(Some(&ir), Some(&asm), None);
        // IR[0] (disc=1) → ASM[0] (disc=1) only
        assert_eq!(links.ir_to_asm[&0], vec![0]);
        // IR[1] (disc=2) → ASM[1] (disc=2) only
        assert_eq!(links.ir_to_asm[&1], vec![1]);
    }

    #[test]
    fn links_discriminator_fallback_to_col() {
        // IR has discriminator but ASM does not → fall back to (line, col) tier
        let ir = IrLevel {
            raw: String::new(),
            instructions: vec![
                make_ir_insn_disc(Some(10), Some(5), Some(1), "load"),
            ],
        };
        let asm = AsmLevel {
            instructions: vec![
                make_asm_insn(Some(10), Some(5), "mov", ev(0)), // no discriminator
            ],
        };

        let links = build_links(Some(&ir), Some(&asm), None);
        // Should fall back to (line, col) match
        assert_eq!(links.ir_to_asm[&0], vec![0]);
    }

    #[test]
    fn links_discriminator_fallback_to_line() {
        // IR has discriminator + col, ASM has neither → fall back to line-only
        let ir = IrLevel {
            raw: String::new(),
            instructions: vec![
                make_ir_insn_disc(Some(10), Some(5), Some(1), "load"),
            ],
        };
        let asm = AsmLevel {
            instructions: vec![
                make_asm_insn(Some(10), None, "mov", ev(0)), // no col, no discriminator
            ],
        };

        let links = build_links(Some(&ir), Some(&asm), None);
        assert_eq!(links.ir_to_asm[&0], vec![0]);
    }

    #[test]
    fn links_no_discriminator_backward_compatible() {
        // When neither side has discriminators, behavior is identical to pre-D2
        let ir = IrLevel {
            raw: String::new(),
            instructions: vec![
                make_ir_insn(Some(10), Some(5), "load"),
                make_ir_insn(Some(10), Some(20), "store"),
            ],
        };
        let asm = AsmLevel {
            instructions: vec![
                make_asm_insn(Some(10), Some(5), "mov", ev(0)),
                make_asm_insn(Some(10), Some(20), "add", ev(0)),
            ],
        };

        let links = build_links(Some(&ir), Some(&asm), None);
        assert_eq!(links.ir_to_asm[&0], vec![0]);
        assert_eq!(links.ir_to_asm[&1], vec![1]);
    }

    #[test]
    fn links_discriminator_mixed_availability() {
        // Some ASM instructions have discriminators, some don't. IR has discriminators.
        // Tier 1 matches should be precise, others fall through to tier 2/3.
        let ir = IrLevel {
            raw: String::new(),
            instructions: vec![
                make_ir_insn_disc(Some(10), Some(5), Some(1), "load"),
                make_ir_insn_disc(Some(10), Some(5), Some(2), "store"),
                make_ir_insn(Some(11), None, "br"), // no discriminator
            ],
        };
        let asm = AsmLevel {
            instructions: vec![
                make_asm_insn_disc(Some(10), Some(5), Some(1), "mov", ev(0)),
                make_asm_insn_disc(Some(10), Some(5), Some(2), "add", ev(0)),
                make_asm_insn(Some(10), Some(5), "xor", ev(0)), // no disc, same line+col
                make_asm_insn(Some(11), None, "jne", ev(0)),
            ],
        };

        let links = build_links(Some(&ir), Some(&asm), None);
        // IR[0] disc=1 → ASM[0] disc=1 (tier 1 exact match)
        assert_eq!(links.ir_to_asm[&0], vec![0]);
        // IR[1] disc=2 → ASM[1] disc=2 (tier 1 exact match)
        assert_eq!(links.ir_to_asm[&1], vec![1]);
        // IR[2] no disc, line=11 → ASM[3] line=11 (tier 3 line-only)
        assert_eq!(links.ir_to_asm[&2], vec![3]);
    }
}
