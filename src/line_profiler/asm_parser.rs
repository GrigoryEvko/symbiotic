//! Assembly parser — extract functions and source mappings from `.s` files.
//!
//! Parses `.s` files emitted by `rustc --emit=asm` (or `RUSTFLAGS="--emit=asm"`).
//! Extracts function boundaries, per-instruction `.loc` source annotations, and
//! the `.file` table for resolving file IDs to paths.
//!
//! The `.loc` directives in the `.s` file come from the same `!dbg` metadata
//! as the LLVM IR, so they can be correlated via `(file, line, col)`.

use hashbrown::HashMap;
use std::collections::BTreeMap;

// ─── Output types ─────────────────────────────────────────────────────────────

/// A parsed assembly function with source-annotated instructions.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct AsmFunction {
    /// Mangled symbol name
    pub mangled_name: String,
    /// Demangled name
    pub demangled_name: String,
    /// Instructions with source annotations
    pub instructions: Vec<AsmSourceInsn>,
    /// Raw assembly text of the entire function
    pub raw_asm: String,
}

/// A single assembly instruction with source annotation.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct AsmSourceInsn {
    /// Full instruction text (e.g., `vmovsd (%rdi), %xmm0`)
    pub text: String,
    /// Mnemonic (e.g., `vmovsd`)
    pub mnemonic: String,
    /// Source file (from `.loc` → `.file` table)
    pub source_file: Option<String>,
    /// Source line
    pub source_line: Option<u32>,
    /// Source column
    pub source_col: Option<u32>,
    /// What kind of line this is
    pub kind: AsmLineKind,
}

/// Classification of assembly lines.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AsmLineKind {
    Instruction,
    Label,
    Directive,
    Comment,
}

// ─── Public API ───────────────────────────────────────────────────────────────

/// Parse a `.s` file and extract all functions with source mappings.
pub fn parse_asm(source: &str) -> Vec<AsmFunction> {
    let lines: Vec<&str> = source.lines().collect();

    // Phase 1: Build file table from `.file` directives
    let file_table = build_file_table(&lines);

    // Phase 2: Extract functions
    extract_functions(&lines, &file_table)
}

/// Parse a `.s` file from disk.
pub fn parse_asm_file(path: &std::path::Path) -> std::io::Result<Vec<AsmFunction>> {
    let source = std::fs::read_to_string(path)?;
    Ok(parse_asm(&source))
}

// ─── File table ───────────────────────────────────────────────────────────────

/// Build the file table from `.file` directives.
///
/// DWARF 5 format: `.file <fileno> "<directory>" "<filename>"`
/// DWARF 4 format: `.file <fileno> "<filename>"`
fn build_file_table(lines: &[&str]) -> HashMap<u32, String> {
    let mut table = HashMap::new();

    for line in lines {
        let trimmed = line.trim();
        if !trimmed.starts_with(".file") {
            continue;
        }

        // Skip `.file "foo.c"` (compilation unit file, no number)
        let rest = trimmed[5..].trim_start();
        let first_char = rest.chars().next().unwrap_or(' ');
        if !first_char.is_ascii_digit() {
            continue;
        }

        // Parse file number
        let num_end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        let file_no: u32 = match rest[..num_end].parse() {
            Ok(n) => n,
            Err(_) => continue,
        };

        let after_num = rest[num_end..].trim_start();

        // Extract quoted strings
        let strings = extract_quoted_strings(after_num);

        let path = match strings.len() {
            1 => strings[0].to_string(),
            2 => {
                let dir = strings[0];
                let file = strings[1];
                if file.starts_with('/') {
                    file.to_string()
                } else if dir.is_empty() {
                    file.to_string()
                } else {
                    format!("{}/{}", dir, file)
                }
            }
            _ => continue,
        };

        table.insert(file_no, path);
    }

    table
}

/// Extract quoted strings from a line (handles basic escaping).
fn extract_quoted_strings(s: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let mut pos = 0;
    let bytes = s.as_bytes();

    while pos < bytes.len() {
        if bytes[pos] == b'"' {
            let start = pos + 1;
            pos = start;
            while pos < bytes.len() {
                if bytes[pos] == b'\\' && pos + 1 < bytes.len() {
                    pos += 2; // skip escaped char
                } else if bytes[pos] == b'"' {
                    result.push(&s[start..pos]);
                    pos += 1;
                    break;
                } else {
                    pos += 1;
                }
            }
        } else {
            pos += 1;
        }
    }

    result
}

// ─── Function extraction ──────────────────────────────────────────────────────

/// Tracking state during function parsing.
struct LocState {
    file_no: u32,
    line: u32,
    col: u32,
}

fn extract_functions(lines: &[&str], file_table: &HashMap<u32, String>) -> Vec<AsmFunction> {
    let mut functions = Vec::new();
    let mut current_func: Option<(String, Vec<AsmSourceInsn>, Vec<&str>)> = None;
    let mut current_loc: Option<LocState> = None;

    for line in lines {
        let trimmed = line.trim();

        // Track `.loc` directives: `.loc <fileno> <line> [<col>]`
        if trimmed.starts_with(".loc") && !trimmed.starts_with(".local") {
            if let Some(loc) = parse_loc_directive(trimmed) {
                current_loc = Some(loc);
            }
            continue;
        }

        // Detect function start: `.type <name>,@function` or label matching
        if trimmed.starts_with(".type") && trimmed.contains("@function") {
            // Extract function name
            if let Some(name) = extract_type_name(trimmed) {
                // Emit previous function if any
                if let Some((prev_name, prev_insns, prev_raw)) = current_func.take() {
                    emit_function(&mut functions, prev_name, prev_insns, prev_raw);
                }
                current_func = Some((name, Vec::new(), Vec::new()));
                current_loc = None;
            }
            continue;
        }

        // Detect function end: `.Lfunc_end` or `.size`
        if trimmed.starts_with(".Lfunc_end") || trimmed.starts_with(".cfi_endproc") {
            if let Some((name, insns, raw)) = current_func.take() {
                emit_function(&mut functions, name, insns, raw);
            }
            current_loc = None;
            continue;
        }

        // Inside a function — classify and record the line
        if let Some((_, ref mut insns, ref mut raw_lines)) = current_func {
            raw_lines.push(line);

            let classified = classify_asm_line(trimmed);

            // Resolve source location from current .loc state
            let (src_file, src_line, src_col) = current_loc
                .as_ref()
                .map(|loc| {
                    let file = file_table.get(&loc.file_no).cloned();
                    (file, Some(loc.line), Some(loc.col))
                })
                .unwrap_or((None, None, None));

            let mnemonic = if classified == AsmLineKind::Instruction {
                extract_mnemonic(trimmed).unwrap_or_default()
            } else {
                String::new()
            };

            insns.push(AsmSourceInsn {
                text: trimmed.to_string(),
                mnemonic,
                source_file: src_file,
                source_line: src_line,
                source_col: src_col,
                kind: classified,
            });
        }
    }

    // Emit final function
    if let Some((name, insns, raw)) = current_func {
        emit_function(&mut functions, name, insns, raw);
    }

    functions
}

fn emit_function(
    functions: &mut Vec<AsmFunction>,
    mangled_name: String,
    instructions: Vec<AsmSourceInsn>,
    raw_lines: Vec<&str>,
) {
    if instructions.is_empty() {
        return;
    }

    let demangled_name = demangle_rust(&mangled_name);
    let raw_asm = raw_lines.join("\n");

    functions.push(AsmFunction {
        mangled_name,
        demangled_name,
        instructions,
        raw_asm,
    });
}

/// Parse `.loc <fileno> <line> [<col>] [options...]`.
fn parse_loc_directive(line: &str) -> Option<LocState> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 3 || parts[0] != ".loc" {
        return None;
    }

    let file_no: u32 = parts[1].parse().ok()?;
    let line_no: u32 = parts[2].parse().ok()?;
    let col: u32 = parts.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);

    Some(LocState {
        file_no,
        line: line_no,
        col,
    })
}

/// Extract function name from `.type <name>,@function`.
fn extract_type_name(line: &str) -> Option<String> {
    let after_type = line.strip_prefix(".type")?.trim_start();
    let comma_pos = after_type.find(',')?;
    let name = after_type[..comma_pos].trim();
    if name.is_empty() {
        return None;
    }
    Some(name.to_string())
}

/// Classify an assembly line.
fn classify_asm_line(trimmed: &str) -> AsmLineKind {
    if trimmed.is_empty() {
        return AsmLineKind::Comment;
    }
    if trimmed.starts_with('#') || trimmed.starts_with(';') {
        return AsmLineKind::Comment;
    }
    if trimmed.starts_with('.') {
        return AsmLineKind::Directive;
    }
    if trimmed.ends_with(':') {
        return AsmLineKind::Label;
    }
    AsmLineKind::Instruction
}

/// Extract the mnemonic from an instruction line.
fn extract_mnemonic(line: &str) -> Option<String> {
    let word = line.split_whitespace().next()?;
    // Filter out labels ending with ':'
    if word.ends_with(':') {
        return None;
    }
    Some(word.to_string())
}

/// Demangle a Rust symbol name.
fn demangle_rust(mangled: &str) -> String {
    #[cfg(feature = "disasm")]
    {
        rustc_demangle::demangle(mangled).to_string()
    }
    #[cfg(not(feature = "disasm"))]
    {
        mangled.to_string()
    }
}

// ─── Utility: index by source line ────────────────────────────────────────────

/// Build an index from source line → instruction indices for a function.
pub fn index_by_source_line(func: &AsmFunction) -> BTreeMap<u32, Vec<usize>> {
    let mut index: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (i, insn) in func.instructions.iter().enumerate() {
        if insn.kind == AsmLineKind::Instruction {
            if let Some(line) = insn.source_line {
                index.entry(line).or_default().push(i);
            }
        }
    }
    index
}
