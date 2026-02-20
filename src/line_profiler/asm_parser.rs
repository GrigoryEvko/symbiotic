//! Assembly parser — extract functions and source mappings from `.s` files.
//!
//! Parses `.s` files emitted by `rustc --emit=asm` (or `RUSTFLAGS="--emit=asm"`).
//! Extracts function boundaries, per-instruction `.loc` source annotations, and
//! the `.file` table for resolving file IDs to paths.
//!
//! The `.loc` directives in the `.s` file come from the same `!dbg` metadata
//! as the LLVM IR, so they can be correlated via `(file, line, col)`.
//!
//! ## `.loc` directive format (DWARF)
//!
//! ```text
//! .loc fileno lineno [column] [options...]
//! ```
//!
//! Options include:
//! - `is_stmt <0|1>` — whether this is a statement boundary (default 1)
//! - `prologue_end` — marks the first instruction after the function prologue
//! - `epilogue_begin` — marks the start of the function epilogue
//! - `isa <value>` — instruction set architecture selector
//! - `discriminator <value>` — DWARF discriminator for same-line branches
//!
//! ## `.file` directive format
//!
//! DWARF 4: `.file <fileno> "<filename>"`
//! DWARF 5: `.file <fileno> "<directory>" "<filename>" [md5 0x...]`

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
    /// Full instruction text (e.g., `movq (%rdi), %rax` or `label: movq ...`)
    pub text: String,
    /// Mnemonic (e.g., `movq`). Includes prefix for prefixed instructions
    /// (e.g., `lock addq`).
    pub mnemonic: String,
    /// Operands text without mnemonic (e.g., `(%rdi), %rax`).
    /// Empty for instructions without operands (e.g., `retq`).
    #[serde(default)]
    pub operands: String,
    /// Source file (from `.loc` -> `.file` table)
    pub source_file: Option<String>,
    /// Source line
    pub source_line: Option<u32>,
    /// Source column. `None` when `.loc` had no column argument or column was 0
    /// (DWARF column 0 means "unknown"). `Some(n)` for explicit non-zero columns.
    /// This distinction is critical for column-aware correlation in multi_level.rs.
    pub source_col: Option<u32>,
    /// Whether this instruction is a DWARF statement boundary (is_stmt=1).
    /// When false, the instruction is a continuation of the previous statement
    /// (e.g., second part of a multi-instruction expression). Defaults to true.
    #[serde(default = "default_true")]
    pub is_stmt: bool,
    /// Whether this instruction is immediately after the function prologue.
    #[serde(default)]
    pub prologue_end: bool,
    /// Whether this instruction begins the function epilogue.
    #[serde(default)]
    pub epilogue_begin: bool,
    /// DWARF discriminator for same-line branch disambiguation.
    #[serde(default)]
    pub discriminator: Option<u32>,
    /// What kind of line this is
    pub kind: AsmLineKind,
    /// Label on this line, if the line has format `label: instruction`.
    #[serde(default)]
    pub label: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Classification of assembly lines.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AsmLineKind {
    /// An executable instruction (mov, add, call, etc.)
    Instruction,
    /// A label (basic block, jump target, function entry)
    Label,
    /// An assembler directive (.cfi_*, .p2align, .section, etc.)
    Directive,
    /// A comment line (# or ;) or empty/whitespace-only line
    Comment,
    /// A label followed by an instruction on the same line
    LabelledInstruction,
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
/// DWARF 5 format: `.file <fileno> "<directory>" "<filename>" [md5 0x...]`
/// DWARF 4 format: `.file <fileno> "<filename>"`
fn build_file_table(lines: &[&str]) -> HashMap<u32, String> {
    let mut table = HashMap::new();

    for line in lines {
        let trimmed = line.trim();

        // Must be `.file` followed by whitespace (not `.filename`, `.file_table`, etc.)
        let rest = match trimmed.strip_prefix(".file") {
            Some(r) if r.starts_with(|c: char| c.is_ascii_whitespace()) => r.trim_start(),
            _ => continue,
        };

        // First token after `.file ` must be a digit (skip `.file "foo.c"`)
        if !rest.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }

        // Parse file number
        let num_end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        let file_no: u32 = match rest[..num_end].parse() {
            Ok(n) => n,
            Err(_) => continue,
        };

        let after_num = rest[num_end..].trim_start();

        // Extract quoted strings (ignores unquoted tokens like `md5 0x...`)
        let strings = extract_quoted_strings(after_num);

        let path = match strings.len() {
            1 => unescape_asm_string(strings[0]),
            2 => {
                let dir = unescape_asm_string(strings[0]);
                let file = unescape_asm_string(strings[1]);
                if file.starts_with('/') {
                    file
                } else if dir.is_empty() {
                    file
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

/// Extract quoted strings from a line (handles escape sequences).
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

/// Unescape assembler string escapes (backslash sequences).
///
/// Handles `\\` -> `\`, `\"` -> `"`, and octal escapes `\NNN`.
/// Returns the input unchanged if no escapes are present (zero-alloc fast path).
fn unescape_asm_string(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }

    let mut result = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'\\' => {
                    result.push('\\');
                    i += 2;
                }
                b'"' => {
                    result.push('"');
                    i += 2;
                }
                b'n' => {
                    result.push('\n');
                    i += 2;
                }
                b't' => {
                    result.push('\t');
                    i += 2;
                }
                // Octal escape: \NNN (1-3 octal digits)
                d if (b'0'..=b'7').contains(&d) => {
                    let start = i + 1;
                    let mut end = start;
                    while end < bytes.len()
                        && end < start + 3
                        && (b'0'..=b'7').contains(&bytes[end])
                    {
                        end += 1;
                    }
                    if let Ok(val) = u8::from_str_radix(&s[start..end], 8) {
                        result.push(val as char);
                    }
                    i = end;
                }
                _ => {
                    // Unknown escape — preserve as-is
                    result.push('\\');
                    result.push(bytes[i + 1] as char);
                    i += 2;
                }
            }
        } else {
            result.push(bytes[i] as char);
            i += 1;
        }
    }

    result
}

// ─── Function extraction ──────────────────────────────────────────────────────

/// Tracking state during function parsing from `.loc` directives.
struct LocState {
    file_no: u32,
    line: u32,
    /// `None` when `.loc` had no column argument or column was 0 (DWARF "unknown").
    /// `Some(n)` for explicit non-zero columns. This distinction matters for
    /// column-aware correlation in multi_level.rs (X1).
    col: Option<u32>,
    /// Whether this is a statement boundary (DWARF is_stmt). Default true.
    is_stmt: bool,
    /// First instruction after function prologue.
    prologue_end: bool,
    /// Start of function epilogue.
    epilogue_begin: bool,
    /// DWARF discriminator for same-line branch disambiguation.
    discriminator: Option<u32>,
}

fn extract_functions(lines: &[&str], file_table: &HashMap<u32, String>) -> Vec<AsmFunction> {
    let mut functions = Vec::new();
    let mut current_func: Option<(String, Vec<AsmSourceInsn>, Vec<&str>)> = None;
    let mut current_loc: Option<LocState> = None;

    for line in lines {
        let trimmed = line.trim();

        // Track `.loc` directives globally (they set state for subsequent instructions)
        if is_loc_directive(trimmed) {
            if let Some(loc) = parse_loc_directive(trimmed) {
                current_loc = Some(loc);
            }
            continue;
        }

        // Detect function start: `.type <name>,@function`
        if trimmed.starts_with(".type") && trimmed.contains("@function") {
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

        // Detect function end: `.Lfunc_end` or `.cfi_endproc`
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

            // Skip .cfi_* directives — stack unwinding metadata, not code
            if trimmed.starts_with(".cfi_") {
                continue;
            }

            let (classified, label, insn_text) = classify_and_split(trimmed);

            // Skip pure directives (.p2align, .section, .globl, etc.)
            if classified == AsmLineKind::Directive || classified == AsmLineKind::Comment {
                continue;
            }

            // Resolve source location from current .loc state
            let (src_file, src_line, src_col, is_stmt, prologue_end, epilogue_begin, discriminator) =
                current_loc
                    .as_ref()
                    .map(|loc| {
                        let file = file_table.get(&loc.file_no).cloned();
                        (
                            file,
                            Some(loc.line),
                            loc.col,
                            loc.is_stmt,
                            loc.prologue_end,
                            loc.epilogue_begin,
                            loc.discriminator,
                        )
                    })
                    .unwrap_or((None, None, None, true, false, false, None));

            // Clear one-shot flags after consumption by the first instruction
            if let Some(ref mut loc) = current_loc {
                loc.prologue_end = false;
                loc.epilogue_begin = false;
            }

            // Extract mnemonic and operands separately
            let effective_text = insn_text.unwrap_or(trimmed);
            let (mnemonic, operands) = if classified == AsmLineKind::Instruction
                || classified == AsmLineKind::LabelledInstruction
            {
                extract_mnemonic_and_operands(effective_text)
            } else {
                (String::new(), String::new())
            };

            insns.push(AsmSourceInsn {
                text: trimmed.to_string(),
                mnemonic,
                operands,
                source_file: src_file,
                source_line: src_line,
                source_col: src_col,
                is_stmt,
                prologue_end,
                epilogue_begin,
                discriminator,
                kind: classified,
                label: label.map(String::from),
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

/// Check if a line is a `.loc` directive (not `.local`, `.loc_list`, etc.)
fn is_loc_directive(trimmed: &str) -> bool {
    if !trimmed.starts_with(".loc") {
        return false;
    }
    // Must be `.loc` followed by whitespace (not `.local`, `.loc_list`, etc.)
    let after = &trimmed[4..];
    after.is_empty() || after.starts_with(|c: char| c.is_ascii_whitespace())
}

/// Parse `.loc <fileno> <line> [<col>] [options...]`.
///
/// DWARF `.loc` options:
/// - `is_stmt <0|1>` — statement boundary marker (default 1)
/// - `prologue_end` — first instruction after prologue
/// - `epilogue_begin` — start of epilogue
/// - `discriminator <N>` — disambiguate same-line branches
/// - `isa <N>` — instruction set architecture (ignored)
/// - `basic_block` — basic block boundary (deprecated, ignored)
fn parse_loc_directive(line: &str) -> Option<LocState> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 3 || parts[0] != ".loc" {
        return None;
    }

    let file_no: u32 = parts[1].parse().ok()?;
    let line_no: u32 = parts[2].parse().ok()?;

    // Column: try parts[3]. If it parses as u32, it's a column value.
    // If not (e.g., "prologue_end", "is_stmt"), there's no column.
    // DWARF column 0 means "unknown column" — treat as None.
    let (col, options_start) = match parts.get(3) {
        Some(s) => match s.parse::<u32>() {
            Ok(0) => (None, 4),    // DWARF col=0 means "unknown"
            Ok(c) => (Some(c), 4), // explicit non-zero column
            Err(_) => (None, 3),   // not a number — it's an option keyword
        },
        None => (None, 3),
    };

    // Parse keyword options from remaining parts
    let mut is_stmt = true; // DWARF default
    let mut prologue_end = false;
    let mut epilogue_begin = false;
    let mut discriminator = None;

    let mut i = options_start;
    while i < parts.len() {
        match parts[i] {
            "is_stmt" => {
                if let Some(&val) = parts.get(i + 1) {
                    is_stmt = val != "0";
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "prologue_end" => {
                prologue_end = true;
                i += 1;
            }
            "epilogue_begin" => {
                epilogue_begin = true;
                i += 1;
            }
            "discriminator" => {
                if let Some(&val) = parts.get(i + 1) {
                    discriminator = val.parse().ok();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "isa" => {
                i += 2; // isa takes a value argument
            }
            "basic_block" => {
                i += 1; // deprecated flag, no argument
            }
            _ => {
                i += 1; // skip unknown tokens
            }
        }
    }

    Some(LocState {
        file_no,
        line: line_no,
        col,
        is_stmt,
        prologue_end,
        epilogue_begin,
        discriminator,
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

/// Classify an assembly line, handling the label+instruction-on-same-line case.
///
/// Returns `(kind, optional_label, optional_instruction_text)`.
/// When a label and instruction share a line (e.g., `.LBB0_1: movq %rax, %rbx`),
/// returns `LabelledInstruction` with both the label and instruction text split out.
fn classify_and_split(trimmed: &str) -> (AsmLineKind, Option<&str>, Option<&str>) {
    if trimmed.is_empty() {
        return (AsmLineKind::Comment, None, None);
    }
    if trimmed.starts_with('#') || trimmed.starts_with(';') {
        return (AsmLineKind::Comment, None, None);
    }

    // Check for labels BEFORE directives: labels like `.LBB0_1:` start with `.`
    // but are labels (not directives). The colon after a valid symbol distinguishes them.
    if let Some(colon_pos) = find_label_colon(trimmed) {
        let label = &trimmed[..colon_pos];
        let after_colon = trimmed[colon_pos + 1..].trim();

        // Strip trailing comment from the after-colon portion
        let after_colon = strip_trailing_comment(after_colon);

        if after_colon.is_empty() {
            // Pure label: `.LBB0_1:` or `.LBB0_1:  # comment`
            return (AsmLineKind::Label, Some(label), None);
        }

        // Label followed by a directive is still just a label
        if after_colon.starts_with('.') {
            return (AsmLineKind::Label, Some(label), None);
        }

        // Label followed by an instruction
        return (
            AsmLineKind::LabelledInstruction,
            Some(label),
            Some(after_colon),
        );
    }

    // Directives start with `.` — check AFTER labels since labels like `.LBB0_1:`
    // also start with `.` but were caught above by the colon check.
    if trimmed.starts_with('.') {
        return (AsmLineKind::Directive, None, None);
    }

    (AsmLineKind::Instruction, None, None)
}

/// Find the colon that terminates a label, distinguishing it from colons in
/// instruction operands (e.g., segment overrides `fs:`, memory references).
///
/// A valid label starts at the beginning of the line and consists of
/// alphanumeric, underscore, dot, or dollar-sign characters followed by `:`.
fn find_label_colon(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b':' {
            // Everything before must be a valid label character
            if i > 0
                && line[..i]
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'$')
            {
                return Some(i);
            }
            // If prefix isn't a valid label, this colon is part of an instruction
            return None;
        }
        // If we hit whitespace before any colon, there's no label on this line
        if b.is_ascii_whitespace() {
            return None;
        }
    }
    None
}

/// Strip trailing `#` or `;` comment from a line fragment.
fn strip_trailing_comment(s: &str) -> &str {
    if let Some(pos) = s.find('#') {
        return s[..pos].trim_end();
    }
    if let Some(pos) = s.find(';') {
        return s[..pos].trim_end();
    }
    s.trim_end()
}

/// Extract the mnemonic and operands from an instruction line.
///
/// Handles x86 prefix instructions (`lock addq`, `rep stosb`, `repne scasb`)
/// by combining prefix + opcode into the mnemonic.
///
/// Returns `(mnemonic, operands)` where operands is the text after the mnemonic,
/// matching the format from runtime disassembly in `disasm.rs`.
fn extract_mnemonic_and_operands(line: &str) -> (String, String) {
    let stripped = strip_trailing_comment(line).trim();
    if stripped.is_empty() {
        return (String::new(), String::new());
    }

    let first_space = stripped.find(|c: char| c.is_ascii_whitespace());
    let first_word = match first_space {
        Some(pos) => &stripped[..pos],
        None => return (stripped.to_string(), String::new()),
    };

    // Check for x86 prefix instructions
    if is_x86_prefix(first_word) {
        let rest_after_prefix = stripped[first_word.len()..].trim_start();
        // The actual opcode follows the prefix
        if let Some(space2) = rest_after_prefix.find(|c: char| c.is_ascii_whitespace()) {
            let opcode = &rest_after_prefix[..space2];
            let operands = rest_after_prefix[space2..].trim_start();
            return (format!("{} {}", first_word, opcode), operands.to_string());
        }
        // Prefix + opcode with no operands (e.g., `rep ret`)
        return (
            format!("{} {}", first_word, rest_after_prefix),
            String::new(),
        );
    }

    // Standard instruction: first word is mnemonic, rest is operands
    let operands = stripped[first_word.len()..].trim_start();
    (first_word.to_string(), operands.to_string())
}

/// Check if a word is an x86 instruction prefix.
fn is_x86_prefix(word: &str) -> bool {
    matches!(
        word,
        "lock" | "rep" | "repe" | "repz" | "repne" | "repnz" | "data16" | "addr32" | "rex64"
    )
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

/// Build an index from source line -> instruction indices for a function.
pub fn index_by_source_line(func: &AsmFunction) -> BTreeMap<u32, Vec<usize>> {
    let mut index: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (i, insn) in func.instructions.iter().enumerate() {
        if insn.kind == AsmLineKind::Instruction || insn.kind == AsmLineKind::LabelledInstruction {
            if let Some(line) = insn.source_line {
                index.entry(line).or_default().push(i);
            }
        }
    }
    index
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_file_table_dwarf4() {
        let lines = vec![
            "\t.file\t1 \"src/lib.rs\"",
            "\t.file\t2 \"src/main.rs\"",
        ];
        let table = build_file_table(&lines);
        assert_eq!(table.get(&1).unwrap(), "src/lib.rs");
        assert_eq!(table.get(&2).unwrap(), "src/main.rs");
    }

    #[test]
    fn test_file_table_dwarf5() {
        let lines = vec![
            "\t.file\t1 \"/home/user/project/src\" \"lib.rs\"",
            "\t.file\t2 \"\" \"src/main.rs\"",
        ];
        let table = build_file_table(&lines);
        assert_eq!(table.get(&1).unwrap(), "/home/user/project/src/lib.rs");
        assert_eq!(table.get(&2).unwrap(), "src/main.rs");
    }

    #[test]
    fn test_file_table_absolute_filename() {
        let lines = vec!["\t.file\t1 \"/usr/src\" \"/absolute/path/file.rs\""];
        let table = build_file_table(&lines);
        assert_eq!(table.get(&1).unwrap(), "/absolute/path/file.rs");
    }

    #[test]
    fn test_file_table_skips_compilation_unit() {
        let lines = vec!["\t.file\t\"example.cgu.0\""];
        let table = build_file_table(&lines);
        assert!(table.is_empty());
    }

    #[test]
    fn test_file_table_escaped_path() {
        let lines = vec!["\t.file\t1 \"path\\\\with\\\\backslashes\""];
        let table = build_file_table(&lines);
        assert_eq!(table.get(&1).unwrap(), "path\\with\\backslashes");
    }

    #[test]
    fn test_file_table_does_not_match_filename() {
        // `.filename` should NOT be treated as `.file`
        let lines = vec!["\t.filename\t\"foo.rs\""];
        let table = build_file_table(&lines);
        assert!(table.is_empty());
    }

    #[test]
    fn test_loc_basic() {
        let loc = parse_loc_directive(".loc 1 42 12").unwrap();
        assert_eq!(loc.file_no, 1);
        assert_eq!(loc.line, 42);
        assert_eq!(loc.col, Some(12));
        assert!(loc.is_stmt);
        assert!(!loc.prologue_end);
        assert!(!loc.epilogue_begin);
        assert!(loc.discriminator.is_none());
    }

    #[test]
    fn test_loc_no_column() {
        let loc = parse_loc_directive(".loc 1 42").unwrap();
        assert_eq!(loc.col, None);
    }

    #[test]
    fn test_loc_column_zero_is_none() {
        // DWARF column 0 means "unknown column"
        let loc = parse_loc_directive(".loc 1 42 0").unwrap();
        assert_eq!(loc.col, None);
    }

    #[test]
    fn test_loc_with_prologue_end() {
        let loc = parse_loc_directive(".loc 1 43 12 prologue_end").unwrap();
        assert_eq!(loc.col, Some(12));
        assert!(loc.prologue_end);
        assert!(loc.is_stmt);
    }

    #[test]
    fn test_loc_with_is_stmt_0() {
        let loc = parse_loc_directive(".loc 1 43 12 is_stmt 0").unwrap();
        assert_eq!(loc.col, Some(12));
        assert!(!loc.is_stmt);
    }

    #[test]
    fn test_loc_with_is_stmt_1() {
        let loc = parse_loc_directive(".loc 1 43 12 is_stmt 1").unwrap();
        assert!(loc.is_stmt);
    }

    #[test]
    fn test_loc_with_epilogue_begin() {
        let loc = parse_loc_directive(".loc 1 46 1 epilogue_begin").unwrap();
        assert!(loc.epilogue_begin);
    }

    #[test]
    fn test_loc_with_discriminator() {
        let loc = parse_loc_directive(".loc 1 50 8 discriminator 3").unwrap();
        assert_eq!(loc.discriminator, Some(3));
    }

    #[test]
    fn test_loc_options_without_column() {
        // `.loc 1 43 prologue_end` — "prologue_end" is NOT a column number
        let loc = parse_loc_directive(".loc 1 43 prologue_end").unwrap();
        assert_eq!(loc.col, None);
        assert!(loc.prologue_end);
    }

    #[test]
    fn test_loc_multiple_options() {
        let loc = parse_loc_directive(".loc 1 43 12 prologue_end is_stmt 1 discriminator 5")
            .unwrap();
        assert_eq!(loc.col, Some(12));
        assert!(loc.prologue_end);
        assert!(loc.is_stmt);
        assert_eq!(loc.discriminator, Some(5));
    }

    #[test]
    fn test_is_loc_directive() {
        assert!(is_loc_directive(".loc 1 42"));
        assert!(is_loc_directive(".loc 1 42 12 prologue_end"));
        assert!(!is_loc_directive(".local _ZN..."));
        assert!(!is_loc_directive(".loc_list ..."));
        assert!(!is_loc_directive(".location_info"));
    }

    #[test]
    fn test_classify_label() {
        let (kind, label, insn) = classify_and_split(".LBB0_1:");
        assert_eq!(kind, AsmLineKind::Label);
        assert_eq!(label, Some(".LBB0_1"));
        assert!(insn.is_none());
    }

    #[test]
    fn test_classify_label_with_comment() {
        let (kind, label, _) = classify_and_split(".LBB0_1: # =>This Inner Loop Header");
        assert_eq!(kind, AsmLineKind::Label);
        assert_eq!(label, Some(".LBB0_1"));
    }

    #[test]
    fn test_classify_labelled_instruction() {
        let (kind, label, insn) = classify_and_split(".LBB0_1: movq %rax, %rbx");
        assert_eq!(kind, AsmLineKind::LabelledInstruction);
        assert_eq!(label, Some(".LBB0_1"));
        assert_eq!(insn, Some("movq %rax, %rbx"));
    }

    #[test]
    fn test_classify_instruction() {
        let (kind, label, _) = classify_and_split("movq %rax, %rbx");
        assert_eq!(kind, AsmLineKind::Instruction);
        assert!(label.is_none());
    }

    #[test]
    fn test_classify_directive() {
        let (kind, _, _) = classify_and_split(".p2align 4");
        assert_eq!(kind, AsmLineKind::Directive);
    }

    #[test]
    fn test_classify_comment() {
        let (kind, _, _) = classify_and_split("# this is a comment");
        assert_eq!(kind, AsmLineKind::Comment);
    }

    #[test]
    fn test_classify_empty() {
        let (kind, _, _) = classify_and_split("");
        assert_eq!(kind, AsmLineKind::Comment);
    }

    #[test]
    fn test_extract_mnemonic_simple() {
        let (m, o) = extract_mnemonic_and_operands("movq %rax, %rbx");
        assert_eq!(m, "movq");
        assert_eq!(o, "%rax, %rbx");
    }

    #[test]
    fn test_extract_mnemonic_no_operands() {
        let (m, o) = extract_mnemonic_and_operands("retq");
        assert_eq!(m, "retq");
        assert_eq!(o, "");
    }

    #[test]
    fn test_extract_mnemonic_lock_prefix() {
        let (m, o) = extract_mnemonic_and_operands("lock addq $1, (%rdi)");
        assert_eq!(m, "lock addq");
        assert_eq!(o, "$1, (%rdi)");
    }

    #[test]
    fn test_extract_mnemonic_rep_prefix() {
        let (m, o) = extract_mnemonic_and_operands("rep stosb");
        assert_eq!(m, "rep stosb");
        assert_eq!(o, "");
    }

    #[test]
    fn test_extract_mnemonic_with_trailing_comment() {
        let (m, o) = extract_mnemonic_and_operands("addq %rax, %rbx # add values");
        assert_eq!(m, "addq");
        assert_eq!(o, "%rax, %rbx");
    }

    #[test]
    fn test_unescape_no_escapes() {
        assert_eq!(unescape_asm_string("hello"), "hello");
    }

    #[test]
    fn test_unescape_backslash() {
        assert_eq!(unescape_asm_string("path\\\\file"), "path\\file");
    }

    #[test]
    fn test_unescape_octal() {
        assert_eq!(unescape_asm_string("\\101"), "A"); // 0o101 = 65 = 'A'
    }

    #[test]
    fn test_extract_type_name() {
        let name =
            extract_type_name(".type _ZN7example12hot_function17h1234567890abcdefE,@function");
        assert_eq!(
            name.unwrap(),
            "_ZN7example12hot_function17h1234567890abcdefE"
        );
    }

    #[test]
    fn test_full_parse() {
        let asm = "\
\t.file\t\"example.e5a1b2c3-cgu.0\"
\t.file\t1 \"/home/user/project/src\" \"lib.rs\"
\t.file\t2 \"src/main.rs\"
\t.section\t.text._ZN7example12hot_function17h1234567890abcdefE,\"ax\",@progbits
\t.globl\t_ZN7example12hot_function17h1234567890abcdefE
\t.p2align\t4
\t.type\t_ZN7example12hot_function17h1234567890abcdefE,@function
_ZN7example12hot_function17h1234567890abcdefE:
.Lfunc_begin0:
\t.loc\t1 42 0
\t.cfi_startproc
\tpushq\t%rbp
\t.loc\t1 43 12 prologue_end
\tmovq\t(%rdi), %rax
\t.loc\t1 43 12 is_stmt 0
\tmovq\t8(%rdi), %rcx
\t.loc\t1 44 5 is_stmt 1
\taddq\t%rcx, %rax
\t.loc\t1 46 1 epilogue_begin
\tpopq\t%rbp
\tretq
.Lfunc_end0:
\t.size\t_ZN7example12hot_function17h1234567890abcdefE, .Lfunc_end0-.Lfunc_begin0
\t.cfi_endproc
";
        let functions = parse_asm(asm);
        assert_eq!(functions.len(), 1);

        let func = &functions[0];
        assert_eq!(
            func.mangled_name,
            "_ZN7example12hot_function17h1234567890abcdefE"
        );

        // Collect just the executable instructions
        let insns: Vec<_> = func
            .instructions
            .iter()
            .filter(|i| {
                i.kind == AsmLineKind::Instruction || i.kind == AsmLineKind::LabelledInstruction
            })
            .collect();

        // pushq, movq, movq, addq, popq, retq = 6 instructions
        assert_eq!(
            insns.len(),
            6,
            "Expected 6 instructions, got: {:?}",
            insns.iter().map(|i| &i.text).collect::<Vec<_>>()
        );

        // First instruction (pushq) — has .loc 1 42 0, col=0 -> None
        let pushq = &insns[0];
        assert_eq!(pushq.mnemonic, "pushq");
        assert_eq!(pushq.source_line, Some(42));
        assert_eq!(pushq.source_col, None); // col=0 means unknown

        // movq after prologue_end
        let movq = &insns[1];
        assert_eq!(movq.mnemonic, "movq");
        assert_eq!(movq.operands, "(%rdi), %rax");
        assert_eq!(
            movq.source_file.as_deref(),
            Some("/home/user/project/src/lib.rs")
        );
        assert_eq!(movq.source_line, Some(43));
        assert_eq!(movq.source_col, Some(12));
        assert!(movq.prologue_end);
        assert!(movq.is_stmt);

        // Second movq — is_stmt 0
        let movq2 = &insns[2];
        assert!(!movq2.is_stmt);
        assert_eq!(movq2.source_line, Some(43)); // same line

        // popq — epilogue_begin
        let popq = &insns[4];
        assert_eq!(popq.mnemonic, "popq");
        assert!(popq.epilogue_begin);
    }

    #[test]
    fn test_parse_with_basic_block_labels() {
        let asm = "\
\t.file\t1 \"src/main.rs\"
\t.type\t_ZN7example11cold_branch17h0000000000000001E,@function
_ZN7example11cold_branch17h0000000000000001E:
\t.cfi_startproc
\t.loc\t1 10 0
\tpushq\t%rbx
\t.loc\t1 11 4
\ttestq\t%rdi, %rdi
\tje\t.LBB0_1
.LBB0_2:
\t.loc\t1 12 8
\tmovq\t(%rdi), %rax
\tretq
.LBB0_1:
\t.loc\t1 16 8
\txorl\t%eax, %eax
\tretq
.Lfunc_end0:
\t.cfi_endproc
";
        let functions = parse_asm(asm);
        assert_eq!(functions.len(), 1);

        let func = &functions[0];

        // Labels should be present
        let labels: Vec<_> = func
            .instructions
            .iter()
            .filter(|i| i.kind == AsmLineKind::Label)
            .collect();
        assert!(
            labels.len() >= 2,
            "Expected at least 2 labels (.LBB0_2 and .LBB0_1)"
        );

        // Source location should persist across label boundaries
        let after_label: Vec<_> = func
            .instructions
            .iter()
            .filter(|i| i.kind == AsmLineKind::Instruction && i.source_line == Some(12))
            .collect();
        assert!(
            !after_label.is_empty(),
            "Instructions after label should have source mapping from preceding .loc"
        );
    }

    #[test]
    fn test_parse_multiple_functions() {
        let asm = "\
\t.file\t1 \"src/lib.rs\"
\t.type\t_ZN3foo17h1111111111111111E,@function
_ZN3foo17h1111111111111111E:
\t.cfi_startproc
\t.loc\t1 10 0
\tretq
.Lfunc_end0:
\t.cfi_endproc

\t.type\t_ZN3bar17h2222222222222222E,@function
_ZN3bar17h2222222222222222E:
\t.cfi_startproc
\t.loc\t1 20 0
\tretq
.Lfunc_end1:
\t.cfi_endproc
";
        let functions = parse_asm(asm);
        assert_eq!(functions.len(), 2);
        assert_eq!(functions[0].mangled_name, "_ZN3foo17h1111111111111111E");
        assert_eq!(functions[1].mangled_name, "_ZN3bar17h2222222222222222E");
    }

    #[test]
    fn test_operands_not_full_text() {
        let asm = "\
\t.file\t1 \"src/lib.rs\"
\t.type\t_ZN3foo17h1111111111111111E,@function
_ZN3foo17h1111111111111111E:
\t.cfi_startproc
\t.loc\t1 10 5
\tmovq\t(%rdi), %rax
.Lfunc_end0:
\t.cfi_endproc
";
        let functions = parse_asm(asm);
        let func = &functions[0];
        let insn = func
            .instructions
            .iter()
            .find(|i| i.kind == AsmLineKind::Instruction)
            .unwrap();
        // Operands should NOT contain the mnemonic
        assert_eq!(insn.mnemonic, "movq");
        assert_eq!(insn.operands, "(%rdi), %rax");
        assert_ne!(insn.operands, insn.text, "operands must not equal full text");
    }

    #[test]
    fn test_cfi_directives_filtered() {
        let asm = "\
\t.file\t1 \"src/lib.rs\"
\t.type\t_ZN3foo17h1111111111111111E,@function
_ZN3foo17h1111111111111111E:
\t.cfi_startproc
\t.cfi_def_cfa_offset 16
\t.cfi_offset %rbp, -16
\t.loc\t1 10 0
\tpushq\t%rbp
\t.cfi_def_cfa_register %rbp
\tretq
.Lfunc_end0:
\t.cfi_endproc
";
        let functions = parse_asm(asm);
        let func = &functions[0];
        // No .cfi_ directives should appear in the instruction list
        let cfi_count = func
            .instructions
            .iter()
            .filter(|i| i.text.starts_with(".cfi_"))
            .count();
        assert_eq!(cfi_count, 0, ".cfi_ directives should be filtered out");
    }
}
