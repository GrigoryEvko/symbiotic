//! LLVM IR parser — extract functions and source mappings from `.ll` files.
//!
//! Parses `.ll` files emitted by `rustc --emit=llvm-ir` (or `RUSTFLAGS="--emit=llvm-ir"`),
//! optionally with `-Z debug-info-for-profiling` for DWARF discriminators.
//! Extracts function definitions, per-instruction `!dbg` source mappings, inline
//! call chains via `!DILocation` → `inlinedAt` metadata traversal, and discriminators
//! from `DILexicalBlockFile` scope nodes for same-line branch disambiguation.
//!
//! This is a targeted parser (not a full LLVM IR parser) — it extracts the subset
//! needed for multi-level source correlation at ~90% coverage.

use hashbrown::HashMap;
use std::collections::BTreeMap;

// ─── Output types ─────────────────────────────────────────────────────────────

/// A parsed LLVM IR function with source-annotated instructions.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct IrFunction {
    /// Mangled name (e.g., `_ZN7my_crate12hot_function17h8a3b2c1d0e9f6754E`)
    pub mangled_name: String,
    /// Demangled name (e.g., `my_crate::hot_function`)
    pub demangled_name: String,
    /// Source file where function is defined
    pub source_file: Option<String>,
    /// Source line of function definition
    pub start_line: Option<u32>,
    /// All IR instructions with debug metadata
    pub instructions: Vec<IrInstruction>,
    /// Raw IR text of the entire function (for display)
    pub raw_ir: String,
}

/// A single LLVM IR instruction with source mapping.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct IrInstruction {
    /// Line number within the `.ll` file (for display)
    pub ir_line_num: u32,
    /// Raw instruction text
    pub text: String,
    /// LLVM opcode (e.g., `fadd`, `load`, `store`, `call`, `br`)
    pub opcode: String,
    /// Source file (from `!dbg` → `!DILocation`)
    pub source_file: Option<String>,
    /// Source line
    pub source_line: Option<u32>,
    /// Source column
    pub source_col: Option<u32>,
    /// DWARF discriminator (disambiguates same-line branches).
    /// Present when built with `-Z debug-info-for-profiling` and the scope
    /// chain passes through a `DILexicalBlockFile` with non-zero discriminator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discriminator: Option<u32>,
    /// Inline call chain (outermost first → innermost last)
    pub inline_stack: Vec<InlineFrame>,
}

/// A frame in an inline call chain.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct InlineFrame {
    pub function: String,
    pub file: String,
    pub line: u32,
    pub col: u32,
}

// ─── Internal metadata types ──────────────────────────────────────────────────

enum MetadataNode {
    DIFile {
        filename: String,
        directory: String,
    },
    DISubprogram {
        name: String,
        /// Mangled/linkage name for cross-level matching
        linkage_name: Option<String>,
        file_id: Option<u32>,
        line: u32,
    },
    DILocation {
        line: u32,
        column: u32,
        scope_id: u32,
        inlined_at: Option<u32>,
    },
    DILexicalBlock {
        scope_id: u32,
        /// Own file reference (for macro expansions across files)
        file_id: Option<u32>,
    },
    DILexicalBlockFile {
        scope_id: u32,
        /// Own file reference (for macro expansions / discriminator blocks)
        file_id: Option<u32>,
        /// DWARF discriminator for same-line branch disambiguation.
        /// Set by `-Z debug-info-for-profiling` (LLVM AddDiscriminators pass).
        discriminator: Option<u32>,
    },
}

// ─── Public API ───────────────────────────────────────────────────────────────

/// Parse a `.ll` file and extract all functions with source mappings.
pub fn parse_llvm_ir(source: &str) -> Vec<IrFunction> {
    let lines: Vec<&str> = source.lines().collect();

    // Phase 1: Parse all metadata nodes
    let metadata = parse_metadata(&lines);

    // Phase 2: Extract functions and resolve !dbg references
    extract_functions(&lines, &metadata)
}

/// Parse a `.ll` file from disk.
pub fn parse_llvm_ir_file(path: &std::path::Path) -> std::io::Result<Vec<IrFunction>> {
    let source = std::fs::read_to_string(path)?;
    Ok(parse_llvm_ir(&source))
}

// ─── Metadata parsing ─────────────────────────────────────────────────────────

fn parse_metadata(lines: &[&str]) -> HashMap<u32, MetadataNode> {
    let mut map = HashMap::new();

    for line in lines {
        let trimmed = line.trim();
        if !trimmed.starts_with('!') {
            continue;
        }

        // Extract metadata ID: !N = ...
        let Some(id) = extract_metadata_id(trimmed) else {
            continue;
        };

        if trimmed.contains("!DILocation(") {
            if let Some(node) = parse_di_location(trimmed) {
                map.insert(id, node);
            }
        } else if trimmed.contains("!DIFile(") {
            if let Some(node) = parse_di_file(trimmed) {
                map.insert(id, node);
            }
        } else if trimmed.contains("!DISubprogram(") {
            if let Some(node) = parse_di_subprogram(trimmed) {
                map.insert(id, node);
            }
        } else if trimmed.contains("!DILexicalBlock(") {
            if let Some(node) = parse_di_lexical_block(trimmed) {
                map.insert(id, node);
            }
        } else if trimmed.contains("!DILexicalBlockFile(") {
            if let Some(node) = parse_di_lexical_block_file(trimmed) {
                map.insert(id, node);
            }
        }
    }

    map
}

/// Extract `!N` where N is the metadata ID from `!N = ...`.
fn extract_metadata_id(line: &str) -> Option<u32> {
    let line = line.trim();
    if !line.starts_with('!') {
        return None;
    }
    let rest = &line[1..];
    let end = rest.find(|c: char| !c.is_ascii_digit())?;
    if end == 0 {
        return None;
    }
    rest[..end].parse().ok()
}

/// Parse `!DILocation(line: L, column: C, scope: !S[, inlinedAt: !I])`.
fn parse_di_location(line: &str) -> Option<MetadataNode> {
    let content = extract_parens(line, "!DILocation(")?;
    Some(MetadataNode::DILocation {
        line: extract_named_u32(content, "line").unwrap_or(0),
        column: extract_named_u32(content, "column").unwrap_or(0),
        scope_id: extract_named_ref(content, "scope")?,
        inlined_at: extract_named_ref(content, "inlinedAt"),
    })
}

/// Parse `!DIFile(filename: "F", directory: "D")`.
fn parse_di_file(line: &str) -> Option<MetadataNode> {
    let content = extract_parens(line, "!DIFile(")?;
    Some(MetadataNode::DIFile {
        filename: extract_named_string(content, "filename")
            .unwrap_or_default()
            .to_string(),
        directory: extract_named_string(content, "directory")
            .unwrap_or_default()
            .to_string(),
    })
}

/// Parse `!DISubprogram(name: "N", linkageName: "M", ...file: !F...line: L)`.
fn parse_di_subprogram(line: &str) -> Option<MetadataNode> {
    let content = extract_parens(line, "!DISubprogram(")?;
    Some(MetadataNode::DISubprogram {
        name: extract_named_string(content, "name")
            .unwrap_or_default()
            .to_string(),
        linkage_name: extract_named_string(content, "linkageName")
            .map(|s| s.to_string()),
        file_id: extract_named_ref(content, "file"),
        line: extract_named_u32(content, "line").unwrap_or(0),
    })
}

/// Parse `!DILexicalBlock(...scope: !S...[, file: !F])`.
fn parse_di_lexical_block(line: &str) -> Option<MetadataNode> {
    let content = extract_parens(line, "!DILexicalBlock(")?;
    Some(MetadataNode::DILexicalBlock {
        scope_id: extract_named_ref(content, "scope")?,
        file_id: extract_named_ref(content, "file"),
    })
}

/// Parse `!DILexicalBlockFile(...scope: !S...[, file: !F])`.
fn parse_di_lexical_block_file(line: &str) -> Option<MetadataNode> {
    let content = extract_parens(line, "!DILexicalBlockFile(")?;
    Some(MetadataNode::DILexicalBlockFile {
        scope_id: extract_named_ref(content, "scope")?,
        file_id: extract_named_ref(content, "file"),
        discriminator: extract_named_u32(content, "discriminator"),
    })
}

// ─── String extraction helpers ────────────────────────────────────────────────

/// Extract content between parentheses after a marker, e.g., `!DILocation(...)`.
fn extract_parens<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    let start = line.find(marker)? + marker.len();
    // Find matching closing paren (handle nested parens)
    let rest = &line[start..];
    let mut depth = 1;
    for (i, ch) in rest.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&rest[..i]);
                }
            }
            _ => {}
        }
    }
    Some(rest) // unclosed — take everything
}

/// Extract `key: N` where N is a u32.
fn extract_named_u32(content: &str, key: &str) -> Option<u32> {
    let idx = find_key(content, key)?;
    let rest = &content[idx..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse().ok()
}

/// Extract `key: !N` where N is a metadata reference.
///
/// Word-boundary-aware to avoid matching partial key names
/// (e.g., `"scope"` must not match inside `"originalScope"`).
fn extract_named_ref(content: &str, key: &str) -> Option<u32> {
    let pattern = format!("{}: !", key);
    let mut search_from = 0;
    while let Some(rel_pos) = content[search_from..].find(&pattern) {
        let abs_pos = search_from + rel_pos;
        let at_boundary = abs_pos == 0 || {
            let prev = content.as_bytes()[abs_pos - 1];
            !prev.is_ascii_alphanumeric() && prev != b'_'
        };
        if at_boundary {
            let rest = &content[abs_pos + pattern.len()..];
            let end = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            if end > 0 {
                return rest[..end].parse().ok();
            }
        }
        search_from = abs_pos + 1;
    }
    None
}

/// Extract `key: "value"` returning the unquoted string.
///
/// Word-boundary-aware: `"name"` must not match inside `"linkageName"`.
fn extract_named_string<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    let pattern = format!("{}: \"", key);
    let mut search_from = 0;
    while let Some(rel_pos) = content[search_from..].find(&pattern) {
        let abs_pos = search_from + rel_pos;
        let at_boundary = abs_pos == 0 || {
            let prev = content.as_bytes()[abs_pos - 1];
            !prev.is_ascii_alphanumeric() && prev != b'_'
        };
        if at_boundary {
            let rest = &content[abs_pos + pattern.len()..];
            let end = rest.find('"')?;
            return Some(&rest[..end]);
        }
        search_from = abs_pos + 1;
    }
    None
}

/// Find `key: ` and return the byte offset of the value start.
///
/// Word-boundary-aware: `"name"` must not match inside `"linkageName"`,
/// and `"line"` must not match inside `"scopeLine"`. The key must be
/// at position 0 or preceded by a non-alphanumeric, non-underscore byte
/// (comma, space, open paren, etc.).
fn find_key(content: &str, key: &str) -> Option<usize> {
    let pattern = format!("{}: ", key);
    let mut search_from = 0;
    while let Some(rel_pos) = content[search_from..].find(&pattern) {
        let abs_pos = search_from + rel_pos;
        let at_boundary = abs_pos == 0 || {
            let prev = content.as_bytes()[abs_pos - 1];
            !prev.is_ascii_alphanumeric() && prev != b'_'
        };
        if at_boundary {
            return Some(abs_pos + pattern.len());
        }
        search_from = abs_pos + 1;
    }
    None
}

// ─── Function extraction ──────────────────────────────────────────────────────

fn extract_functions(lines: &[&str], metadata: &HashMap<u32, MetadataNode>) -> Vec<IrFunction> {
    let mut functions = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];

        // Look for function definitions: `define ... @name(...) ... {`
        if line.starts_with("define ") || line.starts_with("define\t") {
            if let Some(func) = parse_function_block(lines, &mut i, metadata) {
                functions.push(func);
            }
        } else {
            i += 1;
        }
    }

    functions
}

/// Check if a line is a continuation of a multi-line instruction.
///
/// LLVM IR splits long instructions across lines. Common patterns:
/// - `invoke ... \n to label %bb1 unwind label %cleanup`
/// - `landingpad { ptr, i32 } \n catch ptr null`
/// - `switch i32 %val, label %default [ \n i32 0, label %bb0 \n ... ]`
///
/// A continuation line starts with a keyword that cannot begin a new instruction.
fn is_continuation_line(trimmed: &str) -> bool {
    // Keywords that are ALWAYS followed by a space in continuation context
    const CONTINUATION_KEYWORDS: &[&str] = &[
        "to ", "unwind ", "catch ", "filter ",
    ];

    // If it starts with a `%var = ...`, it's a new instruction
    if trimmed.starts_with('%') && trimmed.contains(" = ") {
        return false;
    }

    // Check for known continuation keywords (all require trailing space)
    for kw in CONTINUATION_KEYWORDS {
        if trimmed.starts_with(kw) {
            return true;
        }
    }

    // `cleanup` as a landingpad clause -- exact keyword or followed by non-alpha
    // (distinguishes from `cleanupret`/`cleanuppad` which are real instructions)
    if trimmed.starts_with("cleanup") {
        let rest = &trimmed["cleanup".len()..];
        if rest.is_empty()
            || rest.starts_with(',')
            || rest.starts_with(';')
            || rest.starts_with(' ')
        {
            return true;
        }
    }

    // Switch case entries: `i32 N, label %bbN` or `i64 N, label %bbN`
    if (trimmed.starts_with("i32 ") || trimmed.starts_with("i64 ") || trimmed.starts_with("i8 "))
        && trimmed.contains(", label ")
    {
        return true;
    }

    // Closing bracket for switch/phi — may have trailing metadata or comma
    // Patterns: `]`, `],`, `], !dbg !99`, `] ;comment`
    if trimmed.starts_with(']') {
        return true;
    }

    // Multi-line phi incoming values: `[ %val, %bb ]` or `[ %val, %bb ],`
    if trimmed.starts_with('[') && trimmed.contains(", %") {
        return true;
    }

    // Additional switch case types: i16, i1, etc.
    if trimmed.starts_with("i16 ") && trimmed.contains(", label ") {
        return true;
    }
    if trimmed.starts_with("i1 ") && trimmed.contains(", label ") {
        return true;
    }

    false
}

fn parse_function_block(
    lines: &[&str],
    pos: &mut usize,
    metadata: &HashMap<u32, MetadataNode>,
) -> Option<IrFunction> {
    let def_line = lines[*pos];

    // Extract mangled name: everything between @ and (
    // Handles both `@name(` and `@"quoted name"(`
    let at_pos = def_line.find('@')?;
    let rest = &def_line[at_pos + 1..];
    let mangled_name = if rest.starts_with('"') {
        // Quoted name: find closing quote, then skip to `(`
        let close_quote = rest[1..].find('"').map(|p| p + 1)?;
        // Strip the quotes for the mangled name
        rest[1..close_quote].to_string()
    } else {
        let name_end = rest.find('(')?;
        rest[..name_end].to_string()
    };

    // Extract !dbg reference on the define line
    let def_dbg_id = extract_dbg_ref(def_line);

    // Phase 1: Collect function body lines until closing `}`
    let func_start = *pos;
    let mut body_lines = Vec::new();
    let mut brace_depth = 0;

    loop {
        if *pos >= lines.len() {
            break;
        }
        let line = lines[*pos];
        body_lines.push(line);

        // Track brace depth, ignoring braces inside comments (after `;`)
        let code_part = match line.find(';') {
            Some(pos) => &line[..pos],
            None => line,
        };
        for ch in code_part.chars() {
            match ch {
                '{' => brace_depth += 1,
                '}' => brace_depth -= 1,
                _ => {}
            }
        }

        *pos += 1;

        if brace_depth == 0 {
            break;
        }
    }

    // Phase 2: Join continuation lines (e.g., `invoke` with `to ... unwind ...` on next line)
    // then parse each logical instruction.
    let mut instructions = Vec::new();
    let mut joined = String::new();
    let mut joined_line_num: u32 = func_start as u32 + 2; // 1-indexed, skip define line

    for (offset, &line) in body_lines.iter().enumerate().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('}') || trimmed.starts_with(';') {
            // Flush any pending joined instruction first
            if !joined.is_empty() {
                if let Some(insn) = parse_ir_instruction(&joined, joined_line_num, metadata) {
                    instructions.push(insn);
                }
                joined.clear();
            }
            continue;
        }

        if is_continuation_line(trimmed) && !joined.is_empty() {
            // Append to previous instruction
            joined.push(' ');
            joined.push_str(trimmed);
        } else {
            // Flush previous joined instruction
            if !joined.is_empty() {
                if let Some(insn) = parse_ir_instruction(&joined, joined_line_num, metadata) {
                    instructions.push(insn);
                }
            }
            // Start new instruction
            joined = trimmed.to_string();
            joined_line_num = (func_start + offset) as u32 + 1; // 1-indexed
        }
    }
    // Flush final instruction
    if !joined.is_empty() {
        if let Some(insn) = parse_ir_instruction(&joined, joined_line_num, metadata) {
            instructions.push(insn);
        }
    }

    // Demangle
    let demangled_name = demangle_rust(&mangled_name);

    // Resolve function source location from !dbg on define line
    let (source_file, start_line) = def_dbg_id
        .and_then(|id| resolve_source_location(id, metadata))
        .map(|(f, l, _)| (Some(f), Some(l)))
        .unwrap_or((None, None));

    let raw_ir = body_lines.join("\n");

    Some(IrFunction {
        mangled_name,
        demangled_name,
        source_file,
        start_line,
        instructions,
        raw_ir,
    })
}

/// Check if a line is a basic block label.
///
/// Labels in LLVM IR are: `entry:`, `bb2:`, `bb1(cleanup):`, or
/// `bb3:                                    ; preds = %start`.
/// The key pattern: first token ends with `:`, and it's not an assignment
/// or instruction with metadata.
fn is_label(trimmed: &str) -> bool {
    // Strip trailing comment: everything after `;`
    let code = match trimmed.find(';') {
        Some(pos) => trimmed[..pos].trim_end(),
        None => trimmed,
    };

    // A label's code portion is just `<name>:` (possibly with parens like `cleanup`)
    if !code.ends_with(':') {
        return false;
    }

    // Must not contain `=` (that would be an assignment like `%x = ...`)
    if code.contains('=') {
        return false;
    }

    // Must not contain `!dbg` (instructions have metadata, labels don't)
    if code.contains("!dbg") {
        return false;
    }

    // The label name part (before the colon) should be a simple identifier,
    // possibly with a paren suffix. No commas or spaces in the name.
    let name = &code[..code.len() - 1]; // strip trailing ':'
    // Allow optional paren suffix like `bb1(cleanup)` or `bb1(unwind)`
    let name = if let Some(paren) = name.find('(') {
        &name[..paren]
    } else {
        name
    };

    // Label names are alphanumeric + underscore + dots + hyphens, no spaces
    !name.is_empty() && !name.contains(' ') && !name.contains('\t')
}

fn parse_ir_instruction(
    trimmed: &str,
    line_num: u32,
    metadata: &HashMap<u32, MetadataNode>,
) -> Option<IrInstruction> {
    // Skip labels: `entry:`, `bb2:`, `bb1(cleanup):`, `bb3: ; preds = %start`
    // A label is a line whose first token (before whitespace/comment) ends with `:`,
    // does not contain `=`, and is not an instruction.
    if is_label(trimmed) {
        return None;
    }

    // Extract opcode: either `%var = <opcode>` or `<opcode> ...`
    let opcode = extract_opcode(trimmed)?;

    // Extract !dbg reference
    let dbg_id = extract_dbg_ref(trimmed);

    // Resolve source location + inline stack
    let (source_file, source_line, source_col, inline_stack) = dbg_id
        .map(|id| resolve_full_location(id, metadata))
        .unwrap_or_default();

    // Resolve discriminator from innermost DILocation's scope chain
    let discriminator = dbg_id.and_then(|id| {
        match metadata.get(&id)? {
            MetadataNode::DILocation { scope_id, .. } => {
                resolve_discriminator_from_scope(*scope_id, metadata)
            }
            _ => None,
        }
    });

    Some(IrInstruction {
        ir_line_num: line_num,
        text: trimmed.to_string(),
        opcode,
        source_file,
        source_line,
        source_col,
        discriminator,
        inline_stack,
    })
}

/// Extract `!dbg !N` from anywhere in the line, return N.
fn extract_dbg_ref(line: &str) -> Option<u32> {
    // Find last occurrence of `!dbg !` (in case of multiple metadata)
    let dbg_pos = line.rfind("!dbg !")?;
    let rest = &line[dbg_pos + 6..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse().ok()
}

/// LLVM IR instruction prefixes that appear before the real opcode.
const INSTRUCTION_PREFIXES: &[&str] = &[
    "tail", "musttail", "notail",
];

/// Extract the LLVM opcode from an instruction line.
///
/// Handles assignment form (`%var = <opcode>`) and bare form (`<opcode> ...`).
/// Skips known prefixes like `tail`/`musttail`/`notail` before `call`/`invoke`.
fn extract_opcode(line: &str) -> Option<String> {
    let text = if let Some(eq_pos) = line.find(" = ") {
        // `%var = <opcode> ...`
        line[eq_pos + 3..].trim_start()
    } else {
        line
    };

    let mut words = text.split_whitespace();
    let mut word = words.next()?;

    // Skip known prefixes (e.g., `tail call` -> opcode is `call`)
    if INSTRUCTION_PREFIXES.contains(&word) {
        if let Some(next) = words.next() {
            word = next;
        }
    }

    // Filter out non-opcodes: labels end with ':', metadata starts with '!',
    // comments start with ';'
    let word = word.trim_end_matches(':');
    if word.is_empty() || word.starts_with('!') || word.starts_with(';') {
        return None;
    }

    Some(word.to_string())
}

// ─── Location resolution ──────────────────────────────────────────────────────

/// Resolve a metadata ID to (file, line, col), walking scope chain.
fn resolve_source_location(
    id: u32,
    metadata: &HashMap<u32, MetadataNode>,
) -> Option<(String, u32, u32)> {
    let node = metadata.get(&id)?;
    match node {
        MetadataNode::DILocation {
            line,
            column,
            scope_id,
            ..
        } => {
            let file = resolve_file_from_scope(*scope_id, metadata)?;
            Some((file, *line, *column))
        }
        MetadataNode::DISubprogram {
            file_id, line, ..
        } => {
            let file = file_id.and_then(|fid| resolve_file(fid, metadata))?;
            Some((file, *line, 0))
        }
        _ => None,
    }
}

/// Resolve a metadata ID to full location including inline stack.
///
/// Walks the `inlinedAt` chain from innermost to outermost. Every frame
/// in the chain is recorded, including the outermost caller (which has
/// no `inlinedAt`). The first DILocation (innermost) becomes the
/// primary source location (`top_file/line/col`). Only non-inlined
/// instructions (no `inlinedAt` at all) produce an empty `inline_stack`.
fn resolve_full_location(
    id: u32,
    metadata: &HashMap<u32, MetadataNode>,
) -> (Option<String>, Option<u32>, Option<u32>, Vec<InlineFrame>) {
    // First pass: collect all frames in the chain (innermost first)
    let mut frames = Vec::new();
    let mut current_id = Some(id);
    let mut has_inline = false;

    while let Some(cid) = current_id {
        let Some(node) = metadata.get(&cid) else {
            break;
        };
        match node {
            MetadataNode::DILocation {
                line,
                column,
                scope_id,
                inlined_at,
            } => {
                let func_name = resolve_function_name(*scope_id, metadata)
                    .unwrap_or_default();
                let file = resolve_file_from_scope(*scope_id, metadata)
                    .unwrap_or_default();

                if inlined_at.is_some() {
                    has_inline = true;
                }

                frames.push(InlineFrame {
                    function: func_name,
                    file,
                    line: *line,
                    col: *column,
                });

                current_id = *inlined_at;
            }
            _ => break,
        }
    }

    // Extract primary location from innermost frame
    let (top_file, top_line, top_col) = frames
        .first()
        .map(|f| (Some(f.file.clone()), Some(f.line), Some(f.col)))
        .unwrap_or_default();

    // Build inline stack only when inlining actually occurred.
    // For non-inlined code (single frame, no inlinedAt), stack is empty.
    let inline_stack = if has_inline {
        // Reverse so outermost caller is first, innermost is last
        frames.reverse();
        frames
    } else {
        Vec::new()
    };

    (top_file, top_line, top_col, inline_stack)
}

/// Walk scope chain to find the enclosing function name.
///
/// Prefers the demangled `linkageName` (full path like `my_crate::module::func`)
/// over the short `name` field (just `func`), because the full path is more
/// useful for inline stack display and cross-level matching.
fn resolve_function_name(scope_id: u32, metadata: &HashMap<u32, MetadataNode>) -> Option<String> {
    let mut current = scope_id;
    for _ in 0..20 {
        match metadata.get(&current)? {
            MetadataNode::DISubprogram { name, linkage_name, .. } => {
                // Prefer demangled linkageName for full qualified path
                if let Some(ref ln) = linkage_name {
                    let demangled = demangle_rust(ln);
                    if demangled != *ln || name.is_empty() {
                        return Some(demangled);
                    }
                }
                return Some(name.clone());
            }
            MetadataNode::DILexicalBlock { scope_id, .. } => {
                current = *scope_id;
            }
            MetadataNode::DILexicalBlockFile { scope_id, .. } => {
                current = *scope_id;
            }
            _ => return None,
        }
    }
    None
}

/// Walk scope chain to find the first non-zero DWARF discriminator.
///
/// `DILexicalBlockFile` nodes may carry a `discriminator` field set by the
/// LLVM `AddDiscriminators` pass (enabled via `-Z debug-info-for-profiling`).
/// Returns `Some(d)` for the first `d > 0` found, or `None` if no
/// discriminator blocks exist in the scope chain.
fn resolve_discriminator_from_scope(
    scope_id: u32,
    metadata: &HashMap<u32, MetadataNode>,
) -> Option<u32> {
    let mut current = scope_id;
    for _ in 0..20 {
        match metadata.get(&current)? {
            MetadataNode::DILexicalBlockFile { scope_id, discriminator, .. } => {
                if let Some(d) = discriminator {
                    if *d > 0 {
                        return Some(*d);
                    }
                }
                current = *scope_id;
            }
            MetadataNode::DILexicalBlock { scope_id, .. } => {
                current = *scope_id;
            }
            MetadataNode::DISubprogram { .. } => return None,
            _ => return None,
        }
    }
    None
}

/// Walk scope chain to find the source file.
///
/// `DILexicalBlock` may have its own `file:` attribute (macro expansions);
/// if present, use it instead of walking further up the scope chain.
fn resolve_file_from_scope(scope_id: u32, metadata: &HashMap<u32, MetadataNode>) -> Option<String> {
    let mut current = scope_id;
    for _ in 0..20 {
        match metadata.get(&current)? {
            MetadataNode::DISubprogram { file_id, .. } => {
                return file_id.and_then(|fid| resolve_file(fid, metadata));
            }
            MetadataNode::DILexicalBlock { scope_id, file_id } => {
                // If the block has its own file, use it directly
                if let Some(fid) = file_id {
                    if let Some(path) = resolve_file(*fid, metadata) {
                        return Some(path);
                    }
                }
                current = *scope_id;
            }
            MetadataNode::DILexicalBlockFile { scope_id, file_id, .. } => {
                // If the block file has its own file, use it directly
                if let Some(fid) = file_id {
                    if let Some(path) = resolve_file(*fid, metadata) {
                        return Some(path);
                    }
                }
                current = *scope_id;
            }
            _ => return None,
        }
    }
    None
}

/// Resolve a file metadata ID to a full path.
fn resolve_file(file_id: u32, metadata: &HashMap<u32, MetadataNode>) -> Option<String> {
    match metadata.get(&file_id)? {
        MetadataNode::DIFile {
            filename,
            directory,
        } => {
            if filename.starts_with('/') {
                Some(filename.clone())
            } else if directory.is_empty() {
                Some(filename.clone())
            } else {
                Some(format!("{}/{}", directory, filename))
            }
        }
        _ => None,
    }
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
pub fn index_by_source_line(func: &IrFunction) -> BTreeMap<u32, Vec<usize>> {
    let mut index: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (i, insn) in func.instructions.iter().enumerate() {
        if let Some(line) = insn.source_line {
            index.entry(line).or_default().push(i);
        }
    }
    index
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── Minimal IR fixture with all critical patterns ─────────────────────

    const TEST_IR: &str = r#"; ModuleID = 'test_crate.abc123def-cgu.0'
source_filename = "test_crate.abc123def-cgu.0"
target triple = "x86_64-unknown-linux-gnu"

define internal fastcc void @_ZN10test_crate12hot_function17h8a3b2c1d0e9f6754E(ptr %_1) unnamed_addr #0 !dbg !10 {
start:
  %self = alloca [8 x i8], align 8, !dbg !20
  %0 = load i64, ptr %_1, align 8, !dbg !21, !noundef !22
  %1 = getelementptr inbounds i8, ptr %_1, i64 8, !dbg !23
  %3 = icmp eq i64 %0, 0, !dbg !24
  br i1 %3, label %bb2, label %bb1, !dbg !24

bb1:                                              ; preds = %start
  %4 = add nuw i64 %0, 1, !dbg !25
  %5 = tail call fastcc i64 @_ZN4core3ops8function6FnOnce9call_once17habcdef0123456789E(ptr %0, i64 %4), !dbg !26
  store i64 %5, ptr %self, align 8, !dbg !27
  br label %bb2, !dbg !28

bb2:
  %6 = phi i64 [ 0, %start ], [ %5, %bb1 ], !dbg !29
  ret void, !dbg !30
}

define dso_local i32 @main(i32 %0, ptr %1) unnamed_addr #1 !dbg !31 {
entry:
  %_0 = call i32 @_ZN10test_crate4main17hdeadbeefcafe1234E(i64 %0, ptr %1), !dbg !35
  ret i32 %_0, !dbg !36
}

define void @_ZN10test_crate7try_ops17hcafe123456789abcE() personality ptr @rust_eh_personality !dbg !40 {
start:
  %0 = invoke ptr @_ZN5alloc3vec3new17h0000000000000001E()
    to label %bb1 unwind label %cleanup, !dbg !41

bb1:
  ret void, !dbg !42

cleanup:
  %1 = landingpad { ptr, i32 }
    catch ptr null, !dbg !43
  resume { ptr, i32 } %1, !dbg !45
}

; Comdat function with dollar signs in name
$_ZN4core3fmt3num3fmt17hXXXXE = comdat any

define void @"_ZN4core3fmt3num3fmt17hXXXXE"() comdat !dbg !50 {
start:
  ret void, !dbg !51
}

declare i32 @_ZN10test_crate4main17hdeadbeefcafe1234E(i64, ptr)
declare ptr @_ZN5alloc3vec3new17h0000000000000001E()
declare i32 @rust_eh_personality(i32, i32, i64, ptr, ptr)

!llvm.module.flags = !{!0, !1}
!llvm.dbg.cu = !{!2}

!0 = !{i32 8, !"PIC Level", i32 2}
!1 = !{i32 2, !"Debug Info Version", i32 3}
!2 = distinct !DICompileUnit(language: DW_LANG_Rust, file: !3, producer: "rustc", isOptimized: true, emissionKind: FullDebug)
!3 = !DIFile(filename: "src/lib.rs", directory: "/home/user/test_crate")

!10 = distinct !DISubprogram(name: "hot_function", linkageName: "_ZN10test_crate12hot_function17h8a3b2c1d0e9f6754E", scope: !11, file: !3, line: 10, type: !12, scopeLine: 10, unit: !2)
!11 = !DINamespace(name: "test_crate", scope: null)
!12 = !DISubroutineType(types: !13)
!13 = !{}
!14 = !DILexicalBlock(scope: !10, file: !3, line: 15, column: 5)
!15 = !DILexicalBlockFile(scope: !14, file: !3, discriminator: 0)

!20 = !DILocation(line: 11, column: 9, scope: !10)
!21 = !DILocation(line: 12, column: 13, scope: !14)
!22 = !{}
!23 = !DILocation(line: 12, column: 20, scope: !14)
!24 = !DILocation(line: 13, column: 5, scope: !10)
!25 = !DILocation(line: 14, column: 9, scope: !14)
!26 = !DILocation(line: 14, column: 9, scope: !14, inlinedAt: !60)
!27 = !DILocation(line: 15, column: 9, scope: !14)
!28 = !DILocation(line: 16, column: 5, scope: !10)
!29 = !DILocation(line: 17, column: 5, scope: !10)
!30 = !DILocation(line: 18, column: 1, scope: !10)

!31 = distinct !DISubprogram(name: "main", scope: !11, file: !3, line: 20, type: !12, scopeLine: 20, unit: !2)
!35 = !DILocation(line: 21, column: 5, scope: !31)
!36 = !DILocation(line: 22, column: 1, scope: !31)

!40 = distinct !DISubprogram(name: "try_ops", scope: !11, file: !3, line: 30, type: !12, scopeLine: 30, unit: !2)
!41 = !DILocation(line: 31, column: 5, scope: !40)
!42 = !DILocation(line: 32, column: 1, scope: !40)
!43 = !DILocation(line: 33, column: 5, scope: !40)
!45 = !DILocation(line: 35, column: 5, scope: !40)

!50 = distinct !DISubprogram(name: "fmt", scope: !11, file: !3, line: 50, type: !12, scopeLine: 50, unit: !2)
!51 = !DILocation(line: 51, column: 1, scope: !50)

; Inline chain: !26 scope=!14 -> hot_function, inlinedAt=!60
!60 = !DILocation(line: 100, column: 10, scope: !61)
!61 = distinct !DISubprogram(name: "caller_func", scope: !11, file: !62, line: 98, type: !12, scopeLine: 98, unit: !2)
!62 = !DIFile(filename: "src/caller.rs", directory: "/home/user/test_crate")
"#;

    // ── Helpers ───────────────────────────────────────────────────────────

    fn parse_test() -> Vec<IrFunction> {
        parse_llvm_ir(TEST_IR)
    }

    fn find_func<'a>(funcs: &'a [IrFunction], needle: &str) -> &'a IrFunction {
        funcs
            .iter()
            .find(|f| f.mangled_name.contains(needle) || f.demangled_name.contains(needle))
            .unwrap_or_else(|| panic!("function containing '{}' not found", needle))
    }

    // ── Function discovery ────────────────────────────────────────────────

    #[test]
    fn parses_all_defined_functions() {
        let funcs = parse_test();
        // 4 `define` blocks: hot_function, main, try_ops, fmt (comdat)
        assert_eq!(funcs.len(), 4, "expected 4 functions, got {}: {:?}",
            funcs.len(), funcs.iter().map(|f| &f.mangled_name).collect::<Vec<_>>());
    }

    #[test]
    fn extracts_mangled_name() {
        let funcs = parse_test();
        let hot = find_func(&funcs, "hot_function");
        assert_eq!(hot.mangled_name, "_ZN10test_crate12hot_function17h8a3b2c1d0e9f6754E");
    }

    #[test]
    fn extracts_quoted_function_name() {
        let funcs = parse_test();
        let fmt = find_func(&funcs, "fmt");
        assert_eq!(fmt.mangled_name, "_ZN4core3fmt3num3fmt17hXXXXE");
    }

    #[test]
    fn resolves_function_source_location() {
        let funcs = parse_test();
        let hot = find_func(&funcs, "hot_function");
        assert_eq!(hot.source_file.as_deref(), Some("/home/user/test_crate/src/lib.rs"));
        assert_eq!(hot.start_line, Some(10));
    }

    // ── Label filtering ───────────────────────────────────────────────────

    #[test]
    fn label_simple() {
        assert!(is_label("start:"));
        assert!(is_label("bb2:"));
        assert!(is_label("entry:"));
    }

    #[test]
    fn label_with_comment() {
        assert!(is_label("bb1:                                              ; preds = %start"));
    }

    #[test]
    fn label_with_paren_suffix() {
        assert!(is_label("cleanup:"));
        // Labels with paren qualifier as used in LLVM exception handling
        assert!(is_label("bb1(cleanup):"));
    }

    #[test]
    fn instruction_not_label() {
        // Instructions should NOT be classified as labels
        assert!(!is_label("ret void, !dbg !30"));
        assert!(!is_label("%0 = load i64, ptr %_1, align 8, !dbg !21"));
        assert!(!is_label("br i1 %3, label %bb2, label %bb1, !dbg !24"));
        assert!(!is_label("store i64 %5, ptr %self, align 8, !dbg !27"));
    }

    // ── Opcode extraction ─────────────────────────────────────────────────

    #[test]
    fn opcode_bare_instruction() {
        assert_eq!(extract_opcode("ret void, !dbg !30").unwrap(), "ret");
        assert_eq!(extract_opcode("br label %bb2, !dbg !28").unwrap(), "br");
        assert_eq!(extract_opcode("store i64 %5, ptr %self, align 8").unwrap(), "store");
    }

    #[test]
    fn opcode_assignment_form() {
        assert_eq!(extract_opcode("%0 = load i64, ptr %_1, align 8").unwrap(), "load");
        assert_eq!(extract_opcode("%3 = icmp eq i64 %0, 0").unwrap(), "icmp");
        assert_eq!(extract_opcode("%4 = add nuw i64 %0, 1").unwrap(), "add");
        assert_eq!(extract_opcode("%self = alloca [8 x i8], align 8").unwrap(), "alloca");
    }

    #[test]
    fn opcode_tail_call_prefix() {
        assert_eq!(extract_opcode("tail call fastcc i64 @foo(ptr %0)").unwrap(), "call");
        assert_eq!(extract_opcode("%5 = tail call fastcc i64 @foo()").unwrap(), "call");
    }

    #[test]
    fn opcode_musttail_notail_prefix() {
        assert_eq!(extract_opcode("musttail call void @bar()").unwrap(), "call");
        assert_eq!(extract_opcode("notail call void @bar()").unwrap(), "call");
    }

    #[test]
    fn opcode_invoke() {
        assert_eq!(
            extract_opcode("%0 = invoke ptr @_ZN5alloc3vec3new17h1E() to label %bb1 unwind label %cleanup").unwrap(),
            "invoke"
        );
    }

    #[test]
    fn opcode_phi() {
        assert_eq!(
            extract_opcode("%6 = phi i64 [ 0, %start ], [ %5, %bb1 ]").unwrap(),
            "phi"
        );
    }

    #[test]
    fn opcode_landingpad() {
        assert_eq!(
            extract_opcode("landingpad { ptr, i32 }").unwrap(),
            "landingpad"
        );
    }

    #[test]
    fn opcode_gep() {
        assert_eq!(
            extract_opcode("%1 = getelementptr inbounds i8, ptr %_1, i64 8").unwrap(),
            "getelementptr"
        );
    }

    #[test]
    fn opcode_rejects_metadata() {
        assert!(extract_opcode("!22 = !{}").is_none());
        assert!(extract_opcode("; comment line").is_none());
    }

    // ── !dbg extraction ───────────────────────────────────────────────────

    #[test]
    fn dbg_ref_simple() {
        assert_eq!(extract_dbg_ref("store i64 %5, ptr %self, !dbg !27"), Some(27));
    }

    #[test]
    fn dbg_ref_multiple_metadata() {
        // When multiple metadata attachments exist, we want the !dbg one
        assert_eq!(extract_dbg_ref("%0 = load i64, ptr %_1, align 8, !dbg !21, !noundef !22"), Some(21));
    }

    #[test]
    fn dbg_ref_none() {
        assert_eq!(extract_dbg_ref("ret void"), None);
    }

    // ── Metadata key extraction (word boundary) ───────────────────────────

    #[test]
    fn find_key_no_false_match_in_longer_key() {
        // `name` must not match inside `linkageName`
        let content = r#"linkageName: "_ZN3foo", name: "bar", file: !3"#;
        assert_eq!(find_key(content, "name"), Some(content.find("name: ").unwrap() + 6));
        let val = extract_named_string(content, "name");
        assert_eq!(val, Some("bar"));
    }

    #[test]
    fn find_key_scope_not_in_scopeline() {
        // `line` must not match inside `scopeLine`
        let content = "scopeLine: 99, line: 42, column: 7";
        let val = extract_named_u32(content, "line");
        assert_eq!(val, Some(42));
    }

    #[test]
    fn named_ref_boundary() {
        let content = "originalScope: !99, scope: !5, inlinedAt: !10";
        let val = extract_named_ref(content, "scope");
        assert_eq!(val, Some(5));
    }

    // ── Source location resolution ────────────────────────────────────────

    #[test]
    fn instruction_source_line_preserved() {
        let funcs = parse_test();
        let hot = find_func(&funcs, "hot_function");

        // alloca at !dbg !20 -> line 11, col 9
        let alloca = hot.instructions.iter().find(|i| i.opcode == "alloca").unwrap();
        assert_eq!(alloca.source_line, Some(11));
        assert_eq!(alloca.source_col, Some(9));
        assert_eq!(alloca.source_file.as_deref(), Some("/home/user/test_crate/src/lib.rs"));
    }

    #[test]
    fn instruction_through_lexical_block() {
        let funcs = parse_test();
        let hot = find_func(&funcs, "hot_function");

        // load at !dbg !21 -> scope !14 (lexical block) -> file from parent scope !10
        let load = hot.instructions.iter().find(|i| i.opcode == "load").unwrap();
        assert_eq!(load.source_line, Some(12));
        assert_eq!(load.source_col, Some(13));
        assert_eq!(load.source_file.as_deref(), Some("/home/user/test_crate/src/lib.rs"));
    }

    #[test]
    fn column_info_preserved() {
        let funcs = parse_test();
        let hot = find_func(&funcs, "hot_function");

        // Check that different columns on the same line are preserved
        let insns_line12: Vec<_> = hot.instructions.iter()
            .filter(|i| i.source_line == Some(12))
            .collect();
        // load at col 13, gep at col 20
        let cols: Vec<_> = insns_line12.iter().filter_map(|i| i.source_col).collect();
        assert!(cols.contains(&13), "expected col 13 in {:?}", cols);
        assert!(cols.contains(&20), "expected col 20 in {:?}", cols);
    }

    // ── Inline chain resolution ───────────────────────────────────────────

    #[test]
    fn inline_stack_complete_chain() {
        let funcs = parse_test();
        let hot = find_func(&funcs, "hot_function");

        // The tail call at !dbg !26 has inlinedAt: !60
        // !26 = scope !14 -> hot_function, line 14, col 9
        // !60 = scope !61 -> caller_func, line 100, col 10
        let inlined_call = hot.instructions.iter()
            .find(|i| i.opcode == "call" && i.inline_stack.len() > 0)
            .expect("should find an inlined call instruction");

        assert_eq!(inlined_call.inline_stack.len(), 2,
            "inline stack should have 2 frames (outer + inner), got {:?}", inlined_call.inline_stack);

        // Outermost first (may be fully demangled when disasm feature is active)
        let outer = &inlined_call.inline_stack[0];
        assert!(outer.function.contains("caller_func"),
            "outer function should contain 'caller_func', got: {}", outer.function);
        assert_eq!(outer.line, 100);
        assert_eq!(outer.col, 10);
        assert!(outer.file.contains("caller.rs"));

        // Innermost last
        let inner = &inlined_call.inline_stack[1];
        assert!(inner.function.contains("hot_function"),
            "inner function should contain 'hot_function', got: {}", inner.function);
        assert_eq!(inner.line, 14);
        assert_eq!(inner.col, 9);
    }

    #[test]
    fn non_inlined_has_empty_stack() {
        let funcs = parse_test();
        let hot = find_func(&funcs, "hot_function");

        // alloca at !dbg !20 has no inlinedAt -> empty inline_stack
        let alloca = hot.instructions.iter().find(|i| i.opcode == "alloca").unwrap();
        assert!(alloca.inline_stack.is_empty());
    }

    // ── Landing pad / exception handling ──────────────────────────────────

    #[test]
    fn landing_pad_instructions_parsed() {
        let funcs = parse_test();
        let try_fn = find_func(&funcs, "try_ops");

        let opcodes: Vec<&str> = try_fn.instructions.iter().map(|i| i.opcode.as_str()).collect();
        assert!(opcodes.contains(&"invoke"), "should parse invoke: {:?}", opcodes);
        assert!(opcodes.contains(&"landingpad"), "should parse landingpad: {:?}", opcodes);
        assert!(opcodes.contains(&"resume"), "should parse resume: {:?}", opcodes);
    }

    #[test]
    fn landing_pad_source_lines() {
        let funcs = parse_test();
        let try_fn = find_func(&funcs, "try_ops");

        let invoke = try_fn.instructions.iter().find(|i| i.opcode == "invoke").unwrap();
        assert_eq!(invoke.source_line, Some(31));

        let resume = try_fn.instructions.iter().find(|i| i.opcode == "resume").unwrap();
        assert_eq!(resume.source_line, Some(35));
    }

    // ── Phi nodes ─────────────────────────────────────────────────────────

    #[test]
    fn phi_node_parsed_with_source() {
        let funcs = parse_test();
        let hot = find_func(&funcs, "hot_function");

        let phi = hot.instructions.iter().find(|i| i.opcode == "phi").unwrap();
        assert_eq!(phi.source_line, Some(17));
    }

    // ── Index by source line ──────────────────────────────────────────────

    #[test]
    fn index_groups_by_source_line() {
        let funcs = parse_test();
        let hot = find_func(&funcs, "hot_function");

        let idx = index_by_source_line(hot);
        // Line 12 should have multiple instructions (load + gep)
        assert!(idx.get(&12).map(|v| v.len()).unwrap_or(0) >= 2,
            "line 12 should have >= 2 instructions: {:?}", idx.get(&12));
    }

    // ── Metadata ID extraction ────────────────────────────────────────────

    #[test]
    fn extract_metadata_id_valid() {
        assert_eq!(extract_metadata_id("!42 = distinct !DISubprogram(...)"), Some(42));
        assert_eq!(extract_metadata_id("!0 = !{i32 8}"), Some(0));
        assert_eq!(extract_metadata_id("!999 = !DILocation(...)"), Some(999));
    }

    #[test]
    fn extract_metadata_id_invalid() {
        assert_eq!(extract_metadata_id("!DILocation(...)"), None); // no `= `, no number
        assert_eq!(extract_metadata_id("define void @foo()"), None);
        assert_eq!(extract_metadata_id(""), None);
    }

    // ── DIFile parsing ────────────────────────────────────────────────────

    #[test]
    fn resolve_absolute_path() {
        let ir = r#"
define void @foo() !dbg !1 {
  ret void, !dbg !3
}
!1 = distinct !DISubprogram(name: "foo", file: !2, line: 1)
!2 = !DIFile(filename: "/absolute/path.rs", directory: "")
!3 = !DILocation(line: 2, column: 1, scope: !1)
"#;
        let funcs = parse_llvm_ir(ir);
        assert_eq!(funcs[0].source_file.as_deref(), Some("/absolute/path.rs"));
    }

    #[test]
    fn resolve_relative_path_with_directory() {
        let ir = r#"
define void @foo() !dbg !1 {
  ret void, !dbg !3
}
!1 = distinct !DISubprogram(name: "foo", file: !2, line: 1)
!2 = !DIFile(filename: "src/main.rs", directory: "/home/user/project")
!3 = !DILocation(line: 2, column: 1, scope: !1)
"#;
        let funcs = parse_llvm_ir(ir);
        assert_eq!(funcs[0].source_file.as_deref(), Some("/home/user/project/src/main.rs"));
    }

    // ── Brace counting ignores comments ───────────────────────────────────

    #[test]
    fn brace_in_comment_does_not_confuse_parser() {
        let ir = r#"define void @foo() !dbg !1 {
entry:
  ; This comment has {braces} in it
  ret void, !dbg !3
}
!1 = distinct !DISubprogram(name: "foo", file: !2, line: 1)
!2 = !DIFile(filename: "test.rs", directory: "/tmp")
!3 = !DILocation(line: 2, column: 1, scope: !1)
"#;
        let funcs = parse_llvm_ir(ir);
        assert_eq!(funcs.len(), 1);
        // Verify the function body was captured correctly (not truncated)
        assert!(funcs[0].raw_ir.contains("ret void"));
    }

    // ── Empty function ────────────────────────────────────────────────────

    #[test]
    fn empty_function_no_crash() {
        let ir = r#"define void @empty() {
}
"#;
        let funcs = parse_llvm_ir(ir);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].mangled_name, "empty");
        assert!(funcs[0].instructions.is_empty());
    }

    // ── Personality clause ────────────────────────────────────────────────

    #[test]
    fn function_with_personality_clause() {
        let funcs = parse_test();
        let try_fn = find_func(&funcs, "try_ops");
        assert_eq!(try_fn.source_file.as_deref(), Some("/home/user/test_crate/src/lib.rs"));
        assert_eq!(try_fn.start_line, Some(30));
    }

    // ── DILexicalBlock with file ──────────────────────────────────────────

    #[test]
    fn lexical_block_with_own_file() {
        let ir = r#"
define void @foo() !dbg !1 {
  %0 = load i32, ptr null, !dbg !5
  ret void
}
!1 = distinct !DISubprogram(name: "foo", file: !2, line: 1)
!2 = !DIFile(filename: "src/main.rs", directory: "/proj")
!3 = !DIFile(filename: "src/macro_expansion.rs", directory: "/proj")
!4 = !DILexicalBlock(scope: !1, file: !3, line: 50, column: 1)
!5 = !DILocation(line: 55, column: 10, scope: !4)
"#;
        let funcs = parse_llvm_ir(ir);
        let insn = &funcs[0].instructions[0];
        // The load's scope is !4 (lexical block) which has file: !3 (macro_expansion.rs)
        assert_eq!(insn.source_file.as_deref(), Some("/proj/src/macro_expansion.rs"));
        assert_eq!(insn.source_line, Some(55));
    }

    // ── DILexicalBlockFile with file override ────────────────────────────

    #[test]
    fn lexical_block_file_with_own_file() {
        let ir = r#"
define void @bar() !dbg !1 {
  %0 = load i32, ptr null, !dbg !6
  ret void
}
!1 = distinct !DISubprogram(name: "bar", file: !2, line: 1)
!2 = !DIFile(filename: "src/main.rs", directory: "/proj")
!3 = !DIFile(filename: "src/generated.rs", directory: "/proj")
!4 = !DILexicalBlock(scope: !1, file: !2, line: 10, column: 1)
!5 = !DILexicalBlockFile(scope: !4, file: !3, discriminator: 0)
!6 = !DILocation(line: 42, column: 5, scope: !5)
"#;
        let funcs = parse_llvm_ir(ir);
        let insn = &funcs[0].instructions[0];
        // Scope chain: !6 -> !5 (DILexicalBlockFile with file !3)
        assert_eq!(insn.source_file.as_deref(), Some("/proj/src/generated.rs"));
        assert_eq!(insn.source_line, Some(42));
    }

    // ── Continuation line edge cases ────────────────────────────────────

    #[test]
    fn cleanupret_is_not_continuation() {
        assert!(!is_continuation_line("cleanupret from %pad unwind to caller"));
        assert!(!is_continuation_line("cleanuppad within none []"));
    }

    #[test]
    fn cleanup_clause_is_continuation() {
        assert!(is_continuation_line("cleanup"));
        assert!(is_continuation_line("cleanup, !dbg !99"));
    }

    #[test]
    fn closing_bracket_with_metadata_is_continuation() {
        assert!(is_continuation_line("], !dbg !99"));
        assert!(is_continuation_line("]"));
        assert!(is_continuation_line("],"));
        assert!(is_continuation_line("] ; end of switch"));
    }

    #[test]
    fn phi_incoming_value_is_continuation() {
        assert!(is_continuation_line("[ %val1, %bb1 ],"));
        assert!(is_continuation_line("[ %val2, %bb2 ]"));
    }

    #[test]
    fn switch_case_types_are_continuation() {
        assert!(is_continuation_line("i32 0, label %bb0"));
        assert!(is_continuation_line("i64 42, label %bb42"));
        assert!(is_continuation_line("i8 255, label %bb255"));
        assert!(is_continuation_line("i16 1000, label %bb1000"));
        assert!(is_continuation_line("i1 true, label %bb_true"));
    }

    // ── Additional opcode coverage ───────────────────────────────────────

    #[test]
    fn opcode_atomicrmw() {
        assert_eq!(
            extract_opcode("%old = atomicrmw add ptr %p, i32 1 seq_cst").unwrap(),
            "atomicrmw"
        );
    }

    #[test]
    fn opcode_cmpxchg() {
        assert_eq!(
            extract_opcode("%res = cmpxchg ptr %p, i32 %old, i32 %new seq_cst acquire").unwrap(),
            "cmpxchg"
        );
    }

    #[test]
    fn opcode_fence() {
        assert_eq!(extract_opcode("fence acquire").unwrap(), "fence");
        assert_eq!(
            extract_opcode("fence syncscope(\"singlethread\") seq_cst").unwrap(),
            "fence"
        );
    }

    #[test]
    fn opcode_extractvalue() {
        assert_eq!(
            extract_opcode("%v = extractvalue {i32, i32} %agg, 0").unwrap(),
            "extractvalue"
        );
    }

    #[test]
    fn opcode_insertvalue() {
        assert_eq!(
            extract_opcode("%v = insertvalue {i32, i32} undef, i32 %val, 0").unwrap(),
            "insertvalue"
        );
    }

    #[test]
    fn opcode_shufflevector() {
        assert_eq!(
            extract_opcode(
                "%v = shufflevector <4 x i32> %a, <4 x i32> %b, <4 x i32> zeroinitializer"
            )
            .unwrap(),
            "shufflevector"
        );
    }

    #[test]
    fn opcode_select() {
        assert_eq!(
            extract_opcode("%v = select i1 %cond, i32 %a, i32 %b").unwrap(),
            "select"
        );
    }

    #[test]
    fn opcode_freeze() {
        assert_eq!(extract_opcode("%v = freeze i32 %val").unwrap(), "freeze");
    }

    #[test]
    fn opcode_unreachable() {
        assert_eq!(extract_opcode("unreachable").unwrap(), "unreachable");
    }

    #[test]
    fn opcode_switch() {
        assert_eq!(
            extract_opcode("switch i32 %val, label %default [").unwrap(),
            "switch"
        );
    }

    #[test]
    fn opcode_catchswitch() {
        assert_eq!(
            extract_opcode("catchswitch within none [label %handler] unwind to caller").unwrap(),
            "catchswitch"
        );
    }

    #[test]
    fn opcode_catchret() {
        assert_eq!(
            extract_opcode("catchret from %pad to label %dest").unwrap(),
            "catchret"
        );
    }

    #[test]
    fn opcode_cleanupret() {
        assert_eq!(
            extract_opcode("cleanupret from %pad unwind label %dest").unwrap(),
            "cleanupret"
        );
    }

    #[test]
    fn opcode_callbr() {
        assert_eq!(
            extract_opcode("callbr void asm sideeffect \"nop\", \"\"()").unwrap(),
            "callbr"
        );
    }

    #[test]
    fn opcode_indirectbr() {
        assert_eq!(
            extract_opcode("indirectbr ptr %addr, [label %bb1, label %bb2]").unwrap(),
            "indirectbr"
        );
    }

    #[test]
    fn opcode_va_arg() {
        assert_eq!(extract_opcode("%v = va_arg ptr %ap, i32").unwrap(), "va_arg");
    }

    // ── Function linkage types ──────────────────────────────────────────

    #[test]
    fn function_with_linkonce_odr() {
        let ir = r#"
define linkonce_odr void @_ZN3foo3bar17habcdef0123456789E() !dbg !1 {
  ret void, !dbg !3
}
!1 = distinct !DISubprogram(name: "bar", file: !2, line: 5)
!2 = !DIFile(filename: "foo.rs", directory: "/src")
!3 = !DILocation(line: 6, column: 1, scope: !1)
"#;
        let funcs = parse_llvm_ir(ir);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].mangled_name, "_ZN3foo3bar17habcdef0123456789E");
    }

    #[test]
    fn function_with_internal_linkage() {
        let ir = r#"
define internal void @_ZN7private4func17h0000000000000001E() !dbg !1 {
  ret void, !dbg !3
}
!1 = distinct !DISubprogram(name: "func", file: !2, line: 1)
!2 = !DIFile(filename: "lib.rs", directory: "/src")
!3 = !DILocation(line: 2, column: 1, scope: !1)
"#;
        let funcs = parse_llvm_ir(ir);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].mangled_name, "_ZN7private4func17h0000000000000001E");
    }

    #[test]
    fn function_with_private_linkage() {
        let ir = r#"
define private void @helper() !dbg !1 {
  ret void, !dbg !3
}
!1 = distinct !DISubprogram(name: "helper", file: !2, line: 1)
!2 = !DIFile(filename: "lib.rs", directory: "/src")
!3 = !DILocation(line: 2, column: 1, scope: !1)
"#;
        let funcs = parse_llvm_ir(ir);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].mangled_name, "helper");
    }

    // ── Multi-level inline chain ──────────────────────────────────────

    #[test]
    fn three_level_inline_chain() {
        let ir = r#"
define void @outer() !dbg !1 {
  %0 = add i32 1, 2, !dbg !10
  ret void
}
!1 = distinct !DISubprogram(name: "outer", file: !2, line: 1)
!2 = !DIFile(filename: "src/lib.rs", directory: "/proj")
!3 = distinct !DISubprogram(name: "middle", file: !2, line: 20)
!4 = distinct !DISubprogram(name: "inner", file: !5, line: 50)
!5 = !DIFile(filename: "src/util.rs", directory: "/proj")
!10 = !DILocation(line: 55, column: 3, scope: !4, inlinedAt: !11)
!11 = !DILocation(line: 25, column: 7, scope: !3, inlinedAt: !12)
!12 = !DILocation(line: 5, column: 10, scope: !1)
"#;
        let funcs = parse_llvm_ir(ir);
        let insn = &funcs[0].instructions[0];

        // Primary location is the innermost (inner at line 55)
        assert_eq!(insn.source_line, Some(55));
        assert_eq!(insn.source_col, Some(3));
        assert_eq!(insn.source_file.as_deref(), Some("/proj/src/util.rs"));

        // Inline stack: outermost first [outer, middle, inner]
        assert_eq!(insn.inline_stack.len(), 3,
            "3-deep inline chain, got {:?}", insn.inline_stack);
        assert!(insn.inline_stack[0].function.contains("outer"));
        assert_eq!(insn.inline_stack[0].line, 5);
        assert!(insn.inline_stack[1].function.contains("middle"));
        assert_eq!(insn.inline_stack[1].line, 25);
        assert!(insn.inline_stack[2].function.contains("inner"));
        assert_eq!(insn.inline_stack[2].line, 55);
    }

    // ── Switch statement with multi-line cases ────────────────────────

    #[test]
    fn switch_multiline_joined() {
        let ir = r#"
define void @switcher(i32 %val) !dbg !1 {
entry:
  switch i32 %val, label %default [
    i32 0, label %bb0
    i32 1, label %bb1
    i32 2, label %bb2
  ], !dbg !3

default:
  ret void, !dbg !4
bb0:
  ret void, !dbg !5
bb1:
  ret void, !dbg !6
bb2:
  ret void, !dbg !7
}
!1 = distinct !DISubprogram(name: "switcher", file: !2, line: 1)
!2 = !DIFile(filename: "sw.rs", directory: "/proj")
!3 = !DILocation(line: 5, column: 3, scope: !1)
!4 = !DILocation(line: 10, column: 3, scope: !1)
!5 = !DILocation(line: 11, column: 3, scope: !1)
!6 = !DILocation(line: 12, column: 3, scope: !1)
!7 = !DILocation(line: 13, column: 3, scope: !1)
"#;
        let funcs = parse_llvm_ir(ir);
        let f = &funcs[0];

        let switch_insn = f.instructions.iter()
            .find(|i| i.opcode == "switch")
            .expect("should find switch instruction");
        assert_eq!(switch_insn.source_line, Some(5),
            "switch source line should come from !dbg !3, got {:?}",
            switch_insn.source_line);
    }

    // ── Invoke with continuation (to/unwind on next line) ───────────

    #[test]
    fn invoke_continuation_preserves_dbg() {
        let ir = r#"
define void @invoker() personality ptr @__gxx_personality_v0 !dbg !1 {
entry:
  %0 = invoke i32 @callee()
    to label %ok unwind label %err, !dbg !3
ok:
  ret void, !dbg !4
err:
  %1 = landingpad { ptr, i32 }
    catch ptr null, !dbg !5
  resume { ptr, i32 } %1, !dbg !6
}
declare i32 @callee()
declare i32 @__gxx_personality_v0(...)
!1 = distinct !DISubprogram(name: "invoker", file: !2, line: 1)
!2 = !DIFile(filename: "inv.rs", directory: "/proj")
!3 = !DILocation(line: 10, column: 5, scope: !1)
!4 = !DILocation(line: 11, column: 5, scope: !1)
!5 = !DILocation(line: 12, column: 5, scope: !1)
!6 = !DILocation(line: 13, column: 5, scope: !1)
"#;
        let funcs = parse_llvm_ir(ir);
        let f = &funcs[0];

        let invoke = f.instructions.iter()
            .find(|i| i.opcode == "invoke")
            .expect("should find invoke");
        assert_eq!(invoke.source_line, Some(10),
            "invoke should get !dbg from continuation line");

        let lp = f.instructions.iter()
            .find(|i| i.opcode == "landingpad")
            .expect("should find landingpad");
        assert_eq!(lp.source_line, Some(12),
            "landingpad should get !dbg from catch continuation");

        let resume = f.instructions.iter()
            .find(|i| i.opcode == "resume")
            .expect("should find resume");
        assert_eq!(resume.source_line, Some(13));
    }

    // ── Edge case: dbg on define line resolves through DISubprogram ──

    #[test]
    fn define_dbg_resolves_through_subprogram() {
        let ir = r#"
define void @foo() !dbg !1 {
  ret void, !dbg !3
}
!1 = distinct !DISubprogram(name: "foo", file: !2, line: 42, scopeLine: 42)
!2 = !DIFile(filename: "test.rs", directory: "/home")
!3 = !DILocation(line: 43, column: 1, scope: !1)
"#;
        let funcs = parse_llvm_ir(ir);
        assert_eq!(funcs[0].source_file.as_deref(), Some("/home/test.rs"));
        assert_eq!(funcs[0].start_line, Some(42));
    }

    // ── Edge case: quoted function name with special characters ──────

    #[test]
    fn quoted_name_with_special_chars() {
        let ir = r#"
define void @"_ZN3std2io5Write5write17h.special"() !dbg !1 {
  ret void, !dbg !3
}
!1 = distinct !DISubprogram(name: "write", file: !2, line: 1)
!2 = !DIFile(filename: "io.rs", directory: "/std")
!3 = !DILocation(line: 2, column: 1, scope: !1)
"#;
        let funcs = parse_llvm_ir(ir);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].mangled_name, "_ZN3std2io5Write5write17h.special");
    }

    // ── Edge case: function without !dbg on define line ─────────────

    #[test]
    fn function_without_dbg() {
        let ir = r#"define void @no_debug() {
  ret void
}
"#;
        let funcs = parse_llvm_ir(ir);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].mangled_name, "no_debug");
        assert!(funcs[0].source_file.is_none());
        assert!(funcs[0].start_line.is_none());
    }

    // ── Edge case: multiple functions not swallowed ──────────────────

    #[test]
    fn multiple_functions_independent() {
        let ir = r#"
define void @first() !dbg !1 {
  ret void, !dbg !3
}

define void @second() !dbg !4 {
  %0 = add i32 1, 2, !dbg !6
  ret void, !dbg !7
}
!1 = distinct !DISubprogram(name: "first", file: !2, line: 1)
!2 = !DIFile(filename: "test.rs", directory: "/proj")
!3 = !DILocation(line: 2, column: 1, scope: !1)
!4 = distinct !DISubprogram(name: "second", file: !2, line: 10)
!6 = !DILocation(line: 11, column: 5, scope: !4)
!7 = !DILocation(line: 12, column: 1, scope: !4)
"#;
        let funcs = parse_llvm_ir(ir);
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].mangled_name, "first");
        assert_eq!(funcs[0].start_line, Some(1));
        assert_eq!(funcs[1].mangled_name, "second");
        assert_eq!(funcs[1].start_line, Some(10));
        assert_eq!(funcs[1].instructions.len(), 2);
    }

    // ── Continuation: %var = ... should NOT be continuation ─────────

    #[test]
    fn assignment_not_false_continuation() {
        assert!(!is_continuation_line("%to_var = add i32 1, 2"));
    }

    // ── is_label edge cases ─────────────────────────────────────────────

    #[test]
    fn label_with_dots() {
        assert!(is_label(".Ltmp0:"));
        assert!(is_label("bb.exit:"));
    }

    #[test]
    fn label_numeric() {
        assert!(is_label("42:"));
        assert!(is_label("0:"));
    }

    #[test]
    fn store_not_label() {
        assert!(!is_label("store i64 %5, ptr %self, align 8, !dbg !27"));
    }

    // ── Discriminator extraction (D2) ─────────────────────────────────

    #[test]
    fn discriminator_from_lexical_block_file() {
        let ir = r#"
define void @branchy() !dbg !1 {
  %0 = load i32, ptr null, !dbg !10
  %1 = add i32 %0, 1, !dbg !11
  ret void
}
!1 = distinct !DISubprogram(name: "branchy", file: !2, line: 1)
!2 = !DIFile(filename: "test.rs", directory: "/proj")
!3 = !DILexicalBlock(scope: !1, file: !2, line: 5, column: 5)
!4 = !DILexicalBlockFile(scope: !3, file: !2, discriminator: 3)
!5 = !DILexicalBlockFile(scope: !3, file: !2, discriminator: 7)
!10 = !DILocation(line: 5, column: 10, scope: !4)
!11 = !DILocation(line: 5, column: 10, scope: !5)
"#;
        let funcs = parse_llvm_ir(ir);
        let f = &funcs[0];

        // Instruction in scope !4 (discriminator=3)
        let insn0 = &f.instructions[0];
        assert_eq!(insn0.source_line, Some(5));
        assert_eq!(insn0.source_col, Some(10));
        assert_eq!(insn0.discriminator, Some(3));

        // Instruction in scope !5 (discriminator=7)
        let insn1 = &f.instructions[1];
        assert_eq!(insn1.source_line, Some(5));
        assert_eq!(insn1.source_col, Some(10));
        assert_eq!(insn1.discriminator, Some(7));
    }

    #[test]
    fn discriminator_zero_treated_as_none() {
        // discriminator: 0 is the default — should NOT surface as Some(0)
        let ir = r#"
define void @foo() !dbg !1 {
  %0 = load i32, ptr null, !dbg !5
  ret void
}
!1 = distinct !DISubprogram(name: "foo", file: !2, line: 1)
!2 = !DIFile(filename: "test.rs", directory: "/proj")
!3 = !DILexicalBlock(scope: !1, file: !2, line: 10, column: 1)
!4 = !DILexicalBlockFile(scope: !3, file: !2, discriminator: 0)
!5 = !DILocation(line: 10, column: 5, scope: !4)
"#;
        let funcs = parse_llvm_ir(ir);
        let insn = &funcs[0].instructions[0];
        assert_eq!(insn.discriminator, None, "discriminator 0 should be treated as None");
    }

    #[test]
    fn no_discriminator_without_block_file() {
        // When scope chain has no DILexicalBlockFile, discriminator should be None
        let ir = r#"
define void @plain() !dbg !1 {
  %0 = add i32 1, 2, !dbg !3
  ret void
}
!1 = distinct !DISubprogram(name: "plain", file: !2, line: 1)
!2 = !DIFile(filename: "test.rs", directory: "/proj")
!3 = !DILocation(line: 5, column: 3, scope: !1)
"#;
        let funcs = parse_llvm_ir(ir);
        assert_eq!(funcs[0].instructions[0].discriminator, None);
    }

    #[test]
    fn existing_test_ir_discriminator_zero() {
        // The main TEST_IR has !15 = !DILexicalBlockFile(scope: !14, file: !3, discriminator: 0)
        // Instructions scoped through !15 should have discriminator=None (0 is treated as absent)
        let funcs = parse_test();
        let hot = find_func(&funcs, "hot_function");
        // All instructions in hot_function should have None discriminator
        // (the only DILexicalBlockFile has discriminator: 0)
        for insn in &hot.instructions {
            assert_eq!(insn.discriminator, None,
                "insn '{}' should have no discriminator (0 = absent)", insn.opcode);
        }
    }
}
