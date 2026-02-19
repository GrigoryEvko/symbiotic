//! LLVM IR parser — extract functions and source mappings from `.ll` files.
//!
//! Parses `.ll` files emitted by `rustc --emit=llvm-ir` (or `RUSTFLAGS="--emit=llvm-ir"`).
//! Extracts function definitions, per-instruction `!dbg` source mappings, and inline
//! call chains via `!DILocation` → `inlinedAt` metadata traversal.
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
    },
    DILexicalBlockFile {
        scope_id: u32,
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

/// Parse `!DISubprogram(name: "N", ...file: !F...line: L)`.
fn parse_di_subprogram(line: &str) -> Option<MetadataNode> {
    let content = extract_parens(line, "!DISubprogram(")?;
    Some(MetadataNode::DISubprogram {
        name: extract_named_string(content, "name")
            .unwrap_or_default()
            .to_string(),
        file_id: extract_named_ref(content, "file"),
        line: extract_named_u32(content, "line").unwrap_or(0),
    })
}

/// Parse `!DILexicalBlock(...scope: !S...)`.
fn parse_di_lexical_block(line: &str) -> Option<MetadataNode> {
    let content = extract_parens(line, "!DILexicalBlock(")?;
    Some(MetadataNode::DILexicalBlock {
        scope_id: extract_named_ref(content, "scope")?,
    })
}

/// Parse `!DILexicalBlockFile(...scope: !S...)`.
fn parse_di_lexical_block_file(line: &str) -> Option<MetadataNode> {
    let content = extract_parens(line, "!DILexicalBlockFile(")?;
    Some(MetadataNode::DILexicalBlockFile {
        scope_id: extract_named_ref(content, "scope")?,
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
fn extract_named_ref(content: &str, key: &str) -> Option<u32> {
    let pattern = format!("{}: !", key);
    let start = content.find(&pattern)? + pattern.len();
    let rest = &content[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse().ok()
}

/// Extract `key: "value"` returning the unquoted string.
fn extract_named_string<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    let pattern = format!("{}: \"", key);
    let start = content.find(&pattern)? + pattern.len();
    let rest = &content[start..];
    // Handle LLVM's escaped quotes (\22 = ")
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Find `key: ` and return the start of the value.
fn find_key(content: &str, key: &str) -> Option<usize> {
    let pattern = format!("{}: ", key);
    let pos = content.find(&pattern)?;
    Some(pos + pattern.len())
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

fn parse_function_block(
    lines: &[&str],
    pos: &mut usize,
    metadata: &HashMap<u32, MetadataNode>,
) -> Option<IrFunction> {
    let def_line = lines[*pos];

    // Extract mangled name: everything between @ and (
    let at_pos = def_line.find('@')?;
    let rest = &def_line[at_pos + 1..];
    let name_end = rest.find('(')?;
    let mangled_name = rest[..name_end].to_string();

    // Extract !dbg reference on the define line
    let def_dbg_id = extract_dbg_ref(def_line);

    // Collect function body until closing `}`
    let func_start = *pos;
    let mut body_lines = Vec::new();
    let mut instructions = Vec::new();
    let mut brace_depth = 0;

    loop {
        if *pos >= lines.len() {
            break;
        }
        let line = lines[*pos];
        body_lines.push(line);

        // Track brace depth
        for ch in line.chars() {
            match ch {
                '{' => brace_depth += 1,
                '}' => brace_depth -= 1,
                _ => {}
            }
        }

        // Parse instructions inside the function body (skip first line = define)
        if *pos > func_start {
            let trimmed = line.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with('}')
                && !trimmed.starts_with(';')
            {
                if let Some(insn) = parse_ir_instruction(trimmed, *pos as u32 + 1, metadata) {
                    instructions.push(insn);
                }
            }
        }

        *pos += 1;

        if brace_depth == 0 {
            break;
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

fn parse_ir_instruction(
    trimmed: &str,
    line_num: u32,
    metadata: &HashMap<u32, MetadataNode>,
) -> Option<IrInstruction> {
    // Skip labels (e.g., `entry:`, `bb2:`)
    if trimmed.ends_with(':') && !trimmed.contains('=') && !trimmed.contains(',') {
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

    Some(IrInstruction {
        ir_line_num: line_num,
        text: trimmed.to_string(),
        opcode,
        source_file,
        source_line,
        source_col,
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

/// Extract the LLVM opcode from an instruction line.
fn extract_opcode(line: &str) -> Option<String> {
    let text = if let Some(eq_pos) = line.find(" = ") {
        // `%var = <opcode> ...`
        line[eq_pos + 3..].trim_start()
    } else {
        line
    };

    // First word is the opcode
    let word = text.split_whitespace().next()?;

    // Filter out things that aren't opcodes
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
fn resolve_full_location(
    id: u32,
    metadata: &HashMap<u32, MetadataNode>,
) -> (Option<String>, Option<u32>, Option<u32>, Vec<InlineFrame>) {
    let mut inline_stack = Vec::new();
    let mut current_id = Some(id);
    let mut top_file = None;
    let mut top_line = None;
    let mut top_col = None;

    // Walk the inlinedAt chain (innermost → outermost)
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
                // Get function name from scope
                let func_name = resolve_function_name(*scope_id, metadata)
                    .unwrap_or_default();
                let file = resolve_file_from_scope(*scope_id, metadata)
                    .unwrap_or_default();

                if top_file.is_none() {
                    top_file = Some(file.clone());
                    top_line = Some(*line);
                    top_col = Some(*column);
                }

                if inlined_at.is_some() {
                    // This is an inlined frame — record it
                    inline_stack.push(InlineFrame {
                        function: func_name,
                        file,
                        line: *line,
                        col: *column,
                    });
                }

                current_id = *inlined_at;
            }
            _ => break,
        }
    }

    // Reverse so outermost is first (matches user expectation)
    inline_stack.reverse();

    (top_file, top_line, top_col, inline_stack)
}

/// Walk scope chain to find the enclosing function name.
fn resolve_function_name(scope_id: u32, metadata: &HashMap<u32, MetadataNode>) -> Option<String> {
    let mut current = scope_id;
    for _ in 0..20 {
        // depth limit to prevent infinite loops
        match metadata.get(&current)? {
            MetadataNode::DISubprogram { name, .. } => {
                return Some(name.clone());
            }
            MetadataNode::DILexicalBlock { scope_id } => {
                current = *scope_id;
            }
            MetadataNode::DILexicalBlockFile { scope_id } => {
                current = *scope_id;
            }
            _ => return None,
        }
    }
    None
}

/// Walk scope chain to find the source file.
fn resolve_file_from_scope(scope_id: u32, metadata: &HashMap<u32, MetadataNode>) -> Option<String> {
    let mut current = scope_id;
    for _ in 0..20 {
        match metadata.get(&current)? {
            MetadataNode::DISubprogram { file_id, .. } => {
                return file_id.and_then(|fid| resolve_file(fid, metadata));
            }
            MetadataNode::DILexicalBlock { scope_id } => {
                current = *scope_id;
            }
            MetadataNode::DILexicalBlockFile { scope_id } => {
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
