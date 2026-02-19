//! MIR parser — extract functions and source mappings from MIR dump files.
//!
//! Parses MIR files from `rustc -Z dump-mir=all` (nightly only).
//! MIR scope annotations are MORE precise than LLVM IR's `!dbg` because they
//! include both start AND end source positions.
//!
//! Pattern: `// scope N at src/lib.rs:39:5: 39:30`
//! This means the statement spans from column 5 to column 30 on line 39.

use std::collections::BTreeMap;

// ─── Output types ─────────────────────────────────────────────────────────────

/// A parsed MIR function.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MirFunction {
    /// Function name (demangled)
    pub name: String,
    /// Source file where function is defined
    pub source_file: Option<String>,
    /// Start/end span of the function definition
    pub source_span: Option<SourceSpan>,
    /// Basic blocks
    pub basic_blocks: Vec<MirBasicBlock>,
    /// Raw MIR text
    pub raw_mir: String,
}

/// A MIR basic block.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MirBasicBlock {
    /// Block ID (e.g., 0 for bb0)
    pub id: u32,
    /// Statements in the block
    pub statements: Vec<MirStatement>,
    /// The terminator (last statement)
    pub terminator: Option<MirStatement>,
}

/// A single MIR statement with source span.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MirStatement {
    /// Raw statement text
    pub text: String,
    /// Source file
    pub source_file: Option<String>,
    /// Source start line
    pub source_line: Option<u32>,
    /// Source start column
    pub source_col: Option<u32>,
    /// Source end line (MIR-exclusive — DWARF doesn't have this)
    pub source_end_line: Option<u32>,
    /// Source end column
    pub source_end_col: Option<u32>,
    /// Scope ID
    pub scope: u32,
}

/// Source span with start and end positions.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct SourceSpan {
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

// ─── Public API ───────────────────────────────────────────────────────────────

/// Parse a MIR dump file and extract all functions.
pub fn parse_mir(source: &str) -> Vec<MirFunction> {
    let lines: Vec<&str> = source.lines().collect();
    extract_functions(&lines)
}

/// Parse a MIR dump file from disk.
pub fn parse_mir_file(path: &std::path::Path) -> std::io::Result<Vec<MirFunction>> {
    let source = std::fs::read_to_string(path)?;
    Ok(parse_mir(&source))
}

/// Scan a directory for MIR dump files and parse all of them.
pub fn parse_mir_directory(dir: &std::path::Path) -> std::io::Result<Vec<MirFunction>> {
    let mut all_functions = Vec::new();

    if !dir.exists() || !dir.is_dir() {
        return Ok(all_functions);
    }

    // MIR files are named like: <crate_name>.<function>.-------.mir
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("mir") {
            match parse_mir_file(&path) {
                Ok(funcs) => all_functions.extend(funcs),
                Err(e) => {
                    eprintln!("[mir-parser] Failed to parse {}: {}", path.display(), e);
                }
            }
        }
    }

    Ok(all_functions)
}

// ─── Function extraction ──────────────────────────────────────────────────────

fn extract_functions(lines: &[&str]) -> Vec<MirFunction> {
    let mut functions = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let trimmed = lines[i].trim();

        // Look for function header: `fn <name>(<args>) -> <ret> {`
        if trimmed.starts_with("fn ") && trimmed.ends_with('{') {
            if let Some(func) = parse_function_block(lines, &mut i) {
                functions.push(func);
            }
        } else {
            i += 1;
        }
    }

    functions
}

fn parse_function_block(lines: &[&str], pos: &mut usize) -> Option<MirFunction> {
    let header = lines[*pos].trim();

    // Extract function name from `fn <name>(`
    let fn_start = header.find("fn ")? + 3;
    let paren_pos = header[fn_start..].find('(')?;
    let name = header[fn_start..fn_start + paren_pos].trim().to_string();

    let func_start = *pos;
    let mut raw_lines = Vec::new();
    let mut basic_blocks = Vec::new();
    let mut func_span: Option<SourceSpan> = None;
    let mut func_file: Option<String> = None;
    let mut brace_depth = 0;

    // Track current basic block
    let mut current_bb: Option<(u32, Vec<MirStatement>)> = None;

    loop {
        if *pos >= lines.len() {
            break;
        }
        let line = lines[*pos];
        raw_lines.push(line);

        for ch in line.chars() {
            match ch {
                '{' => brace_depth += 1,
                '}' => brace_depth -= 1,
                _ => {}
            }
        }

        let trimmed = line.trim();

        // Parse scope annotation on this line
        let scope_info = parse_scope_annotation(trimmed);

        // Capture function-level span from first scope annotation
        if *pos == func_start {
            if let Some((_, file, span)) = &scope_info {
                func_file = file.clone();
                func_span = *span;
            }
        }

        // Parse basic block start: `bbN: {` or `bbN:`
        if let Some(bb_id) = parse_bb_header(trimmed) {
            // Emit previous block
            if let Some((prev_id, prev_stmts)) = current_bb.take() {
                let terminator = None; // set below if applicable
                basic_blocks.push(MirBasicBlock {
                    id: prev_id,
                    statements: prev_stmts,
                    terminator,
                });
            }
            current_bb = Some((bb_id, Vec::new()));
        }

        // Parse statements inside a basic block
        if *pos > func_start && current_bb.is_some() {
            if !trimmed.is_empty()
                && !trimmed.starts_with('}')
                && !trimmed.starts_with("bb")
                && !trimmed.starts_with("//")
                && !trimmed.starts_with("debug ")
                && !trimmed.starts_with("let ")
                && !trimmed.starts_with("scope ")
            {
                let (scope, file, span) = scope_info
                    .unwrap_or((0, None, None));

                let stmt = MirStatement {
                    text: trimmed.to_string(),
                    source_file: file,
                    source_line: span.map(|s| s.start_line),
                    source_col: span.map(|s| s.start_col),
                    source_end_line: span.map(|s| s.end_line),
                    source_end_col: span.map(|s| s.end_col),
                    scope,
                };

                if let Some((_, ref mut stmts)) = current_bb {
                    stmts.push(stmt);
                }
            }
        }

        *pos += 1;

        if brace_depth == 0 && *pos > func_start + 1 {
            break;
        }
    }

    // Emit last basic block
    if let Some((bb_id, stmts)) = current_bb {
        // Last statement in block is the terminator
        let (statements, terminator) = if stmts.len() > 1 {
            let mut s = stmts;
            let t = s.pop();
            (s, t)
        } else {
            (stmts, None)
        };

        basic_blocks.push(MirBasicBlock {
            id: bb_id,
            statements,
            terminator,
        });
    }

    let raw_mir = raw_lines.join("\n");

    Some(MirFunction {
        name,
        source_file: func_file,
        source_span: func_span,
        basic_blocks,
        raw_mir,
    })
}

// ─── Parsing helpers ──────────────────────────────────────────────────────────

/// Parse `// scope N at path/file.rs:L:C: EL:EC` annotations.
///
/// Returns `(scope_id, Option<file>, Option<span>)`.
fn parse_scope_annotation(line: &str) -> Option<(u32, Option<String>, Option<SourceSpan>)> {
    let scope_pos = line.find("// scope ")?;
    let rest = &line[scope_pos + 9..]; // skip "// scope "

    // Parse scope number
    let num_end = rest.find(|c: char| !c.is_ascii_digit())?;
    let scope_id: u32 = rest[..num_end].parse().ok()?;

    // Look for " at "
    let at_pos = rest.find(" at ")?;
    let loc_str = &rest[at_pos + 4..];

    // Parse location: `path/file.rs:L:C[: EL:EC]`
    parse_mir_location(loc_str).map(|(file, span)| (scope_id, Some(file), Some(span)))
}

/// Parse `path/file.rs:L:C: EL:EC` into (file, span).
fn parse_mir_location(s: &str) -> Option<(String, SourceSpan)> {
    // The challenge: file path may contain colons (e.g., Windows paths)
    // Strategy: find the rightmost sequence of `:N:N` or `:N:N: N:N`
    // and split there.

    // Find all colon positions
    let bytes = s.as_bytes();
    let mut colon_positions: Vec<usize> = Vec::new();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b':' {
            colon_positions.push(i);
        }
    }

    if colon_positions.len() < 2 {
        return None;
    }

    // Try to parse from the end: look for patterns like `:L:C: EL:EC` or `:L:C`
    // Try 4-number span first: file:L:C: EL:EC (5 colons from file path split)
    for window_start in 0..colon_positions.len().saturating_sub(3) {
        let c1 = colon_positions[window_start];
        let c2 = colon_positions[window_start + 1];

        let file_part = s[..c1].trim();
        let after_first = &s[c1 + 1..];

        // Try parsing L:C: EL:EC
        if let Some(span) = parse_span_numbers(after_first) {
            return Some((file_part.to_string(), span));
        }

        // Try parsing just L:C
        let l_str = &s[c1 + 1..c2];
        let after_c2 = &s[c2 + 1..];
        let c_end = after_c2
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_c2.len());
        let c_str = &after_c2[..c_end];

        if let (Ok(line), Ok(col)) = (l_str.parse::<u32>(), c_str.parse::<u32>()) {
            return Some((
                file_part.to_string(),
                SourceSpan {
                    start_line: line,
                    start_col: col,
                    end_line: line,
                    end_col: col,
                },
            ));
        }
    }

    None
}

/// Try to parse `L:C: EL:EC` (with the separator being `: ` between start and end).
fn parse_span_numbers(s: &str) -> Option<SourceSpan> {
    // Format: "39:5: 39:30" or "39:5: 43:2"
    let separator = s.find(": ")?;
    let start_part = &s[..separator];
    let end_part = &s[separator + 2..];

    let (start_line, start_col) = parse_line_col(start_part)?;
    let (end_line, end_col) = parse_line_col(end_part)?;

    Some(SourceSpan {
        start_line,
        start_col,
        end_line,
        end_col,
    })
}

/// Parse `L:C` into (line, col).
fn parse_line_col(s: &str) -> Option<(u32, u32)> {
    let colon = s.find(':')?;
    let line: u32 = s[..colon].trim().parse().ok()?;
    let col_str = &s[colon + 1..];
    let col_end = col_str
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(col_str.len());
    let col: u32 = col_str[..col_end].parse().ok()?;
    Some((line, col))
}

/// Parse `bbN:` or `bbN: {` to extract the basic block ID.
fn parse_bb_header(line: &str) -> Option<u32> {
    let trimmed = line.trim();
    if !trimmed.starts_with("bb") {
        return None;
    }
    let rest = &trimmed[2..];
    let num_end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    if num_end == 0 {
        return None;
    }
    let following = &rest[num_end..];
    // Must be followed by ':' or ': {'
    if !following.starts_with(':') {
        return None;
    }
    rest[..num_end].parse().ok()
}

// ─── Utility: index by source line ────────────────────────────────────────────

/// Build an index from source line → statement indices (across all blocks).
pub fn index_by_source_line(func: &MirFunction) -> BTreeMap<u32, Vec<(u32, usize)>> {
    let mut index: BTreeMap<u32, Vec<(u32, usize)>> = BTreeMap::new();
    for bb in &func.basic_blocks {
        for (i, stmt) in bb.statements.iter().enumerate() {
            if let Some(line) = stmt.source_line {
                index.entry(line).or_default().push((bb.id, i));
            }
        }
        if let Some(ref term) = bb.terminator {
            if let Some(line) = term.source_line {
                index.entry(line).or_default().push((bb.id, bb.statements.len()));
            }
        }
    }
    index
}
