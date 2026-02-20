//! MIR parser — extract functions and source mappings from MIR dump files.
//!
//! Parses MIR files from `rustc -Z dump-mir=all` or `rustc --emit=mir` (nightly only).
//! MIR scope annotations are MORE precise than LLVM IR's `!dbg` because they
//! include both start AND end source positions.
//!
//! Pattern: `// scope N at src/lib.rs:39:5: 39:30`
//! This means the statement spans from column 5 to column 30 on line 39.
//!
//! ## Fixes over the original version
//!
//! 1. **Terminator extraction for ALL blocks**: Previous version only extracted
//!    terminators for the last block. Now `finalize_block` runs for every block,
//!    using `is_terminator_text()` to classify the last statement.
//! 2. **Single-statement blocks**: A block with only `return;` or `goto -> bb1;`
//!    correctly gets `statements: [], terminator: Some(return)`.
//! 3. **Scope annotation stripping**: The `// scope N at ...` suffix is stripped
//!    from `MirStatement.text` so the display is clean.
//! 4. **Scope inheritance**: Statements without their own scope annotation inherit
//!    the most recent scope context from the enclosing block.
//! 5. **`parse_mir_location` reverse scan**: Now scans from the END of colon
//!    positions to correctly handle file paths with colons (Windows `C:\...`).
//! 6. **Brace counting skips comments**: Braces after `//` are no longer counted,
//!    preventing mismatched depth from scope annotations.
//! 7. **`is_terminator` field**: `MirStatement` now carries `is_terminator` to
//!    enable downstream classification without re-parsing text.
//! 8. **`bb` prefix filter fix**: Changed from `starts_with("bb")` (which would
//!    skip statements referencing variables like `bb_count`) to only skipping
//!    actual `bbN:` header lines via `parse_bb_header`.
//! 9. **`scope` block parsing**: `scope N {` lines are still skipped as metadata,
//!    but the scope ID is tracked for inheritance by subsequent statements.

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
    /// Statements in the block (everything except the terminator)
    pub statements: Vec<MirStatement>,
    /// The terminator (last statement — controls flow to successors)
    pub terminator: Option<MirStatement>,
}

/// A single MIR statement with source span.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MirStatement {
    /// Raw statement text (scope annotation stripped for clean display)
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
    /// Whether this statement is a terminator (controls flow between blocks)
    pub is_terminator: bool,
}

/// Source span with start and end positions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

/// Classify a trimmed MIR line to decide whether it should be skipped as metadata.
///
/// Returns true for structural/metadata lines that are NOT executable statements.
fn is_metadata_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    // Closing braces
    if trimmed == "}" {
        return true;
    }
    // Pure comment lines (scope annotations on statement lines are handled separately)
    if trimmed.starts_with("//") {
        return true;
    }
    // Variable declarations: `let mut _0: ();`
    if trimmed.starts_with("let ") {
        return true;
    }
    // Debug variable bindings: `debug vec => _1;`
    if trimmed.starts_with("debug ") {
        return true;
    }
    // Scope block headers/footers: `scope 1 {` or `scope 1 (inlined ...) {`
    if trimmed.starts_with("scope ") {
        return true;
    }
    false
}

/// Check if a MIR statement is a terminator based on its text.
///
/// MIR terminators control flow between basic blocks. They are always the last
/// statement in a block and include: goto, switchInt, call (with `-> bbN`),
/// return, drop, assert, unreachable, resume, yield, falseEdge, falseUnwind.
fn is_terminator_text(text: &str) -> bool {
    // Strip leading assignment for call terminators: `_0 = func() -> bb1;`
    let check = if let Some(eq_pos) = text.find(" = ") {
        text[eq_pos + 3..].trim_start()
    } else {
        text
    };

    check.starts_with("goto ")
        || check.starts_with("goto;")
        || check.starts_with("switchInt(")
        || check.starts_with("return;") || check == "return"
        || check.starts_with("drop(")
        || check.starts_with("dropAndReplace(")
        || check.starts_with("assert(")
        || check.starts_with("unreachable;") || check == "unreachable"
        || check.starts_with("resume;") || check == "resume"
        || check.starts_with("abort;") || check == "abort"
        || check.starts_with("terminate;") || check == "terminate"
        || check.starts_with("yield(")
        || check.starts_with("falseEdge ")
        || check.starts_with("falseUnwind ")
        || check.starts_with("unwind ")
        || check.starts_with("coroutineDrop;") || check == "coroutineDrop"
        || check.starts_with("tailcall ")
        // Call terminators: successor block reference after `->` with a block target.
        // Use a strict pattern to avoid false positives on operand strings.
        || has_successor_target(text)
}

/// Check if a MIR statement text contains a successor block target.
///
/// Matches patterns like `-> bb1;`, `-> [return: bb1, unwind: bb2];`, and
/// `-> bb1 (cleanup);`. Uses structural validation to avoid false positives
/// from arbitrary text containing ` -> `.
fn has_successor_target(text: &str) -> bool {
    // Find ` -> ` and check that what follows looks like a block reference
    let mut search_from = 0;
    while let Some(arrow_pos) = text[search_from..].find(" -> ") {
        let abs_pos = search_from + arrow_pos + 4; // position after " -> "
        let rest = &text[abs_pos..];
        if rest.starts_with("bb") || rest.starts_with('[') {
            return true;
        }
        search_from = abs_pos;
    }
    false
}

/// Strip the `// scope N at ...` annotation suffix from a statement line.
fn strip_scope_annotation(line: &str) -> String {
    if let Some(pos) = line.find("// scope ") {
        line[..pos].trim_end().to_string()
    } else if let Some(pos) = line.find("// in scope ") {
        line[..pos].trim_end().to_string()
    } else {
        line.to_string()
    }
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
    let mut brace_depth: i32 = 0;

    // Track current basic block and its accumulated statements
    let mut current_bb: Option<(u32, Vec<MirStatement>)> = None;

    // Track the last seen scope ID for inheritance by unannotated statements
    let mut current_scope: u32 = 0;
    let mut current_scope_file: Option<String> = None;

    loop {
        if *pos >= lines.len() {
            break;
        }
        let line = lines[*pos];
        raw_lines.push(line);

        // Count braces, but skip content after `//` to avoid miscounting
        // braces in scope annotations like `// scope 1 {`
        let code_part = line.find("//").map(|p| &line[..p]).unwrap_or(line);
        for ch in code_part.chars() {
            match ch {
                '{' => brace_depth += 1,
                '}' => brace_depth -= 1,
                _ => {}
            }
        }

        let trimmed = line.trim();

        // Parse scope annotation on this line (even on metadata lines,
        // to track the current scope context for inheritance)
        let scope_info = parse_scope_annotation(trimmed);

        // Also check for `// in scope N at ...` format on variable declarations
        let in_scope_info = if scope_info.is_none() {
            parse_in_scope_annotation(trimmed)
        } else {
            None
        };

        let effective_scope_info = scope_info.clone().or(in_scope_info);

        // Capture function-level span from the first scope-0 annotation.
        // Scope 0 is the function body scope. We take the first one we see
        // since it covers the broadest range.
        if func_span.is_none() {
            if let Some((sid, ref file, span)) = effective_scope_info {
                if sid == 0 {
                    func_file = file.clone();
                    func_span = span;
                }
            }
        }

        // Update current scope context for inheritance by unannotated statements
        if let Some((sid, ref file, _)) = effective_scope_info {
            current_scope = sid;
            if file.is_some() {
                current_scope_file = file.clone();
            }
        }

        // Parse basic block start: `bbN: {` or `bbN:` or `bbN (cleanup): {`
        let bb_id = parse_bb_header(trimmed);
        if let Some(id) = bb_id {
            // Finalize and emit previous block with proper terminator extraction
            if let Some((prev_id, stmts)) = current_bb.take() {
                basic_blocks.push(finalize_block(prev_id, stmts));
            }
            current_bb = Some((id, Vec::new()));
        }

        // Parse statements inside a basic block (skip bb headers and metadata)
        if *pos > func_start && current_bb.is_some() && bb_id.is_none() {
            if !is_metadata_line(trimmed) {
                // Strip scope annotation from statement text for clean display
                let stmt_text = strip_scope_annotation(trimmed);

                if !stmt_text.is_empty() {
                    let (scope, file, span) = effective_scope_info.clone()
                        .unwrap_or_else(|| (current_scope, current_scope_file.clone(), None));

                    let is_term = is_terminator_text(&stmt_text);

                    let stmt = MirStatement {
                        text: stmt_text,
                        source_file: file,
                        source_line: span.map(|s| s.start_line),
                        source_col: span.map(|s| s.start_col),
                        source_end_line: span.map(|s| s.end_line),
                        source_end_col: span.map(|s| s.end_col),
                        scope,
                        is_terminator: is_term,
                    };

                    if let Some((_, ref mut stmts)) = current_bb {
                        stmts.push(stmt);
                    }
                }
            }
        }

        *pos += 1;

        if brace_depth <= 0 && *pos > func_start + 1 {
            break;
        }
    }

    // Finalize and emit last basic block
    if let Some((bb_id, stmts)) = current_bb {
        basic_blocks.push(finalize_block(bb_id, stmts));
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

/// Finalize a basic block: extract the terminator from the statement list.
///
/// In valid MIR, every basic block ends with exactly one terminator. The last
/// statement in the list is always the terminator. For blocks with a single
/// statement (like `return;`), that statement IS the terminator, leaving
/// `statements` empty.
///
/// Handles edge cases: if the last statement is not recognized as a terminator
/// (e.g., truncated MIR dump or new terminator syntax), we still pop it as the
/// terminator but ensure `is_terminator` is set correctly.
fn finalize_block(id: u32, mut stmts: Vec<MirStatement>) -> MirBasicBlock {
    if stmts.is_empty() {
        return MirBasicBlock {
            id,
            statements: Vec::new(),
            terminator: None,
        };
    }

    // Scan from the end to find the actual terminator. In valid MIR this is
    // always the last statement, but malformed dumps may have trailing
    // non-terminator lines.
    let mut term_idx = None;
    for i in (0..stmts.len()).rev() {
        if stmts[i].is_terminator {
            term_idx = Some(i);
            break;
        }
    }

    let terminator = if let Some(idx) = term_idx {
        // Remove the terminator from its position; everything after it stays
        // in statements (shouldn't happen in valid MIR but handles edge cases)
        let mut term = stmts.remove(idx);
        term.is_terminator = true;
        Some(term)
    } else {
        // No recognized terminator found — pop the last statement as a
        // best-effort guess (MIR spec says every block has exactly one).
        // Mark it as a terminator since it occupies that role.
        let mut term = stmts.pop().unwrap();
        term.is_terminator = true;
        Some(term)
    };

    MirBasicBlock {
        id,
        statements: stmts,
        terminator,
    }
}

// ─── Parsing helpers ──────────────────────────────────────────────────────────

/// Parse `// scope N at path/file.rs:L:C: EL:EC` annotations.
///
/// Returns `(scope_id, Option<file>, Option<span>)`.
fn parse_scope_annotation(line: &str) -> Option<(u32, Option<String>, Option<SourceSpan>)> {
    let scope_pos = line.find("// scope ")?;
    let rest = &line[scope_pos + 9..]; // skip "// scope "

    // Parse scope number
    let num_end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    if num_end == 0 {
        return None;
    }
    let scope_id: u32 = rest[..num_end].parse().ok()?;

    // Look for " at " — if missing, return scope ID without location
    let Some(at_pos) = rest.find(" at ") else {
        return Some((scope_id, None, None));
    };
    let loc_str = &rest[at_pos + 4..];

    // Parse location: `path/file.rs:L:C[: EL:EC]`
    match parse_mir_location(loc_str) {
        Some((file, span)) => Some((scope_id, Some(file), Some(span))),
        None => Some((scope_id, None, None)),
    }
}

/// Parse `// in scope N at path/file.rs:L:C: EL:EC` annotations.
///
/// This is the format used on variable declaration lines:
/// `let mut _1: i32; // in scope 0 at src/main.rs:2:9: 2:14`
fn parse_in_scope_annotation(line: &str) -> Option<(u32, Option<String>, Option<SourceSpan>)> {
    let scope_pos = line.find("// in scope ")?;
    let rest = &line[scope_pos + 12..]; // skip "// in scope "

    let num_end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    if num_end == 0 {
        return None;
    }
    let scope_id: u32 = rest[..num_end].parse().ok()?;

    let Some(at_pos) = rest.find(" at ") else {
        return Some((scope_id, None, None));
    };
    let loc_str = &rest[at_pos + 4..];

    match parse_mir_location(loc_str) {
        Some((file, span)) => Some((scope_id, Some(file), Some(span))),
        None => Some((scope_id, None, None)),
    }
}

/// Parse `path/file.rs:L:C: EL:EC` into (file, span).
///
/// Scans from the END of colon positions to correctly handle file paths
/// containing colons (e.g., Windows `C:\Users\...`).
fn parse_mir_location(s: &str) -> Option<(String, SourceSpan)> {
    let s = s.trim();

    // Collect all colon positions
    let colon_positions: Vec<usize> = s
        .char_indices()
        .filter(|&(_, c)| c == ':')
        .map(|(i, _)| i)
        .collect();

    if colon_positions.len() < 2 {
        return None;
    }

    // Scan from the END to find the rightmost valid location pattern.
    // This avoids being confused by colons in file paths.
    let len = colon_positions.len();

    for idx in (0..len).rev() {
        let c1 = colon_positions[idx];
        let file_part = s[..c1].trim();

        // File part must be non-empty
        if file_part.is_empty() {
            continue;
        }

        // The character right after c1 must be a digit for this to be a line number
        let after_c1 = &s[c1 + 1..];
        if after_c1.is_empty() || !after_c1.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }

        // Try parsing L:C: EL:EC (4-number full span)
        if let Some(span) = parse_span_numbers(after_c1) {
            return Some((file_part.to_string(), span));
        }

        // Try parsing just L:C (2-number, start only)
        if idx + 1 < len {
            let c2 = colon_positions[idx + 1];
            let l_str = s[c1 + 1..c2].trim();
            let after_c2 = &s[c2 + 1..];
            let c_end = after_c2
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(after_c2.len());
            if c_end == 0 {
                continue;
            }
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
    }

    None
}

/// Try to parse `L:C: EL:EC` (with the separator being `: ` between start and end).
fn parse_span_numbers(s: &str) -> Option<SourceSpan> {
    // Format: "39:5: 39:30" or "39:5: 43:2"
    let separator = s.find(": ")?;
    let start_part = &s[..separator];
    let end_part = s[separator + 2..].trim();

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
    let s = s.trim();
    let colon = s.find(':')?;
    let line: u32 = s[..colon].trim().parse().ok()?;
    let col_str = &s[colon + 1..];
    let col_end = col_str
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(col_str.len());
    if col_end == 0 {
        return None;
    }
    let col: u32 = col_str[..col_end].parse().ok()?;
    Some((line, col))
}

/// Parse `bbN:` or `bbN: {` or `bbN (cleanup): {` or `bbN[0]: {` to extract the basic block ID.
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
    // Must be followed by ':', ' (' (cleanup), or '[' (promoted/sub-block)
    if !following.starts_with(':')
        && !following.starts_with(" (")
        && !following.starts_with('[')
    {
        return None;
    }
    rest[..num_end].parse().ok()
}

// ─── Utility: index by source line ────────────────────────────────────────────

/// Build an index from source line to statement indices (across all blocks).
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

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_MIR: &str = r#"
fn main() -> () {
    let mut _0: ();                      // return place in scope 0 at src/main.rs:1:11: 1:11
    let mut _1: i32;                     // in scope 0 at src/main.rs:2:9: 2:14
    let _2: i32;                         // in scope 0 at src/main.rs:3:9: 3:10

    scope 1 {
        debug x => _1;                   // in scope 1 at src/main.rs:2:9: 2:14
        scope 2 {
            debug y => _2;               // in scope 2 at src/main.rs:3:9: 3:10
        }
    }

    bb0: {
        StorageLive(_1);                 // scope 0 at src/main.rs:2:9: 2:14
        _1 = const 42_i32;              // scope 0 at src/main.rs:2:17: 2:19
        StorageLive(_2);                 // scope 1 at src/main.rs:3:9: 3:10
        _2 = Add(_1, const 1_i32);      // scope 1 at src/main.rs:3:13: 3:18
        goto -> bb1;                     // scope 1 at src/main.rs:3:5: 5:6
    }

    bb1: {
        StorageDead(_2);                 // scope 1 at src/main.rs:5:5: 5:6
        StorageDead(_1);                 // scope 0 at src/main.rs:6:1: 6:2
        return;                          // scope 0 at src/main.rs:6:2: 6:2
    }
}
"#;

    #[test]
    fn parse_basic_function() {
        let funcs = parse_mir(SAMPLE_MIR);
        assert_eq!(funcs.len(), 1);

        let f = &funcs[0];
        assert_eq!(f.name, "main");
        assert_eq!(f.basic_blocks.len(), 2);
    }

    #[test]
    fn basic_block_terminators_all_blocks() {
        let funcs = parse_mir(SAMPLE_MIR);
        let f = &funcs[0];

        // bb0: 4 statements + 1 terminator (goto)
        let bb0 = &f.basic_blocks[0];
        assert_eq!(bb0.id, 0);
        assert!(bb0.terminator.is_some(), "bb0 must have a terminator");
        let term0 = bb0.terminator.as_ref().unwrap();
        assert!(
            term0.text.starts_with("goto"),
            "bb0 terminator should be goto, got: {}",
            term0.text
        );
        assert_eq!(bb0.statements.len(), 4);

        // bb1: 2 statements + 1 terminator (return)
        let bb1 = &f.basic_blocks[1];
        assert_eq!(bb1.id, 1);
        assert!(bb1.terminator.is_some(), "bb1 must have a terminator");
        let term1 = bb1.terminator.as_ref().unwrap();
        assert!(
            term1.text.starts_with("return"),
            "bb1 terminator should be return, got: {}",
            term1.text
        );
        assert_eq!(bb1.statements.len(), 2);
    }

    #[test]
    fn scope_annotation_parsing() {
        let result = parse_scope_annotation(
            "StorageLive(_1);                 // scope 0 at src/main.rs:2:9: 2:14",
        );
        let (scope_id, file, span) = result.unwrap();
        assert_eq!(scope_id, 0);
        assert_eq!(file.unwrap(), "src/main.rs");
        let span = span.unwrap();
        assert_eq!(span.start_line, 2);
        assert_eq!(span.start_col, 9);
        assert_eq!(span.end_line, 2);
        assert_eq!(span.end_col, 14);
    }

    #[test]
    fn scope_annotation_multiline_span() {
        let result = parse_scope_annotation(
            "goto -> bb1;                     // scope 1 at src/main.rs:3:5: 5:6",
        );
        let (scope_id, file, span) = result.unwrap();
        assert_eq!(scope_id, 1);
        assert_eq!(file.unwrap(), "src/main.rs");
        let span = span.unwrap();
        assert_eq!(span.start_line, 3);
        assert_eq!(span.start_col, 5);
        assert_eq!(span.end_line, 5);
        assert_eq!(span.end_col, 6);
    }

    #[test]
    fn in_scope_annotation_parsing() {
        let result = parse_in_scope_annotation(
            "let mut _1: i32;                     // in scope 0 at src/main.rs:2:9: 2:14",
        );
        let (scope_id, file, span) = result.unwrap();
        assert_eq!(scope_id, 0);
        assert_eq!(file.unwrap(), "src/main.rs");
        let span = span.unwrap();
        assert_eq!(span.start_line, 2);
        assert_eq!(span.start_col, 9);
    }

    #[test]
    fn scope_annotation_stripped_from_text() {
        let funcs = parse_mir(SAMPLE_MIR);
        let f = &funcs[0];

        for bb in &f.basic_blocks {
            for stmt in &bb.statements {
                assert!(
                    !stmt.text.contains("// scope"),
                    "Statement text should not contain scope annotation: {}",
                    stmt.text
                );
            }
            if let Some(ref term) = bb.terminator {
                assert!(
                    !term.text.contains("// scope"),
                    "Terminator text should not contain scope annotation: {}",
                    term.text
                );
            }
        }
    }

    #[test]
    fn source_line_preservation() {
        let funcs = parse_mir(SAMPLE_MIR);
        let f = &funcs[0];

        let bb0 = &f.basic_blocks[0];
        // StorageLive(_1) at line 2
        assert_eq!(bb0.statements[0].source_line, Some(2));
        assert_eq!(bb0.statements[0].source_col, Some(9));
        assert_eq!(bb0.statements[0].source_end_line, Some(2));
        assert_eq!(bb0.statements[0].source_end_col, Some(14));
    }

    #[test]
    fn scope_inheritance() {
        let funcs = parse_mir(SAMPLE_MIR);
        let f = &funcs[0];

        let bb0 = &f.basic_blocks[0];
        assert_eq!(bb0.statements[0].scope, 0); // StorageLive(_1)
        assert_eq!(bb0.statements[1].scope, 0); // _1 = const 42
        assert_eq!(bb0.statements[2].scope, 1); // StorageLive(_2)
        assert_eq!(bb0.statements[3].scope, 1); // _2 = Add
    }

    #[test]
    fn parse_location_standard_path() {
        let result = parse_mir_location("src/main.rs:10:5: 10:30");
        let (file, span) = result.unwrap();
        assert_eq!(file, "src/main.rs");
        assert_eq!(span.start_line, 10);
        assert_eq!(span.start_col, 5);
        assert_eq!(span.end_line, 10);
        assert_eq!(span.end_col, 30);
    }

    #[test]
    fn parse_location_deep_path() {
        let result = parse_mir_location("/home/user/project/src/lib.rs:42:1: 42:20");
        let (file, span) = result.unwrap();
        assert_eq!(file, "/home/user/project/src/lib.rs");
        assert_eq!(span.start_line, 42);
        assert_eq!(span.start_col, 1);
        assert_eq!(span.end_line, 42);
        assert_eq!(span.end_col, 20);
    }

    #[test]
    fn parse_location_short_span() {
        let result = parse_mir_location("src/main.rs:5:3");
        let (file, span) = result.unwrap();
        assert_eq!(file, "src/main.rs");
        assert_eq!(span.start_line, 5);
        assert_eq!(span.start_col, 3);
        assert_eq!(span.end_line, 5);
        assert_eq!(span.end_col, 3);
    }

    #[test]
    fn parse_bb_header_variants() {
        assert_eq!(parse_bb_header("bb0:"), Some(0));
        assert_eq!(parse_bb_header("bb0: {"), Some(0));
        assert_eq!(parse_bb_header("bb12:"), Some(12));
        assert_eq!(parse_bb_header("  bb3: {"), Some(3));
        assert_eq!(parse_bb_header("bb2 (cleanup): {"), Some(2));
        assert_eq!(parse_bb_header("bb_name"), None);
        assert_eq!(parse_bb_header("bba:"), None);
        assert_eq!(parse_bb_header("not_bb0:"), None);
    }

    #[test]
    fn terminator_detection() {
        assert!(is_terminator_text("goto -> bb1;"));
        assert!(is_terminator_text("return;"));
        assert!(is_terminator_text("switchInt(_1) -> [0: bb1, otherwise: bb2];"));
        assert!(is_terminator_text(
            "_0 = const <Vec<i32>>::new() -> [return: bb1, unwind: bb2];"
        ));
        assert!(is_terminator_text("drop(_1) -> bb3;"));
        assert!(is_terminator_text(
            r#"assert(!move _3, "index out of bounds") -> bb4;"#
        ));
        assert!(is_terminator_text("unreachable;"));
        assert!(is_terminator_text("resume;"));

        assert!(!is_terminator_text("StorageLive(_1);"));
        assert!(!is_terminator_text("_1 = const 42_i32;"));
        assert!(!is_terminator_text("_2 = &mut _1;"));
    }

    #[test]
    fn empty_block_single_terminator() {
        let mir = r#"
fn empty_test() -> () {
    bb0: {
        return;                          // scope 0 at src/main.rs:1:1: 1:1
    }
}
"#;
        let funcs = parse_mir(mir);
        assert_eq!(funcs.len(), 1);
        let f = &funcs[0];
        assert_eq!(f.basic_blocks.len(), 1);
        let bb0 = &f.basic_blocks[0];
        assert_eq!(bb0.statements.len(), 0);
        assert!(bb0.terminator.is_some());
        assert!(bb0.terminator.as_ref().unwrap().text.starts_with("return"));
    }

    #[test]
    fn call_terminator_with_unwind() {
        let mir = r#"
fn call_test() -> () {
    let mut _0: ();
    let mut _1: std::vec::Vec<i32>;

    bb0: {
        StorageLive(_1);                 // scope 0 at src/main.rs:2:9: 2:16
        _1 = const <std::vec::Vec<i32>>::new() -> [return: bb1, unwind: bb2]; // scope 0 at src/main.rs:2:17: 2:27
    }

    bb1: {
        return;                          // scope 0 at src/main.rs:4:1: 4:2
    }

    bb2 (cleanup): {
        resume;                          // scope 0 at src/main.rs:1:1: 4:2
    }
}
"#;
        let funcs = parse_mir(mir);
        let f = &funcs[0];
        assert_eq!(f.basic_blocks.len(), 3);

        // bb0: 1 statement (StorageLive) + 1 terminator (call)
        let bb0 = &f.basic_blocks[0];
        assert_eq!(bb0.statements.len(), 1);
        assert!(bb0.terminator.is_some());
        assert!(
            bb0.terminator.as_ref().unwrap().text.contains("new()"),
            "bb0 terminator should be the call: {}",
            bb0.terminator.as_ref().unwrap().text
        );

        // bb1: 0 statements + return
        let bb1 = &f.basic_blocks[1];
        assert_eq!(bb1.statements.len(), 0);
        assert!(bb1.terminator.as_ref().unwrap().text.starts_with("return"));

        // bb2 (cleanup): 0 statements + resume
        let bb2 = &f.basic_blocks[2];
        assert_eq!(bb2.statements.len(), 0);
        assert!(bb2.terminator.as_ref().unwrap().text.starts_with("resume"));
    }

    #[test]
    fn multiple_functions() {
        let mir = r#"
fn foo() -> () {
    bb0: {
        return;                          // scope 0 at src/main.rs:1:1: 1:1
    }
}

fn bar() -> i32 {
    let mut _0: i32;

    bb0: {
        _0 = const 42_i32;              // scope 0 at src/main.rs:5:5: 5:7
        return;                          // scope 0 at src/main.rs:6:2: 6:2
    }
}
"#;
        let funcs = parse_mir(mir);
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].name, "foo");
        assert_eq!(funcs[1].name, "bar");
    }

    #[test]
    fn strip_scope_annotation_works() {
        assert_eq!(
            strip_scope_annotation("StorageLive(_1);                 // scope 0 at src/main.rs:2:9: 2:14"),
            "StorageLive(_1);"
        );
        assert_eq!(strip_scope_annotation("return;"), "return;");
        assert_eq!(
            strip_scope_annotation("_1 = const 42_i32;              // scope 0 at src/main.rs:2:17: 2:19"),
            "_1 = const 42_i32;"
        );
    }

    #[test]
    fn span_numbers_parsing() {
        let span = parse_span_numbers("39:5: 39:30").unwrap();
        assert_eq!(span.start_line, 39);
        assert_eq!(span.start_col, 5);
        assert_eq!(span.end_line, 39);
        assert_eq!(span.end_col, 30);

        let span2 = parse_span_numbers("10:1: 15:2").unwrap();
        assert_eq!(span2.start_line, 10);
        assert_eq!(span2.end_line, 15);

        assert!(parse_span_numbers("not_numbers").is_none());
    }

    #[test]
    fn index_by_source_line_works() {
        let funcs = parse_mir(SAMPLE_MIR);
        let f = &funcs[0];
        let idx = index_by_source_line(f);

        // Line 2 should have entries
        assert!(idx.contains_key(&2), "Line 2 should be indexed");
        // Line 3 should have entries
        assert!(idx.contains_key(&3), "Line 3 should be indexed");
    }

    #[test]
    fn is_terminator_field_set() {
        let funcs = parse_mir(SAMPLE_MIR);
        let f = &funcs[0];

        // Statements should not be terminators
        for stmt in &f.basic_blocks[0].statements {
            assert!(!stmt.is_terminator, "Statement should not be terminator: {}", stmt.text);
        }

        // Terminators should be terminators
        for bb in &f.basic_blocks {
            if let Some(ref term) = bb.terminator {
                assert!(term.is_terminator, "Terminator should have is_terminator=true: {}", term.text);
            }
        }
    }

    // ── Additional edge case tests ──────────────────────────────────────────

    #[test]
    fn terminator_detection_all_variants() {
        // Standard terminators
        assert!(is_terminator_text("goto -> bb1;"));
        assert!(is_terminator_text("return;"));
        assert!(is_terminator_text("return"));
        assert!(is_terminator_text("unreachable;"));
        assert!(is_terminator_text("unreachable"));
        assert!(is_terminator_text("resume;"));
        assert!(is_terminator_text("resume"));
        assert!(is_terminator_text("abort;"));
        assert!(is_terminator_text("abort"));
        assert!(is_terminator_text("terminate;"));
        assert!(is_terminator_text("terminate"));

        // Drop terminators
        assert!(is_terminator_text("drop(_1) -> bb3;"));
        assert!(is_terminator_text("dropAndReplace(_1, const 0_i32) -> bb3;"));

        // switchInt
        assert!(is_terminator_text("switchInt(_1) -> [0: bb1, otherwise: bb2];"));

        // assert
        assert!(is_terminator_text(
            r#"assert(!move _3, "index out of bounds") -> bb4;"#
        ));

        // Call with unwind
        assert!(is_terminator_text(
            "_0 = const <Vec<i32>>::new() -> [return: bb1, unwind: bb2];"
        ));

        // yield (generator/coroutine)
        assert!(is_terminator_text("yield(move _2) -> [resume: bb1, drop: bb2];"));

        // falseEdge / falseUnwind
        assert!(is_terminator_text("falseEdge -> [real: bb1, imaginary: bb2];"));
        assert!(is_terminator_text("falseUnwind -> [real: bb1, unwind: bb2];"));

        // coroutineDrop (newer Rust)
        assert!(is_terminator_text("coroutineDrop;"));

        // tailcall (experimental)
        assert!(is_terminator_text("tailcall foo();"));

        // Non-terminators must NOT match
        assert!(!is_terminator_text("StorageLive(_1);"));
        assert!(!is_terminator_text("StorageDead(_1);"));
        assert!(!is_terminator_text("_1 = const 42_i32;"));
        assert!(!is_terminator_text("_2 = &mut _1;"));
        assert!(!is_terminator_text("Nop;"));
        assert!(!is_terminator_text("FakeRead(ForLet(None), _1);"));
        assert!(!is_terminator_text("SetDiscriminant(_1, 0);"));
        assert!(!is_terminator_text("Retag(_1);"));
    }

    #[test]
    fn has_successor_target_strict() {
        // Should match real successor targets
        assert!(has_successor_target("_0 = func() -> bb1;"));
        assert!(has_successor_target("call() -> [return: bb1, unwind: bb2];"));

        // Should NOT match things that just happen to contain "-> "
        assert!(!has_successor_target("_1 = move _2 -> i32;"));
    }

    #[test]
    fn bb_header_bracket_variant() {
        // Standard
        assert_eq!(parse_bb_header("bb0: {"), Some(0));
        assert_eq!(parse_bb_header("bb12:"), Some(12));

        // Cleanup
        assert_eq!(parse_bb_header("bb2 (cleanup): {"), Some(2));

        // Bracket variant (promoted sub-blocks)
        assert_eq!(parse_bb_header("bb0[0]: {"), Some(0));
        assert_eq!(parse_bb_header("bb5[2]: {"), Some(5));

        // Non-headers
        assert_eq!(parse_bb_header("bb_name"), None);
        assert_eq!(parse_bb_header("bba:"), None);
        assert_eq!(parse_bb_header("let bb0 = 1;"), None);
    }

    #[test]
    fn function_level_span_captured() {
        // The function-level span should be captured from the first scope-0
        // annotation, not from the function header line (which has none).
        let funcs = parse_mir(SAMPLE_MIR);
        let f = &funcs[0];

        // source_file should be captured from the first `// ... scope 0 at` line
        assert!(
            f.source_file.is_some(),
            "Function source_file should be captured from scope-0 annotations"
        );
        assert_eq!(f.source_file.as_deref(), Some("src/main.rs"));

        // source_span should also be captured
        assert!(
            f.source_span.is_some(),
            "Function source_span should be captured from scope-0 annotations"
        );
    }

    #[test]
    fn scope_annotation_without_location() {
        // A bare `// scope N` without ` at path:L:C` should still parse the scope ID
        let result = parse_scope_annotation("StorageLive(_1); // scope 3");
        let (scope_id, file, span) = result.unwrap();
        assert_eq!(scope_id, 3);
        assert!(file.is_none());
        assert!(span.is_none());
    }

    #[test]
    fn in_scope_annotation_without_location() {
        let result = parse_in_scope_annotation("let _1: i32; // in scope 2");
        let (scope_id, file, span) = result.unwrap();
        assert_eq!(scope_id, 2);
        assert!(file.is_none());
        assert!(span.is_none());
    }

    #[test]
    fn scope_annotation_just_number() {
        // Edge case: `// scope 0` at end of string with no trailing chars
        let result = parse_scope_annotation("// scope 0");
        assert!(result.is_some());
        let (id, file, span) = result.unwrap();
        assert_eq!(id, 0);
        assert!(file.is_none());
        assert!(span.is_none());
    }

    #[test]
    fn source_end_line_col_propagated() {
        // Verify that source_end_line and source_end_col are correctly propagated
        // for all statements and terminators
        let funcs = parse_mir(SAMPLE_MIR);
        let f = &funcs[0];

        let bb0 = &f.basic_blocks[0];
        // StorageLive(_1) at 2:9: 2:14
        assert_eq!(bb0.statements[0].source_end_line, Some(2));
        assert_eq!(bb0.statements[0].source_end_col, Some(14));

        // _2 = Add at 3:13: 3:18
        assert_eq!(bb0.statements[3].source_end_line, Some(3));
        assert_eq!(bb0.statements[3].source_end_col, Some(18));

        // goto terminator at 3:5: 5:6 (multi-line span!)
        let term = bb0.terminator.as_ref().unwrap();
        assert_eq!(term.source_line, Some(3));
        assert_eq!(term.source_col, Some(5));
        assert_eq!(term.source_end_line, Some(5));
        assert_eq!(term.source_end_col, Some(6));
    }

    #[test]
    fn switchint_terminator() {
        let mir = r#"
fn switch_test() -> () {
    let mut _0: ();
    let _1: bool;

    bb0: {
        StorageLive(_1);                 // scope 0 at src/main.rs:2:9: 2:10
        _1 = const true;                 // scope 0 at src/main.rs:2:13: 2:17
        switchInt(_1) -> [0: bb2, otherwise: bb1]; // scope 0 at src/main.rs:3:5: 3:40
    }

    bb1: {
        StorageDead(_1);                 // scope 0 at src/main.rs:5:1: 5:2
        return;                          // scope 0 at src/main.rs:5:2: 5:2
    }

    bb2: {
        unreachable;                     // scope 0 at src/main.rs:4:9: 4:20
    }
}
"#;
        let funcs = parse_mir(mir);
        let f = &funcs[0];
        assert_eq!(f.basic_blocks.len(), 3);

        // bb0: 2 statements + switchInt terminator
        let bb0 = &f.basic_blocks[0];
        assert_eq!(bb0.statements.len(), 2);
        let term = bb0.terminator.as_ref().unwrap();
        assert!(
            term.text.starts_with("switchInt"),
            "Expected switchInt, got: {}",
            term.text
        );
        assert!(term.is_terminator);

        // bb2: 0 statements + unreachable
        let bb2 = &f.basic_blocks[2];
        assert_eq!(bb2.statements.len(), 0);
        let term2 = bb2.terminator.as_ref().unwrap();
        assert!(term2.text.starts_with("unreachable"));
    }

    #[test]
    fn drop_terminator() {
        let mir = r#"
fn drop_test() -> () {
    let _1: String;

    bb0: {
        StorageLive(_1);                 // scope 0 at src/main.rs:2:9: 2:10
        _1 = String::from("hello");      // scope 0 at src/main.rs:2:13: 2:28
        drop(_1) -> bb1;                 // scope 0 at src/main.rs:3:1: 3:2
    }

    bb1: {
        return;                          // scope 0 at src/main.rs:3:2: 3:2
    }
}
"#;
        let funcs = parse_mir(mir);
        let f = &funcs[0];
        let bb0 = &f.basic_blocks[0];
        assert_eq!(bb0.statements.len(), 2);
        let term = bb0.terminator.as_ref().unwrap();
        assert!(term.text.starts_with("drop("), "Expected drop, got: {}", term.text);
    }

    #[test]
    fn assert_terminator() {
        let mir = r#"
fn assert_test() -> () {
    let _1: [i32; 3];
    let _2: usize;

    bb0: {
        _2 = const 5_usize;             // scope 0 at src/main.rs:4:5: 4:10
        assert(Lt(_2, const 3_usize), "index out of bounds: the length is {} but the index is {}", const 3_usize, _2) -> bb1; // scope 0 at src/main.rs:4:5: 4:15
    }

    bb1: {
        return;                          // scope 0 at src/main.rs:5:2: 5:2
    }
}
"#;
        let funcs = parse_mir(mir);
        let f = &funcs[0];
        let bb0 = &f.basic_blocks[0];
        assert_eq!(bb0.statements.len(), 1);
        let term = bb0.terminator.as_ref().unwrap();
        assert!(
            term.text.starts_with("assert("),
            "Expected assert, got: {}",
            term.text
        );
    }

    #[test]
    fn statement_types_recognized() {
        let mir = r#"
fn stmt_types() -> () {
    let mut _0: ();
    let _1: i32;
    let _2: &i32;

    bb0: {
        StorageLive(_1);                 // scope 0 at src/main.rs:2:9: 2:10
        _1 = const 42_i32;              // scope 0 at src/main.rs:2:13: 2:15
        StorageLive(_2);                 // scope 1 at src/main.rs:3:9: 3:10
        _2 = &_1;                        // scope 1 at src/main.rs:3:13: 3:15
        Nop;                             // scope 0 at src/main.rs:4:5: 4:8
        StorageDead(_2);                 // scope 1 at src/main.rs:5:1: 5:2
        StorageDead(_1);                 // scope 0 at src/main.rs:5:1: 5:2
        return;                          // scope 0 at src/main.rs:5:2: 5:2
    }
}
"#;
        let funcs = parse_mir(mir);
        let f = &funcs[0];
        let bb0 = &f.basic_blocks[0];

        // 7 non-terminator statements
        assert_eq!(bb0.statements.len(), 7);
        // Verify statement texts
        assert!(bb0.statements[0].text.contains("StorageLive(_1)"));
        assert!(bb0.statements[1].text.contains("_1 = const 42"));
        assert!(bb0.statements[4].text.contains("Nop"));
        // Terminator should be return
        assert!(bb0.terminator.as_ref().unwrap().text.starts_with("return"));

        // None of the statements should be flagged as terminators
        for stmt in &bb0.statements {
            assert!(!stmt.is_terminator, "Statement should not be terminator: {}", stmt.text);
        }
    }

    #[test]
    fn parse_location_with_windows_drive() {
        let result = parse_mir_location(r"C:\Users\dev\src\main.rs:10:5: 10:30");
        assert!(result.is_some(), "Should parse Windows path with drive letter");
        let (file, span) = result.unwrap();
        assert_eq!(file, r"C:\Users\dev\src\main.rs");
        assert_eq!(span.start_line, 10);
        assert_eq!(span.start_col, 5);
        assert_eq!(span.end_line, 10);
        assert_eq!(span.end_col, 30);
    }

    #[test]
    fn scope_inheritance_across_blocks() {
        // When a statement has no scope annotation, it should inherit the
        // most recently seen scope context
        let mir = r#"
fn inherit_test() -> () {
    let mut _0: ();
    let _1: i32;

    bb0: {
        _1 = const 1_i32;               // scope 0 at src/main.rs:2:5: 2:10
        _1 = const 2_i32;               // scope 1 at src/main.rs:3:5: 3:10
        goto -> bb1;                     // scope 1 at src/main.rs:4:5: 4:15
    }

    bb1: {
        return;                          // scope 0 at src/main.rs:5:1: 5:2
    }
}
"#;
        let funcs = parse_mir(mir);
        let f = &funcs[0];

        // bb0 statements should have explicit scopes
        let bb0 = &f.basic_blocks[0];
        assert_eq!(bb0.statements[0].scope, 0);
        assert_eq!(bb0.statements[1].scope, 1);
        // bb0 terminator
        assert_eq!(bb0.terminator.as_ref().unwrap().scope, 1);

        // bb1 terminator has explicit scope 0
        let bb1 = &f.basic_blocks[1];
        assert_eq!(bb1.terminator.as_ref().unwrap().scope, 0);
    }

    #[test]
    fn index_by_source_line_includes_terminators() {
        let funcs = parse_mir(SAMPLE_MIR);
        let f = &funcs[0];
        let idx = index_by_source_line(f);

        // Line 6 should have entries from bb1's terminators (StorageDead and return)
        assert!(idx.contains_key(&6), "Line 6 should be indexed (bb1 terminator)");
    }

    #[test]
    fn empty_mir_input() {
        let funcs = parse_mir("");
        assert!(funcs.is_empty());
    }

    #[test]
    fn mir_with_no_blocks() {
        let mir = r#"
fn no_blocks() -> () {
}
"#;
        let funcs = parse_mir(mir);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].basic_blocks.len(), 0);
    }

    #[test]
    fn call_terminator_assignment_form() {
        // `_0 = func() -> bb1;` — the assignment is a call terminator
        let mir = r#"
fn call_assign() -> i32 {
    let mut _0: i32;

    bb0: {
        _0 = add(const 1_i32, const 2_i32) -> bb1; // scope 0 at src/main.rs:2:5: 2:20
    }

    bb1: {
        return;                          // scope 0 at src/main.rs:3:1: 3:2
    }
}
"#;
        let funcs = parse_mir(mir);
        let f = &funcs[0];
        let bb0 = &f.basic_blocks[0];
        assert_eq!(bb0.statements.len(), 0, "Call terminator should not be in statements");
        let term = bb0.terminator.as_ref().unwrap();
        assert!(term.text.contains("add("), "Expected call assign terminator, got: {}", term.text);
        assert!(term.is_terminator);
    }

    #[test]
    fn multi_line_span_end_line_gt_start() {
        // Verify a span like 3:5: 5:6 (covers lines 3 through 5)
        let result = parse_scope_annotation(
            "goto -> bb1;                     // scope 1 at src/main.rs:3:5: 5:6",
        );
        let (_, _, span) = result.unwrap();
        let span = span.unwrap();
        assert!(
            span.end_line > span.start_line,
            "Multi-line span end_line ({}) should be > start_line ({})",
            span.end_line,
            span.start_line
        );
    }

    #[test]
    fn strip_scope_and_in_scope() {
        // `// scope` variant
        assert_eq!(
            strip_scope_annotation("_1 = foo(); // scope 0 at main.rs:1:1: 1:10"),
            "_1 = foo();"
        );
        // `// in scope` variant
        assert_eq!(
            strip_scope_annotation("let _1: i32; // in scope 0 at main.rs:1:1: 1:10"),
            "let _1: i32;"
        );
        // No annotation
        assert_eq!(strip_scope_annotation("return;"), "return;");
    }
}
