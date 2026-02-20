//! Batch IP → (file, line, function) resolution via blazesym DWARF.
//!
//! Takes a set of unique instruction pointers from PMU sampling and resolves
//! them to source locations in a single pass through DWARF debug info.
//! This is orders of magnitude faster than per-IP resolution.
//!
//! blazesym handles split DWARF (.dwo/.dwp), DWARF 5, compressed debug
//! sections (zlib/zstd/xz via Cargo features), and Rust v0 mangling
//! transparently. File paths from DWARF `DW_AT_decl_file` may be relative
//! or absolute depending on compiler flags; we preserve whatever blazesym
//! returns via `CodeInfo::to_path()`.

use blazesym::symbolize::source::{Process, Source};
use blazesym::symbolize::{Input, Symbolized, Symbolizer};
use blazesym::Pid;
use hashbrown::HashMap;

/// A resolved source location for one instruction pointer.
#[derive(Clone, Debug)]
pub struct ResolvedIp {
    pub file: Option<String>,
    pub line: Option<u32>,
    #[allow(dead_code)]
    pub column: Option<u16>,
    /// Function name (demangled). For inlined code this is the innermost
    /// inlined function name, not the outer caller.
    pub function: String,
}

/// Batch resolver using blazesym.
pub struct IpResolver {
    symbolizer: Symbolizer,
}

impl Default for IpResolver {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of batch resolution.
pub struct ResolutionResult {
    /// IP → resolved location. Only IPs that resolved successfully are included.
    pub resolved: HashMap<u64, ResolvedIp>,
    /// Number of IPs that could not be resolved (no debug info).
    pub unresolved_count: usize,
}

impl IpResolver {
    pub fn new() -> Self {
        Self {
            symbolizer: Symbolizer::new(),
        }
    }

    /// Resolve a batch of unique instruction pointers to source locations.
    ///
    /// Uses blazesym's batch API (`symbolize`) which reads DWARF info once
    /// and resolves all addresses in a single pass -- far faster than
    /// calling `symbolize_single` in a loop.
    ///
    /// For inlined code, returns the innermost (most specific) source
    /// location and function name. blazesym reports inlined frames from
    /// outermost to innermost: `[f, g, h]` where `h` is the deepest
    /// inline. We prefer the last inlined frame with source info.
    pub fn resolve_batch(&self, ips: &[u64]) -> ResolutionResult {
        if ips.is_empty() {
            return ResolutionResult {
                resolved: HashMap::new(),
                unresolved_count: 0,
            };
        }

        let src = Source::Process(Process::new(Pid::Slf));
        let results = match self.symbolizer.symbolize(&src, Input::AbsAddr(ips)) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("[line-profiler] blazesym symbolize failed: {e}");
                return ResolutionResult {
                    resolved: HashMap::new(),
                    unresolved_count: ips.len(),
                };
            }
        };

        let mut resolved = HashMap::with_capacity(ips.len());
        let mut unresolved_count = 0;

        for (ip, sym_result) in ips.iter().zip(results.iter()) {
            match sym_result {
                Symbolized::Sym(sym) => {
                    // sym.code_info is the source location of the sampled IP
                    // (innermost frame in blazesym). Extract it first.
                    let (file, line, column) = extract_code_info(sym.code_info.as_deref());

                    // If the primary code_info lacks source location, try the
                    // inlined frames. blazesym orders inlined frames outermost
                    // to innermost (f, g, h), so we iterate in REVERSE to
                    // prefer the innermost (most specific) frame.
                    let (file, line, column) = if file.is_none() || line.is_none() {
                        sym.inlined
                            .iter()
                            .rev()
                            .find_map(|inlined| {
                                let ci = inlined.code_info.as_ref()?;
                                let l = ci.line?;
                                Some((
                                    Some(ci.to_path().display().to_string()),
                                    Some(l),
                                    ci.column,
                                ))
                            })
                            .unwrap_or((file, line, column))
                    } else {
                        (file, line, column)
                    };

                    // For function name, prefer the innermost inlined
                    // function (last element) if available, otherwise use
                    // the outer symbol name.
                    let function = sym
                        .inlined
                        .last()
                        .map(|f| f.name.to_string())
                        .unwrap_or_else(|| sym.name.to_string());

                    resolved.insert(
                        *ip,
                        ResolvedIp {
                            file,
                            line,
                            column,
                            function,
                        },
                    );
                }
                Symbolized::Unknown(_) => {
                    unresolved_count += 1;
                }
            }
        }

        ResolutionResult {
            resolved,
            unresolved_count,
        }
    }
}

/// Extract (file, line, column) from a `CodeInfo`, returning `None`
/// components when the info is absent.
fn extract_code_info(
    ci: Option<&blazesym::symbolize::CodeInfo<'_>>,
) -> (Option<String>, Option<u32>, Option<u16>) {
    ci.map(|ci| {
        (
            Some(ci.to_path().display().to_string()),
            ci.line,
            ci.column,
        )
    })
    .unwrap_or((None, None, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_empty_batch_returns_empty_result() {
        let resolver = IpResolver::new();
        let result = resolver.resolve_batch(&[]);
        assert_eq!(result.resolved.len(), 0);
        assert_eq!(result.unresolved_count, 0);
    }

    #[test]
    fn resolver_default_impl() {
        // Verify Default trait is implemented
        let _resolver = IpResolver::default();
    }

    #[test]
    fn resolution_result_fields() {
        let result = ResolutionResult {
            resolved: HashMap::new(),
            unresolved_count: 42,
        };
        assert_eq!(result.unresolved_count, 42);
        assert!(result.resolved.is_empty());
    }

    #[test]
    fn resolved_ip_clone_and_debug() {
        let rip = ResolvedIp {
            file: Some("/src/main.rs".into()),
            line: Some(42),
            column: Some(5),
            function: "main".into(),
        };
        let cloned = rip.clone();
        assert_eq!(cloned.file, Some("/src/main.rs".into()));
        assert_eq!(cloned.line, Some(42));
        assert_eq!(cloned.column, Some(5));
        assert_eq!(cloned.function, "main");
        // Debug is derived
        let _debug = format!("{:?}", cloned);
    }

    #[test]
    fn extract_code_info_none() {
        let (f, l, c) = extract_code_info(None);
        assert!(f.is_none());
        assert!(l.is_none());
        assert!(c.is_none());
    }

    #[test]
    fn resolver_bogus_ips_are_unresolved() {
        let resolver = IpResolver::new();
        // These addresses are almost certainly invalid for our process
        let bogus_ips = vec![0xDEAD_BEEF_0000_0001, 0x0000_0000_0000_0001];
        let result = resolver.resolve_batch(&bogus_ips);
        // They should either be unresolved or resolve to something;
        // the key invariant is resolved + unresolved == input length.
        assert_eq!(
            result.resolved.len() + result.unresolved_count,
            bogus_ips.len()
        );
    }
}
