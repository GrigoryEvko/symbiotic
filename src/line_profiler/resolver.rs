//! Batch IP → (file, line, function) resolution via blazesym DWARF.
//!
//! Takes a set of unique instruction pointers from PMU sampling and resolves
//! them to source locations in a single pass through DWARF debug info.
//! This is orders of magnitude faster than per-IP resolution.

use blazesym::symbolize::source::{Process, Source};
use blazesym::symbolize::{Input, Symbolized, Symbolizer};
use blazesym::Pid;
use hashbrown::HashMap;

/// A resolved source location for one instruction pointer.
#[derive(Clone, Debug)]
pub struct ResolvedIp {
    pub file: Option<String>,
    pub line: Option<u32>,
    pub column: Option<u16>,
    pub function: String,
}

/// Batch resolver using blazesym.
pub struct IpResolver {
    symbolizer: Symbolizer,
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
    /// and resolves all addresses in a single pass — far faster than
    /// calling `symbolize_single` in a loop.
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
                eprintln!("[line-profiler] blazesym symbolize failed: {}", e);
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
                    // Use the innermost frame (most specific, handles inlining)
                    let (file, line, column) = sym
                        .code_info
                        .as_ref()
                        .map(|ci| {
                            (
                                Some(ci.to_path().display().to_string()),
                                ci.line.map(|l| l as u32),
                                ci.column.map(|c| c as u16),
                            )
                        })
                        .unwrap_or((None, None, None));

                    // Check inlined frames for better source location
                    let (file, line, column) = if file.is_none() || line.is_none() {
                        // Try inlined frames for a source location
                        sym.inlined
                            .iter()
                            .find_map(|inlined| {
                                inlined.code_info.as_ref().and_then(|ci| {
                                    let l = ci.line?;
                                    Some((
                                        Some(ci.to_path().display().to_string()),
                                        Some(l as u32),
                                        ci.column.map(|c| c as u16),
                                    ))
                                })
                            })
                            .unwrap_or((file, line, column))
                    } else {
                        (file, line, column)
                    };

                    resolved.insert(
                        *ip,
                        ResolvedIp {
                            file,
                            line,
                            column,
                            function: sym.name.to_string(),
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
