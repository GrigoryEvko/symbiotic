//! Stack trace symbolization.
//!
//! Resolves raw instruction pointer addresses from BPF stack traces
//! into function names, file paths, and line numbers.
//! Uses blazesym when the `ebpf` feature is enabled.

use std::collections::HashMap;

/// A resolved stack frame.
#[derive(Clone, Debug)]
pub struct ResolvedFrame {
    pub ip: u64,
    pub symbol: String,
    pub file: Option<String>,
    pub line: Option<u32>,
}

/// Resolved stack trace (deepest frame first).
#[derive(Clone, Debug)]
pub struct ResolvedStack {
    pub frames: Vec<ResolvedFrame>,
}

impl ResolvedStack {
    /// Top 3 frames as a single line: `foo → bar → baz`
    pub fn one_line(&self) -> String {
        self.frames
            .iter()
            .take(3)
            .map(|f| f.symbol.as_str())
            .collect::<Vec<_>>()
            .join(" → ")
    }

    /// Folded-stack format for flamegraph tools: `root;child;leaf`
    pub fn folded(&self) -> String {
        self.frames
            .iter()
            .rev()
            .map(|f| f.symbol.as_str())
            .collect::<Vec<_>>()
            .join(";")
    }
}

/// Stack symbolizer with thread-safe address cache.
///
/// All access to the cache AND the blazesym Symbolizer is serialized through
/// a single `Mutex`. This means only one thread ever touches blazesym's
/// internal `RefCell`/`Rc` caches, making the `unsafe impl Send+Sync` sound.
pub struct StackSymbolizer {
    inner: parking_lot::Mutex<SymbolizerInner>,
}

struct SymbolizerInner {
    cache: HashMap<u64, ResolvedFrame>,
    #[cfg(feature = "ebpf")]
    symbolizer: blazesym::symbolize::Symbolizer,
}

// SAFETY: All access to the !Send blazesym::Symbolizer goes through
// SymbolizerInner which is behind a parking_lot::Mutex. Only one
// thread can touch the Symbolizer's RefCell/Rc internals at a time.
unsafe impl Send for SymbolizerInner {}
unsafe impl Sync for SymbolizerInner {}

impl StackSymbolizer {
    pub fn new(_pid: u32) -> Self {
        Self {
            inner: parking_lot::Mutex::new(SymbolizerInner {
                cache: HashMap::new(),
                #[cfg(feature = "ebpf")]
                symbolizer: blazesym::symbolize::Symbolizer::new(),
            }),
        }
    }

    /// Resolve instruction pointers into a `ResolvedStack`.
    pub fn resolve(&self, ips: &[u64]) -> ResolvedStack {
        let frames: Vec<ResolvedFrame> = ips
            .iter()
            .filter(|&&ip| ip != 0)
            .map(|&ip| self.resolve_one(ip))
            .collect();
        ResolvedStack { frames }
    }

    /// Resolve a single IP. Holds the Mutex for the full duration —
    /// both cache lookup AND symbolization — so blazesym's !Send
    /// internals are never accessed concurrently.
    fn resolve_one(&self, ip: u64) -> ResolvedFrame {
        let mut inner = self.inner.lock();
        if let Some(cached) = inner.cache.get(&ip) {
            return cached.clone();
        }
        let frame = Self::symbolize_ip(&inner, ip);
        inner.cache.insert(ip, frame.clone());
        frame
    }

    #[cfg(feature = "ebpf")]
    fn symbolize_ip(inner: &SymbolizerInner, ip: u64) -> ResolvedFrame {
        use blazesym::symbolize::source::{Process, Source};
        use blazesym::symbolize::Input;
        use blazesym::Pid;

        let src = Source::Process(Process::new(Pid::Slf));

        if let Ok(symbolized) = inner.symbolizer.symbolize_single(&src, Input::AbsAddr(ip)) {
            if let Some(sym) = symbolized.as_sym() {
                return ResolvedFrame {
                    ip,
                    symbol: sym.name.to_string(),
                    file: sym.code_info.as_ref().map(|ci| {
                        ci.to_path().display().to_string()
                    }),
                    line: sym.code_info.as_ref().and_then(|ci| ci.line),
                };
            }
        }
        ResolvedFrame { ip, symbol: format!("{:#x}", ip), file: None, line: None }
    }

    #[cfg(not(feature = "ebpf"))]
    fn symbolize_ip(_inner: &SymbolizerInner, ip: u64) -> ResolvedFrame {
        ResolvedFrame { ip, symbol: format!("{:#x}", ip), file: None, line: None }
    }
}
