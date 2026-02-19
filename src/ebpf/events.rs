//! High-level event types produced by the eBPF subsystem.
//!
//! These are the userspace-friendly representations of data
//! aggregated in kernel by our BPF programs.

use crate::ebpf::stacks::ResolvedStack;

/// Complete snapshot of eBPF-collected data at a point in time.
/// Produced by `EbpfProfiler::snapshot()` — the organism's self-report.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct EbpfSnapshot {
    // ── Off-CPU (from sched_switch BPF) ──────────────────────────
    /// Off-CPU durations aggregated by stack trace.
    pub offcpu_stacks: Vec<OffCpuEntry>,
    /// Total context switches observed for our process.
    pub total_context_switches: u64,
    /// Total off-CPU nanoseconds across all threads.
    pub total_offcpu_ns: u64,

    // ── Syscall latency (from syscall BPF) ───────────────────────
    /// Per-syscall-number latency statistics.
    pub syscall_stats: Vec<SyscallEntry>,
    /// Total syscalls observed.
    pub total_syscalls: u64,
    /// Total time spent in syscalls (ns).
    pub total_syscall_ns: u64,

    // ── Lock contention (from futex BPF) ─────────────────────────
    /// Lock contention data aggregated by (address, stack).
    pub lock_contentions: Vec<LockEntry>,
    /// Total lock wait events.
    pub total_lock_waits: u64,
    /// Total time spent waiting on locks (ns).
    pub total_lock_wait_ns: u64,
}

/// Off-CPU entry: how long a specific code path was off-CPU.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct OffCpuEntry {
    /// Thread ID that was switched out.
    pub tid: u32,
    /// Stack trace ID (for raw access).
    pub stack_id: i32,
    /// Resolved stack (populated after symbolization pass).
    #[serde(skip)]
    pub stack: Option<ResolvedStack>,
    /// Folded stack string (symbolic after resolve, else "[stack_id=N]").
    pub stack_folded: String,
    /// Raw instruction pointers (kept for lazy symbolization).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub raw_ips: Vec<u64>,
    /// Total off-CPU nanoseconds for this (stack, tid) pair.
    pub total_ns: u64,
    /// Number of times this path was switched out.
    pub count: u64,
    /// Maximum single off-CPU duration.
    pub max_ns: u64,
}

/// Per-syscall latency entry.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SyscallEntry {
    /// Syscall number (e.g. 1 = write, 0 = read on x86_64).
    pub nr: u32,
    /// Syscall name (resolved from number).
    pub name: String,
    /// Number of invocations.
    pub count: u64,
    /// Total time in this syscall (ns).
    pub total_ns: u64,
    /// Maximum single invocation (ns).
    pub max_ns: u64,
    /// Minimum single invocation (ns).
    pub min_ns: u64,
    /// Average latency (ns).
    pub avg_ns: u64,
}

/// Lock contention entry.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct LockEntry {
    /// Futex address (userspace virtual address of the contended lock).
    pub addr: u64,
    /// Stack trace ID.
    pub stack_id: i32,
    /// Resolved stack.
    #[serde(skip)]
    pub stack: Option<ResolvedStack>,
    /// Folded stack string.
    pub stack_folded: String,
    /// Raw instruction pointers (kept for lazy symbolization).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub raw_ips: Vec<u64>,
    /// Total wait time (ns).
    pub total_wait_ns: u64,
    /// Number of contention events.
    pub count: u64,
    /// Maximum single wait (ns).
    pub max_wait_ns: u64,
}

/// Resolve syscall number to name (x86_64).
pub fn syscall_name(nr: u32) -> &'static str {
    match nr {
        0 => "read",
        1 => "write",
        2 => "open",
        3 => "close",
        4 => "stat",
        5 => "fstat",
        6 => "lstat",
        7 => "poll",
        8 => "lseek",
        9 => "mmap",
        10 => "mprotect",
        11 => "munmap",
        12 => "brk",
        13 => "rt_sigaction",
        14 => "rt_sigprocmask",
        16 => "ioctl",
        17 => "pread64",
        18 => "pwrite64",
        19 => "readv",
        20 => "writev",
        21 => "access",
        22 => "pipe",
        23 => "select",
        24 => "sched_yield",
        25 => "mremap",
        28 => "madvise",
        35 => "nanosleep",
        39 => "getpid",
        41 => "socket",
        42 => "connect",
        43 => "accept",
        44 => "sendto",
        45 => "recvfrom",
        46 => "sendmsg",
        47 => "recvmsg",
        56 => "clone",
        57 => "fork",
        59 => "execve",
        60 => "exit",
        61 => "wait4",
        62 => "kill",
        72 => "fcntl",
        73 => "flock",
        78 => "getdents",
        79 => "getcwd",
        80 => "chdir",
        87 => "unlink",
        89 => "readlink",
        96 => "gettimeofday",
        97 => "getrlimit",
        98 => "getrusage",
        102 => "getuid",
        186 => "gettid",
        202 => "futex",
        217 => "getdents64",
        228 => "clock_gettime",
        230 => "clock_nanosleep",
        231 => "exit_group",
        232 => "epoll_wait",
        233 => "epoll_ctl",
        257 => "openat",
        262 => "newfstatat",
        281 => "epoll_pwait",
        288 => "accept4",
        291 => "epoll_create1",
        293 => "pipe2",
        302 => "prlimit64",
        318 => "getrandom",
        332 => "statx",
        334 => "clone3",
        435 => "close_range",
        _ => "unknown",
    }
}
