//! File sense — the organism knows what files it touches.
//!
//! Reads `/proc/self/fd/`, `/proc/self/fdinfo/`, `/proc/self/io`
//! to know every open file descriptor, its type, and cumulative I/O.

use std::fs;
use std::os::unix::fs::MetadataExt;

/// Complete file self-awareness snapshot.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct FileSense {
    /// All open file descriptors
    pub open_fds: Vec<OpenFd>,
    /// Cumulative I/O counters from /proc/self/io
    pub io_counters: IoCounters,
    /// Summary by file type
    pub summary: FdSummary,
}

/// An open file descriptor.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct OpenFd {
    pub fd: u32,
    pub path: String,
    pub fd_type: FdType,
    /// Current file offset (for regular files)
    pub offset: Option<u64>,
    /// File size (for regular files)
    pub size: Option<u64>,
}

/// Type of file descriptor.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum FdType {
    RegularFile,
    Socket,
    Pipe,
    Eventfd,
    Epoll,
    Timerfd,
    Signalfd,
    Inotify,
    Device,
    Directory,
    AnonInode(String),
    Other,
}

impl std::fmt::Display for FdType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RegularFile => write!(f, "file"),
            Self::Socket => write!(f, "socket"),
            Self::Pipe => write!(f, "pipe"),
            Self::Eventfd => write!(f, "eventfd"),
            Self::Epoll => write!(f, "epoll"),
            Self::Timerfd => write!(f, "timerfd"),
            Self::Signalfd => write!(f, "signalfd"),
            Self::Inotify => write!(f, "inotify"),
            Self::Device => write!(f, "device"),
            Self::Directory => write!(f, "dir"),
            Self::AnonInode(s) => write!(f, "anon:{}", s),
            Self::Other => write!(f, "other"),
        }
    }
}

/// Cumulative I/O from /proc/self/io.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct IoCounters {
    /// Bytes read via read() syscalls
    pub read_bytes: u64,
    /// Bytes written via write() syscalls
    pub write_bytes: u64,
    /// read() syscall count
    pub read_syscalls: u64,
    /// write() syscall count
    pub write_syscalls: u64,
    /// Bytes actually fetched from storage (bypasses page cache hits)
    pub real_read_bytes: u64,
    /// Bytes actually sent to storage
    pub real_write_bytes: u64,
    /// Cancelled write bytes (truncated/deleted before flush)
    pub cancelled_write_bytes: u64,
    /// Disk-level read bytes (block I/O layer, not VFS)
    pub disk_read_bytes: u64,
    /// Disk-level write bytes (block I/O layer)
    pub disk_write_bytes: u64,
    /// Cumulative disk I/O latency (nanoseconds)
    pub disk_io_latency_ns: u64,
    /// Total disk I/O request count
    pub disk_io_count: u64,
    /// Page cache misses (new pages added to cache)
    pub page_cache_misses: u64,
    /// Readahead pages fetched
    pub readahead_pages: u64,
    /// Write throttling time (jiffies, kernel dirty page backpressure)
    pub write_throttle_jiffies: u64,
    /// Block I/O unplug count (batch dispatch events)
    pub io_unplug_count: u64,
}

/// Summary of open FDs by type.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct FdSummary {
    pub total: usize,
    pub regular_files: usize,
    pub sockets: usize,
    pub pipes: usize,
    pub epoll_event: usize,
    pub other: usize,
}

impl FileSense {
    /// Construct from BPF zero-copy counters (~0ns, no allocation).
    #[cfg(feature = "ebpf")]
    pub fn from_counters(c: &super::zero_copy::SenseCounters) -> Self {
        Self {
            summary: FdSummary {
                total: c.fd_current as usize,
                regular_files: 0,
                sockets: 0,
                pipes: 0,
                epoll_event: 0,
                other: c.fd_current as usize,
            },
            open_fds: Vec::new(),
            io_counters: IoCounters {
                read_bytes: c.io_read_bytes,
                write_bytes: c.io_write_bytes,
                read_syscalls: c.io_read_ops,
                write_syscalls: c.io_write_ops,
                real_read_bytes: 0,
                real_write_bytes: 0,
                cancelled_write_bytes: 0,
                disk_read_bytes: c.disk_read_bytes,
                disk_write_bytes: c.disk_write_bytes,
                disk_io_latency_ns: c.disk_io_latency_ns,
                disk_io_count: c.disk_io_count,
                page_cache_misses: c.page_cache_misses,
                readahead_pages: c.readahead_pages,
                write_throttle_jiffies: c.write_throttle_jiffies,
                io_unplug_count: c.io_unplug_count,
            },
        }
    }

    /// Capture a complete file sense snapshot.
    pub fn capture() -> Self {
        let open_fds = Self::read_fds();
        let io_counters = Self::read_io();
        let summary = Self::summarize(&open_fds);

        Self { open_fds, io_counters, summary }
    }

    fn read_fds() -> Vec<OpenFd> {
        let fd_dir = "/proc/self/fd";
        let entries = match fs::read_dir(fd_dir) {
            Ok(e) => e,
            Err(_) => return Vec::new(),
        };

        let mut fds: Vec<OpenFd> = entries
            .filter_map(|entry| {
                let entry = entry.ok()?;
                let fd: u32 = entry.file_name().to_str()?.parse().ok()?;

                // readlink to get the target
                let link = fs::read_link(entry.path()).ok()?;
                let path = link.to_string_lossy().to_string();
                let fd_type = Self::classify_fd(&path, &entry);

                // Get file size for regular files
                let (offset, size) = if fd_type == FdType::RegularFile {
                    let offset = Self::read_fd_offset(fd);
                    let size = fs::metadata(&link).ok().map(|m| m.size());
                    (offset, size)
                } else {
                    (None, None)
                };

                Some(OpenFd { fd, path, fd_type, offset, size })
            })
            .collect();

        fds.sort_by_key(|f| f.fd);
        fds
    }

    fn classify_fd(path: &str, entry: &fs::DirEntry) -> FdType {
        if path.starts_with("socket:[") { return FdType::Socket; }
        if path.starts_with("pipe:[") { return FdType::Pipe; }
        if path.starts_with("anon_inode:[eventfd]") { return FdType::Eventfd; }
        if path.starts_with("anon_inode:[eventpoll]") { return FdType::Epoll; }
        if path.starts_with("anon_inode:[timerfd]") { return FdType::Timerfd; }
        if path.starts_with("anon_inode:[signalfd]") { return FdType::Signalfd; }
        if path.starts_with("anon_inode:[inotify]") { return FdType::Inotify; }
        if path.starts_with("anon_inode:") {
            let name = path.strip_prefix("anon_inode:").unwrap_or("").to_string();
            return FdType::AnonInode(name);
        }

        // Check if it's a device
        if path.starts_with("/dev/") { return FdType::Device; }

        // Check metadata for directory vs file
        if let Ok(meta) = entry.metadata() {
            if meta.is_dir() { return FdType::Directory; }
            if meta.is_file() { return FdType::RegularFile; }
        }

        // If it has a real path, it's likely a regular file
        if path.starts_with('/') { return FdType::RegularFile; }

        FdType::Other
    }

    fn read_fd_offset(fd: u32) -> Option<u64> {
        let content = fs::read_to_string(format!("/proc/self/fdinfo/{}", fd)).ok()?;
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("pos:") {
                return rest.trim().parse().ok();
            }
        }
        None
    }

    fn read_io() -> IoCounters {
        let content = match fs::read_to_string("/proc/self/io") {
            Ok(c) => c,
            Err(_) => return IoCounters::default(),
        };

        let mut counters = IoCounters::default();
        for line in content.lines() {
            let val = || -> Option<u64> {
                line.split_once(':')?.1.trim().parse().ok()
            };
            if line.starts_with("rchar:") { counters.read_bytes = val().unwrap_or(0); }
            else if line.starts_with("wchar:") { counters.write_bytes = val().unwrap_or(0); }
            else if line.starts_with("syscr:") { counters.read_syscalls = val().unwrap_or(0); }
            else if line.starts_with("syscw:") { counters.write_syscalls = val().unwrap_or(0); }
            else if line.starts_with("read_bytes:") { counters.real_read_bytes = val().unwrap_or(0); }
            else if line.starts_with("write_bytes:") { counters.real_write_bytes = val().unwrap_or(0); }
            else if line.starts_with("cancelled_write_bytes:") { counters.cancelled_write_bytes = val().unwrap_or(0); }
        }
        counters
    }

    fn summarize(fds: &[OpenFd]) -> FdSummary {
        let mut s = FdSummary { total: fds.len(), ..Default::default() };
        for fd in fds {
            match &fd.fd_type {
                FdType::RegularFile => s.regular_files += 1,
                FdType::Socket => s.sockets += 1,
                FdType::Pipe => s.pipes += 1,
                FdType::Epoll | FdType::Eventfd | FdType::Timerfd
                | FdType::Signalfd | FdType::Inotify => s.epoll_event += 1,
                _ => s.other += 1,
            }
        }
        s
    }
}
