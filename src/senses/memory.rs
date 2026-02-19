//! Memory sense — the organism knows where it lives in memory.
//!
//! Reads `/proc/self/maps`, `/proc/self/smaps_rollup`, `/proc/self/numa_maps`
//! to build a complete picture of memory layout, NUMA placement, and usage.

use std::fs;

/// Complete memory self-awareness snapshot.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct MemorySense {
    /// All memory regions (sorted by size descending)
    pub regions: Vec<MemoryRegion>,
    /// Aggregate RSS/PSS/swap from smaps_rollup
    pub aggregate: MemoryAggregate,
    /// Summary by category
    pub by_category: Vec<CategorySummary>,
    /// Total virtual address space span
    pub total_virtual_bytes: u64,
    /// Number of distinct mappings
    pub num_mappings: usize,
    /// Minor page faults (demand paging, no disk I/O)
    pub page_faults_minor: u64,
    /// Major page faults (required disk I/O)
    pub page_faults_major: u64,
    /// Number of brk() calls (heap growth)
    pub brk_calls: u64,
    /// RSS: anonymous pages (bytes, from rss_stat tracepoint)
    pub rss_anon_bytes: u64,
    /// RSS: file-backed pages (bytes)
    pub rss_file_bytes: u64,
    /// Swap entries count
    pub rss_swap_entries: u64,
    /// RSS: shared memory pages (bytes)
    pub rss_shmem_bytes: u64,
    /// Direct reclaim invocations (thread stalled doing kernel GC)
    pub direct_reclaim_count: u64,
    /// Total time in direct reclaim (nanoseconds)
    pub direct_reclaim_ns: u64,
    /// Anonymous pages swapped out (system-wide pressure indicator)
    pub swap_out_pages: u64,
    /// Successful THP (transparent huge page) collapses
    pub thp_collapse_ok: u64,
    /// Failed THP collapse attempts
    pub thp_collapse_fail: u64,
    /// NUMA migration pages (misplaced pages moved)
    pub numa_migrate_pages: u64,
    /// Synchronous compaction stalls (fragmentation)
    pub compaction_stalls: u64,
    /// External fragmentation events (ownership changes)
    pub extfrag_events: u64,
}

/// A single memory mapping from /proc/self/maps.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MemoryRegion {
    pub start: u64,
    pub end: u64,
    pub size_bytes: u64,
    pub perms: String,
    pub offset: u64,
    pub path: String,
    pub category: MemoryCategory,
}

/// Category of a memory region.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum MemoryCategory {
    Heap,
    Stack,
    Code,        // .text segments (r-xp)
    Data,        // .data/.bss segments (rw-p with file)
    SharedLib,   // .so files
    MmapFile,    // memory-mapped data files
    Anonymous,   // anonymous private (rw-p, no file)
    Vdso,
    Vvar,
    Vsyscall,
    Other,
}

impl std::fmt::Display for MemoryCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Heap => write!(f, "heap"),
            Self::Stack => write!(f, "stack"),
            Self::Code => write!(f, "code"),
            Self::Data => write!(f, "data"),
            Self::SharedLib => write!(f, "shared-lib"),
            Self::MmapFile => write!(f, "mmap-file"),
            Self::Anonymous => write!(f, "anonymous"),
            Self::Vdso => write!(f, "vdso"),
            Self::Vvar => write!(f, "vvar"),
            Self::Vsyscall => write!(f, "vsyscall"),
            Self::Other => write!(f, "other"),
        }
    }
}

/// Aggregate memory stats from /proc/self/smaps_rollup.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct MemoryAggregate {
    pub rss_bytes: u64,
    pub pss_bytes: u64,
    pub shared_clean_bytes: u64,
    pub shared_dirty_bytes: u64,
    pub private_clean_bytes: u64,
    pub private_dirty_bytes: u64,
    pub swap_bytes: u64,
    pub anonymous_bytes: u64,
    pub lazy_free_bytes: u64,
}

/// Summary of memory usage by category.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct CategorySummary {
    pub category: MemoryCategory,
    pub count: usize,
    pub total_bytes: u64,
    /// Largest single region in this category
    pub largest_bytes: u64,
    /// Path of the largest region (if applicable)
    pub largest_path: String,
}

impl MemorySense {
    /// Construct from BPF zero-copy counters (~0ns, no allocation).
    #[cfg(feature = "ebpf")]
    pub fn from_counters(c: &super::zero_copy::SenseCounters) -> Self {
        Self {
            regions: Vec::new(),
            aggregate: MemoryAggregate::default(),
            by_category: Vec::new(),
            total_virtual_bytes: 0,
            num_mappings: c.mmap_count.saturating_sub(c.munmap_count) as usize,
            page_faults_minor: c.page_faults_minor,
            page_faults_major: c.page_faults_major,
            brk_calls: c.brk_calls,
            rss_anon_bytes: c.rss_anon_bytes,
            rss_file_bytes: c.rss_file_bytes,
            rss_swap_entries: c.rss_swap_entries,
            rss_shmem_bytes: c.rss_shmem_bytes,
            direct_reclaim_count: c.direct_reclaim_count,
            direct_reclaim_ns: c.direct_reclaim_ns,
            swap_out_pages: c.swap_out_pages,
            thp_collapse_ok: c.thp_collapse_ok,
            thp_collapse_fail: c.thp_collapse_fail,
            numa_migrate_pages: c.numa_migrate_pages,
            compaction_stalls: c.compaction_stalls,
            extfrag_events: c.extfrag_events,
        }
    }

    /// Capture a complete memory snapshot.
    pub fn capture() -> Self {
        let regions = Self::read_maps();
        let aggregate = Self::read_smaps_rollup();
        let by_category = Self::summarize_categories(&regions);
        let total_virtual: u64 = regions.iter().map(|r| r.size_bytes).sum();
        let num_mappings = regions.len();

        Self {
            regions,
            aggregate,
            by_category,
            total_virtual_bytes: total_virtual,
            num_mappings,
            page_faults_minor: 0,
            page_faults_major: 0,
            brk_calls: 0,
            rss_anon_bytes: 0,
            rss_file_bytes: 0,
            rss_swap_entries: 0,
            rss_shmem_bytes: 0,
            direct_reclaim_count: 0,
            direct_reclaim_ns: 0,
            swap_out_pages: 0,
            thp_collapse_ok: 0,
            thp_collapse_fail: 0,
            numa_migrate_pages: 0,
            compaction_stalls: 0,
            extfrag_events: 0,
        }
    }

    fn read_maps() -> Vec<MemoryRegion> {
        let content = match fs::read_to_string("/proc/self/maps") {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };

        let mut regions: Vec<MemoryRegion> = content.lines()
            .filter_map(Self::parse_map_line)
            .collect();

        // Sort by size descending — biggest regions first
        regions.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
        regions
    }

    fn parse_map_line(line: &str) -> Option<MemoryRegion> {
        let mut parts = line.splitn(6, |c: char| c.is_whitespace());

        let addrs = parts.next()?;
        let perms = parts.next()?.to_string();
        let offset: u64 = u64::from_str_radix(parts.next()?, 16).ok()?;
        let _dev = parts.next()?;
        let _inode = parts.next()?;
        let path = parts.next().unwrap_or("").trim().to_string();

        let (start_s, end_s) = addrs.split_once('-')?;
        let start = u64::from_str_radix(start_s, 16).ok()?;
        let end = u64::from_str_radix(end_s, 16).ok()?;

        let category = Self::classify(&perms, &path, offset);

        Some(MemoryRegion {
            start,
            end,
            size_bytes: end - start,
            perms,
            offset,
            path,
            category,
        })
    }

    fn classify(perms: &str, path: &str, offset: u64) -> MemoryCategory {
        if path == "[heap]" { return MemoryCategory::Heap; }
        if path == "[stack]" || path.starts_with("[stack:") {
            return MemoryCategory::Stack;
        }
        if path == "[vdso]" { return MemoryCategory::Vdso; }
        if path == "[vvar]" { return MemoryCategory::Vvar; }
        if path == "[vsyscall]" { return MemoryCategory::Vsyscall; }

        if path.ends_with(".so") || path.contains(".so.") {
            if perms.starts_with("r-x") || perms.starts_with("r--") {
                return MemoryCategory::SharedLib;
            }
            return MemoryCategory::Data;
        }

        if !path.is_empty() && !path.starts_with('[') {
            if perms.starts_with("r-x") {
                return MemoryCategory::Code;
            }
            if perms.starts_with("r--") || perms.starts_with("rw-") {
                if offset > 0 || perms.contains('s') {
                    return MemoryCategory::MmapFile;
                }
                return MemoryCategory::Data;
            }
        }

        if path.is_empty() && perms.starts_with("rw-") && perms.contains('p') {
            return MemoryCategory::Anonymous;
        }

        MemoryCategory::Other
    }

    fn read_smaps_rollup() -> MemoryAggregate {
        let content = match fs::read_to_string("/proc/self/smaps_rollup") {
            Ok(c) => c,
            Err(_) => return MemoryAggregate::default(),
        };

        let mut agg = MemoryAggregate::default();
        for line in content.lines() {
            let val = || -> Option<u64> {
                let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
                Some(kb * 1024)
            };
            if line.starts_with("Rss:") { agg.rss_bytes = val().unwrap_or(0); }
            else if line.starts_with("Pss:") { agg.pss_bytes = val().unwrap_or(0); }
            else if line.starts_with("Shared_Clean:") { agg.shared_clean_bytes = val().unwrap_or(0); }
            else if line.starts_with("Shared_Dirty:") { agg.shared_dirty_bytes = val().unwrap_or(0); }
            else if line.starts_with("Private_Clean:") { agg.private_clean_bytes = val().unwrap_or(0); }
            else if line.starts_with("Private_Dirty:") { agg.private_dirty_bytes = val().unwrap_or(0); }
            else if line.starts_with("Swap:") { agg.swap_bytes = val().unwrap_or(0); }
            else if line.starts_with("Anonymous:") { agg.anonymous_bytes = val().unwrap_or(0); }
            else if line.starts_with("LazyFree:") { agg.lazy_free_bytes = val().unwrap_or(0); }
        }
        agg
    }

    fn summarize_categories(regions: &[MemoryRegion]) -> Vec<CategorySummary> {
        use std::collections::HashMap;

        let mut map: HashMap<MemoryCategory, (usize, u64, u64, String)> = HashMap::new();
        for r in regions {
            let entry = map.entry(r.category.clone()).or_insert((0, 0, 0, String::new()));
            entry.0 += 1;
            entry.1 += r.size_bytes;
            if r.size_bytes > entry.2 {
                entry.2 = r.size_bytes;
                entry.3 = r.path.clone();
            }
        }

        let mut summaries: Vec<CategorySummary> = map.into_iter()
            .map(|(cat, (count, total, largest, path))| CategorySummary {
                category: cat,
                count,
                total_bytes: total,
                largest_bytes: largest,
                largest_path: path,
            })
            .collect();
        summaries.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes));
        summaries
    }
}
