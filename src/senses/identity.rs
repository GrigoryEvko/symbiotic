//! Identity sense — the organism knows who it is.
//!
//! Static fields (pid, exe, cmdline, capabilities, uid, gid, seccomp,
//! cgroup, limits, cpu/mem affinity) are cached via `OnceLock` — they
//! never change during a process's lifetime. Cost: 0ns after first call.
//!
//! Only `threads` count requires a fresh `/proc/self/status` read (~5μs),
//! since threads are created/destroyed at runtime.

use std::fs;
use std::sync::{Arc, OnceLock};

/// Complete identity self-awareness snapshot.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct IdentitySense {
    pub pid: u32,
    pub exe: String,
    pub cmdline: Vec<String>,
    pub threads: usize,
    pub uid: u32,
    pub gid: u32,
    pub capabilities: String,
    pub seccomp: String,
    pub cgroup: String,
    pub limits: Vec<ResourceLimit>,
    pub cpus_allowed: String,
    pub mems_allowed: String,
}

/// A resource limit from /proc/self/limits.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ResourceLimit {
    pub name: String,
    pub soft: LimitValue,
    pub hard: LimitValue,
    pub units: String,
}

/// A limit value (can be "unlimited" or a number).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum LimitValue {
    Unlimited,
    Value(u64),
}

impl std::fmt::Display for LimitValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unlimited => write!(f, "unlimited"),
            Self::Value(v) => write!(f, "{}", v),
        }
    }
}

/// Pre-built identity snapshot cached for zero-cost retrieval.
/// Wrapped in Arc so cloning is ~5ns (atomic refcount) instead of ~700ns (heap allocs).
static CACHED_ARC: OnceLock<Arc<IdentitySense>> = OnceLock::new();

fn get_cached_arc() -> &'static Arc<IdentitySense> {
    CACHED_ARC.get_or_init(|| {
        let pid = std::process::id();

        let exe = fs::read_link("/proc/self/exe")
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        let cmdline = fs::read_to_string("/proc/self/cmdline")
            .unwrap_or_default()
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();

        let (uid, gid, capabilities, seccomp, cpus_allowed, mems_allowed) = read_status_static();
        let limits = read_limits();
        let cgroup = read_cgroup();

        Arc::new(IdentitySense {
            pid,
            exe,
            cmdline,
            threads: 0,
            uid,
            gid,
            capabilities,
            seccomp,
            cgroup,
            limits,
            cpus_allowed,
            mems_allowed,
        })
    })
}

impl IdentitySense {
    /// Capture identity. Static fields from cache, threads from /proc (~15μs).
    pub fn capture() -> Arc<Self> {
        let arc = get_cached_arc().clone();
        // Thread count is the only dynamic field — we need a fresh read.
        // Since Arc is shared, we create a new Arc with updated thread count.
        let mut id = (*arc).clone();
        id.threads = read_thread_count();
        Arc::new(id)
    }

    /// Fast capture — return Arc-cached identity (~5ns atomic refcount bump).
    pub fn capture_fast() -> Arc<Self> {
        get_cached_arc().clone()
    }
}

/// Read only the thread count from /proc/self/status (skip all other fields).
fn read_thread_count() -> usize {
    let content = match fs::read_to_string("/proc/self/status") {
        Ok(c) => c,
        Err(_) => return 1,
    };
    for line in content.lines() {
        if let Some(v) = line.strip_prefix("Threads:") {
            return v.trim().parse().unwrap_or(1);
        }
    }
    1
}

/// Parse static fields from /proc/self/status (called once).
fn read_status_static() -> (u32, u32, String, String, String, String) {
    let content = match fs::read_to_string("/proc/self/status") {
        Ok(c) => c,
        Err(_) => return (0, 0, String::new(), String::new(), String::new(), String::new()),
    };

    let mut uid = 0u32;
    let mut gid = 0u32;
    let mut capabilities = String::new();
    let mut seccomp = String::new();
    let mut cpus_allowed = String::new();
    let mut mems_allowed = String::new();

    for line in content.lines() {
        if let Some(v) = line.strip_prefix("Uid:") {
            if let Some(u) = v.split_whitespace().next() {
                uid = u.parse().unwrap_or(0);
            }
        } else if let Some(v) = line.strip_prefix("Gid:") {
            if let Some(g) = v.split_whitespace().next() {
                gid = g.parse().unwrap_or(0);
            }
        } else if let Some(v) = line.strip_prefix("CapEff:") {
            capabilities = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("Seccomp:") {
            seccomp = match v.trim() {
                "0" => "disabled".to_string(),
                "1" => "strict".to_string(),
                "2" => "filter".to_string(),
                other => format!("unknown({other})"),
            };
        } else if let Some(v) = line.strip_prefix("Cpus_allowed_list:") {
            cpus_allowed = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("Mems_allowed_list:") {
            mems_allowed = v.trim().to_string();
        }
    }

    (uid, gid, capabilities, seccomp, cpus_allowed, mems_allowed)
}

fn read_limits() -> Vec<ResourceLimit> {
    let content = match fs::read_to_string("/proc/self/limits") {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };

    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            if line.len() < 50 {
                return None;
            }
            let name = line.get(..26)?.trim().to_string();
            let soft_s = line.get(26..46)?.trim();
            let hard_s = line.get(46..67)?.trim();
            let units = line.get(67..)?.trim().to_string();

            let parse_limit = |s: &str| -> LimitValue {
                if s == "unlimited" {
                    LimitValue::Unlimited
                } else {
                    LimitValue::Value(s.parse().unwrap_or(0))
                }
            };

            Some(ResourceLimit {
                name,
                soft: parse_limit(soft_s),
                hard: parse_limit(hard_s),
                units,
            })
        })
        .collect()
}

fn read_cgroup() -> String {
    fs::read_to_string("/proc/self/cgroup")
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or("")
        .to_string()
}
