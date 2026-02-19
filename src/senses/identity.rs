//! Identity sense — the organism knows who it is.
//!
//! Reads `/proc/self/status`, `/proc/self/limits`, `/proc/self/cgroup`,
//! `/proc/self/exe`, `/proc/self/cmdline` for complete self-identification.

use std::fs;

/// Complete identity self-awareness snapshot.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct IdentitySense {
    /// Process ID
    pub pid: u32,
    /// Executable path
    pub exe: String,
    /// Command line arguments
    pub cmdline: Vec<String>,
    /// Thread count
    pub threads: usize,
    /// User/group info
    pub uid: u32,
    pub gid: u32,
    /// Capabilities
    pub capabilities: String,
    /// Seccomp status
    pub seccomp: String,
    /// Cgroup path
    pub cgroup: String,
    /// Resource limits
    pub limits: Vec<ResourceLimit>,
    /// CPU set (allowed cores)
    pub cpus_allowed: String,
    /// Memory allowed (NUMA nodes)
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

impl IdentitySense {
    /// Capture a complete identity snapshot.
    pub fn capture() -> Self {
        let mut id = Self {
            pid: std::process::id(),
            ..Default::default()
        };

        id.exe = fs::read_link("/proc/self/exe")
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        id.cmdline = fs::read_to_string("/proc/self/cmdline")
            .unwrap_or_default()
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();

        id.read_status();
        id.limits = Self::read_limits();
        id.cgroup = Self::read_cgroup();

        id
    }

    fn read_status(&mut self) {
        let content = match fs::read_to_string("/proc/self/status") {
            Ok(c) => c,
            Err(_) => return,
        };

        for line in content.lines() {
            if let Some(v) = line.strip_prefix("Threads:") {
                self.threads = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("Uid:") {
                // Real UID is the first field
                if let Some(uid) = v.split_whitespace().next() {
                    self.uid = uid.parse().unwrap_or(0);
                }
            } else if let Some(v) = line.strip_prefix("Gid:") {
                if let Some(gid) = v.split_whitespace().next() {
                    self.gid = gid.parse().unwrap_or(0);
                }
            } else if let Some(v) = line.strip_prefix("CapEff:") {
                self.capabilities = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("Seccomp:") {
                self.seccomp = match v.trim() {
                    "0" => "disabled".to_string(),
                    "1" => "strict".to_string(),
                    "2" => "filter".to_string(),
                    other => format!("unknown({})", other),
                };
            } else if let Some(v) = line.strip_prefix("Cpus_allowed_list:") {
                self.cpus_allowed = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("Mems_allowed_list:") {
                self.mems_allowed = v.trim().to_string();
            }
        }
    }

    fn read_limits() -> Vec<ResourceLimit> {
        let content = match fs::read_to_string("/proc/self/limits") {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };

        // Format: "Name                    Soft Limit  Hard Limit  Units"
        // The name field is variable-width, so we parse by position.
        content.lines().skip(1) // skip header
            .filter_map(|line| {
                if line.len() < 50 { return None; }

                // The format is fixed-width columns
                // Name: chars 0-25, Soft: 26-46, Hard: 47-67, Units: 68+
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
}
