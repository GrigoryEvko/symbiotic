//! eBPF program loader and lifecycle management.
//!
//! Loads compiled BPF object files via aya, sets up PID filtering,
//! attaches to tracepoints, and populates the TID set for sched_switch.

#[cfg(feature = "ebpf")]
use aya::{Ebpf, EbpfLoader};
#[cfg(feature = "ebpf")]
use aya::programs::TracePoint;
#[cfg(feature = "ebpf")]
use aya::maps::HashMap as AyaHashMap;

/// Loaded BPF program set. Each program is independent and can fail
/// gracefully — the organism degrades but doesn't die.
#[cfg(feature = "ebpf")]
pub struct LoadedPrograms {
    pub sched: Option<Ebpf>,
    pub syscall: Option<Ebpf>,
    pub lock: Option<Ebpf>,
}

#[cfg(feature = "ebpf")]
impl LoadedPrograms {
    /// Load all BPF programs, injecting our PID as the filter.
    /// Each program loads independently — partial success is OK.
    pub fn load(pid: u32) -> Self {
        let sched = Self::load_sched(pid);
        let syscall = Self::load_syscall(pid);
        let lock = Self::load_lock(pid);

        if sched.is_none() && syscall.is_none() && lock.is_none() {
            eprintln!("[symbiot] All eBPF programs failed to load — kernel-side profiling disabled");
        }

        Self { sched, syscall, lock }
    }

    fn load_sched(pid: u32) -> Option<Ebpf> {
        let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/sched_switch.bpf.o"));
        let mut bpf = match EbpfLoader::new()
            .set_global("target_tgid", &pid, true)
            .load(bytes)
        {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[symbiot] sched_switch load failed: {e}");
                return None;
            }
        };

        // Attach tracepoint
        if let Err(e) = attach_tracepoint(&mut bpf, "handle_sched_switch", "sched", "sched_switch")
        {
            eprintln!("[symbiot] sched_switch attach failed: {e}");
            return None;
        }

        // Populate our_tids map with current process threads
        if let Err(e) = populate_our_tids(&mut bpf) {
            eprintln!("[symbiot] our_tids populate warning: {e}");
            // Non-fatal — switch-in detection may miss some threads
        }

        eprintln!("[symbiot] sched_switch: attached (off-CPU analysis active)");
        Some(bpf)
    }

    fn load_syscall(pid: u32) -> Option<Ebpf> {
        let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/syscall_latency.bpf.o"));
        let mut bpf = match EbpfLoader::new()
            .set_global("target_tgid", &pid, true)
            .load(bytes)
        {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[symbiot] syscall_latency load failed: {e}");
                return None;
            }
        };

        if let Err(e) = attach_tracepoint(&mut bpf, "handle_sys_enter", "raw_syscalls", "sys_enter")
        {
            eprintln!("[symbiot] sys_enter attach failed: {e}");
            return None;
        }
        if let Err(e) = attach_tracepoint(&mut bpf, "handle_sys_exit", "raw_syscalls", "sys_exit") {
            eprintln!("[symbiot] sys_exit attach failed: {e}");
            return None;
        }

        eprintln!("[symbiot] syscall_latency: attached (syscall profiling active)");
        Some(bpf)
    }

    fn load_lock(pid: u32) -> Option<Ebpf> {
        let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/lock_contention.bpf.o"));
        let mut bpf = match EbpfLoader::new()
            .set_global("target_tgid", &pid, true)
            .load(bytes)
        {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[symbiot] lock_contention load failed: {e}");
                return None;
            }
        };

        if let Err(e) = attach_tracepoint(
            &mut bpf,
            "handle_futex_enter",
            "syscalls",
            "sys_enter_futex",
        ) {
            eprintln!("[symbiot] futex enter attach failed: {e}");
            return None;
        }
        if let Err(e) =
            attach_tracepoint(&mut bpf, "handle_futex_exit", "syscalls", "sys_exit_futex")
        {
            eprintln!("[symbiot] futex exit attach failed: {e}");
            return None;
        }

        eprintln!("[symbiot] lock_contention: attached (mutex profiling active)");
        Some(bpf)
    }

    /// Refresh the our_tids map (call when new threads are created,
    /// e.g. after rayon pool initialization).
    pub fn refresh_tids(&mut self) {
        if let Some(ref mut bpf) = self.sched {
            if let Err(e) = populate_our_tids(bpf) {
                eprintln!("[symbiot] tid refresh warning: {e}");
            }
        }
    }

    /// Check how many programs are active.
    pub fn active_count(&self) -> usize {
        self.sched.is_some() as usize
            + self.syscall.is_some() as usize
            + self.lock.is_some() as usize
    }
}

/// Attach a named tracepoint program from the BPF object.
#[cfg(feature = "ebpf")]
fn attach_tracepoint(
    bpf: &mut Ebpf,
    prog_name: &str,
    category: &str,
    tp_name: &str,
) -> Result<(), String> {
    let prog: &mut TracePoint = bpf
        .program_mut(prog_name)
        .ok_or_else(|| format!("program '{}' not found in BPF object", prog_name))?
        .try_into()
        .map_err(|e| format!("not a TracePoint: {e}"))?;

    prog.load().map_err(|e| format!("load {prog_name}: {e}"))?;
    prog.attach(category, tp_name)
        .map_err(|e| format!("attach {category}/{tp_name}: {e}"))?;
    Ok(())
}

/// Read /proc/self/task/ and insert all TIDs into the BPF `our_tids` map.
#[cfg(feature = "ebpf")]
fn populate_our_tids(bpf: &mut Ebpf) -> Result<(), String> {
    let map = bpf
        .map_mut("our_tids")
        .ok_or("our_tids map not found")?;
    let mut tid_map: AyaHashMap<&mut aya::maps::MapData, u32, u8> =
        AyaHashMap::try_from(map).map_err(|e| format!("our_tids map type: {e}"))?;

    let task_dir = std::fs::read_dir("/proc/self/task")
        .map_err(|e| format!("/proc/self/task: {e}"))?;

    let mut count = 0u32;
    for entry in task_dir.flatten() {
        if let Ok(tid) = entry.file_name().to_string_lossy().parse::<u32>() {
            // Ignore errors — tid may have exited between readdir and insert
            let _ = tid_map.insert(tid, 1u8, 0);
            count += 1;
        }
    }

    eprintln!("[symbiot] registered {count} thread IDs for sched_switch tracking");
    Ok(())
}
