//! BPF map reading utilities.
//!
//! Thin helpers for draining aya map iterators into Vec. Keeps
//! the main module free from generic-parameter noise.

#[cfg(feature = "ebpf")]
use aya::maps::{HashMap, MapData, StackTraceMap, Array};
#[cfg(feature = "ebpf")]
use aya::Pod;

/// Drain all entries from a BPF HashMap into a Vec.
#[cfg(feature = "ebpf")]
pub fn drain_hashmap<K: Pod + Eq + std::hash::Hash + std::fmt::Debug, V: Pod + std::fmt::Debug>(
    map: &HashMap<&MapData, K, V>,
) -> Vec<(K, V)> {
    let mut out = Vec::new();
    for entry in map.iter() {
        if let Ok((k, v)) = entry {
            out.push((k, v));
        }
    }
    out
}

/// Read a single u64 from a BPF array at index 0 (counter pattern).
#[cfg(feature = "ebpf")]
pub fn read_counter(map: &Array<&MapData, u64>) -> u64 {
    map.get(&0, 0).unwrap_or(0)
}

/// Read all stack frames for a given stack_id from a StackTraceMap.
/// Returns IPs as a Vec<u64>, or empty if stack_id is invalid.
#[cfg(feature = "ebpf")]
pub fn read_stack(stacks: &StackTraceMap<&MapData>, stack_id: i32) -> Vec<u64> {
    if stack_id < 0 {
        return Vec::new();
    }
    match stacks.get(&(stack_id as u32), 0) {
        Ok(trace) => trace.frames().iter().map(|f| f.ip).collect(),
        Err(_) => Vec::new(),
    }
}
