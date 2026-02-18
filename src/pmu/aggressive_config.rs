//! Aggressive PMU configuration for 1000Hz profiling

#[derive(Clone, Debug)]
pub struct AggressiveConfig {
    pub sample_freq: u32,
    pub enable_cache: bool,
    pub enable_bandwidth: bool,
    pub enable_simd: bool,
}

impl Default for AggressiveConfig {
    fn default() -> Self {
        Self {
            sample_freq: 1000,
            enable_cache: true,
            enable_bandwidth: true,
            enable_simd: true,
        }
    }
}