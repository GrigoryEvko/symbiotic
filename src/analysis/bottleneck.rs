//! Bottleneck analysis

pub struct BottleneckAnalyzer;

impl BottleneckAnalyzer {
    pub fn new() -> Self {
        Self
    }

    pub fn find_bottlenecks(&self, profile: &crate::correlation::CorrelatedProfile) -> Vec<crate::analysis::Bottleneck> {
        Vec::new()
    }
}