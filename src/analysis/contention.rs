//! Contention analysis

pub struct ContentionAnalyzer;

impl ContentionAnalyzer {
    pub fn new() -> Self {
        Self
    }

    pub fn find_contentions(&self, profile: &crate::correlation::CorrelatedProfile) -> Vec<crate::analysis::Contention> {
        Vec::new()
    }
}