//! Hierarchical report format (stub)

pub struct HierarchicalReport;

impl HierarchicalReport {
    pub fn new() -> Self {
        Self
    }

    pub fn generate(&self, _profile: &crate::correlation::CorrelatedProfile) -> String {
        String::from("Hierarchical report not yet implemented")
    }
}