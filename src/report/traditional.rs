//! Traditional flat report format (stub)

pub struct TraditionalReport;

impl TraditionalReport {
    pub fn new() -> Self {
        Self
    }

    pub fn generate(&self, _profile: &crate::correlation::CorrelatedProfile) -> String {
        String::from("Traditional report not yet implemented")
    }
}