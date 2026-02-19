//! JSON export for profiling data.
//!
//! Serializes the region tree and bench snapshot into a single JSON document
//! that can be consumed by external tools, CI pipelines, or diff scripts.

use std::io::Write;
use std::path::Path;

/// Full export document combining region data and bench snapshot.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct ExportDocument {
    pub version: u32,
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<crate::bench_integration::BenchSnapshot>,
    #[cfg(feature = "profiling")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regions: Option<crate::regions::RegionNode>,
    #[cfg(feature = "profiling")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub per_thread_regions: Vec<ThreadRegionExport>,
}

#[cfg(feature = "profiling")]
#[derive(serde::Serialize, serde::Deserialize)]
pub struct ThreadRegionExport {
    pub thread_id: u64,
    pub tree: crate::regions::RegionNode,
}

impl ExportDocument {
    /// Create an export document from a bench snapshot.
    pub fn from_snapshot(snapshot: crate::bench_integration::BenchSnapshot) -> Self {
        Self {
            version: 1,
            tool: "deep-inspector".to_string(),
            snapshot: Some(snapshot),
            #[cfg(feature = "profiling")]
            regions: None,
            #[cfg(feature = "profiling")]
            per_thread_regions: Vec::new(),
        }
    }

    /// Attach merged region tree data.
    #[cfg(feature = "profiling")]
    pub fn with_regions(mut self) -> Self {
        let registry = crate::regions::RegionRegistry::global();
        self.regions = Some(registry.merged_tree());
        self.per_thread_regions = registry.per_thread_trees()
            .into_iter()
            .map(|(tid, tree)| ThreadRegionExport { thread_id: tid, tree })
            .collect();
        self
    }

    /// Deserialize from a JSON string.
    pub fn from_json(json: &str) -> Result<Self, String> {
        serde_json::from_str(json)
            .map_err(|e| format!("JSON deserialization failed: {}", e))
    }

    /// Load from a JSON file.
    pub fn read_json(path: &Path) -> Result<Self, String> {
        let data = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
        Self::from_json(&data)
    }

    /// Serialize to a JSON string.
    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| format!("JSON serialization failed: {}", e))
    }

    /// Write JSON to a file.
    pub fn write_json(&self, path: &Path) -> Result<(), String> {
        let json = self.to_json()?;
        let mut file = std::fs::File::create(path)
            .map_err(|e| format!("Failed to create {}: {}", path.display(), e))?;
        file.write_all(json.as_bytes())
            .map_err(|e| format!("Failed to write {}: {}", path.display(), e))?;
        Ok(())
    }
}
