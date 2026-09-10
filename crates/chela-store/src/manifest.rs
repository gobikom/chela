use std::fmt::{Display, Formatter};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub ref_id: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub mime_type: String,
    pub summary: String,
    pub blob_path: PathBuf,
    pub created_at: String,
    pub expires_at: String,
    pub agent_id: String,
}

impl Display for Manifest {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let size = if self.size_bytes >= 1024 {
            format!("{:.1}KB", self.size_bytes as f64 / 1024.0)
        } else {
            format!("{}B", self.size_bytes)
        };
        write!(
            f,
            "\u{1f4ce} chela://{} ({}, {}) \u{2014} \"{}\"\n  blob: {}\n  get:  chela store get {}",
            self.ref_id,
            self.mime_type,
            size,
            self.summary,
            self.blob_path.display(),
            self.ref_id,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreRef {
    pub ref_id: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Default)]
pub struct PutOpts {
    pub summary: Option<String>,
    pub ttl_hours: Option<u32>,
    pub agent_id: Option<String>,
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LoadRange {
    pub offset: u64,
    pub max_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct GcStats {
    pub refs_expired: u32,
    pub blobs_removed: u32,
    pub bytes_freed: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ListFilter {
    pub agent_id: Option<String>,
    pub since_hours: Option<u32>,
    pub limit: Option<u32>,
}
