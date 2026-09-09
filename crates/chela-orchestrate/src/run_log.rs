//! chela#412 Phase 2b — JSONL run log for `--supervise` runs.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::Path;

use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(tag = "event")]
pub enum RunEvent {
    #[serde(rename = "worker_start")]
    WorkerStart {
        link: u32,
        session_id: Option<String>,
    },
    #[serde(rename = "worker_end")]
    WorkerEnd {
        link: u32,
        exit_code: i32,
        cost_tokens: Option<u64>,
        result_present: bool,
    },
    #[serde(rename = "worker_killed")]
    WorkerKilled {
        link: u32,
        signal: i32,
        recovery: &'static str,
        session_id: Option<String>,
    },
    #[serde(rename = "run_end")]
    RunEnd {
        total_links: u32,
        total_cost_tokens: u64,
        final_exit: i32,
    },
}

pub struct RunLog {
    writer: BufWriter<File>,
}

impl RunLog {
    pub fn open(dir: &Path, run_id: &str) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        let path = dir.join(format!("{run_id}.jsonl"));
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            writer: BufWriter::new(file),
        })
    }

    pub fn event(&mut self, event: &RunEvent) -> io::Result<()> {
        serde_json::to_writer(&mut self.writer, event).map_err(io::Error::other)?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()
    }
}
