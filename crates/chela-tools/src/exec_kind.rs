//! Per-CLI kinds for the generic [`ExecWorker`](crate::worker_exec::ExecWorker) (chela#43 P4-b).
//!
//! A kind owns only the typed invocation data (flags and env keys the kernel allow-lists, never
//! a capability flag) and the decoding of the child's `--result` [`WorkerResult`]. The first
//! kind, [`ChelaPrint`], runs `chela -p` through a prompt file and a result file. The worker
//! renders capabilities and spawns only through `Granted::render()` + `PreparedSpawn::spawn_with`.

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};

use chela_context::worker_result::{WorkerResult, WORKER_RESULT_SCHEMA};
use chela_kernel::capability::Enforces;
use chela_kernel::worker::Job;
use serde::Deserialize;

/// The most bytes a `--result` file may hold before it is refused as undecodable.
pub const RESULT_MAX: usize = 256 * 1024;

/// Typed, capability-free invocation data a kind contributes to one launch: only
/// kernel-allowed caller flags and env keys, re-checked by `PreparedSpawn::spawn_with`.
#[derive(Debug, Default)]
pub struct Invocation {
    /// `(flag, value)` pairs, each flag on the kernel's caller-flag allow-list.
    pub flags: Vec<(&'static str, OsString)>,
    /// `(key, value)` pairs, each key on the kernel's allowed-env list.
    pub env: Vec<(String, OsString)>,
}

/// The per-dispatch files in the worker's private scratch dir that a kind names in its flags.
#[derive(Debug)]
pub struct ExecPaths {
    pub prompt_file: PathBuf,
    pub result_file: PathBuf,
    pub stdout_file: PathBuf,
    pub stderr_file: PathBuf,
}

/// One dispatch's spec (`job.spec_json`): `{"caps"?: {...}, "prompt": "...", "model"?: "..."}`.
///
/// `caps` is accepted and ignored by the worker: the supervisor already admitted it and the
/// worker trusts only the [`Granted`](chela_kernel::capability::Granted) it is handed.
/// `deny_unknown_fields` keeps a spec shape the ledger is not allowed to carry out of the worker.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecSpec {
    #[serde(default)]
    pub caps: Option<serde_json::Value>,
    pub prompt: String,
    #[serde(default)]
    pub model: Option<String>,
}

/// One external CLI family: its approved program, its operational flags/env, and its decoder.
pub trait ExecKind: Send + Sync + 'static {
    /// The worker kind name (`"exec-chela"`): [`ExecWorker`](crate::worker_exec::ExecWorker)
    /// returns it from `Worker::kind`.
    fn name(&self) -> &'static str;
    /// The absolute program path; the parent's `Ceiling` must approve it via `with_programs`.
    fn program(&self) -> &Path;
    /// The capability dimensions this worker enforces on a granted launch.
    fn enforces(&self) -> Enforces;
    /// The typed, capability-free flags and env for one dispatch.
    fn invocation(&self, spec: &ExecSpec, paths: &ExecPaths, job: &Job) -> Invocation;
    /// Decode the child's result file (`Err` = undecodable; the message is capped by the caller).
    fn decode(&self, exit: Option<i32>, paths: &ExecPaths) -> Result<WorkerResult, String>;
}

/// `chela -p` (non-interactive one-shot): the prompt goes in a file, the result comes from
/// `--result`. No capability flag is ever passed by the kind: the renderer adds tools and the
/// capability tail, and the cwd comes from `SpawnRequest`.
#[derive(Debug, Clone)]
pub struct ChelaPrint {
    bin: PathBuf,
}

impl ChelaPrint {
    #[must_use]
    pub fn new(bin: PathBuf) -> Self {
        Self { bin }
    }
}

impl ExecKind for ChelaPrint {
    fn name(&self) -> &'static str {
        "exec-chela"
    }

    fn program(&self) -> &Path {
        &self.bin
    }

    fn enforces(&self) -> Enforces {
        Enforces::ALL
    }

    fn invocation(&self, spec: &ExecSpec, paths: &ExecPaths, job: &Job) -> Invocation {
        let mut flags = vec![
            ("--prompt-file", paths.prompt_file.clone().into_os_string()),
            ("--result", paths.result_file.clone().into_os_string()),
        ];
        if let Some(model) = &spec.model {
            flags.push(("--model", OsString::from(model)));
        }
        Invocation {
            flags,
            env: vec![
                ("CHELA_EVENT_LOG".to_owned(), OsString::from("1")),
                (
                    "CHELA_PARENT_CALL_ID".to_owned(),
                    OsString::from(job.call_id()),
                ),
            ],
        }
    }

    fn decode(&self, exit: Option<i32>, paths: &ExecPaths) -> Result<WorkerResult, String> {
        let file = std::fs::File::open(&paths.result_file).map_err(|e| {
            format!(
                "cannot read result file {} (exit {exit:?}): {e}",
                paths.result_file.display()
            )
        })?;
        if let Ok(meta) = file.metadata() {
            if meta.len() > RESULT_MAX as u64 {
                return Err(oversized(exit, paths));
            }
        }
        let mut buf = Vec::new();
        file.take((RESULT_MAX + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| {
                format!(
                    "cannot read result file {} (exit {exit:?}): {e}",
                    paths.result_file.display()
                )
            })?;
        if buf.len() > RESULT_MAX {
            return Err(oversized(exit, paths));
        }
        let text = String::from_utf8(buf).map_err(|e| {
            format!(
                "result file {} is not UTF-8 (exit {exit:?}): {e}",
                paths.result_file.display()
            )
        })?;
        let result: WorkerResult = serde_json::from_str(&text).map_err(|e| {
            format!(
                "result file {} is not a WorkerResult (exit {exit:?}): {e}",
                paths.result_file.display()
            )
        })?;
        if result.schema != WORKER_RESULT_SCHEMA {
            return Err(format!(
                "result file {} has schema {} (expected {WORKER_RESULT_SCHEMA})",
                paths.result_file.display(),
                result.schema
            ));
        }
        Ok(result)
    }
}

fn oversized(exit: Option<i32>, paths: &ExecPaths) -> String {
    format!(
        "result file {} exceeds {RESULT_MAX} bytes (exit {exit:?})",
        paths.result_file.display()
    )
}
