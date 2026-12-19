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

/// The longest `model` value a spec may carry.
pub const MODEL_MAX: usize = 128;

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
    /// P6-e2b: where the child writes its persisted session id (nobody creates it up front).
    pub session_id_file: PathBuf,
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
    /// Whether a dispatch passes the scratch `session_id_file` to the child as
    /// `CHELA_SESSION_ID_FILE` (P6-e2b). Default: no opt-in, so `Worker::nudge` stays
    /// `Unsupported`.
    fn session_id_file(&self) -> bool {
        false
    }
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

    fn session_id_file(&self) -> bool {
        true
    }

    fn invocation(&self, spec: &ExecSpec, paths: &ExecPaths, job: &Job) -> Invocation {
        let mut flags = vec![
            ("--prompt-file", paths.prompt_file.clone().into_os_string()),
            ("--result", paths.result_file.clone().into_os_string()),
        ];
        if let Some(model) = &spec.model {
            flags.push(("--model", OsString::from(model)));
        }
        let mut env = vec![
            ("CHELA_EVENT_LOG".to_owned(), OsString::from("1")),
            (
                "CHELA_PARENT_CALL_ID".to_owned(),
                OsString::from(job.call_id()),
            ),
        ];
        if self.session_id_file() {
            env.push((
                "CHELA_SESSION_ID_FILE".to_owned(),
                paths.session_id_file.clone().into_os_string(),
            ));
        }
        Invocation { flags, env }
    }

    fn decode(&self, exit: Option<i32>, paths: &ExecPaths) -> Result<WorkerResult, String> {
        let unreadable = |e: &dyn std::fmt::Display| {
            format!(
                "cannot read result file {} (exit {exit:?}): {e}",
                paths.result_file.display()
            )
        };
        let file = open_result_file(&paths.result_file).map_err(|e| unreadable(&e))?;
        // fstat the opened fd: a FIFO, device or directory is never a result, whatever the path
        // looked like when it was checked.
        let meta = file.metadata().map_err(|e| unreadable(&e))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "result file {} is not a regular file (exit {exit:?})",
                paths.result_file.display()
            ));
        }
        if meta.len() > RESULT_MAX as u64 {
            return Err(oversized(exit, paths));
        }
        let buf = read_bounded(file, RESULT_MAX)
            .map_err(|e| unreadable(&e))?
            .ok_or_else(|| {
                format!(
                    "result file {} exceeds {RESULT_MAX} bytes (read stopped at the cap, exit {exit:?})",
                    paths.result_file.display()
                )
            })?;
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

/// Read at most `cap` bytes from `reader`: `None` when it holds more (never reads past
/// `cap + 1` bytes, so a file that grows or a special file can not fill memory).
fn read_bounded(reader: impl Read, cap: usize) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    reader.take(cap as u64 + 1).read_to_end(&mut buf)?;
    Ok((buf.len() <= cap).then_some(buf))
}

/// Open the child-written result file without ever blocking or following a symlink: the child
/// controls this path, so `O_NOFOLLOW` refuses a symlink and `O_NONBLOCK` makes opening a FIFO
/// with no writer return at once (the caller then refuses it as not a regular file).
fn open_result_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    options.open(path)
}

/// Whether `model` is safe to pass as the `--model` value: 1 to [`MODEL_MAX`] characters of
/// `[A-Za-z0-9._:/-]`, never starting with `-` (so it can not read as another flag).
///
/// # Errors
/// The reason the value is refused.
pub fn validate_model(model: &str) -> Result<(), String> {
    if model.is_empty() || model.len() > MODEL_MAX {
        return Err(format!("model must be 1 to {MODEL_MAX} characters"));
    }
    if model.starts_with('-') {
        return Err("model must not start with '-'".to_owned());
    }
    if !model
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
    {
        return Err("model may only contain A-Z a-z 0-9 . _ : / -".to_owned());
    }
    Ok(())
}

fn oversized(exit: Option<i32>, paths: &ExecPaths) -> String {
    format!(
        "result file {} exceeds {RESULT_MAX} bytes (exit {exit:?})",
        paths.result_file.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that serves zeros and fails the test once it is asked for more than `limit`.
    struct Capped {
        served: usize,
        limit: usize,
    }

    impl Read for Capped {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            assert!(
                self.served <= self.limit,
                "read past the cap: {}",
                self.served
            );
            let n = buf.len().min(4096);
            buf[..n].fill(b'a');
            self.served += n;
            Ok(n)
        }
    }

    /// The read cap itself: an endless reader is refused after at most `cap + 1` bytes (plus one
    /// read-sized step), and exactly `cap` bytes still fit.
    #[test]
    fn p4b_read_bounded_stops_at_the_cap() {
        let endless = Capped {
            served: 0,
            limit: RESULT_MAX + 1 + 4096,
        };
        assert_eq!(read_bounded(endless, RESULT_MAX).expect("read"), None);
        let exact = vec![b'a'; RESULT_MAX];
        let got = read_bounded(&exact[..], RESULT_MAX).expect("read");
        assert_eq!(got.map(|b| b.len()), Some(RESULT_MAX));
    }

    /// The `--model` value is a closed set: bad values are refused, ordinary ids pass.
    #[test]
    fn p4b_model_validation_is_a_closed_set() {
        for good in [
            "claude-sonnet-5-5",
            "org/model:tag.v1_2",
            "a",
            &"m".repeat(MODEL_MAX),
        ] {
            assert_eq!(validate_model(good), Ok(()), "{good}");
        }
        let long = "m".repeat(MODEL_MAX + 1);
        for bad in [
            "",
            "-m",
            "--x",
            "a b",
            "a;b",
            "$(x)",
            "a\nb",
            "é",
            long.as_str(),
        ] {
            assert!(validate_model(bad).is_err(), "{bad:?}");
        }
    }
}
