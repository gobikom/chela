//! chela#412 Phase 2 — `--supervise` respawn loop.
//!
//! A thin Rust loop that spawns `chela` workers, reads their result files,
//! and respawns with `--continue` when the exit code is `Migrated` (5).
//! No LLM in the loop — pure process management.

use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

/// Arguments for the supervise loop.
#[derive(Debug, Clone)]
pub struct SuperviseArgs {
    /// Path to the chela binary.
    pub chela_bin: PathBuf,
    /// The initial prompt (used only for the first link).
    pub prompt: String,
    /// Directory where result files are written.
    pub result_dir: PathBuf,
    /// Arguments passed through to every chela invocation.
    pub passthrough: Vec<String>,
}

/// Exit code for `Migrated` — the worker wants to be continued.
const EXIT_MIGRATED: i32 = 5;

/// Run the supervise loop: spawn workers, respawn on migration.
///
/// Returns the exit code of the final worker (or 10 on internal error).
pub fn run_supervise(args: SuperviseArgs) -> i32 {
    let mut chain_link: u32 = 0;
    let mut continue_session_id: Option<String> = None;

    loop {
        let result_path = args.result_dir.join(format!("result-{chain_link}.json"));
        let mut cmd = Command::new(&args.chela_bin);

        // First link gets the prompt; subsequent links use --continue.
        if let Some(ref session_id) = continue_session_id {
            cmd.arg("--continue").arg(session_id);
        } else {
            cmd.arg("-p").arg(&args.prompt);
        }

        cmd.arg("--result").arg(&result_path);

        // Add passthrough arguments.
        for arg in &args.passthrough {
            cmd.arg(arg);
        }

        let _ = writeln!(
            std::io::stderr(),
            "[chela-supervise] spawning worker link={chain_link} result={}",
            result_path.display()
        );

        let status = match cmd.status() {
            Ok(s) => s,
            Err(e) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "[chela-supervise] ERROR: failed to spawn worker: {e}"
                );
                return 10; // ExitCode::Internal
            }
        };

        let exit_code = match status.code() {
            Some(c) => c,
            None => {
                #[cfg(unix)]
                let sig = {
                    use std::os::unix::process::ExitStatusExt;
                    status.signal().unwrap_or(-1)
                };
                #[cfg(not(unix))]
                let sig = -1;
                let _ = writeln!(
                    std::io::stderr(),
                    "[chela-supervise] worker link={chain_link} KILLED BY SIGNAL {sig}"
                );
                128 + sig.max(0)
            }
        };
        let _ = writeln!(
            std::io::stderr(),
            "[chela-supervise] worker link={chain_link} exited with code={exit_code}"
        );

        if exit_code != EXIT_MIGRATED {
            return exit_code;
        }

        // Read the result file to extract session_id for --continue.
        let session_id = match read_session_id_from_result(&result_path) {
            Some(id) => id,
            None => {
                let _ = writeln!(
                    std::io::stderr(),
                    "[chela-supervise] ERROR: exit=5 but could not read session_id from {}",
                    result_path.display()
                );
                return 10;
            }
        };

        continue_session_id = Some(session_id);
        chain_link += 1;
    }
}

/// Read a result JSON file and extract the `session_id` field.
fn read_session_id_from_result(path: &std::path::Path) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&content).ok()?;
    value
        .get("session_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}
