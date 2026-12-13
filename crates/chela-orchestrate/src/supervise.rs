//! chela#412 Phase 2 — `--supervise` respawn loop.
//!
//! A thin Rust loop that spawns `chela` workers, reads their result files,
//! and respawns with `--continue` when the exit code is `Migrated` (5).
//! No LLM in the loop — pure process management.

use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

use crate::run_log::{RunEvent, RunLog};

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
    /// Run-level budget cap in output tokens. None = unlimited.
    pub budget_max_tokens: Option<u64>,
    /// Path to the SQLite database for run tracking. None = no DB tracking.
    pub db_path: Option<PathBuf>,
    /// CHELA_HOME for run log directory. None = no JSONL log.
    pub chela_home: Option<PathBuf>,
}

/// Exit code for `Migrated` — the worker wants to be continued.
const EXIT_MIGRATED: i32 = 5;
/// Exit code for `Budget` — run-level budget exhausted.
const EXIT_BUDGET: i32 = 6;

/// Run the supervise loop: spawn workers, respawn on migration.
///
/// Returns the exit code of the final worker (or 10 on internal error).
pub fn run_supervise(args: SuperviseArgs) -> i32 {
    run_supervise_if(
        chela_policy::process_registry::process_tree_supervision_supported(),
        args,
    )
}

#[cfg(test)]
thread_local! {
    /// Worker spawns attempted on this thread (pre-spawn gate test).
    static WORKER_SPAWNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// chela#1178 T4: the pre-spawn gate. Where the OS cannot supervise the process tree no
/// worker is spawned and no run row is created (fail closed); the exit is 10, the code a
/// failed worker spawn already returns. `supported` is a parameter so a test can drive
/// the refusal on Linux.
fn run_supervise_if(supported: bool, args: SuperviseArgs) -> i32 {
    if !supported {
        let _ = writeln!(
            std::io::stderr(),
            "[chela-supervise] ERROR: refused: process-tree supervision is unsupported on this OS"
        );
        return 10; // ExitCode::Internal
    }
    let mut chain_link: u32 = 0;
    let mut continue_session_id: Option<String> = None;
    let mut total_cost_tokens: u64 = 0;
    let mut kill_recoveries: u32 = 0;
    const MAX_KILL_RECOVERIES: u32 = 3;

    let run_id = format!(
        "run-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis().to_string())
            .unwrap_or_else(|_| "0".into())
    );

    // Open JSONL run log if CHELA_HOME is set.
    let mut run_log = args.chela_home.as_ref().and_then(|home| {
        RunLog::open(&home.join("runs"), &run_id)
            .map_err(|e| {
                let _ = writeln!(
                    std::io::stderr(),
                    "[chela-supervise] WARNING: could not open run log: {e}"
                );
            })
            .ok()
    });

    // Create run row in SQLite if DB path is set.
    let db = args.db_path.as_ref().and_then(|path| {
        let conn = rusqlite::Connection::open(path)
            .map_err(|e| {
                let _ = writeln!(
                    std::io::stderr(),
                    "[chela-supervise] WARNING: could not open DB for run tracking: {e}"
                );
            })
            .ok()?;
        // Ensure schema exists (runs table, etc.) — the supervise loop opens
        // a raw Connection, bypassing SessionStore's constructor which normally
        // calls init_db. Without this, INSERT INTO runs fails on fresh installs.
        if let Err(e) = chela_context::store::ensure_schema(&conn) {
            let _ = writeln!(
                std::io::stderr(),
                "[chela-supervise] WARNING: could not init DB schema, run tracking is disabled for this run: {e}"
            );
            return None;
        }
        Some(conn)
    });
    if let Some(ref db) = db {
        let _ = chela_context::store::create_run(db, &run_id, args.budget_max_tokens);
    }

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

        // Pass remaining budget to worker via env var (the child's
        // Config reads CHELA_BUDGET_MAX_OUTPUT_TOKENS → budget_max_output_tokens).
        if let Some(ref db) = db {
            if let Ok(Some(remaining)) = chela_context::store::run_budget_remaining(db, &run_id) {
                cmd.env("CHELA_BUDGET_MAX_OUTPUT_TOKENS", remaining.to_string());
            }
        }

        // Add passthrough arguments.
        for arg in &args.passthrough {
            cmd.arg(arg);
        }

        let _ = writeln!(
            std::io::stderr(),
            "[chela-supervise] spawning worker link={chain_link} result={}",
            result_path.display()
        );

        if let Some(ref mut log) = run_log {
            let _ = log.event(&RunEvent::WorkerStart {
                link: chain_link,
                session_id: continue_session_id.clone(),
            });
        }

        #[cfg(test)]
        WORKER_SPAWNS.with(|n| n.set(n.get() + 1));
        let status = match cmd.status() {
            Ok(s) => s,
            Err(e) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "[chela-supervise] ERROR: failed to spawn worker: {e}"
                );
                finalize_run(
                    &db,
                    &mut run_log,
                    &run_id,
                    chain_link,
                    total_cost_tokens,
                    10,
                    "error",
                );
                return 10; // ExitCode::Internal
            }
        };

        let is_signal_death = status.code().is_none();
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

        // Read cost from result file for budget tracking.
        let (cost_tokens, result_present) = read_cost_from_result(&result_path);
        total_cost_tokens += cost_tokens.unwrap_or(0);

        if let Some(ref mut log) = run_log {
            let _ = log.event(&RunEvent::WorkerEnd {
                link: chain_link,
                exit_code,
                cost_tokens,
                result_present,
            });
            if !result_present && exit_code != 0 {
                let _ = writeln!(
                    std::io::stderr(),
                    "[chela-supervise] ERROR: worker link={chain_link} exit={exit_code} but no result file at {}",
                    result_path.display()
                );
            }
        }

        // Update run cost in DB.
        if let Some(ref db) = db {
            let _ = chela_context::store::add_run_cost(db, &run_id, cost_tokens.unwrap_or(0));
        }

        // Kill-9 recovery: if worker was killed by signal, attempt to resume
        // from the latest SQLite session instead of aborting.
        if is_signal_death && exit_code >= 128 {
            let signal = exit_code - 128;
            if kill_recoveries >= MAX_KILL_RECOVERIES {
                let _ = writeln!(
                    std::io::stderr(),
                    "[chela-supervise] worker killed by signal {signal}, max recoveries ({MAX_KILL_RECOVERIES}) exceeded — aborting"
                );
                if let Some(ref mut log) = run_log {
                    let _ = log.event(&RunEvent::WorkerKilled {
                        link: chain_link,
                        signal,
                        recovery: "abort_max_retries",
                        session_id: None,
                    });
                }
                finalize_run(
                    &db,
                    &mut run_log,
                    &run_id,
                    chain_link + 1,
                    total_cost_tokens,
                    exit_code,
                    "killed",
                );
                return exit_code;
            }

            let _ = writeln!(
                std::io::stderr(),
                "[chela-supervise] worker killed by signal {signal}, attempting recovery ({}/{})",
                kill_recoveries + 1,
                MAX_KILL_RECOVERIES
            );

            // Try result file first (worker may have flushed before death).
            let recovered_session = read_session_id_from_result(&result_path).or_else(|| {
                let cwd = std::env::current_dir().ok()?.to_string_lossy().to_string();
                db.as_ref().and_then(|db| {
                    chela_context::store::latest_active_session(db, &cwd)
                        .ok()
                        .flatten()
                })
            });

            if let Some(session_id) = recovered_session {
                let _ = writeln!(
                    std::io::stderr(),
                    "[chela-supervise] recovered session {session_id} — spawning --continue"
                );
                if let Some(ref mut log) = run_log {
                    let _ = log.event(&RunEvent::WorkerKilled {
                        link: chain_link,
                        signal,
                        recovery: "resume_session",
                        session_id: Some(session_id.clone()),
                    });
                }
                // Budget check before recovery (same fail-closed policy as migration path).
                let budget_blocked = db.as_ref().is_some_and(|db| {
                    match chela_context::store::run_budget_remaining(db, &run_id) {
                        Ok(Some(0)) => true,
                        Ok(_) => false,
                        Err(e) => {
                            let _ = writeln!(
                                std::io::stderr(),
                                "[chela-supervise] ERROR: budget check failed during kill-recovery, aborting (fail-closed): {e}"
                            );
                            true
                        }
                    }
                });
                if budget_blocked {
                    finalize_run(
                        &db,
                        &mut run_log,
                        &run_id,
                        chain_link + 1,
                        total_cost_tokens,
                        EXIT_BUDGET,
                        "budget_exhausted",
                    );
                    return EXIT_BUDGET;
                }
                continue_session_id = Some(session_id);
                kill_recoveries += 1;
                chain_link += 1;
                continue;
            }

            let _ = writeln!(
                std::io::stderr(),
                "[chela-supervise] no recoverable session found — aborting"
            );
            if let Some(ref mut log) = run_log {
                let _ = log.event(&RunEvent::WorkerKilled {
                    link: chain_link,
                    signal,
                    recovery: "abort_no_session",
                    session_id: None,
                });
            }
            finalize_run(
                &db,
                &mut run_log,
                &run_id,
                chain_link + 1,
                total_cost_tokens,
                exit_code,
                "killed",
            );
            return exit_code;
        }

        if exit_code != EXIT_MIGRATED {
            let status_str = if exit_code == 0 {
                "completed"
            } else {
                "failed"
            };
            finalize_run(
                &db,
                &mut run_log,
                &run_id,
                chain_link + 1,
                total_cost_tokens,
                exit_code,
                status_str,
            );
            return exit_code;
        }

        // Check run budget before spawning next worker (fail-closed on DB error).
        let budget_exhausted = if let Some(ref db) = db {
            match chela_context::store::run_budget_remaining(db, &run_id) {
                Ok(Some(0)) => true,
                Ok(_) => false,
                Err(e) => {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[chela-supervise] ERROR: budget check failed, aborting run (fail-closed): {e}"
                    );
                    true
                }
            }
        } else {
            false
        };
        if budget_exhausted {
            let _ = writeln!(
                std::io::stderr(),
                "[chela-supervise] run budget exhausted after link={chain_link}"
            );
            finalize_run(
                &db,
                &mut run_log,
                &run_id,
                chain_link + 1,
                total_cost_tokens,
                EXIT_BUDGET,
                "budget_exhausted",
            );
            return EXIT_BUDGET;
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
                finalize_run(
                    &db,
                    &mut run_log,
                    &run_id,
                    chain_link + 1,
                    total_cost_tokens,
                    10,
                    "error",
                );
                return 10;
            }
        };

        continue_session_id = Some(session_id);
        chain_link += 1;
    }
}

fn finalize_run(
    db: &Option<rusqlite::Connection>,
    log: &mut Option<RunLog>,
    run_id: &str,
    total_links: u32,
    total_cost_tokens: u64,
    final_exit: i32,
    status: &str,
) {
    if let Some(ref db) = db {
        let _ = chela_context::store::end_run(db, run_id, status);
    }
    if let Some(ref mut log) = log {
        let _ = log.event(&RunEvent::RunEnd {
            total_links,
            total_cost_tokens,
            final_exit,
        });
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

/// Read cost.output_tokens from a result JSON file.
fn read_cost_from_result(path: &std::path::Path) -> (Option<u64>, bool) {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return (None, false),
    };
    let value: serde_json::Value = match serde_json::from_str(&content) {
        Ok(v) => v,
        Err(_) => return (None, false),
    };
    let tokens = value
        .get("cost")
        .and_then(|c| c.get("output_tokens"))
        .and_then(|t| t.as_u64());
    (tokens, true)
}

#[cfg(all(test, unix))]
mod gate_tests {
    use super::*;

    fn args(bin: &str, dir: &std::path::Path) -> SuperviseArgs {
        SuperviseArgs {
            chela_bin: PathBuf::from(bin),
            prompt: "p".to_string(),
            result_dir: dir.to_path_buf(),
            passthrough: Vec::new(),
            budget_max_tokens: None,
            db_path: None,
            chela_home: None,
        }
    }

    /// chela#1178 T4: an unsupported OS refuses before any worker spawn; the positive
    /// control shows the same call spawns when supported, so zero is not a dead counter.
    #[test]
    fn supervise_refuses_before_spawn_when_unsupported() {
        let dir = std::env::temp_dir().join(format!("chela-sup-gate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let db = dir.join("runs.db");
        let with_db = |bin: &str| SuperviseArgs {
            db_path: Some(db.clone()),
            ..args(bin, &dir)
        };
        let before = WORKER_SPAWNS.with(std::cell::Cell::get);
        assert_eq!(run_supervise_if(false, with_db("true")), 10);
        assert_eq!(WORKER_SPAWNS.with(std::cell::Cell::get), before);
        assert!(!db.exists(), "a refusal must not create the run database");
        let _ = run_supervise_if(true, with_db("true"));
        assert!(WORKER_SPAWNS.with(std::cell::Cell::get) > before);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
