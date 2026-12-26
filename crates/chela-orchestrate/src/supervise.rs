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
    /// Directory where result files are written. Concurrent direct `--supervise`
    /// runs on one directory are unsupported (chela#1441); orchestrate gives each
    /// attempt its own directory.
    pub result_dir: PathBuf,
    /// Arguments passed through to every chela invocation.
    pub passthrough: Vec<String>,
    /// Run-level budget cap in output tokens. None = unlimited.
    pub budget_max_tokens: Option<u64>,
    /// Path to the SQLite database for run tracking. None = no DB tracking.
    pub db_path: Option<PathBuf>,
    /// CHELA_HOME for run log directory. None = no JSONL log.
    pub chela_home: Option<PathBuf>,
    /// Session to continue from on the first link (chela#1398). When set, link 0
    /// runs `chela --continue <id> -p <prompt> --result <r>`, forwarding the task
    /// prompt as the continuation's instruction; migration and kill-recovery links
    /// never carry `-p`. An empty string is treated as `None`.
    pub continue_from: Option<String>,
}

/// The exit code and the terminal result path of one supervise invocation
/// (chela#1398 / #1422). `result_path` is the final link's `result-{n}.json`
/// when that file exists on return, so a caller never has to scan the directory.
#[derive(Debug, Clone)]
pub struct SuperviseOutcome {
    /// The final link's exit code.
    pub exit: i32,
    /// The final link's result file, when it exists on return.
    pub result_path: Option<PathBuf>,
}

/// The outcome for a return: the exit code plus the terminal result path when it
/// exists on disk.
fn outcome_at(exit: i32, result_path: &std::path::Path) -> SuperviseOutcome {
    SuperviseOutcome {
        exit,
        result_path: result_path.exists().then(|| result_path.to_path_buf()),
    }
}

/// Exit code for `Migrated` — the worker wants to be continued.
const EXIT_MIGRATED: i32 = 5;
/// Exit code for `Budget` — run-level budget exhausted.
const EXIT_BUDGET: i32 = 6;

/// Run the supervise loop: spawn workers, respawn on migration.
///
/// Returns the exit code of the final worker (or 10 on internal error).
pub fn run_supervise(args: SuperviseArgs) -> i32 {
    run_supervise_outcome(args).exit
}

/// Run the supervise loop and report the terminal result path as well as the exit
/// code, so a caller reads only this invocation's result (chela#1422).
pub fn run_supervise_outcome(args: SuperviseArgs) -> SuperviseOutcome {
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
fn run_supervise_if(supported: bool, args: SuperviseArgs) -> SuperviseOutcome {
    if !supported {
        let _ = writeln!(
            chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
            "[chela-supervise] ERROR: refused: process-tree supervision is unsupported on this OS"
        );
        return SuperviseOutcome {
            exit: 10, // ExitCode::Internal
            result_path: None,
        };
    }
    // chela#1437: passthrough must never carry a flag the chain itself sets.
    const RESERVED: &[&str] = &[
        "--continue",
        "-p",
        "--prompt",
        "--prompt-file",
        "--result",
        "--resume",
        "--tasks",
        "--supervise",
        "--orchestrate",
    ];
    if let Some(flag) = args
        .passthrough
        .iter()
        .find(|a| RESERVED.contains(&a.as_str()))
    {
        let _ = writeln!(
            chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
            "[supervise] passthrough may not carry reserved flag {flag}"
        );
        return SuperviseOutcome {
            exit: 10,
            result_path: None,
        };
    }
    let mut chain_link: u32 = 0;
    // chela#1398: link 0 may continue an existing session. A seeded link 0 also
    // carries the task prompt; later links (migration, kill recovery) never do.
    let seeded_link0 = args.continue_from.as_deref().is_some_and(|s| !s.is_empty());
    let mut continue_session_id: Option<String> =
        args.continue_from.clone().filter(|s| !s.is_empty());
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
                    chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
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
                    chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                    "[chela-supervise] WARNING: could not open DB for run tracking: {e}"
                );
            })
            .ok()?;
        // Ensure schema exists (runs table, etc.) — the supervise loop opens
        // a raw Connection, bypassing SessionStore's constructor which normally
        // calls init_db. Without this, INSERT INTO runs fails on fresh installs.
        if let Err(e) = chela_context::store::ensure_schema(&conn) {
            let _ = writeln!(
                chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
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
        // chela#1422: a file left at this link's exact name by an earlier run must
        // never be read as this invocation's result. Remove it before spawning, so
        // `outcome_at`'s existence check proves THIS link wrote the file. A remove
        // error other than NotFound is fail-closed: no spawn and no result path.
        if let Err(e) = std::fs::remove_file(&result_path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                let _ = writeln!(
                    chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                    "[chela-supervise] ERROR: could not clear the previous result {}: {e} — refusing to spawn link {chain_link}",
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
                return SuperviseOutcome {
                    exit: 10,
                    result_path: None,
                };
            }
        }
        let mut cmd = Command::new(&args.chela_bin);

        // A seeded first link continues the session and carries the task prompt;
        // migration and kill-recovery links continue without one (chela#1398).
        if let Some(ref session_id) = continue_session_id {
            cmd.arg("--continue").arg(session_id);
            if chain_link == 0 && seeded_link0 {
                cmd.arg("-p").arg(&args.prompt);
            }
        } else {
            cmd.arg("-p").arg(&args.prompt);
        }

        cmd.arg("--result").arg(&result_path);
        // chela#157 item 248: a worker link is a child: it starts only allowlisted MCP servers.
        cmd.env(chela_policy::child_env::MCP_CHILD_ENV, "1");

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
            chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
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
                    chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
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
                return outcome_at(10, &result_path);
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
                    chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                    "[chela-supervise] worker link={chain_link} KILLED BY SIGNAL {sig}"
                );
                128 + sig.max(0)
            }
        };
        let _ = writeln!(
            chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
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
                    chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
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
                    chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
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
                return outcome_at(exit_code, &result_path);
            }

            let _ = writeln!(
                chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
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
                    chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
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
                                chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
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
                    return outcome_at(EXIT_BUDGET, &result_path);
                }
                continue_session_id = Some(session_id);
                kill_recoveries += 1;
                chain_link += 1;
                continue;
            }

            let _ = writeln!(
                chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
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
            return outcome_at(exit_code, &result_path);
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
            return outcome_at(exit_code, &result_path);
        }

        // Check run budget before spawning next worker (fail-closed on DB error).
        let budget_exhausted = if let Some(ref db) = db {
            match chela_context::store::run_budget_remaining(db, &run_id) {
                Ok(Some(0)) => true,
                Ok(_) => false,
                Err(e) => {
                    let _ = writeln!(
                        chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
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
                chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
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
            return outcome_at(EXIT_BUDGET, &result_path);
        }

        // Read the result file to extract session_id for --continue.
        let session_id = match read_session_id_from_result(&result_path) {
            Some(id) => id,
            None => {
                let _ = writeln!(
                    chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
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
                return outcome_at(10, &result_path);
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
    use crate::test_support::args;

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
        assert_eq!(run_supervise_if(false, with_db("true")).exit, 10);
        assert_eq!(WORKER_SPAWNS.with(std::cell::Cell::get), before);
        assert!(!db.exists(), "a refusal must not create the run database");
        let _ = run_supervise_if(true, with_db("true"));
        assert!(WORKER_SPAWNS.with(std::cell::Cell::get) > before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1437 T1/T2: passthrough carrying a reserved flag is refused before any
    /// spawn, for every reserved flag.
    #[test]
    fn supervise_refuses_reserved_passthrough_flags() {
        let dir = std::env::temp_dir().join(format!("chela-sup-rsv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        for flag in [
            "--continue",
            "-p",
            "--prompt",
            "--prompt-file",
            "--result",
            "--resume",
            "--tasks",
            "--supervise",
            "--orchestrate",
        ] {
            let before = WORKER_SPAWNS.with(std::cell::Cell::get);
            let a = SuperviseArgs {
                passthrough: vec![flag.to_string(), "x".to_string()],
                ..args("true", &dir)
            };
            assert_eq!(run_supervise_if(true, a).exit, 10, "{flag}");
            assert_eq!(WORKER_SPAWNS.with(std::cell::Cell::get), before, "{flag}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1437 T3 (guard): a benign passthrough still spawns.
    #[test]
    fn supervise_allows_benign_passthrough() {
        let dir = std::env::temp_dir().join(format!("chela-sup-ben-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let before = WORKER_SPAWNS.with(std::cell::Cell::get);
        let a = SuperviseArgs {
            passthrough: vec!["--model".to_string(), "m".to_string()],
            ..args("true", &dir)
        };
        let _ = run_supervise_if(true, a);
        assert!(WORKER_SPAWNS.with(std::cell::Cell::get) > before);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// chela#1398: link 0 may continue an existing session (RETRY). A plain
// `#[cfg(test)]` module — not `cfg(all(test, unix))` — so `scripts/loc-count.py`
// excludes it; every item is `#[cfg(unix)]` because the fake worker is a shell
// script. Shared argv/assertion helpers live in `crate::test_support`.
#[cfg(test)]
mod retry_tests {
    #[cfg(unix)]
    use super::*;
    #[cfg(unix)]
    use crate::test_support::{args, argv_calls, fresh_root};

    /// Fake chela: appends its argv (one line per spawn), writes a result with
    /// `first_sid` and exits `first_exit` on the first spawn, then writes
    /// `later_sid` and exits 0. Paths are embedded so the script needs no env.
    #[cfg(unix)]
    fn fake_chela(
        root: &std::path::Path,
        argv: &std::path::Path,
        count: &std::path::Path,
        first_sid: &str,
        later_sid: &str,
        first_exit: i32,
    ) -> PathBuf {
        let path = root.join("fake-chela");
        let script = r#"#!/bin/sh
for a in "$@"; do printf '%s\0' "$a"; done >> ARGV
printf '\036' >> ARGV
result=""; prev=""
for a in "$@"; do
  [ "$prev" = "--result" ] && result="$a"
  prev="$a"
done
n=$(cat COUNT 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" > COUNT
if [ "$n" -eq 1 ]; then
  printf '{"session_id":"%s","cost":{"output_tokens":1}}' 'FIRST_SID' > "$result"
  exit FIRST_EXIT
fi
printf '{"session_id":"%s","cost":{"output_tokens":1}}' 'LATER_SID' > "$result"
exit 0
"#
        .replace("ARGV", &argv.display().to_string())
        .replace("COUNT", &count.display().to_string())
        .replace("FIRST_SID", first_sid)
        .replace("LATER_SID", later_sid)
        .replace("FIRST_EXIT", &first_exit.to_string());
        crate::test_support::write_executable(&path, script);
        path
    }

    /// S1 (B7): a seeded link 0 carries the session id AND the task prompt exactly
    /// once. The prompt is multi-word, so the exact argv line is asserted.
    #[cfg(unix)]
    #[test]
    fn supervise_seeded_link_zero_carries_the_prompt_exactly_once() {
        let root = fresh_root("s1");
        let (argv, count) = (root.join("argv"), root.join("count"));
        let bin = fake_chela(&root, &argv, &count, "s1", "s1", 0);
        let mut a = args(bin.to_str().unwrap(), &root);
        a.prompt = "fix the build now".to_string();
        a.passthrough = vec!["--profile".into(), "plan".into()];
        a.continue_from = Some("s1".to_string());

        assert_eq!(run_supervise_if(true, a).exit, 0);
        let calls = argv_calls(&argv);
        assert_eq!(calls.len(), 1, "one link only: {calls:?}");
        // Exact arguments: the multi-word prompt is ONE argument, and `--result`
        // points at THIS run's result-0.json.
        let want = vec![
            "--continue".to_string(),
            "s1".to_string(),
            "-p".to_string(),
            "fix the build now".to_string(),
            "--result".to_string(),
            root.join("result-0.json").to_str().unwrap().to_string(),
            "--profile".to_string(),
            "plan".to_string(),
        ];
        assert_eq!(calls[0], want, "exact link-0 argv");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// S2 (B8): with a real seed (`continue_from` set, link 0 exits 5), link 0 is
    /// `--continue s1 -p <prompt>` and the migration link is `--continue s2` with no
    /// prompt; the seeded id appears once in the whole run.
    #[cfg(unix)]
    #[test]
    fn supervise_seeded_link_zero_then_migration_drops_the_prompt() {
        let root = fresh_root("s2");
        let (argv, count) = (root.join("argv"), root.join("count"));
        let bin = fake_chela(&root, &argv, &count, "s2", "s9", 5);
        let mut a = args(bin.to_str().unwrap(), &root);
        a.prompt = "write the tests".to_string();
        a.continue_from = Some("s1".to_string());

        assert_eq!(run_supervise_if(true, a).exit, 0);
        let calls = argv_calls(&argv);
        assert_eq!(calls.len(), 2, "link 0 then migration: {calls:?}");
        let result = |n: u32| {
            root.join(format!("result-{n}.json"))
                .to_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(
            calls[0],
            vec![
                "--continue",
                "s1",
                "-p",
                "write the tests",
                "--result",
                result(0).as_str()
            ],
            "link 0 must be the seeded continuation with the prompt"
        );
        assert_eq!(
            calls[1],
            vec!["--continue", "s2", "--result", result(1).as_str()],
            "link 1 must continue without a prompt"
        );
        assert_eq!(
            calls.iter().flatten().filter(|a| *a == "s1").count(),
            1,
            "the seeded id appears only on link 0: {calls:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// T3: without a seed, link 0 keeps taking the prompt (regression guard).
    #[cfg(unix)]
    #[test]
    fn supervise_without_continue_from_starts_with_prompt() {
        let root = fresh_root("t3");
        let (argv, count) = (root.join("argv"), root.join("count"));
        let bin = fake_chela(&root, &argv, &count, "s1", "s1", 0);
        let mut a = args(bin.to_str().unwrap(), &root);
        a.prompt = "p".to_string();
        a.passthrough = vec!["--profile".into(), "plan".into()];

        assert_eq!(run_supervise_if(true, a).exit, 0);
        let calls = argv_calls(&argv);
        assert_eq!(calls.len(), 1, "one link only: {calls:?}");
        assert_eq!(
            calls[0],
            vec![
                "-p",
                "p",
                "--result",
                root.join("result-0.json").to_str().unwrap(),
                "--profile",
                "plan"
            ],
            "unseeded link 0"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// chela#1398: an empty `continue_from` is treated as `None`, so link 0 keeps
    /// `-p` and no empty `--continue ""` reaches the child.
    #[cfg(unix)]
    #[test]
    fn supervise_empty_continue_from_behaves_like_none() {
        let root = fresh_root("t-empty");
        let (argv, count) = (root.join("argv"), root.join("count"));
        let bin = fake_chela(&root, &argv, &count, "s1", "s1", 0);
        let mut a = args(bin.to_str().unwrap(), &root);
        a.prompt = "p".to_string();
        a.continue_from = Some(String::new());

        assert_eq!(run_supervise_if(true, a).exit, 0);
        let calls = argv_calls(&argv);
        assert_eq!(calls.len(), 1, "one link only: {calls:?}");
        assert_eq!(
            calls[0],
            vec![
                "-p",
                "p",
                "--result",
                root.join("result-0.json").to_str().unwrap()
            ],
            "an empty seed is None"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// S3 (B11): the outcome's `result_path` is the FINAL link's file, after a
    /// migration chain, so a caller reads one file instead of scanning.
    #[cfg(unix)]
    #[test]
    fn supervise_outcome_reports_the_final_links_result_file() {
        let root = fresh_root("s3");
        let (argv, count) = (root.join("argv"), root.join("count"));
        let bin = fake_chela(&root, &argv, &count, "s1", "s2", 5);
        let mut a = args(bin.to_str().unwrap(), &root);
        a.prompt = "p".to_string();
        a.continue_from = Some("s0".to_string());

        let outcome = run_supervise_if(true, a);
        assert_eq!(outcome.exit, 0);
        assert_eq!(
            outcome.result_path,
            Some(root.join("result-1.json")),
            "the terminal link's file"
        );
        assert!(root.join("result-1.json").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// chela#157 item 248: a worker link is spawned as a child (`CHELA_MCP_CHILD=1`), so it
    /// starts only MCP servers with `allow_in_children: true`. Red on base: no marker.
    #[cfg(unix)]
    #[test]
    fn supervise_worker_carries_the_mcp_child_marker() {
        let root = fresh_root("f248");
        let (bin, seen) = (root.join("fake-chela"), root.join("seen"));
        let script = format!(
            "#!/bin/sh\nprintf '%s' \"${{CHELA_MCP_CHILD-unset}}\" > '{}'\n",
            seen.display()
        );
        crate::test_support::write_executable(&bin, script);
        let mut a = args(bin.to_str().unwrap(), &root);
        a.prompt = "p".to_string();
        run_supervise_if(true, a);
        let seen = std::fs::read_to_string(&seen).expect("the worker ran");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(seen, "1");
    }

    /// S4 (B12): when the final link writes no result file, `result_path` is None,
    /// so no stale session id can be read as this attempt's outcome.
    #[cfg(unix)]
    #[test]
    fn supervise_outcome_is_none_without_a_result_file() {
        let root = fresh_root("s4");
        let bin = root.join("fake-chela");
        // Exits 0 and writes no result file at all.
        crate::test_support::write_executable(&bin, "#!/bin/sh\nexit 0\n");
        let mut a = args(bin.to_str().unwrap(), &root);
        a.prompt = "p".to_string();

        let outcome = run_supervise_if(true, a);
        assert_eq!(outcome.exit, 0);
        assert_eq!(outcome.result_path, None, "no file, no path");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// S5 (B12, #1422): a stale `result-1.json` at the migration link's EXACT name
    /// is removed before that link spawns, so a migration link that writes nothing
    /// yields no result path instead of reporting the earlier run's file.
    #[cfg(unix)]
    #[test]
    fn supervise_ignores_a_stale_result_at_the_migration_links_name() {
        let root = fresh_root("s5");
        let (argv, count) = (root.join("argv"), root.join("count"));
        let bin = root.join("fake-chela");
        // Link 0 writes result-0 and exits 5; link 1 writes NOTHING and exits 0.
        let script = r#"#!/bin/sh
for a in "$@"; do printf '%s\0' "$a"; done >> ARGV
printf '\036' >> ARGV
result=""; prev=""
for a in "$@"; do
  [ "$prev" = "--result" ] && result="$a"
  prev="$a"
done
n=$(cat COUNT 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" > COUNT
if [ "$n" -eq 1 ]; then
  printf '{"session_id":"s2"}' > "$result"
  exit 5
fi
exit 0
"#
        .replace("ARGV", &argv.display().to_string())
        .replace("COUNT", &count.display().to_string());
        crate::test_support::write_executable(&bin, script);
        // The stale file at link 1's exact name, as an earlier run would leave it.
        std::fs::write(root.join("result-1.json"), r#"{"session_id":"stale"}"#).unwrap();
        let mut a = args(bin.to_str().unwrap(), &root);
        a.prompt = "p".to_string();

        let outcome = run_supervise_if(true, a);
        assert_eq!(outcome.exit, 0);
        assert_eq!(
            outcome.result_path, None,
            "the stale result-1 must never be reported as this run's result"
        );
        assert!(
            !root.join("result-1.json").exists(),
            "the stale file is removed before the migration link spawns"
        );
        let calls = argv_calls(&argv);
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert_eq!(
            calls[1],
            vec![
                "--continue",
                "s2",
                "--result",
                root.join("result-1.json").to_str().unwrap()
            ],
            "migration link argv"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// S6 (#1422): a remove error other than NotFound is fail-closed — no worker is
    /// spawned and the outcome reports no result path, so nothing stale can be read.
    #[cfg(unix)]
    #[test]
    fn supervise_fails_closed_when_the_result_path_cannot_be_cleared() {
        let root = fresh_root("s6");
        let argv = root.join("argv");
        let (count, bin) = (root.join("count"), root.join("fake-chela"));
        let script = r#"#!/bin/sh
for a in "$@"; do printf '%s\0' "$a"; done >> ARGV
printf '\036' >> ARGV
exit 0
"#
        .replace("ARGV", &argv.display().to_string());
        crate::test_support::write_executable(&bin, script);
        // `remove_file` on a directory fails with a non-NotFound error.
        std::fs::create_dir(root.join("result-0.json")).unwrap();
        let mut a = args(bin.to_str().unwrap(), &root);
        a.prompt = "p".to_string();

        let outcome = run_supervise_if(true, a);
        assert_eq!(outcome.exit, 10, "a remove error is an internal refusal");
        assert_eq!(
            outcome.result_path, None,
            "no result path when the old file could not be cleared"
        );
        assert!(
            !argv.exists() && !count.exists(),
            "no worker may spawn after the remove failed"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
