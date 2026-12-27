//! chela#1074 M3/M4: the session-select, goal and HEAD guards, wired, against the real binary.
//!
//! Each case seeds `$CHELA_HOME/sessions.db`, runs `chela`, and asserts the exit code, the
//! stream `error` code and, for `--continue <id> --result`, the result file. Every refusal
//! happens before any provider request; the provider base URL is a port with no listener, so a
//! case that got past its guard fails with a provider error instead (the E0 positive control).
#![cfg(unix)]

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chela_context::SessionStore;

const CHILD_TIMEOUT: Duration = Duration::from_secs(90);

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("chela-guard-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["home", "chela-home", "tmp", "cwd", "out"] {
            std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
            // A loose umask would leave `out` writable by others, which `--result` refuses.
            std::fs::set_permissions(root.join(sub), std::fs::Permissions::from_mode(0o700))
                .expect("chmod sandbox dir");
        }
        // The binary sees the resolved cwd (macOS /var is a symlink to /private/var).
        Self(root.canonicalize().expect("canonical root"))
    }

    fn db(&self) -> PathBuf {
        self.0.join("chela-home/sessions.db")
    }

    fn cwd(&self) -> String {
        self.0.join("cwd").display().to_string()
    }

    fn result(&self) -> PathBuf {
        self.0.join("out/r.json")
    }

    /// A session row in the run's cwd; the store is dropped, so the row is not live.
    fn seed(&self, edit: impl FnOnce(&mut SessionStore)) -> String {
        let mut store = SessionStore::open_or_create(&self.db(), "m", &self.cwd()).expect("seed");
        edit(&mut store);
        store.session_id().to_string()
    }

    fn sql(&self, sql: &str, id: &str) {
        rusqlite::Connection::open(self.db())
            .expect("open db")
            .execute(sql, [id])
            .expect("edit row");
    }

    fn run(&self, args: &[&str]) -> Run {
        self.run_input(args, None)
    }

    /// `run` with `input` written to the child's stdin (then closed).
    fn run_input(&self, args: &[&str], input: Option<&str>) -> Run {
        // A port that was just free and now has no listener: a provider call fails at once.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("ephemeral port")
            .port();
        let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(args)
            .args(["--output-format", "stream-json"])
            .current_dir(self.0.join("cwd"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.0.join("home"))
            .env("CHELA_HOME", self.0.join("chela-home"))
            .env("TMPDIR", self.0.join("tmp"))
            .env("CHELA_MODEL", "deepseek-flash")
            .env("DEEPSEEK_API_KEY", "x")
            .env("DEEPSEEK_BASE_URL", format!("http://127.0.0.1:{port}"))
            .env("NO_PROXY", "127.0.0.1")
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn chela");
        if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
            // A refused run may exit before reading; a broken pipe is not a test failure.
            let _ = stdin.write_all(text.as_bytes());
        }
        // A hung child must fail the test, not stall the suite.
        let pid = child.id();
        let done = Arc::new(AtomicBool::new(false));
        let watchdog = {
            let done = done.clone();
            std::thread::spawn(move || {
                let deadline = Instant::now() + CHILD_TIMEOUT;
                while Instant::now() < deadline {
                    if done.load(Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
            })
        };
        let out: Output = child.wait_with_output().expect("wait chela");
        done.store(true, Ordering::SeqCst);
        let _ = watchdog.join();
        Run {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    /// `chela --continue <id> --result <r>`: the one-shot continuation.
    fn continue_id(&self, id: &str) -> Run {
        let r = self.result().display().to_string();
        self.run(&["--continue", id, "--result", &r])
    }

    /// The `set_by` of the goal row of the session continued from `parent`.
    fn child_goal_set_by(&self, parent: &str) -> String {
        rusqlite::Connection::open(self.db())
            .expect("open db")
            .query_row(
                "SELECT g.set_by FROM goals g JOIN sessions s ON s.id = g.session_id \
                 WHERE s.parent = ?1",
                [parent],
                |r| r.get(0),
            )
            .expect("the child session row carries the parent goal")
    }

    fn result_json(&self) -> serde_json::Value {
        let text = std::fs::read_to_string(self.result()).expect("the --result file is written");
        serde_json::from_str(&text).expect("result json")
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    /// The stream `error` codes, in order.
    fn error_codes(&self) -> Vec<String> {
        self.stdout
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|v| v["type"] == "error")
            .map(|v| v["code"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    /// Exit 2 with exactly one stream `error` whose code is `code`.
    fn assert_refused(&self, code: &str) {
        assert_eq!(
            (self.code, self.error_codes()),
            (Some(2), vec![code.to_string()]),
            "stdout:\n{}\nstderr:\n{}",
            self.stdout,
            self.stderr
        );
    }
}

/// The result file of a refused `--continue <id> --result` run.
fn assert_error_result(s: &Sandbox, reason: &str, needle: &str) {
    let v = s.result_json();
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["exit_reason"], reason, "{v}");
    assert_eq!(v["exit_code"], 2, "{v}");
    // The refused run did no work: naming its empty session would invite a `--continue` that
    // starts fresh without the goal the refusal protected.
    assert_eq!(v["session_id"], serde_json::Value::Null, "{v}");
    let summary = v["summary"].as_str().expect("summary");
    assert!(summary.contains(needle), "{summary}");
}

fn set_goal(store: &mut SessionStore) {
    store.set_goal("keep", "operator").expect("goal");
}

/// E0 (positive control): an unknown id is "no such session", which may run fresh. The run
/// gets past every guard and fails at the provider, so the refusals are not a constant.
#[test]
fn e0_unknown_continue_id_runs_fresh_and_reaches_the_provider() {
    let s = Sandbox::new("e0");
    let run = s.continue_id("no-such-session");
    assert_ne!(
        run.code,
        Some(2),
        "stdout:\n{}\nstderr:\n{}",
        run.stdout,
        run.stderr
    );
    assert!(
        !run.stdout.contains("session-select-failed"),
        "stdout:\n{}",
        run.stdout
    );
    assert!(
        run.stderr
            .contains("could not load session no-such-session"),
        "{}",
        run.stderr
    );
    assert_ne!(s.result_json()["exit_reason"], "session-select-failed");
}

/// E1 (`--continue <id>` HEAD check): a recorded handoff commit in a cwd that is not a git
/// repository is refused, and the result file says so.
#[test]
fn e1_continue_head_check_refuses_and_writes_the_result() {
    let s = Sandbox::new("e1");
    let id = s.seed(|st| {
        let id = st.session_id().to_string();
        st.mark_migrated(&id, "s", Some("abc123")).expect("migrate");
    });
    let run = s.continue_id(&id);
    run.assert_refused("head-check-failed");
    assert_error_result(&s, "head-check-failed", &format!("--continue {id}"));
}

/// E2 (`--continue <id>` chain depth): at the depth limit a fresh run would drop the goal.
#[test]
fn e2_chain_depth_with_a_goal_refuses_and_writes_the_result() {
    let s = Sandbox::new("e2");
    let id = s.seed(set_goal);
    s.sql("UPDATE sessions SET chain_depth=4 WHERE id=?1", &id);
    let run = s.continue_id(&id);
    run.assert_refused("session-select-failed");
    assert_error_result(&s, "session-select-failed", "has a goal");
}

/// E3 (`--continue <id>` goal read): an unreadable parent goal is refused, never dropped.
/// `load_for_continue` reports the bad column as `goal_error` (not a whole-load error).
#[test]
fn e3_unreadable_parent_goal_refuses_and_writes_the_result() {
    let s = Sandbox::new("e3");
    let id = s.seed(set_goal);
    s.sql(
        "UPDATE goals SET goal=CAST(X'FF' AS BLOB) WHERE session_id=?1",
        &id,
    );
    let run = s.continue_id(&id);
    run.assert_refused("goal-load-failed");
    assert_error_result(
        &s,
        "goal-load-failed",
        "the parent session goal could not be read",
    );
}

/// E4 (`--continue <id>` with no store): no store means no proof, so it refuses; the store
/// failure is also a `session_note`.
#[test]
fn e4_no_session_store_refuses_and_writes_the_result() {
    let s = Sandbox::new("e4");
    std::fs::create_dir_all(s.db()).expect("sessions.db as a directory");
    let run = s.continue_id("any");
    run.assert_refused("session-select-failed");
    assert!(
        run.stdout
            .contains(r#""type":"session_note","kind":"session_store_unavailable""#),
        "{}",
        run.stdout
    );
    assert_error_result(&s, "session-select-failed", "no session store");
}

/// E8 (`--continue <id>` goal adoption): a parent goal the validator refuses (a bidi override
/// written straight to the row) is not carried over, and the run is refused.
#[test]
fn e8_parent_goal_that_fails_validation_refuses_and_writes_the_result() {
    let s = Sandbox::new("e8");
    let id = s.seed(set_goal);
    s.sql(
        "UPDATE goals SET goal='keep\u{202E}evil' WHERE session_id=?1",
        &id,
    );
    let run = s.continue_id(&id);
    run.assert_refused("goal-load-failed");
    assert_error_result(&s, "goal-load-failed", "goal not carried over");
}

/// E9 (`--continue <id>` load error): a row that cannot be read is not "no such session", so
/// there is no proof that no goal would be dropped.
#[test]
fn e9_unreadable_parent_row_refuses_and_writes_the_result() {
    let s = Sandbox::new("e9");
    let id = s.seed(set_goal);
    s.sql("UPDATE sessions SET chain_depth='deep' WHERE id=?1", &id);
    let run = s.continue_id(&id);
    run.assert_refused("session-select-failed");
    assert_error_result(&s, "session-select-failed", "cannot prove");
}

/// E5 (`--resume` selection, the `build_runtime` site): the cwd's latest session is live
/// (its owner is this test) and holds a goal, so a fresh session would drop it.
#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "interactive --resume wiring: run on Linux CI (orchestrator Q2 = A)"
)]
fn e5_resume_of_a_live_goal_session_refuses() {
    let s = Sandbox::new("e5");
    let mut live = SessionStore::open_or_create(&s.db(), "m", &s.cwd()).expect("live");
    set_goal(&mut live);
    let run = s.run(&["--resume"]);
    run.assert_refused("session-select-failed");
    assert!(run.stdout.contains("has a goal"), "{}", run.stdout);
    drop(live);
}

/// E6 (`--resume` load error, PR-4a B9): the resumed session cannot be loaded and holds a
/// goal, so it is not replaced by a fresh one.
#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "interactive --resume wiring: run on Linux CI (orchestrator Q2 = A)"
)]
fn e6_resume_load_error_with_a_goal_refuses() {
    let s = Sandbox::new("e6");
    let id = s.seed(set_goal);
    s.sql(
        "INSERT INTO messages (session_id, message_id, message_json, plain_text, turn_number, created_at) VALUES (?1, 1, 'not json', '', 1, '2030-01-01T00:00:00Z')",
        &id,
    );
    let run = s.run(&["--resume"]);
    run.assert_refused("session-select-failed");
    assert!(run.stdout.contains("load error"), "{}", run.stdout);
}

/// E7 (`refuse_unloaded_goal`): a resumable session whose goal cannot be read is not served.
#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "interactive --resume wiring: run on Linux CI (orchestrator Q2 = A)"
)]
fn e7_resume_with_an_unreadable_goal_refuses() {
    let s = Sandbox::new("e7");
    let id = s.seed(set_goal);
    s.sql(
        "UPDATE goals SET goal=CAST(X'FF' AS BLOB) WHERE session_id=?1",
        &id,
    );
    let run = s.run(&["--resume"]);
    run.assert_refused("goal-load-failed");
}

/// E10 (chela#1074 G2, T3): a goal the MODEL set in the parent stays a model goal in the
/// child; carrying it over must not upgrade it to `continued` (protected from the model).
#[test]
fn e10_continue_keeps_a_model_goal_a_model_goal() {
    let s = Sandbox::new("e10");
    let id = s.seed(|st| st.set_goal("mine", "model").expect("goal"));
    let run = s.continue_id(&id);
    assert!(
        run.stderr.contains(&format!("continued from session {id}")),
        "stdout:\n{}\nstderr:\n{}",
        run.stdout,
        run.stderr
    );
    assert_eq!(s.child_goal_set_by(&id), "model");
}

/// E11 (chela#1074 G2, T4 pin): an operator goal is carried over as `continued`, never `model`.
#[test]
fn e11_continue_carries_an_operator_goal_as_continued() {
    let s = Sandbox::new("e11");
    let id = s.seed(set_goal);
    let run = s.continue_id(&id);
    assert!(
        run.stderr.contains(&format!("continued from session {id}")),
        "stdout:\n{}\nstderr:\n{}",
        run.stdout,
        run.stderr
    );
    assert_eq!(s.child_goal_set_by(&id), "continued");
}

/// E12 (chela#1074 G3, T5): a stored goal that `validate_goal` refuses (a bidi override
/// written straight to the row) is not loaded on resume: the run exits `goal-load-failed`
/// before the typed line reaches the provider (a provider attempt would add its own error).
#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "interactive --resume wiring: run on Linux CI (orchestrator Q2 = A)"
)]
fn e12_resume_with_an_invalid_stored_goal_refuses() {
    let s = Sandbox::new("e12");
    let id = s.seed(set_goal);
    s.sql(
        "UPDATE goals SET goal='keep\u{202E}evil' WHERE session_id=?1",
        &id,
    );
    let run = s.run_input(&["--resume"], Some("hello\n"));
    run.assert_refused("goal-load-failed");
    assert!(
        run.stdout.contains(
            "(stored goal is not valid: goal must not contain control or invisible characters); \
             repair the session database or start a new session"
        ),
        "{}",
        run.stdout
    );
}

/// E13 (chela#46): `--continue <id>` without `--result` resumes THAT session interactively.
/// An id that is not a free session of this cwd is refused (exit 2, `session-select-failed`),
/// never answered by a fresh or the latest session; the shell-controlled id is checked first.
#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "interactive --continue wiring: run on Linux CI (orchestrator Q2 = A)"
)]
fn e13_continue_unknown_id_interactive_refuses_and_starts_nothing() {
    let s = Sandbox::new("e13a");
    let latest = s.seed(|_| {});
    let run = s.run_input(&["--continue", "no-such-session"], Some("hello\n"));
    run.assert_refused("session-select-failed");
    assert!(
        run.stdout
            .contains("session no-such-session does not exist"),
        "{}",
        run.stdout
    );
    let n: i64 = rusqlite::Connection::open(s.db())
        .expect("open db")
        .query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))
        .expect("count");
    assert_eq!(
        (n, latest.is_empty()),
        (1, false),
        "no fresh row was started"
    );
}

#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "interactive --continue wiring: run on Linux CI (orchestrator Q2 = A)"
)]
fn e13_continue_id_of_another_cwd_or_a_live_owner_refuses() {
    let s = Sandbox::new("e13b");
    let other = SessionStore::open_or_create(&s.db(), "m", "/somewhere/else").expect("other");
    let other_id = other.session_id().to_string();
    drop(other);
    s.run_input(&["--continue", &other_id], Some("hello\n"))
        .assert_refused("session-select-failed");
    let live = SessionStore::open_or_create(&s.db(), "m", &s.cwd()).expect("live");
    let run = s.run_input(&["--continue", live.session_id()], Some("hello\n"));
    run.assert_refused("session-select-failed");
    assert!(
        run.stdout
            .contains("is in use by another live chela process"),
        "{}",
        run.stdout
    );
    drop(live);
}

#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "interactive --continue wiring: run on Linux CI (orchestrator Q2 = A)"
)]
fn e13_continue_named_id_resumes_that_session_not_the_latest() {
    let s = Sandbox::new("e13c");
    let older = s.seed(|_| {});
    s.sql(
        "UPDATE sessions SET updated_at='2000-01-01T00:00:00Z' WHERE id=?1",
        &older,
    );
    let newer = s.seed(|_| {});
    // Both rows start unclaimed: a claim is what sets the heartbeat.
    s.sql(
        "UPDATE sessions SET heartbeat_at=NULL, owner_token=NULL WHERE id=?1",
        &older,
    );
    s.sql(
        "UPDATE sessions SET heartbeat_at=NULL, owner_token=NULL WHERE id=?1",
        &newer,
    );
    let run = s.run_input(&["--continue", &older], Some("hello\n"));
    // Past the select guard: it fails at the provider (no listener), not at the store.
    assert!(
        !run.error_codes()
            .contains(&"session-select-failed".to_string()),
        "{}",
        run.stdout
    );
    let claimed = |id: &str| -> bool {
        rusqlite::Connection::open(s.db())
            .expect("open db")
            .query_row(
                "SELECT heartbeat_at IS NOT NULL FROM sessions WHERE id=?1",
                [id],
                |r| r.get(0),
            )
            .expect("row")
    };
    let owned = (claimed(&older), claimed(&newer));
    assert_eq!(owned, (true, false), "only the named session was claimed");
}

#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "interactive --continue wiring: run on Linux CI (orchestrator Q2 = A)"
)]
fn e13_continue_named_session_that_fails_to_load_refuses_without_a_fresh_row() {
    let s = Sandbox::new("e13e");
    let id = s.seed(|_| {});
    let count = || -> i64 {
        rusqlite::Connection::open(s.db())
            .expect("open db")
            .query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))
            .expect("count")
    };
    s.sql(
        "INSERT INTO messages (session_id, message_id, message_json, plain_text, created_at) VALUES (?1, 0, '{not json', 'x', '2000-01-01T00:00:00Z')",
        &id,
    );
    let before = count();
    let run = s.run_input(&["--continue", &id], Some("hello\n"));
    run.assert_refused("session-select-failed");
    assert!(
        run.stdout
            .contains(&format!("--continue {id}: session load failed")),
        "{}",
        run.stdout
    );
    assert_eq!(count(), before, "no fresh session row was created");
}

#[test]
fn e13_continue_id_with_a_path_is_a_usage_error() {
    let s = Sandbox::new("e13d");
    for bad in ["../x", "a/b", "a..b", "a\\b"] {
        let run = s.run_input(&["--continue", bad], Some("hello\n"));
        assert_eq!(
            (run.code, run.error_codes()),
            (Some(10), vec!["usage".to_string()]),
            "{bad}: stdout:\n{}\nstderr:\n{}",
            run.stdout,
            run.stderr
        );
        assert!(run.stderr.contains("invalid session id"), "{}", run.stderr);
    }
}

/// E14 (chela#1074 L-hint, T9): the chain-depth refusal names its own remedy; continuing the
/// session's goal is exactly what the depth limit forbids.
#[test]
fn e14_chain_depth_refusal_names_the_depth_limit() {
    let s = Sandbox::new("e14");
    let id = s.seed(set_goal);
    s.sql("UPDATE sessions SET chain_depth=4 WHERE id=?1", &id);
    let run = s.continue_id(&id);
    run.assert_refused("session-select-failed");
    let v = s.result_json();
    let summary = v["summary"].as_str().expect("summary");
    assert!(
        summary.contains("the chain depth limit was reached"),
        "{summary}"
    );
    assert!(
        !summary.contains("continue that session's goal"),
        "{summary}"
    );
}
