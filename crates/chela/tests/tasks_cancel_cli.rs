//! `chela tasks cancel` (chela#255): states, live-lease refusal, audit event, scope.
use chela_context::ledger::{self, Ledger, NewTask, SystemClock, TaskRow, TaskStatus};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

struct Sandbox {
    root: tempfile::TempDir,
    cwd: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        for name in ["home", "chela-home", "tmp", "cwd", "other"] {
            fs::create_dir_all(path.join(name)).unwrap();
        }
        let cwd = path.join("cwd");
        Self { root, cwd }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.root.path().canonicalize().unwrap().join(name)
    }
    fn db_path(&self) -> PathBuf {
        self.path("chela-home/sessions.db")
    }
    fn db(&self) -> rusqlite::Connection {
        let db = rusqlite::Connection::open(self.db_path()).unwrap();
        chela_context::store::ensure_schema(&db).unwrap();
        db
    }
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
        cmd.args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.path("home"))
            .env("CHELA_HOME", self.path("chela-home"))
            .env("XDG_CONFIG_HOME", self.path("home/xdg"))
            .env("TMPDIR", self.path("tmp"))
            .current_dir(&self.cwd);
        cmd
    }
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let out = self.command(args).output().unwrap();
        (
            out.status.code().unwrap(),
            String::from_utf8_lossy(&out.stdout).into(),
            String::from_utf8_lossy(&out.stderr).into(),
        )
    }
    fn submit_in(&self, cwd: &std::path::Path) -> i64 {
        Ledger::new(&mut self.db(), &SystemClock)
            .submit(
                &NewTask {
                    cwd: cwd.to_str().unwrap().into(),
                    queue: "q".into(),
                    batch_id: None,
                    dedupe_key: None,
                    spec_json: r#"{"prompt":"x"}"#.into(),
                    max_attempts: 3,
                },
                "test",
            )
            .unwrap()
            .id
    }
    fn submit(&self) -> i64 {
        self.submit_in(&self.cwd)
    }
    /// Leased and started (running) with a lease of `ttl_ms`.
    fn running(&self, ttl_ms: i64) -> (i64, ledger::Lease) {
        let id = self.submit();
        let mut db = self.db();
        let mut ledger = Ledger::new(&mut db, &SystemClock);
        let leased = ledger
            .lease_next(self.cwd.to_str().unwrap(), "q", "owner", ttl_ms)
            .unwrap()
            .unwrap();
        ledger.start(&leased.lease).unwrap();
        (id, leased.lease)
    }
    fn row(&self, id: i64) -> TaskRow {
        ledger::get(&self.db(), id).unwrap().unwrap()
    }
    fn events(&self, id: i64) -> usize {
        ledger::events(&self.db(), id).unwrap().len()
    }
}

#[test]
fn tasks_usage_error_points_to_help_without_dumping_it() {
    let sb = Sandbox::new();
    let (code, out, err) = sb.run(&["tasks", "bogus"]);
    assert_eq!(code, 10, "{err}");
    assert!(out.is_empty(), "{out}");
    let lines: Vec<_> = err.lines().collect();
    assert!(lines[0].contains("unknown tasks command"), "{err}");
    assert_eq!(lines.len(), 2, "expected only the error and help hint");
    assert_eq!(lines[1], "  run `chela --help` for usage");
}

#[test]
fn cancel_queued_task_records_event() {
    let sb = Sandbox::new();
    let id = sb.submit();
    let before = sb.events(id);
    let (code, out, err) = sb.run(&[
        "tasks",
        "cancel",
        &id.to_string(),
        "--reason",
        "why",
        "--actor",
        "op",
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains(&format!("cancelled task {id} (was queued)")),
        "{out}"
    );
    let row = sb.row(id);
    assert_eq!(row.status, TaskStatus::Cancelled);
    assert!(row.terminal_ms.is_some());
    assert_eq!(row.reason.as_deref(), Some("why"));
    let events = ledger::events(&sb.db(), id).unwrap();
    assert_eq!(events.len(), before + 1);
    let last = events.last().unwrap();
    assert_eq!(last.to_status, TaskStatus::Cancelled);
    assert_eq!(last.actor, "human:op");
    assert_eq!(last.detail.as_deref(), Some("why"));
}

#[test]
fn cancel_blocked_gate_task_then_approve_refused() {
    let sb = Sandbox::new();
    let (id, lease) = sb.running(60_000);
    Ledger::new(&mut sb.db(), &SystemClock)
        .block(&lease, "awaiting_approval:gate:dispatch:d1")
        .unwrap();
    let (code, _, err) = sb.run(&["tasks", "cancel", &id.to_string()]);
    assert_eq!(code, 0, "{err}");
    let row = sb.row(id);
    assert_eq!(row.status, TaskStatus::Cancelled);
    assert!(row.lease_token.is_none() && row.lease_expires_ms.is_none());
    let events = sb.events(id);
    let (code, _, err) = sb.run(&["tasks", "approve", &id.to_string()]);
    assert_eq!(code, 1);
    assert!(err.contains("not blocked on a gate approval"), "{err}");
    assert_eq!(sb.events(id), events);
}

#[test]
fn cancel_live_lease_needs_force() {
    let sb = Sandbox::new();
    let (id, lease) = sb.running(60_000);
    let (before_row, before_events) = (sb.row(id), sb.events(id));
    let (code, _, err) = sb.run(&["tasks", "cancel", &id.to_string()]);
    assert_eq!(code, 1);
    assert!(err.contains("--force"), "{err}");
    assert_eq!((sb.row(id), sb.events(id)), (before_row, before_events));
    let (code, out, err) = sb.run(&["tasks", "cancel", &id.to_string(), "--force"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("forced"), "{out}");
    assert_eq!(sb.row(id).status, TaskStatus::Cancelled);
    let events = ledger::events(&sb.db(), id).unwrap();
    assert!(events
        .last()
        .unwrap()
        .detail
        .as_deref()
        .unwrap()
        .starts_with("forced"));
    // The old holder loses ownership on its next step.
    let late = Ledger::new(&mut sb.db(), &SystemClock).heartbeat(&lease, 1_000);
    assert!(late.is_err());
}

#[test]
fn cancel_expired_lease_without_force() {
    let sb = Sandbox::new();
    let (id, _) = sb.running(60_000);
    sb.db()
        .execute(
            "UPDATE ledger_tasks SET lease_expires_ms=1 WHERE id=?1",
            [id],
        )
        .unwrap();
    let (code, _, err) = sb.run(&["tasks", "cancel", &id.to_string()]);
    assert_eq!(code, 0, "{err}");
    let events = ledger::events(&sb.db(), id).unwrap();
    assert!(!events
        .last()
        .unwrap()
        .detail
        .as_deref()
        .unwrap()
        .contains("forced"));
    assert_eq!(sb.row(id).status, TaskStatus::Cancelled);
}

#[test]
fn cancel_running_without_expiry_requires_force() {
    let sb = Sandbox::new();
    let (id, _) = sb.running(60_000);
    sb.db()
        .execute(
            "UPDATE ledger_tasks SET lease_expires_ms=NULL WHERE id=?1",
            [id],
        )
        .unwrap();
    let (code, _, err) = sb.run(&["tasks", "cancel", &id.to_string()]);
    assert_eq!(code, 1, "{err}");
    assert_eq!(sb.row(id).status, TaskStatus::Running);
    let (code, _, err) = sb.run(&["tasks", "cancel", &id.to_string(), "--force"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(sb.row(id).status, TaskStatus::Cancelled);
}

#[test]
fn cancel_terminal_states() {
    let sb = Sandbox::new();
    let done = sb.submit();
    sb.db()
        .execute("UPDATE ledger_tasks SET status='done' WHERE id=?1", [done])
        .unwrap();
    let failed = sb.submit();
    sb.db()
        .execute(
            "UPDATE ledger_tasks SET status='failed' WHERE id=?1",
            [failed],
        )
        .unwrap();
    for id in [done, failed] {
        let (row, events) = (sb.row(id), sb.events(id));
        let (code, _, err) = sb.run(&["tasks", "cancel", &id.to_string()]);
        assert_eq!(code, 1);
        assert!(err.contains("nothing to cancel"), "{err}");
        assert_eq!((sb.row(id), sb.events(id)), (row, events));
    }
    let id = sb.submit();
    assert_eq!(sb.run(&["tasks", "cancel", &id.to_string()]).0, 0);
    let events = sb.events(id);
    let (code, out, _) = sb.run(&["tasks", "cancel", &id.to_string()]);
    assert_eq!(code, 0);
    assert!(out.contains("already cancelled"), "{out}");
    assert_eq!(sb.events(id), events);
}

#[test]
fn cancel_scope_and_unknown_id() {
    let sb = Sandbox::new();
    let id = sb.submit_in(&sb.path("other"));
    let (code, _, err) = sb.run(&["tasks", "cancel", &id.to_string()]);
    assert_eq!(code, 1);
    assert!(err.contains("--all-cwd"), "{err}");
    assert_eq!(sb.row(id).status, TaskStatus::Queued);
    assert_eq!(
        sb.run(&["tasks", "cancel", &id.to_string(), "--all-cwd"]).0,
        0
    );
    assert_eq!(sb.row(id).status, TaskStatus::Cancelled);
    assert_eq!(sb.run(&["tasks", "cancel", "9999"]).0, 1);
    let empty = Sandbox::new();
    assert_eq!(empty.run(&["tasks", "cancel", "1"]).0, 1);
    assert!(!empty.db_path().exists());
}

#[test]
fn cancel_redacts_reason() {
    let sb = Sandbox::new();
    let id = sb.submit();
    let secret = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    let (code, out, err) = sb.run(&["tasks", "cancel", &id.to_string(), "--reason", &secret]);
    assert_eq!(code, 0, "{err}");
    let events = ledger::events(&sb.db(), id).unwrap();
    let detail = events.last().unwrap().detail.clone().unwrap();
    assert!(
        !detail.contains(&secret) && !out.contains(&secret),
        "{detail}"
    );
}

/// chela#262: `cancel` reads the row, then the cancel runs. When another canceller commits in
/// between, the loser is told so and exits 0, like a cancel of an already-cancelled task.
#[test]
fn cancel_loser_of_a_double_cancel_exits_zero() {
    use std::process::Stdio;
    let sb = Sandbox::new();
    let id = sb.submit();
    let mut db = sb.db();
    // Hold the write lock: the CLI reads the queued row, then waits in its cancel.
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    let child = sb
        .command(&["tasks", "cancel", &id.to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1_500));
    tx.execute(
        "UPDATE ledger_tasks SET status='cancelled', terminal_ms=1, updated_ms=1 WHERE id=?1",
        [id],
    )
    .unwrap();
    tx.commit().unwrap();
    let out = child.wait_with_output().unwrap();
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(out.status.code(), Some(0), "{stdout} / {stderr}");
    assert!(
        stdout.contains(&format!("task {id} is already cancelled")),
        "{stdout}"
    );
    assert_eq!(sb.row(id).status, TaskStatus::Cancelled);
}

#[test]
fn retry_accepts_only_failed_and_cancelled_in_scope() {
    for (status, allowed) in [
        ("queued", false),
        ("leased", false),
        ("running", false),
        ("blocked", false),
        ("done", false),
        ("failed", true),
        ("cancelled", true),
    ] {
        let sb = Sandbox::new();
        let id = sb.submit();
        sb.db()
            .execute(
                "UPDATE ledger_tasks SET status=?2, attempt=max_attempts, reason='old',
             terminal_ms=10, result_json='{}' WHERE id=?1",
                rusqlite::params![id, status],
            )
            .unwrap();
        let before = (sb.row(id), sb.events(id));
        if status == "failed" {
            // The CLI must work when it is the first writer after upgrade.
            sb.db()
                .execute_batch(
                    "DROP TRIGGER ledger_tasks_terminal_final;
                 CREATE TRIGGER ledger_tasks_terminal_final BEFORE UPDATE ON ledger_tasks
                 WHEN OLD.status IN ('done','failed','cancelled')
                 BEGIN SELECT RAISE(ABORT, 'ledger: terminal task is final (update)'); END",
                )
                .unwrap();
        }
        let (code, out, err) =
            sb.run(&["tasks", "retry", &id.to_string(), "--reason", "try again"]);
        if allowed {
            assert_eq!(code, 0, "{err}");
            assert_eq!(out.trim(), format!("retried task {id} (was {status})"));
            let row = sb.row(id);
            assert_eq!((row.status, row.attempt), (TaskStatus::Queued, 0));
            assert_eq!(
                (row.reason, row.result_json, row.terminal_ms),
                (None, None, None)
            );
            assert!(row.lease_owner.is_none());
            assert_eq!(
                (row.spec_json, row.max_attempts),
                (before.0.spec_json, before.0.max_attempts)
            );
            let events = ledger::events(&sb.db(), id).unwrap();
            assert_eq!(events.len(), before.1 + 1);
            let event = events.last().unwrap();
            assert_eq!(event.actor, "human:operator");
            assert_eq!(event.detail.as_deref(), Some("try again"));
        } else {
            assert_eq!(code, 1, "{err}");
            assert!(
                err.contains(&format!("is {status}; only failed or cancelled")),
                "{err}"
            );
            assert_eq!((sb.row(id), sb.events(id)), before);
        }
    }
    let sb = Sandbox::new();
    let foreign = sb.submit_in(&sb.path("other"));
    Ledger::new(&mut sb.db(), &SystemClock)
        .cancel(foreign, "test", "fixture")
        .unwrap();
    let (code, _, err) = sb.run(&["tasks", "retry", &foreign.to_string()]);
    assert_eq!(code, 1);
    assert!(err.contains("no such task"), "{err}");
    assert_eq!(sb.row(foreign).status, TaskStatus::Cancelled);
    assert_eq!(
        sb.run(&["tasks", "retry", &foreign.to_string(), "--all-cwd"])
            .0,
        0
    );
}

#[test]
fn concurrent_retries_have_one_winner() {
    let sb = Sandbox::new();
    let id = sb.submit();
    Ledger::new(&mut sb.db(), &SystemClock)
        .cancel(id, "test", "fixture")
        .unwrap();
    let before = sb.events(id);
    let id_arg = id.to_string();
    let args = ["tasks", "retry", &id_arg];
    let mut db = sb.db();
    let lock = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| sb.run(&args));
        let b = scope.spawn(|| sb.run(&args));
        std::thread::sleep(std::time::Duration::from_millis(200));
        lock.commit().unwrap();
        (a.join().unwrap(), b.join().unwrap())
    });
    let (winner, loser) = if a.0 == 0 { (a, b) } else { (b, a) };
    assert_eq!((winner.0, loser.0), (0, 1), "{winner:?}, {loser:?}");
    assert!(loser.2.contains("is queued"), "{loser:?}");
    assert_eq!(sb.events(id), before + 1);
}

#[test]
fn cancel_force_without_expiry_is_labelled() {
    let sb = Sandbox::new();
    let (id, _) = sb.running(60_000);
    sb.db()
        .execute(
            "UPDATE ledger_tasks SET lease_expires_ms=NULL WHERE id=?1",
            [id],
        )
        .unwrap();
    let (code, _, err) = sb.run(&[
        "tasks",
        "cancel",
        &id.to_string(),
        "--force",
        "--reason",
        "gone",
    ]);
    assert_eq!(code, 0, "{err}");
    let events = ledger::events(&sb.db(), id).unwrap();
    assert_eq!(
        events.last().unwrap().detail.as_deref(),
        Some("forced (no lease expiry): gone")
    );
}
