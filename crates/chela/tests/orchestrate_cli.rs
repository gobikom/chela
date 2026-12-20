//! Process contracts; all worker processes are inert scripts in a fresh sandbox.
#![cfg(unix)]

use chela_context::ledger::{
    self, EventKind, Ledger, ListFilter, NewTask, SystemClock, TaskStatus,
};
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

struct Sandbox {
    root: tempfile::TempDir,
    cwd: PathBuf,
    bin: PathBuf,
    batch: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        for name in ["home/.chela", "chela-home", "tmp", "cwd"] {
            fs::create_dir_all(path.join(name)).unwrap();
        }
        let bin = path.join("stub");
        fs::write(&bin, r#"#!/bin/sh
/bin/cat >/dev/null
printf 'spawn\n' >> "${0%/*}/spawned"
printf '%s\n' '{"type":"result","subtype":"success","is_error":false,"result":"inert","total_cost_usd":0.02,"usage":{"input_tokens":5,"output_tokens":3,"cache_creation_input_tokens":0,"cache_read_input_tokens":0},"session_id":"stub"}'
"#).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            root,
            cwd: path.join("cwd"),
            bin,
            batch: path.join("batch.json"),
        }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.cwd.parent().unwrap().join(name)
    }
    fn db_path(&self) -> PathBuf {
        self.path("chela-home/sessions.db")
    }
    fn db(&self) -> rusqlite::Connection {
        let db = rusqlite::Connection::open(self.db_path()).unwrap();
        chela_context::store::ensure_schema(&db).unwrap();
        db
    }
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let binary = std::env::var_os("P7A_BASE_BINARY")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_chela").into());
        let stdout = self.path("stdout");
        let stderr = self.path("stderr");
        let mut child = Command::new(binary)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.path("home"))
            .env("CHELA_HOME", self.path("chela-home"))
            .env("TMPDIR", self.path("tmp"))
            .current_dir(&self.cwd)
            .stdout(File::create(&stdout).unwrap())
            .stderr(File::create(&stderr).unwrap())
            .spawn()
            .unwrap();
        let Some(status) = wait_with_timeout(&mut child, Duration::from_secs(60)) else {
            let _ = child.kill();
            child.wait().unwrap();
            panic!(
                "{args:?} timed out: {}",
                fs::read_to_string(stderr).unwrap()
            );
        };
        (
            status.code().unwrap(),
            fs::read_to_string(stdout).unwrap(),
            fs::read_to_string(stderr).unwrap(),
        )
    }
    fn drive(&self, extra: &[&str]) -> (i32, String, String) {
        let mut args = vec!["orchestrate", "--batch", self.batch.to_str().unwrap()];
        if !extra.contains(&"--worker") {
            args.extend([
                "--worker",
                "exec-claude",
                "--claude-bin",
                self.bin.to_str().unwrap(),
            ]);
        }
        args.extend(extra);
        self.run(&args)
    }
    fn file(&self, tasks: &str) {
        fs::write(
            &self.batch,
            format!(r#"{{"batch_id":"rel","max_attempts":5,"tasks":[{tasks}]}}"#),
        )
        .unwrap();
    }
    fn rows(&self) -> Vec<ledger::TaskRow> {
        ledger::list(&self.db(), &ListFilter::default()).unwrap()
    }
    fn named(&self) {
        let bin = self.bin.display();
        fs::write(self.path("home/.chela/workers.toml"), format!("[[worker]]\nname = 'a'\nkind = 'exec-claude'\nbin = {bin:?}\n[[worker]]\nname = 'b'\nkind = 'exec-claude'\nbin = {bin:?}\n")).unwrap();
    }
    fn seed(&self, cwd: &Path, queue: &str, batch: &str) -> i64 {
        Ledger::new(&mut self.db(), &SystemClock)
            .submit(
                &NewTask {
                    cwd: cwd.to_str().unwrap().into(),
                    queue: queue.into(),
                    batch_id: Some(batch.into()),
                    dedupe_key: Some("distractor".into()),
                    spec_json: r#"{"prompt":"not this one"}"#.into(),
                    max_attempts: 3,
                },
                "test",
            )
            .unwrap()
            .id
    }
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().unwrap() {
            Some(status) => return Some(status),
            None if Instant::now() >= deadline => return None,
            None => std::thread::sleep(Duration::from_millis(15)),
        }
    }
}

const A: &str = r#"{"key":"a","spec":{"prompt":"one"}}"#;
const B: &str = r#"{"key":"b","spec":{"prompt":"two"}}"#;
const C: &str = r#"{"key":"c","spec":{"prompt":"three"}}"#;
const SCOPE: &str = "chela gates dispatch and result acceptance only; tool calls inside the Claude harness are not gated by chela";

fn line(stderr: &str, wanted: &str) {
    assert!(
        stderr.lines().any(|line| line == wanted),
        "missing {wanted:?}: {stderr}"
    );
}

#[test]
fn orchestrate_batch_rejects_invalid_files() {
    let sb = Sandbox::new();
    let cases = [
        (
            r#"{"key":"bad!","spec":{"prompt":"ok"}}"#,
            "task bad!: key must match [A-Za-z0-9._-]{1,64}",
        ),
        (
            r#"{"key":"a","spec":{"prompt":"ok"}},{"key":"a","spec":{"prompt":"ok"}}"#,
            "task a: duplicate key",
        ),
        (
            r#"{"key":"a","spec":{"prompt":"ok"},"max_attempts":0}"#,
            "task a: max_attempts must be 1..=100",
        ),
        (
            r#"{"key":"a","spec":{"prompt":"ok"},"max_attempts":101}"#,
            "task a: max_attempts must be 1..=100",
        ),
        ("", "batch must contain 1..=500 tasks"),
    ];
    for (tasks, expected) in cases {
        sb.file(tasks);
        let (code, out, err) = sb.drive(&[]);
        line(
            &err,
            &format!("chela orchestrate: {}: {expected}", sb.batch.display()),
        );
        assert_eq!(code, 2);
        assert!(out.is_empty() && !sb.db_path().exists());
    }
    for (tasks, expected) in [
        (
            format!("{A},{{\"key\":\"z\",\"spec\":{{\"prompt\":\"ok\",\"bad\":true}}}}"),
            "task z: unknown field `bad`",
        ),
        (
            r#"{"key":"a","spec":{"prompt":"ok","prompt":"duplicate"}}"#.into(),
            "task a: duplicate field `prompt`",
        ),
        (
            r#"{"key":"a","spec":{"prompt":" "}}"#.into(),
            "prompt must not be empty",
        ),
        (
            r#"{"key":"a","spec":{"prompt":"ok","model":"-bad"}}"#.into(),
            "model must not start with '-'",
        ),
        (
            r#"{"key":"a","spec":{"prompt":"ok","caps":{"bogus":1}}}"#.into(),
            "bogus",
        ),
        (
            format!(
                r#"{{"key":"large","spec":{{"prompt":"{}"}}}}"#,
                "a".repeat(65_536 - 12)
            ),
            "task large: spec exceeds 64 KiB",
        ),
        (
            (0..501)
                .map(|n| format!(r#"{{"key":"k{n}","spec":{{"prompt":"ok"}}}}"#))
                .collect::<Vec<_>>()
                .join(","),
            "batch must contain 1..=500 tasks",
        ),
    ] {
        sb.file(&tasks);
        let (code, out, err) = sb.drive(&[]);
        assert!(err.contains(expected), "missing {expected:?}: {err}");
        assert_eq!(code, 2);
        assert!(out.is_empty() && !sb.db_path().exists());
    }
    for (json, expected) in [
        (
            r#"{"batch_id":"rel","tasks":[],"unknown":1}"#.into(),
            "unknown field `unknown`",
        ),
        (
            format!(r#"{{"batch_id":"bad!","tasks":[{A}]}}"#),
            "batch_id must match [A-Za-z0-9._-]{1,64}",
        ),
        (
            format!(r#"{{"batch_id":"rel","max_attempts":0,"tasks":[{A}]}}"#),
            "max_attempts must be 1..=100",
        ),
        (
            format!(r#"{{"batch_id":"rel","max_attempts":101,"tasks":[{A}]}}"#),
            "max_attempts must be 1..=100",
        ),
        (
            r#"{"batch_id":"rel","tasks":[{"key":"a","key":"b","spec":{"prompt":"p"}}]}"#.into(),
            "duplicate field `key`",
        ),
    ] {
        fs::write(&sb.batch, json).unwrap();
        let (code, out, err) = sb.drive(&[]);
        assert!(err.contains(expected), "missing {expected:?}: {err}");
        assert_eq!(code, 2);
        assert!(out.is_empty() && !sb.db_path().exists());
    }
    for (field, expected) in [
        (
            r#""run_in_background":true"#,
            "task a: run_in_background is not supported by the supervisor",
        ),
        (
            r#""timeout_secs":0"#,
            "invalid agent input: timeout_secs must be at least 1",
        ),
    ] {
        sb.file(&format!(r#"{{"key":"a","spec":{{"agent":{{"subagent_type":"test","description":"test","prompt":"test",{field}}}}}}}"#));
        let (code, out, err) = sb.run(&["orchestrate", "--batch", sb.batch.to_str().unwrap()]);
        assert!(err.contains(expected), "missing {expected:?}: {err}");
        assert_eq!(code, 2);
        assert!(out.is_empty() && !sb.db_path().exists());
    }
    fs::write(&sb.batch, vec![b' '; 1024 * 1024 + 1]).unwrap();
    let (code, out, err) = sb.drive(&[]);
    line(
        &err,
        &format!(
            "chela orchestrate: {}: file exceeds 1 MiB",
            sb.batch.display()
        ),
    );
    assert_eq!(code, 2);
    assert!(out.is_empty() && !sb.db_path().exists());
}

macro_rules! positional_refusal {
    ($name:ident, $json:literal, $native:literal, $diagnostic:literal) => {
        #[test]
        fn $name() {
            let sb = Sandbox::new();
            fs::write(&sb.batch, $json).unwrap();
            let result = if $native {
                sb.run(&["orchestrate", "--batch", sb.batch.to_str().unwrap()])
            } else {
                sb.drive(&[])
            };
            let (code, out, err) = result;
            assert!(
                code == 2
                    && out.is_empty()
                    && !sb.db_path().exists()
                    && !sb.path("spawned").exists()
                    && err.contains($diagnostic),
                "code={code}, store={}, spawn={}, stdout={out:?}, stderr={err:?}",
                sb.db_path().exists(),
                sb.path("spawned").exists(),
            );
        }
    };
}

positional_refusal!(
    orchestrate_rejects_positional_batch,
    r#"["rel",3,[{"key":"a","spec":{"prompt":"ok"}}]]"#,
    false,
    "batch must be a JSON object"
);
positional_refusal!(
    orchestrate_rejects_positional_task,
    r#"{"batch_id":"rel","tasks":[["a",{"prompt":"ok"},3]]}"#,
    false,
    "task must be a JSON object"
);
positional_refusal!(
    orchestrate_rejects_positional_spec,
    r#"{"batch_id":"rel","tasks":[{"key":"a","spec":[null,"ok",null]}]}"#,
    false,
    "task a: spec must be a JSON object"
);
positional_refusal!(
    orchestrate_rejects_positional_native_agent,
    r#"{"batch_id":"rel","tasks":[{"key":"a","spec":{"agent":["test","test","test",false,null,null,null]}}]}"#,
    true,
    "task a: agent must be a JSON object"
);

#[test]
fn orchestrate_report_round_trips_leading_hyphens() {
    let sb = Sandbox::new();
    fs::write(
        &sb.batch,
        format!(r#"{{"batch_id":"--release","tasks":[{A}]}}"#),
    )
    .unwrap();
    let (code, report, err) = sb.drive(&[]);
    assert_eq!(code, 0, "{err}");
    assert!(report.contains("== report --release =="));
    let (code, fresh, err) = sb.run(&["orchestrate", "--report", "--release"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fresh, report);
    assert_eq!(fs::read_to_string(sb.path("spawned")).unwrap(), "spawn\n");
}

#[test]
fn orchestrate_report_denial_recovery() {
    let sb = Sandbox::new();
    let id = sb.seed(&sb.cwd, "orchestrate:rel", "rel");
    let mut db = sb.db();
    let mut ledger = Ledger::new(&mut db, &SystemClock);
    let leased = ledger
        .lease_next(sb.cwd.to_str().unwrap(), "orchestrate:rel", "test", 30_000)
        .unwrap()
        .unwrap();
    ledger.start(&leased.lease).unwrap();
    ledger
        .block(&leased.lease, "awaiting_approval:gate:dispatch:d-verdict")
        .unwrap();
    ledger
        .append_event(
            id,
            EventKind::GateDecision,
            r#"{"point":"dispatch","dispatch_id":"d-verdict","decision":"need_human","by":"gate"}"#,
            Some("d-verdict"),
            "ask",
            "test",
        )
        .unwrap();
    let (code, report, err) = sb.run(&["orchestrate", "--report", "rel"]);
    assert_eq!(code, 0, "{err}");
    line(&report, &format!("  approve: chela tasks approve {id}"));
    for (key, draft) in [
        (
            "other-point",
            r#"{"point":"accept","decision":"allow","human":true,"approves_dispatch_id":"d-verdict"}"#,
        ),
        (
            "other-dispatch",
            r#"{"point":"dispatch","decision":"allow","human":true,"approves_dispatch_id":"d-other"}"#,
        ),
        (
            "deny",
            r#"{"point":"dispatch","decision":"deny","by":"human:op","human":true,"approves_dispatch_id":"d-verdict"}"#,
        ),
    ] {
        ledger
            .append_event(
                id,
                EventKind::GateDecision,
                draft,
                Some("d-verdict"),
                key,
                "op",
            )
            .unwrap();
    }
    let (code, report, err) = sb.run(&["orchestrate", "--report", "rel"]);
    assert_eq!(code, 0, "{err}");
    assert!(!report.contains("chela tasks approve"), "{report}");
    assert!(report.contains("gate dispatch deny (by human:op)"));
    line(
        &report,
        &format!("  deny (recovery): chela tasks deny {id} --reason \"<why>\""),
    );
    assert_eq!(sb.rows()[0].status, TaskStatus::Blocked);
    let before = ledger
        .events_for(id, EventKind::GateDecision)
        .unwrap()
        .len();
    let (code, _, err) = sb.run(&["tasks", "deny", &id.to_string(), "--reason", "recover"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(sb.rows()[0].status, TaskStatus::Queued);
    assert_eq!(
        ledger
            .events_for(id, EventKind::GateDecision)
            .unwrap()
            .len(),
        before
    );
    assert!(!sb.path("spawned").exists());
}

#[test]
fn orchestrate_batch_valid_control() {
    let sb = Sandbox::new();
    sb.file(A);
    let (code, out, err) = sb.drive(&[]);
    assert!(out.contains("== report rel =="), "{err}");
    assert_eq!(code, 0);
    assert_eq!(sb.rows()[0].status, TaskStatus::Done);
}

#[test]
fn orchestrate_intake_scopes_rows() {
    let sb = Sandbox::new();
    let distractors = [
        sb.seed(sb.root.path(), "orchestrate:rel", "rel"),
        sb.seed(&sb.cwd, "default", "rel"),
        sb.seed(&sb.cwd, "unrelated", "rel"),
    ];
    let spec = r#"{ "prompt" : "one" }"#;
    sb.file(&format!(
        r#"{{"key":"custom","spec":{spec},"max_attempts":2}},{B}"#
    ));
    let (code, out, err) = sb.drive(&[]);
    assert!(out.contains("custom #"), "{err}");
    assert_eq!(code, 0);
    assert!(!out.contains("distractor"));
    let rows = sb.rows();
    for id in distractors {
        assert_eq!(
            rows.iter().find(|r| r.id == id).unwrap().status,
            TaskStatus::Queued
        );
        assert_eq!(ledger::events(&sb.db(), id).unwrap().len(), 1);
    }
    for (key, max) in [("custom", 2), ("b", 5)] {
        let row = rows
            .iter()
            .find(|r| r.dedupe_key.as_deref() == Some(key))
            .unwrap();
        assert_eq!(row.queue, "orchestrate:rel");
        assert_eq!(row.batch_id.as_deref(), Some("rel"));
        assert_eq!(row.cwd, sb.cwd.to_str().unwrap());
        assert_eq!(row.max_attempts, max);
        if key == "custom" {
            assert_eq!(row.spec_json, spec);
        }
    }
}

#[test]
fn orchestrate_settles_all_done_exit_0() {
    let sb = Sandbox::new();
    sb.file(&format!("{A},{B},{C}"));
    let (code, out, err) = sb.drive(&[]);
    line(&err, "[chela] orchestrate rel: 3/3 done · 0 failed · 0 cancelled · 0 waiting · 0 stuck · 0 active · 0 queued");
    assert_eq!(code, 0);
    let rows = sb.rows();
    assert_eq!(rows.len(), 3);
    for r in rows {
        assert_eq!(out.matches(&format!(" #{} done ", r.id)).count(), 1);
        assert_eq!(
            ledger::events(&sb.db(), r.id)
                .unwrap()
                .iter()
                .filter(|e| e.kind.is_none() && e.to_status == TaskStatus::Done)
                .count(),
            1
        );
    }
}

#[test]
fn orchestrate_rerun_idempotent_membership_binding() {
    let sb = Sandbox::new();
    sb.named();
    sb.file(&format!("{A},{B}"));
    let (code, report, err) = sb.drive(&["--worker", "a"]);
    assert!(report.contains("(exec-claude:a)"), "{err}");
    assert_eq!(code, 0);
    let read = || {
        let rows = sb.rows();
        let events: Vec<_> = rows
            .iter()
            .map(|r| ledger::events(&sb.db(), r.id).unwrap())
            .collect();
        (
            rows,
            events,
            fs::read_to_string(sb.path("spawned")).unwrap(),
        )
    };
    let before = read();
    let (code, rerun, _) = sb.drive(&["--worker", "a"]);
    assert_eq!((code, rerun), (0, report));
    assert_eq!(read(), before);
    for (tasks, worker, msg) in [
        (format!("{C},{A},{B}"), "a", "batch rel membership changed (added: c; removed: ); use a new batch_id"),
        (A.into(), "a", "batch rel membership changed (added: ; removed: b); use a new batch_id"),
        (format!(r#"{{"key":"a","spec":{{ "prompt":"one" }}}},{B}"#), "a", "task a: spec, max_attempts or batch differs from the recorded batch (byte comparison); use a new batch_id"),
        (format!("{A},{B}"), "b", "batch rel was dispatched with worker exec-claude:a; rerun with that worker"),
    ] {
        sb.file(&tasks);
        let (code, out, err) = sb.drive(&["--worker", worker]);
        line(&err, &format!("chela orchestrate: {msg}"));
        assert_eq!(code, 2);
        assert!(out.is_empty());
        assert_eq!(read(), before);
    }
    sb.seed(&sb.cwd, "orchestrate:rel", "other");
    let (code, _, err) = sb.drive(&["--worker", "a"]);
    line(
        &err,
        "chela orchestrate: queue orchestrate:rel holds rows that are not in this batch file",
    );
    assert_eq!(code, 2);
    let (code, out, err) = sb.run(&["orchestrate", "--report", "rel"]);
    assert_eq!((code, out.as_str()), (2, ""), "{err}");
    line(
        &err,
        "chela orchestrate: queue orchestrate:rel holds rows from outside batch rel",
    );
}

#[test]
fn supervisor_run_rejects_reserved_queue_prefix() {
    let sb = Sandbox::new();
    let (code, stdout, err) = sb.run(&["supervisor", "run", "--queue", "orchestrate:x", "--once"]);
    line(
        &err,
        "chela supervisor: queue prefix orchestrate: is reserved for chela orchestrate",
    );
    assert_eq!(code, 2);
    assert!(stdout.is_empty() && !sb.db_path().exists());
}

#[test]
fn orchestrate_startup_refusal_no_rows() {
    let sb = Sandbox::new();
    sb.file(A);
    fs::write(
        sb.path("chela-home/config.json"),
        r#"{"task_budget_usd":0.5}"#,
    )
    .unwrap();
    let (code, out, err) = sb.drive(&[]);
    line(
        &err,
        "chela supervisor: exec-claude refused: unenforceable:foreign:run-budget (task_budget_usd)",
    );
    assert_eq!(code, 1);
    assert!(out.is_empty() && !sb.db_path().exists() && !sb.path("spawned").exists());
}

#[test]
fn orchestrate_task_refusal_durable() {
    let sb = Sandbox::new();
    sb.file(r#"{"key":"restricted","spec":{"prompt":"ok","caps":{"tools":["read_file"]}}}"#);
    let (code, out, err) = sb.drive(&[]);
    assert!(
        out.contains(
            "  latest reason: capability_ceiling: tools exceed the parent's: [\"read_file\"]\n"
        ),
        "{err}"
    );
    assert_eq!(code, 1);
    let rows = sb.rows();
    assert_eq!(rows[0].status, TaskStatus::Failed);
    assert_eq!(
        rows[0].reason.as_deref(),
        Some("capability_ceiling: tools exceed the parent's: [\"read_file\"]")
    );
    assert!(
        ledger::events_of_kind(&sb.db(), rows[0].id, EventKind::DispatchStarted)
            .unwrap()
            .is_empty()
    );
    assert!(!sb.path("spawned").exists());
}

#[test]
fn orchestrate_scope_line_and_labels() {
    for (worker, extra) in [
        ("exec-claude", vec![]),
        ("exec-claude:a", vec!["--worker", "a"]),
    ] {
        let sb = Sandbox::new();
        sb.named();
        sb.file(A);
        let (code, out, err) = sb.drive(&extra);
        let scope = format!("[chela] orchestrate rel: worker {worker} — gate scope: {SCOPE}");
        line(&err, &scope);
        assert!(err.find(&scope).unwrap() < err.find("[chela] supervisor: task").unwrap());
        assert_eq!(code, 0);
        assert!(out.contains(&format!("({worker})")));
        let id = sb.rows()[0].id;
        let db = &mut sb.db();
        let starts = ledger::events_of_kind(db, id, EventKind::DispatchStarted).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&starts[0].payload_json).unwrap()["worker"],
            worker
        );
        Ledger::new(db, &SystemClock)
            .append_event(
                id,
                EventKind::DispatchStarted,
                r#"{"attempt":1}"#,
                Some("d-old"),
                "old-start",
                "test",
            )
            .unwrap();
        let (code, report, err) = sb.run(&["orchestrate", "--report", "rel"]);
        assert_eq!(code, 0, "{err}");
        assert!(report.contains("dispatch d-old (unknown)"));
    }
}

#[test]
fn orchestrate_quiet_keeps_scope() {
    let sb = Sandbox::new();
    sb.file(A);
    let (code, out, err) = sb.drive(&["--quiet"]);
    line(
        &err,
        &format!("[chela] orchestrate rel: worker exec-claude — gate scope: {SCOPE}"),
    );
    assert_eq!(code, 0);
    assert!(!err.contains("/1 done"));
    assert!(err.contains("[chela] supervisor: task"));
    assert!(out.contains("== report rel =="));
    assert_eq!(sb.rows()[0].status, TaskStatus::Done);
}

#[test]
fn supervisor_run_rejects_relative_bin_before_unpaired_nudge() {
    let sb = Sandbox::new();
    let (code, out, err) = sb.run(&[
        "supervisor",
        "run",
        "--worker",
        "exec-claude",
        "--claude-bin",
        "relative/claude",
        "--nudge-max",
        "1",
    ]);
    line(
        &err,
        "chela supervisor: exec-claude refused: --claude-bin must be an absolute path",
    );
    assert_eq!(code, 2);
    assert!(out.is_empty() && !sb.db_path().exists());
}

#[test]
fn orchestrate_failed_dispatch_progress_says_finished() {
    let sb = Sandbox::new();
    let script = fs::read_to_string(&sb.bin).unwrap().replace(
        r#""subtype":"success","is_error":false"#,
        r#""subtype":"error_during_execution","is_error":true"#,
    );
    fs::write(&sb.bin, script).unwrap();
    sb.file(r#"{"key":"bad","spec":{"prompt":"fail"},"max_attempts":1}"#);
    let (code, out, err) = sb.drive(&[]);
    let row = &sb.rows()[0];
    assert_eq!(code, 1, "{err}");
    assert_eq!(row.status, TaskStatus::Failed);
    assert!(out.contains(&format!("bad #{} failed", row.id)), "{out}");
    line(
        &err,
        &format!("[chela] supervisor: task {} finished", row.id),
    );
}

#[test]
fn orchestrate_report_ignores_non_object_results() {
    let mut outputs = Vec::new();
    for result in [
        r#""raw-string-marker""#,
        "8675309123",
        r#"["raw-array-marker"]"#,
        "null",
    ] {
        let sb = Sandbox::new();
        sb.file(A);
        let cwd = sb.cwd.to_str().unwrap();
        let id = {
            let mut db = sb.db();
            let mut ledger = Ledger::new(&mut db, &SystemClock);
            let id = ledger
                .submit(
                    &NewTask {
                        cwd: cwd.into(),
                        queue: "orchestrate:rel".into(),
                        batch_id: Some("rel".into()),
                        dedupe_key: Some("a".into()),
                        spec_json: r#"{"prompt":"one"}"#.into(),
                        max_attempts: 5,
                    },
                    "test",
                )
                .unwrap()
                .id;
            let leased = ledger
                .lease_next(cwd, "orchestrate:rel", "test", 30_000)
                .unwrap()
                .unwrap();
            ledger.start(&leased.lease).unwrap();
            ledger
                .complete(
                    &leased.lease,
                    ledger::Outcome::Done {
                        result_json: result.into(),
                    },
                )
                .unwrap();
            id
        };
        let fresh = sb.run(&["orchestrate", "--report", "rel"]);
        let rerun = sb.drive(&[]);
        assert!(!sb.path("spawned").exists());
        outputs.push((result, id, fresh, rerun));
    }
    let failures: Vec<_> = outputs
        .iter()
        .flat_map(|(result, _, fresh, rerun)| {
            [
                (result, "--report", fresh.0, &fresh.2),
                (result, "--batch", rerun.0, &rerun.2),
            ]
        })
        .filter(|(_, _, code, _)| *code != 0)
        .collect();
    assert!(failures.is_empty(), "unexpected exits: {failures:?}");
    for (result, id, fresh, rerun) in outputs {
        assert_eq!(fresh.1, rerun.1);
        for (_, out, err) in [fresh, rerun] {
            assert!(out.contains(&format!("a #{id} done")), "{out}");
            assert!(out.contains("reported usd unknown (partial)"), "{out}");
            let marker = result.trim_matches(['[', ']', '"']);
            assert!(
                !out.contains(marker) && !err.contains(marker),
                "{out}\n{err}"
            );
        }
    }
}

#[test]
fn orchestrate_report_restart_safe() {
    let sb = Sandbox::new();
    let (code, out, err) = sb.run(&["orchestrate", "--report", "rel"]);
    line(
        &err,
        &format!(
            "chela orchestrate: no session store at {}",
            sb.db_path().display()
        ),
    );
    assert_eq!(code, 1);
    assert!(out.is_empty() && !sb.db_path().exists());
    sb.file(&format!("{A},{B}"));
    let (code, report, err) = sb.drive(&[]);
    assert_eq!(code, 0, "{err}");
    let (code, fresh, err) = sb.run(&["orchestrate", "--report", "rel"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fresh, report);
    assert!(report.contains("reported usd 0.04 · elapsed ") && report.contains("(ledger span)"));
    let mut rows = sb.rows();
    rows.sort_by_key(|r| r.id);
    let db = &mut sb.db();
    let dispatch = ledger::events(db, rows[0].id)
        .unwrap()
        .into_iter()
        .find(|e| e.kind.as_deref() == Some("dispatch_started"))
        .unwrap()
        .dispatch_id
        .unwrap();
    let mut ledger = Ledger::new(db, &SystemClock);
    ledger
        .append_event(
            rows[0].id,
            EventKind::BudgetObservation,
            r#"{"phase":"complete","reported_actual_micros":40000}"#,
            Some(&dispatch),
            "budget",
            "test",
        )
        .unwrap();
    ledger
        .append_event(
            rows[1].id,
            EventKind::GateDecision,
            r#"{"point":"accept","decision":"need_human","by":"gate"}"#,
            Some("d-review"),
            "ask",
            "test",
        )
        .unwrap();
    let ledger::Appended::Appended { id: denied } = ledger.append_event(rows[1].id, EventKind::GateDecision, r#"{"point":"accept","decision":"deny","by":"human:op","human":true,"approves_dispatch_id":"d-review"}"#, Some("d-other"), "deny", "op").unwrap() else { panic!("new denial") };
    let ledger::Appended::Appended { id: approved } = ledger.append_event(rows[1].id, EventKind::GateDecision, r#"{"point":"irreversible","decision":"allow","by":"human:op","human":true,"approves_dispatch_id":"d-ask"}"#, Some("d-other"), "approve", "op").unwrap() else { panic!("new approval") };
    ledger.append_event(rows[1].id, EventKind::GateDecision,
        &format!(r#"{{"point":"irreversible","decision":"allow","by":"grant","consumed_human_event":{approved}}}"#),
        Some("d-retry"), "grant", "test").unwrap();
    ledger.append_event(rows[1].id, EventKind::GateDecision,
        r#"{"point":"irreversible","decision":"need_human","command":"hostile\u001b\u202esk-ant-0123456789abcdefghijklmnopqrstuvwxyz"}"#,
        Some("d-review"), "hostile", "test").unwrap();
    sb.seed(&sb.cwd, "unrelated", "rel");
    let (code, fresh, err) = sb.run(&["orchestrate", "--report", "rel"]);
    assert_eq!(code, 0, "{err}");
    let (first, second) = fresh
        .split_once(&format!("b #{} done", rows[1].id))
        .unwrap();
    assert!(first.contains("budget observation complete: reported actual micros 40000"));
    assert!(!second.contains("40000"));
    assert!(second.contains("dispatch d-review (not launched)"));
    line(
        second,
        &format!("    gate accept deny (by human:op) · human event {denied}"),
    );
    line(
        second,
        &format!("    gate irreversible allow (by human:op) · human event {approved}"),
    );
    line(second, &format!("      consumed human event {approved}"));
    assert_eq!(second.matches("consumed human event ").count(), 1);
    assert!(!second.contains("dispatch d-other"));
    assert!(second.contains("mail: not joined (no dispatch-correlated mail in this release)"));
    assert!(second.contains("irreversible unknown hostile"));
    assert!(
        !fresh.contains(['\u{1b}', '\u{202e}'])
            && !fresh.contains("sk-ant-")
            && !fresh.contains("distractor")
    );
    let (code, out, err) = sb.run(&["orchestrate", "--report", "unknown"]);
    line(&err, "chela orchestrate: no such batch unknown in this cwd");
    assert_eq!(code, 1);
    assert!(out.is_empty());
}
