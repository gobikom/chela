//! One driver per batch (chela#256): a second `chela orchestrate --batch` is refused.
use std::fs::{self, File};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

struct Sandbox {
    root: PathBuf,
    _dir: tempfile::TempDir,
}

impl Sandbox {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for name in ["home/.chela", "chela-home", "tmp", "cwd"] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        let bin = root.join("stub");
        // Marks `started`, then blocks until `release` exists.
        exec_support::write_executable_mode(
            &bin,
            r#"#!/bin/sh
/bin/cat >/dev/null
d="${0%/*}"
printf 'spawn\n' >> "$d/spawned"
: > "$d/started"
i=0
while [ ! -e "$d/release" ] && [ "$i" -lt 600 ]; do /bin/sleep 0.05; i=$((i+1)); done
printf '%s\n' '{"type":"result","subtype":"success","is_error":false,"result":"inert","total_cost_usd":0.01,"usage":{"input_tokens":1,"output_tokens":1,"cache_creation_input_tokens":0,"cache_read_input_tokens":0},"session_id":"stub"}'
"#,
            0o700,
        );
        let sb = Self { root, _dir: dir };
        sb.batch("rel");
        sb
    }
    fn p(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
    fn batch(&self, id: &str) {
        fs::write(
            self.p(&format!("{id}.json")),
            format!(r#"{{"batch_id":"{id}","tasks":[{{"key":"a","spec":{{"prompt":"one"}}}}]}}"#),
        )
        .unwrap();
    }
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
        cmd.args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.p("home"))
            .env("CHELA_HOME", self.p("chela-home"))
            .env("TMPDIR", self.p("tmp"))
            .current_dir(self.p("cwd"));
        cmd
    }
    fn drive(&self, id: &str, tag: &str) -> Child {
        let file = self.p(&format!("{id}.json"));
        let mut cmd = self.command(&[
            "orchestrate",
            "--batch",
            file.to_str().unwrap(),
            "--worker",
            "exec-claude",
            "--claude-bin",
            self.p("stub").to_str().unwrap(),
        ]);
        cmd.stdout(File::create(self.p(&format!("{tag}.out"))).unwrap())
            .stderr(File::create(self.p(&format!("{tag}.err"))).unwrap())
            .process_group(0)
            .spawn()
            .unwrap()
    }
    fn wait(&self, child: &mut Child, tag: &str, secs: u64) -> i32 {
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status.code().unwrap_or(-1);
            }
            if Instant::now() >= end {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{tag} did not exit in {secs}s: {}", self.text(tag));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    fn text(&self, tag: &str) -> String {
        fs::read_to_string(self.p(&format!("{tag}.err"))).unwrap_or_default()
    }
    fn until_started(&self) {
        let end = Instant::now() + Duration::from_secs(30);
        while !self.p("started").exists() {
            assert!(Instant::now() < end, "driver never started a worker");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    fn rows(&self) -> Vec<(i64, String, i64)> {
        let db = rusqlite::Connection::open(self.p("chela-home/sessions.db")).unwrap();
        let mut q = db
            .prepare("SELECT t.id, t.status, (SELECT COUNT(*) FROM ledger_events e WHERE e.task_id=t.id) FROM ledger_tasks t ORDER BY t.id")
            .unwrap();
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }
}

#[test]
fn second_driver_of_same_batch_is_refused() {
    let sb = Sandbox::new();
    let mut a = sb.drive("rel", "a");
    sb.until_started();
    let before = sb.rows();
    let mut b = sb.drive("rel", "b");
    let code = sb.wait(&mut b, "b", 10);
    let err = sb.text("b");
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("chela orchestrate: another chela orchestrate is driving batch rel (lock ")
            && err.contains("); not driving"),
        "{err}"
    );
    assert_eq!(sb.rows(), before, "the refused driver wrote to the ledger");
    assert_eq!(
        fs::read_to_string(sb.p("spawned")).unwrap().lines().count(),
        1
    );
    fs::write(sb.p("release"), "").unwrap();
    assert_eq!(sb.wait(&mut a, "a", 60), 0, "{}", sb.text("a"));
}

#[test]
fn lock_is_released_when_driver_exits() {
    let sb = Sandbox::new();
    fs::write(sb.p("release"), "").unwrap();
    let mut a = sb.drive("rel", "a");
    assert_eq!(sb.wait(&mut a, "a", 60), 0, "{}", sb.text("a"));
    let mut again = sb.drive("rel", "again");
    assert_eq!(sb.wait(&mut again, "again", 60), 0, "{}", sb.text("again"));
}

#[test]
fn killed_driver_leaves_no_stale_lock() {
    let sb = Sandbox::new();
    let mut a = sb.drive("rel", "a");
    sb.until_started();
    let pid = i32::try_from(a.id()).unwrap();
    unsafe { libc::kill(-pid, libc::SIGKILL) };
    let _ = a.wait();
    let locks: Vec<_> = fs::read_dir(sb.p("chela-home/orchestrate-locks"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(locks.len(), 1, "{locks:?}");
    // The file is left behind, but nobody holds it.
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&locks[0])
        .unwrap();
    assert!(file.try_lock().is_ok(), "stale lock after SIGKILL");
}

#[test]
fn other_batch_and_report_are_not_blocked() {
    let sb = Sandbox::new();
    let mut a = sb.drive("rel", "a");
    sb.until_started();
    let report = sb
        .command(&["orchestrate", "--report", "rel"])
        .output()
        .unwrap();
    assert_eq!(
        report.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    sb.batch("other");
    fs::write(sb.p("release"), "").unwrap();
    let mut other = sb.drive("other", "other");
    assert_eq!(sb.wait(&mut other, "other", 60), 0, "{}", sb.text("other"));
    assert_eq!(sb.wait(&mut a, "a", 60), 0, "{}", sb.text("a"));
}

#[test]
fn cancelled_task_settles_the_batch_without_a_worker() {
    use chela_context::ledger::{Ledger, NewTask, SystemClock};
    let sb = Sandbox::new();
    let db = sb.p("chela-home/sessions.db");
    let mut conn = rusqlite::Connection::open(&db).unwrap();
    chela_context::store::ensure_schema(&conn).unwrap();
    let task = NewTask {
        cwd: sb.p("cwd").to_str().unwrap().into(),
        queue: "orchestrate:rel".into(),
        dedupe_key: Some("a".into()),
        batch_id: Some("rel".into()),
        spec_json: r#"{"prompt":"one"}"#.into(),
        max_attempts: 3,
    };
    let id = Ledger::new(&mut conn, &SystemClock)
        .submit(&task, "test")
        .unwrap()
        .id;
    drop(conn);
    let cancelled = sb
        .command(&["tasks", "cancel", &id.to_string()])
        .output()
        .unwrap();
    assert_eq!(
        cancelled.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&cancelled.stderr)
    );
    let mut driver = sb.drive("rel", "a");
    assert_eq!(sb.wait(&mut driver, "a", 60), 1, "{}", sb.text("a"));
    assert!(sb.text("a").contains("1 cancelled"), "{}", sb.text("a"));
    assert!(!sb.p("spawned").exists(), "a cancelled task was dispatched");
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
