//! chela#281 PR-281a: `/orchestrate` start, status and stop in the plain REPL, driven against
//! the real binary with a stub `claude` that blocks until a release file exists.
#![cfg(unix)]
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

struct Repl {
    child: Child,
    stdin: Option<ChildStdin>,
    root: PathBuf,
    _dir: tempfile::TempDir,
}

impl Repl {
    fn new(extra: &[&str]) -> Self {
        Self::in_format(extra, "text")
    }
    fn in_format(extra: &[&str], format: &str) -> Self {
        Self::prepared(extra, format, |_| ())
    }
    /// [`Self::in_format`], with `prepare` run on the session's working folder first.
    fn prepared(extra: &[&str], format: &str, prepare: impl FnOnce(&std::path::Path)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for name in ["home", "chela-home", "tmp", "cwd"] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        prepare(&root.join("cwd"));
        let stub = root.join("stub");
        exec_support::write_executable_mode(
            &stub,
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
        let mut repl = Self {
            child: Command::new("true").spawn().unwrap(),
            stdin: None,
            root,
            _dir: dir,
        };
        repl.batch("rel");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
        cmd.arg("--interactive").args(["--output-format", format]);
        cmd.args(extra)
            .current_dir(repl.p("cwd"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", repl.p("home"))
            .env("CHELA_HOME", repl.p("chela-home"))
            .env("TMPDIR", repl.p("tmp"))
            .env("CLAUDE_CONFIG_HOME", repl.p("no-claude-store"))
            .env("CHELA_MODEL", "claude-opus-5")
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:9")
            .stdin(Stdio::piped())
            .stdout(File::create(repl.p("repl.out")).unwrap())
            .stderr(File::create(repl.p("repl.err")).unwrap());
        let _ = repl.child.wait();
        repl.child = cmd.spawn().unwrap();
        repl.stdin = repl.child.stdin.take();
        repl
    }
    fn p(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
    fn batch(&self, id: &str) {
        let body =
            format!(r#"{{"batch_id":"{id}","tasks":[{{"key":"a","spec":{{"prompt":"one"}}}}]}}"#);
        fs::write(self.p(&format!("{id}.json")), body).unwrap();
    }
    fn start_line(&self, id: &str, extra: &str) -> String {
        format!(
            "/orchestrate --batch {} --worker exec-claude --claude-bin {} {extra}",
            self.p(&format!("{id}.json")).display(),
            self.p("stub").display()
        )
    }
    fn say(&mut self, line: &str) {
        writeln!(self.stdin.as_mut().unwrap(), "{line}").unwrap();
    }
    fn text(&self) -> String {
        let read = |n: &str| fs::read_to_string(self.p(n)).unwrap_or_default();
        format!("{}\n{}", read("repl.out"), read("repl.err"))
    }
    fn wait_for(&self, needle: &str) -> String {
        self.wait_until(needle, |_| ())
    }
    /// Polls the transcript (running `nudge` between looks) until it holds `needle`.
    fn wait_until(&self, needle: &str, mut nudge: impl FnMut(&Self)) -> String {
        let end = Instant::now() + Duration::from_secs(90);
        loop {
            let text = self.text();
            if text.contains(needle) {
                return text;
            }
            assert!(Instant::now() < end, "never saw {needle:?} in:\n{text}");
            nudge(self);
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    fn until_file(&self, name: &str) {
        let end = Instant::now() + Duration::from_secs(90);
        while !self.p(name).exists() {
            assert!(Instant::now() < end, "no {name}:\n{}", self.text());
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    fn quit(&mut self) {
        let _ = writeln!(self.stdin.as_mut().unwrap(), "/exit");
        self.stdin = None;
        let _ = self.child.wait();
    }
}

impl Drop for Repl {
    fn drop(&mut self) {
        let _ = fs::write(self.p("release"), "");
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawned(repl: &Repl) -> usize {
    fs::read_to_string(repl.p("spawned")).map_or(0, |s| s.lines().count())
}

#[test]
fn t5_repl_stays_responsive_and_reports_completion() {
    let mut repl = Repl::new(&[]);
    let line = repl.start_line("rel", "--max-parallel 2");
    repl.say(&line);
    repl.wait_for("[orchestrate] started batch rel (pid ");
    repl.until_file("started");
    repl.say("/orchestrate status");
    repl.wait_for("rel pid ");
    repl.say("/orchestrate status rel");
    repl.wait_for("== report rel ==");
    let runs = repl.p("chela-home/orchestrate-runs");
    assert_eq!(
        fs::metadata(&runs).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let files: Vec<_> = fs::read_dir(&runs)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(files.len(), 2, "{files:?}");
    for f in &files {
        assert_eq!(
            fs::metadata(f).unwrap().permissions().mode() & 0o777,
            0o600,
            "{f:?}"
        );
    }
    let log = files
        .iter()
        .find(|f| f.extension().is_some_and(|e| e == "log"))
        .unwrap();
    let end = Instant::now() + Duration::from_secs(90);
    while !fs::read_to_string(log)
        .unwrap_or_default()
        .contains("max parallel 2")
    {
        assert!(
            Instant::now() < end,
            "--max-parallel 2 did not reach the child"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    fs::write(repl.p("release"), "").unwrap();
    repl.wait_until("[orchestrate] batch rel exited 0", |r| {
        let _ = writeln!(r.stdin.as_ref().unwrap(), "/orchestrate status");
    });
}

#[test]
fn t6_second_start_of_a_driven_batch_is_refused() {
    let mut repl = Repl::new(&[]);
    let file = repl.p("rel.json");
    let mut driver = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(["orchestrate", "--batch", file.to_str().unwrap()])
        .args([
            "--worker",
            "exec-claude",
            "--claude-bin",
            repl.p("stub").to_str().unwrap(),
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", repl.p("home"))
        .env("CHELA_HOME", repl.p("chela-home"))
        .env("TMPDIR", repl.p("tmp"))
        .current_dir(repl.p("cwd"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .unwrap();
    repl.until_file("started");
    let line = repl.start_line("rel", "");
    repl.say(&line);
    repl.wait_for("another chela orchestrate is driving batch rel");
    assert!(!repl.p("chela-home/orchestrate-runs").exists());
    assert_eq!(spawned(&repl), 1);
    fs::write(repl.p("release"), "").unwrap();
    let _ = driver.wait();
}

#[test]
fn t8_a_restricted_session_refuses() {
    let mut repl = Repl::new(&["--sandbox", "read-only"]);
    let line = repl.start_line("rel", "");
    repl.say(&line);
    repl.wait_for("cannot inherit");
    assert_eq!(spawned(&repl), 0);
    assert!(!repl.p("chela-home/orchestrate-runs").exists());
}

#[test]
fn t9_stop_signals_only_a_session_child_and_exit_lists_survivors() {
    let mut repl = Repl::new(&[]);
    repl.say("/orchestrate stop nope");
    repl.wait_for("no running batch nope");
    let line = repl.start_line("rel", "");
    repl.say(&line);
    repl.until_file("started");
    repl.say("/orchestrate stop rel");
    repl.wait_for("SIGTERM");
    // A second stop must send nothing: a second SIGTERM makes the child exit 143 at once.
    repl.say("/orchestrate stop rel");
    repl.wait_for("already stopping");
    // The child's own 30 s grace for an active dispatch applies before it exits 130.
    repl.wait_until("[orchestrate] batch rel exited 130", |r| {
        let _ = writeln!(r.stdin.as_ref().unwrap(), "/orchestrate status");
    });
    assert!(!repl.text().contains("exited 143"), "{}", repl.text());
    // A finished batch is not signalled again.
    repl.say("/orchestrate stop rel");
    repl.wait_for("no running batch rel");
    repl.say("/orchestrate status rel extra");
    repl.wait_for("usage: /orchestrate");
}

#[test]
fn t9b_exit_lists_running_batches_and_they_survive() {
    let mut repl = Repl::new(&[]);
    let line = repl.start_line("rel", "");
    repl.say(&line);
    repl.until_file("started");
    repl.quit();
    let text = repl.text();
    assert!(
        text.contains("still running") && text.contains("kill -TERM -"),
        "{text}"
    );
    let pid: i32 = text
        .lines()
        .find_map(|line| line.split_once("is still running; stop it with: kill -TERM -"))
        .and_then(|(_, pid)| pid.trim().parse().ok())
        .filter(|pid| *pid > 1)
        .expect("detached driver's PID");
    fs::write(repl.p("release"), "").unwrap();
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let out = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(["orchestrate", "--report", "rel"])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", repl.p("home"))
            .env("CHELA_HOME", repl.p("chela-home"))
            .current_dir(repl.p("cwd"))
            .output()
            .unwrap();
        if String::from_utf8_lossy(&out.stdout).contains("1 done") {
            break;
        }
        assert!(Instant::now() < end, "the detached batch never finished");
        std::thread::sleep(Duration::from_millis(100));
    }
    // A committed ledger result is visible before the driver has shut down. Keep its
    // test HOME alive until the detached process group is no longer running.
    use chela_policy::process_registry::{group_state, GroupState};
    while group_state(pid) != GroupState::Gone {
        assert!(Instant::now() < end, "detached driver {pid} did not exit");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn t11_report_is_refused_and_bad_flags_do_not_spawn() {
    let mut repl = Repl::new(&[]);
    repl.say("/orchestrate --report rel");
    repl.wait_for("use /orchestrate status");
    repl.say("/orchestrate --bogus");
    repl.wait_for("[orchestrate] unknown argument");
    assert_eq!(spawned(&repl), 0);
    assert!(!repl.p("chela-home/orchestrate-runs").exists());
}

#[test]
fn a_fifo_batch_path_does_not_block_the_repl() {
    let mut repl = Repl::new(&[]);
    let fifo = repl.p("fifo.json");
    let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    repl.say(&format!("/orchestrate --batch {}", fifo.display()));
    repl.wait_for("not a regular file");
    repl.say("/orchestrate status");
    repl.wait_for("no batch was started by this session");
    assert_eq!(spawned(&repl), 0);
}

#[test]
fn every_narrowing_flag_refuses_end_to_end() {
    for flags in [
        &["--no-gh"][..],
        &["--no-user-instructions"],
        &["--profile", "plan"],
    ] {
        let mut repl = Repl::new(flags);
        let line = repl.start_line("rel", "");
        repl.say(&line);
        repl.wait_for("cannot inherit");
        assert_eq!(spawned(&repl), 0, "{flags:?}");
    }
}

fn gate_file(repl: &Repl) -> PathBuf {
    let path = repl.p("rel.gate.toml");
    fs::write(
        &path,
        "[[rule]]\npoint = \"accept\"\ndecision = \"need_human\"\nreason = \"review results\"\n",
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

/// T7: the gate round trip from the REPL: a batch blocks on a human gate (exit 7), `/tasks list`
/// and `/tasks show` see the blocked task in the real ledger, `/tasks approve` records the
/// verdict, and the same `/orchestrate` line resumes to exit 0.
#[test]
fn t7_tasks_gate_round_trip() {
    let mut repl = Repl::new(&[]);
    fs::write(repl.p("release"), "").unwrap();
    let gate = gate_file(&repl);
    let line = repl.start_line("rel", &format!("--gate-file {}", gate.display()));
    repl.say(&line);
    repl.wait_until("[orchestrate] batch rel exited 7", |r| {
        let _ = writeln!(r.stdin.as_ref().unwrap(), "/orchestrate status");
    });
    repl.say("/tasks list --status blocked");
    repl.wait_for("blocked");
    repl.say("/tasks show 1");
    repl.wait_for("task 1");
    repl.say("/tasks approve 1");
    repl.wait_for("approved");
    repl.say(&line);
    repl.wait_until("[orchestrate] batch rel exited 0", |r| {
        let _ = writeln!(r.stdin.as_ref().unwrap(), "/orchestrate status");
    });
    repl.say("/tasks list --status done");
    repl.wait_for("done");
}

#[test]
fn irreversible_tasks_approval_matches_the_standalone_cli() {
    use chela_context::ledger::{self, EventKind, Ledger, NewTask, SystemClock};
    use sha2::{Digest, Sha256};

    let mut repl = Repl::new(&[]);
    let mut db = rusqlite::Connection::open(repl.p("chela-home/sessions.db")).unwrap();
    chela_context::store::ensure_schema(&db).unwrap();
    let cwd = repl.p("cwd");
    let cwd = cwd.to_str().unwrap();
    let mut ledger = Ledger::new(&mut db, &SystemClock);
    let id = ledger
        .submit(
            &NewTask {
                cwd: cwd.into(),
                queue: "q".into(),
                batch_id: None,
                dedupe_key: None,
                spec_json: r#"{"prompt":"test"}"#.into(),
                max_attempts: 3,
            },
            "test",
        )
        .unwrap()
        .id;
    let lease = ledger
        .lease_next(cwd, "q", "test", 60_000)
        .unwrap()
        .unwrap()
        .lease;
    ledger
        .block(&lease, "awaiting_approval:gate:irreversible:d1")
        .unwrap();
    let command = format!(
        "git push origin ghp_{}[1;31m{}",
        "K7".repeat(4),
        "q9".repeat(14)
    );
    let payload = serde_json::json!({
        "point":"irreversible", "decision":"need_human", "dispatch_id":"d1",
        "tool":"bash", "action":"git_push", "command":command, "approvable":true,
        "command_sha256":format!("{:x}", Sha256::digest(command.as_bytes())),
    });
    ledger
        .append_event(
            id,
            EventKind::GateDecision,
            &payload.to_string(),
            Some("d1"),
            "gate:irreversible:d1",
            "supervisor",
        )
        .unwrap();

    // Only ledger decisions are recorded; neither path executes the fixture's command.
    repl.say(&format!("/tasks approve {id}"));
    let expected = format!("approved task {id} (irreversible) — re-queued");
    assert!(repl.wait_for(&expected).contains(&expected));
    let out = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(["tasks", "approve", &id.to_string()])
        .current_dir(cwd)
        .env_clear()
        .env("HOME", repl.p("home"))
        .env("CHELA_HOME", repl.p("chela-home"))
        .env("TMPDIR", repl.p("tmp"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout)
        .contains(&format!("approved task {id} (irreversible)")));
    assert_eq!(
        ledger::get(&db, id).unwrap().unwrap().status,
        ledger::TaskStatus::Queued
    );
    repl.quit();
}

/// 6C: an unknown subcommand is passed through; the CLI's own error and its exit code show up.
#[test]
fn tasks_unknown_subcommand_shows_the_cli_error_and_exit_code() {
    let mut repl = Repl::new(&[]);
    repl.say("/tasks bogus");
    repl.wait_for("unknown tasks command");
    // The CLI exits 10 for a usage error; the REPL shows that code after its output.
    repl.wait_for("[tasks] exited 10");
    assert_eq!(spawned(&repl), 0);
}

/// Safety: a narrowed session may not approve (or even list) tasks it could not start.
#[test]
fn tasks_is_refused_in_a_restricted_session() {
    let mut repl = Repl::new(&["--sandbox", "read-only"]);
    repl.say("/tasks approve 1");
    repl.wait_for("[tasks] this session runs with CLI restrictions");
}

/// T10 end to end: in stream-json mode the replies are `command_reply` events on stdout.
#[test]
fn stream_json_mode_carries_replies_as_command_reply_events() {
    let mut repl = Repl::in_format(&[], "stream-json");
    repl.say("/orchestrate status");
    repl.say("/tasks bogus");
    let text = repl.wait_for("unknown tasks command");
    let events: Vec<serde_json::Value> = fs::read_to_string(repl.p("repl.out"))
        .unwrap()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .filter(|v: &serde_json::Value| v["type"] == "command_reply")
        .collect();
    assert_eq!(events.len(), 2, "{text}");
    assert_eq!(events[0]["command"], "orchestrate");
    assert!(events[0]["lines"][0]
        .as_str()
        .unwrap()
        .contains("no batch was started"));
    assert_eq!(events[1]["command"], "tasks");
    assert!(
        !fs::read_to_string(repl.p("repl.err"))
            .unwrap()
            .contains("no batch was started"),
        "stream-json replies must not also go to stderr"
    );
}

/// chela#463 V21: in stream-json mode `/status`, `/bg`, `/skills` and `/model` reply as
/// `command_reply` events; nothing that is not JSON reaches stdout, and nothing goes to stderr.
#[test]
fn stream_json_status_bg_skills_and_model_reply_as_events() {
    let mut repl = Repl::in_format(&[], "stream-json");
    for line in [
        "/status",
        "/bg",
        "/skills",
        "/skills zzz",
        "/",
        "/model",
        "/model --list",
        "/model --bogus",
        "/model claude-opus-5",
        "/model claude-sonnet-5",
    ] {
        repl.say(line);
    }
    // Lines are handled in order, so the last reply means every earlier one was written.
    repl.say("/tasks bogus");
    let text = repl.wait_for("unknown tasks command");
    let out = fs::read_to_string(repl.p("repl.out")).unwrap();
    let events: Vec<serde_json::Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not JSON ({e}): {l:?}")))
        .collect();
    let replies: Vec<(String, Vec<String>)> = events
        .iter()
        .filter(|v| v["type"] == "command_reply")
        .map(|v| {
            let lines = v["lines"].as_array().expect("lines").iter();
            let lines = lines.map(|l| l.as_str().expect("a string").to_string());
            (
                v["command"].as_str().expect("command").to_string(),
                lines.collect(),
            )
        })
        .collect();
    let commands: Vec<&str> = replies.iter().map(|(c, _)| c.as_str()).collect();
    assert_eq!(
        commands,
        [
            "status", "bg", "skills", "skills", "skills", "model", "model", "model", "model",
            "model", "tasks"
        ],
        "{text}"
    );
    let lines = |i: usize| replies[i].1.clone();
    assert_eq!(
        lines(0)[..3],
        ["Status", "  Model      claude-opus-5", "  Auth       API"]
    );
    assert!(
        lines(0).contains(&"  Context    ? used".to_string()),
        "{:?}",
        lines(0)
    );
    assert!(
        lines(0).contains(&"  Cost       n/a".to_string()),
        "{:?}",
        lines(0)
    );
    // The sentences of the plain REPL, word for word.
    assert_eq!(lines(1), ["Background: nothing running"]);
    assert_eq!(lines(2), ["No skills discovered."]);
    assert_eq!(lines(3), ["No skills matching \"zzz\"."]);
    assert_eq!(lines(4), lines(2), "a bare / lists the skills too");
    assert_eq!(lines(5)[..2], ["Model", "Current: claude-opus-5"]);
    assert_eq!(lines(6)[0], "Model");
    assert!(
        lines(6).iter().any(|l| l == "  claude-opus-5 [active]"),
        "{:?}",
        lines(6)
    );
    assert!(
        lines(7)[0].starts_with("[model] unknown option `--bogus`"),
        "{:?}",
        lines(7)
    );
    assert!(
        lines(8)[0].starts_with("[model] claude-opus-5 is already active"),
        "{:?}",
        lines(8)
    );
    // One reply for the switch: the banner, and the note in the same event.
    assert_eq!(lines(9).len(), 2, "{:?}", lines(9));
    assert_eq!(
        lines(9)[0],
        "═══ MODEL: claude-opus-5 → claude-sonnet-5 ═══"
    );
    assert!(
        lines(9)[1].starts_with("[model] claude-sonnet-5 was added from its name alone"),
        "{:?}",
        lines(9)
    );
    let switches = events.iter().filter(|v| v["type"] == "model_switch");
    assert_eq!(switches.count(), 1, "{text}");
    // The switch still has its own event, before its reply.
    let switch = events.iter().position(|v| v["type"] == "model_switch");
    let banner = events
        .iter()
        .position(|v| v["lines"][0] == lines(9)[0].as_str());
    assert!(switch.is_some() && switch < banner, "{switch:?} {banner:?}");
    let err = fs::read_to_string(repl.p("repl.err")).unwrap();
    for word in [
        "Status",
        "nothing running",
        "No skills",
        "Current:",
        "[model]",
        "MODEL:",
    ] {
        assert!(
            !err.contains(word),
            "a reply also went to stderr ({word}):\n{err}"
        );
    }
}

/// The `command_reply` events of a stream-json transcript, in order: (command, lines).
fn replies(out: &str) -> Vec<(String, Vec<String>)> {
    let events = out.lines().filter_map(|l| serde_json::from_str(l).ok());
    events
        .filter(|v: &serde_json::Value| v["type"] == "command_reply")
        .map(|v| {
            let lines = v["lines"].as_array().expect("lines").iter();
            let lines = lines.map(|l| l.as_str().expect("a string").to_string());
            (
                v["command"].as_str().expect("command").to_string(),
                lines.collect(),
            )
        })
        .collect()
}

/// chela#463 (review round 1): the four replies go through the one redacting, cleaning
/// path. Skill files whose names and descriptions hold a key, an escape sequence and a line
/// break, and a key-shaped model name, never put a key part or a control character in
/// `lines`; one skill is one row. The same session pins the `/status` rows that come from
/// the loop's own state: the model after a switch and after a failed switch, and the skill
/// and MCP counts each in its own row.
#[test]
fn stream_json_replies_are_redacted_and_status_follows_the_session() {
    const KEY: &str = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
    let mut repl = Repl::prepared(&["--policy", "allow-all"], "stream-json", |cwd| {
        let commands = cwd.join(".claude/commands");
        fs::create_dir_all(&commands).unwrap();
        let skill = |name: &str, about: &str| {
            let body = format!("---\ndescription: {about}\n---\nDo the thing.\n");
            fs::write(commands.join(format!("{name}.md")), body).unwrap();
        };
        skill("plain", "an ordinary skill");
        skill(KEY, &format!("clear\u{1b}[2J\u{1b}]0;title\u{7} and {KEY}"));
        skill("nl\n  Policy     forged", "a line break in the name");
        // The key where the 57-character cut of a description falls inside it.
        skill("cut", &format!("{} {KEY} tail", "d".repeat(45)));
    });
    for line in [
        "/status",
        "/skills",
        "/model deepseek-flash",
        "/status",
        "/model claude-sonnet-5",
        "/status",
        &format!("/model {KEY}"),
        "/status",
        // The key as a prefix: it is in the title of the reply, or in its one sentence.
        &format!("/skills {KEY}"),
        &format!("/skills x{KEY}"),
        // Lines are handled in order: this reply means every earlier one was written.
        "/skills zz-the-last-line",
    ] {
        repl.say(line);
    }
    let text = repl.wait_for("zz-the-last-line");
    let out = fs::read_to_string(repl.p("repl.out")).unwrap();
    let replies = replies(&out);
    let commands: Vec<&str> = replies.iter().map(|(c, _)| c.as_str()).collect();
    assert_eq!(
        commands,
        [
            "status", "skills", "model", "status", "model", "status", "model", "status", "skills",
            "skills", "skills"
        ],
        "{text}"
    );
    for (command, lines) in &replies {
        for line in lines {
            for part in ["sk-ant", "api03", "AbCdEf", "QrStUv", "0123456789"] {
                assert!(!line.contains(part), "{command}: {part} in {line:?}");
            }
            assert!(!line.chars().any(char::is_control), "{command}: {line:?}");
        }
    }
    let lines = |i: usize| replies[i].1.clone();
    // Every row, from what the session holds: four skills and no MCP server.
    let status = |model: &str| {
        [
            "Status".to_string(),
            format!("  Model      {model}"),
            "  Auth       API".to_string(),
            "  Policy     allow-all".to_string(),
            "  Cost       n/a".to_string(),
            "  Context    ? used".to_string(),
            "  Skills     4 discovered".to_string(),
            "  MCP        0 servers".to_string(),
        ]
    };
    assert_eq!(lines(0), status("claude-opus-5"));
    // The listing: a title, a heading, one row per skill, the hint.
    let skills = lines(1);
    assert_eq!(skills.len(), 7, "{skills:?}");
    assert_eq!(skills[0], "Available skills (4):");
    assert_eq!(skills[1], "  [core]");
    for row in &skills[2..6] {
        assert!(
            row.starts_with("    /"),
            "not a skill row: {row:?} in {skills:?}"
        );
    }
    assert!(
        skills.iter().any(|row| row.starts_with("    /[REDACTED:")),
        "{skills:?}"
    );
    assert!(
        skills
            .iter()
            .any(|row| row.starts_with("    /nl ") && row.contains("Policy     forged")),
        "{skills:?}"
    );
    assert_eq!(skills[6], "Type /skills <prefix> to filter.");
    // A switch that fails is one reply and leaves the model as it was.
    assert_eq!(lines(2).len(), 1, "{:?}", lines(2));
    assert!(
        lines(2)[0].starts_with("[model] cannot build client for deepseek-flash: ")
            && lines(2)[0].ends_with("staying on claude-opus-5"),
        "{:?}",
        lines(2)
    );
    assert_eq!(lines(3), status("claude-opus-5"));
    assert_eq!(
        lines(5),
        status("claude-sonnet-5"),
        "the model after a switch"
    );
    assert!(lines(7)[1].starts_with("  Model      "), "{:?}", lines(7));
    assert!(
        lines(8)[0].starts_with("Skills matching \"[REDACTED:"),
        "{:?}",
        lines(8)
    );
    assert!(
        lines(9)[0].starts_with("No skills matching \"x"),
        "{:?}",
        lines(9)
    );
}

/// chela#463 (review round 1): the `Policy` row is the engine the run resolved, the one
/// `process_start` reports, for every `--policy` option.
#[test]
fn stream_json_status_policy_row_is_the_resolved_engine() {
    let options: [&[&str]; 3] = [&[], &["--policy", "headless"], &["--policy", "allow-all"]];
    let mut seen = Vec::new();
    for extra in options {
        let mut repl = Repl::in_format(extra, "stream-json");
        repl.say("/status");
        repl.say("/skills zz-the-last-line");
        let text = repl.wait_for("zz-the-last-line");
        let out = fs::read_to_string(repl.p("repl.out")).unwrap();
        let events = out.lines().filter_map(|l| serde_json::from_str(l).ok());
        let start: Vec<serde_json::Value> = events
            .filter(|v: &serde_json::Value| v["type"] == "process_start")
            .collect();
        assert_eq!(start.len(), 1, "{text}");
        let policy = start[0]["policy"].as_str().expect("policy").to_string();
        let status = &replies(&out)[0].1;
        assert_eq!(
            status[3],
            format!("  Policy     {policy}"),
            "{extra:?}: {status:?}"
        );
        seen.push(policy);
    }
    assert_eq!(seen[1..], ["headless", "allow-all"], "{seen:?}");
}

/// chela#463 V22: the same commands in the plain REPL write no event and no JSON to stdout.
#[test]
fn text_mode_status_bg_skills_and_model_write_no_events() {
    let mut repl = Repl::new(&[]);
    for line in [
        "/status",
        "/bg",
        "/skills",
        "/skills zzz",
        "/model",
        "/model --bogus",
    ] {
        repl.say(line);
    }
    repl.say("/tasks bogus");
    let text = repl.wait_for("unknown tasks command");
    for shown in [
        "Status",
        "Background: nothing running",
        "No skills discovered.",
        "No skills matching \"zzz\".",
        "Current: claude-opus-5",
        "[model] unknown option `--bogus`",
    ] {
        assert!(text.contains(shown), "missing {shown:?} in:\n{text}");
    }
    assert!(!text.contains("command_reply"), "{text}");
    let out = fs::read_to_string(repl.p("repl.out")).unwrap();
    assert!(
        !out.lines().any(|l| l.starts_with('{')),
        "JSON on a text stdout:\n{out}"
    );
}

/// chela#541 (14): `/status <text>` and `/bg <text>` are the command, with a note that the text
/// is ignored, in both formats; neither reaches the model.
#[test]
fn status_and_bg_with_text_are_the_command_not_a_turn() {
    let mut repl = Repl::in_format(&["--policy", "allow-all"], "stream-json");
    for line in ["/status please", "/bg now", "/skills zz-the-last-line"] {
        repl.say(line);
    }
    let text = repl.wait_for("zz-the-last-line");
    let out = fs::read_to_string(repl.p("repl.out")).unwrap();
    let replies = replies(&out);
    let commands: Vec<&str> = replies.iter().map(|(c, _)| c.as_str()).collect();
    assert_eq!(commands, ["status", "bg", "skills"], "{text}");
    assert_eq!(
        replies[0].1[0],
        "/status takes no arguments; the text after it is ignored."
    );
    assert_eq!(replies[0].1[1], "Status");
    assert_eq!(
        replies[1].1[0],
        "/bg takes no arguments; the text after it is ignored."
    );
    assert!(
        replies[1].1[1].starts_with("Background"),
        "{:?}",
        replies[1].1
    );
    assert!(
        !out.contains("\"task_start\""),
        "a turn was started:\n{out}"
    );
    let mut repl = Repl::new(&[]);
    repl.say("/status please");
    repl.say("/bg now");
    repl.say("/skills zz-the-last-line");
    let text = repl.wait_for("zz-the-last-line");
    assert!(
        text.contains("/status takes no arguments") && text.contains("/bg takes no arguments"),
        "{text}"
    );
    assert!(
        text.contains("Model") && text.contains("Background: nothing running"),
        "{text}"
    );
}

/// chela#512: `process_start` lists at most 200 skills; `skill_count` is the whole count.
#[test]
fn process_start_lists_at_most_200_skills() {
    let mut repl = Repl::prepared(&["--policy", "allow-all"], "stream-json", |cwd| {
        let commands = cwd.join(".claude/commands");
        fs::create_dir_all(&commands).unwrap();
        for i in 0..250 {
            let body = format!("---\ndescription: skill {i}\n---\nDo it.\n");
            fs::write(commands.join(format!("s{i:03}.md")), body).unwrap();
        }
    });
    repl.say("/skills zz-the-last-line");
    repl.wait_for("zz-the-last-line");
    let out = fs::read_to_string(repl.p("repl.out")).unwrap();
    let start: serde_json::Value = out
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .find(|v: &serde_json::Value| v["type"] == "process_start")
        .expect("process_start");
    assert_eq!(start["skill_count"], 250, "{start}");
    assert_eq!(start["skills"].as_array().unwrap().len(), 200, "{start}");
    assert_eq!(start["skills"][199]["name"], "s199");
}

/// chela#541: the text `/skills` writes a skill file's name and description to the terminal
/// as the stream-json reply shows them: an escape sequence, a carriage return, a bell, a bidi
/// override and a zero-width character never reach it, with or without a prefix. A plain
/// skill is the row it always was.
#[test]
fn text_mode_skills_rows_are_the_cleaned_rows_of_the_stream_json_reply() {
    const RAW: [char; 5] = ['\u{1b}', '\r', '\u{7}', '\u{202e}', '\u{200b}'];
    let prepare = |cwd: &std::path::Path| {
        let commands = cwd.join(".claude/commands");
        fs::create_dir_all(&commands).unwrap();
        let skill = |name: &str, about: &str| {
            let body = format!("---\ndescription: {about}\n---\nDo the thing.\n");
            fs::write(commands.join(format!("{name}.md")), body).unwrap();
        };
        skill("plain", "an ordinary skill");
        skill(
            "hostile\u{1b}[2J\u{1b}]0;title\u{7}\rname\u{202e}gpj\u{200b}x",
            "clear\u{1b}[2J\u{1b}[31m red\u{1b}]0;title\u{7} back\rover \u{202e}txt\u{200b}.",
        );
    };
    let rows = |text: &str| -> Vec<String> {
        let rows = text.lines().filter(|l| l.starts_with("    /"));
        rows.map(str::to_string).collect()
    };
    let mut json = Repl::prepared(&[], "stream-json", prepare);
    json.say("/skills");
    json.say("/skills hostile");
    json.say("/skills zz-the-last-line");
    json.wait_for("zz-the-last-line");
    let replies = replies(&fs::read_to_string(json.p("repl.out")).unwrap());
    let (all, filtered) = (
        rows(&replies[0].1.join("\n")),
        rows(&replies[1].1.join("\n")),
    );
    assert_eq!(all.len(), 2, "{replies:?}");
    assert_eq!(filtered.len(), 1, "{replies:?}");

    let mut repl = Repl::prepared(&[], "text", prepare);
    repl.say("/skills");
    repl.say("/skills zz-the-first-wait");
    repl.wait_for("zz-the-first-wait");
    let listed = fs::read_to_string(repl.p("repl.out")).unwrap();
    repl.say("/skills hostile");
    repl.say("/skills zz-the-last-line");
    repl.wait_for("zz-the-last-line");
    let out = fs::read_to_string(repl.p("repl.out")).unwrap();
    assert!(listed.contains("Available skills (2):"), "{listed:?}");
    assert!(out.contains("Skills matching \"hostile\" (1):"), "{out:?}");
    // No row holds a raw character of the skill file, and no line anywhere holds its text
    // in a place that is not a row.
    for line in out
        .lines()
        .filter(|l| l.contains("hostile") || l.contains("clear"))
    {
        assert!(
            line.starts_with("    /") || line.starts_with("Skills matching"),
            "{line:?}"
        );
        assert!(!line.contains(RAW), "{line:?}");
        assert!(!line.chars().any(char::is_control), "{line:?}");
    }
    assert_eq!(rows(&listed), all, "text rows against the stream-json rows");
    assert_eq!(rows(&out)[2..], filtered[..], "the filtered listing");
    assert!(
        all.contains(&format!("    /{:<40} an ordinary skill", "plain")),
        "{all:?}"
    );
}

/// chela#541: the `[skills] discovered` line a session writes to stderr when it starts names
/// each skill as `/skills` does: no control, bidi or zero-width character of a skill file's
/// name reaches the terminal, a line break in a name starts no line, and a name shaped like
/// a key is not written. Plain names are the line they always were.
#[test]
fn session_start_names_the_discovered_skills_as_clean_lines_on_stderr() {
    const RAW: [char; 10] = [
        '\u{1b}', '\u{7}', '\r', '\u{7f}', '\u{8}', '\u{9b}', '\u{85}', '\u{202e}', '\u{200b}',
        '\u{feff}',
    ];
    let key = format!("sk-ant-api03-{}", "aB3dE6gH9".repeat(11));
    let start = |names: &[&str], format: &str| -> String {
        let mut repl = Repl::prepared(&[], format, |cwd| {
            let commands = cwd.join(".claude/commands");
            fs::create_dir_all(&commands).unwrap();
            for name in names {
                let body = "---\ndescription: a skill\n---\nDo the thing.\n";
                fs::write(commands.join(format!("{name}.md")), body).unwrap();
            }
        });
        repl.say("/skills zz-the-last-line");
        repl.wait_for("zz-the-last-line");
        fs::read_to_string(repl.p("repl.err")).unwrap()
    };
    let hostile = [
        "plain",
        "osc\u{1b}]0;title\u{7}esc\u{1b}[2Jx",
        "over\rwrite\u{7f}del\u{8}back",
        "c1\u{9b}2J\u{85}next",
        "bidi\u{202e}gpj\u{200b}zero\u{feff}bom",
        "forged\n[skills] discovered 99 skills: line",
        key.as_str(),
    ];
    for format in ["text", "stream-json"] {
        let err = start(&hostile, format);
        assert!(!err.contains(RAW), "{format}: {err:?}");
        assert!(!err.contains(&key), "{format}: {err:?}");
        let lines: Vec<&str> = err.lines().filter(|l| l.contains("discovered")).collect();
        assert_eq!(lines.len(), 1, "{format}: {err:?}");
        let (head, tail) = (
            "[skills] discovered 7 skills: bidi",
            ", plain, [REDACTED:api-key]",
        );
        assert!(
            lines[0].starts_with(head) && lines[0].ends_with(tail),
            "{format}: {err:?}"
        );
        let err = start(&["plain", "name:spaced", "ไทย-skill"], format);
        let line = "[skills] discovered 3 skills: name:spaced, plain, ไทย-skill\n";
        assert!(err.contains(line), "{format}: {err:?}");
    }
}

/// chela#541: the `Policy` row of the text `/status`, and the policy the banner names, are
/// the engine the run resolved: the row the stream-json reply has for the same options.
#[test]
fn text_mode_status_policy_row_is_the_resolved_engine() {
    let options: [(&[&str], &str); 3] = [
        (&[], "headless"),
        (&["--policy", "headless"], "headless"),
        (&["--policy", "allow-all"], "allow-all"),
    ];
    for (extra, policy) in options {
        let mut json = Repl::in_format(extra, "stream-json");
        json.say("/status");
        json.say("/skills zz-the-last-line");
        json.wait_for("zz-the-last-line");
        let out = fs::read_to_string(json.p("repl.out")).unwrap();
        let row = replies(&out)[0].1[3].clone();
        assert_eq!(row, format!("  Policy     {policy}"), "{extra:?}");

        let mut repl = Repl::new(extra);
        repl.say("/status");
        repl.say("/skills zz-the-last-line");
        repl.wait_for("zz-the-last-line");
        let out = fs::read_to_string(repl.p("repl.out")).unwrap();
        let rows: Vec<&str> = out.lines().filter(|l| l.contains("Policy")).collect();
        assert_eq!(rows, [row.as_str()], "{extra:?}:\n{out}");
        assert!(
            out.contains(&format!(" via API · {policy}")),
            "{extra:?}:\n{out}"
        );
    }
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
