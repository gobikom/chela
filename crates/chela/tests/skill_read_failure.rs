//! chela#834: in JSON/stream-json output mode, a failed `/skill` read must surface as a
//! structured `Event::TaskEnd { exit_reason: "skill_read_failed", .. }` instead of being
//! silently swallowed.
//!
//! The production fix already exists on `main` via PR #833 (AC-A18/AC-A19 in
//! `crates/chela/src/main.rs`'s `/skill` dispatch `Err(e)` arm), but no test anywhere
//! asserted on it. This is that test.
//!
//! The failed read happens before any turn runs (no model call is made on this path), so
//! the skill file only needs to be registered-but-unreadable: `SkillRegistry::discover`
//! stats the file (permission-independent) during startup, then the per-turn
//! `std::fs::read_to_string` denies access deterministically — no mock API server needed.
#![cfg(unix)]

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("chela-834-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["home", "chela-home", "tmp", "cwd/.claude/commands"] {
            std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
        }
        Self(root)
    }

    fn cwd(&self) -> PathBuf {
        self.0.join("cwd")
    }

    fn run(&self, stdin: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(["--interactive", "--output-format", "stream-json"])
            .current_dir(self.cwd())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.0.join("home"))
            .env("CHELA_HOME", self.0.join("chela-home"))
            .env("TMPDIR", self.0.join("tmp"))
            .env("CHELA_MODEL", "claude-opus-5")
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn chela");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(stdin.as_bytes())
            .expect("write stdin");
        child.wait_with_output().expect("wait chela")
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn stream_json_skill_read_failure_emits_task_end_event() {
    let sandbox = Sandbox::new("unreadable");
    let skill_path = sandbox.cwd().join(".claude/commands/broken.md");
    std::fs::write(&skill_path, "---\ndescription: test\n---\nbody").expect("write skill file");
    // Discovery only stats this file (permission-independent); the later per-turn
    // std::fs::read_to_string in main.rs's /skill dispatch is what must fail.
    std::fs::set_permissions(&skill_path, std::fs::Permissions::from_mode(0o000))
        .expect("chmod skill file unreadable");

    let out = sandbox.run("/broken\n");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        stdout.contains(r#""type":"task_end""#),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains(r#""exit_reason":"skill_read_failed""#),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    // main.rs's /skill dispatch Err(e) arm `continue`s the interactive loop rather
    // than setting `final_code` — a failed skill read is reported as a structured
    // task_end event, not a process-level failure, so the REPL exits 0 once stdin
    // closes (matches crates/chela/tests/interactive_signals.rs's status.success()
    // convention after a non-fatal mid-session event).
    assert!(
        out.status.success(),
        "{:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );
}
