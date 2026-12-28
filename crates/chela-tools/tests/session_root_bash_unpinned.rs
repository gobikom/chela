//! chela#41: with no root pinned bash behaves as before (no refusal, plain cwd).
#![cfg(unix)]
use chela_tools::bash::{execute_bash, BashCommandInput};

/// Leaves the directory and removes it, also when an assertion fails.
struct Own(std::path::PathBuf);

impl Drop for Own {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(std::env::temp_dir());
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn bash_is_unchanged_when_no_root_is_pinned() {
    // chela#515: `dir` is this test's own directory and nothing else, because it is removed
    // whole when the test ends, also after a failed assertion.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let name = format!("chela-41-bash-unpinned-{}-{nanos}", std::process::id());
    let dir = std::env::temp_dir().join(name);
    std::fs::create_dir(&dir).expect("a new directory of this test");
    let _own = Own(dir.clone());
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).expect("ws");
    let ws = ws.canonicalize().expect("canonical");
    std::env::set_current_dir(&ws).expect("cwd");
    let input: BashCommandInput =
        serde_json::from_value(serde_json::json!({ "command": "pwd -P" })).expect("input");
    let out = execute_bash(input).expect("runs");
    assert_eq!(out.stdout.trim(), ws.to_str().expect("utf8"));
}
