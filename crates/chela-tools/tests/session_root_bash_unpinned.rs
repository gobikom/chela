//! chela#41: with no root pinned bash behaves as before (no refusal, plain cwd).
#![cfg(unix)]
use chela_tools::bash::{execute_bash, BashCommandInput};

#[test]
fn bash_is_unchanged_when_no_root_is_pinned() {
    let dir = std::env::temp_dir()
        .join(format!("chela-41-bash-unpinned-{}", std::process::id()))
        .canonicalize()
        .unwrap_or_else(|_| std::env::temp_dir().canonicalize().expect("tmp"));
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).expect("ws");
    let ws = ws.canonicalize().expect("canonical");
    std::env::set_current_dir(&ws).expect("cwd");
    let input: BashCommandInput =
        serde_json::from_value(serde_json::json!({ "command": "pwd -P" })).expect("input");
    let out = execute_bash(input).expect("runs");
    assert_eq!(out.stdout.trim(), ws.to_str().expect("utf8"));
    std::env::set_current_dir(std::env::temp_dir()).ok();
    let _ = std::fs::remove_dir_all(dir);
}
