//! chela#41: with the pin intact bash runs in the pinned root.
#![cfg(unix)]
mod session_root_support;
use chela_tools::bash::{execute_bash, BashCommandInput};
use session_root_support::pinned;

#[test]
fn bash_runs_in_the_pinned_root_while_it_is_intact() {
    let s = pinned("bash-intact");
    let input: BashCommandInput =
        serde_json::from_value(serde_json::json!({ "command": "pwd -P; cat a.txt" }))
            .expect("input");
    let out = execute_bash(input).expect("runs");
    let mut lines = out.stdout.lines();
    assert_eq!(lines.next(), s.ws.to_str(), "{}", out.stdout);
    assert_eq!(lines.next(), Some("hello"), "{}", out.stdout);
}
