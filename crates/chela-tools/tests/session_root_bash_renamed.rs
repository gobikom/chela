//! chela#41: bash refuses once the pinned session root is renamed away.
//! monitor_start has its own binary: session_root_monitor_renamed.rs.
#![cfg(unix)]
mod session_root_support;
use chela_tools::bash::{execute_bash, BashCommandInput};
use session_root_support::{pinned, FIXED, MARK};

pub fn input(command: &str) -> BashCommandInput {
    serde_json::from_value(serde_json::json!({ "command": command })).expect("input")
}

#[test]
fn bash_refuses_after_the_session_root_is_renamed() {
    let s = pinned("bash-renamed");
    std::fs::rename(&s.ws, s.base.join("away")).expect("rename the root");
    let error = execute_bash(input("touch ran")).expect_err("must refuse");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), FIXED);
    assert!(!error.to_string().contains(MARK));
    assert!(!s.base.join("away").join("ran").exists(), "the command ran");
}
