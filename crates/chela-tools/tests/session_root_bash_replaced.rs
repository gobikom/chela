//! chela#41: bash refuses once the pinned session root is replaced by another directory.
#![cfg(unix)]
mod session_root_support;
use chela_tools::bash::{execute_bash, BashCommandInput};
use session_root_support::{pinned, FIXED};

#[test]
fn bash_refuses_after_the_session_root_is_replaced_by_another_dir() {
    let s = pinned("bash-replaced");
    std::fs::rename(&s.ws, s.base.join("away")).expect("move the root");
    std::fs::create_dir(&s.ws).expect("stand-in");
    s.plant_sentinel();
    let input: BashCommandInput =
        serde_json::from_value(serde_json::json!({ "command": "touch ran; echo x >> a.txt" }))
            .expect("input");
    let error = execute_bash(input).expect_err("must refuse");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), FIXED);
    s.assert_standin_untouched();
}
