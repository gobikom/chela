//! chela#41: monitor_start refuses once the pinned session root is renamed away, and
//! spawns nothing (an absolute sentinel path proves no command ran anywhere).
#![cfg(unix)]
mod session_root_support;
use chela_kernel::ToolExecutor;
use chela_tools::ChelaToolExecutor;
use session_root_support::{pinned, FIXED, MARK};

#[test]
fn monitor_start_refuses_after_the_session_root_is_renamed() {
    let s = pinned("monitor-renamed");
    let sentinel = s.base.join("sentinel-ran");
    std::fs::rename(&s.ws, s.base.join("away")).expect("rename the root");
    let input = serde_json::json!({
        "command": format!("touch '{}'", sentinel.display()),
        "description": "session root probe",
        "timeoutSecs": 5,
    })
    .to_string();
    let error = ChelaToolExecutor::new()
        .execute("monitor_start", &input)
        .expect_err("must refuse")
        .to_string();
    assert!(
        error.ends_with(&format!("monitor_start: {FIXED}")),
        "{error}"
    );
    assert!(!error.contains(MARK), "{error}");
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(!sentinel.exists(), "the monitor command ran");
}
