//! chela#41: a sandboxed bash call (operator preset) refuses once the pinned session root
//! moved, before the launcher is built or anything is created in the workspace.
#![cfg(unix)]
mod session_root_support;
use chela_kernel::{config::SandboxPreset, ToolExecutor};
use chela_tools::ChelaToolExecutor;
use session_root_support::{pinned, FIXED, MARK};

#[test]
fn sandboxed_bash_refuses_after_the_session_root_is_renamed() {
    let s = pinned("sandbox-renamed");
    let away = s.base.join("away");
    std::fs::rename(&s.ws, &away).expect("rename the root");
    let error = ChelaToolExecutor::new()
        .with_sandbox_preset(Some(SandboxPreset::WorkspaceWrite))
        .execute("bash", r#"{"command":"touch ran"}"#)
        .expect_err("must refuse")
        .to_string();
    assert!(error.contains(FIXED), "{error}");
    assert!(!error.contains(MARK), "{error}");
    assert!(!away.join("ran").exists(), "the command ran");
    assert!(
        !away.join(".sandbox-root").exists(),
        "the launcher prepared dirs"
    );
}
