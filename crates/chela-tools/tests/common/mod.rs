#![allow(dead_code)]
//! Shared helpers for the confined-bash integration tests (chela#887).

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use chela_kernel::{config::SandboxPreset, ToolExecutor};
use chela_tools::{bash::BashCommandOutput, sandbox::SandboxStatus, ChelaToolExecutor};

/// bash reads the process cwd, so the tests share one lock.
pub fn lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("chela887-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir.canonicalize().expect("canonical scratch")
}

/// Run `command` confined and return the sandbox status; `None` when this host cannot confine
/// (skipped, or a failure under `CHELA_REQUIRE_CONFINEMENT`, which also fails on a run error).
///
/// "Under `CHELA_REQUIRE_CONFINEMENT`" means a REQUIRING value — `1`/`true`/`yes`/`on`, or
/// any unrecognized value (strict parse, chela#917: fail closed). An explicit opt-out
/// spelling (`0`/`false`/`no`/`off`) or an unset var lets the tests skip. This helper
/// approximates that with `is_some()` — the parser itself is `pub(crate)`, invisible to
/// integration tests — so a set-but-falsy value turns skips into failures rather than
/// observing the operator's opt-out. CI (ci.yml) sets `1`, the requiring spelling.
pub fn confined(command: &str, extra: serde_json::Value) -> Option<(SandboxStatus, String)> {
    let mut value = serde_json::json!({
        "command": command,
        "dangerouslyDisableSandbox": false,
        "namespaceRestrictions": true,
    });
    value
        .as_object_mut()
        .expect("object")
        .extend(extra.as_object().expect("object").clone());
    let mut executor =
        ChelaToolExecutor::new().with_sandbox_preset(Some(SandboxPreset::WorkspaceWrite));
    confined_with(&mut executor, &value.to_string())
}

/// [`confined`] with a caller-built executor (e.g. one carrying a tmux grant), taking the
/// already-serialized tool input. Same skip/require semantics as [`confined`].
pub fn confined_with(
    executor: &mut ChelaToolExecutor,
    input_json: &str,
) -> Option<(SandboxStatus, String)> {
    let out = confined_output_with(executor, input_json)?;
    let status = out.sandbox_status.expect("checked by confined_output_with");
    Some((status, out.stdout))
}

/// [`confined`], returning the whole tool result (chela#515): a test that has to say WHY a
/// confined call misbehaved needs its stderr and exit note, not only its stdout. Same
/// skip/require semantics; `sandbox_status` is always `Some` and filesystem-active.
pub fn confined_output(command: &str) -> Option<BashCommandOutput> {
    let value = serde_json::json!({
        "command": command,
        "dangerouslyDisableSandbox": false,
        "namespaceRestrictions": true,
    });
    let mut executor =
        ChelaToolExecutor::new().with_sandbox_preset(Some(SandboxPreset::WorkspaceWrite));
    confined_output_with(&mut executor, &value.to_string())
}

fn confined_output_with(
    executor: &mut ChelaToolExecutor,
    input_json: &str,
) -> Option<BashCommandOutput> {
    // Approximation: an unrecognized value is treated as requiring too, matching the
    // runtime parser's fail-closed default; see the doc comment on `confined`.
    let required = std::env::var_os("CHELA_REQUIRE_CONFINEMENT").is_some();
    let out: BashCommandOutput = match executor.execute("bash", input_json) {
        Ok(out) => serde_json::from_str(&out).expect("bash output"),
        Err(error) => {
            assert!(!required, "confined bash run failed: {error}");
            println!("SKIPPED: confined run failed: {error}");
            return None;
        }
    };
    if out
        .sandbox_status
        .as_ref()
        .is_some_and(|s| s.filesystem_active)
    {
        return Some(out);
    }
    assert!(
        !required,
        "CHELA_REQUIRE_CONFINEMENT set but the host cannot confine"
    );
    println!("SKIPPED: host cannot confine");
    None
}

/// Removes the listed paths on drop, so a failed assert or panic leaves nothing behind.
pub struct Cleanup(pub Vec<PathBuf>);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_dir_all(p).or_else(|_| std::fs::remove_file(p));
        }
    }
}

/// Restores an environment variable on drop, so a failed assert leaves the process as found.
pub struct EnvGuard(&'static str, Option<std::ffi::OsString>);
impl EnvGuard {
    pub fn set(name: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
        let old = std::env::var_os(name);
        std::env::set_var(name, value);
        Self(name, old)
    }
}
impl Drop for EnvGuard {
    fn drop(&mut self) {
        match self.1.take() {
            Some(old) => std::env::set_var(self.0, old),
            None => std::env::remove_var(self.0),
        }
    }
}

/// Call 1 plants something in the workspace, call 2 must stay confined: a confined call 2
/// that comes back unconfined is a failure here, never a skip (call 1 proved this host
/// confines).
pub fn confined_twice(first: &str, second: &str) -> Option<String> {
    confined(first, serde_json::json!({}))?;
    let (_, stdout) = confined(second, serde_json::json!({})).expect(
        "call 2 must still be confined: the host confined call 1, so an unconfined call 2 \
         means call 1 changed how the launcher runs",
    );
    Some(stdout)
}
