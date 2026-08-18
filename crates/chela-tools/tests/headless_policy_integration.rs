//! chela#103 M1b AC9/AC10, end to end: `HeadlessPolicy` wired through the REAL
//! `ChelaToolExecutor` (not a stub), against a real file on a real scratch workspace.
//!
//! `crates/chela-policy/src/lib.rs` unit-tests the decision logic in isolation; this proves
//! the wiring — that a `bash` call denied by L1 never reaches the real tool executor, and
//! that `read_file` on an unrelated path is untouched by any of it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use chela_context::ContentBlock;
use chela_kernel::{
    ApiClient, ApiRequest, AssistantEvent, ConversationRuntime, RuntimeError, Session,
    StreamOutcome,
};
use chela_policy::{HeadlessPolicy, PolicyContext, PolicyEngine};
use chela_tools::{chela_tool_specs, ChelaToolExecutor};

// ---- workspace plumbing (same shape as tool_loop.rs — cwd is process-global) -------------

fn cwd_lock() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn temp_workspace(label: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time should move forward")
        .as_nanos();
    // Emphatically NOT inside the repository — see tool_loop.rs's fixture-directory note.
    let path = std::env::temp_dir().join(format!("chela-headless-policy-{label}-{unique}"));
    std::fs::create_dir_all(&path).expect("create scratch workspace");
    path.canonicalize().expect("canonical scratch workspace")
}

struct CwdGuard {
    previous: PathBuf,
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.previous);
    }
}

fn with_workspace<T>(label: &str, body: impl FnOnce(&Path) -> T) -> T {
    let _guard = cwd_lock();
    let workspace = temp_workspace(label);
    let previous = std::env::current_dir().expect("cwd");
    std::env::set_current_dir(&workspace).expect("enter scratch workspace");
    let cwd_guard = CwdGuard { previous };

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(&workspace)));

    drop(cwd_guard);
    let _ = std::fs::remove_dir_all(&workspace);
    match result {
        Ok(outcome) => outcome,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// Offers one tool call, then gives up — a policy decision or a real tool result should both
/// settle these tests in a single round.
struct OneShotToolCall {
    tool_name: &'static str,
    input: String,
    asked: bool,
}

impl ApiClient for OneShotToolCall {
    fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
        if self.asked {
            return Ok(StreamOutcome {
                events: vec![
                    AssistantEvent::TextDelta("stop".to_string()),
                    AssistantEvent::MessageStop,
                ],
                provider_finished: true,
            });
        }
        self.asked = true;
        Ok(StreamOutcome {
            events: vec![
                AssistantEvent::ToolUse {
                    id: "tool-1".to_string(),
                    name: self.tool_name.to_string(),
                    input: self.input.clone(),
                },
                AssistantEvent::MessageStop,
            ],
            provider_finished: true,
        })
    }
}

fn allowed_tools() -> BTreeSet<String> {
    chela_tool_specs()
        .iter()
        .map(|spec| spec.name.to_string())
        .collect()
}

#[test]
fn ac9_bash_reading_a_real_credential_file_is_denied_end_to_end() {
    with_workspace("ac9-bash-denied", |workspace| {
        let credential_path = workspace.join("credentials.json");
        std::fs::write(&credential_path, r#"{"oauth":{}}"#).expect("seed credential file");

        // Realistic shape: credentials present, chela's own confinement not active (the
        // shipping default per chela_tools::sandbox) — L1 must fire.
        let ctx = PolicyContext {
            has_credentials: true,
            confinement_active: false,
            credential_paths: [credential_path.clone()].into_iter().collect(),
            cwd: workspace.to_path_buf(),
            ..PolicyContext::default()
        };

        let mut runtime = ConversationRuntime::new(
            Session::new(),
            OneShotToolCall {
                tool_name: "bash",
                input: serde_json::json!({"command": format!("cat {}", credential_path.display())})
                    .to_string(),
                asked: false,
            },
            ChelaToolExecutor::new().with_allowed_tools(allowed_tools()),
            Box::new(HeadlessPolicy) as Box<dyn PolicyEngine>,
            vec!["integration test".to_string()],
        )
        .with_policy_context(ctx)
        .with_max_iterations(4);

        let error = runtime
            .run_turn("read the credential file")
            .expect_err("a real credential read must be denied, not executed");
        assert_eq!(error.policy_id(), Some("headless.bash-capability"));

        // Not "not reported" — actually unreadable, still on disk untouched by the test.
        let contents = std::fs::read_to_string(&credential_path).expect("file still exists");
        assert_eq!(contents, r#"{"oauth":{}}"#);
    });
}

#[test]
fn ac10_read_file_on_a_non_credential_path_is_allowed_end_to_end() {
    with_workspace("ac10-read-file-allowed", |workspace| {
        std::fs::write(workspace.join("notes.txt"), "hello from the workspace\n")
            .expect("seed notes.txt");

        // A credential path elsewhere entirely — read_file must be unaffected by it: it is
        // confined structurally by file_ops::normalize_path, independent of any policy engine.
        let ctx = PolicyContext {
            has_credentials: true,
            confinement_active: false,
            credential_paths: [PathBuf::from("/fake/home/.chela/credentials.json")]
                .into_iter()
                .collect(),
            cwd: workspace.to_path_buf(),
            ..PolicyContext::default()
        };

        let mut runtime = ConversationRuntime::new(
            Session::new(),
            OneShotToolCall {
                tool_name: "read_file",
                input: serde_json::json!({"path": "notes.txt"}).to_string(),
                asked: false,
            },
            ChelaToolExecutor::new().with_allowed_tools(allowed_tools()),
            Box::new(HeadlessPolicy) as Box<dyn PolicyEngine>,
            vec!["integration test".to_string()],
        )
        .with_policy_context(ctx)
        .with_max_iterations(4);

        let summary = runtime
            .run_turn("read notes.txt")
            .expect("turn should succeed");

        assert_eq!(summary.tool_results.len(), 1);
        assert!(matches!(
            &summary.tool_results[0].blocks[0],
            ContentBlock::ToolResult { is_error: false, output, .. }
                if output.contains("hello from the workspace")
        ));
    });
}
