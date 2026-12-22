//! chela#41: shared by the `session_root_*` test binaries. Each binary pins the session
//! root once (the pin is process-wide), then drives every file tool through a
//! `ConfinementContext`. Not a test target itself.
#![cfg(unix)]
#![allow(dead_code)]

use std::io::ErrorKind;
use std::path::PathBuf;

use chela_tools::file_ops::{
    edit_file_with_ctx, glob_search_with_ctx, grep_search_with_ctx,
    read_file_fingerprinted_with_ctx, write_file_with_ctx, ConfinementContext, GrepSearchInput,
};
use chela_tools::install_session_root;

/// Embedded in the workspace path: it must never reach a refusal.
pub const MARK: &str = "ROOTMARK4141";

/// The one fixed refusal text; asserted exactly.
pub const FIXED: &str = "the session root was renamed, replaced or removed after it was pinned";

/// Content of the sentinel planted in a swapped-in directory. It contains "hello" so a
/// stray edit of `hello` would change it.
pub const SENTINEL: &str = "stand-in hello\n";

/// Cleans up the temp tree and leaves the cwd even when an assertion fails.
pub struct Scenario {
    pub base: PathBuf,
    pub ws: PathBuf,
}

impl Drop for Scenario {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(std::env::temp_dir());
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

/// A fresh canonical workspace holding `a.txt`, made the cwd and pinned as the session root.
pub fn pinned(label: &str) -> Scenario {
    // Unique per process and per call: no fixed path is shared between test binaries.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base =
        std::env::temp_dir().join(format!("chela-41-{label}-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let ws = base.join(format!("ws-{MARK}"));
    std::fs::create_dir_all(&ws).expect("workspace");
    let ws = ws.canonicalize().expect("canonical workspace");
    std::fs::write(ws.join("a.txt"), "hello\n").expect("seed");
    std::env::set_current_dir(&ws).expect("cwd");
    assert!(install_session_root().expect("pin"), "first pin is taken");
    Scenario { base, ws }
}

impl Scenario {
    pub fn ctx(&self) -> ConfinementContext {
        ConfinementContext::workspace_only().expect("ctx")
    }

    /// Plant a sentinel in the directory now standing at the old root path.
    pub fn plant_sentinel(&self) {
        std::fs::write(self.ws.join("a.txt"), SENTINEL).expect("sentinel");
    }

    /// The swapped-in directory was neither read into a result nor written: only the
    /// sentinel is there, byte for byte (no new file, no `sub/`).
    pub fn assert_standin_untouched(&self) {
        let mut names: Vec<_> = std::fs::read_dir(&self.ws)
            .expect("list the stand-in")
            .map(|e| e.expect("entry").file_name())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![std::ffi::OsString::from("a.txt")],
            "stand-in changed"
        );
        let bytes = std::fs::read(self.ws.join("a.txt")).expect("sentinel");
        assert_eq!(bytes, SENTINEL.as_bytes(), "the sentinel was written");
    }
}

fn refused(what: &str, result: Result<(), std::io::Error>) {
    let error = result.expect_err(what);
    assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{what}: {error}");
    let text = error.to_string();
    assert_eq!(text, FIXED, "{what}");
    assert!(!text.contains(MARK), "{what} names the root: {text}");
}

/// Every file tool refuses with the fixed reason.
pub fn assert_all_refused(ctx: &ConfinementContext) {
    refused(
        "read",
        read_file_fingerprinted_with_ctx("a.txt", None, None, ctx).map(|_| ()),
    );
    refused(
        "write existing",
        write_file_with_ctx("a.txt", "x", ctx).map(|_| ()),
    );
    refused(
        "write new",
        write_file_with_ctx("sub/new.txt", "x", ctx).map(|_| ()),
    );
    refused(
        "edit",
        edit_file_with_ctx("a.txt", "hello", "bye", false, ctx).map(|_| ()),
    );
    let grep: GrepSearchInput =
        serde_json::from_value(serde_json::json!({ "pattern": "hello" })).expect("grep input");
    refused("grep", grep_search_with_ctx(&grep, ctx).map(|_| ()));
    refused(
        "glob",
        glob_search_with_ctx("*.txt", None, ctx, None).map(|_| ()),
    );
}
