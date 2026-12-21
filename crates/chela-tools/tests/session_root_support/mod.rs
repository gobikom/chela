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

pub struct Scenario {
    pub base: PathBuf,
    pub ws: PathBuf,
}

/// A fresh canonical workspace holding `a.txt`, made the cwd and pinned as the session root.
pub fn pinned(label: &str) -> Scenario {
    let base = std::env::temp_dir().join(format!("chela-41-{label}-{}", std::process::id()));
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

    pub fn finish(self) {
        std::env::set_current_dir(std::env::temp_dir()).expect("leave");
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn refused(what: &str, result: Result<(), std::io::Error>) {
    let error = result.expect_err(what);
    assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{what}: {error}");
    let text = error.to_string();
    assert!(
        text.contains("renamed, replaced or removed"),
        "{what}: {text}"
    );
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
