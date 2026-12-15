//! Shared helpers for `chela-orchestrate` unit tests (chela#1398).
//!
//! Test-only: the `#![cfg(test)]` below keeps every line out of the production
//! LOC count (`scripts/loc-count.py` excludes it, so test code is not budgeted).
//! Every helper is `#[cfg(unix)]` because the fakes run as shell scripts.

#![cfg(test)]

#[cfg(unix)]
use std::path::{Path, PathBuf};

#[cfg(unix)]
use crate::supervise::SuperviseArgs;

/// A `SuperviseArgs` for a fake chela binary in `dir`; callers override fields.
#[cfg(unix)]
pub(crate) fn args(bin: &str, dir: &Path) -> SuperviseArgs {
    SuperviseArgs {
        chela_bin: PathBuf::from(bin),
        prompt: "p".to_string(),
        result_dir: dir.to_path_buf(),
        passthrough: Vec::new(),
        budget_max_tokens: None,
        db_path: None,
        chela_home: None,
        continue_from: None,
    }
}

/// The exact argv of every spawn a fake recorded, one vector per spawn. The fakes
/// write each argument NUL-terminated and end each call with a newline, so a
/// multi-word `-p` value stays ONE argument — a whitespace split would hide it.
#[cfg(unix)]
pub(crate) fn argv_calls(path: &Path) -> Vec<Vec<String>> {
    // A call ends with "\0\n" (last argument's NUL, then the newline), so a newline
    // inside an argument never ends a record.
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .split("\0\n")
        .filter(|rec| !rec.is_empty())
        .map(|rec| rec.split('\0').map(str::to_string).collect())
        .collect()
}

/// A fresh per-test directory under the system temp dir.
#[cfg(unix)]
pub(crate) fn fresh_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("chela-1398-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

/// chela#1442: an argument holding a newline stays inside one call record.
#[cfg(all(test, unix))]
#[test]
fn argv_calls_keeps_a_newline_inside_one_argument() {
    let root = fresh_root("decoder");
    let log = root.join("argv");
    std::fs::write(&log, "a\0line1\nline2\0\nb\0\n").unwrap();
    assert_eq!(
        argv_calls(&log),
        vec![
            vec!["a".to_string(), "line1\nline2".to_string()],
            vec!["b".to_string()]
        ]
    );
    let _ = std::fs::remove_dir_all(&root);
}
