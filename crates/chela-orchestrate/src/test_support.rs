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
/// write each argument NUL-terminated and end each call with a record separator (RS,
/// `\036`), so a multi-word `-p` value, or one that starts with a newline, stays ONE
/// argument — a whitespace or newline split would hide it.
#[cfg(unix)]
pub(crate) fn argv_calls(path: &Path) -> Vec<Vec<String>> {
    // A call ends with "\0\x1e" (last argument's NUL, then RS), so a newline inside an
    // argument never ends a record and no fixture argument contains RS.
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .split("\0\x1e")
        .filter(|rec| !rec.is_empty())
        .map(|rec| rec.split('\0').map(str::to_string).collect())
        .collect()
}

/// Write an executable fake (chela#384, chela#395): one shared implementation, see
/// `test-support/write_executable.rs`.
#[cfg(unix)]
pub(crate) use crate::exec_support::write_executable;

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
    std::fs::write(&log, "a\0line1\nline2\0\x1eb\0\x1e").unwrap();
    assert_eq!(
        argv_calls(&log),
        vec![
            vec!["a".to_string(), "line1\nline2".to_string()],
            vec!["b".to_string()]
        ]
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// chela#53: an argument that STARTS with a newline (`"\0\n"` in the log) is not a record end.
#[cfg(all(test, unix))]
#[test]
fn argv_calls_keeps_a_leading_newline_argument() {
    let root = fresh_root("decoder-lead");
    let log = root.join("argv");
    std::fs::write(&log, "a\0\nb\0\x1ec\0\x1e").unwrap();
    assert_eq!(
        argv_calls(&log),
        vec![
            vec!["a".to_string(), "\nb".to_string()],
            vec!["c".to_string()]
        ]
    );
    let _ = std::fs::remove_dir_all(&root);
}
