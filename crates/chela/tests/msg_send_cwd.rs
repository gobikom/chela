//! chela#166 99.3: `chela msg send` refuses an unreadable cwd like list/show/cancel and
//! stores nothing (no raw-path fallback).
#![cfg(unix)]

use std::process::Command;

/// `how`: a cwd that was deleted, or one whose parent is not searchable (so the path no
/// longer canonicalizes, though a cwd can still be read on some platforms).
fn run_from_bad_cwd(home: &std::path::Path, how: &str, args: &str) -> std::process::Output {
    let setup = match how {
        "deleted" => "mkdir gone && cd gone && rmdir ../gone",
        _ => "mkdir -p p/c && cd p/c && chmod 000 ..",
    };
    let script = format!(
        "chmod 755 p 2>/dev/null; rm -rf p gone; {setup} && exec \"$CHELA_BIN\" msg {args}"
    );
    Command::new("sh")
        .args(["-c", &script])
        .current_dir(home)
        .env("CHELA_BIN", env!("CARGO_BIN_EXE_chela"))
        .env("CHELA_HOME", home)
        .env("HOME", home)
        .env_remove("CHELA_AGENT_ID")
        .output()
        .unwrap()
}

#[test]
fn send_from_a_deleted_cwd_fails_and_stores_nothing() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path().canonicalize().unwrap();
    let db = home.join("sessions.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    chela_context::store::ensure_schema(&conn).unwrap();
    drop(conn);
    for how in ["deleted"] {
        for args in ["send --to sa hello", "send --to sa --all-cwd hello"] {
            let out = run_from_bad_cwd(&home, how, args);
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{how} {args}: {err}");
            let want = [
                "cannot read the current directory",
                "cannot resolve the current directory",
            ];
            assert!(want.iter().any(|w| err.contains(*w)), "{how} {args}: {err}");
            assert!(!err.contains("raw path"), "{how} {args}: {err}");
        }
    }
    let _ = std::fs::set_permissions(
        home.join("p"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    );
    let conn = rusqlite::Connection::open(&db).unwrap();
    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM mail_messages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}
