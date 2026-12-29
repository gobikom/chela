//! chela#166 99.3: `chela msg send` refuses an unresolvable cwd like list/show/cancel and
//! stores nothing (no raw-path fallback).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Restores the mode of a directory on drop so the tempdir can be removed even on panic.
struct Restore(PathBuf);

impl Drop for Restore {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
    }
}

/// Run `chela msg <args>` from a cwd that is deleted (`unsearchable == false`; it fails at
/// `current_dir`) or whose parent is chmod 000 (it reaches `canonical_cwd`: on Linux getcwd
/// still works, on macOS it may fail earlier).
fn run_from_bad_cwd(home: &Path, unsearchable: bool, args: &str) -> std::process::Output {
    let setup = if unsearchable {
        "chmod 755 p 2>/dev/null; rm -rf p; mkdir -p p/c && cd p/c && chmod 000 .."
    } else {
        "rm -rf gone; mkdir gone && cd gone && rmdir ../gone"
    };
    Command::new("sh")
        .args(["-c", &format!("{setup} && exec \"$CHELA_BIN\" msg {args}")])
        .current_dir(home)
        .env("CHELA_BIN", env!("CARGO_BIN_EXE_chela"))
        .env("CHELA_HOME", home)
        .env("HOME", home)
        .env_remove("CHELA_AGENT_ID")
        .output()
        .unwrap()
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

#[test]
fn send_from_a_bad_cwd_fails_and_stores_nothing() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path().canonicalize().unwrap();
    let _restore = Restore(home.join("p"));
    let db = home.join("sessions.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    chela_context::store::ensure_schema(&conn).unwrap();
    conn.execute(
        "INSERT INTO sessions (id, created_at, updated_at, model, cwd, status, parent, \
         migrated_at) VALUES ('sa', 't', 't', 'm', '/cwd-a', 'active', NULL, NULL)",
        [],
    )
    .unwrap();
    drop(conn);
    for unsearchable in [false, true] {
        if unsearchable && is_root() {
            continue; // root ignores the mode bits
        }
        for args in ["send --to sa hello", "send --to sa --all-cwd hello"] {
            let out = run_from_bad_cwd(&home, unsearchable, args);
            let err = String::from_utf8_lossy(&out.stderr);
            let what = format!("unsearchable={unsearchable} {args}: {err}");
            assert_eq!(out.status.code(), Some(1), "{what}");
            let resolve = err.contains("chela msg: cannot resolve the current directory");
            let read = err.contains("chela msg: cannot read the current directory");
            if cfg!(target_os = "linux") && unsearchable {
                assert!(resolve, "{what}");
            } else {
                assert!(resolve || read, "{what}");
            }
            assert!(!err.contains("raw path"), "{what}");
        }
    }
    let conn = rusqlite::Connection::open(&db).unwrap();
    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM mail_messages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

#[test]
fn refused_home_names_the_setting_not_the_internal_path() {
    let home = tempfile::tempdir().unwrap();
    for (args, command) in [
        (&["msg", "list"][..], "msg"),
        (&["tasks", "list"][..], "tasks"),
        (&["orchestrate", "--report", "batch"][..], "orchestrate"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(args)
            .current_dir(home.path())
            .env_clear()
            .env("HOME", home.path())
            .env("CHELA_HOME", "relative")
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{command}: {err}");
        assert!(
            err.contains(&format!(
                "chela {command}: CHELA_HOME must be an absolute path"
            )),
            "{err}"
        );
        assert!(!err.contains(chela_context::store::REFUSED_HOME), "{err}");
    }
}

/// chela#158 87.L2: on a parse error the secrets-loader warning names the command that was
/// run, never `chela sessions` for `tasks`, `msg` or `supervisor`; so does a parsed `msg` run.
#[test]
fn parse_error_secrets_warning_names_its_command() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path().canonicalize().unwrap();
    std::fs::create_dir_all(home.join(".config/chela")).unwrap();
    std::fs::write(home.join(".config/chela/secrets.json"), "{").unwrap();
    let cases = [
        ("sessions", "--no-such-flag-p9b"),
        ("tasks", "--no-such-flag-p9b"),
        ("msg", "--no-such-flag-p9b"),
        ("supervisor", "--no-such-flag-p9b"),
        ("msg", "list"),   // a parsed `chela msg` run loads the redactor itself
        ("tasks", "list"), // and so does a parsed `chela tasks` run (chela#166 mutant P4)
    ];
    for (cmd, arg) in cases {
        let out = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args([cmd, arg])
            .current_dir(&home)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .env("CHELA_HOME", &home)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        let want = format!(
            "chela {cmd}: could not load registered secrets; continuing with pattern scrub"
        );
        assert_eq!(
            err.lines().next(),
            Some(want.as_str()),
            "{cmd} {arg}: {err}"
        );
    }
}
