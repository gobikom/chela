//! AC-651-E: `--plain` and no-TTY hand over to `chela --interactive` with the same
//! arguments, and the TUI writes nothing before that.
#![cfg(unix)]

use std::process::{Command, Output};

/// Run chela-tui against a fake `chela` that echoes its argv (and exits with `code`).
fn run_with_fake_chela(tag: &str, args: &[&str], code: i32) -> Output {
    let dir = std::env::temp_dir().join(format!("chela-tui-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fake = dir.join("chela");
    exec_support::write_executable(&fake, format!("#!/bin/sh\necho \"ARGV:$*\"\nexit {code}\n"));
    let out = Command::new(env!("CARGO_BIN_EXE_chela-tui"))
        .args(args)
        .env("CHELA_BIN", &fake)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    out
}

#[test]
fn plain_execs_fake_chela_with_same_args_and_no_tui_bytes() {
    let out = run_with_fake_chela("plain", &["--plain", "--model", "m"], 0);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ARGV:--interactive --model m\n"
    );
    assert!(out.stderr.is_empty());
}

#[test]
fn separator_is_consumed_and_chelas_exit_code_propagates() {
    let out = run_with_fake_chela("sep", &["--plain", "--", "--model", "m"], 3);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ARGV:--interactive --model m\n"
    );
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn missing_binary_names_it_and_exits_127() {
    let out = Command::new(env!("CARGO_BIN_EXE_chela-tui"))
        .arg("--plain")
        .env("CHELA_BIN", "/nonexistent/chela-651")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(127));
    assert!(String::from_utf8_lossy(&out.stderr).contains("/nonexistent/chela-651"));
}

#[test]
fn own_help_wins_even_when_stdout_is_a_pipe() {
    let out = run_with_fake_chela("help", &["-h"], 0);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.starts_with("usage: chela-tui"), "{text}");
    assert!(!text.contains("ARGV:") && out.status.success());
    // After a chela option, -h is chela's.
    let out = run_with_fake_chela("help2", &["--model", "m", "-h"], 0);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ARGV:--interactive --model m -h\n"
    );
}

#[test]
fn a_mistyped_own_option_is_refused_on_the_terminal_not_passed_on() {
    let out = run_with_fake_chela("typo", &["--sara-am=off", "--model", "m"], 0);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(
        err.contains("unknown option `--sara-am=off`") && err.contains("did you mean `--sara-am`"),
        "{err}"
    );
    assert!(out.stdout.is_empty());
    // Letters added to an own name are refused too; past the first chela argument it is chela's.
    let out = run_with_fake_chela("typo2", &["--plain", "--sara-amm", "off"], 0);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("did you mean `--sara-am`"));
    let out = run_with_fake_chela("late", &["--model", "m", "--sara-am", "off"], 0);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ARGV:--interactive --model m --sara-am off\n"
    );
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
