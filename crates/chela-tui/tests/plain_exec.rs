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

/// chela#471: the option needs the terminal UI, so a plain start says it is off and goes on.
#[test]
fn answer_approvals_without_the_terminal_ui_is_told_and_not_passed_on() {
    let args = ["--plain", "--answer-approvals", "--model", "m"];
    let out = run_with_fake_chela("answers", &args, 0);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ARGV:--interactive --model m\n"
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "chela-tui: --answer-approvals is off: it needs the terminal UI\n"
    );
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
    // chela's own value that merely looks like an own name is still chela's after `--`.
    let out = run_with_fake_chela("late", &["--", "--model", "m", "--plain"], 0);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ARGV:--interactive --model m --plain\n"
    );
}

#[test]
fn an_own_option_after_a_chela_option_is_refused_with_where_to_put_it() {
    // Piped (no tty): both repros, plus the `=` form.
    for args in [
        &["--model", "m", "--plain"][..],
        &["--model", "m", "--sara-am", "off"],
        &["--model", "m", "--sara-am=off"],
    ] {
        let out = run_with_fake_chela("later", args, 0);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?} {err}");
        assert!(
            err.contains("put it before chela's options") && out.stdout.is_empty(),
            "{err}"
        );
    }
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}

/// chela#815: off a terminal no sign-in is looked up and a short name is not expanded.
#[test]
fn piped_start_unchanged() {
    let out = run_with_fake_chela("piped", &["sol"], 0);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ARGV:--interactive sol\n"
    );
    assert!(out.stderr.is_empty());
}
