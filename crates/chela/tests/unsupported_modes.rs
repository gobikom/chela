//! chela#1178 T4: off unix, every mode that needs a tty, signals, fd hardening or unix file
//! modes refuses before doing any work: exit 2 and one stderr line. Compile-checked by the
//! windows-gnu job until `portability.yml` runs it on a Windows host.
#![cfg(not(unix))]

use std::process::Command;

fn refuses(args: &[&str], mode: &str) {
    let out = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(args)
        .output()
        .expect("run chela");
    assert_eq!(out.status.code(), Some(2), "{mode} must exit 2");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!("{mode} is unsupported on this OS (chela#1178 T4)")),
        "{mode}: {stderr}"
    );
    assert!(
        out.stdout.is_empty(),
        "{mode} must not do any work: {:?}",
        out.stdout
    );
}

#[test]
fn interactive_mode_is_refused() {
    refuses(&["--interactive"], "interactive mode");
}

#[test]
fn framed_interactive_mode_is_refused() {
    refuses(
        &["--interactive", "--input-format", "stream-json"],
        "interactive mode",
    );
}

#[test]
fn approval_channel_interactive_mode_is_refused() {
    refuses(
        &[
            "--interactive",
            "--input-format",
            "stream-json",
            "--approval-channel",
        ],
        "interactive mode",
    );
}

#[test]
fn attach_is_refused() {
    refuses(&["--attach", "s1"], "attach");
}

#[test]
fn the_mcp_config_editor_is_refused() {
    refuses(&["mcp", "list"], "mcp");
}

#[test]
fn self_test_is_refused() {
    refuses(&["--self-test"], "self-test");
}
