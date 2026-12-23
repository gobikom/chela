//! Binary-level help contracts (chela#424, chela#426). `cargo test` gives the child pipes, so
//! these pin the not-a-terminal arms: what a program or a script sees.

use std::process::{Command, Output};

fn chela(args: &[&str]) -> Output {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap();
    Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(args)
        .current_dir(&path)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &path)
        .env("CHELA_HOME", &path)
        .env("TMPDIR", &path)
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// The last line of `USAGE`: a usage error that dumps the full help ends with it.
const LAST_USAGE_LINE: &str =
    "non-zero $? is the signal. SQLite row is best-effort (may lag on write failure).\n";

/// V5: piped `--help` is the whole text; the three internal references are gone.
#[test]
fn piped_help_prints_the_full_text() {
    let out = chela(&["--help"]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = text(&out.stdout);
    for marker in [
        "USAGE:",
        "OPTIONS:",
        "AUTH:",
        "TOOLS:",
        "EXIT CODES:",
        "LOGIN JSON:",
    ] {
        assert!(stdout.contains(marker), "missing {marker}");
    }
    assert!(
        stdout.lines().count() > 150,
        "{} lines",
        stdout.lines().count()
    );
    assert!(!stdout.contains("chela#"), "internal reference in help");
    assert!(!stdout.contains("v1 does NOT"));
    assert!(stdout.contains("chela help [topic]"));
    assert!(out.stderr.is_empty());
    let all = chela(&["help", "all"]);
    assert_eq!(all.stdout, out.stdout, "`help all` is the piped --help");
}

/// V6: topics, the short page, an unknown topic, a bad form.
#[test]
fn help_topics_print_one_section_and_a_bad_topic_exits_2() {
    let short = chela(&["help"]);
    assert_eq!(short.status.code(), Some(0));
    let short = text(&short.stdout);
    assert!(
        short.lines().count() <= 16 && short.contains("chela help <topic>"),
        "{short}"
    );
    assert!(!short.contains("OPTIONS:"));

    let auth = chela(&["help", "auth"]);
    assert_eq!(auth.status.code(), Some(0));
    let auth = text(&auth.stdout);
    assert!(auth.starts_with("AUTH:\n"), "{auth}");
    assert!(!auth.contains("OPTIONS:") && !auth.contains("EXIT CODES:"));

    for topic in [
        "commands",
        "options",
        "auth",
        "tools",
        "exit-codes",
        "login-json",
        "all",
    ] {
        let out = chela(&["help", topic]);
        assert_eq!(out.status.code(), Some(0), "{topic}");
        assert!(!out.stdout.is_empty(), "{topic}");
    }

    let unknown = chela(&["help", "nope"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(unknown.stdout.is_empty());
    let stderr = text(&unknown.stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(
        stderr.contains("unknown help topic nope") && stderr.contains("exit-codes"),
        "{stderr}"
    );

    let extra = chela(&["help", "a", "b"]);
    assert_eq!(extra.status.code(), Some(2));
    assert!(extra.stdout.is_empty());
    assert_eq!(text(&extra.stderr).lines().count(), 1);
}

/// `chela help --help` and a prompt that is literally `help` keep their meaning.
#[test]
fn help_flag_wins_and_a_prompt_named_help_is_not_a_command() {
    assert_eq!(chela(&["help", "--help"]).stdout, chela(&["--help"]).stdout);
    let prompt = chela(&["-p", "help", "--model"]);
    assert_eq!(prompt.status.code(), Some(10), "{}", text(&prompt.stderr));
}

/// V3: bare `chela`, piped: the error, the full help on stderr, one error event, exit 10.
#[test]
fn bare_chela_piped_is_unchanged() {
    let out = chela(&[]);
    assert_eq!(out.status.code(), Some(10));
    let stderr = text(&out.stderr);
    assert!(
        stderr.starts_with("chela: no arguments given\n\nchela — the lean"),
        "{stderr}"
    );
    assert!(stderr.ends_with(LAST_USAGE_LINE), "{stderr}");
    let stdout = text(&out.stdout);
    let first = stdout.lines().next().unwrap_or_default();
    assert!(
        first.contains("\"type\":\"error\"") && first.contains("\"code\":\"usage\""),
        "{stdout}"
    );
    assert!(
        first.contains("\"message\":\"no arguments given\""),
        "{stdout}"
    );
}

/// V9: a usage error with stderr piped: reason, blank line, the full help.
#[test]
fn usage_error_piped_still_ends_with_the_full_help() {
    let out = chela(&["--no-such-flag"]);
    assert_eq!(out.status.code(), Some(10));
    let stderr = text(&out.stderr);
    assert!(
        stderr.starts_with("chela: unrecognised argument: --no-such-flag\n\nchela — the lean"),
        "{stderr}"
    );
    assert!(stderr.ends_with(LAST_USAGE_LINE), "{stderr}");
    assert!(!stderr.contains("did you mean"));
    assert!(!stderr.contains("run `chela help`"), "{stderr}");
}

/// V8: piped, an unknown flag with a near match changes nothing a program can read: the
/// error event carries the same message, the exit code is the same, stderr has no hint.
#[test]
fn near_miss_flag_piped_has_the_legacy_message_event_and_exit_code() {
    let out = chela(&["-p", "x", "--ouput-format", "text"]);
    assert_eq!(out.status.code(), Some(10));
    let stdout = text(&out.stdout);
    let first = stdout.lines().next().unwrap_or_default();
    let event: serde_json::Value = serde_json::from_str(first).unwrap();
    assert_eq!(event["type"], "error");
    assert_eq!(event["code"], "usage");
    assert_eq!(event["message"], "unrecognised argument: --ouput-format");
    let stderr = text(&out.stderr);
    assert!(
        stderr.starts_with("chela: unrecognised argument: --ouput-format\n\nchela — the lean"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("did you mean") && !stderr.contains("run `chela help`"),
        "{stderr}"
    );
    assert!(stderr.ends_with(LAST_USAGE_LINE));
}

/// An unknown command takes the same path (a command word is rejected as an argument).
#[test]
fn near_miss_command_piped_is_unchanged() {
    let out = chela(&["sesions", "search", "x"]);
    assert_eq!(out.status.code(), Some(10));
    let stderr = text(&out.stderr);
    assert!(
        stderr.starts_with("chela: unrecognised argument: sesions\n\n"),
        "{stderr}"
    );
    assert!(!stderr.contains("did you mean"));
}
