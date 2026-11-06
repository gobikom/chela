//! `--plain` / no-TTY passthrough (AC-651-E): hand the terminal to the installed
//! `chela --interactive` with the same arguments. Nothing is written before the exec.

/// Arguments for `chela --interactive` when the plain REPL must run, else `None`.
/// Invariant: the arguments after the first `--` reach chela verbatim (the `--` itself is
/// consumed, as in the TUI path); `--plain` is recognised only before it; before it the
/// TUI-only flags (`--sara-am`, `--delay-ms`, `--replay`, each with its value) are dropped.
/// Everything else before `--` is forwarded in order.
pub fn plain_args(argv: &[String], tty: bool) -> Option<Vec<String>> {
    let (head, tail) = match argv.iter().position(|a| a == "--") {
        Some(i) => (&argv[..i], &argv[i + 1..]),
        None => (argv, &argv[argv.len()..]),
    };
    let explicit = head.iter().any(|a| a == "--plain");
    // A replay has no plain equivalent: without --plain it stays in the TUI path.
    let replay = head.iter().any(|a| a == "--replay");
    if !explicit && (tty || replay) {
        return None;
    }
    let mut out = vec!["--interactive".to_string()];
    let mut it = head.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--plain" => {}
            "--replay" | "--delay-ms" | "--sara-am" => {
                it.next();
            }
            other => out.push(other.to_string()),
        }
    }
    out.extend(tail.iter().cloned());
    Some(out)
}

pub fn chela_bin() -> String {
    std::env::var("CHELA_BIN").unwrap_or_else(|_| "chela".into())
}

/// Replace this process with chela (Unix); returns only on failure. Elsewhere the child
/// is run to completion and its exit code is propagated.
#[cfg(unix)]
pub fn exec_chela(args: &[String]) -> std::io::Error {
    use std::os::unix::process::CommandExt;
    std::process::Command::new(chela_bin()).args(args).exec()
}

#[cfg(not(unix))]
pub fn exec_chela(args: &[String]) -> std::io::Error {
    match std::process::Command::new(chela_bin()).args(args).status() {
        Ok(s) => std::process::exit(s.code().unwrap_or(1)),
        Err(e) => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn plain_flag_execs_interactive_with_same_args() {
        let got = plain_args(&v(&["--plain", "--model", "m", "-p"]), true).unwrap();
        assert_eq!(got, v(&["--interactive", "--model", "m", "-p"]));
    }

    #[test]
    fn no_tty_execs_even_without_the_flag() {
        let got = plain_args(&v(&["--model", "m"]), false).unwrap();
        assert_eq!(got, v(&["--interactive", "--model", "m"]));
    }

    #[test]
    fn tty_without_flag_stays_in_the_tui() {
        assert!(plain_args(&v(&["--model", "m"]), true).is_none());
    }

    #[test]
    fn separator_is_consumed_and_the_tail_is_verbatim() {
        let got = plain_args(&v(&["--plain", "--", "--model", "m"]), true).unwrap();
        assert_eq!(got, v(&["--interactive", "--model", "m"]));
        let got = plain_args(&v(&["--", "--model", "m"]), false).unwrap();
        assert_eq!(got, v(&["--interactive", "--model", "m"]));
    }

    #[test]
    fn plain_after_the_separator_is_chelas_argument() {
        assert!(plain_args(&v(&["--", "--plain"]), true).is_none());
        let got = plain_args(&v(&["--", "--system-prompt", "--plain"]), false).unwrap();
        assert_eq!(got, v(&["--interactive", "--system-prompt", "--plain"]));
    }

    #[test]
    fn tui_only_flags_are_not_forwarded() {
        let got = plain_args(
            &v(&["--sara-am", "off", "--plain", "--delay-ms", "5"]),
            true,
        )
        .unwrap();
        assert_eq!(got, v(&["--interactive"]));
    }

    #[test]
    fn replay_without_plain_stays_in_the_tui_even_without_a_tty() {
        assert!(plain_args(&v(&["--replay", "f.jsonl"]), false).is_none());
    }
}
