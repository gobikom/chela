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

/// True when `-h` / `--help` comes before anything chela-tui does not own, so chela-tui's
/// own help wins, on a terminal or not. Past the first argument that is chela's, `-h` is
/// chela's (the same rule as the pass-through in `parse_args`).
pub fn wants_help(argv: &[String]) -> bool {
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => return true,
            "--plain" => {}
            "--replay" | "--delay-ms" | "--sara-am" => {
                it.next();
            }
            _ => return false,
        }
    }
    false
}

/// A chela-tui option typed with `=` (`--sara-am=off`), before the first `--`: chela knows
/// no such option, so it would only end the session. Returns the argument to refuse.
pub fn mistyped_option(argv: &[String]) -> Option<&str> {
    let head = argv.iter().take_while(|a| *a != "--");
    let own = ["--plain", "--replay", "--delay-ms", "--sara-am"];
    head.map(String::as_str).find(|a| {
        own.iter()
            .any(|o| a.strip_prefix(o).is_some_and(|r| r.starts_with('=')))
    })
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
    fn own_help_wins_before_the_first_chela_argument() {
        for yes in [
            &["-h"][..],
            &["--help"],
            &["--plain", "-h"],
            &["--sara-am", "off", "--help"],
        ] {
            assert!(wants_help(&v(yes)), "{yes:?}");
        }
        for no in [
            &["--model", "m", "-h"][..],
            &["--", "-h"],
            &["--sara-am", "-h"],
            &[],
        ] {
            assert!(!wants_help(&v(no)), "{no:?}");
        }
    }

    #[test]
    fn an_option_typed_with_equals_is_named_not_passed_on() {
        assert_eq!(
            mistyped_option(&v(&["--sara-am=off"])),
            Some("--sara-am=off")
        );
        assert_eq!(
            mistyped_option(&v(&["--model", "m", "--replay=f"])),
            Some("--replay=f")
        );
        assert_eq!(mistyped_option(&v(&["--model=m", "--", "--plain=x"])), None);
        assert_eq!(mistyped_option(&v(&["--plain", "--sara-am", "off"])), None);
    }

    #[test]
    fn replay_without_plain_stays_in_the_tui_even_without_a_tty() {
        assert!(plain_args(&v(&["--replay", "f.jsonl"]), false).is_none());
    }
}
