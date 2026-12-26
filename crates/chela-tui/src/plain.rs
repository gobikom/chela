//! `--plain` / no-TTY passthrough (AC-651-E): hand the terminal to the installed
//! `chela --interactive` with the same arguments. Nothing is written before the exec.

/// chela-tui's own options (`--plain` takes no value, the others take one).
const OWN: [&str; 4] = ["--plain", "--replay", "--delay-ms", "--sara-am"];

/// How many leading arguments chela-tui owns: its own options (and their values) and
/// `-h`. The first other argument is chela's, and it and everything after it reach
/// chela unchanged; a leading `--` ends the options and is consumed.
fn lead(argv: &[String]) -> usize {
    let mut i = 0;
    while let Some(a) = argv.get(i) {
        match a.as_str() {
            "-h" | "--help" | "--plain" => i += 1,
            "--replay" | "--delay-ms" | "--sara-am" => i += 2,
            _ => break,
        }
    }
    i.min(argv.len())
}

/// Arguments for `chela --interactive` when the plain REPL must run, else `None`.
/// Invariant: the same rule as the TUI path. chela-tui's own options (`--plain`, `--sara-am`,
/// `--delay-ms`, `--replay`, each with its value) count only before the first argument that
/// is chela's, and are dropped; that argument and the rest reach chela verbatim (a leading
/// `--` is consumed).
pub fn plain_args(argv: &[String], tty: bool) -> Option<Vec<String>> {
    let n = lead(argv);
    let (head, rest) = argv.split_at(n);
    let rest = rest.strip_prefix(&["--".to_string()]).unwrap_or(rest);
    // A replay has no plain equivalent: without --plain it stays in the TUI path.
    if !head.iter().any(|a| a == "--plain") && (tty || head.iter().any(|a| a == "--replay")) {
        return None;
    }
    let mut out = vec!["--interactive".to_string()];
    out.extend(rest.iter().cloned());
    Some(out)
}

/// True when `-h` / `--help` comes before anything chela-tui does not own, so chela-tui's
/// own help wins, on a terminal or not. Past the first argument that is chela's, `-h` is
/// chela's (the same rule as the pass-through in `parse_args`).
pub fn wants_help(argv: &[String]) -> bool {
    let mut i = 0;
    while let Some(a) = argv.get(i) {
        match a.as_str() {
            "-h" | "--help" => return true,
            "--plain" => i += 1,
            "--replay" | "--delay-ms" | "--sara-am" => i += 2,
            _ => return false,
        }
    }
    false
}

/// The first argument chela is to get, when it is a chela-tui option typed wrongly: with `=`
/// (`--sara-am=off`) or with letters added (`--sara-amm`). chela knows no such option, so it
/// would only end the session. Returns that argument and the option it looks like.
pub fn mistyped_option(argv: &[String]) -> Option<(&str, &'static str)> {
    let first = argv.get(lead(argv))?.as_str();
    OWN.iter()
        .find(|o| first.starts_with(**o))
        .map(|o| (first, *o))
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
    fn tui_only_flags_are_dropped_only_before_the_first_chela_argument() {
        let got = plain_args(
            &v(&["--sara-am", "off", "--plain", "--delay-ms", "5"]),
            true,
        )
        .unwrap();
        assert_eq!(got, v(&["--interactive"]));
        // The TUI path hands everything from the first chela argument to chela, so the
        // plain path does the same (help says so).
        let got = plain_args(&v(&["--plain", "--model", "m", "--sara-am", "off"]), true).unwrap();
        assert_eq!(
            got,
            v(&["--interactive", "--model", "m", "--sara-am", "off"])
        );
        let got = plain_args(&v(&["--model", "m", "--", "x"]), false).unwrap();
        assert_eq!(got, v(&["--interactive", "--model", "m", "--", "x"]));
        assert!(plain_args(&v(&["--model", "m", "--plain"]), true).is_none());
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
    fn a_mistyped_own_option_is_named_not_passed_on() {
        let bad = |a: &[&str]| mistyped_option(&v(a)).map(|(b, o)| (b.to_string(), o));
        let some = |b: &str, o| Some((b.to_string(), o));
        assert_eq!(bad(&["--sara-am=off"]), some("--sara-am=off", "--sara-am"));
        assert_eq!(bad(&["--sara-amm", "off"]), some("--sara-amm", "--sara-am"));
        assert_eq!(
            bad(&["--plain", "--replays", "f"]),
            some("--replays", "--replay")
        );
        assert_eq!(
            bad(&["--delay-ms", "5", "--plain=1"]),
            some("--plain=1", "--plain")
        );
        // Not before the first chela argument, or after `--`: those are chela's.
        assert_eq!(bad(&["--model", "m", "--replay=f"]), None);
        assert_eq!(bad(&["--", "--plain=x"]), None);
        assert_eq!(bad(&["--model=m", "--plain=x"]), None);
        assert_eq!(bad(&["--plain", "--sara-am", "off", "--model", "m"]), None);
        assert_eq!(bad(&["--sara-am"]), None);
        assert_eq!(bad(&[]), None);
    }

    #[test]
    fn replay_without_plain_stays_in_the_tui_even_without_a_tty() {
        assert!(plain_args(&v(&["--replay", "f.jsonl"]), false).is_none());
    }
}
