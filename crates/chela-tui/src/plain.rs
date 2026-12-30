//! `--plain` / no-TTY passthrough (AC-651-E): hand the terminal to the installed
//! `chela --interactive` with the same arguments. Nothing is written before the exec.

/// chela-tui's own options (the first three take no value).
const OWN: [&str; 7] = [
    "--plain",
    "--answer-approvals",
    "--no-answer-approvals",
    "--replay",
    "--delay-ms",
    "--sara-am",
    "--tool-rows",
];

/// How many leading arguments chela-tui owns: its own options (and their values) and
/// `-h`. The first other argument is chela's, and it and everything after it reach
/// chela unchanged; a leading `--` ends the options and is consumed.
fn lead(argv: &[String]) -> usize {
    let mut i = 0;
    while let Some(a) = argv.get(i) {
        match a.as_str() {
            "-h" | "--help" | "--plain" | "--answer-approvals" | "--no-answer-approvals" => i += 1,
            "--replay" | "--delay-ms" | "--sara-am" | "--tool-rows" => i += 2,
            _ => break,
        }
    }
    i.min(argv.len())
}

/// Arguments for `chela --interactive` when the plain REPL must run, else `None`.
/// Invariant: the same rule as the TUI path. Leading chela-tui options and their values
/// are dropped; chela's first argument and the rest reach it verbatim (a leading `--` is consumed).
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

/// The last approval switch among the TUI's own options.
pub fn wants_answers(argv: &[String]) -> Option<bool> {
    argv[..lead(argv)]
        .iter()
        .rev()
        .find_map(|a| match a.as_str() {
            "--answer-approvals" => Some(true),
            "--no-answer-approvals" => Some(false),
            _ => None,
        })
}

/// True when `-h` / `--help` comes before anything chela-tui does not own, so chela-tui's
/// own help wins, on a terminal or not. Past the first argument that is chela's, `-h` is
/// chela's (the same rule as the pass-through in `parse_args`).
pub fn wants_help(argv: &[String]) -> bool {
    let mut i = 0;
    while let Some(a) = argv.get(i) {
        match a.as_str() {
            "-h" | "--help" => return true,
            "--plain" | "--answer-approvals" | "--no-answer-approvals" => i += 1,
            "--replay" | "--delay-ms" | "--sara-am" | "--tool-rows" => i += 2,
            _ => return false,
        }
    }
    false
}

/// An argument that chela-tui must refuse rather than pass to chela (chela would only end the
/// session with `unrecognised argument`): the first one chela is to get when it is a
/// mistyped own option (`--sara-am=off`, `--sara-amm`), or an exact own option written after
/// a chela option (`--model m --plain`), up to a literal `--` (past it everything is chela's).
/// Returns that argument, the own option it names, and whether it came too late.
pub fn mistyped_option(argv: &[String]) -> Option<(&str, &'static str, bool)> {
    let n = lead(argv);
    let first = argv.get(n)?.as_str();
    if let Some(o) = OWN.iter().find(|o| first.starts_with(**o)) {
        return Some((first, *o, false));
    }
    let tail = &argv[n..];
    let tail = &tail[..tail.iter().position(|a| a == "--").unwrap_or(tail.len())];
    tail.iter().find_map(|a| {
        let own = OWN
            .iter()
            .find(|o| a == **o || a.strip_prefix(**o).is_some_and(|r| r.starts_with('=')))?;
        Some((a.as_str(), *own, true))
    })
}

pub fn grouped_tools(argv: &[String]) -> Result<bool, &'static str> {
    let mut args = argv[..lead(argv)].iter();
    let mut grouped = true;
    while let Some(arg) = args.next() {
        if arg == "--tool-rows" {
            grouped = match args.next().map(String::as_str) {
                Some("grouped") => true,
                Some("all") => false,
                _ => return Err("--tool-rows takes all|grouped"),
            };
        } else if OWN[3..].contains(&arg.as_str()) {
            args.next();
        }
    }
    Ok(grouped)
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
    fn tool_rows_is_owned_and_validated_in_plain_mode() {
        assert_eq!(grouped_tools(&[]), Ok(true));
        assert_eq!(grouped_tools(&v(&["--tool-rows", "all"])), Ok(false));
        assert_eq!(grouped_tools(&v(&["--tool-rows", "grouped"])), Ok(true));
        assert_eq!(
            grouped_tools(&v(&["--plain", "--tool-rows", "bad"])),
            Err("--tool-rows takes all|grouped")
        );
        assert!(grouped_tools(&v(&["--tool-rows"])).is_err());
        assert_eq!(
            plain_args(&v(&["--plain", "--tool-rows", "all", "--model", "m"]), true),
            Some(v(&["--interactive", "--model", "m"]))
        );
        assert!(
            mistyped_option(&v(&["--model", "m", "--tool-rows", "all"]))
                .unwrap()
                .2
        );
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
        let bad = |a: &[&str]| {
            mistyped_option(&v(a))
                .filter(|t| !t.2)
                .map(|(b, o, _)| (b.to_string(), o))
        };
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
        // A typo past the first chela argument is not a typo of the first kind.
        assert_eq!(bad(&["--model", "m", "--replays", "f"]), None);
        assert_eq!(bad(&["--", "--plain=x"]), None);
        assert_eq!(bad(&["--plain", "--sara-am", "off", "--model", "m"]), None);
        assert_eq!(bad(&["--sara-am"]), None);
        assert_eq!(bad(&[]), None);
    }

    #[test]
    fn an_exact_own_option_after_a_chela_option_is_refused_unless_past_the_separator() {
        let late = |a: &[&str]| mistyped_option(&v(a)).map(|(b, o, l)| (b.to_string(), o, l));
        let some = |b: &str, o| Some((b.to_string(), o, true));
        assert_eq!(
            late(&["--model", "m", "--plain"]),
            some("--plain", "--plain")
        );
        assert_eq!(
            late(&["--model", "m", "--sara-am", "off"]),
            some("--sara-am", "--sara-am")
        );
        assert_eq!(
            late(&["--model=m", "--plain=x"]),
            some("--plain=x", "--plain")
        );
        assert_eq!(
            late(&["--model", "m", "--replay=f"]),
            some("--replay=f", "--replay")
        );
        assert_eq!(late(&["--model", "m", "--", "--plain"]), None);
        assert_eq!(late(&["--", "--model", "m", "--plain"]), None);
        assert_eq!(late(&["--plain", "--model", "m", "-h"]), None);
    }

    #[test]
    fn replay_without_plain_stays_in_the_tui_even_without_a_tty() {
        assert!(plain_args(&v(&["--replay", "f.jsonl"]), false).is_none());
    }
}
