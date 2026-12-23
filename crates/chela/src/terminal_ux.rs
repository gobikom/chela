//! Terminal ease-of-use: topic help, the short `--help` page (chela#424) and the
//! did-you-mean line after a usage error (chela#426).
//!
//! Every decision is a pure function of explicit inputs (the help text, whether a stream is
//! a terminal), so it is unit-testable without a terminal. A piped or scripted invocation
//! sees the same bytes as before; only a person at a terminal gets the shorter page.

/// The topics `chela help <topic>` accepts, in the order the help lists them.
pub const TOPICS: &str = "commands, options, auth, tools, exit-codes, login-json, all";

/// Printed after the usage text by an explicit `--help`, ahead of the login JSON block.
const PROACTIVE_HELP: &str = "\nPROACTIVE ONE-SHOT:\n    -p <task> --proactive --proactive-max-wall <duration>\n    Use -p - to read stdin. STOP exits 8; the wall limit exits 9.\n";

/// What `--help` prints when stdout is not a terminal: the whole text, byte for byte.
pub fn full_help(usage: &str, login_json: &str) -> String {
    format!("{usage}{PROACTIVE_HELP}{login_json}")
}

/// What `--help` prints in a terminal, and `chela help`. Every command and flag named here
/// is also in the full help (a unit test checks it).
pub const fn short_help() -> &'static str {
    "chela — the lean, learning agent harness

  chela --interactive        chat here, one prompt per line
  chela -p \"<task>\"          run one task and exit
  chela login [codex|grok]   sign in to a subscription
  chela models               list configured models
  chela auth status          show which providers are signed in
  chela sessions search <q>  find an earlier session
  --model <name>             use this model
  --cwd <dir>                work in this directory

More: chela help <topic>
  topics: commands, options, auth, tools, exit-codes, login-json, all
"
}

/// Section headers of `USAGE`, in order. A topic runs from its header to the next one.
const HEADERS: [&str; 5] = ["USAGE:", "OPTIONS:", "AUTH:", "TOOLS:", "EXIT CODES:"];

/// The text of `chela help [topic]`. `None` is the short page. An unknown topic, or a help
/// text whose headers no longer match, is an `Err` carrying the one line to print.
pub fn help_topic(topic: Option<&str>, usage: &str, login_json: &str) -> Result<String, String> {
    let Some(topic) = topic else {
        return Ok(short_help().to_string());
    };
    let index = match topic {
        "commands" => 0,
        "options" => 1,
        "auth" => 2,
        "tools" => 3,
        "exit-codes" => 4,
        "login-json" => return Ok(login_json.trim_start_matches('\n').to_string()),
        "all" => return Ok(full_help(usage, login_json)),
        other => return Err(format!("unknown help topic {other}; topics: {TOPICS}")),
    };
    let start = header_at(usage, HEADERS[index])?;
    let end = match HEADERS.get(index + 1) {
        Some(next) => header_at(usage, next)?,
        None => usage.len(),
    };
    Ok(format!("{}\n", usage[start..end].trim_end()))
}

/// Byte offset of a section header that starts a line, or an `Err` naming it.
fn header_at(usage: &str, header: &str) -> Result<usize, String> {
    usage
        .find(&format!("\n{header}\n"))
        .map(|at| at + 1)
        .ok_or_else(|| format!("help section {header} is missing from the help text"))
}

/// The reason the parser gives for a flag or command it does not know. The parser keeps the
/// literal (the chela-kernel flag-drift test scans for it); a unit test pins the two together.
pub const UNRECOGNISED: &str = "unrecognised argument: ";

/// What a usage error writes to stderr. Not a terminal: the reason, a blank line and the
/// full help, exactly as before. A terminal: the reason, a `did you mean` line when one
/// known flag or command is close, and one line pointing to `chela help`.
pub fn usage_report(message: &str, usage: &str, stderr_tty: bool) -> String {
    if !stderr_tty {
        return format!("chela: {message}\n\n{usage}");
    }
    let mut report = format!("chela: {message}\n");
    if let Some(candidate) = suggest(message, usage) {
        report.push_str(&format!("  did you mean {candidate}?\n"));
    }
    report.push_str("  run `chela help` for the commands, `chela help options` for every flag\n");
    report
}

/// The known flag or command nearest to the one a parse error rejected, read from the help
/// text so there is no second list to keep in step. `None` when the message is not an
/// unrecognised argument, nothing is close, or two candidates are equally close.
pub fn suggest(message: &str, usage: &str) -> Option<String> {
    let token = message.strip_prefix(UNRECOGNISED)?;
    if token.len() < 3 || token.len() > 64 || token.contains(char::is_whitespace) {
        return None;
    }
    let known = candidates(usage);
    if known.iter().any(|candidate| candidate == token) {
        return None;
    }
    let mut longer = known
        .iter()
        .filter(|candidate| candidate.starts_with(token));
    if let (Some(only), None) = (longer.next(), longer.next()) {
        return Some(only.clone());
    }
    let near = |candidate: &String| distance(token, candidate);
    let best = known.iter().map(near).min()?;
    let mut closest = known.iter().filter(|candidate| near(candidate) == best);
    match (closest.next(), closest.next()) {
        (Some(only), None) if best <= 2 && best * 2 < token.chars().count() => Some(only.clone()),
        _ => None,
    }
}

/// Every `--flag` in the help text, and the word after `    chela ` at the start of a line.
fn candidates(usage: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut keep = |word: &str| {
        if !found.iter().any(|known| known == word) {
            found.push(word.to_string());
        }
    };
    for piece in usage.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')) {
        let name = piece.trim_start_matches('-');
        let is_flag = piece.len() - name.len() == 2
            && !piece.ends_with('-')
            && name.starts_with(|c: char| c.is_ascii_lowercase());
        if is_flag {
            keep(piece);
        }
    }
    for line in usage.lines() {
        let Some(rest) = line.strip_prefix("    chela ") else {
            continue;
        };
        let word: String = rest.chars().take_while(char::is_ascii_lowercase).collect();
        if !word.is_empty() && rest[word.len()..].starts_with(|c: char| !c.is_ascii_alphanumeric())
        {
            keep(&word);
        }
    }
    found
}

/// Damerau-Levenshtein distance (adjacent swaps count one), optimal string alignment form.
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut rows = vec![(0..=b.len()).collect::<Vec<usize>>()];
    for i in 1..=a.len() {
        let mut row = vec![i];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (rows[i - 1][j] + 1)
                .min(row[j - 1] + 1)
                .min(rows[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(rows[i - 2][j - 2] + 1);
            }
            row.push(best);
        }
        rows.push(row);
    }
    rows[a.len()][b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGIN_JSON: &str = crate::LOGIN_JSON_HELP;
    const USAGE: &str = crate::USAGE;
    const TOPIC_NAMES: [&str; 7] = [
        "commands",
        "options",
        "auth",
        "tools",
        "exit-codes",
        "login-json",
        "all",
    ];

    fn topic(name: &str) -> String {
        help_topic(Some(name), USAGE, LOGIN_JSON).expect("known topic")
    }

    /// V4: the short page is short and names only commands and flags the full help has.
    #[test]
    fn short_help_is_short_and_names_only_real_commands_and_flags() {
        let page = short_help();
        assert!(page.lines().count() <= 16, "{page}");
        for line in page.lines() {
            let mut words = line.split_whitespace().peekable();
            while let Some(word) = words.next() {
                if word == "chela" {
                    let next = words.peek().copied().unwrap_or("");
                    let command: String =
                        next.chars().take_while(char::is_ascii_alphabetic).collect();
                    if !command.is_empty() && !next.starts_with('"') {
                        assert!(
                            USAGE.contains(&format!("chela {command}")),
                            "short page names `chela {command}` which USAGE lacks"
                        );
                    }
                }
                if word.starts_with("--") {
                    assert!(
                        USAGE.contains(word),
                        "short page names {word} which USAGE lacks"
                    );
                }
            }
        }
        assert!(page.contains("-p"), "{page}");
        assert!(USAGE.contains("chela -p <task>"));
    }

    /// V6: every topic resolves to a non-empty section; a renamed header would fail here.
    #[test]
    fn every_topic_is_non_empty_and_starts_at_its_own_header() {
        for (name, header) in [
            ("commands", "USAGE:"),
            ("options", "OPTIONS:"),
            ("auth", "AUTH:"),
            ("tools", "TOOLS:"),
            ("exit-codes", "EXIT CODES:"),
        ] {
            let text = topic(name);
            assert!(text.starts_with(&format!("{header}\n")), "{name}: {text}");
            assert!(text.lines().count() > 2, "{name}");
            assert!(text.ends_with('\n') && !text.ends_with("\n\n"), "{name}");
        }
        assert!(topic("login-json").starts_with("LOGIN JSON:\n"));
        for name in TOPIC_NAMES {
            assert!(!topic(name).trim().is_empty(), "{name}");
        }
    }

    #[test]
    fn topics_do_not_leak_into_each_other() {
        let auth = topic("auth");
        assert!(!auth.contains("OPTIONS:") && !auth.contains("TOOLS:"));
        assert!(topic("commands").contains("chela -p <task>"));
        assert!(!topic("commands").contains("OPTIONS:"));
        assert!(topic("exit-codes").contains("101 panic"));
    }

    /// V5 (unit half): `all` is exactly what the piped `--help` printed on main.
    #[test]
    fn all_is_the_legacy_piped_help_byte_for_byte() {
        let legacy = format!(
            "{USAGE}\nPROACTIVE ONE-SHOT:\n    -p <task> --proactive --proactive-max-wall <duration>\n    Use -p - to read stdin. STOP exits 8; the wall limit exits 9.\n{LOGIN_JSON}"
        );
        assert_eq!(topic("all"), legacy);
        assert_eq!(full_help(USAGE, LOGIN_JSON), legacy);
    }

    #[test]
    fn no_topic_is_the_short_page_and_an_unknown_one_lists_the_topics() {
        assert_eq!(help_topic(None, USAGE, LOGIN_JSON).unwrap(), short_help());
        let error = help_topic(Some("nope"), USAGE, LOGIN_JSON).expect_err("unknown");
        assert!(error.contains("unknown help topic nope"), "{error}");
        for name in TOPIC_NAMES {
            assert!(error.contains(name), "{error}");
        }
        assert!(!error.contains('\n'));
    }

    #[test]
    fn a_missing_header_is_an_error_not_an_empty_section() {
        let error = help_topic(Some("auth"), "USAGE:\n    x\n", "").expect_err("no AUTH header");
        assert!(error.contains("AUTH:"), "{error}");
    }

    /// V13: the three internal references are gone; the new command is listed.
    #[test]
    fn usage_has_no_internal_references_and_lists_help() {
        assert!(
            !USAGE.contains("chela#"),
            "internal issue reference left in USAGE"
        );
        assert!(!USAGE.contains("v1 does NOT"));
        assert!(USAGE.contains("chela help [topic]"));
        assert!(
            !USAGE.contains("doctor"),
            "doctor arrives in a later change"
        );
        assert!(!LOGIN_JSON.contains("chela#"));
    }

    /// The parser's literal and the prefix `suggest` strips must stay equal.
    #[test]
    fn the_parser_message_matches_the_suggest_prefix() {
        let args = ["--zzz-not-a-flag".to_string()];
        let mut format = None;
        let error = crate::Cli::parse_with_arm(&args, &mut format, |_, _| Ok(()))
            .expect_err("unknown flag");
        assert_eq!(error, format!("{UNRECOGNISED}--zzz-not-a-flag"));
    }

    fn hint(token: &str) -> Option<String> {
        suggest(&format!("{UNRECOGNISED}{token}"), USAGE)
    }

    /// V7: the nearest known flag or command, nothing when nothing is close.
    #[test]
    fn suggest_names_the_nearest_flag_or_command() {
        assert_eq!(hint("--ouput-format").as_deref(), Some("--output-format"));
        assert_eq!(hint("--modle").as_deref(), Some("--model"));
        assert_eq!(hint("sesions").as_deref(), Some("sessions"));
        assert_eq!(hint("--output").as_deref(), Some("--output-format"));
        assert_eq!(hint("hlep").as_deref(), Some("help"));
        assert_eq!(hint("--zzzzzz"), None);
        assert_eq!(hint("banana"), None);
    }

    #[test]
    fn suggest_declines_when_it_would_guess() {
        // Not an unrecognised argument (a bad value), an empty or odd token, a known flag.
        assert_eq!(suggest("--model needs a value", USAGE), None);
        assert_eq!(suggest("unknown login target \"x\"", USAGE), None);
        assert_eq!(hint(""), None);
        assert_eq!(hint("two words"), None);
        assert_eq!(hint("--model"), None);
        // `--m` starts several flags: no single answer.
        assert_eq!(hint("--m"), None);
    }

    #[test]
    fn candidates_come_from_the_help_text_alone() {
        let known = candidates("    chela foo [--bar-baz] --qux-\n    chela only|x\n");
        assert_eq!(known, ["--bar-baz", "foo", "only"]);
        let all = candidates(USAGE);
        for expected in [
            "--output-format",
            "--model",
            "sessions",
            "orchestrate",
            "help",
        ] {
            assert!(all.iter().any(|c| c == expected), "{expected}");
        }
    }

    #[test]
    fn distance_counts_a_swap_as_one() {
        assert_eq!(distance("model", "modle"), 1);
        assert_eq!(distance("kitten", "sitting"), 3);
        assert_eq!(distance("", "abc"), 3);
    }

    /// V9 (unit half): not a terminal, the report is what `usage_failure` printed on main.
    #[test]
    fn a_piped_usage_error_is_the_legacy_text_byte_for_byte() {
        let message = "unrecognised argument: --ouput-format";
        assert_eq!(
            usage_report(message, USAGE, false),
            format!("chela: {message}\n\n{USAGE}")
        );
        assert!(!usage_report(message, USAGE, false).contains("did you mean"));
    }

    #[test]
    fn a_terminal_usage_error_is_short_and_suggests() {
        let report = usage_report("unrecognised argument: --ouput-format", USAGE, true);
        assert_eq!(
            report,
            "chela: unrecognised argument: --ouput-format\n  did you mean --output-format?\n  run `chela help` for the commands, `chela help options` for every flag\n"
        );
        let plain = usage_report("no arguments given", USAGE, true);
        assert_eq!(plain.lines().count(), 2, "{plain}");
        assert!(!plain.contains("did you mean") && !plain.contains("USAGE:"));
    }

    /// A suggestion is a candidate from the help text, never the rejected token.
    #[test]
    fn the_suggestion_never_repeats_the_rejected_token() {
        let report = usage_report("unrecognised argument: --modle", USAGE, true);
        assert_eq!(report.matches("--modle").count(), 1, "{report}");
    }
}
