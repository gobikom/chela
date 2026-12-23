//! Terminal ease-of-use: topic help and the short `--help` page (chela#424).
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
}
