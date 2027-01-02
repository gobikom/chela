//! Terminal ease-of-use: topic help, the short `--help` page (chela#424), the
//! did-you-mean line after a usage error (chela#426), what a bare `chela` starts in a
//! terminal (chela#422) and the read-only `chela doctor` report (chela#425).
//!
//! Every decision is a pure function of explicit inputs (the help text, whether a stream is
//! a terminal), so it is unit-testable without a terminal. A piped or scripted invocation
//! sees the same bytes as before; only a person at a terminal gets the shorter page.

/// The topics `chela help <topic>` accepts, in the order the help lists them.
pub const TOPICS: &str = "commands, options, auth, tools, exit-codes, login-json, doctor, all";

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

  chela                      (no arguments) start a chat here
  chela --interactive        chat here, one prompt per line
  chela -p \"<task>\"          run one task and exit
  chela doctor               check sign-in, model and config
  chela login [codex|grok]   sign in to a subscription
  chela models               list configured models (see --pictures in commands help)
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
        "doctor" => return Ok(DOCTOR_HELP.to_string()),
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

/// True when the last `--output-format` in the arguments is `stream-json`, as for the parser.
/// The parser stops at the first bad argument, so after a usage error it may not have got there.
pub fn asks_stream_json(args: &[String]) -> bool {
    let last = args.windows(2).rfind(|pair| pair[0] == "--output-format");
    last.is_some_and(|pair| pair[1] == "stream-json")
}

/// What `chela` starts: the sibling terminal UI (with the chat options to hand it), or the
/// arguments `run_cli` parses.
#[derive(Debug, PartialEq)]
pub enum Launch {
    Tui(std::path::PathBuf, Vec<String>),
    Args(Vec<String>),
}

/// True when the arguments are only chat options, each with a value: `--model`, `--cwd`,
/// `--sandbox` or `--policy`, the value non-empty and not starting with `-`. Lexical only;
/// the parser still decides whether a value is valid.
pub fn chat_options(args: &[String]) -> bool {
    !args.is_empty()
        && args.chunks(2).all(|pair| {
            matches!(
                pair[0].as_str(),
                "--model" | "--cwd" | "--sandbox" | "--policy"
            ) && pair
                .get(1)
                .is_some_and(|v| !v.is_empty() && !v.starts_with('-'))
        })
}

/// The arguments to run, or the terminal UI to start. Only a bare `chela`, or one with
/// nothing but chat options (`chat_options`), with stdin and stdout both terminals changes:
/// any other argument, or a pipe on either side, is left alone.
pub fn startup_args(
    args: Vec<String>,
    stdin_tty: bool,
    stdout_tty: bool,
    sibling: Option<std::path::PathBuf>,
) -> Launch {
    if !(stdin_tty && stdout_tty) || !(args.is_empty() || chat_options(&args)) {
        return Launch::Args(args);
    }
    match sibling {
        Some(path) => Launch::Tui(path, args),
        None => Launch::Args(interactive(args)),
    }
}

fn interactive(mut args: Vec<String>) -> Vec<String> {
    args.insert(0, "--interactive".to_string());
    args
}

const TUI_NAME: &str = if cfg!(windows) {
    "chela-tui.exe"
} else {
    "chela-tui"
};

/// `chela-tui` in the directory of the real file behind `exe`, if it is a file there. No
/// `PATH` lookup: a bare `chela` never starts a program from anywhere else.
pub fn sibling_in(exe: &std::path::Path) -> Option<std::path::PathBuf> {
    let real = exe.canonicalize().ok()?;
    let candidate = real.parent()?.join(TUI_NAME);
    candidate.is_file().then_some(candidate)
}

/// The terminal UI installed next to the running `chela`.
pub fn sibling_tui() -> Option<std::path::PathBuf> {
    sibling_in(&std::env::current_exe().ok()?)
}

/// The arguments `chela` runs with. A bare `chela` in a terminal, or one with only chat
/// options, starts `chela-tui` when it is installed next to this executable (this call then
/// does not return), else gains `--interactive`. If starting `chela-tui` fails, one stderr
/// line says so.
pub fn launch_args() -> Vec<String> {
    use std::io::IsTerminal;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (stdin_tty, stdout_tty) = (
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    );
    let args = crate::start_choice::expand_short(args, stdin_tty, stdout_tty);
    let sibling = if stdin_tty && stdout_tty && (args.is_empty() || chat_options(&args)) {
        sibling_tui()
    } else {
        None
    };
    match startup_args(args, stdin_tty, stdout_tty, sibling) {
        Launch::Args(args) => args,
        Launch::Tui(path, args) => {
            let error = start_tui(&path, &args);
            chela_transport::feprintln!(
                "chela: could not start chela-tui ({}); using the plain prompt",
                error.kind()
            );
            interactive(args)
        }
    }
}

/// Replace this process with the terminal UI, telling it which `chela` to call back and
/// passing the chat options after `--`. Returns only on failure. Off unix the child runs to
/// completion instead.
fn start_tui(path: &std::path::Path, args: &[String]) -> std::io::Error {
    let mut command = std::process::Command::new(path);
    if let Ok(exe) = std::env::current_exe() {
        command.env("CHELA_BIN", exe);
    }
    if !args.is_empty() {
        command.arg("--").args(args);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.exec()
    }
    #[cfg(not(unix))]
    match command.status() {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(error) => error,
    }
}

/// One provider row of the doctor report: label, sign-in state, source label.
pub type DoctorRow<'a> = (&'a str, Option<bool>, &'a str);

/// The config as the doctor reports it: the model, and whether a config file exists.
/// `Err` is a config that did not load; its text is never shown, only which kind it was.
pub type DoctorConfig<'a> = Result<(&'a str, bool), ConfigProblem>;

/// Why the config did not load, as far as the doctor says.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ConfigProblem {
    /// `HOME` is unset or not an absolute path, so no config location can be resolved.
    HomeUnset,
    /// The file or a `CHELA_` setting is unusable.
    Invalid,
}

/// Model-id families chela routes (see `ProviderKind::detect`) plus the short Claude aliases.
const MODEL_FAMILIES: [&str; 14] = [
    "claude-",
    "gpt-",
    "o1-",
    "o3-",
    "o4-",
    "glm-",
    "deepseek-",
    "grok-",
    "chatgpt-codex/",
    "grok-sub/",
    "opencode/",
    "chela/",
    "opus",
    "sonnet",
];

/// The model as shown, by allowlist: only a string shaped like a model id of a family chela
/// routes (at most 64 characters of letters, digits and `._:/-`, no run of 25 or more
/// letters and digits, which is how a pasted key looks). Anything else is `(custom)`, so an
/// opaque value set in the environment or the config is never echoed.
pub fn model_label(raw: &str) -> String {
    let shaped = raw.len() <= 64
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:/-".contains(c))
        && raw
            .split(|c: char| !c.is_ascii_alphanumeric())
            .all(|run| run.len() <= 24)
        && (MODEL_FAMILIES.iter().any(|family| raw.starts_with(family)) || raw == "haiku");
    if shaped {
        chela_transport::scrub::scrub_one_line(raw)
    } else {
        "(custom)".to_string()
    }
}

/// Help for `chela doctor --help`.
const DOCTOR_HELP: &str = "chela doctor: check that chela is ready to run

Prints the config in use, the model and its provider, whether chela-tui is installed, the
sign-in state of each provider, and the next step. It only reads: no file is written, no
network is used, no key or token is shown.
Exit 0: ready. Exit 1: not ready. Exit 2: bad arguments.
`--json` prints version, ready, --approval-channel availability (and why not), and capabilities:
allow_set_model: whether this binary takes --allow-set-model.
allow_chat_commands: whether this binary takes --allow-chat-commands.
prompt_files: whether this binary accepts files on framed prompts.
";

/// Where the config file lives, by name: never the path, so no home directory or user name
/// reaches the report.
pub fn config_label(chela_home_set: bool) -> &'static str {
    if chela_home_set {
        "$CHELA_HOME/config.json"
    } else {
        "~/.chela/config.json"
    }
}

/// The `chela doctor` text and whether chela is ready to run. It names providers, sign-in
/// states, source labels, the model and a config location label, and nothing read from a
/// credential, an environment value or a parse error. `ready` means the config loaded and
/// the model's provider is signed in.
pub fn doctor_report(
    version: &str,
    rows: &[DoctorRow<'_>],
    config: DoctorConfig<'_>,
    config_at: &str,
    model_provider: &str,
    tui: bool,
) -> (String, bool) {
    let mut text = format!("chela {version}\n");
    let found = match config {
        Ok((_, true)) => "found",
        Ok((_, false)) => "not found, built-in defaults in use",
        Err(ConfigProblem::Invalid) => "could not be loaded",
        Err(ConfigProblem::HomeUnset) => "unknown, HOME is not set to an absolute path",
    };
    text.push_str(&format!("config     {config_at} ({found})\n"));
    match config {
        Ok((model, _)) => text.push_str(&format!(
            "model      {model}  -> provider {model_provider}\n"
        )),
        Err(_) => text.push_str("model      unknown (the config did not load)\n"),
    }
    text.push_str(if tui {
        "terminal   chela-tui installed\n"
    } else {
        "terminal   chela-tui not installed (bare chela uses the plain prompt)\n"
    });
    text.push_str("\nproviders\n");
    for (provider, signed_in, source) in rows {
        let state = match (signed_in, *source) {
            (Some(true), source) => format!("signed in ({source})"),
            (Some(false), "none") => "signed out".to_string(),
            (Some(false), source) => format!("signed out ({source})"),
            (None, _) => "unknown".to_string(),
        };
        text.push_str(&format!("  {provider:<10} {state}\n"));
    }
    let signed_in = rows
        .iter()
        .any(|(provider, state, _)| *provider == model_provider && *state == Some(true));
    let ready = config.is_ok() && signed_in;
    let next = if ready {
        "run chela".to_string()
    } else if config == Err(ConfigProblem::HomeUnset) {
        "set HOME to an absolute path (chela keeps its config and logins under it)".to_string()
    } else if config.is_err() {
        format!("fix or remove {config_at}, or check the CHELA_ settings in the environment")
    } else {
        let step = sign_in_step(model_provider);
        let others: Vec<&str> = rows
            .iter()
            .filter(|(provider, state, _)| *provider != model_provider && *state == Some(true))
            .map(|(provider, _, _)| *provider)
            .collect();
        if others.is_empty() {
            step
        } else {
            format!(
                "{step}, or use a provider you are signed in to ({}): chela --model <id>, or set model in the config (chela models lists them)",
                others.join(", ")
            )
        }
    };
    text.push_str(&format!("next: {next}\n"));
    (text, ready)
}

/// The command or setting that signs a provider in.
fn sign_in_step(provider: &str) -> String {
    use chela_providers::ProviderKind;
    match provider {
        "codex" => "chela login codex".to_string(),
        "grok" => "chela login grok".to_string(),
        "anthropic" => {
            "export ANTHROPIC_API_KEY=<your key>, or run chela login and use --auth subscription"
                .to_string()
        }
        other => match ProviderKind::ALL.into_iter().find(|p| p.label() == other) {
            Some(kind) => format!("export {}=<your key>", kind.api_key_env()),
            None => "run chela auth status".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGIN_JSON: &str = crate::LOGIN_JSON_HELP;
    const USAGE: &str = crate::USAGE;
    const TOPIC_NAMES: [&str; 8] = [
        "commands",
        "options",
        "auth",
        "tools",
        "exit-codes",
        "login-json",
        "doctor",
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

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|word| word.to_string()).collect()
    }

    /// V1: a bare `chela` with both streams terminals starts the sibling TUI; arguments never do.
    #[test]
    fn bare_in_a_terminal_starts_the_sibling_tui() {
        let tui = std::path::PathBuf::from("/x/chela-tui");
        assert_eq!(
            startup_args(vec![], true, true, Some(tui.clone())),
            Launch::Tui(tui.clone(), vec![])
        );
        for (stdin_tty, stdout_tty, sibling) in [
            (true, true, Some(tui.clone())),
            (true, true, None),
            (false, true, Some(tui.clone())),
            (true, false, Some(tui.clone())),
            (false, false, None),
        ] {
            assert_eq!(
                startup_args(args(&["-p", "x"]), stdin_tty, stdout_tty, sibling),
                Launch::Args(args(&["-p", "x"]))
            );
        }
    }

    /// V2: no sibling, the bare command is the plain prompt.
    #[test]
    fn bare_in_a_terminal_without_a_tui_is_the_plain_prompt() {
        assert_eq!(
            startup_args(vec![], true, true, None),
            Launch::Args(args(&["--interactive"]))
        );
    }

    /// V3 (unit half): a pipe on either side leaves the empty arguments for the usage error.
    #[test]
    fn bare_with_a_pipe_is_left_for_the_usage_error() {
        let tui = Some(std::path::PathBuf::from("/x/chela-tui"));
        for (stdin_tty, stdout_tty) in [(false, true), (true, false), (false, false)] {
            assert_eq!(
                startup_args(vec![], stdin_tty, stdout_tty, tui.clone()),
                Launch::Args(vec![])
            );
        }
    }

    /// chela#458 V1, V2, V7: only chat options, both streams terminals: the sibling UI gets
    /// them in order; with no sibling they follow `--interactive`.
    #[test]
    fn option_only_in_a_terminal_starts_the_chat() {
        let tui = std::path::PathBuf::from("/x/chela-tui");
        let four = [
            "--cwd",
            "my dir",
            "--sandbox",
            "workspace-write",
            "--policy",
            "headless",
            "--model",
            "X",
        ];
        for list in [
            &["--model", "X"][..],
            &four,
            &["--model", "A", "--model", "B"],
        ] {
            assert!(chat_options(&args(list)));
            assert_eq!(
                startup_args(args(list), true, true, Some(tui.clone())),
                Launch::Tui(tui.clone(), args(list))
            );
            let mut plain = args(&["--interactive"]);
            plain.extend(args(list));
            assert_eq!(
                startup_args(args(list), true, true, None),
                Launch::Args(plain)
            );
        }
    }

    /// chela#458 V3: a pipe on either side leaves option-only arguments for the parser.
    #[test]
    fn option_only_with_a_pipe_is_unchanged() {
        let tui = Some(std::path::PathBuf::from("/x/chela-tui"));
        for (stdin_tty, stdout_tty) in [(false, true), (true, false), (false, false)] {
            assert_eq!(
                startup_args(args(&["--model", "X"]), stdin_tty, stdout_tty, tui.clone()),
                Launch::Args(args(&["--model", "X"]))
            );
        }
    }

    /// chela#458 V4, V5, V6, V8: a task, a missing, dash-led or empty value, an option outside
    /// the table and a subcommand are not chat options and reach the parser unchanged.
    #[test]
    fn anything_else_is_left_for_the_parser() {
        let tui = Some(std::path::PathBuf::from("/x/chela-tui"));
        assert!(!chat_options(&[]));
        for list in [
            &["--model", "X", "-p", "t"][..],
            &["--model"],
            &["--model", "--cwd"],
            &["--model", ""],
            &["--model", "X", "--cwd"],
            &["--verbose"],
            &["--verbose", "X"],
            &["--interactive", "--model", "X"],
            &["models"],
            &["X", "--model"],
        ] {
            assert!(!chat_options(&args(list)), "{list:?}");
            for sibling in [tui.clone(), None] {
                assert_eq!(
                    startup_args(args(list), true, true, sibling),
                    Launch::Args(args(list)),
                    "{list:?}"
                );
            }
        }
    }

    /// The sibling is looked up next to the real file, not next to a symlink, and only there.
    #[cfg(unix)]
    #[test]
    fn the_sibling_is_next_to_the_real_executable_only() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let (install, links) = (root.join("install"), root.join("links"));
        std::fs::create_dir(&install).unwrap();
        std::fs::create_dir(&links).unwrap();
        std::fs::write(install.join("chela"), "").unwrap();
        std::fs::write(links.join("chela-tui"), "decoy next to the symlink").unwrap();
        std::os::unix::fs::symlink(install.join("chela"), links.join("chela")).unwrap();
        assert_eq!(
            sibling_in(&links.join("chela")),
            None,
            "no chela-tui in install yet"
        );
        std::fs::write(install.join("chela-tui"), "").unwrap();
        assert_eq!(
            sibling_in(&links.join("chela")),
            Some(install.join("chela-tui"))
        );
        assert_eq!(sibling_in(&root.join("missing")), None);
        // A directory named chela-tui is not a program.
        std::fs::remove_file(install.join("chela-tui")).unwrap();
        std::fs::create_dir(install.join("chela-tui")).unwrap();
        assert_eq!(sibling_in(&install.join("chela")), None);
    }

    const ROWS: [DoctorRow<'static>; 3] = [
        ("anthropic", Some(false), "none"),
        ("codex", Some(true), "device_auth"),
        ("grok", None, "unknown"),
    ];

    fn report(config: DoctorConfig<'_>, provider: &str, tui: bool) -> (String, bool) {
        doctor_report("9.9.9", &ROWS, config, config_label(true), provider, tui)
    }

    /// V10 (unit half): ready needs a loaded config and a signed-in model provider.
    #[test]
    fn doctor_is_ready_only_when_the_models_provider_is_signed_in() {
        let (text, ready) = report(Ok(("chatgpt-codex/x", true)), "codex", true);
        assert!(ready, "{text}");
        assert!(text.ends_with("next: run chela\n"), "{text}");
        assert!(
            text.contains("config     $CHELA_HOME/config.json (found)\n"),
            "{text}"
        );
        assert!(text.contains("model      chatgpt-codex/x  -> provider codex\n"));
        assert!(text.contains("terminal   chela-tui installed\n"));
        assert!(text.contains("  codex      signed in (device_auth)\n"));
        assert!(text.contains("  anthropic  signed out\n"));
        assert!(text.contains("  grok       unknown\n"));

        let (text, ready) = report(Ok(("claude-x", false)), "anthropic", false);
        assert!(!ready);
        assert!(
            text.contains("not found, built-in defaults in use"),
            "{text}"
        );
        assert!(text.contains("chela-tui not installed"), "{text}");
        assert!(text.contains("next: export ANTHROPIC_API_KEY=<your key>, or run chela login and use --auth subscription"), "{text}");
        // An unknown sign-in state is not ready.
        let (text, ready) = report(Ok(("grok-sub/x", true)), "grok", true);
        assert!(
            !ready && text.contains("next: chela login grok, or use a provider"),
            "{text}"
        );
    }

    #[test]
    fn doctor_names_the_next_step_for_an_unloadable_config_and_other_providers() {
        let (text, ready) = report(Err(ConfigProblem::Invalid), "codex", true);
        assert!(!ready);
        assert!(text.contains("(could not be loaded)") && text.contains("model      unknown"));
        assert!(
            text.contains("next: fix or remove $CHELA_HOME/config.json"),
            "{text}"
        );
        assert_eq!(sign_in_step("codex"), "chela login codex");
        assert_eq!(sign_in_step("openai"), "export OPENAI_API_KEY=<your key>");
        assert_eq!(sign_in_step("nothing"), "run chela auth status");
        assert_eq!(config_label(false), "~/.chela/config.json");
    }

    /// V13: `doctor` is in the help text and in the short page, and the short page stays short.
    #[test]
    fn doctor_is_listed_in_the_help_and_the_short_page() {
        assert!(USAGE.contains("chela doctor"));
        assert!(short_help().contains("chela doctor"));
        assert!(topic("commands").contains("chela doctor"));
        assert!(short_help().lines().count() <= 16);
    }

    /// A signed-in provider other than the model's is named, with how to use it.
    #[test]
    fn doctor_points_at_a_signed_in_provider_when_the_models_one_is_signed_out() {
        // ROWS has codex signed in; the model belongs to anthropic, which is signed out.
        let (text, ready) = report(Ok(("claude-x", true)), "anthropic", true);
        assert!(!ready);
        let next = text.lines().last().unwrap();
        assert!(
            next.contains("export ANTHROPIC_API_KEY=<your key>"),
            "{next}"
        );
        assert!(
            next.contains("signed in to (codex)") && next.contains("chela --model <id>"),
            "{next}"
        );
        // Nothing else signed in: no such hint.
        let rows = [
            ("anthropic", Some(false), "none"),
            ("codex", Some(false), "none"),
        ];
        let (text, _) = doctor_report("1", &rows, Ok(("m", true)), "x", "codex", true);
        assert!(!text.contains("signed in to"), "{text}");
    }

    /// HOME unset is reported as HOME, not as a config file problem.
    #[test]
    fn doctor_blames_home_when_home_is_unset() {
        let (text, ready) = report(Err(ConfigProblem::HomeUnset), "openai", true);
        assert!(!ready);
        assert!(
            text.contains("HOME is not set to an absolute path"),
            "{text}"
        );
        assert!(
            text.ends_with(
                "next: set HOME to an absolute path (chela keeps its config and logins under it)\n"
            ),
            "{text}"
        );
        assert!(!text.contains("fix or remove"), "{text}");
    }

    #[test]
    fn only_a_model_shaped_string_is_echoed() {
        for shown in [
            "gpt-5.5",
            "claude-sonnet-5",
            "claude-opus-4-1-20250805",
            "chatgpt-codex/gpt-5.5",
            "grok-sub/grok-4.7",
            "opencode/glm-5.2",
            "deepseek-v4:latest",
            "sonnet",
        ] {
            assert_eq!(model_label(shown), shown);
        }
        let hex40 = "0123456789abcdef0123456789abcdef01234567";
        let b64 = "c2stYW50LWFwaTAzLXNlY3JldHZhbHVlMTIzNA==";
        for hidden in [
            "Bearer abc123",
            "Bearer-0123456789abcdef0123456789abcdef01234567",
            "sk-0123456789abcdef",
            hex40,
            b64,
            &format!("gpt-{hex40}"),
            &format!("claude-{b64}"),
            "a\tb",
            "",
            &format!("gpt-{}", "a-".repeat(40)),
        ] {
            assert_eq!(model_label(hidden), "(custom)", "{hidden}");
        }
    }

    #[test]
    fn the_doctor_topic_is_specific_and_short() {
        let text = topic("doctor");
        assert!(
            text.starts_with("chela doctor:") && text.lines().count() <= 10,
            "{text}"
        );
    }
}
