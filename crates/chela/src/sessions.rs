//! `chela sessions` — read-only list, search and replay over the session store (#996, #32).
//!
//! `list --json` prints one JSON array on stdout, `[]` when there is nothing to list. Each
//! element is a flat object with exactly these keys: `id`, `updated_at` (UTC, RFC 3339), `cwd`,
//! `model` and `status` (strings), `dir_missing` (bool: the directory no longer exists),
//! `task_count` (integer or null) and `first_prompt` (string or null: the start of the first
//! message stored as the user's, at most 240 bytes; after a compaction this can be the summary or
//! the notice chela put at the head; a fixed text stands for a long prompt that cannot be shown
//! safely). Every string is redacted, holds no control character and is at most 4096 bytes (a
//! longer one is cut and ends in `…`). Newest first, at most 50.
//! Notes (the list was cut, rows were hidden or skipped) go to stderr, never into the array. New
//! keys may be added; these keep their name and type.
//!
//! `show <id> --json` prints one object: the `list --json` keys of that session, `messages`
//! (`role` user or assistant, `text`, `saved_at`, `truncated` and, when the turn called tools,
//! `tools`: names only), `omitted_messages` and `compacted` (`docs/sessions.md`). What chela
//! put in front of a prompt, or wrote as a whole prompt, is not given as the user's words.
//!
//! SEARCH-SCOPE / CLEAN-PARSE / NO-NEW-EXPOSURE: this cwd only unless `--all-cwd`, every
//! term quoted unless `--raw`, and the store is never created or written.

use std::io::Write;
use std::path::Path;

use chela_context::compaction::SUMMARY_PREFIX;
use chela_context::redactor::SecretRedactor;
use chela_context::store::{
    clear_of_cut, list_sessions, listed_session, refused_home, ListedSession, SESSION_LIST_LIMIT,
};
use chela_context::{
    open_read_only, search, session_messages, CanonicalCwd, ContentBlock, ConversationMessage,
    MessageOrigin, MessageRole, OwnCwdError, ReadOnlyDb, SearchError, SessionMessagesError,
    SessionStore, SessionTranscript, SkippedHits, StoreError,
};
use chela_kernel::compact::FALLBACK_NOTICE;
use chela_kernel::steering::STEERING_PREFIX;
use chela_kernel::typed_prompt;
use chela_transport::text::joined_keeps;
use chela_transport::ExitCode;

/// THE CUT RULE (chela#32): nothing within this many bytes of a real cut is ever shown, counted
/// by [`clear_of_cut`] as the least over the views the redactor searches. A cut prompt also
/// needs a line's worth of bytes in both that measure and the [`solid_bytes`] of its output.
/// The redactor cannot know a secret whose end was cut off, and what
/// is left of it reaches to the cut; so its start stays out of sight. Two limits: a secret with
/// more than this many bytes before the cut can show its start, and a long prompt that is mostly
/// blanks, written escapes or terminal sequences is always withheld.
const CUT_GUARD: usize = 16 * 1024;
/// The start of a cut prompt that is redacted alone first ([`preview_of`]).
const NEAR_BYTES: usize = 4096;
const SHOW_BYTES: usize = 2048;
/// A search line, including the id and the snippet, never exceeds this.
const LINE_CAP: usize = 240;
/// A listed field other than the prompt, after redaction (chela#545); no real path is longer.
const FIELD_CAP: usize = 4096;
/// `show --json`: the text of one message, of all messages together (redacted, before JSON
/// escaping), and the most messages. The newest are kept and every cut is stated.
const JSON_MESSAGE_CAP: usize = 64 * 1024;
const JSON_TOTAL_CAP: usize = 1024 * 1024;
const JSON_MAX_MESSAGES: usize = 1000;
const SNIPPET_TOKENS: usize = 24;
/// The mark on a session whose stored directory no longer exists (chela#162 154.2).
const DIR_MISSING: &str = "(dir missing)";
const DIR_MISSING_WORDS: &str = "dir missing";

#[derive(Debug, PartialEq)]
pub struct SessionsOptions {
    command: Command,
}

#[derive(Debug, PartialEq)]
enum Command {
    List {
        all_cwd: bool,
        json: bool,
    },
    Search {
        query: String,
        all_cwd: bool,
        raw: bool,
        limit: u32,
    },
    Show {
        id: String,
        all_cwd: bool,
        full: bool,
        json: bool,
    },
}

impl SessionsOptions {
    /// Parse argv after the literal `sessions`.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        match args.first().map(String::as_str) {
            Some("list") => parse_list(&args[1..]),
            Some("search") => parse_search(&args[1..]),
            Some("show") => parse_show(&args[1..]),
            Some(_) => Err(
                "unknown sessions command (expected `list`, `search <query>` or `show <id>`)"
                    .to_string(),
            ),
            None => Err("sessions requires `list`, `search <query>` or `show <id>`".to_string()),
        }
    }
}

fn parse_list(args: &[String]) -> Result<SessionsOptions, String> {
    let (mut all_cwd, mut json) = (false, false);
    for arg in args {
        match arg.as_str() {
            "--all-cwd" => all_cwd = true,
            "--json" => json = true,
            other if other.starts_with('-') => return Err("unknown sessions flag".to_string()),
            _ => return Err("unexpected argument".to_string()),
        }
    }
    Ok(SessionsOptions {
        command: Command::List { all_cwd, json },
    })
}

fn parse_search(args: &[String]) -> Result<SessionsOptions, String> {
    let mut query = None;
    let mut all_cwd = false;
    let mut raw = false;
    let mut limit = 20u32;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--all-cwd" => all_cwd = true,
            "--raw" => raw = true,
            "--limit" => {
                index += 1;
                let value = args.get(index).ok_or("--limit requires a value")?;
                let parsed: u32 = value
                    .parse()
                    .map_err(|_| "invalid limit (expected an integer 1..=500)".to_string())?;
                if !(1..=500).contains(&parsed) {
                    return Err(format!("limit must be 1..=500, got {parsed}"));
                }
                limit = parsed;
            }
            other if other.starts_with('-') => {
                return Err("unknown sessions flag".to_string());
            }
            other => {
                if query.is_some() {
                    return Err("unexpected argument".to_string());
                }
                query = Some(other.to_string());
            }
        }
        index += 1;
    }
    let query = query.ok_or("search query must not be empty")?;
    if query.trim().is_empty() {
        return Err("search query must not be empty".to_string());
    }
    Ok(SessionsOptions {
        command: Command::Search {
            query,
            all_cwd,
            raw,
            limit,
        },
    })
}

fn parse_show(args: &[String]) -> Result<SessionsOptions, String> {
    let mut id = None;
    let mut all_cwd = false;
    let mut full = false;
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--all-cwd" => all_cwd = true,
            "--full" => full = true,
            "--json" => json = true,
            other if other.starts_with('-') => {
                return Err("unknown sessions flag".to_string());
            }
            other => {
                if id.is_some() {
                    return Err("unexpected argument".to_string());
                }
                id = Some(other.to_string());
            }
        }
    }
    let id = id.ok_or("show requires a session id")?;
    if id.trim().is_empty() {
        return Err("show requires a session id".to_string());
    }
    if full && json {
        return Err("--full cannot be used with --json".to_string());
    }
    Ok(SessionsOptions {
        command: Command::Show {
            id,
            all_cwd,
            full,
            json,
        },
    })
}

/// Operator entry. Loads registered secrets when that is a read, else pattern-only.
pub fn run(options: SessionsOptions) -> ExitCode {
    run_io(
        &options,
        &mut chela_transport::scrub::FinalMaskWriter::new(std::io::stdout()),
        &mut chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
    )
}

/// [`run`] with its writers. The ONE place the user's own cwd is obtained (Invariant
/// I-search-own-cwd, chela#129 A2): a typed result, never an empty string.
fn run_io(options: &SessionsOptions, out: &mut dyn Write, err: &mut dyn Write) -> ExitCode {
    let path = SessionStore::default_path();
    let own = CanonicalCwd::current();
    let redactor = load_session_redactor(SecretsUser::Sessions, err);
    run_resolved(options, &path, own, &redactor, out, err)
}

/// The operator commands that share [`load_session_redactor`]; each warning names its own
/// command (chela#158 87.L2), never another's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretsUser {
    Sessions,
    Tasks,
    Msg,
    Supervisor,
}

impl SecretsUser {
    /// The command for `argv[1]`, when it is one of these; the one mapping `main` uses.
    pub fn from_arg(arg: &str) -> Option<Self> {
        match arg {
            "sessions" => Some(Self::Sessions),
            "tasks" => Some(Self::Tasks),
            "msg" => Some(Self::Msg),
            "supervisor" => Some(Self::Supervisor),
            _ => None,
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            Self::Sessions => "chela sessions",
            Self::Tasks => "chela tasks",
            Self::Msg => "chela msg",
            Self::Supervisor => "chela supervisor",
        }
    }
}

/// Registered secrets when that load is a read. On failure, one fixed warning
/// prefixed with `user`'s command, and the pattern-only redactor. The loader's
/// message can quote the config line, so it is never printed.
pub fn load_session_redactor(user: SecretsUser, err: &mut dyn Write) -> SecretRedactor {
    secrets_or_pattern(chela_kernel::secrets::load_secrets(None), user, err)
}

/// Split out from [`load_session_redactor`] so the failure path is testable.
pub(crate) fn secrets_or_pattern(
    loaded: Result<chela_kernel::secrets::LoadedSecrets, String>,
    user: SecretsUser,
    err: &mut dyn Write,
) -> SecretRedactor {
    match loaded {
        Ok(loaded) => loaded.redactor,
        Err(_) => {
            let _ = writeln!(
                err,
                "{}: could not load registered secrets; continuing with pattern scrub",
                user.prefix()
            );
            chela_kernel::secrets::redactor_with_env(&<_>::default(), std::env::vars_os())
        }
    }
}

/// A scoped command needs the own cwd: any failure to obtain it is fatal before the store is
/// opened or any hit examined, naming the current directory and the kind (never a path).
/// `--all-cwd` does not use it, so it does not fail on it.
fn run_resolved(
    options: &SessionsOptions,
    db_path: &Path,
    own: Result<CanonicalCwd, OwnCwdError>,
    redactor: &SecretRedactor,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let all_cwd = match &options.command {
        Command::List { all_cwd, .. }
        | Command::Search { all_cwd, .. }
        | Command::Show { all_cwd, .. } => *all_cwd,
    };
    let scope = match own {
        _ if all_cwd => None,
        Ok(own) => Some(own),
        Err(error) => {
            scrubbed(redactor, err, &format!("chela sessions: {error}"));
            return ExitCode::TaskFailed;
        }
    };
    let db = match open_store(db_path, redactor, err) {
        Ok(db) => db,
        Err(code) => return code,
    };
    let scope = scope.as_ref();
    match &options.command {
        Command::List { json, .. } => run_list(&db, scope, *json, redactor, out, err),
        Command::Search {
            query, raw, limit, ..
        } => run_search(&db, query, scope, *raw, *limit, redactor, out, err),
        Command::Show { id, full, json, .. } => {
            let transcript = match transcript_of(&db, id, scope, redactor, err) {
                Ok(transcript) => transcript,
                Err(code) => return code,
            };
            if *json {
                run_show_json(&db, id, transcript, redactor, out, err)
            } else {
                run_show(transcript, *full, redactor, out)
            }
        }
    }
}

fn open_store(
    path: &Path,
    redactor: &SecretRedactor,
    err: &mut dyn Write,
) -> Result<ReadOnlyDb, ExitCode> {
    if let Some(refused) = refused_home(path) {
        // chela#157: the user never typed this path.
        scrubbed(redactor, err, &format!("chela sessions: {refused}"));
        return Err(ExitCode::TaskFailed);
    }
    if !path.is_file() {
        scrubbed(
            redactor,
            err,
            &format!("chela sessions: no session store at {}", path.display()),
        );
        return Err(ExitCode::TaskFailed);
    }
    match open_read_only(path) {
        Ok(db) => Ok(db),
        Err(error) => {
            scrubbed(redactor, err, &format!("chela sessions: {error}"));
            Err(ExitCode::TaskFailed)
        }
    }
}

/// chela#32: the sessions of this view, newest first: one line each, or the JSON array the
/// module doc describes. Every note goes to stderr, so stdout holds only the list.
fn run_list(
    db: &rusqlite::Connection,
    scope: Option<&CanonicalCwd>,
    json: bool,
    redactor: &SecretRedactor,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let (listed, skipped) = match list_sessions(db, scope) {
        Ok(outcome) => outcome,
        Err(error) => {
            store_fault(redactor, err, "could not read the session store", &error);
            return ExitCode::TaskFailed;
        }
    };
    report_left_out(&skipped, ("sessions", "session(s)"), redactor, err);
    if skipped.limit_reached() {
        let line = format!(
            "chela sessions: showing the newest {SESSION_LIST_LIMIT} sessions; older ones are \
             not listed"
        );
        scrubbed(redactor, err, &line);
    }
    let safe = |text: &str| cap_at(&redactor.one_line_safe(text), FIELD_CAP);
    let text = if json {
        let rows: Vec<serde_json::Value> =
            listed.iter().map(|s| session_row(s, redactor)).collect();
        format!("{}\n", serde_json::Value::Array(rows))
    } else if listed.is_empty() && skipped.count() == 0 {
        match scope {
            Some(_) => "no sessions in this directory; use --all-cwd to list every directory\n",
            None => "no sessions yet\n",
        }
        .to_string()
    } else {
        let line = |s: &ListedSession| {
            let mark = if s.dir_missing {
                format!(" {DIR_MISSING}")
            } else {
                String::new()
            };
            let prompt = prompt_preview(s, redactor).unwrap_or_else(|| "(no prompt)".into());
            let (id, at, cwd) = (safe(&s.id), safe(&s.updated_at), safe(&s.cwd));
            cap_line(&format!("{id}{mark}  {at}  {cwd}  {prompt}")) + "\n"
        };
        listed.iter().map(line).collect()
    };
    if out.write_all(text.as_bytes()).is_err() {
        return ExitCode::Internal;
    }
    // As for `search`: a view with every row unreadable is a failure, not an empty success.
    if listed.is_empty() && skipped.count() > 0 {
        return ExitCode::TaskFailed;
    }
    ExitCode::Clean
}

/// One session as `list --json` gives it.
fn session_row(s: &ListedSession, redactor: &SecretRedactor) -> serde_json::Value {
    let safe = |text: &str| cap_at(&redactor.one_line_safe(text), FIELD_CAP);
    serde_json::json!({
        "id": safe(&s.id),
        "updated_at": safe(&s.updated_at),
        "cwd": safe(&s.cwd),
        "dir_missing": s.dir_missing,
        "model": safe(&s.model),
        "status": safe(&s.status),
        "task_count": s.task_count,
        "first_prompt": prompt_preview(s, redactor),
    })
}

/// The start of the first prompt; `None` without one.
fn prompt_preview(session: &ListedSession, redactor: &SecretRedactor) -> Option<String> {
    let text = session.first_prompt.as_deref()?;
    Some(preview_of(text, session.prompt_cut, CUT_GUARD, redactor))
}

/// `text` redacted, then cut to a line. When `text` was itself cut, the cut rule ([`CUT_GUARD`])
/// holds with `guard`: the line is shown only when a start of `text` that ends clear of the cut
/// ([`clear_of_cut`]), redacted alone, gives the same line. So the line holds nothing from past
/// that start, and a secret that ends past it but before the cut is still masked. A short start
/// is tried first, as it costs little; any that is clear of the cut proves the same.
fn preview_of(text: &str, cut: bool, guard: usize, redactor: &SecretRedactor) -> String {
    let safe = |end: usize| redactor.one_line_safe(&text[..end]);
    if !cut {
        return cap_line(safe(text.len()).trim());
    }
    let shown = clear_of_cut(text, guard).and_then(|end| {
        let whole = safe(text.len());
        let line = cap_line(whole.trim());
        let near = text.floor_char_boundary(end.min(NEAR_BYTES));
        let same = |end: usize| cap_line(safe(end).trim()) == line;
        let clear = solid_bytes(&whole) >= LINE_CAP + guard
            && (same(near) || (near < end && same(end)))
            // The one-line output can still contain bytes from inside terminal sequences.
            && clear_of_cut(text, LINE_CAP + guard).is_some();
        clear.then_some(line)
    });
    shown.unwrap_or_else(|| "(prompt too long to preview)".into())
}

/// The bytes of already-redacted `text`, blanks, characters the redactor's joined form drops and
/// written escapes (a backslash and up to 5 characters) aside. The older and coarser measure
/// (chela#32), kept as a floor under [`clear_of_cut`]: it does not follow the redactor's views,
/// so it also holds back escapes the redactor does not read.
fn solid_bytes(text: &str) -> usize {
    let mut escape = 0u8;
    let solid = |c: &char| {
        escape = if *c == '\\' { 6 } else { escape };
        let counts = escape == 0 && !c.is_whitespace() && joined_keeps(*c);
        escape = escape.saturating_sub(1);
        counts
    };
    text.chars().filter(solid).map(char::len_utf8).sum()
}

/// What a view left out, on stderr: `what` whose stored directory could not be read, then
/// sessions hidden because their directory is gone.
pub(crate) fn report_left_out(
    skipped: &SkippedHits,
    (command, what): (&str, &str),
    redactor: &SecretRedactor,
    err: &mut dyn Write,
) {
    // A2-B4: a lower bound only when rows were left unexamined past the result limit.
    let at_least = if skipped.limit_reached() {
        "at least "
    } else {
        ""
    };
    if skipped.count() > 0 {
        // chela#129: an unreadable stored cwd skips that hit and is counted once here, with
        // the distinct causes (never a path). #144 items 2 and 3.
        let kinds: Vec<String> = skipped
            .distinct_kinds()
            .into_iter()
            .map(|kind| format!("{kind:?}"))
            .collect();
        let line = format!(
            "chela {command}: skipped {at_least}{} {what} whose stored directory could not be \
             read ({})",
            skipped.count(),
            kinds.join(", ")
        );
        scrubbed(redactor, err, &line);
    }
    if skipped.hidden_missing() > 0 {
        // chela#162 154.2: a gone stored directory is never this cwd, so a scoped view does
        // not list it; it says how many it hid and how to see them.
        let line = format!(
            "chela sessions: {at_least}{} session(s) with a missing directory are hidden from \
             this view; use --all-cwd to see them",
            skipped.hidden_missing()
        );
        scrubbed(redactor, err, &line);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_search(
    db: &rusqlite::Connection,
    query: &str,
    scope: Option<&CanonicalCwd>,
    raw: bool,
    limit: u32,
    redactor: &SecretRedactor,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let all_cwd = scope.is_none();
    let (hits, skipped) = match search(db, query, scope, raw, limit) {
        Ok(outcome) => outcome,
        Err(SearchError::InvalidQuery(_)) => {
            // Review round 3 (B15): SQLite can quote a PIECE of the input, and a
            // piece does not match the redactor. Never echo the detail or any
            // part of the query; print one fixed message.
            scrubbed(
                redactor,
                err,
                "chela sessions: invalid search query (FTS5 syntax); see --help",
            );
            return ExitCode::TaskFailed;
        }
        Err(SearchError::Store(error)) => {
            // chela#129 A2-B5: a damaged or unreadable store is not a user typo. chela#162
            // 144.P1: name its kind, never its text (SQLite can quote a path or a table name).
            store_fault(redactor, err, "could not read the session store", &error);
            return ExitCode::TaskFailed;
        }
    };
    report_left_out(&skipped, ("sessions", "hit(s)"), redactor, err);
    let at_least = if skipped.limit_reached() {
        "at least "
    } else {
        ""
    };
    for hit in &hits {
        let id = redactor.one_line_safe(&hit.session_id);
        // chela#162 154.2: `--all-cwd` lists a session whose stored directory is gone, marked.
        let id = if hit.dir_missing {
            format!("{id} {DIR_MISSING}")
        } else {
            id
        };
        let turn = hit
            .turn_number
            .map(|turn| turn.to_string())
            .unwrap_or_else(|| "-".to_string());
        let at = redactor.one_line_safe(&hit.created_at);
        // Redact the whole message before any highlight or window, so an FTS
        // bracket cannot split a token the redactor would otherwise see.
        let safe = redactor.one_line_safe(&hit.snippet);
        let snippet = bounded_snippet(&hit.snippet, &safe, query);
        let line = if all_cwd {
            let cwd = redactor.one_line_safe(&hit.cwd);
            format!(
                "{id}  msg {}  turn {turn}  {at}  {cwd}  {snippet}",
                hit.message_id
            )
        } else {
            format!("{id}  msg {}  turn {turn}  {at}  {snippet}", hit.message_id)
        };
        let line = cap_line(&line);
        if writeln!(out, "{line}").is_err() {
            return ExitCode::Internal;
        }
        let bare = redactor.one_line_safe(&hit.session_id);
        if writeln!(out, "{}", resume_hint(&bare)).is_err() {
            return ExitCode::Internal;
        }
    }
    // A1 / #144 item 3: the skipped count is on stdout too, next to the hit count.
    let skipped_note = if skipped.count() > 0 {
        format!(" ({at_least}{} skipped)", skipped.count())
    } else {
        String::new()
    };
    let missing = hits.iter().filter(|hit| hit.dir_missing).count();
    let missing_note = if missing > 0 {
        format!(" ({missing} {DIR_MISSING_WORDS})")
    } else {
        String::new()
    };
    if writeln!(out, "{} hits{missing_note}{skipped_note}", hits.len()).is_err() {
        return ExitCode::Internal;
    }
    // chela#162 154.3: every hit skipped is a failure (exit 1, the sessions convention), not
    // an empty success; zero hits with nothing skipped stays a clean empty result.
    if hits.is_empty() && skipped.count() > 0 {
        return ExitCode::TaskFailed;
    }
    ExitCode::Clean
}

/// The resume line printed under each hit: a bare per-session file, never `result.json`.
pub(crate) fn resume_hint(id: &str) -> String {
    format!("resume: chela --continue {id} --result chela-continue-{id}.json")
}

/// The transcript both forms of `show` print, or the refusal, already written to `err`.
fn transcript_of(
    db: &rusqlite::Connection,
    id: &str,
    scope: Option<&CanonicalCwd>,
    redactor: &SecretRedactor,
    err: &mut dyn Write,
) -> Result<SessionTranscript, ExitCode> {
    match session_messages(db, id, scope) {
        Ok(transcript) => return Ok(transcript),
        Err(SessionMessagesError::NoSuchSession) => {
            let _ = writeln!(err, "no such session");
        }
        Err(SessionMessagesError::OtherCwd) => {
            let _ = writeln!(err, "session is not in this cwd (use --all-cwd)");
        }
        Err(SessionMessagesError::DirMissing) => {
            // chela#162 154.2: foreign like any other session, named for what it is.
            let _ = writeln!(err, "session directory missing (use --all-cwd)");
        }
        Err(SessionMessagesError::Cwd(e)) => {
            // Only the session's STORED cwd reaches here (the own cwd is resolved at entry).
            let line = format!(
                "chela sessions: cannot read the session's stored directory: {:?}",
                e.kind()
            );
            scrubbed(redactor, err, &line);
        }
        Err(SessionMessagesError::Store(error)) => {
            store_fault(
                redactor,
                err,
                "could not read the session from the store",
                &error,
            );
        }
    }
    Err(ExitCode::TaskFailed)
}

fn run_show(
    transcript: SessionTranscript,
    full: bool,
    redactor: &SecretRedactor,
    out: &mut dyn Write,
) -> ExitCode {
    // chela#162 154.2: `--all-cwd` shows a session whose stored directory is gone, marked.
    if transcript.dir_missing && writeln!(out, "--- {DIR_MISSING} ---").is_err() {
        return ExitCode::Internal;
    }
    for message in transcript.messages {
        let turn = message
            .turn_number
            .map(|turn| turn.to_string())
            .unwrap_or_else(|| "-".to_string());
        if writeln!(out, "--- msg {} (turn {turn}) ---", message.message_id).is_err() {
            return ExitCode::Internal;
        }
        let safe = redactor.display_safe(&message.plain_text);
        let (text, more) = if full {
            (safe, None)
        } else {
            bound_shown(&chela_transport::scrub::final_mask(&safe))
        };
        if writeln!(out, "{text}").is_err() {
            return ExitCode::Internal;
        }
        if let Some(more) = more {
            if writeln!(out, "… ({more} more bytes, --full)").is_err() {
                return ExitCode::Internal;
            }
        }
    }
    ExitCode::Clean
}

// Prompts that chela writes itself, for the writers in `main.rs` and for `typed_words`.
pub(crate) const CONTINUATION_PROMPT: &str = "[continuation]";
pub(crate) const RETRY_PROMPT_HEAD: &str = "[RETRY] Resume previous task (failed: ";
pub(crate) const RETRY_PROMPT_LIST: &str = " ACs pending:\n";
pub(crate) const SKILL_ARGUMENTS_HEAD: &str = "ARGUMENTS:\n";
pub(crate) const SKILL_NO_ARGUMENTS: &str = "ARGUMENTS: (none)";

/// What the person typed of a stored prompt: without what chela put around it, and for a skill
/// turn the arguments only. `None` when chela wrote all of it.
fn typed_words(prompt: &str) -> Option<&str> {
    let prompt = typed_prompt(prompt);
    let retry = prompt.strip_prefix(RETRY_PROMPT_HEAD).is_some_and(|rest| {
        rest.contains("). Goal: ")
            && rest
                .rsplit_once(RETRY_PROMPT_LIST)
                .is_some_and(|(_, list)| list.is_empty() || list.starts_with("  - ["))
    });
    if retry || prompt == CONTINUATION_PROMPT || prompt == SKILL_NO_ARGUMENTS {
        return None;
    }
    Some(prompt.strip_prefix(SKILL_ARGUMENTS_HEAD).unwrap_or(prompt))
}

/// What `show --json` gives of one stored message: its role, the text of its text blocks and the
/// names of the tools it called. `None` for what is not part of the chat: system and tool rows,
/// injected notes (a steer is the user's own words and stays) and empty messages. Reasoning,
/// tool inputs and tool results are never read.
fn chat_entry(message: &ConversationMessage) -> Option<(&'static str, String, Vec<String>)> {
    let mut texts = Vec::new();
    let mut tools = message.bridge_tools.clone();
    for block in &message.blocks {
        match block {
            ContentBlock::Text { text } if !text.is_empty() => texts.push(text.as_str()),
            ContentBlock::ToolUse { name, .. } => {
                ConversationMessage::push_bridge_tool(&mut tools, name);
            }
            _ => {}
        }
    }
    let mut text = texts.join("\n");
    let role = match message.role {
        MessageRole::User if message.origin == MessageOrigin::Injected => {
            let steer = text.strip_prefix(STEERING_PREFIX)?.strip_prefix('\n')?;
            text = steer.to_string();
            "user"
        }
        MessageRole::User => {
            text = typed_words(&text)?.to_string();
            "user"
        }
        MessageRole::Assistant => "assistant",
        MessageRole::System | MessageRole::Tool => return None,
    };
    (!text.trim().is_empty() || !tools.is_empty()).then_some((role, text, tools))
}

/// The summary, or the notice of a missing one, that compaction puts in place of older messages.
/// It is stored as the user's and under a newer id than the messages kept after it.
fn is_compaction_head(message: &ConversationMessage) -> bool {
    let text = message.plain_text();
    message.role == MessageRole::User
        && (text.starts_with(SUMMARY_PREFIX) || text.starts_with(FALLBACK_NOTICE))
}

/// `show --json`: one object, or an error on stderr and nothing on stdout.
fn run_show_json(
    db: &rusqlite::Connection,
    id: &str,
    transcript: SessionTranscript,
    redactor: &SecretRedactor,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let mut fail = |what: &str| {
        scrubbed(redactor, err, &format!("chela sessions: {what}"));
        ExitCode::TaskFailed
    };
    let session = match listed_session(db, id) {
        Ok(Some(session)) => session,
        Ok(None) => return fail("could not read the session from the store"),
        Err(e) => {
            let kind = e.kind().describe();
            return fail(&format!(
                "could not read the session from the store ({kind})"
            ));
        }
    };
    let (mut chat, mut compacted) = (Vec::new(), false);
    for stored in &transcript.messages {
        let Ok(message) = ConversationMessage::from_stored(&stored.message_json) else {
            return fail("could not read the session from the store (damaged message)");
        };
        if is_compaction_head(&message) {
            compacted = true;
        } else if let Some(entry) = chat_entry(&message) {
            chat.push((entry, stored.saved_at.as_str()));
        }
    }
    // Newest first, so that the limits drop the oldest.
    let (mut messages, mut used) = (Vec::new(), 0);
    for ((role, text, tools), saved_at) in chat.iter().rev().take(JSON_MAX_MESSAGES) {
        // The final-write mask of the text form, applied before JSON escapes a line break.
        let safe = redactor.display_safe(text);
        let safe = chela_transport::scrub::final_mask(&safe);
        let shown = cut_keeping_markers(&safe, JSON_MESSAGE_CAP);
        used += shown.len();
        if used > JSON_TOTAL_CAP {
            break;
        }
        let mut entry = serde_json::json!({
            "role": role,
            "text": shown,
            "saved_at": redactor.one_line_safe(saved_at),
            "truncated": shown.len() < safe.len(),
        });
        if !tools.is_empty() {
            let names: Vec<String> = tools.iter().map(|n| redactor.one_line_safe(n)).collect();
            entry["tools"] = names.into();
        }
        messages.push(entry);
    }
    messages.reverse();
    let mut object = session_row(&session, redactor);
    object["omitted_messages"] = (chat.len() - messages.len()).into();
    object["messages"] = messages.into();
    object["compacted"] = compacted.into();
    match writeln!(out, "{object}") {
        Ok(()) => ExitCode::Clean,
        Err(_) => ExitCode::Internal,
    }
}

/// First 2 KiB of already-redacted text, on a char boundary, without splitting a marker.
fn bound_shown(text: &str) -> (String, Option<usize>) {
    if text.len() <= SHOW_BYTES {
        return (text.to_string(), None);
    }
    let shown = cut_keeping_markers(text, SHOW_BYTES);
    (shown.to_string(), Some(text.len() - shown.len()))
}

/// 24 tokens around the query, after redaction. Highlight brackets go on the
/// matched token only when that token is not itself a `[REDACTED…]` marker.
fn bounded_snippet(original: &str, redacted: &str, query: &str) -> String {
    let tokens: Vec<&str> = redacted.split_whitespace().collect();
    if tokens.is_empty() {
        return String::new();
    }
    let mid = match_token(original, &tokens, query).unwrap_or(0);
    let mut start = mid.saturating_sub(SNIPPET_TOKENS / 2 - 1);
    let end = (start + SNIPPET_TOKENS).min(tokens.len());
    if end.saturating_sub(start) < SNIPPET_TOKENS {
        start = end.saturating_sub(SNIPPET_TOKENS);
    }
    let mut parts = Vec::with_capacity(end - start);
    for (offset, token) in tokens[start..end].iter().enumerate() {
        let at = start + offset;
        if at == mid && !token.contains("[REDACTED") {
            parts.push(format!("[{token}]"));
        } else {
            parts.push((*token).to_string());
        }
    }
    let mut body = parts.join(" ");
    if start > 0 {
        body.insert(0, '…');
    }
    if end < tokens.len() {
        body.push('…');
    }
    body
}

fn match_token(original: &str, redacted: &[&str], query: &str) -> Option<usize> {
    let terms: Vec<String> = query
        .split_whitespace()
        .map(|term| term.to_lowercase())
        .filter(|term| !term.is_empty())
        .collect();
    if terms.is_empty() {
        return None;
    }
    let contains = |token: &str| {
        let lower = token.to_lowercase();
        terms.iter().any(|term| lower.contains(term))
    };
    let original_at = original.split_whitespace().position(contains);
    if let Some(at) = original_at {
        if at < redacted.len() {
            return Some(at);
        }
    }
    redacted
        .iter()
        .position(|token| contains(token))
        .or_else(|| {
            redacted
                .iter()
                .position(|token| token.starts_with("[REDACTED"))
        })
}

#[cfg(test)]
fn diagnostic_line(redactor: &SecretRedactor, message: &str) -> String {
    redactor.one_line_safe(message)
}

/// A store fault as `<what> (<kind>)`: the fixed kind token, never the error text.
fn store_fault(redactor: &SecretRedactor, err: &mut dyn Write, what: &str, error: &StoreError) {
    let line = format!("chela sessions: {what} ({})", error.kind().describe());
    scrubbed(redactor, err, &line);
}

fn scrubbed(redactor: &SecretRedactor, err: &mut dyn Write, message: &str) {
    let _ = writeln!(err, "{}", redactor.one_line_safe(message));
}

fn cap_line(line: &str) -> String {
    cap_at(line, LINE_CAP)
}

/// Already-redacted text cut to `cap` bytes, the mark of the cut included.
pub(crate) fn cap_at(line: &str, cap: usize) -> String {
    if line.len() <= cap {
        return line.to_string();
    }
    let ellipsis = '…';
    let room = cap - ellipsis.len_utf8();
    format!("{}{ellipsis}", cut_keeping_markers(line, room))
}

fn cut_keeping_markers(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    for (at, marker) in text
        .match_indices("[REDACTED")
        .take_while(|(at, _)| *at < end)
    {
        // Use the last possible closing bracket, since a secret label can
        // contain brackets. An ambiguous cut omits the marker rather than a stub.
        let tail = &text[at + marker.len()..];
        let closes = tail.split("[REDACTED").next().unwrap_or(tail);
        if closes
            .rfind(']')
            .is_none_or(|close| at + marker.len() + close >= end)
        {
            return &text[..at];
        }
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_context::redactor::SecretRedactor;
    use chela_context::store::SessionStore;
    use chela_context::{ConversationMessage, Session, Spend};
    use chela_transport::ExitCode;
    use std::collections::HashMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::SystemTime;

    struct Seeded {
        home: PathBuf,
        db: PathBuf,
        /// (cwd, session id, message ids in order)
        sessions: Vec<(String, String, Vec<i64>)>,
    }

    fn seed(name: &str, sessions: &[(&str, &[&str])]) -> Seeded {
        let home = std::env::temp_dir().join(format!(
            "chela-b58-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let db = home.join("sessions.db");
        let mut out = Vec::new();
        for (cwd, texts) in sessions {
            let cwd = real_cwd(&home, cwd);
            let mut store = SessionStore::open_or_create(&db, "m", &cwd).unwrap();
            let id = store.session_id().to_string();
            let mut session = Session::new();
            let mut ids = Vec::new();
            for text in *texts {
                ids.push(session.push(ConversationMessage::user_text(*text)) as i64);
            }
            store.save_turn(&session, 1, &Spend::default()).unwrap();
            drop(store);
            out.push((cwd, id, ids));
        }
        Seeded {
            home,
            db,
            sessions: out,
        }
    }

    fn created_at(db: &Path, session_id: &str, message_id: i64) -> String {
        let conn = rusqlite::Connection::open(db).unwrap();
        conn.query_row(
            "SELECT created_at FROM messages WHERE session_id=?1 AND message_id=?2",
            rusqlite::params![session_id, message_id],
            |row| row.get(0),
        )
        .unwrap()
    }

    /// A placeholder cwd `/cwd-x` becomes the real directory `<home>/cwd-x` (created,
    /// canonical): the own cwd must resolve (chela#129 A2). Any other path is kept as is.
    fn real_cwd(home: &Path, cwd: &str) -> String {
        let Some(name) = cwd.strip_prefix("/cwd-") else {
            return cwd.to_string();
        };
        let dir = home.join(format!("cwd-{name}"));
        fs::create_dir_all(&dir).unwrap();
        fs::canonicalize(&dir)
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    fn empty_redactor() -> SecretRedactor {
        SecretRedactor::new(&HashMap::new())
    }

    fn run_args(
        db: &Path,
        cwd: &str,
        args: &[&str],
        redactor: &SecretRedactor,
    ) -> (ExitCode, String, String) {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let options = SessionsOptions::parse(&owned).unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let own = CanonicalCwd::resolve(Path::new(&real_cwd(db.parent().unwrap(), cwd)));
        let code = run_resolved(&options, db, own, redactor, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    fn hit_line(
        session_id: &str,
        message_id: i64,
        at: &str,
        cwd: Option<&str>,
        snippet: &str,
    ) -> String {
        match cwd {
            Some(cwd) => format!(
                "{session_id}  msg {message_id}  turn 1  {at}  {cwd}  {snippet}\nresume: chela --continue {session_id} --result chela-continue-{session_id}.json\n"
            ),
            None => format!(
                "{session_id}  msg {message_id}  turn 1  {at}  {snippet}\nresume: chela --continue {session_id} --result chela-continue-{session_id}.json\n"
            ),
        }
    }

    fn files_of(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn search_omits_only_the_injected_interruption_note() {
        let seeded = seed("interruption-search", &[]);
        let cwd = real_cwd(&seeded.home, "/cwd-a");
        let mut store = SessionStore::open_or_create(&seeded.db, "m", &cwd).unwrap();
        let mut session = Session::new();
        let note = chela_context::session::INTERRUPTED_TURN_NOTE;
        let injected = session.push(ConversationMessage::injected_text(note));
        let typed = session.push(ConversationMessage::user_text(note));
        session.push(ConversationMessage::injected_text(format!("{note} other")));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        let (code, out, err) = run_args(
            &seeded.db,
            &cwd,
            &["search", "preceding"],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert!(out.ends_with("2 hits\n"), "{out}");
        assert!(!out.contains(&format!("  msg {injected}  ")), "{out}");
        assert!(out.contains(&format!("  msg {typed}  ")), "{out}");
        assert!(out.contains("finished.] other"), "{out}");
    }

    /// T1 (B1): hits in this cwd only, and `show` replays that session in order.
    #[test]
    fn t1_search_is_scoped_to_this_cwd() {
        let seeded = seed(
            "t1",
            &[
                ("/cwd-a", &["alpha one", "alpha two"]),
                ("/cwd-b", &["alpha other"]),
            ],
        );
        let (cwd_a, id_a, ids_a) = &seeded.sessions[0];
        let at1 = created_at(&seeded.db, id_a, ids_a[0]);
        let at2 = created_at(&seeded.db, id_a, ids_a[1]);
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["search", "alpha"], &empty_redactor());
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(err, "");
        let expected = format!(
            "{}{}2 hits\n",
            hit_line(id_a, ids_a[0], &at1, None, "[alpha] one"),
            hit_line(id_a, ids_a[1], &at2, None, "[alpha] two"),
        );
        assert_eq!(out, expected);
        assert!(!out.contains("alpha other"));
        let (code, shown, err) = run_args(&seeded.db, cwd_a, &["show", id_a], &empty_redactor());
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(err, "");
        assert_eq!(
            shown,
            "--- msg 1 (turn 1) ---\nalpha one\n--- msg 2 (turn 1) ---\nalpha two\n"
        );
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// Refs #768: `show` prints a compacted session in conversation order, summary first.
    #[test]
    fn t_show_replays_a_compacted_session_in_conversation_order() {
        use chela_context::compaction::{rebuild_session, SUMMARY_PREFIX};
        let seeded = seed("t-order", &[("/cwd-a", &["one", "two", "three"])]);
        let (cwd_a, id_a, _) = &seeded.sessions[0];
        let mut store = SessionStore::resume_latest(&seeded.db, cwd_a)
            .unwrap()
            .expect("the seeded session resumes");
        let session = store.load_session().unwrap();
        let kept = session.messages[2].clone();
        let summary = ConversationMessage::user_text(format!("{SUMMARY_PREFIX}\n\ncompacted"));
        let compacted = rebuild_session(&session, vec![summary, kept]);
        let (summary_id, kept_id) = (compacted.messages[0].id, compacted.messages[1].id);
        assert!(summary_id > kept_id, "the summary has the higher id");
        store.save_turn(&compacted, 1, &Spend::default()).unwrap();
        drop(store);
        let (code, out, err) = run_args(
            &seeded.db,
            cwd_a,
            &["show", id_a.as_str()],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(err, "");
        assert_eq!(
            out,
            format!(
                "--- msg {summary_id} (turn 1) ---\n{SUMMARY_PREFIX}\n\ncompacted\n\
                 --- msg {kept_id} (turn 1) ---\nthree\n"
            )
        );
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#1412: the resume hint names a per-session file, never `result.json`.
    #[test]
    fn t1b_resume_hint_never_names_result_json() {
        let seeded = seed("t1b", &[("/cwd-a", &["alpha one"])]);
        let (cwd_a, id_a, _) = &seeded.sessions[0];
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["search", "alpha"], &empty_redactor());
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert!(!out.contains(" result.json"), "{out}");
        assert!(
            out.contains(&format!(
                "resume: chela --continue {id_a} --result chela-continue-{id_a}.json"
            )),
            "{out}"
        );
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// T2 (B2): `--all-cwd` returns both cwds and prints each cwd.
    #[test]
    fn t2_all_cwd_shows_each_cwd() {
        let seeded = seed(
            "t2",
            &[
                ("/cwd-a", &["alpha decision in a"]),
                ("/cwd-b", &["alpha decision in b"]),
            ],
        );
        let (cwd_a, id_a, _) = &seeded.sessions[0];
        let (cwd_b, id_b, _) = &seeded.sessions[1];
        let at_a = created_at(&seeded.db, id_a, 1);
        let at_b = created_at(&seeded.db, id_b, 1);
        let (code, out, err) = run_args(
            &seeded.db,
            cwd_a,
            &["search", "alpha", "--all-cwd"],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(err, "");
        let expected = format!(
            "{}{}2 hits\n",
            hit_line(id_a, 1, &at_a, Some(cwd_a), "[alpha] decision in a"),
            hit_line(id_b, 1, &at_b, Some(cwd_b), "[alpha] decision in b"),
        );
        assert_eq!(out, expected);
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// T3 (B3): a cwd with no sessions prints `0 hits` and exits 0.
    #[test]
    fn t3_cwd_with_no_sessions_is_zero_hits() {
        let seeded = seed("t3", &[("/cwd-a", &["alpha decision"])]);
        let (code, out, err) = run_args(
            &seeded.db,
            "/cwd-empty",
            &["search", "alpha"],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(err, "");
        assert_eq!(out, "0 hits\n");
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// T4 (B4): default mode quotes hostile input, so each search exits 0.
    #[test]
    fn t4_default_mode_quotes_hostile_queries() {
        let seeded = seed("t4", &[("/cwd-a", &["alpha decision"])]);
        for query in ["foo\"", "AND", "a NEAR(", "col:x", "*", "chela-context"] {
            let (code, out, err) =
                run_args(&seeded.db, "/cwd-a", &["search", query], &empty_redactor());
            assert_eq!(code, ExitCode::Clean, "{query}: {err}");
            assert_eq!(err, "", "{query}");
            assert_eq!(out, "0 hits\n", "{query}");
            assert!(!out.contains("SELECT"), "{query}");
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// T5 (B5): `--raw` maps a MATCH syntax error to exit 1 with a fixed message.
    /// No SQLite detail and no part of the query is echoed (review round 3, B15).
    #[test]
    fn t5_raw_mode_reports_invalid_query() {
        let seeded = seed("t5", &[("/cwd-a", &["alpha decision"])]);
        for query in ["foo\"", "AND", "col:x", "*", "chela-context"] {
            let (code, out, err) = run_args(
                &seeded.db,
                "/cwd-a",
                &["search", query, "--raw"],
                &empty_redactor(),
            );
            assert_eq!(code, ExitCode::TaskFailed, "{query}: {err}");
            assert_eq!(out, "", "{query}");
            assert_eq!(
                err, "chela sessions: invalid search query (FTS5 syntax); see --help\n",
                "{query}"
            );
            assert!(!err.contains(query), "{query}: echoed input in {err:?}");
            assert!(!err.contains("SELECT"), "{query}: {err}");
            assert!(!err.contains("messages_fts"), "{query}: {err}");
            assert!(!err.contains("snippet("), "{query}: {err}");
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// T6 (B6): an empty or whitespace query is a usage error before any SQL.
    #[test]
    fn t6_empty_query_is_a_usage_error() {
        let home = std::env::temp_dir().join(format!("chela-b58-t6-{}", std::process::id()));
        let _ = fs::create_dir_all(&home);
        for query in ["", "   ", "\t"] {
            let args = vec!["search".to_string(), query.to_string()];
            let err = SessionsOptions::parse(&args).unwrap_err();
            assert_eq!(err, "search query must not be empty");
        }
        assert!(!home.join("sessions.db").exists());
        let _ = fs::remove_dir_all(&home);
    }

    /// T7 (B7): a missing store is an error and the file is not created.
    #[test]
    fn t7_missing_db_is_not_created() {
        let home = std::env::temp_dir().join(format!(
            "chela-b58-t7-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&home).unwrap();
        let db = home.join("sessions.db");
        let (code, out, err) = run_args(&db, "/cwd-a", &["search", "alpha"], &empty_redactor());
        assert_eq!(code, ExitCode::TaskFailed);
        assert_eq!(out, "");
        assert_eq!(
            err,
            format!("chela sessions: no session store at {}\n", db.display())
        );
        assert!(!db.exists());
        let _ = fs::remove_dir_all(&home);
    }

    /// T8 (B8): search does not change the session row count or the schema.
    #[test]
    fn t8_search_does_not_change_rows_or_schema() {
        let seeded = seed("t8", &[("/cwd-a", &["alpha decision"])]);
        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        let before_count: i64 = conn
            .query_row("SELECT count(*) FROM sessions", [], |row| row.get(0))
            .unwrap();
        let before_schema: Vec<String> = conn
            .prepare("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY sql")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let before_row: String = conn
            .query_row(
                "SELECT id || status || updated_at || ifnull(heartbeat_at,'') FROM sessions",
                [],
                |row| row.get(0),
            )
            .unwrap();
        drop(conn);
        let (code, out, err) = run_args(
            &seeded.db,
            "/cwd-a",
            &["search", "alpha"],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::Clean, "{err}{out}");
        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        let after_count: i64 = conn
            .query_row("SELECT count(*) FROM sessions", [], |row| row.get(0))
            .unwrap();
        let after_schema: Vec<String> = conn
            .prepare("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY sql")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let after_row: String = conn
            .query_row(
                "SELECT id || status || updated_at || ifnull(heartbeat_at,'') FROM sessions",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(after_count, before_count);
        assert_eq!(after_schema, before_schema);
        assert_eq!(after_row, before_row);
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// T9 (B9): a hit inside a huge message is the 24-token snippet, not the body.
    #[test]
    fn t9_snippet_is_bounded_on_a_huge_message() {
        let left = (0..40)
            .map(|i| format!("L{i:02}"))
            .collect::<Vec<_>>()
            .join(" ");
        let right = (0..40)
            .map(|i| format!("R{i:02}"))
            .collect::<Vec<_>>()
            .join(" ");
        let pad = "x".repeat(70_000);
        let huge = format!("{pad} {left} alpha {right} {pad}");
        assert!(huge.len() > 64 * 1024);
        let seeded = seed("t9", &[("/cwd-a", &[huge.as_str()])]);
        let (cwd, id, _) = &seeded.sessions[0];
        let at = created_at(&seeded.db, id, 1);
        let snippet = "…L29 L30 L31 L32 L33 L34 L35 L36 L37 L38 L39 [alpha] R00 R01 R02 R03 R04 R05 R06 R07 R08 R09 R10 R11…";
        assert!(snippet.split_whitespace().count() <= 24);
        let (code, out, err) = run_args(&seeded.db, cwd, &["search", "alpha"], &empty_redactor());
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(err, "");
        assert_eq!(
            out,
            format!("{}1 hits\n", hit_line(id, 1, &at, None, snippet))
        );
        assert!(out.len() < 500);
        assert!(!out.contains(&pad));
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// T10 (B10): `show` of another cwd is refused without `--all-cwd`.
    #[test]
    fn t10_show_refuses_another_cwd() {
        let seeded = seed(
            "t10",
            &[("/cwd-a", &["alpha here"]), ("/cwd-b", &["alpha there"])],
        );
        let id_b = &seeded.sessions[1].1;
        let (code, out, err) = run_args(&seeded.db, "/cwd-a", &["show", id_b], &empty_redactor());
        assert_eq!(code, ExitCode::TaskFailed);
        assert_eq!(out, "");
        assert_eq!(err, "session is not in this cwd (use --all-cwd)\n");
        let (code, out, err) = run_args(
            &seeded.db,
            "/cwd-a",
            &["show", id_b, "--all-cwd"],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(err, "");
        assert_eq!(out, "--- msg 1 (turn 1) ---\nalpha there\n");
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// T11 (B11): an unknown session id.
    #[test]
    fn t11_show_unknown_id() {
        let seeded = seed("t11", &[("/cwd-a", &["alpha here"])]);
        let (code, out, err) = run_args(
            &seeded.db,
            "/cwd-a",
            &["show", "no-such-session"],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::TaskFailed);
        assert_eq!(out, "");
        assert_eq!(err, "no such session\n");
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// T12 (B12): `--limit` accepts 1..=500 and rejects 0, 501 and non-integers.
    #[test]
    fn t12_limit_is_validated() {
        let home = std::env::temp_dir().join(format!("chela-b58-t12-{}", std::process::id()));
        let _ = fs::create_dir_all(&home);
        for (args, message) in [
            (
                vec!["search", "alpha", "--limit", "0"],
                "limit must be 1..=500, got 0",
            ),
            (
                vec!["search", "alpha", "--limit", "501"],
                "limit must be 1..=500, got 501",
            ),
            (
                vec!["search", "alpha", "--limit", "abc"],
                "invalid limit (expected an integer 1..=500)",
            ),
        ] {
            let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(SessionsOptions::parse(&owned).unwrap_err(), message);
        }
        let seeded = seed("t12b", &[("/cwd-a", &["alpha one", "alpha two"])]);
        let (cwd, id, _) = &seeded.sessions[0];
        let at = created_at(&seeded.db, id, 1);
        let (code, out, err) = run_args(
            &seeded.db,
            cwd,
            &["search", "alpha", "--limit", "1"],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(
            out,
            format!("{}1 hits\n", hit_line(id, 1, &at, None, "[alpha] one"))
        );
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// T13 (B13): a search creates no file and does not touch the database mtime.
    #[test]
    fn t13_search_writes_nothing() {
        let seeded = seed("t13", &[("/cwd-a", &["alpha decision"])]);
        let before = files_of(&seeded.home);
        let mtime = fs::metadata(&seeded.db).unwrap().modified().unwrap();
        let (code, _, err) = run_args(
            &seeded.db,
            "/cwd-a",
            &["search", "alpha"],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(files_of(&seeded.home), before);
        assert!(!seeded.home.join("logs").exists());
        assert_eq!(fs::metadata(&seeded.db).unwrap().modified().unwrap(), mtime);
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// T14 (B14): OSC, CSI, bidi and NUL bytes never reach search or show output.
    #[test]
    fn t14_control_and_bidi_bytes_are_not_printed() {
        let hostile = "alpha \u{1b}]0;evil\u{7} \u{1b}[31mred\u{1b}[0m \u{202e}hid \u{0} tail";
        let seeded = seed("t14", &[("/cwd-a", &[hostile])]);
        let (cwd, id, _) = &seeded.sessions[0];
        let at = created_at(&seeded.db, id, 1);
        let snippet = "[alpha] ]0;evil [31mred[0m hid tail";
        let (code, out, err) = run_args(&seeded.db, cwd, &["search", "alpha"], &empty_redactor());
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(
            out,
            format!("{}1 hits\n", hit_line(id, 1, &at, None, snippet))
        );
        let (code, shown, err) = run_args(&seeded.db, cwd, &["show", id], &empty_redactor());
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(
            shown,
            "--- msg 1 (turn 1) ---\nalpha ]0;evil [31mred[0m hid  tail\n"
        );
        for blob in [&out, &shown] {
            assert!(!blob.contains('\u{1b}'), "{blob:?}");
            assert!(!blob.contains('\u{7}'), "{blob:?}");
            assert!(!blob.contains('\u{202e}'), "{blob:?}");
            assert!(!blob.contains('\u{0}'), "{blob:?}");
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// T15 (B15): a `ghp_` token and a registered secret are redacted in search and show.
    #[test]
    fn t15_secrets_are_redacted_in_snippet_and_show() {
        let token = format!("ghp_{}", "J".repeat(36));
        let secret = "sess-secret-value-b58";
        let text = format!("alpha {token} {secret} end");
        let seeded = seed("t15", &[("/cwd-a", &[text.as_str()])]);
        let (cwd, id, _) = &seeded.sessions[0];
        let at = created_at(&seeded.db, id, 1);
        let mut known = HashMap::new();
        known.insert("SESS_SECRET".to_string(), secret.to_string());
        let redactor = SecretRedactor::new(&known);
        let snippet = "[alpha] [REDACTED:github-token] [REDACTED:SESS_SECRET] end";
        let (code, out, err) = run_args(&seeded.db, cwd, &["search", "alpha"], &redactor);
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(err, "");
        assert_eq!(
            out,
            format!("{}1 hits\n", hit_line(id, 1, &at, None, snippet))
        );
        let (code, shown, err) = run_args(&seeded.db, cwd, &["show", id], &redactor);
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(
            shown,
            "--- msg 1 (turn 1) ---\nalpha [REDACTED:github-token] [REDACTED:SESS_SECRET] end\n"
        );
        for blob in [&out, &shown] {
            assert!(blob.contains("[REDACTED:github-token]"), "{blob}");
            assert!(blob.contains("[REDACTED:SESS_SECRET]"), "{blob}");
            assert!(!blob.contains(&token), "{blob}");
            assert!(!blob.contains(secret), "{blob}");
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// T16 (B16): `show` without `--full` prints at most 2 KiB plus the more-bytes line.
    #[test]
    fn t16_show_bounds_a_large_message() {
        let body = "A".repeat(1024 * 1024);
        let seeded = seed("t16", &[("/cwd-a", &[body.as_str()])]);
        let (cwd, id, _) = &seeded.sessions[0];
        let (code, out, err) = run_args(&seeded.db, cwd, &["show", id], &empty_redactor());
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(err, "");
        let mut lines = out.lines();
        assert_eq!(lines.next().unwrap(), "--- msg 1 (turn 1) ---");
        let printed = lines.next().unwrap();
        assert_eq!(printed.len(), 2048);
        assert!(printed.chars().all(|c| c == 'A'));
        assert_eq!(lines.next().unwrap(), "… (1046528 more bytes, --full)");
        assert_eq!(lines.next(), None);
        let (code, full, err) =
            run_args(&seeded.db, cwd, &["show", id, "--full"], &empty_redactor());
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert!(full.contains(&body));
        assert!(!full.contains("more bytes"));
        let _ = fs::remove_dir_all(&seeded.home);
    }

    #[test]
    fn show_masks_a_complete_value_before_bounding_text() {
        let head = format!("{} ", "x".repeat(SHOW_BYTES - 14));
        let body = format!("{head}dckr_pat_Fake0123456789abcDEFghiJK tail");
        let seeded = seed("show-mask-before-bound", &[("/cwd-a", &[&body])]);
        let (cwd, id, _) = &seeded.sessions[0];
        let (code, out, err) = run_args(&seeded.db, cwd, &["show", id], &empty_redactor());
        assert_eq!((code, err.as_str()), (ExitCode::Clean, ""));
        assert_eq!(out.lines().nth(1), Some(head.as_str()));
        assert!(out.contains("more bytes, --full"));
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// I1: search and show see a committed row before any checkpoint, and write nothing.
    #[test]
    fn t_i1_uncheckpointed_wal_row_is_found() {
        let home = std::env::temp_dir().join(format!(
            "chela-b58-wal-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let db = home.join("sessions.db");
        let cwd = &real_cwd(&home, "/cwd-wal");
        let mut store = SessionStore::open_or_create(&db, "m", cwd).unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("wal-marker-unique"));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        let id = store.session_id().to_string();
        let before = files_of(&home);
        let mtime = fs::metadata(&db).unwrap().modified().unwrap();
        let (code, out, err) = run_args(
            &db,
            cwd,
            &["search", "wal-marker-unique"],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert!(out.contains("wal-marker-unique"), "{out}");
        assert!(out.contains(&id), "{out}");
        let (code, shown, err) = run_args(&db, cwd, &["show", &id], &empty_redactor());
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert!(shown.contains("wal-marker-unique"), "{shown}");
        assert_eq!(files_of(&home), before, "search created a file");
        assert_eq!(fs::metadata(&db).unwrap().modified().unwrap(), mtime);
        drop(store);
        let _ = fs::remove_dir_all(&home);
    }

    /// B15: a query that is only part of a token must not print any 6-char fragment.
    #[test]
    fn t15b_substring_query_does_not_leak_secret_fragments() {
        let token = format!("ghp_{}", "J".repeat(36));
        let secret = "sess-secret-value-b58";
        let text = format!("alpha {token} middle {secret} end");
        let seeded = seed("t15b", &[("/cwd-a", &[text.as_str()])]);
        let (cwd, _, _) = &seeded.sessions[0];
        let mut known = HashMap::new();
        known.insert("SESS_SECRET".to_string(), secret.to_string());
        let redactor = SecretRedactor::new(&known);
        for args in [
            vec!["search", "ghp"],
            vec!["search", "sess"],
            vec!["search", "ghp", "--raw"],
            vec!["search", "sess", "--raw"],
        ] {
            let (code, out, err) = run_args(&seeded.db, cwd, &args, &redactor);
            assert_eq!(code, ExitCode::Clean, "{args:?} {err}");
            assert_eq!(err, "", "{args:?}");
            assert_no_six_char_fragments(&out, &token);
            assert_no_six_char_fragments(&out, secret);
            assert!(out.contains("[REDACTED:github-token]"), "{args:?} {out}");
            assert!(out.contains("[REDACTED:SESS_SECRET]"), "{args:?} {out}");
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    fn assert_no_six_char_fragments(blob: &str, secret: &str) {
        let chars: Vec<char> = secret.chars().collect();
        if chars.len() < 6 {
            return;
        }
        for window in chars.windows(6) {
            let frag: String = window.iter().collect();
            assert!(!blob.contains(&frag), "leaked {frag} in {blob}");
        }
    }

    /// B9: a 1 MiB row never prints a search line over 240 bytes.
    #[test]
    fn t9b_snippet_lines_are_byte_capped() {
        let huge = "Z".repeat(1024 * 1024);
        let text = format!("alpha {huge} secretmarker tailword");
        let seeded = seed("t9b", &[("/cwd-a", &[text.as_str()])]);
        let (cwd, _, _) = &seeded.sessions[0];
        for query in ["alpha", "secretmarker", "tailword"] {
            let (code, out, err) = run_args(&seeded.db, cwd, &["search", query], &empty_redactor());
            assert_eq!(code, ExitCode::Clean, "{query} {err}");
            assert!(out.contains("1 hits"), "{query} {out}");
            for line in out.lines() {
                assert!(line.len() <= 240, "{query} line is {} bytes", line.len());
            }
            assert!(!out.contains(&"Z".repeat(300)), "{query}");
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// S1: `/tmp/x` and `/private/tmp/x` are the same directory; a sibling is not.
    #[cfg(target_os = "macos")]
    #[test]
    fn t_s1_canonical_cwd_matches_tmp_and_private_tmp() {
        let name = format!(
            "chela-b58-canon-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let via_tmp = std::path::PathBuf::from("/tmp").join(&name);
        let via_private = std::path::PathBuf::from("/private/tmp").join(&name);
        let sibling = std::path::PathBuf::from("/tmp").join(format!("{name}-sib"));
        fs::create_dir_all(&via_tmp).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        let stored = via_private.to_string_lossy().into_owned();
        let seeded = seed("s1", &[(&stored, &["canon-marker alpha"])]);
        let (code, out, err) = run_args(
            &seeded.db,
            &via_tmp.to_string_lossy(),
            &["search", "canon-marker"],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert!(out.contains("canon-marker"), "{out}");
        let (code, missed, err) = run_args(
            &seeded.db,
            &sibling.to_string_lossy(),
            &["search", "canon-marker"],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(missed, "0 hits\n", "{missed}");
        let _ = fs::remove_dir_all(&via_tmp);
        let _ = fs::remove_dir_all(&sibling);
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// S1: a highlight must not wrap or enter a redaction marker.
    #[test]
    fn t_s1_highlight_does_not_wrap_a_redaction_marker() {
        let token = format!("ghp_{}", "J".repeat(36));
        let text = format!("pre{token}post tail");
        let seeded = seed("hl", &[("/cwd-a", &[text.as_str()])]);
        let (cwd, _, _) = &seeded.sessions[0];
        let (code, out, err) = run_args(&seeded.db, cwd, &["search", "preghp"], &empty_redactor());
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert!(out.contains("[REDACTED:github-token]"), "{out}");
        assert!(!out.contains("[pre[REDACTED"), "{out}");
        assert!(!out.contains("]]"), "{out}");
        assert_no_six_char_fragments(&out, &token);
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// B14: raw-query errors and limit errors print no ESC, BEL, bidi or NUL.
    #[test]
    fn t_b14_diagnostics_strip_controls() {
        let hostile = "x\u{1b}]0;evil\u{7}\u{202e}";
        let seeded = seed("b14d", &[("/cwd-a", &["alpha"])]);
        let (cwd, _, _) = &seeded.sessions[0];
        let (code, out, err) = run_args(
            &seeded.db,
            cwd,
            &["search", &format!("{hostile}:z"), "--raw"],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::TaskFailed, "{out}");
        assert_no_control_bytes(&out);
        assert_no_control_bytes(&err);
        let limit = format!("bad{hostile}");
        let parsed =
            SessionsOptions::parse(&["search".into(), "alpha".into(), "--limit".into(), limit])
                .unwrap_err();
        let shown = diagnostic_line(&empty_redactor(), &parsed);
        assert_no_control_bytes(&shown);
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// B15: whole and partial credentials in raw queries, bad limits and `show`
    /// ids echo no 6-char secret fragment on stdout or stderr (review round 3).
    #[test]
    fn t_b15_rejected_input_does_not_echo_secrets() {
        let token = format!("ghp_{}", "J".repeat(36));
        let secret = "nvprivatecode-b58-value";
        let payload = token.trim_start_matches("ghp_").to_string();
        let mut known = HashMap::new();
        known.insert("SESS_SECRET".to_string(), secret.to_string());
        let redactor = SecretRedactor::new(&known);
        let seeded = seed("b15r", &[("/cwd-a", &["alpha"])]);
        let (cwd, _, _) = &seeded.sessions[0];
        let whole_and_partial = || {
            vec![
                token.clone(),
                payload.clone(),
                payload[..10].to_string(),
                "ghp".to_string(),
                secret.to_string(),
                "nvprivatecode".to_string(),
                "b58-value".to_string(),
                secret[..10].to_string(),
                format!("{token}:x"),
                format!("{secret}:x"),
            ]
        };
        for query in whole_and_partial() {
            let (code, out, err) =
                run_args(&seeded.db, cwd, &["search", &query, "--raw"], &redactor);
            // A bare credential-shaped word is valid FTS5 and simply finds nothing;
            // a query with a hyphen or colon is rejected. Either way nothing leaks.
            let blob = format!("{out}{err}");
            match code {
                ExitCode::TaskFailed => {
                    assert_eq!(
                        err, "chela sessions: invalid search query (FTS5 syntax); see --help\n",
                        "{query}: SQLite detail or input echoed"
                    );
                }
                ExitCode::Clean => assert_eq!(out, "0 hits\n", "{query}"),
                other => panic!("{query}: unexpected {other:?} ({blob})"),
            }
            assert_no_six_char_fragments(&blob, &token);
            assert_no_six_char_fragments(&blob, &payload);
            assert_no_six_char_fragments(&blob, secret);
            assert_no_control_bytes(&blob);
        }
        for value in whole_and_partial() {
            let parsed = SessionsOptions::parse(&[
                "search".into(),
                "alpha".into(),
                "--limit".into(),
                value.clone(),
            ])
            .unwrap_err();
            let shown = diagnostic_line(&redactor, &parsed);
            assert_no_six_char_fragments(&shown, &token);
            assert_no_six_char_fragments(&shown, &payload);
            assert_no_six_char_fragments(&shown, secret);
        }
        for id in whole_and_partial() {
            let (code, out, err) = run_args(&seeded.db, cwd, &["show", &id], &redactor);
            assert_eq!(code, ExitCode::TaskFailed, "{id} {out}");
            let blob = format!("{out}{err}");
            assert_no_six_char_fragments(&blob, &token);
            assert_no_six_char_fragments(&blob, &payload);
            assert_no_six_char_fragments(&blob, secret);
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// B58 fix round 4 (review I2): a secrets file whose unsupported line holds
    /// a value must not put that value, or a 6-char fragment of it, on stderr or
    /// stdout. A failed load also means the stored value is not registered, so
    /// only the pattern scrub applies.
    #[test]
    fn t_b15_secrets_load_failure_does_not_echo_the_value() {
        let value = "UNSUPPORTEDVALUE_b58fix4_987654";
        let home = std::env::temp_dir().join(format!(
            "chela-b58-badsecrets-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let config = home.join("secrets.yaml");
        fs::write(&config, format!("QA_REGISTERED: {value}\n")).unwrap();

        let error = match chela_kernel::secrets::load_secrets(Some(&config)) {
            Ok(_) => panic!("unsupported YAML must fail"),
            Err(error) => error,
        };
        assert!(
            !error.contains("UNSUPPORTEDVALUE"),
            "parser echoed the value: {error}"
        );
        assert_no_six_char_fragments(&error, value);

        let mut warning = Vec::new();
        let redactor = secrets_or_pattern(Err(error), SecretsUser::Sessions, &mut warning);
        let warning = String::from_utf8(warning).unwrap();
        assert!(
            warning.contains("could not load registered secrets"),
            "{warning}"
        );
        assert!(!warning.contains("UNSUPPORTEDVALUE"), "{warning}");
        assert_no_six_char_fragments(&warning, value);

        // The pattern scrub still masks a credential-shaped token in stored text.
        let token = format!("ghp_{}", "K".repeat(36));
        let text = format!("alpha {token}");
        let seeded = seed("b15secrets", &[("/cwd-a", &[text.as_str()])]);
        let (cwd, _, _) = &seeded.sessions[0];
        let (code, out, err) = run_args(&seeded.db, cwd, &["search", "alpha"], &redactor);
        assert_eq!(code, ExitCode::Clean, "{out}{err}");
        assert!(out.contains("[REDACTED:github-token]"), "{out}");
        assert!(!out.contains(&token), "{out}");
        assert_no_six_char_fragments(&out, value);
        assert_no_six_char_fragments(&err, value);

        let _ = fs::remove_dir_all(&seeded.home);
        let _ = fs::remove_dir_all(&home);
    }

    fn assert_no_control_bytes(blob: &str) {
        let bytes = blob.as_bytes();
        assert!(!bytes.contains(&0x1b), "{blob:?}");
        assert!(!bytes.contains(&0x07), "{blob:?}");
        assert!(!bytes.contains(&0x00), "{blob:?}");
        assert!(!blob.contains('\u{202e}'), "{blob:?}");
    }

    /// chela#129: one hit whose stored cwd cannot be read is skipped and the count is
    /// reported once; the rest of the search returns. Mutation: abort on the unreadable
    /// cwd -> the exit code is TaskFailed and this fails. `show` keeps the cwd cause.
    #[cfg(unix)]
    #[test]
    fn t_search_skips_unreadable_cwd_and_reports_count_once() {
        let seeded = seed("search-skip", &[("/cwd-a", &["alpha one"])]);
        let looped = seeded.home.join("loop-a");
        std::os::unix::fs::symlink(seeded.home.join("loop-b"), &looped).unwrap();
        std::os::unix::fs::symlink(&looped, seeded.home.join("loop-b")).unwrap();
        let mut bad =
            SessionStore::open_or_create(&seeded.db, "m", &looped.to_string_lossy()).unwrap();
        let bad_id = bad.session_id().to_string();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("alpha two"));
        bad.save_turn(&session, 1, &Spend::default()).unwrap();
        drop(bad);

        let (cwd_a, id_a, ids_a) = &seeded.sessions[0];
        let at = created_at(&seeded.db, id_a, ids_a[0]);
        let kind = std::fs::canonicalize(&looped).unwrap_err().kind();
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["search", "alpha"], &empty_redactor());
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(
            out,
            format!(
                "{}1 hits (1 skipped)\n",
                hit_line(id_a, ids_a[0], &at, None, "[alpha] one")
            )
        );
        assert_eq!(
            err,
            format!(
                "chela sessions: skipped 1 hit(s) whose stored directory could not be read ({kind:?})\n"
            )
        );
        let (code, _, err) = run_args(
            &seeded.db,
            cwd_a,
            &["show", bad_id.as_str()],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::TaskFailed);
        assert_eq!(
            err,
            format!("chela sessions: cannot read the session's stored directory: {kind:?}\n")
        );
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// True when mode 000 still blocks directory traversal (false for root).
    #[cfg(unix)]
    fn chmod_blocks() -> bool {
        unsafe { libc::geteuid() != 0 }
    }

    /// The modes an unreadable-directory test runs in: the root fallback always, and the
    /// chmod one when mode 000 blocks (chela#162 154.4e: never a vacuous early return).
    #[cfg(unix)]
    fn unreadable_modes() -> Vec<bool> {
        if chmod_blocks() {
            vec![false, true]
        } else {
            vec![true]
        }
    }

    /// A directory that cannot be read, for the own-cwd and stored-cwd tests. Not as root:
    /// `<home>/<stem>/inner` under a mode-000 parent while locked (PermissionDenied). Root
    /// ignores mode 000, so there it is a path with an over-long name (InvalidFilename).
    #[cfg(unix)]
    struct Unreadable {
        path: PathBuf,
        kind: std::io::ErrorKind,
        parent: Option<PathBuf>,
    }

    #[cfg(unix)]
    impl Unreadable {
        fn new(home: &Path, stem: &str, as_root: bool) -> Self {
            if as_root {
                let path = home.join(format!("{stem}-{}", "n".repeat(300)));
                let kind = std::io::ErrorKind::InvalidFilename;
                return Self {
                    path,
                    kind,
                    parent: None,
                };
            }
            let parent = home.join(stem);
            let path = parent.join("inner");
            fs::create_dir_all(&path).unwrap();
            let kind = std::io::ErrorKind::PermissionDenied;
            let parent = Some(parent);
            Self { path, kind, parent }
        }

        fn path_str(&self) -> String {
            self.path.to_string_lossy().into_owned()
        }

        fn set_mode(&self, mode: u32) -> std::io::Result<()> {
            use std::os::unix::fs::PermissionsExt;
            match &self.parent {
                Some(parent) => fs::set_permissions(parent, fs::Permissions::from_mode(mode)),
                None => Ok(()),
            }
        }

        fn lock(&self) {
            self.set_mode(0o000).unwrap();
        }

        fn unlock(&self) {
            self.set_mode(0o755).unwrap();
        }
    }

    /// Unlocks on a failed assert too, so the temp tree can be removed (the tree may be gone).
    #[cfg(unix)]
    impl Drop for Unreadable {
        fn drop(&mut self) {
            let _ = self.set_mode(0o755);
        }
    }

    /// A looped directory under `home` (canonicalize fails with the filesystem-loop kind).
    #[cfg(unix)]
    fn looped_under(home: &Path, stem: &str) -> (std::path::PathBuf, std::io::ErrorKind) {
        let a = home.join(format!("{stem}-a"));
        std::os::unix::fs::symlink(home.join(format!("{stem}-b")), &a).unwrap();
        std::os::unix::fs::symlink(&a, home.join(format!("{stem}-b"))).unwrap();
        let kind = std::fs::canonicalize(&a).unwrap_err().kind();
        (a, kind)
    }

    /// Seed one session at `cwd` with one message `text`; returns its id.
    fn seed_session(db: &Path, cwd: &str, text: &str) -> String {
        let mut store = SessionStore::open_or_create(db, "m", cwd).unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text(text));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        store.session_id().to_string()
    }

    /// chela#129 A1-B1: the user's own cwd unreadable: the search fails with "current
    /// directory" and the cause, nonzero exit, no "skipped" line, no hits.
    #[cfg(unix)]
    #[test]
    fn a1_b1_own_cwd_unreadable_fails_with_the_cause() {
        for as_root in unreadable_modes() {
            let seeded = seed(&format!("a1-b1-{as_root}"), &[("/cwd-a", &["alpha one"])]);
            let own = Unreadable::new(&seeded.home, "locked", as_root);
            let own_s = own.path_str();
            own.lock();
            let (code, out, err) =
                run_args(&seeded.db, &own_s, &["search", "alpha"], &empty_redactor());
            own.unlock();
            assert_eq!(code, ExitCode::TaskFailed, "{err}");
            assert_eq!(
                err,
                format!(
                    "chela sessions: cannot resolve the current directory: {:?}\n",
                    own.kind
                )
            );
            assert!(
                !err.contains("skipped"),
                "no skip line for the own cwd: {err}"
            );
            assert!(
                !err.contains(&own_s),
                "the cause is a kind, not a path: {err}"
            );
            assert_eq!(out, "");
            let _ = fs::remove_dir_all(&seeded.home);
        }
    }

    /// chela#129 A1-B2: one stored cwd unreadable: that hit is skipped, the count is 1 with
    /// its kind, the other hit is returned, exit 0.
    #[cfg(unix)]
    #[test]
    fn a1_b2_one_unreadable_stored_cwd_is_skipped_with_its_kind() {
        for as_root in unreadable_modes() {
            let seeded = seed(&format!("a1-b2-{as_root}"), &[("/cwd-a", &["alpha one"])]);
            let denied = Unreadable::new(&seeded.home, "locked", as_root);
            seed_session(&seeded.db, &denied.path_str(), "alpha two");
            denied.lock();
            let (cwd_a, id_a, ids_a) = &seeded.sessions[0];
            let at = created_at(&seeded.db, id_a, ids_a[0]);
            let (code, out, err) =
                run_args(&seeded.db, cwd_a, &["search", "alpha"], &empty_redactor());
            denied.unlock();
            assert_eq!(code, ExitCode::Clean, "{err}");
            assert_eq!(
                out,
                format!(
                    "{}1 hits (1 skipped)\n",
                    hit_line(id_a, ids_a[0], &at, None, "[alpha] one")
                )
            );
            assert_eq!(
                err,
                format!(
                    "chela sessions: skipped 1 hit(s) whose stored directory could not be \
                     read ({:?})\n",
                    denied.kind
                )
            );
            let _ = fs::remove_dir_all(&seeded.home);
        }
    }

    /// chela#129 A1-B3: two unreadable stored cwds are reported once, with count 2 and both
    /// distinct kinds (an unreadable directory + a filesystem loop), never a path.
    #[cfg(unix)]
    #[test]
    fn a1_b3_two_bad_hits_reported_once_with_both_kinds() {
        for as_root in unreadable_modes() {
            let seeded = seed(&format!("a1-b3-{as_root}"), &[("/cwd-a", &["alpha one"])]);
            let (looped, loop_kind) = looped_under(&seeded.home, "loop");
            let denied = Unreadable::new(&seeded.home, "locked", as_root);
            seed_session(&seeded.db, &looped.to_string_lossy(), "alpha two");
            seed_session(&seeded.db, &denied.path_str(), "alpha three");
            denied.lock();
            let (cwd_a, id_a, ids_a) = &seeded.sessions[0];
            let at = created_at(&seeded.db, id_a, ids_a[0]);
            let (code, out, err) =
                run_args(&seeded.db, cwd_a, &["search", "alpha"], &empty_redactor());
            denied.unlock();
            assert_eq!(code, ExitCode::Clean, "{err}");
            assert_eq!(
                out,
                format!(
                    "{}1 hits (2 skipped)\n",
                    hit_line(id_a, ids_a[0], &at, None, "[alpha] one")
                )
            );
            let lines: Vec<&str> = err.lines().collect();
            assert_eq!(lines.len(), 1, "reported once: {err}");
            assert!(
                lines[0].starts_with(
                    "chela sessions: skipped 2 hit(s) whose stored directory could not be read ("
                ),
                "{err}"
            );
            assert!(lines[0].contains(&format!("{loop_kind:?}")), "{err}");
            assert!(lines[0].contains(&format!("{:?}", denied.kind)), "{err}");
            assert!(lines[0].ends_with(')'), "{err}");
            assert!(
                !lines[0].contains(&seeded.home.to_string_lossy().to_string()),
                "{err}"
            );
            let _ = fs::remove_dir_all(&seeded.home);
        }
    }

    /// chela#129 A1-B4 / A2-B4: the result limit is reached with a skip already counted and a
    /// further row left unexamined: the skip count is a lower bound ("at least" on stderr and
    /// stdout). Without that further row the count is exact (`a2_b4_*`).
    #[cfg(unix)]
    #[test]
    fn a1_b4_limit_reached_reports_at_least_the_skipped_count() {
        for as_root in unreadable_modes() {
            let seeded = seed(&format!("a1-b4-{as_root}"), &[("/cwd-a", &["alpha keep"])]);
            let denied = Unreadable::new(&seeded.home, "locked", as_root);
            // The bad hit ranks first (the term appears more often), then the good hit fills
            // the one allowed slot: the loop stops at the limit with one skip counted.
            seed_session(&seeded.db, &denied.path_str(), "alpha alpha alpha");
            // A further row (ranked last) that the limited search never examines.
            let tail = "alpha and a long tail of other words";
            // In another directory that exists (a gone one would be shown, chela#162 154.2).
            seed_session(&seeded.db, &real_cwd(&seeded.home, "/cwd-b"), tail);
            denied.lock();
            let (cwd_a, id_a, ids_a) = &seeded.sessions[0];
            let at = created_at(&seeded.db, id_a, ids_a[0]);
            let (code, out, err) = run_args(
                &seeded.db,
                cwd_a,
                &["search", "--limit", "1", "alpha"],
                &empty_redactor(),
            );
            assert_eq!(code, ExitCode::Clean, "{err}");
            assert_eq!(
                out,
                format!(
                    "{}1 hits (at least 1 skipped)\n",
                    hit_line(id_a, ids_a[0], &at, None, "[alpha] keep")
                )
            );
            assert_eq!(
                err,
                format!(
                    "chela sessions: skipped at least 1 hit(s) whose stored directory could not \
                     be read ({:?})\n",
                    denied.kind
                )
            );
            // Without the limit the same run is exact: "skipped 1", "(1 skipped)".
            let (code, out, err) =
                run_args(&seeded.db, cwd_a, &["search", "alpha"], &empty_redactor());
            denied.unlock();
            assert_eq!(code, ExitCode::Clean, "{err}");
            assert!(out.ends_with("1 hits (1 skipped)\n"), "{out}");
            assert!(
                err.starts_with("chela sessions: skipped 1 hit(s) "),
                "not 'at least' when the loop did not stop at the limit: {err}"
            );
            let _ = fs::remove_dir_all(&seeded.home);
        }
    }

    /// Child half of `a2_b1_deleted_own_cwd_fails_search_and_show`: it runs in a process whose
    /// cwd was deleted, calls the real entry ([`run_io`]) and writes what it got to a file.
    #[test]
    #[ignore = "child process of a2_b1_deleted_own_cwd_fails_search_and_show"]
    fn a2_b1_child() {
        let Some(report) = std::env::var_os("CHELA_A2_B1_REPORT") else {
            return;
        };
        let args = std::env::var("CHELA_A2_B1_ARGS").unwrap();
        let args: Vec<String> = args.split('\u{1f}').map(String::from).collect();
        let options = SessionsOptions::parse(&args).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_io(&options, &mut out, &mut err);
        let (out, err) = (
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        );
        fs::write(report, format!("{code:?}\n{out}\u{1f}{err}")).unwrap();
    }

    /// chela#129 A2-B1: `getcwd` fails (the process cwd was deleted): search and show both
    /// fail nonzero with "cannot read the current directory" and the kind, before any hit.
    /// Mutation: `current_dir().unwrap_or_default()` in `run_io` -> "cannot resolve" (red).
    #[cfg(target_os = "linux")]
    #[test]
    fn a2_b1_deleted_own_cwd_fails_search_and_show() {
        let seeded = seed("a2-b1", &[("/cwd-a", &["alpha one"])]);
        let (_, id_a, _) = &seeded.sessions[0];
        let report = seeded.home.join("report");
        for args in [vec!["search", "alpha"], vec!["show", id_a.as_str()]] {
            let gone = seeded.home.join("gone");
            fs::create_dir(&gone).unwrap();
            let child = std::process::Command::new("/bin/sh")
                .args(["-c", r#"cd "$1" && rmdir "$1" && shift && exec "$@""#, "sh"])
                .arg(&gone)
                .arg(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "sessions::tests::a2_b1_child"])
                .env("CHELA_HOME", &seeded.home)
                .env("XDG_CONFIG_HOME", &seeded.home)
                .env("CHELA_A2_B1_REPORT", &report)
                .env("CHELA_A2_B1_ARGS", args.join("\u{1f}"))
                .output()
                .unwrap();
            assert!(child.status.success(), "{args:?}: {child:?}");
            assert!(!gone.exists(), "the child's cwd was deleted");
            assert_eq!(
                fs::read_to_string(&report).unwrap(),
                "TaskFailed\n\u{1f}chela sessions: cannot read the current directory: NotFound\n",
                "{args:?}"
            );
            fs::remove_file(&report).unwrap();
        }
        // chela#162 154.4d: `--all-cwd` does not need the own cwd, so a deleted one is no error.
        // Search highlights the match (`[alpha] one`); show prints the text as stored.
        for (args, needle) in [
            (vec!["search", "alpha", "--all-cwd"], "[alpha] one"),
            (vec!["show", id_a.as_str(), "--all-cwd"], "alpha one"),
        ] {
            let gone = seeded.home.join("gone");
            fs::create_dir(&gone).unwrap();
            let child = std::process::Command::new("/bin/sh")
                .args(["-c", r#"cd "$1" && rmdir "$1" && shift && exec "$@""#, "sh"])
                .arg(&gone)
                .arg(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "sessions::tests::a2_b1_child"])
                .env("CHELA_HOME", &seeded.home)
                .env("XDG_CONFIG_HOME", &seeded.home)
                .env("CHELA_A2_B1_REPORT", &report)
                .env("CHELA_A2_B1_ARGS", args.join("\u{1f}"))
                .output()
                .unwrap();
            assert!(child.status.success(), "{args:?}: {child:?}");
            let got = fs::read_to_string(&report).unwrap();
            assert!(got.starts_with("Clean\n"), "{args:?}: {got}");
            assert!(got.contains(needle), "{args:?}: {got}");
            assert!(got.ends_with('\u{1f}'), "no stderr: {args:?}: {got}");
            fs::remove_file(&report).unwrap();
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#129 A2-B2: an unreadable own cwd fails search and show even when no hit would
    /// match; `--all-cwd` does not use the own cwd and still works.
    #[cfg(unix)]
    #[test]
    fn a2_b2_locked_own_cwd_fails_even_with_zero_hits() {
        for as_root in unreadable_modes() {
            let seeded = seed(&format!("a2-b2-{as_root}"), &[("/cwd-a", &["alpha one"])]);
            let (_, id_a, _) = &seeded.sessions[0];
            let own = Unreadable::new(&seeded.home, "locked", as_root);
            let own_s = own.path_str();
            own.lock();
            let r = empty_redactor();
            let runs = [
                run_args(&seeded.db, &own_s, &["search", "nomatchanywhere"], &r),
                run_args(&seeded.db, &own_s, &["show", id_a.as_str()], &r),
            ];
            let all = run_args(&seeded.db, &own_s, &["search", "alpha", "--all-cwd"], &r);
            own.unlock();
            for (code, out, err) in runs {
                assert_eq!(code, ExitCode::TaskFailed, "{err}");
                assert_eq!(out, "");
                assert_eq!(
                    err,
                    format!(
                        "chela sessions: cannot resolve the current directory: {:?}\n",
                        own.kind
                    )
                );
            }
            assert_eq!(all.0, ExitCode::Clean, "{}", all.2);
            assert!(all.1.ends_with("1 hits\n"), "{}", all.1);
            let _ = fs::remove_dir_all(&seeded.home);
        }
    }

    /// chela#129 A2-B3: `show` (and search) with an own cwd that does not exist or is not a
    /// directory blames the current directory, never "a session's directory", and prints the
    /// kind, never a path.
    #[test]
    fn a2_b3_show_blames_the_current_directory_without_a_path() {
        let seeded = seed("a2-b3", &[("/cwd-a", &["alpha one"])]);
        let (_, id_a, _) = &seeded.sessions[0];
        let file = seeded.home.join("file");
        fs::write(&file, "x").unwrap();
        let home = seeded.home.to_string_lossy().into_owned();
        for (own, kind) in [
            (seeded.home.join("missing"), "NotFound"),
            (file, "NotADirectory"),
        ] {
            let own = own.to_string_lossy().into_owned();
            for args in [["show", id_a.as_str()], ["search", "alpha"]] {
                let (code, out, err) = run_args(&seeded.db, &own, &args, &empty_redactor());
                assert_eq!(code, ExitCode::TaskFailed, "{args:?}: {err}");
                assert_eq!(out, "");
                assert_eq!(
                    err,
                    format!("chela sessions: cannot resolve the current directory: {kind}\n")
                );
                assert!(!err.contains(&home), "{err}");
            }
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#129 A2-B4: the limit is reached with no row left: the skip count is exact, never
    /// "at least" (one further row is fetched to tell).
    #[cfg(unix)]
    #[test]
    fn a2_b4_limit_with_no_row_left_is_exact() {
        let seeded = seed("a2-b4", &[("/cwd-a", &["alpha keep"])]);
        let (looped, kind) = looped_under(&seeded.home, "loop");
        let mut bad =
            SessionStore::open_or_create(&seeded.db, "m", &looped.to_string_lossy()).unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("alpha alpha alpha"));
        bad.save_turn(&session, 1, &Spend::default()).unwrap();
        drop(bad);
        let (cwd_a, id_a, ids_a) = &seeded.sessions[0];
        let at = created_at(&seeded.db, id_a, ids_a[0]);
        let args = ["search", "--limit", "1", "alpha"];
        let (code, out, err) = run_args(&seeded.db, cwd_a, &args, &empty_redactor());
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(
            out,
            format!(
                "{}1 hits (1 skipped)\n",
                hit_line(id_a, ids_a[0], &at, None, "[alpha] keep")
            )
        );
        assert_eq!(
            err,
            format!(
                "chela sessions: skipped 1 hit(s) whose stored directory could not be read ({kind:?})\n"
            )
        );
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#129 A2-B5: a store error during the search (a row of the wrong type) is printed
    /// as a store error with its kind (chela#162 144.P1), never as "invalid search query"; a
    /// real `--raw` syntax error still is.
    #[test]
    fn a2_b5_a_store_error_is_not_a_query_syntax_error() {
        let seeded = seed("a2-b5", &[("/cwd-a", &["alpha one"])]);
        let (cwd_a, _, _) = &seeded.sessions[0];
        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        conn.execute("UPDATE messages SET turn_number = 'not-a-number'", [])
            .unwrap();
        drop(conn);
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["search", "alpha"], &empty_redactor());
        assert_eq!(code, ExitCode::TaskFailed, "{err}");
        assert_eq!(out, "");
        assert_eq!(
            err,
            "chela sessions: could not read the session store (sql)\n"
        );
        let (code, _, err) = run_args(
            &seeded.db,
            cwd_a,
            &["search", "--raw", "alpha AND"],
            &empty_redactor(),
        );
        assert_eq!(code, ExitCode::TaskFailed);
        assert!(err.contains("invalid search query"), "{err}");
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// [`run_args`] with the own cwd given as a result (an own-cwd failure without a process).
    fn run_with_own(
        db: &Path,
        own: Result<CanonicalCwd, OwnCwdError>,
        args: &[&str],
    ) -> (ExitCode, String, String) {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let options = SessionsOptions::parse(&owned).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_resolved(&options, db, own, &empty_redactor(), &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    /// chela#162 154.4d: the own cwd could not be read (a deleted cwd is `Read(NotFound)`):
    /// `--all-cwd` search and show still work, scoped ones fail with the cause. Mutation:
    /// check the own cwd before `--all-cwd` (red).
    #[test]
    fn a2_b6_all_cwd_ignores_a_deleted_own_cwd() {
        use std::io::{Error, ErrorKind};
        let seeded = seed("a2-b6", &[("/cwd-a", &["alpha one"])]);
        let (_, id_a, _) = &seeded.sessions[0];
        let gone = || Err(OwnCwdError::Read(Error::from(ErrorKind::NotFound)));
        let (code, out, err) = run_with_own(&seeded.db, gone(), &["search", "alpha", "--all-cwd"]);
        assert_eq!((code, err.as_str()), (ExitCode::Clean, ""), "{out}");
        assert!(out.ends_with("1 hits\n"), "{out}");
        let (code, out, err) = run_with_own(&seeded.db, gone(), &["show", id_a, "--all-cwd"]);
        assert_eq!((code, err.as_str()), (ExitCode::Clean, ""), "{out}");
        assert_eq!(out, "--- msg 1 (turn 1) ---\nalpha one\n");
        for args in [vec!["search", "alpha"], vec!["show", id_a.as_str()]] {
            let (code, out, err) = run_with_own(&seeded.db, gone(), &args);
            assert_eq!(code, ExitCode::TaskFailed, "{args:?}");
            assert_eq!(out, "");
            assert_eq!(
                err,
                "chela sessions: cannot read the current directory: NotFound\n"
            );
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#162 144.P1 + 154.1: a store fault prints its kind, for search and show; a missing
    /// FTS5 shadow table is a store fault, never "invalid search query".
    #[test]
    fn a2_b7_store_faults_print_their_kind() {
        let seeded = seed("a2-b7", &[("/cwd-a", &["alpha one"])]);
        let (cwd_a, id_a, _) = &seeded.sessions[0];
        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        conn.execute("UPDATE messages SET turn_number = 'not-a-number'", [])
            .unwrap();
        drop(conn);
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["show", id_a], &empty_redactor());
        assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""));
        assert_eq!(
            err,
            "chela sessions: could not read the session from the store (sql)\n"
        );
        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        conn.execute_batch("DROP TABLE messages_fts_idx;").unwrap();
        drop(conn);
        for args in [
            ["search", "alpha"].as_slice(),
            &["search", "--raw", "alpha"],
        ] {
            let (code, out, err) = run_args(&seeded.db, cwd_a, args, &empty_redactor());
            assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""), "{args:?}");
            assert_eq!(
                err, "chela sessions: could not read the session store (other(1))\n",
                "{args:?}"
            );
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#162 144.5f: the `show` Cwd cause and the store-fault causes print a kind only. A
    /// stored cwd and a store error text that both carry a secret (a `ghp_` token that is also
    /// a registered value) reach neither stderr nor stdout, and no path does. Mutation: print
    /// the store error's text instead of its kind, with or without `scrubbed` (red).
    #[cfg(unix)]
    #[test]
    fn t_b16_cwd_and_store_causes_do_not_leak_secrets() {
        let token = format!("ghp_{}", "K".repeat(36));
        let mut known = HashMap::new();
        known.insert("SESS_TOKEN".to_string(), token.clone());
        let redactor = SecretRedactor::new(&known);
        let seeded = seed("t-b16", &[("/cwd-a", &["alpha one"])]);
        let (cwd_a, _, _) = &seeded.sessions[0];
        let home = seeded.home.to_string_lossy().into_owned();
        let secret_dir = seeded.home.join(&token);
        fs::create_dir_all(&secret_dir).unwrap();
        let (looped, kind) = looped_under(&secret_dir, "loop");
        let bad_id = seed_session(&seeded.db, &looped.to_string_lossy(), "alpha two");
        let mut blobs = Vec::new();
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["show", &bad_id], &redactor);
        assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""));
        assert_eq!(
            err,
            format!("chela sessions: cannot read the session's stored directory: {kind:?}\n")
        );
        blobs.push(err);
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["search", "alpha"], &redactor);
        assert_eq!(code, ExitCode::Clean, "{err}");
        blobs.extend([out, err]);
        // The store now fails with an SQLite message that quotes the token.
        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        conn.execute_batch(&format!(
            "ALTER TABLE sessions RENAME TO sessions_old; \
             CREATE VIEW sessions AS SELECT * FROM \"{token}\";"
        ))
        .unwrap();
        drop(conn);
        let runs = [
            (vec!["search", "alpha"], "could not read the session store"),
            (
                vec!["show", bad_id.as_str()],
                "could not read the session from the store",
            ),
        ];
        for (args, what) in runs {
            let (code, out, err) = run_args(&seeded.db, cwd_a, &args, &redactor);
            assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""), "{args:?}");
            assert_eq!(
                err,
                format!("chela sessions: {what} (other(1))\n"),
                "{args:?}"
            );
            blobs.push(err);
        }
        for blob in &blobs {
            assert!(!blob.contains(&token), "{blob}");
            assert!(!blob.contains(&token[..12]), "{blob}");
            assert!(!blob.contains(&home), "{blob}");
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#162 154.3: a search whose every hit was skipped exits 1 (the sessions failure
    /// code), still with the skip line and `0 hits (N skipped)`; zero hits with nothing
    /// skipped stays a clean empty result. Red on base: exit 0.
    #[cfg(unix)]
    #[test]
    fn search_with_every_hit_skipped_exits_nonzero() {
        let seeded = seed("all-skipped", &[("/cwd-a", &["beta one"])]);
        let looped = seeded.home.join("loop-a");
        std::os::unix::fs::symlink(seeded.home.join("loop-b"), &looped).unwrap();
        std::os::unix::fs::symlink(&looped, seeded.home.join("loop-b")).unwrap();
        seed_session(&seeded.db, &looped.to_string_lossy(), "alpha two");
        let kind = std::fs::canonicalize(&looped).unwrap_err().kind();
        let cwd_a = seeded.sessions[0].0.as_str();
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["search", "alpha"], &empty_redactor());
        assert_eq!(code, ExitCode::TaskFailed, "{err}");
        assert_eq!(out, "0 hits (1 skipped)\n");
        assert_eq!(
            err,
            format!(
                "chela sessions: skipped 1 hit(s) whose stored directory could not be read ({kind:?})\n"
            )
        );
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["search", "gamma"], &empty_redactor());
        assert_eq!(
            (code, out.as_str(), err.as_str()),
            (ExitCode::Clean, "0 hits\n", "")
        );
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#162 154.2: a session whose stored directory is gone is never this cwd. A scoped
    /// `search` does not list it and says on stderr how many it hid and which flag shows them;
    /// `--all-cwd` lists and counts it with a `(dir missing)` mark. A scoped `show` refuses it
    /// as "directory missing"; `show --all-cwd` prints it marked.
    #[test]
    fn dir_missing_session_is_hidden_when_scoped_and_marked_when_not() {
        let seeded = seed("dir-missing", &[("/cwd-a", &["alpha here"])]);
        let gone = seeded.home.join("gone").to_string_lossy().into_owned();
        let gone_id = seed_session(&seeded.db, &gone, "alpha gone");
        let (cwd_a, id_a, ids_a) = &seeded.sessions[0];
        let at_a = created_at(&seeded.db, id_a, ids_a[0]);
        let at_g = created_at(&seeded.db, &gone_id, 1);
        let hint = "chela sessions: 1 session(s) with a missing directory are hidden from this \
                    view; use --all-cwd to see them\n";
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["search", "alpha"], &empty_redactor());
        assert_eq!((code, err.as_str()), (ExitCode::Clean, hint), "{out}");
        let here = hit_line(id_a, ids_a[0], &at_a, None, "[alpha] here");
        assert_eq!(out, format!("{here}1 hits\n"));
        assert!(!out.contains(&gone_id), "{out}");
        // Only hidden sessions match: an empty, clean result (hidden is not skipped), with the line.
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["search", "gone"], &empty_redactor());
        assert_eq!(
            (code, out.as_str(), err.as_str()),
            (ExitCode::Clean, "0 hits\n", hint)
        );
        let all = ["search", "alpha", "--all-cwd"];
        let (code, out, err) = run_args(&seeded.db, cwd_a, &all, &empty_redactor());
        assert_eq!((code, err.as_str()), (ExitCode::Clean, ""), "{out}");
        let marked =
            format!("{gone_id} (dir missing)  msg 1  turn 1  {at_g}  {gone}  [alpha] gone\n");
        assert!(out.contains(&marked), "{out}");
        assert!(out.ends_with("2 hits (1 dir missing)\n"), "{out}");
        assert!(!out.contains(&format!("{id_a} (dir missing)")), "{out}");
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["show", &gone_id], &empty_redactor());
        assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""));
        assert_eq!(err, "session directory missing (use --all-cwd)\n");
        let args = ["show", gone_id.as_str(), "--all-cwd"];
        let (code, out, err) = run_args(&seeded.db, cwd_a, &args, &empty_redactor());
        assert_eq!((code, err.as_str()), (ExitCode::Clean, ""));
        assert_eq!(
            out,
            "--- (dir missing) ---\n--- msg 1 (turn 1) ---\nalpha gone\n"
        );
        let (code, out, _) = run_args(&seeded.db, cwd_a, &["show", id_a], &empty_redactor());
        assert_eq!(
            (code, out.as_str()),
            (ExitCode::Clean, "--- msg 1 (turn 1) ---\nalpha here\n")
        );
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// Set a session's last update, so the newest-first order is fixed.
    fn touch(db: &Path, id: &str, at: &str) {
        let conn = rusqlite::Connection::open(db).unwrap();
        let sql = "UPDATE sessions SET updated_at=?1 WHERE id=?2";
        assert_eq!(conn.execute(sql, [at, id]).unwrap(), 1);
    }

    /// chela#32: one line per session, newest first: id, last update, cwd, first prompt. Scoped
    /// to this cwd unless `--all-cwd`; a session without a prompt says so.
    #[test]
    fn list_prints_one_line_per_session_newest_first() {
        let seeded = seed(
            "list",
            &[
                ("/cwd-a", &["first a\nmore", "second a"]),
                ("/cwd-b", &["only b"]),
                ("/cwd-a", &[]),
            ],
        );
        let [(cwd_a, old, _), (cwd_b, other, _), (_, new, _)] = &seeded.sessions[..] else {
            panic!("three sessions")
        };
        touch(&seeded.db, old, "2026-01-01T00:00:00Z");
        touch(&seeded.db, other, "2026-01-02T00:00:00Z");
        touch(&seeded.db, new, "2026-01-03T00:00:00Z");
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["list"], &empty_redactor());
        assert_eq!((code, err.as_str()), (ExitCode::Clean, ""), "{out}");
        let new_line = format!("{new}  2026-01-03T00:00:00Z  {cwd_a}  (no prompt)\n");
        let old_line = format!("{old}  2026-01-01T00:00:00Z  {cwd_a}  first a more\n");
        assert_eq!(out, format!("{new_line}{old_line}"));
        let all = ["list", "--all-cwd"];
        let (code, out, err) = run_args(&seeded.db, cwd_a, &all, &empty_redactor());
        assert_eq!((code, err.as_str()), (ExitCode::Clean, ""), "{out}");
        let b_line = format!("{other}  2026-01-02T00:00:00Z  {cwd_b}  only b\n");
        assert_eq!(out, format!("{new_line}{b_line}{old_line}"));
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#32: the JSON shape is a contract (chela-app reads it): a bare array of flat objects
    /// with exactly these keys and types; `first_prompt` is null when there is none.
    #[test]
    fn list_json_shape_is_stable() {
        let seeded = seed("list-json", &[("/cwd-a", &["hello"]), ("/cwd-a", &[])]);
        let (cwd_a, first, _) = &seeded.sessions[0];
        let second = &seeded.sessions[1].1;
        touch(&seeded.db, first, "2026-01-02T00:00:00Z");
        touch(&seeded.db, second, "2026-01-01T00:00:00Z");
        let args = ["list", "--json"];
        let (code, out, err) = run_args(&seeded.db, cwd_a, &args, &empty_redactor());
        assert_eq!((code, err.as_str()), (ExitCode::Clean, ""), "{out}");
        let got: serde_json::Value = serde_json::from_str(&out).unwrap();
        let row = |id: &str, at: &str, prompt: serde_json::Value| {
            serde_json::json!({
                "id": id, "updated_at": at, "cwd": cwd_a, "dir_missing": false, "model": "m",
                "status": "completed", "task_count": 0, "first_prompt": prompt,
            })
        };
        let want = serde_json::json!([
            row(first, "2026-01-02T00:00:00Z", "hello".into()),
            row(second, "2026-01-01T00:00:00Z", serde_json::Value::Null),
        ]);
        assert_eq!(got, want);
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#32: an empty view exits 0 with a clear line, or `[]`; a store that does not exist
    /// is an error, as for `search`, and is never created. Listing writes nothing.
    #[test]
    fn list_of_nothing_is_clean_and_never_creates_a_store() {
        let seeded = seed("list-empty", &[("/cwd-a", &["hello"])]);
        let before = (fs::read(&seeded.db).unwrap(), files_of(&seeded.home));
        let listed = |db: &Path, args: &[&str]| run_args(db, "/cwd-z", args, &empty_redactor());
        let none = "no sessions in this directory; use --all-cwd to list every directory\n";
        assert_eq!(
            listed(&seeded.db, &["list"]),
            (ExitCode::Clean, none.into(), String::new())
        );
        assert_eq!(
            listed(&seeded.db, &["list", "--json"]),
            (ExitCode::Clean, "[]\n".into(), String::new())
        );
        let _ = listed(&seeded.db, &["list", "--all-cwd"]);
        let mut names = files_of(&seeded.home);
        names.retain(|name| name != "cwd-z");
        assert_eq!((fs::read(&seeded.db).unwrap(), names), before);

        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        conn.execute_batch("DELETE FROM messages; DELETE FROM sessions")
            .unwrap();
        drop(conn);
        assert_eq!(
            listed(&seeded.db, &["list", "--all-cwd"]),
            (ExitCode::Clean, "no sessions yet\n".into(), String::new())
        );

        let absent = seeded.home.join("cwd-z/none/sessions.db");
        fs::create_dir_all(absent.parent().unwrap()).unwrap();
        for args in [&["list"][..], &["list", "--json"]] {
            let (code, out, err) = listed(&absent, args);
            assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""));
            assert!(err.contains("no session store at"), "{err}");
            assert_eq!(files_of(absent.parent().unwrap()), ["cwd-z"]);
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#32: terminal controls are stripped and registered secrets redacted in every
    /// field, in both forms; a line stays one line and within the line cap.
    #[test]
    fn list_redacts_and_strips_controls_in_both_forms() {
        let secret = "hunter2-very-secret-value";
        let prompt = format!(
            "\u{1b}[2Jdo {secret} \u{202e}now\r\nnext {}",
            "x ".repeat(400)
        );
        let seeded = seed("list-safe", &[("/cwd-a", &[prompt.as_str()])]);
        let (cwd_a, id, _) = &seeded.sessions[0];
        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        let dirty = format!("m\u{1b}]0;{secret}\u{7}\n");
        conn.execute("UPDATE sessions SET model=?1, status=?1", [&dirty])
            .unwrap();
        drop(conn);
        let secrets = HashMap::from([("K".to_string(), secret.to_string())]);
        let redactor = SecretRedactor::new(&secrets);
        for args in [&["list"][..], &["list", "--json"]] {
            let (code, out, err) = run_args(&seeded.db, cwd_a, args, &redactor);
            assert_eq!((code, err.as_str()), (ExitCode::Clean, ""));
            assert!(out.contains(id.as_str()) && out.contains("do "), "{out}");
            assert!(!out.contains(secret) && !out.contains("hunter2"), "{out}");
            let body = out.trim_end_matches('\n');
            assert!(!body.contains(['\u{1b}', '\u{202e}', '\r', '\u{7}', '\n']));
            assert!(!body.contains("\\u001b") && !body.contains("\\n"), "{out}");
            assert!(body.len() < 700, "{}", body.len());
            assert_eq!(args.len() == 1, body.len() <= LINE_CAP, "{}", body.len());
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// A fake registered value and a fake token. No filler below holds a `Q` or `ghp`.
    const CUT_VALUE: &str = "Qz7-hunter-Wx9-value";
    const CUT_TOKEN: &str = "ghp_Ab3dE6gH9jKl2nOp5qRs8tUv1wXy4zAb3dE6";

    fn cut_redactor() -> SecretRedactor {
        let value = |name: &str, value: &str| (name.to_string(), value.to_string());
        SecretRedactor::new(&HashMap::from([
            value("K", CUT_VALUE),
            value("S", "short-one"),
            value("L", &long_value()),
        ]))
    }

    /// A fake secret longer than a line.
    fn long_value() -> String {
        format!("Q{}", "k7-".repeat(300))
    }

    fn shows_a_secret(shown: &str) -> bool {
        shown.contains('Q') || shown.contains("ghp")
    }

    /// chela#32, the cut rule in both forms, at the real sizes: a first prompt with a NUL, and
    /// long ones whose secret the cut splits, behind or around text that is dropped, trimmed or
    /// skipped by the redactor. One row is a blob, which SQL counts in bytes.
    #[test]
    fn list_never_shows_a_secret_cut_in_half() {
        let cap = 64 * 1024;
        let (value, token) = (CUT_VALUE.split_at(11), CUT_TOKEN.split_at(24));
        let nul = format!("do {}\0{} now", value.0, value.1);
        let nul_long = format!("{nul} {}", "word ".repeat(20_000));
        let edge = |unit: &str, secret: &str, shown: usize| {
            let blanks = (cap - shown) % unit.len();
            let lead = " ".repeat(blanks) + &unit.repeat((cap - shown) / unit.len());
            format!("{lead}{secret} and more")
        };
        let across = |unit: &str, (head, tail): (&str, &str)| {
            format!("do {head}{}{tail} now", unit.repeat(cap / unit.len()))
        };
        let blob = edge("\u{200b}", CUT_VALUE, 9);
        let prompts = [
            nul.clone(),
            nul_long,
            edge(" ", CUT_TOKEN, 6),
            edge(" ", CUT_TOKEN, 24),
            edge("\n", CUT_VALUE, 16),
            across("\u{200d}", value),
            across("\u{301}", token),
            across("\\u200b", value),
            across("\u{200d}", long_value().split_at(600)),
            blob.clone(),
            format!("start here {}", "word ".repeat(40_000)),
        ];
        let texts: Vec<[&str; 1]> = prompts.iter().map(|p| [p.as_str()]).collect();
        let rows: Vec<(&str, &[&str])> = texts.iter().map(|t| ("/cwd-a", &t[..])).collect();
        let seeded = seed("list-cut", &rows);
        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        let sql = "UPDATE messages SET plain_text=CAST(plain_text AS BLOB) WHERE plain_text=?1";
        assert_eq!(conn.execute(sql, [&blob]).unwrap(), 1);
        drop(conn);
        for args in [&["list"][..], &["list", "--json"]] {
            let (code, out, _) = run_args(&seeded.db, &seeded.sessions[0].0, args, &cut_redactor());
            assert_eq!(code, ExitCode::Clean);
            assert!(!shows_a_secret(&out), "{out}");
            assert_eq!(out.matches("do [REDACTED:K] now").count(), 2, "{out}");
            assert_eq!(
                out.matches("(prompt too long to preview)").count(),
                8,
                "{out}"
            );
            assert!(out.contains("start here word"), "{out}");
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#32, the cut rule over generated prompts, with a small cap and guard: a secret at
    /// every offset around the cut behind each filler, and a secret split at every place by a run
    /// that reaches over the cut. Not one byte of its start may show, in either form.
    #[test]
    fn the_cut_rule_holds_for_a_secret_at_every_offset() {
        const CAP: usize = 900;
        const GUARD: usize = 128;
        let redactor = cut_redactor();
        let (mut shown, mut held) = (0, 0);
        let mut check = |prompt: &str| {
            let (text, cut) = chela_context::store::text_start(prompt.as_bytes(), CAP);
            assert_eq!(cut, prompt.len() > CAP);
            let preview = preview_of(&text, cut, GUARD, &redactor);
            let json = serde_json::json!({ "first_prompt": preview }).to_string();
            assert!(
                !shows_a_secret(&preview) && !shows_a_secret(&json),
                "{prompt:?}: {json}"
            );
            let withheld = preview.starts_with("(prompt too long");
            *if withheld { &mut held } else { &mut shown } += 1;
        };
        let fillers = [
            "word ",
            " ",
            "\n",
            "\0",
            "\u{200b}",
            "\u{200d}",
            "\u{301}",
            "\u{3164}",
            "\u{e01}",
            "\u{1f600}",
            "\\u200b",
            "\\n",
            "short-one ",
        ];
        for secret in [CUT_VALUE, CUT_TOKEN] {
            for unit in fillers {
                for inside in 0..=secret.len() + 1 {
                    let fill = CAP - inside;
                    let lead = unit.repeat(fill / unit.len()) + &" ".repeat(fill % unit.len());
                    check(&format!("{lead}{secret} and more"));
                }
            }
        }
        for unit in [
            "\0", "\u{200b}", "\u{200d}", "\u{301}", "\u{fe0f}", "\u{3164}", "\\u200b",
        ] {
            for at in 1..CUT_VALUE.len() {
                let run = unit.repeat(CAP / unit.len());
                let split = format!("{}{run}{}", &CUT_VALUE[..at], &CUT_VALUE[at..]);
                check(&split);
                // Words before it, still inside the shown line.
                check(&format!("{}{split}", "word ".repeat(40)));
                check(&format!(
                    "  {}{run}{} word",
                    &CUT_VALUE[..at],
                    &CUT_VALUE[at..]
                ));
            }
        }
        assert!(shown > 100 && held > 400, "shown {shown}, withheld {held}");
    }

    const GENERATED: usize = 400;

    /// `prompt` as `list` would show it, taken up to `cap` bytes and held to `guard`.
    fn preview_at(prompt: &str, cap: usize, guard: usize, redactor: &SecretRedactor) -> String {
        let (text, cut) = chela_context::store::text_start(prompt.as_bytes(), cap);
        preview_of(&text, cut, guard, redactor)
    }

    /// Terminal sequences by family, raw, C1 and written: how each opens, a piece of its body
    /// that can repeat, and how it ends.
    const SEQUENCES: [(&str, &str, &str); 19] = [
        ("\u{1b}[", "0;", "m"),
        ("\u{1b}[", "", "m"),
        ("\u{1b}[", " ", "q"),
        ("\u{1b}]0;", "title ", "\u{7}"),
        ("\u{1b}]8;;", "x", "\u{1b}\\"),
        ("\u{1b}]0;", "\u{e01}", "\u{9c}"),
        ("\u{1b}(", "", "B"),
        ("\u{1b}", "(", "B"),
        ("\u{1b}P", "q", "\u{1b}\\"),
        ("\u{1b}_", "q", "\u{7}"),
        ("\u{9b}", "1;", "m"),
        ("\u{9d}0;", "t", "\u{7}"),
        ("\u{9d}0;", "t", "\u{9c}"),
        ("\u{90}", "t", "\u{9c}"),
        ("\\u001b[", "0;", "m"),
        ("\\u001b]0;", "t", "\\u0007"),
        ("\\u001b]0;", "t", "\\u001b\\\\"),
        ("\\u001b(", "", "B"),
        ("\\u009b", "1;", "m"),
    ];

    /// chela#545 (640-1): no part of a secret shows when the cut falls in a run of terminal
    /// sequences inside it, or in one long sequence that ends only after the cut, whatever the
    /// size of the run: around the guard, around the guard and a line, and well past both.
    #[test]
    fn a_run_of_terminal_sequences_is_no_distance_from_the_cut() {
        const GUARD: usize = 128;
        let redactor = cut_redactor();
        let line = GUARD + LINE_CAP;
        let mut leaks = Vec::new();
        for (open, body, end) in SEQUENCES {
            for (head, tail) in [CUT_VALUE.split_at(11), CUT_TOKEN.split_at(24)] {
                let one = format!("{open}{body}{end}");
                let short = redactor.one_line_safe(&format!("do {head}{one}{tail} now"));
                assert!(!shows_a_secret(&short), "not joined: {one:?}");
                for size in [GUARD, line, 3 * line]
                    .into_iter()
                    .flat_map(|n| [n - 9, n - 1, n, n + 1, n + 9])
                {
                    let run = one.repeat(size / one.len() + 2);
                    let long = format!("{open}{}{end}", body.repeat(size));
                    for filler in [run, long] {
                        let prompt = format!("do {head}{filler}{tail} now");
                        let cap = 3 + head.len() + size;
                        if shows_a_secret(&preview_at(&prompt, cap, GUARD, &redactor)) {
                            leaks.push((open, body, end, size));
                        }
                    }
                }
            }
        }
        // A value whole before the cut, with the end of the part clear of it anywhere inside.
        let whole = format!("do {CUT_VALUE} {}", "w".repeat(20));
        for guard in 0..whole.len() + 2 {
            let shown = preview_of(&whole, true, guard, &redactor);
            assert!(!shows_a_secret(&shown), "{guard}: {shown}");
        }
        let first = leaks.first();
        assert!(leaks.is_empty(), "{} leaks, first {first:?}", leaks.len());
    }

    /// The rule before chela#545, on the redacted output alone: whether it showed the preview.
    fn old_rule_shows(text: &str, guard: usize, redactor: &SecretRedactor) -> bool {
        let mut escape = 0u8;
        let solid = |c: &char| {
            escape = if *c == '\\' { 6 } else { escape };
            let counts = escape == 0 && !c.is_whitespace() && joined_keeps(*c);
            escape = escape.saturating_sub(1);
            counts
        };
        let safe = redactor.one_line_safe(text);
        let solids: usize = safe.chars().filter(solid).map(char::len_utf8).sum();
        solids >= LINE_CAP + guard
    }

    /// Written escapes split in two by a character the redactor may drop, every kind of each.
    fn split_escapes() -> Vec<String> {
        let dropped = [
            "\0",
            "\u{7}",
            "\u{b}",
            "\u{c}",
            "\u{9b}",
            "\u{90}",
            "\u{9d}",
            "\u{1b}[0m",
            "\u{1b}",
            "\u{85}",
            "\u{ad}",
            "\u{200b}",
            "\u{200d}",
            "\u{202e}",
            "\u{2060}",
            "\u{feff}",
            "\u{301}",
            "\u{e0041}",
            "\n",
            "\t",
        ];
        let mut out = Vec::new();
        for escape in [
            "\\u200b",
            "\\u001b",
            "\\u0007",
            "\\u009b",
            "\\n",
            "\\u001b[0m",
        ] {
            for at in 1..escape.len() {
                let (left, right) = escape.split_at(at);
                out.extend(dropped.map(|d| format!("{left}{d}{right}")));
            }
        }
        out
    }

    /// chela#545 (640-1), over generated fillers of sequences, controls, written escapes and
    /// split ones: when the redactor masks a value with a filler inside it, that filler is no
    /// distance from a cut in it, and no such cut shows the value's start. Nor does any cut show
    /// it where the rule before chela#545 held the prompt back, masked or not.
    #[test]
    fn no_cut_inside_a_generated_filler_shows_the_value() {
        let redactor = cut_redactor();
        let (head, tail) = CUT_VALUE.split_at(11);
        let pieces = [
            "\u{1b}[",
            "\u{1b}]",
            "\u{1b}P",
            "\u{1b}(",
            "\u{1b}",
            "\u{9b}",
            "\u{9d}",
            "\u{90}",
            "\u{9c}",
            "\u{1b}\\",
            "\u{7}",
            "0;1",
            "m",
            "B",
            "text",
            "[0m",
            "\n",
            "\t",
            "\0",
            "\u{200b}",
            "\u{301}",
            "\\u001b",
            "\\u001b[0m",
            "\\u009b",
            "\\u0007",
            "\\u001b\\\\",
            "\\n",
            "\\",
            "\\\\",
            "\\u",
            "\\u20",
            "0b",
            "\\u00",
            "1b",
        ];
        let split = split_escapes();
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % (1 << 32)).unwrap() % n
        };
        let (mut joined, mut old_held, mut far, mut leaks) = (0, 0, Vec::new(), Vec::new());
        for round in 0..GENERATED {
            // Few pieces, then long enough to pass for a line and the guard.
            let count = 1 + next(6);
            let of = |k: usize| {
                if k < pieces.len() {
                    pieces[k]
                } else {
                    &split[k - pieces.len()]
                }
            };
            let all = pieces.len() + split.len();
            let one: String = (0..count)
                .map(|_| {
                    if next(2) == 0 {
                        of(next(pieces.len()))
                    } else {
                        of(next(all))
                    }
                })
                .collect();
            let filler = one.repeat(1200 / one.len() + 1);
            let prompt = format!("do {head}{filler}{tail} now");
            let masked = !shows_a_secret(&redactor.one_line_safe(&prompt));
            joined += usize::from(masked);
            let start = 3 + head.len();
            let step = filler.len() / 3;
            for cap in [
                start + step + round % 9,
                start + 2 * step,
                start + filler.len(),
            ] {
                let (text, _) = chela_context::store::text_start(prompt.as_bytes(), cap);
                if masked && clear_of_cut(&text, 28).is_some_and(|end| end > 3) {
                    far.push((one.clone(), cap));
                }
                let shows = shows_a_secret(&preview_of(&text, true, 28, &redactor));
                let held = shows && !old_rule_shows(&text, 28, &redactor);
                old_held += usize::from(held);
                if shows && (masked || held) {
                    leaks.push((one.clone(), cap));
                }
            }
        }
        let first = (far.first(), leaks.first());
        let counts = (far.len(), leaks.len(), old_held);
        assert_eq!(
            counts,
            (0, 0, 0),
            "of {GENERATED}, {joined} joined: {first:?}"
        );
        assert!(joined > GENERATED / 20, "{joined}");

        // These controls leave printable payload in the one-line form, but not the fold.
        for (open, close) in [
            ("\u{1b}]0;", "\u{7}"),
            ("\u{1b}P", "\u{1b}\\"),
            ("\u{9d}0;", "\u{9c}"),
        ] {
            for len in [LINE_CAP, 2 * LINE_CAP, 3 * LINE_CAP] {
                let text = format!("{open}{}{close}{}", "x".repeat(len), "word ".repeat(32));
                assert!(old_rule_shows(&text, 28, &redactor));
                assert!(clear_of_cut(&text, 28).is_some());
                assert_eq!(
                    preview_of(&text, true, 28, &redactor),
                    "(prompt too long to preview)"
                );
            }
        }
    }

    /// chela#545: a line that reaches past the clear part is held back, though there is clear
    /// text before it; a line that needs more than the short start tried first is shown.
    #[test]
    fn a_line_is_shown_only_when_a_clear_start_gives_it() {
        let redactor = cut_redactor();
        let words = "some plain words ".repeat(4);
        let text = format!("{words}{}{}", &CUT_VALUE[..11], "\u{1b}[0m".repeat(300));
        assert!(clear_of_cut(&text, 28).is_some_and(|end| end > 28 && end < words.len()));
        let shown = preview_of(&text, true, 28, &redactor);
        assert_eq!(shown, "(prompt too long to preview)");
        let late = format!(
            "start {}{}",
            "\u{200b}".repeat(NEAR_BYTES),
            words.repeat(20)
        );
        let shown = preview_of(&late, true, 28, &redactor);
        assert!(shown.starts_with("start some plain words"), "{shown}");
    }

    /// chela#545: escapes the redactor does not read (written twice) do not count either.
    #[test]
    fn the_older_measure_is_a_floor() {
        let head = &CUT_VALUE[..11];
        let text = format!("do {head}{}", "\\\\u200b".repeat(400));
        assert!(clear_of_cut(&text, 64).is_some());
        assert!(!shows_a_secret(&preview_of(
            &text,
            true,
            64,
            &cut_redactor()
        )));
    }

    /// chela#545 (640-1), at the real sizes and through `list`, in both forms; ordinary coloured
    /// text of that size is still shown.
    #[test]
    fn list_never_shows_a_secret_cut_inside_terminal_sequences() {
        let (head, tail) = CUT_VALUE.split_at(11);
        let across = |filler: String| format!("do {head}{filler}{tail} now");
        let prompts = [
            across("\u{1b}[0m".repeat(20_000)),
            across(format!("\u{1b}]0;{}\u{7}", "t".repeat(70_000))),
            across("\u{1b}(B".repeat(30_000)),
            across("\u{9b}0m".repeat(20_000)),
            across("\\u001b[0m".repeat(10_000)),
            across("\\u00\u{ad}1b[0m".repeat(9_000)),
            format!("start here {}", "\u{1b}[32mword\u{1b}[0m ".repeat(10_000)),
            format!(
                "start here {}",
                "\\u001b[32ma few words\\u001b[0m\\n".repeat(5_000)
            ),
        ];
        let texts: Vec<[&str; 1]> = prompts.iter().map(|p| [p.as_str()]).collect();
        let rows: Vec<(&str, &[&str])> = texts.iter().map(|t| ("/cwd-a", &t[..])).collect();
        let seeded = seed("list-cut-sequences", &rows);
        for args in [&["list"][..], &["list", "--json"]] {
            let (code, out, _) = run_args(&seeded.db, &seeded.sessions[0].0, args, &cut_redactor());
            assert_eq!(code, ExitCode::Clean);
            assert!(!shows_a_secret(&out), "{out}");
            let held = out.matches("(prompt too long to preview)").count();
            assert_eq!((held, out.matches("start here").count()), (6, 2), "{out}");
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#32: whatever character the redactor finds a secret across is no distance from a cut,
    /// raw, written, or between the halves of a written escape.
    #[test]
    fn a_character_a_secret_can_hide_behind_is_no_distance_from_the_cut() {
        let redactor = cut_redactor();
        let (head, tail) = CUT_VALUE.split_at(11);
        let ranges = [
            0..0x700,
            0x0e00..0x0e80,
            0x1160..0x1170,
            0x2000..0x2100,
            0xfe00..0xfe10,
        ];
        let mut joined = 0;
        for c in ranges.into_iter().flatten().filter_map(char::from_u32) {
            let written = format!("\\u{:04x}", u32::from(c));
            for unit in [c.to_string(), written, format!("\\u200{c}b")] {
                let short = redactor.one_line_safe(&format!("{head}{unit}{tail}"));
                if !short.contains(head) {
                    joined += 1;
                    let prompt = format!("{head}{}{tail}", unit.repeat(600 / unit.len() + 1));
                    let shown = preview_at(&prompt, 600, 40, &redactor);
                    assert!(!shows_a_secret(&shown), "{unit:?}: {shown}");
                }
            }
        }
        assert!(joined > 400, "{joined}");
        // chela#545 (656-1): the floor itself: `a`, the Thai letter and the last `b` count.
        assert_eq!(solid_bytes("a\u{e01} \u{301}\u{200d}\\u200b\\\\u200bb"), 5);
    }

    /// chela#545: the preview takes any text on a 256 KiB stack, and stays one capped line.
    #[test]
    fn a_preview_takes_any_text_on_a_small_stack() {
        let run = || {
            let redactor = cut_redactor();
            let check = |text: &str| {
                for guard in [0, 64] {
                    for cut in [false, true] {
                        let shown = preview_of(text, cut, guard, &redactor);
                        assert!(shown.len() <= LINE_CAP && !shown.contains('\n'));
                    }
                }
            };
            for unit in [
                "\u{1b}",
                "\u{1b}]",
                "\\",
                "\\u001b",
                "[",
                "{",
                "\u{9b}",
                "\u{1b}P\u{7}",
            ] {
                check(&unit.repeat(1_000));
            }
            let pieces = [
                "\u{1b}",
                "[",
                "]",
                "P",
                "0;",
                "m",
                "\u{7}",
                "\\",
                "\\u",
                "001b",
                "\\ud83d",
                "\n",
                "\u{9c}",
                "\u{200b}",
                "\u{e01}",
                "\u{1f600}",
                "word ",
                "ghp_",
                "\"",
                "\0",
            ];
            let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
            for _ in 0..150 {
                let mut text = String::new();
                for _ in 0..40 {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    let at = usize::try_from(seed % 23).unwrap();
                    let other = u32::try_from(seed % 0x11_0000).unwrap();
                    match pieces.get(at) {
                        Some(piece) => text.push_str(piece),
                        None => text.extend(char::from_u32(other)),
                    }
                }
                check(&text);
            }
            // A sequence the cut left open hides all that follows it.
            let open = format!("Qz7-hunter-\u{1b}]{}", "t".repeat(2_000));
            assert!(!shows_a_secret(&preview_of(&open, true, 64, &redactor)));
        };
        let small = std::thread::Builder::new().stack_size(256 * 1024);
        small.spawn(run).unwrap().join().unwrap();
    }

    /// chela#545 (640-5): a listed field other than the prompt is cut too, after the redaction:
    /// a secret on the limit is masked whole.
    #[test]
    fn list_caps_every_other_field_after_redaction() {
        let seeded = seed("list-field-cap", &[("/cwd-a", &["hello"])]);
        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        for lead in [FIELD_CAP - 40, FIELD_CAP - 9, FIELD_CAP - 1, FIELD_CAP] {
            let long = format!("{}{CUT_VALUE}{}", "m".repeat(lead), "z".repeat(50_000));
            conn.execute("UPDATE sessions SET model=?1, status=?1", [&long])
                .unwrap();
            let args = ["list", "--json"];
            let (code, out, _) =
                run_args(&seeded.db, &seeded.sessions[0].0, &args, &cut_redactor());
            assert_eq!(code, ExitCode::Clean);
            assert!(!shows_a_secret(&out));
            let rows: serde_json::Value = serde_json::from_str(&out).unwrap();
            for key in ["model", "status"] {
                let shown = rows[0][key].as_str().unwrap();
                assert!(shown.len() <= FIELD_CAP, "{key}: {}", shown.len());
                assert!(
                    shown.ends_with('…') && shown.len() > FIELD_CAP - 60,
                    "{key}"
                );
            }
        }
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#32: the first prompt is the user's: injected text, an assistant message and a
    /// damaged row are passed over.
    #[test]
    fn list_takes_the_first_prompt_the_user_wrote() {
        let seeded = seed("list-first", &[("/cwd-a", &["broken", "real ask"])]);
        let (cwd_a, id, _) = &seeded.sessions[0];
        let mut session = Session::new();
        session.push(ConversationMessage::injected_text("harness note"));
        session.push(ConversationMessage::system_text("system note"));
        session.push(ConversationMessage::user_text("  \n"));
        session.push(ConversationMessage::user_text("broken"));
        session.push(ConversationMessage::user_text("real ask"));
        let mut store = SessionStore::open_or_create(&seeded.db, "m", cwd_a).unwrap();
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        drop(store);
        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        conn.execute(
            "UPDATE messages SET message_json='{nope' WHERE plain_text='broken'",
            [],
        )
        .unwrap();
        drop(conn);
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["list"], &empty_redactor());
        assert_eq!((code, err.as_str()), (ExitCode::Clean, ""), "{out}");
        assert!(out.contains(id.as_str()));
        assert_eq!(out.matches("  real ask\n").count(), 2, "{out}");
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#32: the list stops at the store's limit of 50 and says so, in both forms, only when
    /// a further session of this view exists.
    #[test]
    fn list_says_when_it_is_cut_at_the_limit() {
        let seeded = seed("list-limit", &[("/cwd-a", &["x"]), ("/cwd-b", &["x"])]);
        let cwd_a = seeded.sessions[0].0.as_str();
        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        let add = |n: usize| {
            let sql = "INSERT INTO sessions (id, created_at, updated_at, model, cwd) \
                       VALUES (?1, 't', '2020-01-01T00:00:00Z', 'm', ?2)";
            conn.execute(sql, [format!("extra-{n}").as_str(), cwd_a])
                .unwrap();
        };
        (0..49).for_each(add);
        let count = |args: &[&str]| {
            let (code, out, err) = run_args(&seeded.db, cwd_a, args, &empty_redactor());
            assert_eq!(code, ExitCode::Clean);
            let rows = out.lines().filter(|l| l.contains("  (no prompt)")).count();
            (rows, err)
        };
        assert_eq!(count(&["list"]), (49, String::new()), "50 rows: not cut");
        add(49);
        let cut = "chela sessions: showing the newest 50 sessions; older ones are not listed\n";
        assert_eq!(count(&["list"]), (49, cut.to_string()));
        let args = ["list", "--json"];
        let (code, out, err) = run_args(&seeded.db, cwd_a, &args, &empty_redactor());
        assert_eq!((code, err.as_str()), (ExitCode::Clean, cut));
        let rows: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
        assert_eq!(rows.len(), 50);
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#32 / #162: a gone directory is hidden and counted in a scoped list and marked with
    /// `--all-cwd`; a stored cwd that is not UTF-8 is skipped and counted, the rest listed.
    #[test]
    fn list_counts_hidden_and_unreadable_rows() {
        let seeded = seed("list-rows", &[("/cwd-a", &["here"]), ("/cwd-b", &["bad"])]);
        let (cwd_a, id_a, _) = &seeded.sessions[0];
        let gone = seeded.home.join("gone").to_string_lossy().into_owned();
        let gone_id = seed_session(&seeded.db, &gone, "lost");
        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        let sql = "UPDATE sessions SET cwd=CAST(x'2FFF' AS TEXT) WHERE id=?1";
        conn.execute(sql, [&seeded.sessions[1].1]).unwrap();
        drop(conn);
        let bad = "chela sessions: skipped 1 session(s) whose stored directory could not be \
                   read (InvalidData)\n";
        let hid = "chela sessions: 1 session(s) with a missing directory are hidden from this \
                   view; use --all-cwd to see them\n";
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["list"], &empty_redactor());
        assert_eq!((code, err), (ExitCode::Clean, format!("{bad}{hid}")));
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(out.starts_with(id_a.as_str()), "{out}");
        let all = ["list", "--all-cwd"];
        let (code, out, err) = run_args(&seeded.db, cwd_a, &all, &empty_redactor());
        assert_eq!((code, err.as_str()), (ExitCode::Clean, bad));
        assert_eq!(out.lines().count(), 2, "{out}");
        assert!(out.contains(&format!("{gone_id} (dir missing)  ")), "{out}");
        let all = ["list", "--all-cwd", "--json"];
        let (_, out, _) = run_args(&seeded.db, cwd_a, &all, &empty_redactor());
        assert_eq!(out.matches("\"dir_missing\":true").count(), 1, "{out}");
        // Every row unreadable is a failure, as for `search`.
        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        conn.execute("UPDATE sessions SET cwd=x'FF'", []).unwrap();
        drop(conn);
        let (code, out, _) = run_args(&seeded.db, cwd_a, &["list", "--json"], &empty_redactor());
        assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, "[]\n"));
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#162: `search` over a store with one cwd that is not UTF-8 returns the rest and says
    /// what it skipped.
    #[test]
    fn search_reports_a_cwd_that_is_not_utf8() {
        let seeded = seed(
            "bad-cwd",
            &[("/cwd-a", &["alpha a"]), ("/cwd-b", &["alpha b"])],
        );
        let conn = rusqlite::Connection::open(&seeded.db).unwrap();
        let sql = "UPDATE sessions SET cwd=CAST(x'2FFF' AS TEXT) WHERE id=?1";
        conn.execute(sql, [&seeded.sessions[1].1]).unwrap();
        drop(conn);
        let cwd_a = &seeded.sessions[0].0;
        let (code, out, err) = run_args(&seeded.db, cwd_a, &["search", "alpha"], &empty_redactor());
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert!(out.ends_with("1 hits (1 skipped)\n"), "{out}");
        assert_eq!(
            err,
            "chela sessions: skipped 1 hit(s) whose stored directory could not be read \
             (InvalidData)\n"
        );
        let _ = fs::remove_dir_all(&seeded.home);
    }

    /// chela#157: a refused relative `CHELA_HOME` is explained; the internal path is not shown.
    #[test]
    fn refused_chela_home_is_named_not_its_path() {
        let refused = Path::new(chela_context::store::REFUSED_HOME).join("sessions.db");
        let own = || CanonicalCwd::resolve(&std::env::temp_dir());
        for args in [&["list"][..], &["search", "x"], &["show", "x"]] {
            assert_eq!(
                run_with_own(&refused, own(), args),
                (
                    ExitCode::TaskFailed,
                    String::new(),
                    "chela sessions: CHELA_HOME must be an absolute path\n".into()
                )
            );
        }
    }

    /// chela#32: `list` takes only its two flags, the usage errors name it, and no argument list
    /// panics the parser on a 256 KiB stack.
    #[test]
    fn list_arguments_are_checked_on_a_small_stack() {
        let run = || {
            let parse = |args: &[&str]| {
                let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
                SessionsOptions::parse(&owned).map(|o| o.command)
            };
            for args in [&[][..], &["nope"]] {
                assert!(parse(args).unwrap_err().contains("`list`"), "{args:?}");
            }
            assert_eq!(
                parse(&["list", "--raw"]).unwrap_err(),
                "unknown sessions flag"
            );
            assert_eq!(parse(&["list", "x"]).unwrap_err(), "unexpected argument");
            assert!(parse(&["list", "--json", "--all-cwd", "--json"]).is_ok());
            let deep = "-".repeat(100_000);
            let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
            for _ in 0..2_000 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let text: String = (0..seed % 12)
                    .map(|i| {
                        let code = u32::try_from((seed >> i) % 0x11_0000).unwrap_or(0);
                        char::from_u32(code).unwrap_or('-')
                    })
                    .collect();
                for verb in ["list", "search", "show", text.as_str()] {
                    let _ = parse(&[verb, &text]);
                    let _ = parse(&[verb, "--limit", &text, &deep]);
                }
            }
        };
        let small = std::thread::Builder::new().stack_size(256 * 1024);
        small.spawn(run).unwrap().join().unwrap();
    }
}
