//! `chela tasks list|show|approve|deny|cancel|retry` — the task ledger view (chela#1388 P1-b) and human
//! gate verdicts (chela#43 P5-c1).
//!
//! Invariant T-RO: `list` and `show` open the store read-only (never created, written or
//! locked, no `ensure_schema`); only tasks whose `cwd` equals the canonical current directory
//! are visible unless `--all-cwd`; `spec_json`/`result_json` appear only in `show`, and a
//! lease token or an event payload never; every printed string goes through the session
//! redactor. One narrow exception (chela#527): for a blocked task `show --json` carries
//! `gate_request`, a fixed list of fields of the one supervisor request the block waits on
//! (`gate_request_json`), never the payload itself.
//! `approve` and `deny` open the store read-write (still no `ensure_schema`) to
//! record exactly one human `gate_decision` event and one `blocked -> queued` transition,
//! with the same cwd scope unless `--all-cwd`.
//! The blocked-state check and the `unblock` are separate statements (no wrapping
//! transaction; P5-c1 r2): `unblock` itself is guarded on `blocked`, and the supervisor
//! applies human verdicts only to the latest applicable block; a Dispatch block does not
//! invalidate an approval for the latest irreversible block.
//! `approve --expect-request <dispatch id> [--expect-sha <digest>] [--expect-point <point>]`
//! (chela#527) closes that gap for the caller that names the request it read: the names are
//! compared with the values the human event is then written from, and both writes go through
//! `Ledger::while_blocked_on`, so each happens only while the row is still blocked with the
//! reason that was read, checked under the write lock. A mismatch writes nothing (`the request
//! changed`); a task that moves on after the allow was recorded is not re-queued and gets
//! its own line (`approved the named request, but the task had already moved on`).
//! A first human verdict wins: a conflicting later verdict is refused with no write.
//! A verdict is accepted only for a block a supervisor `need_human` gate decision asked for
//! (same point and dispatch id); a worker-forged block is refused with no write.
//! The current directory is `canonicalize`d; a failure is an error (exit non-zero), never a raw-path scope.
//! Invariant T-RO-diag: every failure exits non-zero with a stderr line naming the step and the
//! (redacted) cause; none reads as "no tasks", "not found" or "no ledger".

use std::io::Write;
use std::path::{Path, PathBuf};

use chela_context::ledger::{
    self, EventKind, Ledger, LedgerError, ListFilter, SystemClock, TaskRow, TaskStatus,
};
use chela_context::redactor::SecretRedactor;
use chela_context::{open_read_only, SessionStore};
use chela_kernel::gate::sanitize_reason;
use chela_transport::ExitCode;
use serde_json::{json, Value};

#[derive(Debug, PartialEq)]
pub struct TasksOptions {
    command: Command,
    all_cwd: bool,
    json: bool,
}

#[derive(Debug, PartialEq)]
enum Command {
    List {
        status: Option<TaskStatus>,
        batch_id: Option<String>,
        queue: Option<String>,
        limit: u32,
    },
    Show(i64),
    Approve {
        id: i64,
        actor: Option<String>,
        repeat: bool,
        /// `--expect-request` and, with it, `--expect-sha`.
        expect: Option<(String, Option<String>)>,
        /// `--expect-point`: the gate point named with `--expect-request`.
        expect_point: Option<String>,
    },
    Deny {
        id: i64,
        actor: Option<String>,
        reason: String,
    },
    Cancel {
        id: i64,
        actor: Option<String>,
        reason: Option<String>,
        force: bool,
    },
    Retry {
        id: i64,
        reason: Option<String>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    List,
    Show,
    Approve,
    Deny,
    Cancel,
    Retry,
}

impl TasksOptions {
    /// Parse argv after the literal `tasks`.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mode = match args.first().map(String::as_str) {
            Some("list") => Mode::List,
            Some("show") => Mode::Show,
            Some("approve") => Mode::Approve,
            Some("deny") => Mode::Deny,
            Some("cancel") => Mode::Cancel,
            Some("retry") => Mode::Retry,
            Some(_) => return Err("unknown tasks command".to_string()),
            None => return Err(
                "tasks requires `list`, `show <id>`, `approve <id>`, `deny <id>`, `cancel <id>` or `retry <id>`"
                    .to_string(),
            ),
        };
        let positional = !matches!(mode, Mode::List);
        let (mut status, mut batch_id, mut queue, mut limit) = (None, None, None, 50);
        let (mut id, mut all_cwd, mut json, mut actor, mut reason) =
            (None, false, false, None, None);
        let (mut repeat, mut force) = (false, false);
        let (mut expect_request, mut expect_sha, mut expect_point) = (None, None, None);
        let mut seen: Vec<&str> = Vec::new();
        let mut rest = args[1..].iter();
        while let Some(arg) = rest.next() {
            let flag = arg.as_str();
            if !flag.starts_with('-') {
                if !positional || id.is_some() {
                    return Err("unexpected argument".to_string());
                }
                id = Some(
                    flag.parse::<i64>()
                        .map_err(|_| "task id must be an integer".to_string())?,
                );
                continue;
            }
            let takes_value = match mode {
                Mode::List => matches!(flag, "--status" | "--batch" | "--queue" | "--limit"),
                Mode::Show => false,
                Mode::Approve => matches!(
                    flag,
                    "--actor" | "--expect-request" | "--expect-sha" | "--expect-point"
                ),
                Mode::Deny | Mode::Cancel => matches!(flag, "--actor" | "--reason"),
                Mode::Retry => flag == "--reason",
            };
            let bool_ok = flag == "--all-cwd"
                || (mode == Mode::Approve && flag == "--repeat")
                || (mode == Mode::Cancel && flag == "--force")
                || (matches!(mode, Mode::List | Mode::Show) && flag == "--json");
            if !takes_value && !bool_ok {
                return Err("unknown tasks flag".to_string());
            }
            if seen.contains(&flag) {
                return Err(format!("duplicate flag {flag}"));
            }
            seen.push(flag);
            match flag {
                "--all-cwd" => all_cwd = true,
                "--json" => json = true,
                "--repeat" => repeat = true,
                "--force" => force = true,
                _ => {
                    let value = rest
                        .next()
                        .filter(|v| !v.is_empty() && !v.starts_with("--"))
                        .ok_or_else(|| format!("{flag} requires a value"))?;
                    match flag {
                        "--status" => status = Some(TaskStatus::parse(value).ok_or(
                            "unknown status (queued|leased|running|blocked|done|failed|cancelled)",
                        )?),
                        "--batch" => batch_id = Some(value.clone()),
                        "--queue" => queue = Some(value.clone()),
                        "--limit" => {
                            limit = value
                                .parse::<u32>()
                                .ok()
                                .filter(|n| (1..=1000).contains(n))
                                .ok_or("limit must be an integer 1..=1000")?
                        }
                        "--actor" => actor = Some(value.clone()),
                        "--expect-request" => {
                            let hex = |b| matches!(b, b'0'..=b'9' | b'a'..=b'f');
                            if value.len() != 32 || !value.bytes().all(hex) {
                                return Err(format!("{flag} must be 32 lowercase hex characters"));
                            }
                            expect_request = Some(value.clone());
                        }
                        "--expect-sha" => {
                            if !chela_kernel::worker::valid_command_digest(value) {
                                return Err(format!("{flag} must be 64 lowercase hex characters"));
                            }
                            expect_sha = Some(value.clone());
                        }
                        "--expect-point" => {
                            if !["dispatch", "accept", "irreversible"].contains(&value.as_str()) {
                                return Err(format!(
                                    "{flag} must be dispatch, accept or irreversible"
                                ));
                            }
                            expect_point = Some(value.clone());
                        }
                        _ => reason = Some(value.clone()),
                    }
                }
            }
        }
        let command = match mode {
            Mode::List => Command::List {
                status,
                batch_id,
                queue,
                limit,
            },
            Mode::Show => Command::Show(id.ok_or("show requires a task id")?),
            Mode::Approve => Command::Approve {
                id: id.ok_or("approve requires a task id")?,
                actor,
                repeat,
                expect: match (&expect_request, expect_sha, &expect_point) {
                    (None, Some(_), _) => {
                        return Err("--expect-sha requires --expect-request".into())
                    }
                    (None, _, Some(_)) => {
                        return Err("--expect-point requires --expect-request".into())
                    }
                    (request, sha, _) => request.clone().map(|request| (request, sha)),
                },
                expect_point,
            },
            Mode::Deny => Command::Deny {
                id: id.ok_or("deny requires a task id")?,
                actor,
                reason: reason.unwrap_or_else(|| "denied by human".to_string()),
            },
            Mode::Retry => Command::Retry {
                id: id.ok_or("retry requires a task id")?,
                reason,
            },
            Mode::Cancel => Command::Cancel {
                id: id.ok_or("cancel requires a task id")?,
                actor,
                reason,
                force,
            },
        };
        Ok(Self {
            command,
            all_cwd,
            json,
        })
    }
}

/// Operator entry: the default store, the canonical cwd, registered secrets when loadable.
pub fn run(options: TasksOptions) -> ExitCode {
    let (path, mut err) = (
        SessionStore::default_path(),
        chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
    );
    let r = crate::sessions::load_session_redactor(crate::sessions::SecretsUser::Tasks, &mut err);
    let Some(cwd) = scope_cwd(std::env::current_dir(), options.all_cwd, &r, &mut err) else {
        return ExitCode::TaskFailed;
    };
    run_with(
        &options,
        &path,
        &cwd,
        &r,
        &mut chela_transport::scrub::FinalMaskWriter::new(std::io::stdout()),
        &mut err,
    )
}

/// The cwd scope. An unreadable cwd is an error (never an empty scope) unless `--all-cwd`, which
/// does not use it; a cwd that does not canonicalize is an error too (never a raw-path scope).
fn scope_cwd(
    dir: std::io::Result<PathBuf>,
    all_cwd: bool,
    r: &SecretRedactor,
    err: &mut dyn Write,
) -> Option<String> {
    let dir = match dir {
        _ if all_cwd => return Some(String::new()),
        Ok(dir) => dir,
        Err(e) => {
            say(
                r,
                err,
                &format!("chela tasks: cannot read the current directory: {e}"),
            );
            return None;
        }
    };
    match ledger::canonical_cwd(&dir) {
        Ok(canonical) => Some(canonical.as_str().to_owned()),
        Err(e) => {
            let msg = format!("chela tasks: cannot resolve the current directory: {e}");
            say(r, err, &msg);
            None
        }
    }
}

/// An unknown id and another cwd's id read the same (no row of another cwd is confirmed).
const NO_SUCH_TASK: &str = "chela tasks: no such task in this cwd (use --all-cwd)";

fn say(r: &SecretRedactor, err: &mut dyn Write, msg: &str) {
    let _ = writeln!(err, "{}", r.one_line_safe(msg));
}

/// Which of `ledger_tasks`, `ledger_events` exist (`ledger::tables_present` only says "both"),
/// so a half-present ledger is an error, not "no ledger".
fn ledger_tables(db: &rusqlite::Connection) -> Result<[bool; 2], ledger::LedgerError> {
    let has = |name: &str| -> rusqlite::Result<bool> {
        let sql = "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name = ?1 COLLATE NOCASE";
        db.query_row(sql, [name], |row| row.get(0))
    };
    Ok([has("ledger_tasks")?, has("ledger_events")?])
}

/// A parsed `awaiting_approval:gate:<point>:<dispatch_id>` blocked reason.
enum GateBlock<'a> {
    Point {
        point: &'static str,
        dispatch_id: &'a str,
    },
    Irreversible(&'a str),
    Other,
}

fn parse_gate_block(reason: &str) -> GateBlock<'_> {
    let Some(rest) = reason.strip_prefix("awaiting_approval:gate:") else {
        return GateBlock::Other;
    };
    let Some((point, dispatch_id)) = rest.split_once(':') else {
        return GateBlock::Other;
    };
    if dispatch_id.is_empty() {
        return GateBlock::Other;
    }
    match point {
        "dispatch" => GateBlock::Point {
            point: "dispatch",
            dispatch_id,
        },
        "accept" => GateBlock::Point {
            point: "accept",
            dispatch_id,
        },
        "irreversible" => GateBlock::Irreversible(dispatch_id),
        _ => GateBlock::Other,
    }
}

/// `--actor NAME`, else `$USER`, else `operator`; sanitized and capped like a gate id, then
/// redacted as display text (like `--reason`) and capped again.
fn resolve_actor(arg: Option<&str>, redactor: &SecretRedactor) -> String {
    let raw = arg
        .map(str::to_owned)
        .or_else(|| std::env::var("USER").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "operator".to_owned());
    let sanitized = sanitize_reason(&redactor.one_line_safe(&sanitize_reason(&raw)));
    if sanitized.is_empty() {
        "operator".to_owned()
    } else {
        sanitized
    }
}

/// First human verdict for the exact point and dispatch; rows are in ledger order.
pub(crate) fn first_human_decision(
    rows: &[ledger::PayloadEventRow],
    point: &str,
    dispatch_id: &str,
) -> Option<&'static str> {
    first_human(rows, point, dispatch_id).map(|(verdict, _)| verdict)
}

/// [`first_human_decision`] with the `command_sha256` that verdict row carries.
fn first_human(
    rows: &[ledger::PayloadEventRow],
    point: &str,
    dispatch_id: &str,
) -> Option<(&'static str, Value)> {
    rows.iter().find_map(|row| {
        let mut p: Value = serde_json::from_str(&row.payload_json).ok()?;
        (p["human"] == true && p["point"] == point && p["approves_dispatch_id"] == dispatch_id)
            .then(|| {
                let verdict = match p["decision"].as_str() {
                    Some("allow") => "allow",
                    Some("deny") => "deny",
                    _ => "malformed",
                };
                (verdict, p["command_sha256"].take())
            })
    })
}

/// Find the supervisor's `need_human` row for the exact point and dispatch.
pub(crate) fn gate_request(
    db: &rusqlite::Connection,
    task: &TaskRow,
) -> Result<Option<Value>, LedgerError> {
    let (point, dispatch_id) = match parse_gate_block(task.reason.as_deref().unwrap_or("")) {
        GateBlock::Point { point, dispatch_id } => (point, dispatch_id),
        GateBlock::Irreversible(dispatch_id) => ("irreversible", dispatch_id),
        GateBlock::Other => return Ok(None),
    };
    let rows = ledger::events_of_kind(db, task.id, EventKind::GateDecision)?;
    Ok(rows.iter().rev().find_map(|row| {
        let p: Value = serde_json::from_str(&row.payload_json).ok()?;
        (p["human"] != true
            && p["decision"] == "need_human"
            && p["point"] == point
            && p["dispatch_id"] == dispatch_id)
            .then_some(p)
    }))
}

/// A grant is recorded before launch. Require a later dispatch-start fact as well;
/// the ledger cannot prove that the child actually ran the command.
pub(crate) fn irreversible_repeat(
    events: &[ledger::EventRow],
    rows: &[ledger::PayloadEventRow],
    request: &Value,
) -> bool {
    let approvals: std::collections::HashSet<_> = rows
        .iter()
        .filter_map(|row| {
            let p: Value = serde_json::from_str(&row.payload_json).ok()?;
            (p["human"] == true
                && p["point"] == "irreversible"
                && p["decision"] == "allow"
                && ["tool", "action", "command_sha256"]
                    .into_iter()
                    .all(|field| p[field] == request[field]))
            .then_some(row.id)
        })
        .collect();
    rows.iter().any(|row| {
        let Ok(p) = serde_json::from_str::<Value>(&row.payload_json) else {
            return false;
        };
        if p["human"] == true
            || p["point"] != "irreversible_grant"
            || p["decision"] != "allow"
            || !p["consumed_human_event"]
                .as_i64()
                .is_some_and(|id| id < row.id && approvals.contains(&id))
        {
            return false;
        }
        let dispatch = events
            .iter()
            .find(|e| e.id == row.id)
            .and_then(|e| e.dispatch_id.as_deref());
        dispatch.is_some()
            && events.iter().any(|e| {
                e.id > row.id
                    && e.kind.as_deref() == Some("dispatch_started")
                    && e.dispatch_id.as_deref() == dispatch
            })
    })
}

pub(crate) fn irreversible_approval_check<'a>(
    request: &'a Value,
    visible_command: Option<&str>,
) -> Result<(), &'a str> {
    if request["approvable"] != true {
        return Err(request["unapprovable_reason"]
            .as_str()
            .unwrap_or("invalid_request"));
    }
    if visible_command.is_none() || visible_command != request["command"].as_str() {
        return Err("command_not_safe_to_display_verbatim");
    }
    if !request["command_sha256"]
        .as_str()
        .is_some_and(chela_kernel::worker::valid_command_digest)
        || request["action"].as_str().is_none()
        || request["tool"] != "bash"
    {
        return Err("invalid_request");
    }
    Ok(())
}

/// The store read-write without CREATE (a vanished store is an error, never a fresh empty
/// file) plus the ledger-table check; every failure is reported on `err`.
fn open_ledger_rw(
    db_path: &Path,
    redactor: &SecretRedactor,
    err: &mut dyn Write,
) -> Option<rusqlite::Connection> {
    let say = |err: &mut dyn Write, msg: &str| say(redactor, err, msg);
    // Read-write without CREATE: a store that vanished is an error, never a fresh empty file.
    let db = match rusqlite::Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(db) => db,
        Err(e) => {
            say(
                err,
                &format!("chela tasks: could not open the session store for writing: {e}"),
            );
            return None;
        }
    };
    if let Err(e) = db.busy_timeout(std::time::Duration::from_millis(5_000)) {
        say(
            err,
            &format!("chela tasks: could not open the session store for writing: {e}"),
        );
        return None;
    }
    match ledger_tables(&db) {
        Ok([false, false]) => {
            say(
                err,
                &format!("chela tasks: no task ledger in {}", db_path.display()),
            );
            return None;
        }
        Ok([tasks, events]) if !(tasks && events) => {
            let missing = if tasks {
                "ledger_events"
            } else {
                "ledger_tasks"
            };
            say(
                err,
                &format!(
                    "chela tasks: incomplete task ledger in {}: no {missing} table",
                    db_path.display()
                ),
            );
            return None;
        }
        Err(e) => {
            say(
                err,
                &format!("chela tasks: could not read the task ledger: {e}"),
            );
            return None;
        }
        Ok(_) => {}
    }
    Some(db)
}

/// `chela tasks approve <id>` / `deny <id>`: append one human `gate_decision` event, then
/// unblock the task (`blocked` -> `queued`). Nothing is written unless the task is blocked
/// with an `awaiting_approval:gate:{dispatch|accept|irreversible}:<dispatch_id>` reason
/// (irreversible approval requires an approvable request and digest). Repeating the same
/// recorded verdict is idempotent.
///
/// The first verdict wins: an existing human event for the same point and dispatch with a
/// different decision is refused (exit 1) and the task is not unblocked. TOCTOU note
/// (P5-c1 r2): the blocked-state check and `unblock` are not one transaction; `unblock` is
/// itself guarded on `blocked`, and the supervisor matches verdicts to the dispatch id of
/// the latest applicable block (irreversible blocks for irreversible grants).
fn run_decision(
    options: &TasksOptions,
    db_path: &Path,
    cwd: &str,
    redactor: &SecretRedactor,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let say = |err: &mut dyn Write, msg: &str| say(redactor, err, msg);
    let Some(mut db) = open_ledger_rw(db_path, redactor, err) else {
        return ExitCode::TaskFailed;
    };
    let (id, allow, actor_arg, reason_arg, repeat, expect, expect_point) = match &options.command {
        Command::Approve {
            id,
            actor,
            repeat,
            expect,
            expect_point,
        } => (
            *id,
            true,
            actor.as_deref(),
            None,
            *repeat,
            expect.as_ref(),
            expect_point.as_deref(),
        ),
        Command::Deny { id, actor, reason } => {
            let reason = Some(reason.as_str());
            (*id, false, actor.as_deref(), reason, false, None, None)
        }
        _ => return ExitCode::Internal,
    };
    let changed =
        format!("chela tasks: the request changed; read it again with chela tasks show {id}");
    // chela#158: the scope is in the read, so another cwd's row is never decoded.
    let row = match ledger::get_scoped(&db, id, (!options.all_cwd).then_some(cwd)) {
        Ok(Some(row)) => row,
        Ok(None) => {
            say(err, NO_SUCH_TASK);
            return ExitCode::TaskFailed;
        }
        Err(e) => {
            say(
                err,
                &format!("chela tasks: could not read the task ledger: {e}"),
            );
            return ExitCode::TaskFailed;
        }
    };
    let was_blocked = row.status == TaskStatus::Blocked;
    if !was_blocked && row.status != TaskStatus::Queued {
        say(
            err,
            &format!("chela tasks: task {id} is not blocked on a gate approval"),
        );
        return ExitCode::TaskFailed;
    }
    let (point, dispatch_id) = match parse_gate_block(row.reason.as_deref().unwrap_or("")) {
        GateBlock::Point { point, dispatch_id } => (point, dispatch_id),
        GateBlock::Irreversible(dispatch_id) => ("irreversible", dispatch_id),
        GateBlock::Other => {
            say(
                err,
                &format!("chela tasks: task {id} is not blocked on a gate approval"),
            );
            return ExitCode::TaskFailed;
        }
    };
    let actor = resolve_actor(actor_arg, redactor);
    let by = sanitize_reason(&format!("human:{actor}"));
    // Sanitize and cap first, then redact as display text, then cap again (a redaction
    // marker can be longer than the secret it replaces).
    let reason = reason_arg
        .map(|s| sanitize_reason(&redactor.one_line_safe(&sanitize_reason(s))))
        .unwrap_or_default();
    let decision = if allow { "allow" } else { "deny" };
    let asked = match gate_request(&db, &row) {
        Ok(Some(asked)) => asked,
        Ok(None) => {
            say(
                err,
                &format!(
                    "chela tasks: task {id} has no supervisor gate decision asking a human for {point} dispatch {dispatch_id}; refusing"
                ),
            );
            return ExitCode::TaskFailed;
        }
        Err(e) => {
            say(
                err,
                &format!("chela tasks: could not read the task ledger: {e}"),
            );
            return ExitCode::TaskFailed;
        }
    };
    // chela#527: the names the caller read. They are compared with `dispatch_id`, `point` and
    // (below) `asked`, the values the human event is written from.
    if expect.is_some_and(|(request, _)| dispatch_id != request)
        || expect_point.is_some_and(|named| named != point)
    {
        say(err, &changed);
        return ExitCode::TaskFailed;
    }
    let irreversible_allow = allow && point == "irreversible";
    if irreversible_allow {
        let visible = asked["command"]
            .as_str()
            .map(|cmd| redactor.one_line_safe(cmd));
        if let Err(reason) = irreversible_approval_check(&asked, visible.as_deref()) {
            say(
                err,
                &format!(
                    "chela tasks: irreversible request not approvable: {}",
                    redactor.one_line_safe(&sanitize_reason(reason))
                ),
            );
            return ExitCode::TaskFailed;
        }
    }
    // The request is the one named. An irreversible one needs its digest named, and a digest
    // names only an irreversible one: each has its own line, since reading the request again
    // would not change the answer. Another digest is a changed request.
    let msg = match expect.map(|(_, sha)| (sha, point == "irreversible")) {
        Some((None, true)) => format!("chela tasks: an irreversible request needs --expect-sha <digest from chela tasks show {id} --json>"),
        Some((Some(_), false)) => format!("chela tasks: --expect-sha applies to an irreversible request; this one is {point}"),
        Some((Some(sha), true)) if asked["command_sha256"] != sha.as_str() => changed.clone(),
        _ => String::new(),
    };
    if !msg.is_empty() {
        say(err, &msg);
        return ExitCode::TaskFailed;
    }
    let mut ledger = Ledger::new(&mut db, &SystemClock);
    if let (Some(_), Some(reason)) = (expect, row.reason.as_deref()) {
        ledger = ledger.while_blocked_on(reason);
    }
    let read_verdict = |ledger: &Ledger<'_>| {
        ledger
            .events_for(id, EventKind::GateDecision)
            .map(|rows| first_human(&rows, point, dispatch_id))
    };
    let existing = match read_verdict(&ledger) {
        Ok(existing) => existing,
        Err(e) => {
            say(
                err,
                &format!("chela tasks: could not read the task ledger: {e}"),
            );
            return ExitCode::TaskFailed;
        }
    };
    // Why a recorded verdict is not this one: the other verdict, or not the named digest (chela#527).
    let clash = |(found, recorded_sha): (&str, Value)| {
        if found != decision {
            return Some(format!("chela tasks: a human {found} verdict for dispatch {dispatch_id} is already recorded; refusing to record {decision}"));
        }
        let named = expect.and_then(|(_, sha)| sha.as_deref());
        let other = named.is_some_and(|sha| recorded_sha != sha);
        other.then(|| changed.clone())
    };
    if let Some(existing) = existing {
        if let Some(msg) = clash(existing) {
            say(err, &msg);
            return ExitCode::TaskFailed;
        }
    } else {
        if irreversible_allow && !repeat {
            let prior = ledger.events(id).and_then(|events| {
                let rows = ledger.events_for(id, EventKind::GateDecision)?;
                Ok(irreversible_repeat(&events, &rows, &asked))
            });
            match prior {
                Ok(false) => {}
                Ok(true) => {
                    say(err, "chela tasks: repeat irreversible request; pass --repeat to approve it again");
                    return ExitCode::TaskFailed;
                }
                Err(e) => {
                    say(
                        err,
                        &format!("chela tasks: could not read the task ledger: {e}"),
                    );
                    return ExitCode::TaskFailed;
                }
            }
        }
        if !was_blocked {
            say(
                err,
                &format!("chela tasks: task {id} is not blocked on a gate approval"),
            );
            return ExitCode::TaskFailed;
        }
        let mut payload = json!({
            "point": point,
            "decision": decision,
            "reason": reason,
            "by": by,
            "human": true,
            "approves_dispatch_id": dispatch_id,
            "task_id": id,
        });
        if irreversible_allow {
            for key in ["tool", "action", "command_sha256"] {
                payload[key] = asked[key].clone();
            }
        }
        let payload = payload.to_string();
        let key = format!("gate:human:{point}:{dispatch_id}");
        let appended = ledger.append_event(
            id,
            EventKind::GateDecision,
            &payload,
            Some(dispatch_id),
            &key,
            &by,
        );
        match appended {
            Ok(ledger::Appended::Appended { .. }) => {}
            Ok(ledger::Appended::Duplicate { .. }) => {
                // A concurrent command won the key: the first verdict wins too.
                let recorded = match read_verdict(&ledger) {
                    Ok(recorded) => recorded,
                    Err(e) => {
                        say(
                            err,
                            &format!("chela tasks: could not read the task ledger: {e}"),
                        );
                        return ExitCode::TaskFailed;
                    }
                };
                if let Some(msg) = clash(recorded.unwrap_or(("malformed", Value::Null))) {
                    say(err, &msg);
                    return ExitCode::TaskFailed;
                }
            }
            // The pinned handle refused: the block moved on.
            Err(LedgerError::InvalidTransition { .. }) if expect.is_some() => {
                say(err, &changed);
                return ExitCode::TaskFailed;
            }
            Err(e) => {
                say(
                    err,
                    &format!("chela tasks: could not record the human verdict: {e}"),
                );
                return ExitCode::TaskFailed;
            }
        }
    }
    let verb = if allow { "approved" } else { "denied" };
    let line = match ledger.unblock(id, &by) {
        Ok(()) => format!("{verb} task {id} ({point}) — re-queued"),
        Err(LedgerError::InvalidTransition {
            from: TaskStatus::Queued,
            to: TaskStatus::Queued,
        }) => format!("{verb} task {id} ({point}) — already re-queued"),
        // The pinned handle refused: the task is no longer blocked on the named request. Its
        // allow is in the ledger by now (this run's or an earlier one), so this is not the
        // refusal that wrote nothing and it has its own line.
        Err(LedgerError::InvalidTransition { .. }) if expect.is_some() => {
            let msg = format!("chela tasks: approved the named request, but the task had already moved on; nothing was re-queued — read it again with chela tasks show {id}");
            say(err, &msg);
            return ExitCode::TaskFailed;
        }
        Err(e) => {
            say(
                err,
                &format!("chela tasks: could not unblock the task: {e}; the verdict is saved"),
            );
            return ExitCode::TaskFailed;
        }
    };
    match writeln!(out, "{}", redactor.one_line_safe(&line)) {
        Ok(()) => ExitCode::Clean,
        Err(e) => {
            say(
                err,
                &format!("chela tasks: could not write the output: {e}"),
            );
            ExitCode::Internal
        }
    }
}

/// `chela tasks cancel <id> [--reason T] [--actor N] [--force]` (chela#255): recover a task
/// stuck in a non-terminal state with one `Ledger::cancel_checked` (status change and audit
/// event in one transaction; actor `human:<actor>`, detail = the sanitized reason).
/// `queued` and `blocked` are always cancellable; `leased`/`running` only when the lease
/// has expired (`lease_expires_ms <= now`) or under `--force` (a missing expiry is not
/// proof of death, so it needs `--force` too). A forced live worker stops at the
/// supervisor's next ownership check. `done`/`failed` are refused; `cancelled` is a no-op.
/// The liveness check is part of the cancel's own `UPDATE` (chela#262), so a heartbeat or a
/// re-lease between the scope read and the cancel cannot turn it into a forced cancel; the
/// loser of a concurrent double cancel sees `already cancelled` and exits 0.
fn run_cancel(
    options: &TasksOptions,
    db_path: &Path,
    cwd: &str,
    redactor: &SecretRedactor,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    use chela_context::ledger::LedgerClock;
    let say = |err: &mut dyn Write, msg: &str| say(redactor, err, msg);
    let (id, actor, reason, force, retry) = match &options.command {
        Command::Cancel {
            id,
            actor,
            reason,
            force,
        } => (id, actor.as_deref(), reason, *force, false),
        Command::Retry { id, reason } => (id, None, reason, false, true),
        _ => return ExitCode::Internal,
    };
    let Some(mut db) = open_ledger_rw(db_path, redactor, err) else {
        return ExitCode::TaskFailed;
    };
    // chela#158: the scope is in the read, so another cwd's row is never decoded.
    let read =
        |db: &rusqlite::Connection| ledger::get_scoped(db, *id, (!options.all_cwd).then_some(cwd));
    let row = match read(&db) {
        Ok(Some(row)) => row,
        Ok(None) => {
            say(err, NO_SUCH_TASK);
            return ExitCode::TaskFailed;
        }
        Err(e) => {
            say(
                err,
                &format!("chela tasks: could not read the task ledger: {e}"),
            );
            return ExitCode::TaskFailed;
        }
    };
    let was = row.status;
    let by = sanitize_reason(&format!("human:{}", resolve_actor(actor, redactor)));
    let default_reason = if retry {
        "retried by human"
    } else {
        "cancelled by human"
    };
    let why = sanitize_reason(&redactor.one_line_safe(&sanitize_reason(
        reason.as_deref().unwrap_or(default_reason),
    )));
    if retry {
        let unavailable = |status| {
            format!(
                "chela tasks: task {id} is {status}; only failed or cancelled tasks can be retried"
            )
        };
        if !matches!(was, TaskStatus::Failed | TaskStatus::Cancelled) {
            say(err, &unavailable(was));
            return ExitCode::TaskFailed;
        }
        if let Err(e) = Ledger::new(&mut db, &SystemClock).retry(*id, &by, &why) {
            let msg = match e {
                LedgerError::InvalidTransition { from, .. } => unavailable(from),
                _ => format!("chela tasks: could not retry the task: {e}"),
            };
            say(err, &msg);
            return ExitCode::TaskFailed;
        }
        return write_change(
            out,
            err,
            redactor,
            &format!("retried task {id} (was {was})"),
        );
    }
    match was {
        TaskStatus::Cancelled => {
            let line = format!("task {id} is already cancelled");
            let _ = writeln!(out, "{}", redactor.one_line_safe(&line));
            return ExitCode::Clean;
        }
        TaskStatus::Done | TaskStatus::Failed => {
            say(
                err,
                &format!("chela tasks: task {id} is already {was}; nothing to cancel"),
            );
            return ExitCode::TaskFailed;
        }
        TaskStatus::Leased | TaskStatus::Running | TaskStatus::Queued | TaskStatus::Blocked => {}
    }
    // Liveness is decided inside the cancel's own UPDATE, not from the read above.
    let forced = match Ledger::new(&mut db, &SystemClock).cancel_checked(*id, &by, &why, force) {
        Ok(outcome) => outcome.was_live,
        Err(e) => {
            let now = read(&db).ok().flatten();
            let msg = match (&e, now) {
                (LedgerError::AlreadyTerminal, Some(r)) if r.status == TaskStatus::Cancelled => {
                    let line = format!("task {id} is already cancelled");
                    let _ = writeln!(out, "{}", redactor.one_line_safe(&line));
                    return ExitCode::Clean;
                }
                (LedgerError::LiveLease { expires_ms }, now) => {
                    let (status, owner) = now.map_or((was, None), |r| (r.status, r.lease_owner));
                    let owner = owner.as_deref().unwrap_or("unknown");
                    let until = match (*expires_ms, SystemClock.now_ms()) {
                        (Some(e), Ok(now)) => {
                            format!("is live for another {}s", ((e - now) / 1000).max(0))
                        }
                        (Some(_), Err(_)) => {
                            "is live (expiry unknown: clock unavailable)".to_string()
                        }
                        (None, _) => "has no recorded expiry".to_string(),
                    };
                    format!("chela tasks: task {id} is {status} (owner {owner}; the lease {until}); pass --force to cancel it anyway")
                }
                (LedgerError::InvalidTransition { .. } | LedgerError::AlreadyTerminal, Some(r)) => {
                    format!("chela tasks: task {id} is now {}; not cancelled", r.status)
                }
                _ => format!("chela tasks: could not cancel the task: {e}"),
            };
            say(err, &msg);
            return ExitCode::TaskFailed;
        }
    };
    let note = if forced {
        ", forced) — its worker stops at the supervisor's next lease check"
    } else {
        ")"
    };
    let line = format!("cancelled task {id} (was {was}{note}");
    write_change(out, err, redactor, &line)
}

fn write_change(
    out: &mut dyn Write,
    err: &mut dyn Write,
    redactor: &SecretRedactor,
    line: &str,
) -> ExitCode {
    match writeln!(out, "{}", redactor.one_line_safe(line)) {
        Ok(()) => ExitCode::Clean,
        Err(e) => {
            say(
                redactor,
                err,
                &format!("chela tasks: could not write the output: {e}"),
            );
            ExitCode::Internal
        }
    }
}

/// Milliseconds since the Unix epoch; a clock before 1970 is an error, not `0` (which would
/// print wrong ages and exit clean).
fn now_ms(time: std::time::SystemTime) -> Result<i64, String> {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => Ok(i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
        Err(_) => Err("chela tasks: the system clock is before 1970; cannot compute ages".into()),
    }
}

pub fn run_with(
    options: &TasksOptions,
    db_path: &Path,
    cwd: &str,
    redactor: &SecretRedactor,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let say = |err: &mut dyn Write, msg: &str| say(redactor, err, msg);
    if let Some(refused) = chela_context::store::refused_home(db_path) {
        say(err, &format!("chela tasks: {refused}"));
        return ExitCode::TaskFailed;
    }
    match std::fs::metadata(db_path) {
        Ok(m) if m.is_file() => {}
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            let msg = format!(
                "chela tasks: cannot stat the session store at {}: {e}",
                db_path.display()
            );
            say(err, &msg);
            return ExitCode::TaskFailed;
        }
        _ => {
            let msg = format!("chela tasks: no session store at {}", db_path.display());
            say(err, &msg);
            return ExitCode::TaskFailed;
        }
    }
    if matches!(
        &options.command,
        Command::Cancel { .. } | Command::Retry { .. }
    ) {
        return run_cancel(options, db_path, cwd, redactor, out, err);
    }
    if matches!(
        &options.command,
        Command::Approve { .. } | Command::Deny { .. }
    ) {
        return run_decision(options, db_path, cwd, redactor, out, err);
    }
    let db = match open_read_only(db_path) {
        Ok(db) => db,
        Err(error) => {
            say(
                err,
                &format!("chela tasks: could not open the session store: {error}"),
            );
            return ExitCode::TaskFailed;
        }
    };
    let scope = (!options.all_cwd).then(|| cwd.to_string());
    let now = match now_ms(std::time::SystemTime::now()) {
        Ok(now) => now,
        Err(msg) => {
            say(err, &msg);
            return ExitCode::TaskFailed;
        }
    };
    let text = match ledger_tables(&db) {
        Ok([false, false]) => {
            let msg = format!("chela tasks: no task ledger in {}", db_path.display());
            say(err, &msg);
            match &options.command {
                Command::List { .. } if options.json => Ok("[]".to_string()),
                // chela#158 87.L4: a text list says so on stdout too, not just nothing.
                Command::List { .. } => {
                    return match writeln!(out, "no task ledger") {
                        Ok(()) => ExitCode::Clean,
                        Err(_) => ExitCode::Internal,
                    };
                }
                Command::Show(_)
                | Command::Approve { .. }
                | Command::Deny { .. }
                | Command::Cancel { .. }
                | Command::Retry { .. } => return ExitCode::TaskFailed,
            }
        }
        Ok([tasks, events]) if !(tasks && events) => {
            let missing = if tasks {
                "ledger_events"
            } else {
                "ledger_tasks"
            };
            let path = db_path.display();
            say(
                err,
                &format!("chela tasks: incomplete task ledger in {path}: no {missing} table"),
            );
            return ExitCode::TaskFailed;
        }
        Err(e) => Err(e),
        Ok(_) => match &options.command {
            Command::List {
                status,
                batch_id,
                queue,
                limit,
            } => {
                let (status, limit) = (*status, *limit);
                let (batch_id, queue) = (batch_id.clone(), queue.clone());
                let filter = ListFilter {
                    cwd: scope,
                    queue,
                    status,
                    batch_id,
                    limit,
                };
                list_text(&db, &filter, options, redactor, now)
            }
            // Scope in the read: another cwd's row is never decoded (a corrupt column in it
            // must read as "no such task", not leak a decode error).
            Command::Show(id) => match ledger::get_scoped(&db, *id, scope.as_deref()) {
                Ok(Some(row)) => show_text(&db, &row, options.json, redactor, now),
                Ok(None) => {
                    say(err, NO_SUCH_TASK);
                    return ExitCode::TaskFailed;
                }
                Err(e) => Err(e),
            },
            Command::Approve { .. }
            | Command::Deny { .. }
            | Command::Cancel { .. }
            | Command::Retry { .. } => {
                unreachable!("handled by run_decision or run_cancel")
            }
        },
    };
    match text {
        Ok(text) => match writeln!(out, "{text}") {
            Ok(()) => ExitCode::Clean,
            Err(e) => {
                say(
                    err,
                    &format!("chela tasks: could not write the output: {e}"),
                );
                ExitCode::Internal
            }
        },
        Err(e) => {
            say(
                err,
                &format!("chela tasks: could not read the task ledger: {e}"),
            );
            ExitCode::TaskFailed
        }
    }
}

fn list_text(
    db: &rusqlite::Connection,
    filter: &ListFilter,
    options: &TasksOptions,
    r: &SecretRedactor,
    now: i64,
) -> Result<String, ledger::LedgerError> {
    let rows = ledger::list(db, filter)?;
    if options.json {
        let all: Vec<Value> = rows.iter().map(|t| task_json(t, r, false)).collect();
        return Ok(Value::Array(all).to_string());
    }
    let mut lines: Vec<String> = rows
        .iter()
        .map(|t| {
            let mut line = format!(
                "{}  {:<9} {}/{}  {}  {}  {}",
                t.id,
                t.status.as_str(),
                t.attempt,
                t.max_attempts,
                opt(r, &t.batch_id),
                opt(r, &t.dedupe_key),
                age(now, t.updated_ms)
            );
            if options.all_cwd {
                line.push_str(&format!("  {}", r.one_line_safe(&t.cwd)));
            }
            line
        })
        .collect();
    lines.push(format!("{} tasks", rows.len()));
    Ok(lines.join("\n"))
}

fn show_text(
    db: &rusqlite::Connection,
    t: &TaskRow,
    json: bool,
    r: &SecretRedactor,
    now: i64,
) -> Result<String, ledger::LedgerError> {
    let events = ledger::events(db, t.id)?;
    let workers: std::collections::HashMap<_, _> =
        ledger::events_of_kind(db, t.id, EventKind::DispatchStarted)?
            .into_iter()
            .map(|row| {
                let payload = serde_json::from_str(&row.payload_json).unwrap_or_default();
                (row.id, worker_label(&payload, r))
            })
            .collect();
    let dispatch_worker = |e: &ledger::EventRow| {
        (e.kind.as_deref() == Some("dispatch_started"))
            .then(|| workers.get(&e.id).map_or("unknown", String::as_str))
    };
    let mut request = if t.status == TaskStatus::Blocked {
        gate_request(db, t)?
    } else {
        None
    };
    let irreversible = match request.as_mut().filter(|p| p["point"] == "irreversible") {
        Some(p) => {
            let rows = ledger::events_of_kind(db, t.id, EventKind::GateDecision)?;
            let id = p["dispatch_id"].as_str().unwrap_or_default();
            // `approve` refuses a request that already has another verdict.
            let verdict = first_human_decision(&rows, "irreversible", id);
            if p["approvable"] == true && verdict.is_some_and(|v| v != "allow") {
                p["approvable"] = json!(false);
                p["unapprovable_reason"] = json!("a recorded human verdict is not an allow");
            }
            let p = &*p;
            let repeat = p["approvable"] == true && irreversible_repeat(&events, &rows, p);
            Some((p, repeat))
        }
        None => None,
    };
    if json {
        let events: Vec<Value> = events
            .iter()
            .map(|e| {
                let mut view = json!({
                    "id": e.id,
                    "kind": e.kind.as_deref().map(|k| r.one_line_safe(k)),
                    "from_status": e.from_status.map(TaskStatus::as_str),
                    "to_status": e.to_status.as_str(),
                    "attempt": e.attempt,
                    "actor": r.one_line_safe(&e.actor),
                    "detail": e.detail.as_deref().map(|d| r.one_line_safe(d)),
                    "dispatch_id": e.dispatch_id.as_deref().map(|d| r.one_line_safe(d)),
                    "at_ms": e.at_ms,
                });
                if let Some(worker) = dispatch_worker(e) {
                    view["worker"] = json!(worker);
                }
                view
            })
            .collect();
        let mut view = json!({ "task": task_json(t, r, true), "events": events });
        let repeat = irreversible.as_ref().is_some_and(|(_, repeat)| *repeat);
        if repeat {
            view["irreversible_repeat"] = Value::Bool(true);
        }
        if let Some(p) = &request {
            view["gate_request"] = gate_request_json(p, repeat, r);
        }
        return Ok(view.to_string());
    }
    let mut lines = vec![
        format!(
            "task {}  {}  attempt {}/{}",
            t.id, t.status, t.attempt, t.max_attempts
        ),
        format!("cwd: {}", r.one_line_safe(&t.cwd)),
        format!("queue: {}", r.one_line_safe(&t.queue)),
        format!("batch: {}", opt(r, &t.batch_id)),
        format!("dedupe_key: {}", opt(r, &t.dedupe_key)),
        format!("lease_owner: {}", opt(r, &t.lease_owner)),
        format!(
            "reason: {}",
            t.current_reason()
                .map_or_else(|| "-".into(), |s| r.one_line_safe(s))
        ),
        format!(
            "created: {} ago  updated: {} ago",
            age(now, t.created_ms),
            age(now, t.updated_ms)
        ),
        format!("spec: {}", r.one_line_safe(&t.spec_json)),
        format!("result: {}", opt(r, &t.result_json)),
        format!("events: {}", events.len()),
    ];
    if let Some((p, is_repeat)) = irreversible {
        let repeat = if is_repeat {
            " [repeat: approval requires --repeat]"
        } else {
            ""
        };
        let action = p["action"].as_str().unwrap_or("-");
        let visible = p["command"].as_str().map(|cmd| r.one_line_safe(cmd));
        let suffix = match irreversible_approval_check(p, visible.as_deref()) {
            Ok(()) => {
                let digest = p["command_sha256"].as_str().expect("validated digest");
                format!(" (sha256 {})", &digest[..12])
            }
            Err(reason) => format!(
                " (not approvable: {})",
                r.one_line_safe(&sanitize_reason(reason))
            ),
        };
        lines.push(format!(
            "irreversible request: {} {}{suffix}{repeat}",
            r.one_line_safe(action),
            visible.as_deref().unwrap_or("-")
        ));
    }
    for e in &events {
        let from = e.from_status.map_or("-", TaskStatus::as_str);
        let worker = dispatch_worker(e).map_or_else(String::new, |s| format!(" worker={s}"));
        lines.push(format!(
            "  {}  {}  {from}->{}  attempt {}  {}  {}  {} ago{worker}",
            e.id,
            opt(r, &e.kind),
            e.to_status,
            e.attempt,
            r.one_line_safe(&e.actor),
            opt(r, &e.detail),
            age(now, e.at_ms)
        ));
    }
    Ok(lines.join("\n"))
}

/// `gate_request` of `tasks show --json` (chela#527): a fixed list of fields of the request
/// row `p`, each string through the redactor, never the payload itself. `approvable` is what
/// `approve` itself would decide, and the digest is given only then.
fn gate_request_json(p: &Value, repeat: bool, r: &SecretRedactor) -> Value {
    let text = |key: &str| p[key].as_str().map(|s| r.one_line_safe(s));
    let mut v = json!({
        "point": text("point"),
        "dispatch_id": text("dispatch_id"),
        "reason": text("reason"),
        "by": text("by"),
        "repeat": repeat,
    });
    if p["point"] == "irreversible" {
        let command = text("command");
        let check = irreversible_approval_check(p, command.as_deref());
        v["tool"] = json!(text("tool"));
        v["action"] = json!(text("action"));
        v["command"] = json!(command);
        v["approvable"] = json!(check.is_ok());
        match check {
            Ok(()) => v["command_sha256"] = p["command_sha256"].clone(),
            Err(why) => v["unapprovable_reason"] = json!(r.one_line_safe(&sanitize_reason(why))),
        }
    }
    v
}

pub(crate) fn worker_label(payload: &Value, r: &SecretRedactor) -> String {
    let mut label = r.one_line_safe(payload["worker"].as_str().unwrap_or("unknown"));
    label.truncate(label.floor_char_boundary(64));
    label
}

/// Never includes `lease_token`; `spec_json`/`result_json` only when `detail` (`show`).
fn task_json(t: &TaskRow, r: &SecretRedactor, detail: bool) -> Value {
    let o = |v: &Option<String>| v.as_deref().map(|s| r.one_line_safe(s));
    let mut v = json!({
        "id": t.id,
        "cwd": r.one_line_safe(&t.cwd),
        "queue": r.one_line_safe(&t.queue),
        "status": t.status.as_str(),
        "attempt": t.attempt,
        "max_attempts": t.max_attempts,
        "batch_id": o(&t.batch_id),
        "dedupe_key": o(&t.dedupe_key),
        "lease_owner": o(&t.lease_owner),
        "lease_expires_ms": t.lease_expires_ms,
        "reason": t.current_reason().map(|s| r.one_line_safe(s)),
        "created_ms": t.created_ms,
        "updated_ms": t.updated_ms,
        "terminal_ms": t.terminal_ms,
    });
    if detail {
        v["spec_json"] = Value::from(r.one_line_safe(&t.spec_json));
        v["result_json"] = o(&t.result_json).map_or(Value::Null, Value::from);
    }
    v
}

fn opt(r: &SecretRedactor, v: &Option<String>) -> String {
    v.as_deref()
        .map_or_else(|| "-".to_string(), |s| r.one_line_safe(s))
}

pub(crate) fn age(now: i64, then: i64) -> String {
    let s = now.saturating_sub(then).max(0) / 1000;
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m", s / 60),
        3600..=86_399 => format!("{}h", s / 3600),
        _ => format!("{}d", s / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_context::ledger::{EventKind, Lease, Ledger, NewTask, Outcome, SystemClock};
    use std::fs;
    use std::path::PathBuf;

    const SECRET: &str = "tasks-secret-value-p1b";

    /// `ids` = done, failed, leased, queued, other-cwd; `token` is the leased row's.
    struct Seeded(PathBuf, PathBuf, [i64; 5], String);

    thread_local! {
        // One dir per test thread (chela#279: no fixed name shared across processes), removed
        // when the test thread ends; stable for the whole test, so `a()` repeats its answer.
        static CWD_ROOT: tempfile::TempDir = tempfile::tempdir().unwrap();
    }

    fn cwd_root() -> PathBuf {
        CWD_ROOT.with(|d| d.path().to_path_buf())
    }

    /// A real, canonical directory: the ledger resolves every cwd (chela#112).
    fn cdir(name: &str) -> String {
        let dir = cwd_root().join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::canonicalize(dir).unwrap().to_str().unwrap().to_string()
    }

    fn a() -> String {
        cdir("cwd-a")
    }

    fn temp_home(name: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let home =
            std::env::temp_dir().join(format!("chela-p1b-{name}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        home
    }

    fn ghp() -> String {
        format!("ghp_{}", "K".repeat(36))
    }

    fn sub(l: &mut Ledger, cwd: &str, key: &str, spec: &str) -> i64 {
        let (batch_id, dedupe_key) = (Some("batch-a".into()), Some(key.into()));
        let (cwd, queue, spec_json) = (cwd.into(), "q".into(), spec.into());
        let t = NewTask {
            cwd,
            queue,
            dedupe_key,
            batch_id,
            spec_json,
            max_attempts: 3,
        };
        l.submit(&t, "cli").unwrap().id
    }

    fn take(l: &mut Ledger, owner: &str, start: bool) -> Lease {
        let lease = l
            .lease_next(&a(), "q", owner, 600_000)
            .unwrap()
            .unwrap()
            .lease;
        if start {
            l.start(&lease).unwrap();
        }
        lease
    }

    /// A store built through the real ledger API, every connection closed (no sidecars).
    fn seed(name: &str) -> Seeded {
        let home = temp_home(name);
        let db = home.join("sessions.db");
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        chela_context::store::ensure_schema(&conn).unwrap();
        let mut l = Ledger::new(&mut conn, &SystemClock);
        let done = sub(&mut l, &a(), "key-done", r#"{"s":1}"#);
        let lease = take(&mut l, "worker:a", true);
        let result_json = r#"{"ok":true}"#.to_string();
        l.complete(&lease, Outcome::Done { result_json }).unwrap();
        let failed = sub(&mut l, &a(), "key-fail", r#"{"s":2}"#);
        let (lease, reason) = (take(&mut l, "worker:a", true), format!("boom {SECRET}"));
        l.complete(
            &lease,
            Outcome::Failed {
                reason,
                result_json: None,
            },
        )
        .unwrap();
        let leased = sub(&mut l, &a(), "key-lease", r#"{"s":3}"#);
        let token = take(&mut l, "worker:b", false).token;
        let spec = format!(r#"{{"t":"{}","pw":"{SECRET}"}}"#, ghp());
        let queued = sub(&mut l, &a(), "key-q", &spec);
        let other = sub(&mut l, &cdir("cwd-b"), "key-other", "{}");
        let payload = r#"{"p":"payload-marker"}"#;
        let kind = EventKind::GateDecision;
        l.append_event(leased, kind, payload, Some("d-1"), "idem-1", "orchestrator")
            .unwrap();
        drop(conn);
        Seeded(home, db, [done, failed, leased, queued, other], token)
    }

    fn parse(line: &str) -> Result<TasksOptions, String> {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        TasksOptions::parse(&args)
    }

    fn run_args(db: &Path, cwd: &str, line: &str) -> (ExitCode, String, String) {
        let mut known = std::collections::HashMap::new();
        known.insert("TASKS_SECRET".to_string(), SECRET.to_string());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let o = parse(line).unwrap();
        let r = SecretRedactor::new(&known);
        let code = run_with(&o, db, cwd, &r, &mut out, &mut err);
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (code, text(out), text(err))
    }

    /// stdout of a run that must exit clean in cwd `A`.
    fn ok(db: &Path, line: &str) -> String {
        let (code, out, err) = run_args(db, &a(), line);
        assert_eq!(code, ExitCode::Clean, "{line}: {err}");
        out
    }

    fn json_of(db: &Path, line: &str) -> Value {
        serde_json::from_str(&ok(db, line)).unwrap()
    }

    fn files_of(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn parse_happy_paths() {
        let list = |status, batch_id, queue, limit| Command::List {
            status,
            batch_id,
            queue,
            limit,
        };
        let o = parse("list").unwrap();
        assert!(!o.all_cwd && !o.json && o.command == list(None, None, None, 50));
        let o = parse("list --status done --batch b --queue q --limit 1000 --all-cwd --json");
        let o = o.unwrap();
        let (b, q) = (Some("b".to_string()), Some("q".to_string()));
        assert!(o.all_cwd && o.json && o.command == list(Some(TaskStatus::Done), b, q, 1000));
        let o = parse("show --json 12 --all-cwd").unwrap();
        assert!(o.all_cwd && o.json && o.command == Command::Show(12));
    }

    #[test]
    fn parse_errors() {
        let cases = [
            ("", "tasks requires"),
            ("add", "unknown tasks command"),
            ("show", "show requires a task id"),
            ("show abc", "task id must be an integer"),
            ("show 1.5", "task id must be an integer"),
            ("show 1 2", "unexpected argument"),
            ("show 1 --status done", "unknown tasks flag"),
            ("list stray", "unexpected argument"),
            ("list --status nope", "unknown status"),
            ("list --limit 0", "limit must be"),
            ("list --limit 1001", "limit must be"),
            ("list --limit x", "limit must be"),
            ("list --bogus", "unknown tasks flag"),
            ("list --json --json", "duplicate flag --json"),
            (
                "list --status done --status failed",
                "duplicate flag --status",
            ),
            ("list --batch", "--batch requires a value"),
            ("list --batch --json", "--batch requires a value"),
        ];
        for (line, want) in cases {
            let e = parse(line)
                .err()
                .unwrap_or_else(|| panic!("{line:?} parsed"));
            assert!(e.contains(want), "{line:?}: {e}");
        }
        let empty = TasksOptions::parse(&["list".into(), "--queue".into(), String::new()]);
        assert_eq!(empty.unwrap_err(), "--queue requires a value");
    }

    #[test]
    fn list_missing_store_exit() {
        let home = temp_home("missing");
        let db = home.join("sessions.db");
        let want = format!("chela tasks: no session store at {}\n", db.display());
        let failed = (ExitCode::TaskFailed, String::new(), want);
        assert_eq!(run_args(&db, &a(), "list"), failed);
        assert!(!db.exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn list_no_ledger_tables_exit0() {
        let (home, name) = (temp_home("noledger"), "sessions.db".to_string());
        let db = home.join(&name);
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE s (id TEXT)").unwrap();
        drop(conn);
        let before = fs::read(&db).unwrap();
        let want = format!("chela tasks: no task ledger in {}\n", db.display());
        let (ok, failed) = (ExitCode::Clean, ExitCode::TaskFailed);
        assert_eq!(
            run_args(&db, &a(), "list"),
            (ok, "no task ledger\n".to_string(), want.clone())
        );
        let empty = (ok, "[]\n".to_string(), want.clone());
        assert_eq!(run_args(&db, &a(), "list --json"), empty);
        assert_eq!(run_args(&db, &a(), "show 1"), (failed, String::new(), want));
        assert_eq!(
            (fs::read(&db).unwrap(), files_of(&home)),
            (before, vec![name])
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn list_scoped_to_cwd() {
        let s = seed("scope");
        let [done, failed, leased, queued, _] = s.2;
        let out = ok(&s.1, "list");
        let ids: Vec<i64> = out
            .lines()
            .filter_map(|l| l.split_once("  ")?.0.parse().ok())
            .collect();
        assert_eq!(ids, vec![queued, leased, failed, done]);
        let first = format!("{queued}  queued    0/3  batch-a  key-q  ");
        let last = format!("\n{done}  done      1/3  batch-a  key-done  ");
        assert!(out.starts_with(&first) && out.contains(&last), "{out}");
        assert!(
            out.ends_with("4 tasks\n") && !out.contains("key-other"),
            "{out}"
        );
        let v = json_of(&s.1, "list --json --status failed");
        assert_eq!(
            (v.as_array().unwrap().len(), &v[0]["id"]),
            (1, &json!(failed))
        );
        assert_eq!(run_args(&s.1, &cdir("cwd-c"), "list").1, "0 tasks\n");
        let _ = fs::remove_dir_all(&s.0);
    }

    #[test]
    fn list_all_cwd_shows_other_cwd() {
        let s = seed("allcwd");
        let out = ok(&s.1, "list --all-cwd --limit 2");
        let first = format!("{}  queued    0/3  batch-a  key-other  ", s.2[4]);
        assert!(
            out.starts_with(&first) && out.ends_with("2 tasks\n"),
            "{out}"
        );
        assert!(
            out.lines()
                .next()
                .unwrap()
                .ends_with(&format!("  {}", cdir("cwd-b"))),
            "{out}"
        );
        let v = json_of(&s.1, "list --all-cwd --json");
        assert_eq!(
            (v.as_array().unwrap().len(), &v[0]["cwd"]),
            (5, &json!(cdir("cwd-b")))
        );
        let _ = fs::remove_dir_all(&s.0);
    }

    #[test]
    fn show_other_cwd_is_not_found_without_all_cwd() {
        let s = seed("showcwd");
        let other = s.2[4];
        let msg = "chela tasks: no such task in this cwd (use --all-cwd)\n".to_string();
        let none = (ExitCode::TaskFailed, String::new(), msg);
        assert_eq!(run_args(&s.1, &a(), &format!("show {other}")), none);
        assert_eq!(run_args(&s.1, &a(), "show 999999"), none);
        let out = ok(&s.1, &format!("show {other} --all-cwd"));
        let head = format!(
            "task {other}  queued  attempt 0/3\ncwd: {}\n",
            cdir("cwd-b")
        );
        assert!(out.starts_with(&head), "{out}");
        let _ = fs::remove_dir_all(&s.0);
    }

    /// chela#158 87.L3: another cwd's row is never decoded; a corrupt column in it reads as
    /// "no such task" without --all-cwd, and only --all-cwd reaches the decode error.
    #[test]
    fn show_checks_scope_before_decoding_the_row() {
        let s = seed("showdecode");
        let other = s.2[4];
        let conn = rusqlite::Connection::open(&s.1).unwrap();
        conn.execute_batch("PRAGMA ignore_check_constraints=ON")
            .unwrap();
        conn.execute(
            "UPDATE ledger_tasks SET status='bogus' WHERE id=?1",
            [other],
        )
        .unwrap();
        drop(conn);
        let msg = "chela tasks: no such task in this cwd (use --all-cwd)\n".to_string();
        let none = (ExitCode::TaskFailed, String::new(), msg);
        assert_eq!(run_args(&s.1, &a(), &format!("show {other}")), none);
        let (code, out, err) = run_args(&s.1, &a(), &format!("show {other} --all-cwd"));
        assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""));
        assert!(!err.contains("no such task"), "{err}");
        let _ = fs::remove_dir_all(&s.0);
    }

    /// chela#158 (#489 review): approve, deny and cancel check the scope in the read too, so a
    /// corrupt column in another cwd's row reads as "no such task" (exit 1, nothing written),
    /// never as a decode error; only --all-cwd reaches the decode error.
    #[test]
    fn decisions_check_scope_before_decoding_the_row() {
        let s = seed("decidedecode");
        let other = s.2[4];
        let conn = rusqlite::Connection::open(&s.1).unwrap();
        conn.execute_batch("PRAGMA ignore_check_constraints=ON")
            .unwrap();
        conn.execute(
            "UPDATE ledger_tasks SET status='bogus' WHERE id=?1",
            [other],
        )
        .unwrap();
        drop(conn);
        let before = fs::read(&s.1).unwrap();
        let none = (
            ExitCode::TaskFailed,
            String::new(),
            format!("{NO_SUCH_TASK}\n"),
        );
        for verb in ["approve", "deny", "cancel"] {
            let line = format!("{verb} {other} --reason r");
            let line = if verb == "approve" {
                format!("approve {other}")
            } else {
                line
            };
            assert_eq!(run_args(&s.1, &a(), &line), none, "{line}");
            let (code, out, err) = run_args(&s.1, &a(), &format!("{line} --all-cwd"));
            assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""), "{line}");
            assert!(!err.contains("no such task"), "{line}: {err}");
        }
        assert_eq!(fs::read(&s.1).unwrap(), before, "nothing written");
        let _ = fs::remove_dir_all(&s.0);
    }

    /// chela#158 87.1: a store path that cannot be stat'ed (not merely absent) names the cause.
    #[test]
    fn unstatable_store_path_reports_the_cause() {
        let home = temp_home("statcause");
        let parent = home.join("not-a-dir");
        fs::write(&parent, b"x").unwrap();
        let db = parent.join("sessions.db");
        let (code, out, err) = run_args(&db, &a(), "list");
        assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""));
        assert!(err.contains("cannot stat the session store"), "{err}");
        let missing = home.join("absent.db");
        let (_, _, err) = run_args(&missing, &a(), "list");
        assert!(err.contains("no session store at"), "{err}");
        let _ = fs::remove_dir_all(&home);
    }

    /// chela#158 87.2: a clock before 1970 is an error, never a silent `now = 0`.
    #[test]
    fn pre_1970_clock_is_an_error() {
        use std::time::{Duration, SystemTime, UNIX_EPOCH};
        let before = UNIX_EPOCH - Duration::from_secs(1);
        assert!(now_ms(before).unwrap_err().contains("before 1970"));
        assert_eq!(now_ms(UNIX_EPOCH + Duration::from_millis(5)), Ok(5));
        assert!(now_ms(SystemTime::now()).unwrap() > 0);
    }

    /// chela#158: `run_with` reads the real clock for its ages. A `now` of 0 (or any fixed past
    /// time) would print every age as `0s`. Two and a half hours leaves 30 minutes of slack each
    /// way inside the `2h` bucket.
    #[test]
    fn list_and_show_ages_come_from_the_system_clock() {
        struct Earlier;
        impl ledger::LedgerClock for Earlier {
            fn now_ms(&self) -> Result<i64, ledger::LedgerError> {
                Ok(SystemClock.now_ms()? - 150 * 60 * 1000)
            }
        }
        let home = temp_home("clock");
        let db = home.join("sessions.db");
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        chela_context::store::ensure_schema(&conn).unwrap();
        let id = sub(&mut Ledger::new(&mut conn, &Earlier), &a(), "key-old", "{}");
        drop(conn);
        let out = ok(&db, "list");
        assert!(out.lines().next().unwrap().ends_with("  2h"), "{out}");
        let out = ok(&db, &format!("show {id}"));
        assert!(out.contains("created: 2h ago  updated: 2h ago"), "{out}");
        assert!(out.contains("  2h ago"), "event age: {out}");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn show_fields_and_events() {
        let s = seed("fields");
        let [done, _, leased, _, _] = s.2;
        let out = ok(&s.1, &format!("show {done}"));
        let wants = [
            "spec: {\"s\":1}",
            "result: {\"ok\":true}",
            "events: 4",
            "  -  -->queued  attempt 0  cli  -  ",
        ];
        for want in wants {
            assert!(out.contains(want), "{want}: {out}");
        }
        let v = json_of(&s.1, &format!("show {leased} --json"));
        let t = &v["task"];
        assert!(
            t["status"] == "leased" && t["lease_owner"] == "worker:b",
            "{t}"
        );
        assert!(t["spec_json"] == "{\"s\":3}" && t.get("lease_token").is_none());
        let typed = &v["events"][2];
        assert!(typed["kind"] == "gate_decision" && typed["dispatch_id"] == "d-1");
        assert!(typed.get("payload_json").is_none());
        let v = json_of(&s.1, "list --json");
        assert!(v[0].get("spec_json").is_none() && v[0].get("result_json").is_none());
        let _ = fs::remove_dir_all(&s.0);
    }

    #[test]
    fn show_never_prints_token() {
        let s = seed("token");
        assert_eq!(s.3.len(), 32);
        let id = s.2[2];
        for line in [
            format!("show {id}"),
            format!("show {id} --json"),
            "list".into(),
            "list --json --all-cwd".into(),
        ] {
            let (code, out, err) = run_args(&s.1, &a(), &line);
            assert_eq!(code, ExitCode::Clean, "{err}");
            assert!(!out.contains(&s.3) && !err.contains(&s.3), "{line}");
            assert!(!out.contains("payload-marker"), "{line}: {out}");
        }
        let _ = fs::remove_dir_all(&s.0);
    }

    #[test]
    fn output_is_redacted() {
        let s = seed("redact");
        let [_, failed, _, queued, _] = s.2;
        let mut all = ok(&s.1, "list --json");
        for line in [
            format!("show {failed}"),
            format!("show {queued}"),
            format!("show {failed} --json"),
            format!("show {queued} --json"),
        ] {
            all.push_str(&ok(&s.1, &line));
        }
        assert!(!all.contains(SECRET) && !all.contains(&ghp()), "{all}");
        let masked = "boom [REDACTED:TASKS_SECRET]";
        assert!(all.contains(&format!("reason: {masked}")), "{all}");
        assert!(all.contains(&format!("\"reason\":\"{masked}\"")), "{all}");
        assert!(all.contains("[REDACTED:github-token]"), "{all}");
        let _ = fs::remove_dir_all(&s.0);
    }

    /// Store and its directory write-protected: a write-capable open needs `-wal`/`-shm` there.
    #[cfg(unix)]
    #[test]
    fn store_bytes_unchanged_after_list_and_show() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        let s = seed("ro");
        let before = (fs::read(&s.1).unwrap(), files_of(&s.0));
        assert_eq!(before.1, ["sessions.db"], "seed left sidecars");
        mode(&s.1, 0o444);
        mode(&s.0, 0o555);
        let id = s.2[0];
        for line in [
            "list".into(),
            "list --json --all-cwd".into(),
            format!("show {id}"),
            format!("show {id} --json"),
        ] {
            ok(&s.1, &line);
        }
        let after = (fs::read(&s.1).unwrap(), files_of(&s.0));
        mode(&s.0, 0o755);
        assert!(after == before, "store changed");
        let _ = fs::remove_dir_all(&s.0);
    }

    fn scope(dir: std::io::Result<PathBuf>, all_cwd: bool) -> (Option<String>, String) {
        let mut err = Vec::new();
        let scope = scope_cwd(
            dir,
            all_cwd,
            &SecretRedactor::new(&Default::default()),
            &mut err,
        );
        (scope, String::from_utf8(err).unwrap())
    }

    #[cfg(unix)]
    #[test]
    fn canonical_cwd_resolves_a_symlink() {
        let home = temp_home("canon");
        let (real, link) = (home.join("real"), home.join("link"));
        fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let want = fs::canonicalize(&real)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(scope(Ok(link), false), (Some(want), String::new()));
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn cwd_error_is_reported() {
        let gone = || Err(std::io::Error::other("cwd-gone"));
        let want = "chela tasks: cannot read the current directory: cwd-gone\n".to_string();
        assert_eq!(scope(gone(), false), (None, want));
        assert_eq!(scope(gone(), true), (Some(String::new()), String::new()));
    }

    #[test]
    fn unresolvable_cwd_is_refused_not_scoped_raw() {
        let gone = cwd_root().join("never-created-112");
        let want = "chela tasks: cannot resolve the current directory: does not exist\n";
        assert_eq!(scope(Ok(gone.clone()), false), (None, want.to_string()));
        assert_eq!(scope(Ok(gone), true), (Some(String::new()), String::new()));
    }

    #[test]
    fn secrets_warning_prefix() {
        // chela#541 (c): a failed load registers the environment keys; none here.
        let _lock = crate::tests::test_env_lock();
        let _env = crate::tests::unset_env_secrets();
        let mut err = Vec::new();
        let tasks = crate::sessions::SecretsUser::Tasks;
        let r = crate::sessions::secrets_or_pattern(
            Err("line 3: KEY=raw-config-text".into()),
            tasks,
            &mut err,
        );
        let err = String::from_utf8(err).unwrap();
        assert!(
            r.is_empty() && err.starts_with("chela tasks: ") && !err.contains("raw-config-text"),
            "{err}"
        );
        assert!(
            err.contains("could not load registered secrets; continuing with pattern scrub"),
            "{err}"
        );
    }

    /// A store holding only the given DDL (no ledger API, no triggers).
    fn raw_store(name: &str, ddl: &str) -> (PathBuf, PathBuf) {
        let home = temp_home(name);
        let db = home.join("sessions.db");
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute_batch(ddl)
            .unwrap();
        (home, db)
    }

    #[test]
    fn partial_ledger_is_error() {
        let (home, db) = raw_store("partial", "CREATE TABLE ledger_tasks (x)");
        let want = format!(
            "chela tasks: incomplete task ledger in {}: no ledger_events table\n",
            db.display()
        );
        for line in ["list", "list --json", "show 1"] {
            assert_eq!(
                run_args(&db, &a(), line),
                (ExitCode::TaskFailed, String::new(), want.clone()),
                "{line}"
            );
        }
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn ledger_error_cause_is_printed() {
        let (home, db) = raw_store(
            "badschema",
            "CREATE TABLE ledger_tasks (x); CREATE TABLE ledger_events (y)",
        );
        for line in ["list", "show 1"] {
            let (code, out, err) = run_args(&db, &a(), line);
            assert!(
                code == ExitCode::TaskFailed && out.is_empty(),
                "{line}: {err}"
            );
            let cause = err
                .strip_prefix("chela tasks: could not read the task ledger: ")
                .unwrap_or_else(|| panic!("{err}"));
            assert!(cause.contains("no such column"), "{line}: {err}");
        }
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn stdout_write_failure_reported() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("stdout-closed"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let s = seed("closed");
        let mut err = Vec::new();
        let r = SecretRedactor::new(&Default::default());
        let code = run_with(
            &parse("list").unwrap(),
            &s.1,
            &a(),
            &r,
            &mut Closed,
            &mut err,
        );
        let err = String::from_utf8(err).unwrap();
        assert_eq!(
            (code, err.as_str()),
            (
                ExitCode::Internal,
                "chela tasks: could not write the output: stdout-closed\n"
            )
        );
        let _ = fs::remove_dir_all(&s.0);
    }

    /// Every free-text field holds a distinct registered value, so each printed field must show
    /// its own marker and no raw value (`gate_decision` is registered to cover the event kind).
    #[test]
    fn every_printed_field_is_redacted() {
        let home = temp_home("allfields");
        let db = home.join("sessions.db");
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        chela_context::store::ensure_schema(&conn).unwrap();
        let mut l = Ledger::new(&mut conn, &SystemClock);
        let task = |key: &str| NewTask {
            cwd: cdir("v-cwd"),
            queue: "v-queue".into(),
            dedupe_key: Some(format!("v-key{key}")),
            batch_id: Some("v-batch".into()),
            spec_json: r#"{"s":"v-spec"}"#.into(),
            max_attempts: 3,
        };
        let failed = l.submit(&task("1"), "v-actor").unwrap().id;
        let lease = l
            .lease_next(&cdir("v-cwd"), "v-queue", "v-owner", 600_000)
            .unwrap()
            .unwrap()
            .lease;
        let (reason, result_json) = ("v-reason".into(), Some(r#"{"r":"v-result"}"#.into()));
        l.complete(
            &lease,
            Outcome::Failed {
                reason,
                result_json,
            },
        )
        .unwrap();
        let leased = l.submit(&task("2"), "v-actor").unwrap().id;
        l.lease_next(&cdir("v-cwd"), "v-queue", "v-owner", 600_000)
            .unwrap()
            .unwrap();
        l.append_event(
            leased,
            EventKind::GateDecision,
            "{}",
            Some("v-disp"),
            "k",
            "v-actor",
        )
        .unwrap();
        drop(conn);
        let names = [
            "cwd", "queue", "key", "batch", "spec", "actor", "owner", "reason", "result", "disp",
        ];
        let mut known: std::collections::HashMap<String, String> = names
            .iter()
            .map(|n| (n.to_uppercase(), format!("v-{n}")))
            .collect();
        known.insert("KIND".into(), "gate_decision".into());
        let r = SecretRedactor::new(&known);
        let mut all = [String::new(), String::new()];
        for (i, json) in [(0, ""), (1, " --json")] {
            for cmd in [
                "list".to_string(),
                format!("show {failed}"),
                format!("show {leased}"),
            ] {
                let o = parse(&format!("{cmd} --all-cwd{json}")).unwrap();
                let mut out = Vec::new();
                assert_eq!(
                    run_with(&o, &db, &a(), &r, &mut out, &mut Vec::new()),
                    ExitCode::Clean
                );
                all[i].push_str(&String::from_utf8(out).unwrap());
            }
        }
        for (text, human) in all.iter().zip([true, false]) {
            assert!(
                !text.contains("v-") && !text.contains("gate_decision"),
                "{text}"
            );
            for key in known.keys().filter(|k| !(human && *k == "DISP")) {
                assert!(text.contains(&format!("[REDACTED:{key}]")), "{key}: {text}");
            }
        }
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn age_units() {
        let got = [0, 59_999, 60_000, 3_600_000, 86_400_000, -5].map(|ms| age(ms, 0));
        assert_eq!(got, ["0s", "59s", "1m", "1h", "1d", "0s"]);
    }

    // ---- P5-c1: `chela tasks approve|deny` ----

    /// A store with one task blocked under `reason` in `cwd`; when `reason` is a dispatch or
    /// accept gate block, also the supervisor `need_human` row that asked for it.
    fn blocked_with(name: &str, cwd: &str, reason: &str, seed: bool) -> (PathBuf, PathBuf, i64) {
        let home = temp_home(name);
        let db = home.join("sessions.db");
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        chela_context::store::ensure_schema(&conn).unwrap();
        let mut l = Ledger::new(&mut conn, &SystemClock);
        let id = sub(&mut l, cwd, "key-blocked", "{}");
        let lease = l
            .lease_next(cwd, "q", "worker:b", 600_000)
            .unwrap()
            .unwrap()
            .lease;
        l.start(&lease).unwrap();
        if let (true, GateBlock::Point { point, dispatch_id }) = (seed, parse_gate_block(reason)) {
            let payload = json!({
                "point": point,
                "decision": "need_human",
                "reason": "ask",
                "by": "gate",
                "dispatch_id": dispatch_id,
                "task_id": id,
            })
            .to_string();
            let key = format!("gate:{point}:{dispatch_id}");
            l.append_event(
                id,
                EventKind::GateDecision,
                &payload,
                Some(dispatch_id),
                &key,
                "supervisor",
            )
            .unwrap();
        }
        l.block(&lease, reason).unwrap();
        drop(conn);
        (home, db, id)
    }

    /// A store with one task blocked under `reason` in `cwd`.
    fn blocked_task_at(name: &str, cwd: &str, reason: &str) -> (PathBuf, PathBuf, i64) {
        blocked_with(name, cwd, reason, true)
    }

    /// A store with one task blocked under `reason`.
    fn blocked_task(name: &str, reason: &str) -> (PathBuf, PathBuf, i64) {
        blocked_with(name, &a(), reason, true)
    }

    /// `(idempotency_key, actor, payload_json, dispatch_id)` of the human `gate_decision` rows.
    fn gate_events(db: &Path, id: i64) -> Vec<(String, String, String, Option<String>)> {
        let conn = rusqlite::Connection::open(db).unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT idempotency_key, actor, payload_json, dispatch_id FROM ledger_events \
                 WHERE task_id=?1 AND kind='gate_decision' \
                 AND payload_json LIKE '%\"human\":true%' ORDER BY id",
            )
            .unwrap();
        let rows = stmt
            .query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap();
        rows.map(|r| r.unwrap()).collect()
    }

    fn transition_names(db: &Path, id: i64) -> Vec<String> {
        let conn = rusqlite::Connection::open(db).unwrap();
        ledger::events(&conn, id)
            .unwrap()
            .into_iter()
            .filter(|e| e.kind.is_none())
            .map(|e| e.to_status.as_str().to_owned())
            .collect()
    }

    /// T7 / b1: approve appends the human event, unblocks the task, and prints the line.
    #[test]
    fn p5c1_t7_cli_approve_happy() {
        let (home, db, id) = blocked_task("p5c1-t7", "awaiting_approval:gate:dispatch:d-1");
        let (code, out, err) = run_args(&db, &a(), &format!("approve {id} --actor alice"));
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert!(err.is_empty(), "{err}");
        assert_eq!(out, format!("approved task {id} (dispatch) — re-queued\n"));
        let conn = rusqlite::Connection::open(&db).unwrap();
        let row = ledger::get(&conn, id).unwrap().unwrap();
        assert_eq!((row.status, row.attempt), (TaskStatus::Queued, 0));
        drop(conn);
        let events = gate_events(&db, id);
        assert_eq!(events.len(), 1);
        let (key, actor, payload, dispatch_id) = &events[0];
        assert_eq!(key, "gate:human:dispatch:d-1");
        assert_eq!(actor, "human:alice");
        assert_eq!(dispatch_id.as_deref(), Some("d-1"));
        let p: Value = serde_json::from_str(payload).unwrap();
        assert_eq!(
            p,
            json!({
                "point": "dispatch",
                "decision": "allow",
                "reason": "",
                "by": "human:alice",
                "human": true,
                "approves_dispatch_id": "d-1",
                "task_id": id,
            })
        );
        assert_eq!(
            transition_names(&db, id),
            ["queued", "leased", "running", "blocked", "queued"]
        );
        let _ = fs::remove_dir_all(&home);
    }

    /// T8 / b4: approve/deny writes nothing unless the task is blocked with a gate-point
    /// reason.
    #[test]
    fn p5c1_t8_cli_rejects_non_gate_block() {
        let (home, db, id) = blocked_task("p5c1-t8a", "awaiting_approval:42");
        let before = ledger::get(&rusqlite::Connection::open(&db).unwrap(), id)
            .unwrap()
            .unwrap();
        for line in [format!("approve {id}"), format!("deny {id} --reason no")] {
            let (code, out, err) = run_args(&db, &a(), &line);
            assert_eq!(code, ExitCode::TaskFailed, "{line}: {out}");
            assert!(out.is_empty(), "{line}: {out}");
            assert!(
                err.contains("not blocked on a gate approval"),
                "{line}: {err}"
            );
        }
        assert!(gate_events(&db, id).is_empty());
        let after = ledger::get(&rusqlite::Connection::open(&db).unwrap(), id)
            .unwrap()
            .unwrap();
        assert_eq!(after, before, "no write");
        let _ = fs::remove_dir_all(&home);

        // A task that is not blocked at all (queued or done) is refused too.
        let s = seed("p5c1-t8b");
        for (id, status) in [(s.2[3], TaskStatus::Queued), (s.2[0], TaskStatus::Done)] {
            let (code, out, err) = run_args(&s.1, &a(), &format!("approve {id}"));
            assert_eq!(code, ExitCode::TaskFailed, "{id}");
            assert!(out.is_empty());
            assert!(err.contains("not blocked on a gate approval"), "{err}");
            assert!(gate_events(&s.1, id)
                .iter()
                .all(|e| !e.0.starts_with("gate:human:")));
            assert_eq!(
                ledger::get(&rusqlite::Connection::open(&s.1).unwrap(), id)
                    .unwrap()
                    .unwrap()
                    .status,
                status
            );
        }
        let _ = fs::remove_dir_all(&s.0);

        // A queued task whose gate reason is stale (operator-unblocked without a verdict)
        // is not blocked: approve writes nothing.
        let (home, db, id) = blocked_task("p5c1-t8c", "awaiting_approval:gate:dispatch:d-3");
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        Ledger::new(&mut conn, &SystemClock)
            .unblock(id, "operator")
            .unwrap();
        drop(conn);
        let before = ledger::get(&rusqlite::Connection::open(&db).unwrap(), id)
            .unwrap()
            .unwrap();
        assert_eq!(before.status, TaskStatus::Queued);
        let (code, out, err) = run_args(&db, &a(), &format!("approve {id}"));
        assert_eq!(code, ExitCode::TaskFailed);
        assert!(out.is_empty());
        assert!(err.contains("not blocked on a gate approval"), "{err}");
        assert!(gate_events(&db, id).is_empty());
        let after = ledger::get(&rusqlite::Connection::open(&db).unwrap(), id)
            .unwrap()
            .unwrap();
        assert_eq!(after, before, "no write");
        let _ = fs::remove_dir_all(&home);
    }

    /// Both verdicts need an authentic report-time gate row.
    #[test]
    fn p5c2b2a_cli_rejects_approve_and_unauthenticated_deny() {
        let (home, db, id) = blocked_with(
            "p5c1-t9",
            &a(),
            "awaiting_approval:gate:irreversible:d-9",
            false,
        );
        for line in [format!("approve {id}"), format!("deny {id} --reason no")] {
            let (code, out, err) = run_args(&db, &a(), &line);
            assert_eq!(code, ExitCode::TaskFailed, "{line}");
            assert!(out.is_empty());
            assert!(
                err.contains(
                    "no supervisor gate decision asking a human for irreversible dispatch d-9"
                ),
                "{err}"
            );
        }
        assert!(gate_events(&db, id).is_empty());
        let row = ledger::get(&rusqlite::Connection::open(&db).unwrap(), id)
            .unwrap()
            .unwrap();
        assert_eq!((row.status, row.attempt), (TaskStatus::Blocked, 1));
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn p5c2b2b_cli_show_and_approve_exact_request() {
        let (home, db, id) = blocked_with(
            "p5c2b2a-show",
            &a(),
            "awaiting_approval:gate:irreversible:d-9",
            false,
        );
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        let mut ledger = Ledger::new(&mut conn, &SystemClock);
        for (dispatch, command, approvable) in [
            ("d-9", "git push origin topic", true),
            ("stale", "git push origin stale", false),
        ] {
            let payload = json!({"point":"irreversible", "decision":"need_human", "dispatch_id":dispatch,
                "tool":"bash", "action":"git_push", "command":command, "approvable":approvable,
                "command_sha256":"0123456789ab0000000000000000000000000000000000000000000000000000"});
            ledger
                .append_event(
                    id,
                    EventKind::GateDecision,
                    &payload.to_string(),
                    Some(dispatch),
                    &format!("gate:irreversible:{dispatch}"),
                    "supervisor",
                )
                .unwrap();
        }
        let (code, out, err) = run_args(&db, &a(), &format!("show {id}"));
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert!(
            out.contains(
                "irreversible request: git_push git push origin topic (sha256 0123456789ab)"
            ),
            "{out}"
        );
        assert!(!out.contains("git push origin stale"));
        for _ in 0..2 {
            let (code, out, err) = run_args(&db, &a(), &format!("approve {id}"));
            assert_eq!(code, ExitCode::Clean, "{err}");
            assert!(out.contains("(irreversible) "), "{out}");
        }
        let (code, _, err) = run_args(&db, &a(), &format!("deny {id} --reason no"));
        assert_eq!(code, ExitCode::TaskFailed);
        assert!(err.contains("a human allow verdict"), "{err}");
        let human = gate_events(&db, id)
            .into_iter()
            .find(|(key, ..)| key == "gate:human:irreversible:d-9")
            .unwrap();
        let payload: Value = serde_json::from_str(&human.2).unwrap();
        assert_eq!(payload["decision"], "allow");
        assert_eq!(payload["action"], "git_push");
        assert_eq!(
            payload["command_sha256"],
            "0123456789ab0000000000000000000000000000000000000000000000000000"
        );
        assert_eq!(gate_events(&db, id).len(), 1);
        assert_eq!(
            ledger::get(&conn, id).unwrap().unwrap().status,
            TaskStatus::Queued
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn p5c2b2b_cli_repeat_requires_explicit_flag() {
        let (home, db, id) = blocked_with(
            "p5c2b2b-repeat",
            &a(),
            "awaiting_approval:gate:irreversible:d-9",
            false,
        );
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        let mut ledger = Ledger::new(&mut conn, &SystemClock);
        let digest = "a".repeat(64);
        let mut append = |kind, dispatch: &str, key: &str, payload: Value| {
            ledger
                .append_event(
                    id,
                    kind,
                    &payload.to_string(),
                    Some(dispatch),
                    key,
                    "supervisor",
                )
                .unwrap()
        };
        append(
            EventKind::GateDecision,
            "d-9",
            "gate:irreversible:d-9",
            json!({
                "point":"irreversible", "decision":"need_human", "dispatch_id":"d-9", "approvable":true,
                "tool":"bash", "action":"git_push", "command":"git push origin topic", "command_sha256":digest,
            }),
        );
        // A, then B, then the current request for A again (review probe P2b).
        for (ask, used, sha) in [
            ("d-1", "d-2", digest.clone()),
            ("d-2", "d-3", "b".repeat(64)),
        ] {
            let ledger::Appended::Appended { id: event_id } = append(
                EventKind::GateDecision,
                ask,
                &format!("gate:human:irreversible:{ask}"),
                json!({
                    "human":true, "point":"irreversible", "decision":"allow", "approves_dispatch_id":ask,
                    "tool":"bash", "action":"git_push", "command_sha256":sha,
                }),
            ) else {
                panic!("new approval")
            };
            append(
                EventKind::GateDecision,
                used,
                &format!("gate:irreversible_grant:{used}"),
                json!({
                    "point":"irreversible_grant", "decision":"allow", "consumed_human_event":event_id, "approves_dispatch_id":ask,
                }),
            );
            append(
                EventKind::DispatchStarted,
                used,
                &format!("dispatch_started:{used}"),
                json!({"dispatch_id":used}),
            );
        }
        let (code, out, err) = run_args(&db, &a(), &format!("show {id}"));
        assert_eq!(code, ExitCode::Clean, "{err}");
        let (code, _, err) = run_args(&db, &a(), &format!("approve {id}"));
        assert_eq!(
            code,
            ExitCode::TaskFailed,
            "repeat approved without --repeat"
        );
        assert!(err.contains("--repeat"), "{err}");
        assert!(out.contains("repeat"), "{out}");
        assert_eq!(
            ledger::get(&conn, id).unwrap().unwrap().status,
            TaskStatus::Blocked
        );
        assert!(!gate_events(&db, id)
            .iter()
            .any(|(key, ..)| key == "gate:human:irreversible:d-9"));
        let (code, _, err) = run_args(&db, &a(), &format!("approve {id} --repeat"));
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(
            ledger::get(&conn, id).unwrap().unwrap().status,
            TaskStatus::Queued
        );
        let _ = fs::remove_dir_all(&home);
    }

    /// chela#240.2: `irreversible_repeat` needs all three of a matching human allow, a grant
    /// that consumed that exact approval, and a later `dispatch_started` for the grant's own
    /// dispatch. Each case defeats exactly one; only the full chain asks for `--repeat`.
    #[test]
    fn p240_repeat_guard_negative_controls() {
        enum Step {
            /// A human allow for (action, sha), asked at dispatch `.0`.
            Allow(&'static str, &'static str, String),
            /// A grant at dispatch `.0` consuming the `.1`-th human allow above.
            Grant(&'static str, usize),
            Start(&'static str),
            /// A later non-start event (a gate decision) on that dispatch.
            Later(&'static str),
        }
        let (a_sha, b_sha) = ("a".repeat(64), "b".repeat(64));
        let allow = |ask, action, sha: &str| Step::Allow(ask, action, sha.to_owned());
        let cases = [
            (
                "positive control: the full chain",
                true,
                vec![
                    allow("d-1", "git_push", &a_sha),
                    Step::Grant("d-2", 0),
                    Step::Start("d-2"),
                ],
            ),
            (
                "granted, never started",
                false,
                vec![allow("d-1", "git_push", &a_sha), Step::Grant("d-2", 0)],
            ),
            (
                "later event on the grant's dispatch is not a start",
                false,
                vec![
                    allow("d-1", "git_push", &a_sha),
                    Step::Grant("d-2", 0),
                    Step::Later("d-2"),
                ],
            ),
            (
                "started, but another dispatch",
                false,
                vec![
                    allow("d-1", "git_push", &a_sha),
                    Step::Grant("d-2", 0),
                    Step::Start("d-3"),
                ],
            ),
            (
                "grant consumed an unrelated approval",
                false,
                vec![
                    allow("d-1", "git_push", &a_sha),
                    allow("d-x", "gh_release", &a_sha),
                    Step::Grant("d-2", 1),
                    Step::Start("d-2"),
                ],
            ),
            (
                "same tool and action, other digest",
                false,
                vec![
                    allow("d-1", "git_push", &b_sha),
                    Step::Grant("d-2", 0),
                    Step::Start("d-2"),
                ],
            ),
        ];
        for (label, repeat, history) in cases {
            let (home, db, id) = blocked_with(
                "p240-repeat",
                &a(),
                "awaiting_approval:gate:irreversible:d-9",
                false,
            );
            let mut conn = rusqlite::Connection::open(&db).unwrap();
            let mut ledger = Ledger::new(&mut conn, &SystemClock);
            let mut append = |kind, dispatch: &str, key: &str, payload: Value| {
                ledger
                    .append_event(
                        id,
                        kind,
                        &payload.to_string(),
                        Some(dispatch),
                        key,
                        "supervisor",
                    )
                    .unwrap()
            };
            append(
                EventKind::GateDecision,
                "d-9",
                "gate:irreversible:d-9",
                json!({
                    "point":"irreversible", "decision":"need_human", "dispatch_id":"d-9", "approvable":true,
                    "tool":"bash", "action":"git_push", "command":"git push origin topic", "command_sha256":a_sha,
                }),
            );
            let mut allows = Vec::new();
            for step in history {
                match step {
                    Step::Allow(ask, action, sha) => {
                        let ledger::Appended::Appended { id: event_id } = append(
                            EventKind::GateDecision,
                            ask,
                            &format!("gate:human:irreversible:{ask}"),
                            json!({
                                "human":true, "point":"irreversible", "decision":"allow", "approves_dispatch_id":ask,
                                "tool":"bash", "action":action, "command_sha256":sha,
                            }),
                        ) else {
                            panic!("{label}: new approval")
                        };
                        allows.push(event_id);
                    }
                    Step::Grant(used, of) => {
                        append(
                            EventKind::GateDecision,
                            used,
                            &format!("gate:irreversible_grant:{used}"),
                            json!({
                                "point":"irreversible_grant", "decision":"allow", "consumed_human_event":allows[of],
                            }),
                        );
                    }
                    Step::Later(used) => {
                        append(
                            EventKind::GateDecision,
                            used,
                            &format!("gate:later:{used}"),
                            json!({"point":"other", "decision":"allow"}),
                        );
                    }
                    Step::Start(used) => {
                        append(
                            EventKind::DispatchStarted,
                            used,
                            &format!("dispatch_started:{used}"),
                            json!({"dispatch_id":used}),
                        );
                    }
                }
            }
            let (code, out, err) = run_args(&db, &a(), &format!("show {id} --json"));
            assert_eq!(code, ExitCode::Clean, "{label}: {err}");
            let shown: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(
                shown.get("irreversible_repeat").is_some(),
                repeat,
                "{label}: {out}"
            );
            let (code, _, err) = run_args(&db, &a(), &format!("approve {id}"));
            let human = gate_events(&db, id)
                .iter()
                .any(|(key, ..)| key == "gate:human:irreversible:d-9");
            let status = ledger::get(&conn, id).unwrap().unwrap().status;
            if repeat {
                assert_eq!(code, ExitCode::TaskFailed, "{label}: {err}");
                assert!(err.contains("--repeat"), "{label}: {err}");
                assert!(!human, "{label}");
                assert_eq!(status, TaskStatus::Blocked, "{label}");
            } else {
                assert_eq!(code, ExitCode::Clean, "{label}: {err}");
                assert!(human, "{label}");
                assert_eq!(status, TaskStatus::Queued, "{label}");
            }
            let _ = fs::remove_dir_all(&home);
        }
    }

    /// chela#240.3: the CLI refuses a stored request whose `tool`, `action` or digest was
    /// forged, one check at a time, even when it claims `approvable` with a visible command.
    #[test]
    fn p240_cli_approve_refuses_each_forged_field() {
        let valid = json!({
            "point":"irreversible", "decision":"need_human", "dispatch_id":"d-9", "approvable":true,
            "tool":"bash", "action":"git_push", "command":"git push origin topic",
            "command_sha256":"a".repeat(64),
        });
        type Forge = (&'static str, fn(&mut Value));
        let forge: [Forge; 3] = [
            ("tool", |p| p["tool"] = json!("monitor_start")),
            ("action", |p| {
                p.as_object_mut().unwrap().remove("action");
            }),
            ("digest", |p| p["command_sha256"] = json!("A".repeat(64))),
        ];
        for (label, forge) in forge {
            let (home, db, id) = blocked_with(
                "p240-forged",
                &a(),
                "awaiting_approval:gate:irreversible:d-9",
                false,
            );
            let mut conn = rusqlite::Connection::open(&db).unwrap();
            let mut payload = valid.clone();
            forge(&mut payload);
            Ledger::new(&mut conn, &SystemClock)
                .append_event(
                    id,
                    EventKind::GateDecision,
                    &payload.to_string(),
                    Some("d-9"),
                    "gate:irreversible:d-9",
                    "supervisor",
                )
                .unwrap();
            let (code, out, err) = run_args(&db, &a(), &format!("approve {id}"));
            assert_eq!(code, ExitCode::TaskFailed, "{label}: {out}");
            assert!(
                err.contains("not approvable: invalid_request"),
                "{label}: {err}"
            );
            assert!(
                gate_events(&db, id)
                    .iter()
                    .all(|(key, ..)| !key.starts_with("gate:human:")),
                "{label}"
            );
            assert_eq!(
                ledger::get(&conn, id).unwrap().unwrap().status,
                TaskStatus::Blocked,
                "{label}"
            );
            let _ = fs::remove_dir_all(&home);
        }
    }

    #[test]
    fn p5c2b2b_cli_refuses_command_changed_by_display_redaction() {
        use sha2::{Digest, Sha256};
        let (home, db, id) = blocked_with(
            "p5c2b2b-display",
            &a(),
            "awaiting_approval:gate:irreversible:d-9",
            false,
        );
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        let command = format!("git push origin {SECRET}");
        let digest = format!("{:x}", Sha256::digest(command.as_bytes()));
        let payload = json!({"point":"irreversible", "decision":"need_human", "dispatch_id":"d-9",
            "tool":"bash", "action":"git_push", "command":command, "approvable":true,
            "command_sha256":digest});
        Ledger::new(&mut conn, &SystemClock)
            .append_event(
                id,
                EventKind::GateDecision,
                &payload.to_string(),
                Some("d-9"),
                "gate:irreversible:d-9",
                "supervisor",
            )
            .unwrap();
        let show = format!("show {id}");
        let mut unmasked = Vec::new();
        assert_eq!(
            run_with(
                &parse(&show).unwrap(),
                &db,
                &a(),
                &SecretRedactor::new(&Default::default()),
                &mut unmasked,
                &mut Vec::new()
            ),
            ExitCode::Clean
        );
        let unmasked = String::from_utf8(unmasked).unwrap();
        assert!(unmasked.contains(&format!("{command} (sha256 {})", &digest[..12])));
        let (code, out, err) = run_args(&db, &a(), &show);
        assert_eq!(code, ExitCode::Clean, "{err}");
        let reason = "not approvable: command_not_safe_to_display_verbatim";
        assert!(out.contains(reason), "{out}");
        assert!(!out.contains(SECRET));
        assert!(!out.contains(&digest[..12]));
        let (code, _, err) = run_args(&db, &a(), &format!("approve {id}"));
        assert_eq!(code, ExitCode::TaskFailed);
        assert!(err.contains(reason), "{err}");
        assert!(gate_events(&db, id).is_empty());
        assert_eq!(
            ledger::get(&conn, id).unwrap().unwrap().status,
            TaskStatus::Blocked
        );
        assert_eq!(
            run_args(&db, &a(), &format!("deny {id}")).0,
            ExitCode::Clean
        );
        let _ = fs::remove_dir_all(&home);
    }

    /// T10 / b6: a repeated approve is idempotent (one event, one unblock) and a retry after
    /// the event was written but the unblock failed re-queues once.
    #[test]
    fn p5c1_t10_cli_approve_idempotent() {
        let (home, db, id) = blocked_task("p5c1-t10a", "awaiting_approval:gate:dispatch:d-1");
        let first = run_args(&db, &a(), &format!("approve {id} --actor alice"));
        assert_eq!(first.0, ExitCode::Clean, "{}", first.2);
        assert_eq!(
            first.1,
            format!("approved task {id} (dispatch) — re-queued\n")
        );
        let second = run_args(&db, &a(), &format!("approve {id} --actor alice"));
        assert_eq!(second.0, ExitCode::Clean, "{}", second.2);
        assert_eq!(
            second.1,
            format!("approved task {id} (dispatch) — already re-queued\n")
        );
        assert_eq!(gate_events(&db, id).len(), 1, "no second event");
        assert_eq!(
            transition_names(&db, id),
            ["queued", "leased", "running", "blocked", "queued"],
            "one unblock only"
        );
        let row = ledger::get(&rusqlite::Connection::open(&db).unwrap(), id)
            .unwrap()
            .unwrap();
        assert_eq!((row.status, row.attempt), (TaskStatus::Queued, 0));
        let _ = fs::remove_dir_all(&home);

        // Re-run after only the event was written: duplicate append, unblock succeeds.
        let (home, db, id) = blocked_task("p5c1-t10b", "awaiting_approval:gate:dispatch:d-2");
        {
            let mut conn = rusqlite::Connection::open(&db).unwrap();
            let mut l = Ledger::new(&mut conn, &SystemClock);
            let payload = json!({
                "point": "dispatch",
                "decision": "allow",
                "reason": "",
                "by": "human:alice",
                "human": true,
                "approves_dispatch_id": "d-2",
                "task_id": id,
            })
            .to_string();
            l.append_event(
                id,
                EventKind::GateDecision,
                &payload,
                Some("d-2"),
                "gate:human:dispatch:d-2",
                "human:alice",
            )
            .unwrap();
        }
        let retry = run_args(&db, &a(), &format!("approve {id} --actor alice"));
        assert_eq!(retry.0, ExitCode::Clean, "{}", retry.2);
        assert_eq!(
            retry.1,
            format!("approved task {id} (dispatch) — re-queued\n")
        );
        assert_eq!(gate_events(&db, id).len(), 1);
        assert_eq!(
            transition_names(&db, id),
            ["queued", "leased", "running", "blocked", "queued"]
        );
        let row = ledger::get(&rusqlite::Connection::open(&db).unwrap(), id)
            .unwrap()
            .unwrap();
        assert_eq!(row.status, TaskStatus::Queued);
        let _ = fs::remove_dir_all(&home);
    }

    /// T11 / b9: control and bidi characters in the actor and reason are sanitized and
    /// both are capped at the gate reason bound.
    #[test]
    fn p5c1_t11_cli_sanitizes() {
        let (home, db, id) = blocked_task("p5c1-t11a", "awaiting_approval:gate:dispatch:d-11");
        let actor = "a\u{202E}b\u{0007}c";
        let long = format!("bad\u{0007}\u{202E}line\n{}", "x".repeat(260));
        let argv: Vec<String> = vec![
            "deny".into(),
            id.to_string(),
            "--reason".into(),
            long.clone(),
            "--actor".into(),
            actor.into(),
        ];
        let o = TasksOptions::parse(&argv).unwrap();
        let r = SecretRedactor::new(&Default::default());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_with(&o, &db, &a(), &r, &mut out, &mut err);
        assert_eq!(code, ExitCode::Clean, "{}", String::from_utf8_lossy(&err));
        assert!(String::from_utf8_lossy(&out).contains("denied task"));
        assert!(!String::from_utf8_lossy(&err).contains("bad"));
        let events = gate_events(&db, id);
        assert_eq!(events.len(), 1);
        let (_, actor_col, payload, _) = &events[0];
        assert_eq!(actor_col, "human:a b c");
        let p: Value = serde_json::from_str(payload).unwrap();
        assert_eq!(p["by"], "human:a b c");
        let want_reason = sanitize_reason(&long);
        assert_eq!(p["reason"], want_reason.as_str());
        assert!(want_reason.len() <= 200, "{}", want_reason.len());
        assert!(
            !want_reason.chars().any(char::is_control),
            "control char left in reason"
        );
        assert!(!want_reason.contains('\u{202E}'));
        let _ = fs::remove_dir_all(&home);

        // A long actor is sanitized and capped with the gate's 200-byte rule.
        let (home, db, id) = blocked_task("p5c1-t11b", "awaiting_approval:gate:dispatch:d-12");
        let long_actor = format!("z{}", "y".repeat(250));
        let (code, out, err) = run_args(&db, &a(), &format!("approve {id} --actor {long_actor}"));
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert!(out.contains("approved task"));
        let events = gate_events(&db, id);
        let (_, actor_col, payload, _) = &events[0];
        let p: Value = serde_json::from_str(payload).unwrap();
        assert_eq!(p["by"], actor_col.as_str());
        assert!(
            actor_col.starts_with("human:") && actor_col.len() <= 200,
            "{}",
            actor_col.len()
        );
        assert!(actor_col.chars().all(|c| !c.is_control()));
        let _ = fs::remove_dir_all(&home);
    }

    /// The ordinary Dispatch deny still refuses before the worker starts.
    #[test]
    fn p5c1_t12_cli_deny_then_refuse_e2e() {
        cli_deny_then_refuse(None);
    }

    /// Reported requests are rechecked, shown, and denied without a second dispatch.
    #[test]
    fn p5c2b2a_cli_report_then_deny_refuses_redispatch() {
        for (command, reason) in [
            ("git push origin  topic".into(), None),
            (
                format!("git push origin {}", "界".repeat(200)),
                Some("non_ascii"),
            ),
            ("git push origin\ntopic".into(), Some("non_ascii")),
            ("git push origin to\u{200b}pic".into(), Some("non_ascii")),
            (
                "git push origin ".to_owned() + &"a".repeat(512),
                Some("command_too_long"),
            ),
            (
                "git push https://user:R1-canary@example.invalid topic".into(),
                Some("command_redacted_or_normalized"),
            ),
        ] {
            cli_deny_then_refuse(Some((report_request("git_push", &command, None), reason)));
        }
    }

    #[test]
    fn p5c2b2a_cli_rejects_non_ascii_approval_text() {
        for command in [
            "git push origin\u{a0}topic",
            "git push \u{3bf}rigin topic",
            "git push origin\u{3000}topic",
            "git push origin to\u{336}pic",
        ] {
            cli_deny_then_refuse(Some((
                report_request("git_push", command, None),
                Some("non_ascii"),
            )));
        }
    }

    #[test]
    fn p5c2b2b_cli_approve_refuses_ineligible_shapes() {
        for (tool, action, command, reason) in [
            (
                "bash",
                "git_unproven",
                "git unknown".to_owned(),
                Some("unproven_action"),
            ),
            (
                "bash",
                "git_unproven",
                "git push origin $(printf topic)".into(),
                Some("unproven_action"),
            ),
            (
                "monitor_start",
                "git_push",
                "git push origin topic".into(),
                Some("unsupported_tool"),
            ),
            (
                "bash",
                "git_push",
                "git push origin a\x7f".into(),
                Some("non_ascii"),
            ),
            (
                "bash",
                "git_push",
                "git\tpush origin a".into(),
                Some("non_ascii"),
            ),
            (
                "bash",
                "git_push",
                "git push origin a\x1b".into(),
                Some("non_ascii"),
            ),
            (
                "bash",
                "git_push",
                " git push origin a".into(),
                Some("whitespace"),
            ),
            (
                "bash",
                "git_push",
                "git push origin a ".into(),
                Some("whitespace"),
            ),
            (
                "bash",
                "git_push",
                "git   push origin a".into(),
                Some("whitespace"),
            ),
            ("bash", "git_push", "git  push origin a".into(), None),
            (
                "bash",
                "git_push",
                format!("git push origin {}", "x".repeat(496)),
                None,
            ),
            (
                "bash",
                "git_push",
                format!("git push origin {}", "x".repeat(497)),
                Some("command_too_long"),
            ),
        ] {
            let mut request = report_request(action, &command, None);
            request["tool"] = json!(tool);
            cli_deny_then_refuse(Some((request, reason)));
        }
    }

    #[test]
    fn p5c2b2a_cli_rejects_mismatched_action() {
        for (action, command) in [("gh_release", "git push origin topic"), ("git_push", "")] {
            cli_deny_then_refuse(Some((
                report_request(action, command, None),
                Some("action_mismatch"),
            )));
        }
    }

    #[test]
    fn p5c2b2a_cli_discards_child_reason_text() {
        let request = report_request(
            "git_push",
            "git push origin topic",
            Some("child-reason-canary"),
        );
        cli_deny_then_refuse(Some((request, Some("child_did_not_mark_approvable"))));
    }

    fn report_request(action: &str, command: &str, child_reason: Option<&str>) -> Value {
        json!({"tool":"bash", "action":action, "command":command,
            "approvable":child_reason.is_none(), "unapprovable_reason":child_reason})
    }

    #[test]
    fn p5c2b2b_cli_grant_survives_retry_and_next_block_can_be_approved() {
        approval_round_trip(
            Some((
                report_request("git_push", "git push origin topic", None),
                None,
            )),
            true,
            false,
        );
    }

    #[test]
    fn p5c2b2b_cli_irreversible_approval_survives_dispatch_block() {
        approval_round_trip(
            Some((
                report_request("git_push", "git push origin topic", None),
                None,
            )),
            true,
            true,
        );
    }

    #[test]
    fn p5d_t7c_cli_agent_repeat() {
        approval_round_trip(
            Some((report_request("agent_spawn", "chela -p x", None), None)),
            true,
            false,
        );
    }

    #[test]
    fn p5d_t11_cli_unproven_agent() {
        cli_deny_then_refuse(Some((
            report_request("agent_spawn_unproven", "timeout 5 chela -p x", None),
            Some("unproven_action"),
        )));
    }

    fn cli_deny_then_refuse(report: Option<(Value, Option<&str>)>) {
        approval_round_trip(report, false, false);
    }

    fn approval_round_trip(
        report: Option<(Value, Option<&str>)>,
        approve: bool,
        block_dispatch: bool,
    ) {
        use chela_kernel::capability::{Capabilities, Ceiling, Enforces, Granted, PolicyLevel};
        use chela_kernel::gate::{Composed, Gate, GateCtx, GateDecision, GateError, GatePoint};
        use chela_kernel::supervisor::{Supervisor, SupervisorConfig, TickOutcome};
        use chela_kernel::worker::{CadenceClock, Collected, Job, Liveness, Worker, WorkerError};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct ZeroCadence;
        impl CadenceClock for ZeroCadence {
            fn now_ms(&self) -> u64 {
                0
            }
        }
        struct E2eGate {
            ask_at: GatePoint,
            calls: Arc<AtomicUsize>,
            block_dispatch: bool,
        }
        impl Gate for E2eGate {
            fn id(&self) -> &str {
                "e2e-human"
            }
            fn decide(&self, ctx: &GateCtx<'_>) -> Result<GateDecision, GateError> {
                let call = self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(
                    if ctx.point == self.ask_at
                        || (self.block_dispatch && ctx.point == GatePoint::Dispatch && call >= 2)
                    {
                        GateDecision::NeedHuman("ask".into())
                    } else {
                        GateDecision::Allow
                    },
                )
            }
        }
        struct E2eWorker {
            expect_grant: bool,
            request: Option<Value>,
            dispatches: Arc<AtomicUsize>,
            finish_on_grant: bool,
            granted: bool,
        }
        impl Worker for E2eWorker {
            type Handle = ();
            fn kind(&self) -> &'static str {
                "e2e"
            }
            fn enforces(&self) -> Enforces {
                Enforces::ALL
            }
            fn dispatch(&mut self, job: &Job, _grant: Granted) -> Result<(), WorkerError> {
                let dispatch = self.dispatches.fetch_add(1, Ordering::SeqCst);
                self.granted = job.irreversible_grant.is_some();
                if let Some(grant) = &job.irreversible_grant {
                    assert_eq!(grant.call_id, job.call_id());
                    let report = self.request.as_ref().unwrap();
                    assert_eq!(grant.action, report["action"]);
                    assert_eq!(grant.tool, "bash");
                    use sha2::{Digest, Sha256};
                    assert_eq!(
                        grant.sha256,
                        format!(
                            "{:x}",
                            Sha256::digest(report["command"].as_str().unwrap().as_bytes())
                        )
                    );
                    assert_eq!(
                        dispatch, 1,
                        "the first and third attempts must not carry a grant"
                    );
                } else if self.expect_grant && !self.finish_on_grant && dispatch == 1 {
                    panic!("the approved retry must carry a grant");
                }
                Ok(())
            }
            fn heartbeat(&mut self, _h: &()) -> Liveness {
                Liveness::Exited
            }
            fn cancel(&mut self, _h: &()) -> Result<(), WorkerError> {
                Ok(())
            }
            fn collect(&mut self, _h: &()) -> Collected {
                Collected::Result(serde_json::from_value(json!({
                    "schema": 1, "task_id": "1", "status": "completed", "exit_reason": "done",
                    "exit_code": 0, "summary": "ok", "artifacts": [], "decisions": [], "pending": [],
                    "chain_depth": 0, "context_pct_at_exit": 0, "cost": chela_context::worker_result::CostSummary::ZERO,
                    "duration_secs": 0.0, "truncated": false, "persisted": false,
                    "irreversible_requests": self.request.iter().filter(|_| !(self.finish_on_grant && self.granted)).flat_map(|request| {
                        let secondary = (request["action"] != "agent_spawn" && request["action"] != "agent_spawn_unproven").then(||
                            json!({"tool":"monitor_start", "action":"git_push", "command":"git push origin second", "approvable":true}));
                        std::iter::once(request.clone()).chain(secondary)
                    }).collect::<Vec<_>>()
                })).unwrap())
            }
        }

        let home = temp_home("p5c1-t12");
        let dbp = home.join("sessions.db");
        let mut db = rusqlite::Connection::open(&dbp).unwrap();
        chela_context::store::ensure_schema(&db).unwrap();
        let clock = SystemClock;
        let cwd = a();
        let id = {
            let mut l = Ledger::new(&mut db, &clock);
            l.submit(
                &NewTask {
                    cwd: cwd.clone(),
                    queue: "q".into(),
                    dedupe_key: None,
                    batch_id: None,
                    spec_json: "{}".into(),
                    max_attempts: 3,
                },
                "submitter",
            )
            .unwrap()
            .id
        };
        let ceil = Ceiling::new(
            Capabilities {
                tools: Default::default(),
                policy: PolicyLevel::AllowAll,
                policy_explicit: true,
                profile: None,
                trusted_paths: Vec::new(),
                task_state_root: None,
                ping_reply_root: None,
                sandbox: None,
                gh_flags: Vec::new(),
                tmux_flags: Vec::new(),
                approval_tools: Default::default(),
                attended: false,
                subscription_auth: false,
                session_id: None,
            },
            |s| s.to_owned(),
        );
        let gate_calls = Arc::new(AtomicUsize::new(0));
        let dispatches = Arc::new(AtomicUsize::new(0));
        let gate = E2eGate {
            ask_at: if report.is_some() {
                GatePoint::Irreversible
            } else {
                GatePoint::Dispatch
            },
            calls: Arc::clone(&gate_calls),
            block_dispatch,
        };
        let worker = E2eWorker {
            expect_grant: approve,
            request: report.as_ref().map(|(request, _)| request.clone()),
            dispatches: Arc::clone(&dispatches),
            finish_on_grant: block_dispatch,
            granted: false,
        };
        let cadence = ZeroCadence;
        let conf = SupervisorConfig {
            cwd: cwd.clone(),
            queue: "q".into(),
            owner: "sup-1".into(),
            lease_ttl_ms: 600_000,
            heartbeat_every_ms: 30_000,
        };
        let mut sup = Supervisor::new(Ledger::new(&mut db, &clock), &ceil, worker, conf, &cadence)
            .unwrap()
            .with_gate(Composed::new(vec![Box::new(gate)]));
        let (point, calls) = if report.is_some() {
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            ("irreversible", 2)
        } else {
            ("dispatch", 1)
        };
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        assert_eq!(gate_calls.load(Ordering::SeqCst), calls);
        let conn = rusqlite::Connection::open(&dbp).unwrap();
        let row = ledger::get(&conn, id).unwrap().unwrap();
        assert!(row
            .reason
            .unwrap()
            .starts_with(&format!("awaiting_approval:gate:{point}:")));
        let saved = row.result_json;
        if let Some((request, reason)) = &report {
            use sha2::{Digest, Sha256};
            let reason = *reason;
            let command = request["command"].as_str().unwrap();
            let action = request["action"].as_str().unwrap();
            let saved_json: Value = serde_json::from_str(saved.as_deref().unwrap()).unwrap();
            let requests = saved_json["irreversible_requests"].as_array().unwrap();
            let agent = matches!(action, "agent_spawn" | "agent_spawn_unproven");
            assert_eq!(requests.len(), if agent { 1 } else { 2 });
            if !agent {
                assert_eq!(requests[1]["command"], "git push origin second");
            }
            let events = gate_events(&dbp, id);
            let payload = ledger::events_of_kind(&conn, id, EventKind::GateDecision)
                .unwrap()
                .into_iter()
                .map(|row| serde_json::from_str::<Value>(&row.payload_json).unwrap())
                .find(|payload| {
                    payload["point"] == "irreversible" && payload["decision"] == "need_human"
                })
                .unwrap();
            let retained = payload["command"].as_str().unwrap();
            assert_eq!(requests[0]["command"], retained);
            assert_eq!(payload["approvable"], reason.is_none());
            assert_eq!(requests[0]["approvable"], reason.is_none());
            assert!(retained.len() <= 512);
            assert!(!retained.contains(['\n', '\u{200b}']));
            assert!(!retained.contains("R1-canary"));
            let suffix = if let Some(reason) = reason {
                assert_eq!(payload["unapprovable_reason"], reason);
                assert_eq!(requests[0]["unapprovable_reason"], reason);
                assert!(payload.get("command_sha256").is_none());
                format!("not approvable: {reason}")
            } else {
                assert_eq!(retained, command);
                let hash = format!("{:x}", Sha256::digest(command.as_bytes()));
                assert_eq!(payload["command_sha256"], hash);
                format!("sha256 {}", &hash[..12])
            };
            let (code, out, err) = run_args(&dbp, &cwd, &format!("show {id}"));
            assert_eq!(code, ExitCode::Clean, "{err}");
            assert!(
                out.contains(&format!(
                    "irreversible request: {action} {retained} ({suffix})"
                )),
                "{out}"
            );
            assert!(!out.contains("R1-canary"));
            if let Some(child_reason) = request["unapprovable_reason"].as_str() {
                assert!(!out.contains(child_reason), "{out}");
            }
            if let Some(reason) = reason {
                for flag in ["", " --repeat"] {
                    let (code, _, err) =
                        run_args(&dbp, &cwd, &format!("approve {id} --actor alice{flag}"));
                    assert_eq!(code, ExitCode::TaskFailed);
                    assert!(err.contains(&format!("not approvable: {reason}")), "{err}");
                    assert_eq!(gate_events(&dbp, id), events, "approve must write no event");
                }
            }
        }
        if approve {
            let approve_cmd = format!("approve {id} --actor alice");
            let (code, _, err) = run_args(&dbp, &cwd, &approve_cmd);
            assert_eq!(code, ExitCode::Clean, "{err}");
            if block_dispatch {
                for retry in 0..3 {
                    if retry > 0 {
                        assert_eq!(run_args(&dbp, &cwd, &approve_cmd).0, ExitCode::Clean);
                    }
                    assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
                    let row = ledger::get(&conn, id).unwrap().unwrap();
                    assert!(row
                        .reason
                        .unwrap()
                        .starts_with("awaiting_approval:gate:dispatch:"));
                    assert_eq!(dispatches.load(Ordering::SeqCst), retry + 1);
                    let grants: i64 = conn.query_row(
                        "SELECT count(*) FROM ledger_events WHERE task_id = ?1 AND idempotency_key LIKE 'gate:irreversible_grant:%'", [id], |row| row.get(0),
                    ).unwrap();
                    assert_eq!(
                        grants, 0,
                        "blocked Dispatch must not consume an irreversible approval"
                    );
                    let (code, out, err) = run_args(&dbp, &cwd, &approve_cmd);
                    assert_eq!(code, ExitCode::Clean, "{err}");
                    assert!(out.contains("(dispatch)"), "{out}");
                    assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
                    if sup.tick().unwrap() == TickOutcome::Completed(id) {
                        break;
                    }
                }
                let row = ledger::get(&conn, id).unwrap().unwrap();
                assert_eq!(
                    row.status,
                    TaskStatus::Done,
                    "terminal reason: {:?}",
                    row.reason
                );
                assert_eq!(dispatches.load(Ordering::SeqCst), 2);
                let payloads: Vec<Value> =
                    ledger::events_of_kind(&conn, id, EventKind::GateDecision)
                        .unwrap()
                        .into_iter()
                        .map(|e| serde_json::from_str(&e.payload_json).unwrap())
                        .collect();
                let grants: Vec<_> = payloads
                    .iter()
                    .filter(|p| p["point"] == "irreversible_grant")
                    .collect();
                assert_eq!(grants.len(), 1);
                let approval = payloads
                    .iter()
                    .find(|p| p["point"] == "irreversible" && p["human"] == true)
                    .unwrap();
                assert_eq!(
                    grants[0]["approves_dispatch_id"],
                    approval["approves_dispatch_id"]
                );
                let _ = fs::remove_dir_all(&home);
                return;
            }
            conn.execute_batch(
                "CREATE TRIGGER fail_started BEFORE INSERT ON ledger_events
                WHEN NEW.kind = 'dispatch_started' BEGIN SELECT RAISE(ABORT, 'retry'); END;",
            )
            .unwrap();
            assert!(sup.tick().is_err());
            assert_eq!(dispatches.load(Ordering::SeqCst), 1);
            conn.execute_batch("DROP TRIGGER fail_started").unwrap();
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
            let events = gate_events(&dbp, id);
            let first = events
                .iter()
                .find(|e| e.0.starts_with("gate:human:irreversible:"))
                .unwrap();
            let consumed: String = conn.query_row(
                "SELECT payload_json FROM ledger_events WHERE task_id = ?1 AND idempotency_key LIKE 'gate:irreversible_grant:%'", [id], |row| row.get(0),
            ).unwrap();
            let payload: Value = serde_json::from_str(&consumed).unwrap();
            assert_eq!(payload["point"], "irreversible_grant");
            assert!(payload.get("chain").is_none());
            let human_id: i64 = conn
                .query_row(
                    "SELECT id FROM ledger_events WHERE task_id = ?1 AND idempotency_key = ?2",
                    rusqlite::params![id, first.0],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(payload["consumed_human_event"], human_id);
            assert_eq!(
                payload["approves_dispatch_id"],
                first.0.rsplit(':').next().unwrap()
            );
            let (code, _, err) = run_args(&dbp, &cwd, &approve_cmd);
            assert_eq!(code, ExitCode::TaskFailed, "{err}");
            assert!(err.contains("--repeat"), "{err}");
            assert_eq!(
                gate_events(&dbp, id),
                events,
                "plain repeat must write no event"
            );
            let (code, _, err) = run_args(&dbp, &cwd, &format!("{approve_cmd} --repeat"));
            assert_eq!(code, ExitCode::Clean, "{err}");
            assert_eq!(
                gate_events(&dbp, id)
                    .iter()
                    .filter(|e| e.0.starts_with("gate:human:irreversible:"))
                    .count(),
                2
            );
            drop(sup);
            let _ = fs::remove_dir_all(&home);
            return;
        }
        let (code, out, err) = run_args(
            &dbp,
            &cwd,
            &format!("deny {id} --reason not-now --actor alice"),
        );
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(out, format!("denied task {id} ({point}) — re-queued\n"));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Refused(id));
        assert_eq!(
            gate_calls.load(Ordering::SeqCst),
            calls,
            "no additional gate call"
        );
        assert_eq!(
            dispatches.load(Ordering::SeqCst),
            usize::from(report.is_some())
        );
        let row = ledger::get(&conn, id).unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(row.reason.as_deref(), Some("gate_denied:human:not-now"));
        assert_eq!(row.result_json, saved, "deny must keep the blocked result");
        let _ = fs::remove_dir_all(&home);
    }

    /// Row 1 (P5-c1 fix round 2): the first human verdict wins. A conflicting later
    /// verdict exits 1 with the recorded verdict named, writes nothing and does not
    /// unblock; repeating the same verdict stays idempotent.
    #[test]
    fn p5c1_r2_t1_conflicting_verdict_first_wins() {
        // approve then deny, task left queued by the approve.
        let (home, db, id) = blocked_task("p5c1-r2-t1a", "awaiting_approval:gate:dispatch:d-1");
        let (code, out, err) = run_args(&db, &a(), &format!("approve {id} --actor alice"));
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(out, format!("approved task {id} (dispatch) — re-queued\n"));
        let (code, out, err) = run_args(&db, &a(), &format!("deny {id} --reason no --actor bob"));
        assert_eq!(code, ExitCode::TaskFailed, "{err}");
        assert!(out.is_empty(), "{out}");
        assert_eq!(
            err,
            "chela tasks: a human allow verdict for dispatch d-1 is already recorded; refusing to record deny\n"
        );
        let events = gate_events(&db, id);
        assert_eq!(events.len(), 1);
        let p: Value = serde_json::from_str(&events[0].2).unwrap();
        assert_eq!(p["decision"], "allow");
        let row = ledger::get(&rusqlite::Connection::open(&db).unwrap(), id)
            .unwrap()
            .unwrap();
        assert_eq!(row.status, TaskStatus::Queued);
        assert_eq!(
            transition_names(&db, id),
            ["queued", "leased", "running", "blocked", "queued"]
        );
        let _ = fs::remove_dir_all(&home);

        // The earlier unblock never happened: the conflicting deny must not unblock.
        let (home, db, id) = blocked_task("p5c1-r2-t1b", "awaiting_approval:gate:dispatch:d-2");
        {
            let mut conn = rusqlite::Connection::open(&db).unwrap();
            let mut l = Ledger::new(&mut conn, &SystemClock);
            let payload = json!({
                "point": "dispatch",
                "decision": "allow",
                "reason": "",
                "by": "human:alice",
                "human": true,
                "approves_dispatch_id": "d-2",
                "task_id": id,
            })
            .to_string();
            l.append_event(
                id,
                EventKind::GateDecision,
                &payload,
                Some("d-2"),
                "gate:human:dispatch:d-2",
                "human:alice",
            )
            .unwrap();
        }
        let (code, out, err) = run_args(&db, &a(), &format!("deny {id}"));
        assert_eq!(code, ExitCode::TaskFailed);
        assert!(out.is_empty());
        assert_eq!(
            err,
            "chela tasks: a human allow verdict for dispatch d-2 is already recorded; refusing to record deny\n"
        );
        let row = ledger::get(&rusqlite::Connection::open(&db).unwrap(), id)
            .unwrap()
            .unwrap();
        assert_eq!(row.status, TaskStatus::Blocked);
        assert_eq!(gate_events(&db, id).len(), 1);
        let _ = fs::remove_dir_all(&home);

        // deny then approve: the approve is refused; a repeated deny is idempotent.
        let (home, db, id) = blocked_task("p5c1-r2-t1c", "awaiting_approval:gate:accept:d-3");
        let (code, out, err) = run_args(&db, &a(), &format!("deny {id} --reason nope"));
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(out, format!("denied task {id} (accept) — re-queued\n"));
        let (code, out, err) = run_args(&db, &a(), &format!("approve {id}"));
        assert_eq!(code, ExitCode::TaskFailed);
        assert!(out.is_empty());
        assert_eq!(
            err,
            "chela tasks: a human deny verdict for dispatch d-3 is already recorded; refusing to record allow\n"
        );
        let (code, out, err) = run_args(&db, &a(), &format!("deny {id} --reason nope"));
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(
            out,
            format!("denied task {id} (accept) — already re-queued\n")
        );
        let events = gate_events(&db, id);
        assert_eq!(events.len(), 1);
        let p: Value = serde_json::from_str(&events[0].2).unwrap();
        assert_eq!(p["decision"], "deny");
        let _ = fs::remove_dir_all(&home);
    }

    /// Row 4 (P5-c1 fix round 2): approve/deny use the same cwd scope as `show` unless
    /// `--all-cwd` is given.
    #[test]
    fn p5c1_r2_t4_cli_cwd_scoped() {
        assert!(parse("approve 1 --all-cwd").is_ok());
        assert!(parse("deny 1 --reason no --all-cwd").is_ok());
        let other = cdir("cwd-b");
        let (home, db, id) =
            blocked_task_at("p5c1-r2-t4", &other, "awaiting_approval:gate:dispatch:d-4");
        for line in [format!("approve {id}"), format!("deny {id} --reason no")] {
            let (code, out, err) = run_args(&db, &a(), &line);
            assert_eq!(code, ExitCode::TaskFailed, "{line}: {err}");
            assert!(out.is_empty(), "{line}: {out}");
            assert_eq!(
                err,
                "chela tasks: no such task in this cwd (use --all-cwd)\n"
            );
        }
        assert!(gate_events(&db, id).is_empty());
        let (code, out, err) = run_args(&db, &a(), &format!("approve {id} --all-cwd"));
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(out, format!("approved task {id} (dispatch) — re-queued\n"));
        let row = ledger::get(&rusqlite::Connection::open(&db).unwrap(), id)
            .unwrap()
            .unwrap();
        assert_eq!(row.status, TaskStatus::Queued);
        let _ = fs::remove_dir_all(&home);

        // From the task's own cwd it is in scope without the flag.
        let (home, db, id) = blocked_task_at(
            "p5c1-r2-t4b",
            &other,
            "awaiting_approval:gate:dispatch:d-4b",
        );
        let (code, out, err) = run_args(&db, &other, &format!("deny {id} --reason no"));
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(out, format!("denied task {id} (dispatch) — re-queued\n"));
        let _ = fs::remove_dir_all(&home);
    }

    /// Row 5 (P5-c1 fix round 2): a ledger read error while looking for an existing
    /// verdict is reported as such (exit 1), never swallowed as "no verdict".
    #[test]
    fn p5c1_r2_t5_ledger_read_error_reported() {
        let (home, db, id) = blocked_task("p5c1-r2-t5", "awaiting_approval:gate:dispatch:d-5");
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute_batch("ALTER TABLE ledger_events RENAME COLUMN payload_json TO payload_x")
                .unwrap();
        }
        let (code, out, err) = run_args(&db, &a(), &format!("approve {id}"));
        assert_eq!(code, ExitCode::TaskFailed);
        assert!(out.is_empty(), "{out}");
        assert!(
            err.starts_with("chela tasks: could not read the task ledger: "),
            "{err}"
        );
        assert!(err.contains("no such column"), "{err}");
        let _ = fs::remove_dir_all(&home);
    }

    /// Row 6 (P5-c1 fix round 2): `--reason` is stored through the display redactor,
    /// after sanitize and cap, and is still capped at the gate reason bound.
    #[test]
    fn p5c1_r2_t6_reason_redacted() {
        let (home, db, id) = blocked_task("p5c1-r2-t6", "awaiting_approval:gate:dispatch:d-6");
        let reason = format!("x\u{202E}y{SECRET}z");
        let (code, out, err) = run_args(&db, &a(), &format!("deny {id} --reason {reason}"));
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(out, format!("denied task {id} (dispatch) — re-queued\n"));
        let events = gate_events(&db, id);
        assert_eq!(events.len(), 1);
        let p: Value = serde_json::from_str(&events[0].2).unwrap();
        let stored = p["reason"].as_str().unwrap();
        assert!(stored.contains("[REDACTED:TASKS_SECRET]"), "{stored}");
        assert!(!stored.contains(SECRET), "{stored}");
        assert!(!stored.chars().any(char::is_control), "{stored}");
        assert!(!stored.contains('\u{202E}'), "{stored}");
        assert!(stored.len() <= 200, "{}", stored.len());
        let _ = fs::remove_dir_all(&home);
    }

    /// P5-c1 round 3, row 2: a gate-looking block with no supervisor `need_human` row for
    /// the same point and dispatch id (a worker-forged block) cannot be approved or denied.
    #[test]
    fn p5c1_r3_t4_cli_forged_block_refused() {
        for verb in ["approve", "deny"] {
            let (home, db, id) = blocked_with(
                &format!("p5c1-r3-t4-{verb}"),
                &a(),
                "awaiting_approval:gate:accept:forged1",
                false,
            );
            let (code, out, err) = run_args(&db, &a(), &format!("{verb} {id}"));
            assert_eq!(code, ExitCode::TaskFailed, "{verb}: {err}");
            assert!(out.is_empty(), "{out}");
            assert!(!err.is_empty());
            assert!(gate_events(&db, id).is_empty(), "no event written");
            let row = ledger::get(&rusqlite::Connection::open(&db).unwrap(), id)
                .unwrap()
                .unwrap();
            assert_eq!(row.status, TaskStatus::Blocked);
            let _ = fs::remove_dir_all(&home);
        }
        // A need_human row for another dispatch id does not authenticate the block.
        let (home, db, id) = blocked_with(
            "p5c1-r3-t4-other",
            &a(),
            "awaiting_approval:gate:dispatch:d-real",
            true,
        );
        {
            let mut conn = rusqlite::Connection::open(&db).unwrap();
            let mut l = Ledger::new(&mut conn, &SystemClock);
            l.unblock(id, "op").unwrap();
            let lease = l
                .lease_next(&a(), "q", "worker:c", 600_000)
                .unwrap()
                .unwrap()
                .lease;
            l.start(&lease).unwrap();
            l.block(&lease, "awaiting_approval:gate:dispatch:d-forged")
                .unwrap();
        }
        let (code, _, err) = run_args(&db, &a(), &format!("approve {id}"));
        assert_eq!(code, ExitCode::TaskFailed, "{err}");
        assert!(gate_events(&db, id).is_empty(), "no human event written");
        let _ = fs::remove_dir_all(&home);
    }

    /// P5-c1 round 3, row 3: `--actor` goes through the same display redactor as `--reason`.
    #[test]
    fn p5c1_r3_t5_actor_redacted() {
        let (home, db, id) = blocked_task("p5c1-r3-t5", "awaiting_approval:gate:dispatch:d-r3");
        let (code, _, err) = run_args(&db, &a(), &format!("approve {id} --actor {SECRET}"));
        assert_eq!(code, ExitCode::Clean, "{err}");
        let events = gate_events(&db, id);
        let human = &events[0];
        assert!(!human.1.contains(SECRET), "{}", human.1);
        assert!(human.1.contains("[REDACTED:TASKS_SECRET]"), "{}", human.1);
        assert!(!human.2.contains(SECRET), "{}", human.2);
        let _ = fs::remove_dir_all(&home);
    }

    /// T5 (#186): `chela tasks approve|deny <unknown id>` on a store with no such task
    /// prints the same cwd-scoped text as `show`, with the exit code unchanged (fails on
    /// main: the old text was `chela tasks: no such task: <id>`).
    #[test]
    fn f186_t5_cli_approve_deny_unknown_id_message() {
        let home = temp_home("f186-t5");
        let db = home.join("sessions.db");
        let conn = rusqlite::Connection::open(&db).unwrap();
        chela_context::store::ensure_schema(&conn).unwrap();
        drop(conn);
        let want = (
            ExitCode::TaskFailed,
            String::new(),
            "chela tasks: no such task in this cwd (use --all-cwd)\n".to_string(),
        );
        assert_eq!(run_args(&db, &a(), "approve 999999"), want);
        assert_eq!(run_args(&db, &a(), "deny 999999 --reason no"), want);
        let _ = fs::remove_dir_all(&home);
    }

    /// P5-c1 round 3, row 5: the cwd scope is checked before the task status, so an
    /// out-of-scope task of any status reads as `no such task in this cwd`.
    #[test]
    fn p5c1_r3_t6_cwd_checked_before_status() {
        let other = cdir("cwd-r3");
        let home = temp_home("p5c1-r3-t6");
        let db = home.join("sessions.db");
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        chela_context::store::ensure_schema(&conn).unwrap();
        let mut l = Ledger::new(&mut conn, &SystemClock);
        let id = sub(&mut l, &other, "key-running", "{}");
        let lease = l
            .lease_next(&other, "q", "worker:r", 600_000)
            .unwrap()
            .unwrap()
            .lease;
        l.start(&lease).unwrap();
        drop(conn);
        for line in [format!("approve {id}"), format!("deny {id}")] {
            let (code, out, err) = run_args(&db, &a(), &line);
            assert_eq!(code, ExitCode::TaskFailed, "{line}");
            assert!(out.is_empty());
            assert_eq!(
                err, "chela tasks: no such task in this cwd (use --all-cwd)\n",
                "{line}"
            );
        }
        // In scope (or with --all-cwd) the status message applies.
        let (_, _, err) = run_args(&db, &other, &format!("approve {id}"));
        assert_eq!(
            err,
            format!("chela tasks: task {id} is not blocked on a gate approval\n")
        );
        let _ = fs::remove_dir_all(&home);
    }

    /// P5-c1 round 3, row 5: approve/deny never create the store; a vanished DB is an open
    /// error, not a fresh empty file.
    #[test]
    fn p5c1_r3_t7_decision_never_creates_the_store() {
        let home = temp_home("p5c1-r3-t7");
        let db = home.join("gone.db");
        let o = parse("approve 1").unwrap();
        let r = SecretRedactor::new(&Default::default());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_decision(&o, &db, &a(), &r, &mut out, &mut err);
        assert_eq!(code, ExitCode::TaskFailed);
        assert!(!db.exists(), "the store was created");
        assert!(String::from_utf8_lossy(&err).contains("could not open the session store"));
        let _ = fs::remove_dir_all(&home);
    }

    // chela#255: `tasks cancel` parsing.
    fn parse_args(a: &[&str]) -> Result<TasksOptions, String> {
        TasksOptions::parse(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn parse_cancel_accepts_force_reason_actor_all_cwd() {
        let o = parse_args(&[
            "cancel",
            "7",
            "--force",
            "--reason",
            "r",
            "--actor",
            "a",
            "--all-cwd",
        ])
        .unwrap();
        let shown = format!("{o:?}");
        assert!(
            shown.contains("force: true") && shown.contains("id: 7"),
            "{shown}"
        );
        assert!(parse_args(&["cancel", "7"]).is_ok());
    }

    #[test]
    fn parse_cancel_requires_id() {
        assert_eq!(
            parse_args(&["cancel"]).unwrap_err(),
            "cancel requires a task id"
        );
        assert!(parse_args(&["cancel", "x"]).is_err());
    }

    #[test]
    fn parse_force_only_on_cancel() {
        assert!(parse_args(&["cancel", "1", "--force"]).is_ok());
        for mode in ["approve", "deny", "show"] {
            assert!(parse_args(&[mode, "1", "--force"]).is_err(), "{mode}");
        }
        assert!(parse_args(&["cancel", "1", "--repeat"]).is_err());
        assert!(parse_args(&["cancel", "1", "--json"]).is_err());
    }

    #[test]
    fn parse_cancel_duplicate_flag_rejected() {
        assert!(parse_args(&["cancel", "1", "--force"]).is_ok());
        assert!(parse_args(&["cancel", "1", "--force", "--force"]).is_err());
        assert!(parse_args(&["cancel", "1", "--reason", "a", "--reason", "b"]).is_err());
    }

    // ---- chela#527: `gate_request` in `show --json`, `approve --expect-request/--expect-sha` ----

    const D1: &str = "0123456789abcdef0123456789abcdef";
    const D2: &str = "fedcba9876543210fedcba9876543210";

    fn sha(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn gate_reason(point: &str, dispatch: &str) -> String {
        format!("awaiting_approval:gate:{point}:{dispatch}")
    }

    /// The supervisor's `need_human` row for `point` and `dispatch`, with `extra` fields.
    fn ask(db: &Path, id: i64, point: &str, dispatch: &str, extra: &Value) {
        let mut payload = json!({
            "point": point, "decision": "need_human", "reason": "rule says ask", "by": "file",
            "dispatch_id": dispatch, "task_id": id, "chain": [],
        });
        for (key, value) in extra.as_object().unwrap() {
            payload[key] = value.clone();
        }
        let mut conn = rusqlite::Connection::open(db).unwrap();
        let key = format!("gate:{point}:{dispatch}");
        let payload = payload.to_string();
        Ledger::new(&mut conn, &SystemClock)
            .append_event(
                id,
                EventKind::GateDecision,
                &payload,
                Some(dispatch),
                &key,
                "supervisor",
            )
            .unwrap();
    }

    /// The irreversible fields of a request row for `command`.
    fn push(command: &str, digest: &str) -> Value {
        json!({
            "tool": "bash", "action": "git_push", "command": command, "approvable": true,
            "unapprovable_reason": null, "command_sha256": digest, "gate_decision": "need_human",
        })
    }

    /// One task blocked at `point` for dispatch `D1`, asked for by a supervisor row.
    fn asked_task(name: &str, point: &str, extra: &Value) -> (PathBuf, PathBuf, i64) {
        let (home, db, id) = blocked_with(name, &a(), &gate_reason(point, D1), false);
        ask(&db, id, point, D1, extra);
        (home, db, id)
    }

    /// The three block kinds, with the flags that name the request of `asked_task`.
    fn kinds() -> [(&'static str, Value, String); 3] {
        let both = format!("--expect-request {D1} --expect-sha {}", sha('a'));
        [
            ("dispatch", json!({}), format!("--expect-request {D1}")),
            (
                "accept",
                json!({"retained_result": true}),
                format!("--expect-request {D1}"),
            ),
            (
                "irreversible",
                push("git push origin topic", &sha('a')),
                both,
            ),
        ]
    }

    /// chela#607: another command commits its verdict between this approve's reads and its event.
    /// The winner holds the write lock with its row uncommitted, so the approve reads no verdict
    /// and waits at its first write.
    #[test]
    fn a_verdict_found_after_a_lost_race_is_compared_with_the_named_digest() {
        let extra = push("git push origin topic", &sha('a'));
        for (name, verdict, digest, want) in [
            ("same", "allow", json!(sha('a')), None),
            (
                "other",
                "allow",
                json!(sha('b')),
                Some("the request changed"),
            ),
            ("none", "allow", Value::Null, Some("the request changed")),
            ("deny", "deny", Value::Null, Some("a human deny verdict")),
            (
                "odd",
                "maybe",
                json!(sha('a')),
                Some("a human malformed verdict"),
            ),
        ] {
            let (home, db, id) = asked_task(&format!("f607-lost-{name}"), "irreversible", &extra);
            let winner = json!({"point": "irreversible", "decision": verdict, "human": true,
                "approves_dispatch_id": D1, "command_sha256": digest});
            let holder = rusqlite::Connection::open(&db).unwrap();
            holder.execute_batch("BEGIN IMMEDIATE").unwrap();
            holder
                .execute(
                    "INSERT INTO ledger_events (task_id, from_status, to_status, attempt, actor, \
                     at_ms, kind, dispatch_id, idempotency_key, payload_json) VALUES \
                     (?1, 'blocked', 'blocked', 1, 'human:w', 1, 'gate_decision', ?2, ?3, ?4)",
                    rusqlite::params![
                        id,
                        D1,
                        format!("gate:human:irreversible:{D1}"),
                        winner.to_string()
                    ],
                )
                .unwrap();
            let cwd = a();
            let line = format!(
                "approve {id} --expect-request {D1} --expect-sha {}",
                sha('a')
            );
            let (code, out, err) = std::thread::scope(|s| {
                let approve = s.spawn(|| run_args(&db, &cwd, &line));
                std::thread::sleep(std::time::Duration::from_millis(500));
                assert!(!approve.is_finished(), "{name}: it waits for the lock");
                holder.execute_batch("COMMIT").unwrap();
                approve.join().unwrap()
            });
            let status = written(&db, id).0.status;
            match want {
                None => assert_eq!(
                    (code, status),
                    (ExitCode::Clean, TaskStatus::Queued),
                    "{err}"
                ),
                Some(want) => {
                    let refused = (ExitCode::TaskFailed, TaskStatus::Blocked);
                    assert_eq!((code, status), refused, "{name}: {out}");
                    assert!(err.contains(want), "{name}: {err}");
                }
            }
            assert_eq!(gate_events(&db, id).len(), 1, "{name}: one verdict");
            let _ = fs::remove_dir_all(&home);
        }
    }

    /// A deny is recorded and the task is still blocked (the re-queue failed): `approve` would
    /// refuse, so the view says the request is not approvable and gives no digest.
    #[test]
    fn a_recorded_deny_is_not_approvable_in_the_view() {
        let extra = push("git push origin topic", &sha('a'));
        let (home, db, id) = asked_task("f607-denied", "irreversible", &extra);
        assert_eq!(gate_request_of(&db, id)["approvable"], json!(true));
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER stays BEFORE UPDATE ON ledger_tasks \
             BEGIN SELECT RAISE(ABORT, 'no re-queue'); END",
        )
        .unwrap();
        let (code, _, err) = run_args(&db, &a(), &format!("deny {id} --reason no"));
        assert_eq!(code, ExitCode::TaskFailed);
        assert!(err.contains("could not unblock the task"), "{err}");
        conn.execute_batch("DROP TRIGGER stays").unwrap();
        let got = gate_request_of(&db, id);
        let why = "a recorded human verdict is not an allow";
        assert_eq!(got["approvable"], json!(false), "{got}");
        assert_eq!(got["unapprovable_reason"], json!(why));
        assert!(got.get("command_sha256").is_none(), "{got}");
        let (_, text, _) = run_args(&db, &a(), &format!("show {id}"));
        assert!(text.contains(why), "{text}");
        let (code, _, err) = run_args(&db, &a(), &format!("approve {id}"));
        assert_eq!(code, ExitCode::TaskFailed);
        assert!(err.contains("a human deny verdict"), "{err}");
        let _ = fs::remove_dir_all(&home);
    }

    /// The task row and every event row of the store: equal before and after means no write.
    fn written(db: &Path, id: i64) -> (TaskRow, Vec<(i64, String)>) {
        let conn = rusqlite::Connection::open(db).unwrap();
        let sql = "SELECT id, COALESCE(idempotency_key,'') || '|' || COALESCE(payload_json,'') \
                   || '|' || to_status FROM ledger_events ORDER BY id";
        let mut stmt = conn.prepare(sql).unwrap();
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        let rows = rows.map(|r| r.unwrap()).collect();
        (ledger::get(&conn, id).unwrap().unwrap(), rows)
    }

    fn changed_line(id: i64) -> String {
        format!("chela tasks: the request changed; read it again with chela tasks show {id}\n")
    }

    /// The line of an approve whose named request has its allow recorded while the task was
    /// not re-queued.
    fn moved_on_line(id: i64) -> String {
        format!("chela tasks: approved the named request, but the task had already moved on; nothing was re-queued — read it again with chela tasks show {id}\n")
    }

    /// `line` is refused as a changed request: exit 1, the one fixed line, nothing written,
    /// the task as it was. The same with each other flag of `approve` added: none of them
    /// switches the names off.
    fn refused_as_changed(db: &Path, id: i64, line: &str) {
        refused_with(db, id, line, &changed_line(id));
    }

    /// `line` is refused with exactly the stderr line `want`: exit 1, nothing written, the
    /// task as it was; the same with each other flag of `approve` added.
    fn refused_with(db: &Path, id: i64, line: &str, want: &str) {
        let before = written(db, id);
        for with in ["", " --repeat", " --all-cwd", " --actor x"] {
            let line = format!("{line}{with}");
            let (code, out, err) = run_args(db, &a(), &line);
            assert_eq!(code, ExitCode::TaskFailed, "{line}: {out}");
            assert!(out.is_empty(), "{line}: {out}");
            assert_eq!(err, want, "{line}");
            assert_eq!(written(db, id), before, "{line}: something was written");
        }
    }

    fn gate_request_of(db: &Path, id: i64) -> Value {
        json_of(db, &format!("show {id} --json"))["gate_request"].clone()
    }

    #[test]
    fn approve_with_expect_matching_request_allows() {
        for (point, extra, flags) in kinds() {
            let (home, db, id) = asked_task(&format!("f527-ok-{point}"), point, &extra);
            let line = format!("approve {id} --actor alice {flags}");
            let (code, out, err) = run_args(&db, &a(), &line);
            assert_eq!(code, ExitCode::Clean, "{point}: {err}");
            assert_eq!(out, format!("approved task {id} ({point}) — re-queued\n"));
            assert!(err.is_empty(), "{err}");
            let events = gate_events(&db, id);
            assert_eq!(events.len(), 1, "{point}");
            assert_eq!(events[0].0, format!("gate:human:{point}:{D1}"));
            let p: Value = serde_json::from_str(&events[0].2).unwrap();
            assert_eq!(
                (&p["decision"], &p["approves_dispatch_id"]),
                (&json!("allow"), &json!(D1))
            );
            let digest = if point == "irreversible" {
                json!(sha('a'))
            } else {
                Value::Null
            };
            assert_eq!(p["command_sha256"], digest, "{point}");
            let after = written(&db, id);
            assert_eq!(after.0.status, TaskStatus::Queued);
            // The same names again: the same answer as without them, and no second write.
            let (code, out, err) = run_args(&db, &a(), &line);
            assert_eq!(code, ExitCode::Clean, "{point}: {err}");
            assert_eq!(
                out,
                format!("approved task {id} ({point}) — already re-queued\n")
            );
            assert_eq!(written(&db, id), after, "{point}");
            let _ = fs::remove_dir_all(&home);
        }
    }

    #[test]
    fn approve_with_expect_other_dispatch_refuses() {
        for (point, extra, flags) in kinds() {
            let (home, db, id) = asked_task(&format!("f527-d-{point}"), point, &extra);
            // Another id, and an id that differs in its last character only.
            let near = format!("{}e", &D1[..31]);
            for other in [D2, near.as_str()] {
                refused_as_changed(
                    &db,
                    id,
                    &format!("approve {id} {}", flags.replace(D1, other)),
                );
            }
            assert_eq!(written(&db, id).0.status, TaskStatus::Blocked);
            // The control: the right id is accepted on the same store.
            let (code, _, err) = run_args(&db, &a(), &format!("approve {id} {flags}"));
            assert_eq!(code, ExitCode::Clean, "{point}: {err}");
            let _ = fs::remove_dir_all(&home);
        }
    }

    #[test]
    fn approve_with_expect_other_sha_refuses() {
        let extra = push("git push origin topic", &sha('a'));
        let (home, db, id) = asked_task("f527-sha", "irreversible", &extra);
        let near = format!("{}b", &sha('a')[..63]);
        for other in [sha('b'), near] {
            let line = format!("approve {id} --expect-request {D1} --expect-sha {other}");
            refused_as_changed(&db, id, &line);
        }
        // An irreversible request is never approved by its dispatch id alone. The request
        // is the one named, so the line says what is missing, not that it changed.
        let needs = format!("chela tasks: an irreversible request needs --expect-sha <digest from chela tasks show {id} --json>\n");
        refused_with(
            &db,
            id,
            &format!("approve {id} --expect-request {D1}"),
            &needs,
        );
        // Another dispatch id is a changed request, with a digest or without.
        refused_as_changed(&db, id, &format!("approve {id} --expect-request {D2}"));
        assert_eq!(written(&db, id).0.status, TaskStatus::Blocked);
        let _ = fs::remove_dir_all(&home);

        // A request that is not approvable (it has no digest) answers as without the flags,
        // whichever of them name it; another dispatch id is still a changed request.
        let mut extra = push("git push origin topic", &sha('a'));
        extra["approvable"] = json!(false);
        extra["unapprovable_reason"] = json!("unproven");
        extra.as_object_mut().unwrap().remove("command_sha256");
        let (home, db, id) = asked_task("f527-nosha", "irreversible", &extra);
        let not = "chela tasks: irreversible request not approvable: unproven\n";
        let named = format!("approve {id} --expect-request {D1}");
        for line in [
            format!("{named} --expect-sha {}", sha('a')),
            named,
            format!("approve {id}"),
        ] {
            refused_with(&db, id, &line, not);
        }
        refused_as_changed(&db, id, &format!("approve {id} --expect-request {D2}"));
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn expect_sha_on_non_irreversible_refuses() {
        for point in ["dispatch", "accept"] {
            // The row even carries that digest: the point decides, not the field.
            let extra = json!({"command_sha256": sha('a')});
            let (home, db, id) = asked_task(&format!("f527-pt-{point}"), point, &extra);
            let line = |request| {
                let digest = sha('a');
                format!("approve {id} --expect-request {request} --expect-sha {digest}")
            };
            let want = format!(
                "chela tasks: --expect-sha applies to an irreversible request; this one is {point}\n"
            );
            refused_with(&db, id, &line(D1), &want);
            refused_as_changed(&db, id, &line(D2));
            assert_eq!(written(&db, id).0.status, TaskStatus::Blocked);
            let _ = fs::remove_dir_all(&home);
        }
    }

    /// A `dispatch` and an `accept` block of the same dispatch id differ only in their point:
    /// `--expect-point` names it, another point is a changed request with no write, and the
    /// point that was read is approved (for each block kind).
    #[test]
    fn expect_point_pins_the_gate_point() {
        for (point, extra, flags) in kinds() {
            let (home, db, id) = asked_task(&format!("f547-pt-{point}"), point, &extra);
            for other in ["dispatch", "accept", "irreversible"]
                .into_iter()
                .filter(|p| *p != point)
            {
                refused_as_changed(
                    &db,
                    id,
                    &format!("approve {id} {flags} --expect-point {other}"),
                );
            }
            assert_eq!(written(&db, id).0.status, TaskStatus::Blocked);
            let line = format!("approve {id} --expect-point {point} {flags}");
            let (code, out, err) = run_args(&db, &a(), &line);
            assert_eq!(code, ExitCode::Clean, "{point}: {err}");
            assert_eq!(out, format!("approved task {id} ({point}) — re-queued\n"));
            let _ = fs::remove_dir_all(&home);
        }
        let cases = [
            (
                "approve 1 --expect-point dispatch".to_string(),
                "--expect-point requires --expect-request",
            ),
            (
                format!("approve 1 --expect-request {D1} --expect-point Dispatch"),
                "--expect-point must be dispatch, accept or irreversible",
            ),
            (
                format!("approve 1 --expect-request {D1} --expect-point gate"),
                "--expect-point must be dispatch, accept or irreversible",
            ),
            (
                format!("approve 1 --expect-request {D1} --expect-point"),
                "--expect-point requires a value",
            ),
            (
                format!(
                    "approve 1 --expect-request {D1} --expect-point accept --expect-point accept"
                ),
                "duplicate flag --expect-point",
            ),
            (
                "deny 1 --expect-point accept".to_string(),
                "unknown tasks flag",
            ),
            (
                "cancel 1 --expect-point accept".to_string(),
                "unknown tasks flag",
            ),
        ];
        for (line, want) in &cases {
            assert_eq!(parse(line).unwrap_err(), *want, "{line}");
        }
        // A point that only looks like one is refused like any other.
        for odd in [
            "\u{200b}",
            "\u{202e}",
            "\u{ad}",
            "\0",
            "\u{e0061}",
            "\u{600}",
        ] {
            let line = format!("approve 1 --expect-request {D1} --expect-point accept{odd}");
            let want = "--expect-point must be dispatch, accept or irreversible";
            assert_eq!(parse(&line).unwrap_err(), want, "{odd:?}");
        }
        let named = parse(&format!(
            "approve 1 --expect-point accept --expect-request {D1}"
        ));
        assert!(matches!(
            named.unwrap().command,
            Command::Approve { expect_point: Some(p), .. } if p == "accept"
        ));
    }

    #[test]
    fn expect_values_are_validated() {
        let digest = sha('a');
        let request = "--expect-request must be 32 lowercase hex characters";
        let sha_msg = "--expect-sha must be 64 lowercase hex characters";
        let cases = [
            (format!("approve 1 --expect-request {}", &D1[..31]), request),
            (format!("approve 1 --expect-request {D1}0"), request),
            (
                format!("approve 1 --expect-request {}", D1.to_uppercase()),
                request,
            ),
            (
                format!("approve 1 --expect-request {}g", &D1[..31]),
                request,
            ),
            (
                format!("approve 1 --expect-request {}é", &D1[..30]),
                request,
            ),
            ("approve 1 --expect-request d-1".to_string(), request),
            (
                "approve 1 --expect-request".to_string(),
                "--expect-request requires a value",
            ),
            (
                format!(
                    "approve 1 --expect-request {D1} --expect-sha {}",
                    &digest[..63]
                ),
                sha_msg,
            ),
            (
                format!("approve 1 --expect-request {D1} --expect-sha {digest}0"),
                sha_msg,
            ),
            (
                format!(
                    "approve 1 --expect-request {D1} --expect-sha {}",
                    digest.to_uppercase()
                ),
                sha_msg,
            ),
            (
                format!(
                    "approve 1 --expect-request {D1} --expect-sha {}z",
                    &digest[..63]
                ),
                sha_msg,
            ),
            (
                format!("approve 1 --expect-request {D1} --expect-sha"),
                "--expect-sha requires a value",
            ),
            (
                format!("approve 1 --expect-sha {digest}"),
                "--expect-sha requires --expect-request",
            ),
            (
                format!("approve 1 --expect-request {D1} --expect-request {D2}"),
                "duplicate flag --expect-request",
            ),
            (
                format!(
                    "approve 1 --expect-request {D1} --expect-sha {digest} --expect-sha {digest}"
                ),
                "duplicate flag --expect-sha",
            ),
        ];
        for (line, want) in &cases {
            assert_eq!(parse(line).unwrap_err(), *want, "{line}");
        }
        // Characters that look like hex or do not show are refused like any other.
        for odd in [
            "\u{200b}",
            "\u{202e}",
            "\u{ad}",
            "\0",
            "\u{e0061}",
            "\u{600}",
            "\u{605}",
            "\u{ff41}",
            "\u{ff11}",
            "\u{1b}",
            "A",
            " ",
            "-",
        ] {
            let args = |flag: &str, value: String| {
                let words = ["approve", "1", "--expect-request", D1, flag, &value];
                let n = if flag.is_empty() { 4 } else { 6 };
                TasksOptions::parse(&words[..n].iter().map(|w| w.to_string()).collect::<Vec<_>>())
            };
            let swap = |hex: &str| format!("{}{odd}", &hex[..hex.len() - odd.len().min(1)]);
            let words = [
                "approve".to_string(),
                "1".into(),
                "--expect-request".into(),
                swap(D1),
            ];
            assert_eq!(TasksOptions::parse(&words).unwrap_err(), request, "{odd:?}");
            let words = [words[..3].to_vec(), vec![format!("{D1}{odd}")]].concat();
            assert_eq!(TasksOptions::parse(&words).unwrap_err(), request, "{odd:?}");
            assert_eq!(
                args("--expect-sha", swap(&digest)).unwrap_err(),
                sha_msg,
                "{odd:?}"
            );
            assert!(args("", String::new()).is_ok());
        }
        // Only `approve` takes them: the other commands refuse both as unknown flags.
        for command in ["deny 1", "cancel 1", "show 1", "list"] {
            for flag in [
                format!("--expect-request {D1}"),
                format!("--expect-sha {digest}"),
            ] {
                let line = format!("{command} {flag}");
                assert_eq!(parse(&line).unwrap_err(), "unknown tasks flag", "{line}");
            }
        }
        let expect = |line: &str| match parse(line).unwrap().command {
            Command::Approve { expect, .. } => expect,
            other => panic!("{other:?}"),
        };
        assert_eq!(expect("approve 1 --repeat --actor a"), None);
        assert_eq!(
            expect(&format!("approve 1 --expect-request {D1}")),
            Some((D1.to_string(), None))
        );
        assert_eq!(
            expect(&format!(
                "approve --expect-sha {digest} 1 --expect-request {D1}"
            )),
            Some((D1.to_string(), Some(digest.clone())))
        );
    }

    /// A deny on a real store with the new flags is a usage error and writes nothing.
    #[test]
    fn deny_refuses_the_expect_flags() {
        let (home, db, id) = asked_task("f527-deny", "dispatch", &json!({}));
        let before = written(&db, id);
        let args =
            |line: String| -> Vec<String> { line.split_whitespace().map(String::from).collect() };
        for flags in [
            format!("--expect-request {D1}"),
            format!("--expect-sha {}", sha('a')),
        ] {
            let parsed = TasksOptions::parse(&args(format!("deny {id} {flags}")));
            assert_eq!(parsed.unwrap_err(), "unknown tasks flag");
        }
        assert_eq!(written(&db, id), before);
        // Deny without them works as before on the same store.
        let (code, out, _) = run_args(&db, &a(), &format!("deny {id}"));
        assert_eq!(
            (code, out),
            (
                ExitCode::Clean,
                format!("denied task {id} (dispatch) — re-queued\n")
            )
        );
        let _ = fs::remove_dir_all(&home);
    }

    /// After an approval the names of that request still answer `already re-queued`; the
    /// names of any other request never report success, whatever the task did since.
    #[test]
    fn expect_after_an_approval_names_one_request_only() {
        let (home, db, id) = asked_task("f527-idem", "dispatch", &json!({}));
        let (code, _, err) = run_args(&db, &a(), &format!("approve {id}"));
        assert_eq!(code, ExitCode::Clean, "{err}");
        // Approved for D1 and queued: D2 is refused, D1 is the idempotent answer.
        refused_as_changed(&db, id, &format!("approve {id} --expect-request {D2}"));
        let before = written(&db, id);
        let (code, out, _) = run_args(&db, &a(), &format!("approve {id} --expect-request {D1}"));
        assert_eq!(code, ExitCode::Clean);
        assert_eq!(
            out,
            format!("approved task {id} (dispatch) — already re-queued\n")
        );
        assert_eq!(written(&db, id), before);
        // The task runs again and blocks on a new request D2: the names of D1 are stale.
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        let mut l = Ledger::new(&mut conn, &SystemClock);
        let lease = l
            .lease_next(&a(), "q", "worker:b", 600_000)
            .unwrap()
            .unwrap()
            .lease;
        l.start(&lease).unwrap();
        l.block(&lease, &gate_reason("dispatch", D2)).unwrap();
        drop(conn);
        ask(&db, id, "dispatch", D2, &json!({}));
        refused_as_changed(&db, id, &format!("approve {id} --expect-request {D1}"));
        assert_eq!(written(&db, id).0.status, TaskStatus::Blocked);
        assert_eq!(gate_events(&db, id).len(), 1, "only the first approval");
        // A leased or finished task is refused as before, with the flags too.
        let (code, out, _) = run_args(&db, &a(), &format!("approve {id} --expect-request {D2}"));
        assert_eq!((code, out.contains("re-queued")), (ExitCode::Clean, true));
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        let mut l = Ledger::new(&mut conn, &SystemClock);
        l.lease_next(&a(), "q", "worker:b", 600_000)
            .unwrap()
            .unwrap();
        drop(conn);
        let before = written(&db, id);
        let (code, out, err) = run_args(&db, &a(), &format!("approve {id} --expect-request {D2}"));
        assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""));
        assert!(err.contains("not blocked on a gate approval"), "{err}");
        assert_eq!(written(&db, id), before);
        let _ = fs::remove_dir_all(&home);
    }

    /// The store moves the task to another request right after the human event is written
    /// (a trigger stands in for the other session): the pinned approve does not re-queue it.
    /// Without the flags the same store re-queues, as on main. Every block kind, and the
    /// names with the other flags of `approve` too (chela#535): none of them drops the pin.
    #[test]
    fn a_block_that_moves_on_is_not_requeued_by_a_pinned_approve() {
        let cases = kinds().into_iter().flat_map(|(point, extra, named)| {
            let also = format!(" {named} --repeat --all-cwd");
            [format!(" {named}"), also, String::new()].map(|flags| (point, extra.clone(), flags))
        });
        for (n, (point, extra, flags)) in cases.enumerate() {
            let pinned = !flags.is_empty();
            let (home, db, id) = asked_task(&format!("f527-move-{n}"), point, &extra);
            ask(&db, id, point, D2, &extra);
            let moved = gate_reason(point, D2);
            let trigger = format!(
                "CREATE TRIGGER moves_on AFTER INSERT ON ledger_events \
                 WHEN NEW.idempotency_key LIKE 'gate:human:%' \
                 BEGIN UPDATE ledger_tasks SET reason='{moved}' WHERE id=NEW.task_id; END"
            );
            rusqlite::Connection::open(&db)
                .unwrap()
                .execute_batch(&trigger)
                .unwrap();
            let before = written(&db, id).1;
            let (code, out, err) = run_args(&db, &a(), &format!("approve {id}{flags}"));
            let (row, mut after) = written(&db, id);
            assert_eq!(
                row.reason.as_deref(),
                Some(moved.as_str()),
                "the trigger ran"
            );
            if pinned {
                // Not the refusal that wrote nothing: its own line, and the ledger holds
                // exactly one new row, the allow for the request that was named.
                assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""));
                assert_eq!(err, moved_on_line(id), "{point}{flags}");
                assert_eq!(row.status, TaskStatus::Blocked, "{point}{flags}");
                assert_eq!(transition_names(&db, id).last().unwrap(), "blocked");
                let new = after.pop().unwrap().1;
                assert_eq!(after, before, "one new row");
                assert!(
                    new.starts_with(&format!("gate:human:{point}:{D1}|"))
                        && new.ends_with("|blocked"),
                    "{new}"
                );
                let events = gate_events(&db, id);
                assert_eq!(events.len(), 1);
                let p: Value = serde_json::from_str(&events[0].2).unwrap();
                assert_eq!(
                    (&p["decision"], &p["approves_dispatch_id"]),
                    (&json!("allow"), &json!(D1))
                );
            } else {
                assert_eq!(code, ExitCode::Clean, "{point}: {err}");
                assert_eq!(row.status, TaskStatus::Queued, "{point}");
            }
            let _ = fs::remove_dir_all(&home);
        }
    }

    /// The block moves on between approve's reads and its first write: another connection
    /// holds the write lock with the move not yet committed, so approve reads the old block
    /// and waits for the lock. No event is written and the task stays blocked. (A run slow
    /// enough to read after the commit, or to give up on the lock, is refused as well.)
    #[test]
    fn a_block_that_moves_on_before_the_event_is_not_approved() {
        let cwd = a();
        let (home, db, id) = asked_task("f527-hold", "dispatch", &json!({}));
        ask(&db, id, "dispatch", D2, &json!({}));
        let (before, moved) = (written(&db, id), gate_reason("dispatch", D2));
        let holder = rusqlite::Connection::open(&db).unwrap();
        holder.execute_batch("BEGIN IMMEDIATE").unwrap();
        let sql = "UPDATE ledger_tasks SET reason=?1 WHERE id=?2";
        holder.execute(sql, rusqlite::params![moved, id]).unwrap();
        let line = format!("approve {id} --expect-request {D1}");
        let (code, out, err) = std::thread::scope(|s| {
            let approve = s.spawn(|| run_args(&db, &cwd, &line));
            std::thread::sleep(std::time::Duration::from_millis(750));
            holder.execute_batch("COMMIT").unwrap();
            approve.join().unwrap()
        });
        assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""), "{err}");
        let lost_the_lock = err.contains("database is locked");
        assert!(
            err.contains("the request changed") || lost_the_lock,
            "{err}"
        );
        let after = written(&db, id);
        assert_eq!(after.1, before.1, "no event was written");
        assert_eq!(after.0.status, TaskStatus::Blocked);
        assert_eq!(after.0.reason.as_deref(), Some(moved.as_str()));
        let _ = fs::remove_dir_all(&home);
    }

    /// Without the flags a task that left `blocked` right after the event keeps main's
    /// answer (the ledger's own error), not the new line; with them it is refused too.
    #[test]
    fn a_task_leased_after_the_event_keeps_the_old_answer_without_the_flags() {
        for flags in ["", " --expect-request 0123456789abcdef0123456789abcdef"] {
            let (home, db, id) = asked_task("f527-leased", "dispatch", &json!({}));
            let trigger = "CREATE TRIGGER leases AFTER INSERT ON ledger_events \
                 WHEN NEW.idempotency_key LIKE 'gate:human:%' \
                 BEGIN UPDATE ledger_tasks SET status='leased' WHERE id=NEW.task_id; END";
            rusqlite::Connection::open(&db)
                .unwrap()
                .execute_batch(trigger)
                .unwrap();
            let (code, out, err) = run_args(&db, &a(), &format!("approve {id}{flags}"));
            assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""), "{flags}");
            let old = "chela tasks: could not unblock the task: ledger: cannot move a task from leased to queued; the verdict is saved\n";
            if flags.is_empty() {
                assert_eq!(err, old);
            } else {
                assert!(
                    err.starts_with("chela tasks: could not unblock the task: "),
                    "{err}"
                );
            }
            assert_eq!(written(&db, id).0.status, TaskStatus::Leased);
            let _ = fs::remove_dir_all(&home);
        }
    }

    /// A verdict recorded without its transition (a run that stopped in between) is finished
    /// by the pinned approve too: no second event, the task re-queued.
    #[test]
    fn a_pinned_approve_finishes_a_recorded_verdict() {
        let (home, db, id) = asked_task("f527-finish", "dispatch", &json!({}));
        let human = json!({"point": "dispatch", "decision": "allow", "human": true,
            "approves_dispatch_id": D1, "task_id": id});
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        let key = format!("gate:human:dispatch:{D1}");
        Ledger::new(&mut conn, &SystemClock)
            .append_event(
                id,
                EventKind::GateDecision,
                &human.to_string(),
                Some(D1),
                &key,
                "human:a",
            )
            .unwrap();
        drop(conn);
        let (code, out, err) = run_args(&db, &a(), &format!("approve {id} --expect-request {D1}"));
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(out, format!("approved task {id} (dispatch) — re-queued\n"));
        assert_eq!(gate_events(&db, id).len(), 1);
        assert_eq!(written(&db, id).0.status, TaskStatus::Queued);
        let _ = fs::remove_dir_all(&home);
    }

    /// Exit code, stdout and stderr of one run.
    type Answer = (ExitCode, String, String);
    /// The check of one round of `approve_while_a_move_is_held`: store, task id, the approve's
    /// answer and the event rows from before it; true when the approve read the old row.
    type HeldCheck<'a> = dyn Fn(&Path, i64, Answer, Vec<(i64, String)>) -> bool + 'a;

    /// The cases of the lock tests (chela#535): each block kind with the flags that name its
    /// request, alone and with the other flags of `approve` that could switch the pin off.
    fn pinned_cases() -> Vec<(&'static str, Value, String)> {
        let with = |also: &'static str| {
            kinds().map(|(point, extra, named)| (point, extra, format!("{named}{also}")))
        };
        [with(""), with(" --repeat --all-cwd")].concat()
    }

    /// One store per round: `line` runs while another connection holds the write lock with
    /// the task row changed by `moved` (the `SET` of an `UPDATE`) and not yet committed, so
    /// the approve reads the old row and then waits for the lock at its first write.
    /// `check` runs on every round and answers whether the approve did read the old row,
    /// which shows in its answer. The lock is held longer round by round until one did, so
    /// a round that proves less is never taken for the proof, and a run where none did fails.
    fn approve_while_a_move_is_held(
        name: &str,
        (point, extra): (&str, &Value),
        seed: &dyn Fn(&Path, i64),
        moved: &str,
        line: &str,
        check: &HeldCheck,
    ) {
        let cwd = a();
        for hold_ms in [0, 2, 10, 50, 250, 1000, 3000] {
            let (home, db, id) = asked_task(&format!("{name}-{hold_ms}"), point, extra);
            seed(&db, id);
            let before = written(&db, id).1;
            let holder = rusqlite::Connection::open(&db).unwrap();
            holder.execute_batch("BEGIN IMMEDIATE").unwrap();
            let sql = format!("UPDATE ledger_tasks SET {moved} WHERE id=?1");
            assert_eq!(holder.execute(&sql, [id]).unwrap(), 1);
            let line = format!("approve {id} {line}");
            let (started, has_started) = std::sync::mpsc::channel();
            let answer = std::thread::scope(|s| {
                let approve = s.spawn(|| {
                    started.send(()).unwrap();
                    run_args(&db, &cwd, &line)
                });
                has_started.recv().unwrap();
                std::thread::sleep(std::time::Duration::from_millis(hold_ms));
                holder.execute_batch("COMMIT").unwrap();
                approve.join().unwrap()
            });
            let read_the_old_row = check(&db, id, answer, before);
            let _ = fs::remove_dir_all(&home);
            if read_the_old_row {
                return;
            }
        }
        panic!("{name}: no round where the approve read the row before the move was committed");
    }

    /// The pin on the append, against a real lock. The task leaves `blocked` with its reason
    /// kept (a cancel), or keeps `blocked` with another reason, between the approve's reads
    /// and its event: no event is written either way. An approve that read the row only after
    /// the move answers `not blocked on a gate approval`, which tells the two orders apart.
    #[test]
    fn a_pinned_approve_that_waited_for_the_lock_writes_no_event() {
        let moves = [
            ("f527-held-status", "status='cancelled'"),
            ("f527-held-reason", "reason='awaiting_review'"),
        ];
        for (n, (point, extra, line)) in pinned_cases().into_iter().enumerate() {
            for (name, moved) in moves {
                let name = &format!("{name}-{n}");
                let kind = (point, &extra);
                let seed = |_: &Path, _| {};
                approve_while_a_move_is_held(
                    name,
                    kind,
                    &seed,
                    moved,
                    &line,
                    &|db, id, got, before| {
                        let (code, out, err) = got;
                        assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""), "{err}");
                        let (row, after) = written(db, id);
                        assert_eq!(after, before, "{name}: an event was written: {err}");
                        assert_ne!(row.status, TaskStatus::Queued, "{name}");
                        let late =
                            format!("chela tasks: task {id} is not blocked on a gate approval\n");
                        assert!(err == changed_line(id) || err == late, "{name}: {err}");
                        err == changed_line(id)
                    },
                );
            }
        }
    }

    /// The pin on the idempotent path (chela#527 review): the task is approved for D1 and
    /// queued when the approve reads it, and blocked on D2 by the time the approve takes the
    /// lock for its re-queue. The D2 block is not re-queued and nothing is written; the
    /// answer says the allow for D1 is recorded. Read after the move, it is the plain refusal.
    #[test]
    fn a_pinned_approve_of_a_queued_task_does_not_requeue_a_later_block() {
        for (n, (point, extra, line)) in pinned_cases().into_iter().enumerate() {
            let moved = format!("status='blocked', reason='{}'", gate_reason(point, D2));
            let seed = |db: &Path, id: i64| {
                let (code, _, err) = run_args(db, &a(), &format!("approve {id}"));
                assert_eq!(code, ExitCode::Clean, "{err}");
                assert_eq!(written(db, id).0.status, TaskStatus::Queued);
                ask(db, id, point, D2, &extra);
            };
            approve_while_a_move_is_held(
                &format!("f527-held-idem-{n}"),
                (point, &extra),
                &seed,
                &moved,
                &line,
                &|db, id, got, before| {
                    let (code, out, err) = got;
                    assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""), "{err}");
                    let (row, after) = written(db, id);
                    assert_eq!(after, before, "{line}: nothing is written: {err}");
                    assert_eq!(row.status, TaskStatus::Blocked, "{line}: {err}");
                    assert_eq!(row.reason, Some(gate_reason(point, D2)));
                    assert!(err == moved_on_line(id) || err == changed_line(id), "{err}");
                    err == moved_on_line(id)
                },
            );
        }
    }

    /// `--expect-sha` against a verdict that is already recorded: the digest of that allow is
    /// compared too. Two request rows for one point and dispatch id (the supervisor cannot
    /// write that; the second is put in under another key) where the allow carries the first
    /// row's digest and the latest row another: neither digest reports success.
    #[test]
    fn expect_sha_is_compared_with_the_recorded_allow() {
        let extra = push("git push origin topic", &sha('a'));
        let (home, db, id) = asked_task("f527-recorded", "irreversible", &extra);
        let named = |c| format!("approve {id} --expect-request {D1} --expect-sha {}", sha(c));
        let (code, _, err) = run_args(&db, &a(), &named('a'));
        assert_eq!(code, ExitCode::Clean, "{err}");
        let mut second = push("git push origin other", &sha('b'));
        for (key, value) in [
            ("point", "irreversible"),
            ("decision", "need_human"),
            ("dispatch_id", D1),
        ] {
            second[key] = json!(value);
        }
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        let key = format!("gate:irreversible:{D1}:again");
        Ledger::new(&mut conn, &SystemClock)
            .append_event(
                id,
                EventKind::GateDecision,
                &second.to_string(),
                Some(D1),
                &key,
                "supervisor",
            )
            .unwrap();
        assert_eq!(
            gate_request_of(&db, id),
            Value::Null,
            "queued: no request shown"
        );
        // Queued with the allow for digest a: b is the latest row's digest, not the allow's.
        refused_as_changed(&db, id, &named('b'));
        refused_as_changed(&db, id, &named('a'));
        // The same when the verdict is recorded and the task still blocked.
        conn.execute("UPDATE ledger_tasks SET status='blocked' WHERE id=?1", [id])
            .unwrap();
        assert_eq!(gate_request_of(&db, id)["command_sha256"], json!(sha('b')));
        refused_as_changed(&db, id, &named('b'));
        refused_as_changed(&db, id, &named('a'));
        assert_eq!(written(&db, id).0.status, TaskStatus::Blocked);
        assert_eq!(gate_events(&db, id).len(), 1);
        let _ = fs::remove_dir_all(&home);
    }

    /// Two approves at once, one naming the request and one naming another: whatever the
    /// order, the stale one writes nothing and exactly one allow, for the named request, exists.
    /// This is a test of the comparison (the task never moves under the stale ones); the pin
    /// is tested by the lock tests above and by the trigger test.
    #[test]
    fn concurrent_approves_record_only_the_named_request() {
        let cwd = a();
        for round in 0..6 {
            let extra = push("git push origin topic", &sha('a'));
            let (home, db, id) = asked_task(&format!("f527-race-{round}"), "irreversible", &extra);
            let gate = std::sync::Barrier::new(3);
            let run = |flags: String| {
                gate.wait();
                run_args(&db, &cwd, &format!("approve {id} {flags}"))
            };
            let good = format!("--expect-request {D1} --expect-sha {}", sha('a'));
            let stale = [
                format!("--expect-request {D2} --expect-sha {}", sha('a')),
                format!("--expect-request {D1} --expect-sha {}", sha('b')),
            ];
            let (named, first, second) = std::thread::scope(|s| {
                let named = s.spawn(|| run(good.clone()));
                let first = s.spawn(|| run(stale[0].clone()));
                let second = s.spawn(|| run(stale[1].clone()));
                (
                    named.join().unwrap(),
                    first.join().unwrap(),
                    second.join().unwrap(),
                )
            });
            assert_eq!(named.0, ExitCode::Clean, "round {round}: {}", named.2);
            for (code, out, err) in [first, second] {
                assert_eq!(
                    (code, out.as_str()),
                    (ExitCode::TaskFailed, ""),
                    "round {round}"
                );
                assert!(err.contains("the request changed"), "round {round}: {err}");
            }
            let events = gate_events(&db, id);
            assert_eq!(events.len(), 1, "round {round}");
            assert_eq!(events[0].0, format!("gate:human:irreversible:{D1}"));
            let p: Value = serde_json::from_str(&events[0].2).unwrap();
            assert_eq!(p["command_sha256"], json!(sha('a')), "round {round}");
            assert_eq!(transition_names(&db, id).last().unwrap(), "queued");
            let _ = fs::remove_dir_all(&home);
        }
    }

    #[test]
    fn expect_keeps_the_cwd_scope_and_the_repeat_guard() {
        let extra = push("git push origin topic", &sha('a'));
        let (home, db, id) = asked_task("f527-scope", "irreversible", &extra);
        let flags = format!("--expect-request {D1} --expect-sha {}", sha('a'));
        let before = written(&db, id);
        let (code, _, err) = run_args(&db, &cdir("cwd-b"), &format!("approve {id} {flags}"));
        assert_eq!(code, ExitCode::TaskFailed);
        assert!(err.contains("no such task in this cwd"), "{err}");
        assert_eq!(written(&db, id), before);
        // A repeat request: the names match, and `--repeat` is still required.
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        let mut l = Ledger::new(&mut conn, &SystemClock);
        let mut append = |dispatch: &str, kind, key: String, payload: Value| {
            l.append_event(
                id,
                kind,
                &payload.to_string(),
                Some(dispatch),
                &key,
                "supervisor",
            )
            .unwrap()
        };
        let ledger::Appended::Appended { id: event } = append(
            "d-old",
            EventKind::GateDecision,
            "gate:human:irreversible:d-old".into(),
            json!({"human": true, "point": "irreversible", "decision": "allow",
                "approves_dispatch_id": "d-old", "tool": "bash", "action": "git_push",
                "command_sha256": sha('a')}),
        ) else {
            panic!("new approval")
        };
        append(
            "d-used",
            EventKind::GateDecision,
            "gate:irreversible_grant:d-used".into(),
            json!({"point": "irreversible_grant", "decision": "allow",
                "consumed_human_event": event, "approves_dispatch_id": "d-old"}),
        );
        append(
            "d-used",
            EventKind::DispatchStarted,
            "dispatch_started:d-used".into(),
            json!({"dispatch_id": "d-used"}),
        );
        drop(conn);
        let view = json_of(&db, &format!("show {id} --json"));
        assert_eq!(view["gate_request"]["repeat"], json!(true));
        assert_eq!(view["irreversible_repeat"], json!(true));
        let before = written(&db, id);
        let (code, _, err) = run_args(&db, &a(), &format!("approve {id} {flags}"));
        assert_eq!(code, ExitCode::TaskFailed);
        assert!(err.contains("pass --repeat"), "{err}");
        assert_eq!(written(&db, id), before);
        let line = format!("approve {id} {flags} --repeat --all-cwd");
        let (code, out, err) = run_args(&db, &cdir("cwd-b"), &line);
        assert_eq!(code, ExitCode::Clean, "{err}");
        assert_eq!(
            out,
            format!("approved task {id} (irreversible) — re-queued\n")
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn show_json_gate_request_for_each_block_kind() {
        let base = json!({"point": "", "dispatch_id": D1, "reason": "rule says ask",
            "by": "file", "repeat": false});
        for (point, extra, flags) in kinds() {
            let (home, db, id) = asked_task(&format!("f527-json-{point}"), point, &extra);
            let mut want = base.clone();
            want["point"] = json!(point);
            if point == "irreversible" {
                for (key, value) in [
                    ("tool", json!("bash")),
                    ("action", json!("git_push")),
                    ("command", json!("git push origin topic")),
                    ("approvable", json!(true)),
                    ("command_sha256", json!(sha('a'))),
                ] {
                    want[key] = value;
                }
            }
            let before = written(&db, id);
            assert_eq!(gate_request_of(&db, id), want, "{point}");
            assert_eq!(written(&db, id), before, "show writes nothing");
            // The other views do not carry it.
            let list = json_of(&db, "list --json");
            assert!(list[0].get("gate_request").is_none() && list[0]["id"] == id);
            let plain = ok(&db, &format!("show {id}"));
            assert!(!plain.contains("gate_request") && !plain.contains("rule says ask"));
            // What the JSON names is what approve accepts; afterwards the field is gone.
            let (code, _, err) = run_args(&db, &a(), &format!("approve {id} {flags}"));
            assert_eq!(code, ExitCode::Clean, "{point}: {err}");
            let view = json_of(&db, &format!("show {id} --json"));
            assert!(view.get("gate_request").is_none(), "{point}: {view}");
            let _ = fs::remove_dir_all(&home);
        }
        // A block no supervisor row asked for has no request to show.
        let (home, db, id) = blocked_with(
            "f527-json-forged",
            &a(),
            &gate_reason("dispatch", D1),
            false,
        );
        let view = json_of(&db, &format!("show {id} --json"));
        assert!(view.get("gate_request").is_none(), "{view}");
        let _ = fs::remove_dir_all(&home);
    }

    /// The object is a fixed list of keys: nothing else of the payload gets out, whatever
    /// the row carries.
    #[test]
    fn show_json_gate_request_is_a_fixed_list_of_keys() {
        let keys = |v: &Value| -> Vec<String> { v.as_object().unwrap().keys().cloned().collect() };
        let common = ["by", "dispatch_id", "point", "reason", "repeat"];
        let extra_noise = json!({
            "consumed_human_event": 7, "retained_result": true, "gate_decision": "need_human",
            "invalid_irreversible_request": true, "retained_accept_dispatch_id": "x",
            "approves_dispatch_id": "x", "human": false, "spec": "payload-marker",
            "env": {"TOKEN": "payload-marker"}, "stdout": "payload-marker", "zzz": "payload-marker",
        });
        for (point, extra, _) in kinds() {
            let mut extra = extra.clone();
            for (key, value) in extra_noise.as_object().unwrap() {
                extra[key] = value.clone();
            }
            if point != "irreversible" {
                // Irreversible-only fields on another point stay in the store.
                for (key, value) in push("payload-marker", &sha('c')).as_object().unwrap() {
                    extra[key] = value.clone();
                }
            }
            let (home, db, id) = asked_task(&format!("f527-keys-{point}"), point, &extra);
            let out = ok(&db, &format!("show {id} --json"));
            let got = serde_json::from_str::<Value>(&out).unwrap()["gate_request"].clone();
            let mut want: Vec<&str> = common.to_vec();
            if point == "irreversible" {
                want.extend(["action", "approvable", "command", "command_sha256", "tool"]);
                want.sort_unstable();
            }
            assert_eq!(keys(&got), want, "{point}");
            assert!(!out.contains("payload-marker"), "{point}: {out}");
            let _ = fs::remove_dir_all(&home);
        }
        // Not approvable: the reason replaces the digest, and no other key appears.
        let mut extra = push("git push origin topic", &sha('a'));
        extra["approvable"] = json!(false);
        extra["unapprovable_reason"] = json!("unproven");
        let (home, db, id) = asked_task("f527-keys-no", "irreversible", &extra);
        let got = gate_request_of(&db, id);
        let want = [
            "action",
            "approvable",
            "by",
            "command",
            "dispatch_id",
            "point",
            "reason",
            "repeat",
            "tool",
            "unapprovable_reason",
        ];
        assert_eq!(keys(&got), want);
        assert_eq!(
            (&got["approvable"], &got["unapprovable_reason"]),
            (&json!(false), &json!("unproven"))
        );
        let _ = fs::remove_dir_all(&home);
    }

    /// Hostile and awkward stored text: the output is one line of valid JSON, each string is
    /// the stored value as the redactor shows it, and a command the redactor changes is
    /// not approvable and carries no digest.
    #[test]
    fn show_json_gate_request_survives_hostile_values() {
        let mut known = std::collections::HashMap::new();
        known.insert("TASKS_SECRET".to_string(), SECRET.to_string());
        let r = SecretRedactor::new(&known);
        let long = format!("git push origin \"q\" 'r' \\ {}", "ab ".repeat(200));
        let long = long[..512].trim_end().to_string() + "z";
        let long = format!("{:z<512}", long);
        assert_eq!(long.len(), 512);
        let cases = [
            ("quotes", long.as_str(), true),
            (
                "plain",
                "git push origin \"a b\" \\\\server\\share 'c'",
                true,
            ),
            ("ansi", "git push \u{1b}[31morigin\u{1b}[0m topic", false),
            ("control", "git push\torigin\r\ntopic\u{0}\u{7f}", false),
            ("bidi", "git push origin \u{202e}cipot\u{200b}\u{ad}", false),
            (
                "secret",
                "git push https://x:tasks-secret-value-p1b@host/r",
                false,
            ),
        ];
        for (name, command, verbatim) in cases {
            let mut extra = push(command, &sha('a'));
            extra["reason"] = json!(format!("ask \"{command}\" \\ \u{1b}[2J"));
            extra["by"] = json!("gate\u{7}\u{202e}\"id\"");
            extra["action"] = json!("git\u{1b}[1m_push");
            let (home, db, id) =
                asked_task(&format!("f527-hostile-{name}"), "irreversible", &extra);
            let out = ok(&db, &format!("show {id} --json"));
            assert_eq!(out.trim_end().lines().count(), 1, "{name}");
            assert!(
                !out.contains(SECRET) && !out.contains('\u{1b}'),
                "{name}: {out}"
            );
            let got = serde_json::from_str::<Value>(&out).unwrap()["gate_request"].clone();
            for key in ["reason", "by", "action", "command"] {
                let stored = extra[key].as_str().unwrap();
                assert_eq!(got[key], json!(r.one_line_safe(stored)), "{name} {key}");
            }
            assert_eq!(got["command"] == json!(command), verbatim, "{name}");
            assert_eq!(got["approvable"], json!(verbatim), "{name}");
            if verbatim {
                assert_eq!(got["command_sha256"], json!(sha('a')), "{name}");
            } else {
                assert!(got.get("command_sha256").is_none(), "{name}: {got}");
                let why = "command_not_safe_to_display_verbatim";
                assert_eq!(got["unapprovable_reason"], json!(why), "{name}");
                // Approve agrees with what the JSON said, with the names or without.
                let flags = format!("--expect-request {D1} --expect-sha {}", sha('a'));
                for flags in [flags.as_str(), ""] {
                    let before = written(&db, id);
                    let (code, _, err) = run_args(&db, &a(), &format!("approve {id} {flags}"));
                    assert_eq!(code, ExitCode::TaskFailed, "{name}");
                    assert!(err.contains("not approvable"), "{name}: {err}");
                    assert_eq!(written(&db, id), before, "{name}");
                }
            }
            let _ = fs::remove_dir_all(&home);
        }
        // Fields of the wrong type are shown as absent, never passed through.
        let extra = json!({"reason": {"x": "payload-marker"}, "by": ["payload-marker"], "tool": 7,
            "action": null, "command": {"c": "payload-marker"}, "approvable": "yes",
            "command_sha256": 5});
        let (home, db, id) = asked_task("f527-types", "irreversible", &extra);
        let out = ok(&db, &format!("show {id} --json"));
        assert!(!out.contains("payload-marker"), "{out}");
        let got = serde_json::from_str::<Value>(&out).unwrap()["gate_request"].clone();
        let null = Value::Null;
        for key in ["reason", "by", "tool", "action", "command"] {
            assert_eq!(got[key], null, "{key}");
        }
        assert_eq!(got["approvable"], json!(false));
        assert!(got.get("command_sha256").is_none(), "{got}");
        let _ = fs::remove_dir_all(&home);
    }

    /// Seeded random request rows (seed 0x527, 120 rows): whatever text a row carries, the
    /// object holds only the fixed keys, every string is the redactor's view of the stored
    /// one, no registered or pattern secret gets out, and a command the redactor changed is
    /// not approvable and has no digest.
    #[test]
    fn show_json_gate_request_random_rows_never_leak() {
        let mut known = std::collections::HashMap::new();
        known.insert("TASKS_SECRET".to_string(), SECRET.to_string());
        let r = SecretRedactor::new(&known);
        let token = ghp();
        let parts = [
            SECRET,
            token.as_str(),
            "\u{1b}[31m",
            "\u{202e}",
            "\u{200b}",
            "\u{ad}",
            "\0",
            "\n",
            "\r",
            "\t",
            "\u{e0061}",
            "\u{600}",
            "\u{605}",
            "\u{e9}",
            "\"",
            "\\",
            "'",
            " ",
            "  ",
            "git",
            "push",
            "origin",
            "topic",
            "--force",
            "=",
            ":",
            "/",
            "{",
            "}",
            "password=",
        ];
        let mut seed: u64 = 0x527;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let home = temp_home("f527-random");
        let db = home.join("sessions.db");
        let conn = rusqlite::Connection::open(&db).unwrap();
        chela_context::store::ensure_schema(&conn).unwrap();
        drop(conn);
        let allowed = [
            "action",
            "approvable",
            "by",
            "command",
            "command_sha256",
            "dispatch_id",
            "point",
            "reason",
            "repeat",
            "tool",
            "unapprovable_reason",
        ];
        let (mut rows, mut changed, mut masked, mut approvable) = (0, 0, 0, 0);
        for n in 0..120 {
            let text = |next: &mut dyn FnMut(usize) -> usize| {
                let words = 1 + next(6);
                (0..words)
                    .map(|_| parts[next(parts.len())])
                    .collect::<String>()
            };
            let mut extra = push(&text(&mut next), &sha('a'));
            for key in [
                "reason",
                "by",
                "tool",
                "action",
                "unapprovable_reason",
                "stdout",
            ] {
                extra[key] = json!(text(&mut next));
            }
            extra["approvable"] = json!(next(4) != 0);
            // Every second row keeps the one tool an approval is given for, so the random
            // rows reach the approvable arm as well.
            if next(2) == 0 {
                extra["tool"] = json!("bash");
            }
            let mut conn = rusqlite::Connection::open(&db).unwrap();
            let mut l = Ledger::new(&mut conn, &SystemClock);
            let id = sub(&mut l, &a(), &format!("key-{n}"), "{}");
            let lease = l
                .lease_next(&a(), "q", "worker:b", 600_000)
                .unwrap()
                .unwrap()
                .lease;
            l.block(&lease, &gate_reason("irreversible", D1)).unwrap();
            drop(conn);
            ask(&db, id, "irreversible", D1, &extra);
            let out = ok(&db, &format!("show {id} --json"));
            assert!(
                !out.contains(SECRET) && !out.contains(&token),
                "row {n}: {out}"
            );
            let got = serde_json::from_str::<Value>(&out).unwrap()["gate_request"].clone();
            for (key, value) in got.as_object().unwrap() {
                assert!(allowed.contains(&key.as_str()), "row {n}: {key}");
                if let (Some(shown), Some(stored)) = (value.as_str(), extra[key].as_str()) {
                    if key != "unapprovable_reason" && key != "command_sha256" {
                        assert_eq!(shown, r.one_line_safe(stored), "row {n} {key}");
                    }
                    masked += usize::from(stored.contains(SECRET) || stored.contains(&token));
                }
            }
            let verbatim = got["command"] == extra["command"];
            changed += usize::from(!verbatim);
            if !verbatim || extra["approvable"] != true || extra["tool"] != "bash" {
                assert_eq!(got["approvable"], json!(false), "row {n}");
                assert!(got.get("command_sha256").is_none(), "row {n}: {got}");
            } else {
                assert_eq!(got["approvable"], json!(true), "row {n}");
                assert_eq!(got["command_sha256"], json!(sha('a')), "row {n}");
                assert!(got.get("unapprovable_reason").is_none(), "row {n}: {got}");
                approvable += 1;
            }
            rows += 1;
        }
        // The generator did reach every side: rows with a changed command, masked secrets,
        // and rows that came out approvable with their digest.
        assert!(
            rows == 120 && changed > 30 && changed < 120 && masked > 30 && approvable > 8,
            "{changed} {masked} {approvable}"
        );
        let _ = fs::remove_dir_all(&home);
    }
}
