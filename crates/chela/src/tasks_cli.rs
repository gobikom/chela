//! `chela tasks list|show` — a read-only view of the task ledger (chela#1388 P1-b).
//!
//! Invariant T-RO: the store is opened read-only (never created, written or locked, no
//! `ensure_schema`); only tasks whose `cwd` equals the canonical current directory are shown
//! unless `--all-cwd`; `spec_json`/`result_json` appear only in `show`, and a lease token or
//! an event payload never; every printed string goes through the session redactor.
//! The current directory is `canonicalize`d; a failure keeps the raw path, with a stderr note.
//! Invariant T-RO-diag: every failure exits non-zero with a stderr line naming the step and the
//! (redacted) cause; none reads as "no tasks", "not found" or "no ledger".

use std::io::Write;
use std::path::{Path, PathBuf};

use chela_context::ledger::{self, ListFilter, TaskRow, TaskStatus};
use chela_context::redactor::SecretRedactor;
use chela_context::{open_read_only, SessionStore};
use chela_kernel::secrets::LoadedSecrets;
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
}

impl TasksOptions {
    /// Parse argv after the literal `tasks`.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let show = match args.first().map(String::as_str) {
            Some("list") => false,
            Some("show") => true,
            Some(_) => return Err("unknown tasks command".to_string()),
            None => return Err("tasks requires `list` or `show <id>`".to_string()),
        };
        let (mut status, mut batch_id, mut queue, mut limit) = (None, None, None, 50);
        let (mut id, mut all_cwd, mut json) = (None, false, false);
        let mut seen: Vec<&str> = Vec::new();
        let mut rest = args[1..].iter();
        while let Some(arg) = rest.next() {
            let flag = arg.as_str();
            if !flag.starts_with('-') {
                if !show || id.is_some() {
                    return Err("unexpected argument".to_string());
                }
                id = Some(
                    flag.parse::<i64>()
                        .map_err(|_| "task id must be an integer".to_string())?,
                );
                continue;
            }
            let takes_value =
                !show && matches!(flag, "--status" | "--batch" | "--queue" | "--limit");
            if !takes_value && !matches!(flag, "--all-cwd" | "--json") {
                return Err("unknown tasks flag".to_string());
            }
            if seen.contains(&flag) {
                return Err(format!("duplicate flag {flag}"));
            }
            seen.push(flag);
            match flag {
                "--all-cwd" => all_cwd = true,
                "--json" => json = true,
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
                        _ => {
                            limit = value
                                .parse::<u32>()
                                .ok()
                                .filter(|n| (1..=1000).contains(n))
                                .ok_or("limit must be an integer 1..=1000")?
                        }
                    }
                }
            }
        }
        let command = if show {
            Command::Show(id.ok_or("show requires a task id")?)
        } else {
            Command::List {
                status,
                batch_id,
                queue,
                limit,
            }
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
    let (path, mut err) = (SessionStore::default_path(), std::io::stderr());
    let r = redactor_or_pattern(chela_kernel::secrets::load_secrets(None), &mut err);
    let Some(cwd) = scope_cwd(std::env::current_dir(), options.all_cwd, &r, &mut err) else {
        return ExitCode::TaskFailed;
    };
    run_with(&options, &path, &cwd, &r, &mut std::io::stdout(), &mut err)
}

/// Registered secrets when loadable; else one fixed warning (never the loader's message, which
/// can quote a config line) and the pattern-only redactor.
fn redactor_or_pattern(
    loaded: Result<LoadedSecrets, String>,
    err: &mut dyn Write,
) -> SecretRedactor {
    loaded.map(|l| l.redactor).unwrap_or_else(|_| {
        let _ = writeln!(err, "chela tasks: could not load registered secrets; registered secrets will not be masked (pattern scrub only)");
        SecretRedactor::new(&std::collections::HashMap::new())
    })
}

/// The cwd scope. An unreadable cwd is an error (never an empty scope) unless `--all-cwd`, which
/// does not use it; a `canonicalize` failure keeps the raw path, with a note.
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
    let canonical = std::fs::canonicalize(&dir).unwrap_or_else(|e| {
        let msg = format!(
            "chela tasks: cannot canonicalize {} ({e}); scoping to the raw path",
            dir.display()
        );
        say(r, err, &msg);
        dir.clone()
    });
    Some(canonical.to_string_lossy().into_owned())
}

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

pub fn run_with(
    options: &TasksOptions,
    db_path: &Path,
    cwd: &str,
    redactor: &SecretRedactor,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let say = |err: &mut dyn Write, msg: &str| say(redactor, err, msg);
    if !db_path.is_file() {
        let msg = format!("chela tasks: no session store at {}", db_path.display());
        say(err, &msg);
        return ExitCode::TaskFailed;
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
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    let text = match ledger_tables(&db) {
        Ok([false, false]) => {
            let msg = format!("chela tasks: no task ledger in {}", db_path.display());
            say(err, &msg);
            match options.command {
                Command::List { .. } if options.json => Ok("[]".to_string()),
                Command::List { .. } => return ExitCode::Clean,
                Command::Show(_) => return ExitCode::TaskFailed,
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
            Command::Show(id) => match ledger::get(&db, *id) {
                Ok(Some(row)) if scope.as_ref().is_none_or(|c| *c == row.cwd) => {
                    show_text(&db, &row, options.json, redactor, now)
                }
                Ok(_) => {
                    say(err, "chela tasks: no such task in this cwd (use --all-cwd)");
                    return ExitCode::TaskFailed;
                }
                Err(e) => Err(e),
            },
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
    if json {
        let events: Vec<Value> = events
            .iter()
            .map(|e| {
                json!({
                    "id": e.id,
                    "kind": e.kind.as_deref().map(|k| r.one_line_safe(k)),
                    "from_status": e.from_status.map(TaskStatus::as_str),
                    "to_status": e.to_status.as_str(),
                    "attempt": e.attempt,
                    "actor": r.one_line_safe(&e.actor),
                    "detail": e.detail.as_deref().map(|d| r.one_line_safe(d)),
                    "dispatch_id": e.dispatch_id.as_deref().map(|d| r.one_line_safe(d)),
                    "at_ms": e.at_ms,
                })
            })
            .collect();
        return Ok(json!({ "task": task_json(t, r, true), "events": events }).to_string());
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
        format!("reason: {}", opt(r, &t.reason)),
        format!(
            "created: {} ago  updated: {} ago",
            age(now, t.created_ms),
            age(now, t.updated_ms)
        ),
        format!("spec: {}", r.one_line_safe(&t.spec_json)),
        format!("result: {}", opt(r, &t.result_json)),
        format!("events: {}", events.len()),
    ];
    for e in &events {
        let from = e.from_status.map_or("-", TaskStatus::as_str);
        lines.push(format!(
            "  {}  {}  {from}->{}  attempt {}  {}  {}  {} ago",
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
        "reason": o(&t.reason),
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

    /// A real, canonical directory: the ledger resolves every cwd (chela#112).
    fn cdir(name: &str) -> String {
        let dir = std::env::temp_dir().join("chela-tasks-cwd").join(name);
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
            (ok, String::new(), want.clone())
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
    fn canonicalize_fallback_noted() {
        let gone = temp_home("gone").join("gone");
        let (got, note) = scope(Ok(gone.clone()), false);
        assert_eq!(got.as_deref(), Some(&*gone.to_string_lossy()));
        assert!(
            note.starts_with("chela tasks: cannot canonicalize ")
                && note.ends_with("; scoping to the raw path\n"),
            "{note}"
        );
    }

    #[test]
    fn cwd_error_is_reported() {
        let gone = || Err(std::io::Error::other("cwd-gone"));
        let want = "chela tasks: cannot read the current directory: cwd-gone\n".to_string();
        assert_eq!(scope(gone(), false), (None, want));
        assert_eq!(scope(gone(), true), (Some(String::new()), String::new()));
    }

    #[test]
    fn secrets_warning_prefix() {
        let mut err = Vec::new();
        let r = redactor_or_pattern(Err("line 3: KEY=raw-config-text".into()), &mut err);
        let err = String::from_utf8(err).unwrap();
        assert!(
            r.is_empty() && err.starts_with("chela tasks: ") && !err.contains("raw-config-text"),
            "{err}"
        );
        assert!(
            err.contains("registered secrets will not be masked"),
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
}
