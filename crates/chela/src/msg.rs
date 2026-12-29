//! `chela msg send|list|show|cancel` — the operator mailbox CLI (chela#43 P2-c1).
//!
//! Invariant MSG-CLI: `list` and `show` open the store read-only (no write, create, lock or
//! sidecar). Without `--all-cwd` only rows sent from the canonical cwd, or addressed to a
//! session of it (any stored spelling `send` accepts as it, chela#166 99.SL1), are visible,
//! filtered before `LIMIT`; a hidden id reads exactly as an absent
//! one, for `cancel` too (and it changes nothing). A body is printed only by `show`, redacted.
//! `send` and `cancel` go only through
//! `mailbox::send` / `mailbox::cancel_in`. Every failure exits non-zero naming its step and its
//! redacted cause; none reads as "no mail".

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use chela_context::ledger::{self, CanonCwd, LedgerClock, SystemClock};
use chela_context::mailbox::{self, Listed, MailState, MailStore, NewMail};
use chela_context::redactor::SecretRedactor;
use chela_context::{open_read_only, SessionStore};
use chela_transport::ExitCode;
use serde_json::{json, Value};

const CANCELLED: &str =
    "cancelled; if a running session already pulled it, the model may have seen it";
const ID: &str = "message id must be an integer";
const STATES: &str = "unknown state (pending|delivered|cancelled|poisoned)";
const HIDDEN: &str = "chela msg: no such message in this cwd (use --all-cwd)";
/// With `--all-cwd` nothing is hidden by the cwd rule, so the id is simply absent.
const ABSENT: &str = "chela msg: no such message";
/// A scoped command or a `send` without a resolved cwd: [`resolve_cwd`] never allows it, and
/// none falls back to every cwd or to "" (chela#162 151.3).
const NO_CWD: &str = "chela msg: the current directory was not resolved";

#[derive(Debug, PartialEq)]
pub struct MsgOptions {
    command: Command,
    all_cwd: bool,
    json: bool,
}

#[derive(Debug, PartialEq)]
enum Command {
    Send(SendArgs),
    /// `--state` (`--pending`), `--limit`.
    List(Option<MailState>, u32),
    Show(i64),
    Cancel(i64),
}

/// `send`'s four strings, by name: `to`, `--from`, `--key`, body (`None` reads stdin: `-`).
#[derive(Debug, PartialEq)]
struct SendArgs {
    to: String,
    from: Option<String>,
    key: Option<String>,
    body: Option<String>,
}

impl MsgOptions {
    /// Parse argv after the literal `msg`.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let cmd = args.first().map_or("", String::as_str);
        let (flags, values): (&[&str], &[&str]) = match cmd {
            "send" => (&["--all-cwd"], &["--to", "--from", "--key"]),
            "list" => (
                &["--all-cwd", "--json", "--pending"],
                &["--state", "--limit"],
            ),
            "show" => (&["--all-cwd", "--json"], &[]),
            "cancel" => (&["--all-cwd"], &[]),
            "" => return Err("msg requires `send`, `list`, `show <id>` or `cancel <id>`".into()),
            _ => return Err("unknown msg command".into()),
        };
        let (mut seen, mut got, mut pos) = (Vec::new(), Vec::new(), Vec::new());
        let mut rest = args[1..].iter();
        let usable = |v: &&String| !(v.is_empty() || v.starts_with("--"));
        while let Some(arg) = rest.next() {
            let flag = arg.as_str();
            if flag == "-" || !flag.starts_with('-') {
                pos.push(arg.clone());
                continue;
            }
            if !flags.contains(&flag) && !values.contains(&flag) {
                return Err("unknown msg flag".into());
            }
            if seen.contains(&flag) {
                return Err(format!("duplicate flag {flag}"));
            }
            seen.push(flag);
            if values.contains(&flag) {
                let v = rest.next().filter(usable);
                got.push((flag, v.ok_or(format!("{flag} requires a value"))?));
            }
        }
        let value = |name| got.iter().find(|g| g.0 == name).map(|g| g.1.clone());
        let id = |pos: &[String]| match pos {
            [one] => one.parse().map_err(|_| ID.into()),
            [] => Err(format!("{cmd} requires a message id")),
            _ => Err("unexpected argument".to_string()),
        };
        let command = match (cmd, pos.as_slice()) {
            ("send", [body]) => {
                let to = value("--to").ok_or("send requires --to <session-id>")?;
                let body = (body != "-").then(|| body.clone());
                let (from, key) = (value("--from"), value("--key"));
                Command::Send(SendArgs {
                    to,
                    from,
                    key,
                    body,
                })
            }
            ("send", []) => return Err("send requires a body (or `-` for stdin)".into()),
            ("send" | "list", _) if !pos.is_empty() => return Err("unexpected argument".into()),
            ("list", _) => {
                let state = match (value("--state"), seen.contains(&"--pending")) {
                    (Some(_), true) => return Err("--pending and --state are exclusive".into()),
                    (Some(s), _) => Some(MailState::parse(&s).ok_or(STATES)?),
                    (None, pending) => pending.then_some(MailState::Pending),
                };
                let limit = value("--limit").map_or(Some(50), |v| v.parse().ok());
                let limit = limit.filter(|n| (1..=1000).contains(n));
                Command::List(state, limit.ok_or("limit must be an integer 1..=1000")?)
            }
            ("show", _) => Command::Show(id(&pos)?),
            _ => Command::Cancel(id(&pos)?),
        };
        let (all_cwd, json) = (seen.contains(&"--all-cwd"), seen.contains(&"--json"));
        Ok(Self {
            command,
            all_cwd,
            json,
        })
    }
}

/// Operator entry: the default store, the canonical cwd (the `chela tasks` rule), the sender
/// default (`$CHELA_AGENT_ID`, else `operator`), registered secrets when loadable.
pub fn run(options: MsgOptions) -> ExitCode {
    let (path, mut err) = (
        SessionStore::default_path(),
        chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
    );
    let r = crate::sessions::load_session_redactor(crate::sessions::SecretsUser::Msg, &mut err);
    let dir = std::env::current_dir();
    let cwd = match resolve_cwd(dir, &options) {
        Ok(cwd) => cwd,
        Err(msg) => {
            say(&r, &mut err, &msg);
            return ExitCode::TaskFailed;
        }
    };
    let from = std::env::var("CHELA_AGENT_ID").unwrap_or_default();
    let from = default_sender(&from);
    let (mut stdin, mut stdout) = (
        std::io::stdin(),
        chela_transport::scrub::FinalMaskWriter::new(std::io::stdout()),
    );
    let io = (&mut stdin as &mut dyn Read, &mut stdout as &mut dyn Write);
    run_with(&options, &path, cwd.as_ref(), from, &r, io, &mut err)
}

fn default_sender(env: &str) -> &str {
    if env.is_empty() {
        "operator"
    } else {
        env
    }
}

/// The cwd for this command, resolved ONCE here (chela#162 151.1). `--all-cwd` reads need none
/// (`None`; `send` always records one). An unreadable cwd is an error (never an empty scope),
/// and so is one that does not canonicalize, as in `chela tasks`: no command records or scopes
/// to a raw path (chela#166 99.3).
fn resolve_cwd(dir: std::io::Result<PathBuf>, o: &MsgOptions) -> Result<Option<CanonCwd>, String> {
    if o.all_cwd && !matches!(o.command, Command::Send(..)) {
        return Ok(None);
    }
    let dir = dir.map_err(|e| format!("chela msg: cannot read the current directory: {e}"))?;
    match ledger::canonical_cwd(&dir) {
        Ok(canonical) => Ok(Some(canonical)),
        Err(e) => Err(format!(
            "chela msg: cannot resolve the current directory: {e}"
        )),
    }
}

/// The clock, or an error naming it: a failed clock is never "0 ms ago".
fn now_ms(clock: &dyn LedgerClock) -> Result<i64, String> {
    clock
        .now_ms()
        .map_err(|e| format!("chela msg: could not read the clock: {e}"))
}

fn say(r: &SecretRedactor, err: &mut dyn Write, msg: &str) {
    let _ = writeln!(err, "{}", r.one_line_safe(msg));
}

pub fn run_with(
    o: &MsgOptions,
    db_path: &Path,
    cwd: Option<&CanonCwd>,
    from: &str,
    r: &SecretRedactor,
    (stdin, out): (&mut dyn Read, &mut dyn Write),
    err: &mut dyn Write,
) -> ExitCode {
    let internal = ExitCode::Internal;
    let text = if let Some(refused) = chela_context::store::refused_home(db_path) {
        Err(format!("chela msg: {refused}"))
    } else if db_path.is_file() {
        command_text(o, db_path, (cwd, from), r, (stdin, &SystemClock, err))
    } else {
        Err(format!(
            "chela msg: no session store at {}",
            db_path.display()
        ))
    };
    let (msg, code) = match text.map(|text| writeln!(out, "{text}")) {
        Ok(Ok(())) => return ExitCode::Clean,
        Ok(Err(e)) => (format!("chela msg: cannot write output: {e}"), internal),
        Err(msg) => (msg, ExitCode::TaskFailed),
    };
    say(r, err, &msg);
    code
}

fn command_text(
    o: &MsgOptions,
    db_path: &Path,
    (cwd, from): (Option<&CanonCwd>, &str),
    r: &SecretRedactor,
    (stdin, clock, err): (&mut dyn Read, &dyn LedgerClock, &mut dyn Write),
) -> Result<String, String> {
    let open =
        |e: &dyn std::fmt::Display| format!("chela msg: could not open the session store: {e}");
    // The one scope: rows sent from, or addressed to a session of, this cwd; `None` = all.
    let scope = match (o.all_cwd, cwd) {
        (true, _) => None,
        (false, Some(cwd)) => Some(cwd),
        (false, None) => return Err(NO_CWD.to_string()),
    };
    let writer = || MailStore::open_writer(db_path).map_err(|e| open(&e));
    let (id, state, limit) = match &o.command {
        Command::Send(a) => {
            let mail = NewMail {
                addressed_session_id: a.to.clone(),
                sender: a.from.as_deref().unwrap_or(from).to_string(),
                cwd: cwd.cloned().ok_or_else(|| NO_CWD.to_string())?,
                cross_cwd: o.all_cwd,
                dedupe_key: a.key.clone(),
                body: a.body.clone().map_or_else(|| read_body(stdin), Ok)?,
                dispatch: None,
            };
            let sent = mailbox::send(writer()?.conn(), &SystemClock, &mail);
            let sent = sent.map_err(|e| format!("chela msg: send: {e}"))?;
            return Ok(format!("id {} created {}", sent.id, sent.created));
        }
        Command::Cancel(id) => {
            // The `show` visibility rule, checked in the cancel's own transaction: a hidden id
            // is the absent id's NotFound, nothing changed.
            let done = mailbox::cancel_in(writer()?.conn(), scope, *id);
            done.map_err(|e| format!("chela msg: cancel: {e}"))?;
            return Ok(CANCELLED.to_string());
        }
        Command::List(state, limit) => (None, *state, *limit),
        Command::Show(id) => (Some(*id), None, 1),
    };
    let read = |e: &dyn std::fmt::Display| format!("chela msg: could not read the mailbox: {e}");
    let db = open_read_only(db_path).map_err(|e| open(&e))?;
    if id.is_none() {
        let (rows, skipped) =
            mailbox::list_with_skipped(&db, scope, state, limit).map_err(|e| read(&e))?;
        crate::sessions::report_left_out(&skipped, ("msg", "message(s)"), r, err);
        if o.json {
            let all = rows.iter().map(|l| mail_json(l, r, None)).collect();
            return Ok(Value::Array(all).to_string());
        }
        let now = now_ms(clock)?;
        let mut lines: Vec<String> = rows.iter().map(|l| list_line(l, r, now)).collect();
        lines.push(format!("{} messages", rows.len()));
        return Ok(lines.join("\n"));
    }
    let rows = mailbox::list(&db, scope, state, id, limit).map_err(|e| read(&e))?;
    let miss = [ABSENT, HIDDEN][usize::from(scope.is_some())];
    let l = rows.first().ok_or_else(|| miss.to_string())?;
    let present = mailbox::delivered_message_present(&db, &l.row).map_err(|e| read(&e))?;
    Ok(match o.json {
        true => mail_json(l, r, Some(present)).to_string(),
        false => show_text(l, present, r, now_ms(clock)?),
    })
}

/// stdin up to the send cap; over it, or not UTF-8, is an error naming the rule.
fn read_body(stdin: &mut dyn Read) -> Result<String, String> {
    let (mut buf, cap) = (Vec::new(), mailbox::MAIL_BODY_MAX);
    let read = stdin.take(cap as u64 + 1).read_to_end(&mut buf);
    read.map_err(|e| format!("chela msg: could not read the body from stdin: {e}"))?;
    if buf.len() > cap {
        return Err(format!("chela msg: body from stdin is over {cap} bytes"));
    }
    String::from_utf8(buf).map_err(|_| "chela msg: body from stdin is not UTF-8".to_string())
}

fn stranded(l: &Listed) -> &'static str {
    ["", "  stranded"][usize::from(l.stranded)]
}

fn list_line(l: &Listed, r: &SecretRedactor, now: i64) -> String {
    let (m, age) = (&l.row, crate::tasks_cli::age(now, l.row.created_ms));
    let (from, to) = (
        r.one_line_safe(&m.sender),
        r.one_line_safe(&m.addressed_session_id),
    );
    let (id, state, attempts, stranded) = (m.id, m.state.as_str(), m.attempts, stranded(l));
    format!("{id}  {state:<9} {attempts}  {from} → {to}  {age}{stranded}")
}

fn show_text(l: &Listed, present: bool, r: &SecretRedactor, now: i64) -> String {
    let (m, one) = (&l.row, |s: &str| r.one_line_safe(s));
    let opt = |v: &Option<String>| v.as_deref().map_or_else(|| "-".to_string(), one);
    let delivered = match (&m.delivered_session_id, m.delivered_msg_id) {
        (Some(s), Some(id)) if present => format!("delivered to {} as message {id}", one(s)),
        (Some(s), _) => format!("delivered to {} (message no longer in context)", one(s)),
        _ => "-".to_string(),
    };
    let (id, state, attempts, stranded) = (m.id, m.state.as_str(), m.attempts, stranded(l));
    [
        format!("mail {id}  {state}  attempts {attempts}{stranded}"),
        format!("from: {}", one(&m.sender)),
        format!("to: {}", one(&m.addressed_session_id)),
        format!("cwd: {}  cross_cwd: {}", one(&m.cwd), m.cross_cwd),
        format!("dedupe_key: {}", opt(&m.dedupe_key)),
        format!("created: {} ago", crate::tasks_cli::age(now, m.created_ms)),
        format!("delivered: {delivered}"),
        format!("reason: {}", opt(&m.terminal_reason)),
        "body:".to_string(),
        r.display_safe(&m.body),
    ]
    .join("\n")
}

/// The body only with `present` (`show`), redacted; `list` never carries it.
fn mail_json(l: &Listed, r: &SecretRedactor, present: Option<bool>) -> Value {
    let (m, one) = (&l.row, |s: &str| r.one_line_safe(s));
    let o = |v: &Option<String>| v.as_deref().map(one);
    let mut v = json!({
        "id": m.id, "state": m.state.as_str(), "attempts": m.attempts,
        "from": one(&m.sender), "to": one(&m.addressed_session_id), "cwd": one(&m.cwd),
        "cross_cwd": m.cross_cwd, "dedupe_key": o(&m.dedupe_key), "created_ms": m.created_ms,
        "delivered_session_id": o(&m.delivered_session_id),
        "delivered_msg_id": m.delivered_msg_id, "delivered_at_ms": m.delivered_at_ms,
        "terminal_reason": o(&m.terminal_reason), "stranded": l.stranded,
    });
    if let Some(present) = present {
        v["message_present"] = Value::from(present);
        v["body"] = Value::from(r.display_safe(&m.body));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    const A: &str = "/cwd-a";
    const B: &str = "/cwd-b";
    const SECRET: &str = "msg-secret-value-p2c1";

    /// `(id, cwd, status, parent, migrated)`.
    type Sess<'a> = (&'a str, &'a str, &'a str, Option<&'a str>, bool);
    const SA: Sess = ("sa", A, "active", None, false);
    const SB: Sess = ("sb", B, "active", None, false);

    /// A scratch home with a `sessions.db` holding `sessions`; removed on drop.
    struct T(PathBuf, PathBuf);

    impl Drop for T {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
            let _ = fs::remove_dir_all(self.cwds());
        }
    }

    impl T {
        fn new(name: &str, sessions: &[Sess]) -> Self {
            let pid = std::process::id();
            let home = std::env::temp_dir().join(format!("chela-p2c1-{name}-{pid}"));
            let _ = fs::remove_dir_all(&home);
            fs::create_dir_all(&home).unwrap();
            let t = Self(home.clone(), home.join("sessions.db"));
            chela_context::store::ensure_schema(&t.conn()).unwrap();
            t.add(sessions);
            t
        }

        fn conn(&self) -> rusqlite::Connection {
            rusqlite::Connection::open(&self.1).unwrap()
        }

        /// Beside the scratch home, so the home holds only what the command wrote.
        fn cwds(&self) -> PathBuf {
            PathBuf::from(format!("{}-cwds", self.0.display()))
        }

        /// A `/cwd-…` label is a real directory beside the scratch home (a send records only a
        /// resolved cwd, chela#162 151.1); any other cwd is used as given.
        fn real(&self, cwd: &str) -> String {
            let Some(name) = cwd.strip_prefix("/cwd-") else {
                return cwd.to_owned();
            };
            let dir = self.cwds().join(format!("cwd-{name}"));
            fs::create_dir_all(&dir).unwrap();
            ledger::canonical_cwd(&dir).unwrap().as_str().to_owned()
        }

        fn add(&self, sessions: &[Sess]) {
            let sql = "INSERT INTO sessions (id, created_at, updated_at, model, cwd, status, \
                       parent, migrated_at) VALUES (?1, 't', 't', 'm', ?2, ?3, ?4, ?5)";
            for (id, cwd, status, parent, m) in sessions {
                let cwd = self.real(cwd);
                let args = rusqlite::params![id, cwd, status, parent, m.then_some("t")];
                self.conn().execute(sql, args).unwrap();
            }
        }

        fn sql(&self, sql: &str) {
            self.conn().execute_batch(sql).unwrap();
        }

        fn run(&self, cwd: &str, line: &str, mut stdin: &[u8]) -> (ExitCode, String, String) {
            let args: Vec<String> = line.split_whitespace().map(String::from).collect();
            let r = SecretRedactor::new(&[("MSG_SECRET".into(), SECRET.into())].into());
            let (mut out, mut err, o) = (Vec::new(), Vec::new(), MsgOptions::parse(&args));
            let io = (&mut stdin as &mut dyn Read, &mut out as &mut dyn Write);
            let cwd = ledger::canonical_cwd(Path::new(&self.real(cwd))).unwrap();
            let code = run_with(
                &o.unwrap(),
                &self.1,
                Some(&cwd),
                "operator",
                &r,
                io,
                &mut err,
            );
            let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
            (code, text(out), text(err))
        }

        fn ok(&self, cwd: &str, line: &str) -> String {
            let (code, out, err) = self.run(cwd, line, b"");
            assert_eq!(code, ExitCode::Clean, "{line}: {err}");
            out
        }

        fn failed(&self, cwd: &str, line: &str) -> String {
            let (code, out, err) = self.run(cwd, line, b"");
            assert!(
                code == ExitCode::TaskFailed && out.is_empty(),
                "{line}: {out}"
            );
            err
        }

        fn json(&self, cwd: &str, line: &str) -> Value {
            serde_json::from_str(&self.ok(cwd, line)).unwrap()
        }

        /// A send from `cwd` that must create a row; its id.
        fn send(&self, cwd: &str, args: &str) -> i64 {
            let out = self.ok(cwd, &format!("send {args}"));
            let id = out
                .strip_prefix("id ")
                .and_then(|s| s.strip_suffix(" created true\n"));
            id.unwrap_or_else(|| panic!("{out}")).parse().unwrap()
        }
    }

    fn ids(out: &str) -> Vec<i64> {
        let id = |l: &str| l.split_once("  ")?.0.parse().ok();
        out.lines().filter_map(id).collect()
    }

    /// Whether `out` lists `id` as stranded.
    fn has_line(out: &str, id: i64) -> bool {
        let id = format!("{id}  ");
        out.lines()
            .any(|l| l.starts_with(&id) && l.ends_with("  stranded"))
    }

    fn has(text: &str, want: &str) {
        assert!(text.contains(want), "{want:?} not in {text}");
    }

    #[test]
    fn parse_table() {
        let p = |l: &str| {
            let args: Vec<String> = l.split_whitespace().map(String::from).collect();
            MsgOptions::parse(&args)
        };
        let (s, some) = (String::from, |v: &str| Some(v.to_string()));
        let o = p("send --to s --from f --key k --all-cwd hi").unwrap();
        let (to, from, key, body) = (s("s"), some("f"), some("k"), some("hi"));
        let send = Command::Send(SendArgs {
            to,
            from,
            key,
            body,
        });
        assert!(o.all_cwd && o.command == send);
        let (to, from, key, body) = (s("s"), None, None, None);
        let send = Command::Send(SendArgs {
            to,
            from,
            key,
            body,
        });
        assert_eq!(p("send - --to s").unwrap().command, send);
        let o = p("list --pending --limit 1000 --json --all-cwd").unwrap();
        let list = |state| Command::List(Some(state), 1000);
        assert!(o.all_cwd && o.json && o.command == list(MailState::Pending));
        let poisoned = Command::List(Some(MailState::Poisoned), 50);
        assert_eq!(p("list --state poisoned").unwrap().command, poisoned);
        let o = p("show 3 --json").unwrap();
        assert!(!o.all_cwd && o.json && o.command == Command::Show(3));
        let o = p("cancel 4 --all-cwd").unwrap();
        assert!(o.all_cwd && o.command == Command::Cancel(4));
        let cases = [
            ("", "msg requires"),
            ("zap", "unknown msg command"),
            ("send hi", "send requires --to"),
            ("send --to s", "send requires a body"),
            ("send --to s a b", "unexpected argument"),
            ("send --to s --json hi", "unknown msg flag"),
            ("send --to --from x hi", "--to requires a value"),
            ("list --pending --state pending", "exclusive"),
            ("list --state nope", "unknown state"),
            ("list --limit 0", "limit must"),
            ("list x", "unexpected argument"),
            ("list --json --json", "duplicate flag --json"),
            ("show", "show requires a message id"),
            ("show 1 --pending", "unknown msg flag"),
            ("cancel", "cancel requires a message id"),
            ("cancel 1 --json", "unknown msg flag"),
        ];
        for (line, want) in cases {
            let e = p(line).err().unwrap_or_else(|| panic!("{line:?} parsed"));
            has(&e, want);
        }
    }

    /// B20: the cwd filter runs before LIMIT; a row is visible from the sender's cwd or the
    /// addressed session's cwd.
    #[test]
    fn list_cwd_filter_before_limit() {
        let t = T::new("b20", &[SA, SB]);
        let here = t.send(A, "--to sa a1");
        let other: Vec<i64> = (0..3).map(|_| t.send(B, "--to sb b")).collect();
        let to_here = t.send(B, "--to sa --all-cwd b-to-a");
        let from_here = t.send(A, "--to sb --all-cwd a-to-b");
        assert_eq!(ids(&t.ok(A, "list --limit 2")), [from_here, to_here]);
        assert_eq!(ids(&t.ok(A, "list --limit 3")), [from_here, to_here, here]);
        assert_eq!(t.ok("/cwd-c", "list"), "0 messages\n");
        let all = ids(&t.ok("/cwd-c", "list --all-cwd --limit 3"));
        assert_eq!(all, [from_here, to_here, other[2]]);
        assert_eq!(t.json(B, "list --json").as_array().unwrap().len(), 5);
    }

    /// B40: a keyed retry to A after A migrated is the same row.
    #[test]
    fn send_retry_same_key_prints_created_false_same_id() {
        let t = T::new("b40", &[SA]);
        let id = t.send(A, "--to sa --key K hello");
        t.sql("UPDATE sessions SET status='migrated', migrated_at='t' WHERE id='sa'");
        t.add(&[("sb", A, "active", Some("sa"), false)]);
        let retry = t.ok(A, "send --to sa --key K hello");
        assert_eq!(retry, format!("id {id} created false\n"));
    }

    /// B41: a migrated session with no successor keeps its rows plain pending.
    #[test]
    fn list_shows_migrated_without_successor_as_pending() {
        let t = T::new("b41", &[("sa", A, "migrated", None, true)]);
        let id = t.send(A, "--to sa hi");
        let out = t.ok(A, "list --pending");
        has(&out, &format!("{id}  pending   0  operator → sa  "));
        assert!(
            !out.contains("stranded") && out.ends_with("1 messages\n"),
            "{out}"
        );
    }

    /// Stranded: pending, its migrated session has a successor, and no `active` session down
    /// the migrated chain within 32 hops (itself included).
    #[test]
    fn stranded_flag_rules() {
        let t = T::new("stranded", &[]);
        let chain = |p: &str, migrated: usize, last: &str| {
            for i in 0..=migrated {
                let (name, parent) = (format!("{p}{i}"), format!("{p}{}", i.wrapping_sub(1)));
                let (status, m) = if i < migrated {
                    ("migrated", true)
                } else {
                    (last, false)
                };
                let parent = (i > 0).then_some(parent.as_str());
                t.add(&[(name.as_str(), A, status, parent, m)]);
            }
            t.send(A, &format!("--to {p}0 hi"))
        };
        let ids = [
            chain("h32-", 32, "active"),
            chain("h33-", 33, "active"),
            chain("closed-", 1, "closed"),
            chain("resumed-", 1, "closed"),
            chain("plain-", 0, "closed"),
            t.send(A, "--to h33-0 again"),
        ];
        t.sql("UPDATE sessions SET status='active' WHERE id='resumed-0'");
        t.ok(A, &format!("cancel {}", ids[5]));
        let out = t.ok(A, "list");
        let flag = |id: &i64| has_line(&out, *id);
        let flags: Vec<bool> = ids.iter().map(flag).collect();
        assert_eq!(flags, [false, true, true, false, false, false]);
        let show = format!("show {} --json", ids[1]);
        assert_eq!(t.json(A, &show)["stranded"], true);
        has(&t.ok(A, &format!("show {}", ids[1])), "  stranded\n");
    }

    /// B56: a delivered row whose message is gone shows the row's delivery, exit 0.
    #[test]
    fn show_delivered_message_gone_exits_zero() {
        let t = T::new("b56", &[SA]);
        let id = t.send(A, "--to sa hi");
        t.sql(&format!(
            "UPDATE mail_messages SET state='delivered', delivered_msg_id=7, \
             delivered_session_id='sa', delivered_at_ms=1 WHERE id={id}"
        ));
        let (show, json) = (format!("show {id}"), format!("show {id} --json"));
        let gone = "\ndelivered: delivered to sa (message no longer in context)\n";
        has(&t.ok(A, &show), gone);
        assert_eq!(t.json(A, &json)["message_present"], false);
        t.sql(
            "INSERT INTO messages (session_id, message_id, message_json, plain_text, created_at) \
             VALUES ('sa', 7, '{}', '', 't')",
        );
        has(
            &t.ok(A, &show),
            "\ndelivered: delivered to sa as message 7\n",
        );
        assert_eq!(t.json(A, &json)["message_present"], true);
    }

    #[test]
    fn show_hidden_equals_absent() {
        let t = T::new("hidden", &[SB]);
        let id = t.send(B, "--to sb hi");
        let want = (ExitCode::TaskFailed, String::new(), format!("{HIDDEN}\n"));
        for suffix in ["", " --json"] {
            let hidden = t.run(A, &format!("show {id}{suffix}"), b"");
            assert_eq!(hidden, t.run(A, &format!("show 999{suffix}"), b""));
            assert_eq!(hidden, want);
        }
        has(
            &t.ok(A, &format!("show {id} --all-cwd")),
            &format!("mail {id}  pending"),
        );
    }

    /// Store and directory write-protected: a write-capable open needs sidecars there.
    #[cfg(unix)]
    #[test]
    fn list_readonly_store_unchanged() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        let t = T::new("ro", &[SA]);
        let id = t.send(A, "--to sa hi");
        let state = || {
            let names = fs::read_dir(&t.0).unwrap().map(|e| e.unwrap().file_name());
            let dir_mode = fs::metadata(&t.0).unwrap().permissions().mode() & 0o777;
            (fs::read(&t.1).unwrap(), names.collect::<Vec<_>>(), dir_mode)
        };
        mode(&t.1, 0o444);
        mode(&t.0, 0o555);
        let before = state();
        assert_eq!(before.1, ["sessions.db"], "seed left sidecars");
        for cmd in ["list", "list --json --all-cwd", "show", "show --json"] {
            t.ok(A, &cmd.replace("show", &format!("show {id}")));
        }
        let after = state();
        mode(&t.0, 0o755);
        assert!(after == before, "store changed");
    }

    #[test]
    fn body_only_in_show_redacted() {
        let t = T::new("body", &[SA]);
        let ghp = format!("ghp_{}", "K".repeat(36));
        let id = t.send(A, &format!("--to sa --from f-{SECRET} b-{SECRET}-{ghp}"));
        let list = t.ok(A, "list") + &t.ok(A, "list --json");
        assert!(!list.contains("b-") && !list.contains(SECRET), "{list}");
        has(&list, "f-[REDACTED:MSG_SECRET]");
        let show = t.ok(A, &format!("show {id}")) + &t.ok(A, &format!("show {id} --json"));
        assert!(!show.contains(SECRET) && !show.contains(&ghp), "{show}");
        let body = "b-[REDACTED:MSG_SECRET]-[REDACTED:github-token]";
        has(&show, &format!("\nbody:\n{body}\n"));
        has(&show, &format!("\"body\":\"{body}\""));
    }

    #[test]
    fn cancel_prints_exact_wording() {
        let t = T::new("cancel", &[SA]);
        let id = t.send(A, "--to sa hi");
        let out = t.ok(A, &format!("cancel {id}"));
        let want = "if a running session already pulled it, the model may have seen it\n";
        assert_eq!(out, format!("cancelled; {want}"));
        assert!(t.ok(A, "list").starts_with(&format!("{id}  cancelled ")));
    }

    /// An id hidden by the cwd rule cancels exactly like an absent id and changes nothing.
    #[test]
    fn cancel_hidden_equals_absent_no_change() {
        let t = T::new("cancel3", &[SB]);
        let id = t.send(B, "--to sb hi");
        let hidden = t.run(A, &format!("cancel {id}"), b"");
        assert_eq!(hidden, t.run(A, "cancel 999", b""));
        let absent = "chela msg: cancel: mail: no such message\n".to_string();
        assert_eq!(hidden, (ExitCode::TaskFailed, String::new(), absent));
        assert!(t.ok(B, "list").starts_with(&format!("{id}  pending ")));
        t.ok(A, &format!("cancel {id} --all-cwd"));
        assert!(t.ok(B, "list").starts_with(&format!("{id}  cancelled ")));
    }

    #[test]
    fn cancel_terminal_nonzero_names_state() {
        let t = T::new("cancel2", &[SA]);
        let id = t.send(A, "--to sa hi");
        t.ok(A, &format!("cancel {id}"));
        let again = t.failed(A, &format!("cancel {id}"));
        assert_eq!(
            again,
            "chela msg: cancel: mail: message is already cancelled\n"
        );
        let absent = t.failed(A, "cancel 999");
        assert_eq!(absent, "chela msg: cancel: mail: no such message\n");
    }

    #[test]
    fn send_errors_nonzero_named() {
        let t = T::new("senderr", &[SA, SB]);
        let unknown = "chela msg: send: mail: no such recipient session\n";
        assert_eq!(t.failed(A, "send --to nope hi"), unknown);
        assert_eq!(t.failed(A, "send --to sb hi"), unknown);
        t.send(A, "--to sb --all-cwd hi");
        let id = t.send(A, "--to sa --key K one");
        let conflict = t.failed(A, "send --to sa --key K two");
        has(
            &conflict,
            &format!("send: mail: dedupe key already used by mail {id} with a"),
        );
        let bad = t.failed(A, "send --to sa --key bad/key x");
        has(&bad, "chela msg: send: mail: invalid message: dedupe_key");
        for _ in 0..29 {
            t.send(A, "--to sa x");
        }
        has(
            &t.failed(A, "send --to sa x"),
            "chela msg: send: mail: rate limited",
        );
        let gone = T(t.0.join("none"), t.0.join("none/sessions.db"));
        let missing = format!("chela msg: no session store at {}\n", gone.1.display());
        assert_eq!(gone.failed(A, "send --to sa x"), missing);
        assert_eq!(gone.failed(A, "list"), missing);
        assert!(!gone.0.exists());
        t.sql("DROP TABLE mail_messages");
        has(
            &t.failed(A, "list"),
            "chela msg: could not read the mailbox: ",
        );
    }

    #[test]
    fn send_stdin_body() {
        let t = T::new("stdin", &[SA]);
        let sent = t.run(A, "send --to sa -", b"line one\nline two");
        assert_eq!(
            (sent.0, sent.1.as_str()),
            (ExitCode::Clean, "id 1 created true\n")
        );
        assert!(t.ok(A, "show 1").ends_with("\nbody:\nline one\nline two\n"));
        let big = vec![b'x'; mailbox::MAIL_BODY_MAX + 1];
        let over = t.run(A, "send --to sa -", &big).2;
        assert_eq!(over, "chela msg: body from stdin is over 16384 bytes\n");
        let (code, _, bad) = t.run(A, "send --to sa -", &[0xff, 0xfe]);
        assert_eq!(code, ExitCode::TaskFailed);
        assert_eq!(bad, "chela msg: body from stdin is not UTF-8\n");
        assert_eq!(
            t.run(A, "send --to sa -", &big[1..]).1,
            "id 2 created true\n"
        );
    }

    /// 166-99.1: with `--all-cwd` the cwd rule hides nothing, so an absent id must not blame it.
    #[test]
    fn show_absent_all_cwd_does_not_blame_the_cwd() {
        let t = T::new("absent-all", &[SA]);
        for suffix in ["", " --json"] {
            let (code, out, err) = t.run(A, &format!("show 999 --all-cwd{suffix}"), b"");
            assert_eq!((code, out.as_str()), (ExitCode::TaskFailed, ""));
            assert_eq!(err, format!("{ABSENT}\n"));
            has(&t.failed(A, &format!("show 999{suffix}")), "in this cwd");
        }
    }

    struct BadClock;

    impl LedgerClock for BadClock {
        fn now_ms(&self) -> Result<i64, ledger::LedgerError> {
            Err(ledger::LedgerError::Clock("test clock"))
        }
    }

    /// 166-99.2: a failed clock fails the text outputs (never "0 ms ago"); JSON needs no clock.
    #[test]
    fn failed_clock_is_an_error_not_zero() {
        let t = T::new("clock", &[SA]);
        let id = t.send(A, "--to sa hi");
        let text = |line: &str, clock: &dyn LedgerClock| {
            let args: Vec<String> = line.split_whitespace().map(String::from).collect();
            let r = SecretRedactor::new(&Default::default());
            let o = MsgOptions::parse(&args).unwrap();
            let a = ledger::canonical_cwd(Path::new(&t.real(A))).unwrap();
            command_text(
                &o,
                &t.1,
                (Some(&a), "operator"),
                &r,
                (&mut &b""[..], clock, &mut std::io::sink()),
            )
        };
        for line in ["list", &format!("show {id}")] {
            let e = text(line, &BadClock).unwrap_err();
            has(&e, "chela msg: could not read the clock: ");
            assert!(text(line, &SystemClock).is_ok(), "{line}");
        }
        assert!(text("list --json", &BadClock).is_ok());
        assert!(text(&format!("show {id} --json"), &BadClock).is_ok());
    }

    fn opts(line: &str) -> MsgOptions {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        MsgOptions::parse(&args).unwrap()
    }

    /// 162-151.2: a scoped read refuses an unresolvable cwd like `chela tasks`; `--all-cwd`
    /// reads need no cwd. 166-99.3: `send` refuses it too (no raw-path fallback); `send` needs
    /// a cwd even with `--all-cwd`, as it records one.
    #[test]
    fn resolve_cwd_rules() {
        let gone = || Ok(PathBuf::from("/chela-no-such-dir-p9a/x"));
        let denied = || Err(std::io::Error::other("denied"));
        for line in ["list", "show 1", "cancel 1"] {
            let e = resolve_cwd(gone(), &opts(line)).unwrap_err();
            has(&e, "chela msg: cannot resolve the current directory: ");
            let e = resolve_cwd(denied(), &opts(line)).unwrap_err();
            has(&e, "chela msg: cannot read the current directory: denied");
            let all = format!("{line} --all-cwd");
            assert_eq!(resolve_cwd(denied(), &opts(&all)), Ok(None));
            assert_eq!(resolve_cwd(gone(), &opts(&all)), Ok(None));
        }
        for line in ["send --to s x", "send --to s --all-cwd x"] {
            let e = resolve_cwd(gone(), &opts(line)).unwrap_err();
            has(&e, "chela msg: cannot resolve the current directory: ");
            let e = resolve_cwd(denied(), &opts(line)).unwrap_err();
            has(&e, "chela msg: cannot read the current directory: denied");
        }
        let here = std::env::current_dir().unwrap();
        let cwd = resolve_cwd(Ok(here.clone()), &opts("list")).unwrap();
        let want = ledger::canonical_cwd(&here).unwrap();
        assert_eq!(cwd.unwrap().as_str(), want.as_str());
    }

    /// chela#162 151.3: a scoped command or a send handed no resolved cwd fails closed: it never
    /// widens to every cwd, never records "", and nothing is written.
    #[test]
    fn no_resolved_cwd_never_widens_or_records_empty() {
        let t = T::new("no-cwd", &[SA]);
        let id = t.send(A, "--to sa hi");
        let r = SecretRedactor::new(&Default::default());
        for line in [
            "list".to_string(),
            format!("show {id}"),
            format!("cancel {id}"),
            "send --to sa hi".into(),
            "send --to sa --all-cwd hi".into(),
        ] {
            let got = command_text(
                &opts(&line),
                &t.1,
                (None, "operator"),
                &r,
                (&mut &b""[..], &SystemClock, &mut std::io::sink()),
            );
            assert_eq!(got, Err(NO_CWD.to_string()), "{line}");
        }
        assert_eq!(ids(&t.ok(A, "list")), [id]);
        has(
            &t.ok(A, &format!("show {id}")),
            &format!("mail {id}  pending"),
        );
    }

    #[test]
    fn default_sender_rule() {
        assert_eq!(default_sender(""), "operator");
        assert_eq!(default_sender("agent-7"), "agent-7");
    }

    /// 166-99.T1: `to`, `cwd`, `dedupe_key` and `terminal_reason` are redacted in text and
    /// JSON output, not only the sender and the body.
    #[test]
    fn every_displayed_field_is_redacted() {
        let cwd = format!("/cwd-{SECRET}");
        let to = format!("s-{SECRET}");
        let t = T::new(
            "redact",
            &[(to.as_str(), cwd.as_str(), "active", None, false)],
        );
        let key = format!("k-{SECRET}");
        let id = t.send(&cwd, &format!("--to {to} --key {key} hi"));
        // The transition trigger forbids planting a reason; drop it for the fixture only.
        t.sql("DROP TRIGGER mail_transition");
        t.sql(&format!(
            "UPDATE mail_messages SET terminal_reason='why-{SECRET}' WHERE id={id}"
        ));
        let out = [
            t.ok(&cwd, "list"),
            t.ok(&cwd, "list --json"),
            t.ok(&cwd, &format!("show {id}")),
            t.ok(&cwd, &format!("show {id} --json")),
        ];
        for o in &out {
            assert!(!o.contains(SECRET), "{o}");
        }
        has(&out[1], "\"to\":\"s-[REDACTED:MSG_SECRET]\"");
        let shown: Value = serde_json::from_str(&out[3]).unwrap();
        let ends = |v: &str| v.ends_with("/cwd-[REDACTED:MSG_SECRET]");
        assert!(shown["cwd"].as_str().is_some_and(ends), "{shown}");
        has(&out[3], "\"dedupe_key\":\"k-[REDACTED:MSG_SECRET]\"");
        has(&out[3], "\"terminal_reason\":\"why-[REDACTED:MSG_SECRET]\"");
        let line = out[2]
            .lines()
            .find(|l| l.starts_with("cwd: "))
            .unwrap_or("");
        assert!(line.contains("/cwd-[REDACTED:MSG_SECRET]  "), "{}", out[2]);
        has(&out[2], "dedupe_key: k-[REDACTED:MSG_SECRET]");
        has(&out[2], "reason: why-[REDACTED:MSG_SECRET]");
    }

    /// A stdout that cannot be written is exit 10 (Internal), named; not the task-failed code.
    #[test]
    fn unwritable_output_exits_internal() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("closed"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let t = T::new("exit10", &[SA]);
        let (mut err, mut out) = (Vec::new(), Broken);
        let r = SecretRedactor::new(&Default::default());
        let io = (&mut &b""[..] as &mut dyn Read, &mut out as &mut dyn Write);
        let a = ledger::canonical_cwd(Path::new(&t.real(A))).unwrap();
        let code = run_with(&opts("list"), &t.1, Some(&a), "operator", &r, io, &mut err);
        assert_eq!(code, ExitCode::Internal);
        has(
            &String::from_utf8(err).unwrap(),
            "chela msg: cannot write output: closed",
        );
    }

    /// 166-99.SL1: a session stored under a non-canonical spelling of this cwd (a trailing
    /// slash) takes a send from the canonical cwd, so every row a `send --key` can reuse or
    /// refuse by id must also be one `show`, `list` and `cancel` from that cwd can see.
    #[test]
    fn send_key_never_confirms_a_hidden_row() {
        let t = T::new("sl1", &[]);
        let own = t.0.canonicalize().unwrap().display().to_string();
        let stored = format!("{own}/");
        t.add(&[("sx", stored.as_str(), "active", None, false)]);
        let first = t.send(&own, "--to sx --key k1 hello");
        let reused = t.ok(&own, "send --to sx --key k1 hello");
        assert_eq!(reused, format!("id {first} created false\n"));
        let other = t.send(B, "--to sx --all-cwd --key k2 hi");
        let conflict = t.run(&own, "send --to sx --key k2 not-hi", b"").2;
        has(&conflict, &format!("mail {other}"));
        for id in [first, other] {
            has(
                &t.ok(&own, &format!("show {id}")),
                &format!("mail {id}  pending"),
            );
        }
        assert_eq!(ids(&t.ok(&own, "list")), [other, first]);
        assert_eq!(
            t.ok(&own, &format!("cancel {other}")),
            format!("{CANCELLED}\n")
        );
        // A symlink spelling of this cwd, on a session that is not active (#528 N1, N12).
        std::os::unix::fs::symlink(&own, t.0.join("alias")).unwrap();
        let alias = format!("{own}/alias");
        t.add(&[("sy", alias.as_str(), "ended", None, false)]);
        let third = t.send(&own, "--to sy hello");
        has(
            &t.ok(&own, &format!("show {third}")),
            &format!("mail {third}"),
        );
        assert_eq!(ids(&t.ok(&own, "list"))[0], third);
    }

    #[cfg(unix)]
    #[test]
    fn list_reports_mail_with_an_unreadable_stored_directory() {
        let t = T::new("skipped-cwd", &[SA, SB]);
        let visible = t.send(A, "--to sa hi");
        let _foreign = t.send(B, "--to sb hi");
        let looped = t.0.join("looped");
        std::os::unix::fs::symlink(&looped, &looped).unwrap();
        let bad = looped.to_str().unwrap();
        t.add(&[("su", B, "active", None, false)]);
        t.conn()
            .execute("UPDATE sessions SET cwd=?1 WHERE id='su'", [bad])
            .unwrap();
        for _ in 0..2 {
            t.send(B, "--to su --all-cwd hi");
        }
        // A deleted directory is only another directory: hidden, not reported.
        let gone = t.0.join("gone");
        t.add(&[("sg", B, "active", None, false)]);
        t.conn()
            .execute(
                "UPDATE sessions SET cwd=?1 WHERE id='sg'",
                [gone.to_str().unwrap()],
            )
            .unwrap();
        t.send(B, "--to sg --all-cwd hi");
        let kind = looped.canonicalize().unwrap_err().kind();
        let (code, out, err) = t.run(A, "list --limit 1", b"");
        assert_eq!(code, ExitCode::Clean);
        assert_eq!(ids(&out), [visible]);
        assert_eq!(
            err,
            format!(
            "chela msg: skipped 2 message(s) whose stored directory could not be read ({kind:?})\n"
        )
        );
        let (code, out, err) = t.run(A, "list --all-cwd", b"");
        assert_eq!(code, ExitCode::Clean);
        assert_eq!(ids(&out).len(), 5);
        assert!(err.is_empty(), "{err}");
    }

    /// #528 B-M1, B-L1: a stored cwd that cannot be resolved (a mode-000 parent) or is relative
    /// (`.`, which would resolve against the reader's own cwd) is never this cwd: rows addressed
    /// to it stay hidden from list/show/cancel, and a plain send to it is refused.
    #[test]
    fn unresolvable_or_relative_stored_cwd_stays_hidden() {
        const NO: &str = "chela msg: cancel: mail: no such message";
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions. Root ignores the 000 mode.
        let root = unsafe { libc::geteuid() } == 0;
        let t = T::new("unresolvable", &[]);
        let own = std::env::current_dir().unwrap().canonicalize().unwrap();
        let own = own.display().to_string();
        let locked = t.0.join("locked");
        fs::create_dir_all(locked.join("in")).unwrap();
        let inner = locked.join("in").display().to_string();
        t.add(&[("su", inner.as_str(), "active", None, false)]);
        t.add(&[("sr", ".", "active", None, false)]);
        let hidden = [
            t.send(B, "--to su --all-cwd hi"),
            t.send(B, "--to sr --all-cwd hi"),
        ];
        let mode = |m| fs::set_permissions(&locked, fs::Permissions::from_mode(m)).unwrap();
        mode(0o000);
        let (list, shown, cancel, send) = (
            t.run(&own, "list", b""),
            hidden.map(|id| t.run(&own, &format!("show {id}"), b"")),
            hidden.map(|id| t.run(&own, &format!("cancel {id}"), b"")),
            t.run(&own, "send --to sr hello", b""),
        );
        mode(0o755);
        if !root {
            assert_eq!(list.1, "0 messages\n", "{list:?}");
            for (r, want) in shown
                .iter()
                .zip([HIDDEN; 2])
                .chain(cancel.iter().zip([NO; 2]))
            {
                assert_eq!(r.0, ExitCode::TaskFailed, "{r:?}");
                has(&r.2, want);
            }
        }
        assert_eq!(send.0, ExitCode::TaskFailed, "{send:?}");
        has(&send.2, "no such recipient session");
        assert_eq!(ids(&t.ok(B, "list --all-cwd --state pending")).len(), 2);
    }
}
