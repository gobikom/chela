//! chela#43 P2-c2b: the subagent child's `msg_send` tool.
//!
//! **Invariant: I5-child-mail (tool side).** A child sends mail only to its parent's final
//! session: the recipient is the render-owned `CHELA_PARENT_SESSION_ID` held in
//! [`MailboxSender`], the model's input has no recipient field, and `cross_cwd` is always
//! false. The dedupe key is `sha256(CHELA_PARENT_CALL_ID ‖ key-or-tool_use_id)`, so two
//! children of one definition that both answer tool call `toolu_1` never collide (B9). A call
//! with no tool_use_id (the agent-bridge path) dedupes only on an explicit `key`; without one
//! it sends with no dedupe (B15).

use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use chela_context::ledger::{CanonCwd, SystemClock};
use chela_context::mailbox::{self, MailError, MailStore, NewMail};
use chela_kernel::{PermissionMode, ToolError};
use serde::Deserialize;
use serde_json::json;

use crate::ToolSpec;

pub const MSG_SEND_TOOL: &str = "msg_send";
const KEY_MAX: usize = 64;
const UNREACHABLE: &str = "msg_send: parent session not reachable";
const TRANSIENT: &str = "msg_send: the mailbox is busy; retry later with the same key";
const TRANSIENT_NO_KEY: &str =
    "msg_send: the mailbox is busy; retry later, and pass a `key` so a retry cannot send twice";

/// The `msg_send` spec: a body and an optional idempotency key, never a recipient.
#[must_use]
pub fn msg_send_spec() -> ToolSpec {
    ToolSpec {
        name: MSG_SEND_TOOL.to_string(),
        description: "Send a message to the agent that started you. It reaches that agent \
             at its next turn boundary, while you keep working. Use it for progress or a \
             finding it needs before you finish. Give the same `key` when you retry a send."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "body": { "type": "string", "minLength": 1, "maxLength": mailbox::MAIL_BODY_MAX },
                "key": { "type": "string", "pattern": "^[A-Za-z0-9._:-]{1,64}$" }
            },
            "required": ["body"],
            "additionalProperties": false
        }),
        required_permission: PermissionMode::ReadOnly,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    body: String,
    key: Option<String>,
}

/// Where a child's mail goes and as whom; every field comes from the launch, none from the
/// model. The fields are private (chela#129): built by [`MailboxSender::new`], read by the
/// accessors.
#[derive(Debug, Clone)]
pub struct MailboxSender {
    parent_session_id: String,
    sender: String,
    /// The cwd this process was started in, resolved ONCE at startup (chela#162 151.1): every
    /// send compares it with the parent's stored cwd and never reads the process cwd again.
    cwd: CanonCwd,
    parent_call_id: String,
    db_path: PathBuf,
}

impl MailboxSender {
    /// The route, from the launch's own values (never model input).
    pub fn new(
        parent_session_id: String,
        sender: String,
        cwd: CanonCwd,
        parent_call_id: String,
        db_path: PathBuf,
    ) -> Self {
        Self {
            parent_session_id,
            sender,
            cwd,
            parent_call_id,
            db_path,
        }
    }

    /// The parent's final session id this child mails.
    pub fn parent_session_id(&self) -> &str {
        &self.parent_session_id
    }

    /// The sender label the parent sees.
    pub fn sender(&self) -> &str {
        &self.sender
    }

    /// The cwd the child was started in, as resolved at startup.
    pub fn cwd(&self) -> &str {
        self.cwd.as_str()
    }

    /// The parent's call id the dedupe key is scoped by.
    pub fn parent_call_id(&self) -> &str {
        &self.parent_call_id
    }

    /// The session store the mail row is written to.
    pub fn db_path(&self) -> &std::path::Path {
        &self.db_path
    }

    /// One `msg_send` call; `tool_use_id` is `None` on the agent-bridge path.
    pub fn send(&self, tool_use_id: Option<&str>, input: &str) -> Result<String, ToolError> {
        let input: Input = serde_json::from_str(input)
            .map_err(|e| ToolError::new(format!("msg_send: invalid input: {e}")))?;
        let key_ok = |k: &String| {
            (1..=KEY_MAX).contains(&k.len())
                && k.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        };
        if !input.key.as_ref().is_none_or(key_ok) {
            return Err(ToolError::new(
                "msg_send: key must match [A-Za-z0-9._:-]{1,64}",
            ));
        }
        let keyed = input.key.is_some();
        let tag = match (&input.key, tool_use_id) {
            (Some(key), _) => Some(format!("key\0{key}")),
            (None, Some(id)) => Some(format!("call\0{id}")),
            (None, None) => None,
        };
        let mail = NewMail {
            addressed_session_id: self.parent_session_id.clone(),
            sender: self.sender.clone(),
            cwd: self.cwd.clone(),
            cross_cwd: false,
            dedupe_key: tag.map(|t| dedupe_key(&self.parent_call_id, &t)),
            body: input.body,
            dispatch: None,
        };
        // `open_writer` would create a missing DB; a missing one is unreachable (B11). Any other
        // stat failure is a store fault, not a missing parent. `metadata` follows a symlink:
        // a linked sessions DB is the store, not a stranger (chela#129).
        match std::fs::metadata(&self.db_path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => return Err(self.unreachable("the session store is not a file")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(self.unreachable("the session store is missing"))
            }
            Err(e) => return Err(self.fault(&MailError::Store(e.into()), keyed)),
        }
        let sent = MailStore::open_writer(&self.db_path)
            .and_then(|mut db| mailbox::send(db.conn(), &SystemClock, &mail));
        match sent {
            Ok(s) if s.created => Ok(format!("sent as mail {}", s.id)),
            Ok(s) => Ok(format!("already sent as mail {}", s.id)),
            Err(MailError::UnknownRecipient) => Err(self.unreachable("no such session in its cwd")),
            Err(e) => Err(match model_error(&e) {
                Some(text) => ToolError::new(text),
                None => self.fault(&e, keyed),
            }),
        }
    }

    /// The parent is gone (permanent, B11): logged with the route's ids and never the body,
    /// until one log line is written; the model gets the generic text.
    fn unreachable(&self, why: &str) -> ToolError {
        static LOGGED: AtomicBool = AtomicBool::new(false);
        if !LOGGED.load(Ordering::Relaxed)
            && self.log(&format!("parent session not reachable: {why}"))
        {
            LOGGED.store(true, Ordering::Relaxed);
        }
        ToolError::new(UNREACHABLE)
    }

    /// A store fault: logged with the route's ids; the model gets a retry hint when it may pass
    /// (busy, clock, an interrupted or exhausted descriptor), else the per-kind text of
    /// [`permanent_fault_text`]. The hint names the same key only when the call gave one.
    fn fault(&self, e: &MailError, keyed: bool) -> ToolError {
        self.log(&format!("msg_send failed: {e}"));
        ToolError::new(match (e.is_transient(), keyed) {
            (true, true) => TRANSIENT,
            (true, false) => TRANSIENT_NO_KEY,
            (false, _) => permanent_fault_text(e),
        })
    }

    /// One best-effort `[mail]` line on the child's stderr; whether it was written.
    fn log(&self, what: &str) -> bool {
        let (s, c) = (&self.parent_session_id, &self.parent_call_id);
        let line = format!(
            "[mail] {what} (parent session {s}, sender {}, call {c})",
            self.sender
        );
        writeln!(
            chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
            "{line}"
        )
        .is_ok()
    }
}

/// A permanent fault's model-facing text, per kind (chela#129) — never a path, a body or an
/// OS string. Only a missing store reads as the parent being unreachable.
///
/// Both matches are exhaustive (chela#162 144.L2): a new `MailError` variant or store kind
/// must be routed here. `Clock` (either layer) is transient, so [`MailboxSender::fault`]
/// answers it with the retry hint before this runs; it keeps its own text all the same.
/// `Locked` is reachable: a busy `Open` or `WalSwitch` is not transient.
fn permanent_fault_text(e: &MailError) -> &'static str {
    use chela_context::store::StoreErrorKind as K;
    let kind = match e {
        MailError::Open { source, .. } | MailError::Store(source) => source.kind(),
        MailError::Clock(_) => K::Clock,
        // A rule, not a store fault: the generic write failure if one ever reaches `fault`.
        MailError::UnknownRecipient
        | MailError::InvalidMessage(_)
        | MailError::DedupeConflict { .. }
        | MailError::RateLimited { .. }
        | MailError::MailboxFull
        | MailError::NotFound
        | MailError::AlreadyTerminal { .. }
        | MailError::NotOwner => K::Store,
    };
    match kind {
        K::MissingDb => UNREACHABLE,
        K::Permission => "msg_send: the mailbox store refused access",
        K::Corrupt => "msg_send: the mailbox store is damaged",
        K::DiskFull => "msg_send: the mailbox store has no free space",
        K::ReadonlyWal => "msg_send: the mailbox store is read-only",
        K::CannotOpen => "msg_send: the mailbox store could not be opened",
        K::Locked => "msg_send: the mailbox store is locked",
        K::IoFailure | K::Io | K::Other(_) | K::Sql => "msg_send: the mailbox store failed",
        K::Clock => "msg_send: the mailbox clock could not be read",
        K::Store => "msg_send: the mailbox could not be written",
    }
}

/// `sha256(parent_call_id ‖ 0 ‖ tag)` in hex: 64 characters, inside `send`'s key rule.
fn dedupe_key(parent_call_id: &str, tag: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("{parent_call_id}\0{tag}").as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// What the model sees for a rule it can act on (B12, B13); `None` is a store fault. No
/// `MailError` holds a body.
fn model_error(e: &MailError) -> Option<String> {
    Some(match e {
        MailError::InvalidMessage(why) => format!("msg_send: invalid message: {why}"),
        MailError::RateLimited { retry_after_ms } => {
            format!("msg_send: rate limited, retry in {retry_after_ms} ms")
        }
        MailError::MailboxFull => "msg_send: the parent's mailbox is full".into(),
        MailError::DedupeConflict { .. } => {
            "msg_send: this key was already used with a different body".into()
        }
        MailError::UnknownRecipient
        | MailError::NotFound
        | MailError::AlreadyTerminal { .. }
        | MailError::NotOwner
        | MailError::Open { .. }
        | MailError::Clock(_)
        | MailError::Store(_) => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_context::SessionStore;

    /// A child of a parent stored in `dir`, its own cwd resolved from `dir` once.
    fn sender(dir: &std::path::Path, call: &str) -> (MailboxSender, SessionStore) {
        let db_path = dir.join("s.db");
        let cwd = chela_context::ledger::canonical_cwd(dir).unwrap();
        let parent = SessionStore::open_or_create(&db_path, "m", cwd.as_str()).unwrap();
        let s = MailboxSender {
            parent_session_id: parent.session_id().into(),
            sender: "parent-rev".into(),
            cwd,
            parent_call_id: call.into(),
            db_path,
        };
        (s, parent)
    }

    fn row(s: &MailboxSender, id: i64) -> mailbox::MailRow {
        let db = rusqlite::Connection::open(&s.db_path).unwrap();
        mailbox::get(&db, id).unwrap().unwrap()
    }

    fn id_of(out: &str) -> i64 {
        out.rsplit(' ').next().unwrap().parse().unwrap()
    }

    /// I5-child-mail: the spec names no recipient and refuses unknown fields; a `to` in the
    /// input is refused, not ignored. Mutation f3 reds this.
    #[test]
    fn msg_send_spec_has_no_recipient_field() {
        let spec = msg_send_spec();
        let props = spec.input_schema["properties"].as_object().unwrap();
        assert_eq!(props.keys().collect::<Vec<_>>(), ["body", "key"]);
        assert_eq!(spec.input_schema["additionalProperties"], false);
        let dir = tempfile::tempdir().unwrap();
        let (s, _p) = sender(dir.path(), "toolu_9");
        let e = s
            .send(Some("t"), r#"{"body":"x","to":"other"}"#)
            .unwrap_err();
        assert!(e.to_string().contains("unknown field `to`"), "{e}");
    }

    /// I5-child-mail: the row goes to the parent's session, from the launch's sender and cwd,
    /// never cross-cwd; a retry of the same call is the same row.
    #[test]
    fn msg_send_sends_to_parent_session_only() {
        let dir = tempfile::tempdir().unwrap();
        let (s, parent) = sender(dir.path(), "toolu_9");
        let out = s.send(Some("toolu_c1"), r#"{"body":"found it"}"#).unwrap();
        let r = row(&s, id_of(&out));
        let got = (
            r.addressed_session_id.as_str(),
            r.sender.as_str(),
            r.cross_cwd,
        );
        assert_eq!(got, (parent.session_id(), "parent-rev", false));
        assert_eq!((r.body.as_str(), r.cwd.as_str()), ("found it", s.cwd()));
        let again = s.send(Some("toolu_c1"), r#"{"body":"found it"}"#).unwrap();
        assert_eq!(again, format!("already sent as mail {}", r.id));
    }

    /// chela#162 151.1: the child's cwd is resolved once, at startup. When the path it was
    /// started from stops resolving later (here a symlink turned into a loop), the mail still
    /// goes to the parent; the model is never told the mailbox store failed for the sender's
    /// own directory.
    #[cfg(unix)]
    #[test]
    fn a_cwd_resolved_at_startup_is_never_reread_by_a_send() {
        let dir = tempfile::tempdir().unwrap();
        let (_, parent) = sender(dir.path(), "toolu_9");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        let s = MailboxSender::new(
            parent.session_id().into(),
            "kid".into(),
            chela_context::ledger::canonical_cwd(&link).unwrap(),
            "toolu_9".into(),
            dir.path().join("s.db"),
        );
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&link, &link).unwrap();
        let out = s.send(Some("toolu_c1"), r#"{"body":"hi"}"#);
        assert!(
            out.as_ref().is_ok_and(|o| o.starts_with("sent as mail")),
            "{out:?}"
        );
    }

    /// B9: two children of one definition, each answering its own `toolu_1`, get different
    /// keys and both rows exist. Mutation f4 (key without the parent call id) reds this.
    #[test]
    fn concurrent_children_same_def_keys_do_not_collide() {
        let dir = tempfile::tempdir().unwrap();
        let (a, _p) = sender(dir.path(), "toolu_parent_a");
        let b = MailboxSender {
            parent_call_id: "toolu_parent_b".into(),
            ..a.clone()
        };
        let ra = a.send(Some("toolu_1"), r#"{"body":"from a"}"#).unwrap();
        let rb = b.send(Some("toolu_1"), r#"{"body":"from b"}"#).unwrap();
        assert!(rb.starts_with("sent as mail"), "{rb}");
        assert_ne!(
            row(&a, id_of(&ra)).dedupe_key,
            row(&a, id_of(&rb)).dedupe_key
        );
    }

    /// B15: with no call id an explicit key still dedupes; without one each call is a row.
    #[test]
    fn bridge_path_dedupes_only_on_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _p) = sender(dir.path(), "toolu_9");
        let keyed = r#"{"body":"x","key":"k1"}"#;
        let first = s.send(None, keyed).unwrap();
        assert_eq!(
            s.send(None, keyed).unwrap(),
            format!("already sent as mail {}", id_of(&first))
        );
        let one = s.send(None, r#"{"body":"y"}"#).unwrap();
        let two = s.send(None, r#"{"body":"y"}"#).unwrap();
        assert!(one.starts_with("sent") && two.starts_with("sent") && one != two);
        assert_eq!(row(&s, id_of(&one)).dedupe_key, None);
    }

    /// #122 R1/R2: a fault that may pass (clock, busy or locked DB, EMFILE) says to retry, with
    /// the same key only when one was given; a lasting one reads per kind (chela#129).
    #[test]
    fn transient_and_permanent_faults_read_differently() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _p) = sender(dir.path(), "toolu_9");
        let busy = rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(5), None);
        let io = std::io::Error::other("disk");
        let emfile = std::io::Error::from_raw_os_error(libc::EMFILE);
        for (e, want) in [
            (MailError::Clock("x"), TRANSIENT),
            (MailError::Store(busy.into()), TRANSIENT),
            (MailError::Store(emfile.into()), TRANSIENT),
            (
                MailError::Store(io.into()),
                "msg_send: the mailbox store failed",
            ),
        ] {
            assert_eq!(s.fault(&e, true).to_string(), want, "{e}");
        }
        assert_eq!(
            s.fault(&MailError::Clock("x"), false).to_string(),
            TRANSIENT_NO_KEY
        );
    }

    /// chela#129: a permanent fault reads per kind, never all as "unreachable", and never
    /// quotes a path or an OS string to the model.
    #[test]
    fn permanent_faults_read_per_kind_and_never_leak_a_path() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _p) = sender(dir.path(), "toolu_9");
        let deny = MailError::Open {
            path: "/very/secret/sessions.db".into(),
            source: std::io::Error::from(std::io::ErrorKind::PermissionDenied).into(),
        };
        let corrupt = MailError::Store(
            rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(11), None).into(),
        );
        let missing = MailError::Store(std::io::Error::from(std::io::ErrorKind::NotFound).into());
        let texts: Vec<String> = [&deny, &corrupt, &missing]
            .iter()
            .map(|e| s.fault(e, true).to_string())
            .collect();
        assert_eq!(texts[0], "msg_send: the mailbox store refused access");
        assert_eq!(texts[1], "msg_send: the mailbox store is damaged");
        assert_eq!(texts[2], UNREACHABLE);
        assert_ne!(texts[0], texts[1]);
        for t in &texts {
            assert!(!t.contains("/very/secret"), "{t}");
            assert!(!t.contains("No such file"), "{t}");
        }
    }

    /// chela#162 item 144.5c: every kind reads its own fixed text, and an error whose own
    /// Display quotes a secret path never reaches the model.
    #[test]
    fn every_store_kind_reads_fixed_text_and_never_leaks() {
        use chela_context::store::{StoreError as SE, StoreErrorKind as K};
        use rusqlite::ffi;
        const SECRET: &str = "/very/secret/sessions.db";
        let sql = |extended: i32| {
            SE::Sql(rusqlite::Error::SqliteFailure(
                ffi::Error::new(extended),
                Some(SECRET.into()),
            ))
        };
        let io = |k| SE::Io(std::io::Error::new(k, SECRET));
        let cases = || -> Vec<(K, SE, &str)> {
            vec![
                (K::MissingDb, io(std::io::ErrorKind::NotFound), UNREACHABLE),
                (
                    K::Permission,
                    io(std::io::ErrorKind::PermissionDenied),
                    "msg_send: the mailbox store refused access",
                ),
                (
                    K::Locked,
                    sql(ffi::SQLITE_BUSY),
                    "msg_send: the mailbox store is locked",
                ),
                (
                    K::ReadonlyWal,
                    sql(ffi::SQLITE_READONLY_RECOVERY),
                    "msg_send: the mailbox store is read-only",
                ),
                (
                    K::Corrupt,
                    sql(ffi::SQLITE_CORRUPT),
                    "msg_send: the mailbox store is damaged",
                ),
                (
                    K::CannotOpen,
                    sql(ffi::SQLITE_CANTOPEN),
                    "msg_send: the mailbox store could not be opened",
                ),
                (
                    K::DiskFull,
                    sql(ffi::SQLITE_FULL),
                    "msg_send: the mailbox store has no free space",
                ),
                (
                    K::IoFailure,
                    sql(ffi::SQLITE_IOERR),
                    "msg_send: the mailbox store failed",
                ),
                (
                    K::Io,
                    io(std::io::ErrorKind::Other),
                    "msg_send: the mailbox store failed",
                ),
                (
                    K::Other(ffi::SQLITE_CONSTRAINT),
                    sql(ffi::SQLITE_CONSTRAINT),
                    "msg_send: the mailbox store failed",
                ),
                (
                    K::Sql,
                    SE::Sql(rusqlite::Error::InvalidParameterName(SECRET.into())),
                    "msg_send: the mailbox store failed",
                ),
                (
                    K::Clock,
                    SE::Clock(SECRET.into()),
                    "msg_send: the mailbox clock could not be read",
                ),
                (
                    K::Store,
                    SE::OwnershipLost,
                    "msg_send: the mailbox could not be written",
                ),
            ]
        };
        assert_eq!(cases().len(), 13, "one case per StoreErrorKind");
        for ((kind, a, want), (_, b, _)) in cases().into_iter().zip(cases()) {
            assert_eq!(a.kind(), kind, "{a}");
            // OwnershipLost carries no text; every other kind's Display quotes the path.
            assert!(
                kind == K::Store || a.to_string().contains("secret"),
                "the error quotes a path: {a}"
            );
            for e in [
                MailError::Store(a),
                MailError::Open {
                    path: SECRET.into(),
                    source: b,
                },
            ] {
                let text = permanent_fault_text(&e);
                assert_eq!(text, want, "{kind:?}");
                assert!(!text.contains("secret"), "{text}");
            }
        }
    }

    /// chela#162 items 144.5e / 144.L2: both matches name every `MailError` variant (no
    /// wildcard, so a new variant must be routed); a rule that is not a store fault reads as
    /// the generic write failure if it reaches `fault`, and only the four model rules reach
    /// the model. `Clock` never reaches the per-kind text through `fault` (it is transient),
    /// while `Locked` does: a busy `Open` or WAL switch is not transient.
    #[test]
    fn non_store_errors_take_the_generic_text_and_only_model_rules_reach_the_model() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _p) = sender(dir.path(), "toolu_9");
        let generic = "msg_send: the mailbox could not be written";
        for e in [
            MailError::UnknownRecipient,
            MailError::InvalidMessage("body"),
            MailError::DedupeConflict { id: 1 },
            MailError::RateLimited { retry_after_ms: 1 },
            MailError::MailboxFull,
            MailError::NotFound,
            MailError::AlreadyTerminal {
                state: mailbox::MailState::Pending,
            },
            MailError::NotOwner,
        ] {
            assert_eq!(s.fault(&e, true).to_string(), generic, "{e}");
        }
        assert_eq!(
            permanent_fault_text(&MailError::Clock("x")),
            "msg_send: the mailbox clock could not be read"
        );
        let busy = || rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(5), None);
        for e in [
            chela_context::store::StoreError::WalSwitch(busy()),
            chela_context::store::StoreError::Open {
                sql: busy(),
                gone: false,
            },
        ] {
            let text = s.fault(&MailError::Store(e), true).to_string();
            assert_eq!(text, "msg_send: the mailbox store is locked");
        }
        assert!(model_error(&MailError::InvalidMessage("body")).is_some());
        assert!(model_error(&MailError::RateLimited { retry_after_ms: 1 }).is_some());
        assert!(model_error(&MailError::MailboxFull).is_some());
        assert!(model_error(&MailError::DedupeConflict { id: 1 }).is_some());
        for e in [
            MailError::UnknownRecipient,
            MailError::NotFound,
            MailError::NotOwner,
            MailError::Clock("x"),
        ] {
            assert!(model_error(&e).is_none(), "{e}");
        }
    }

    /// chela#129: a sessions DB that is a symlink is the store, not an unreachable parent.
    #[cfg(unix)]
    #[test]
    fn db_symlink_is_not_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _p) = sender(dir.path(), "toolu_9");
        let link = dir.path().join("link.db");
        std::os::unix::fs::symlink(&s.db_path, &link).unwrap();
        let via_link = MailboxSender {
            db_path: link,
            ..s.clone()
        };
        let out = via_link
            .send(Some("toolu_s"), r#"{"body":"via link"}"#)
            .unwrap();
        assert!(out.starts_with("sent as mail"), "{out}");
        assert_eq!(row(&via_link, id_of(&out)).body, "via link");
    }

    /// B11-B13: what the model sees for an unreachable parent, a bad body and a rate limit.
    #[test]
    fn msg_send_errors_reach_the_model() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _p) = sender(dir.path(), "toolu_9");
        let err =
            |s: &MailboxSender, input: &str| s.send(Some("t"), input).unwrap_err().to_string();
        let gone = MailboxSender {
            parent_session_id: "gone".into(),
            ..s.clone()
        };
        assert_eq!(err(&gone, r#"{"body":"x"}"#), UNREACHABLE);
        let missing = MailboxSender {
            db_path: dir.path().join("none.db"),
            ..s.clone()
        };
        assert_eq!(err(&missing, r#"{"body":"x"}"#), UNREACHABLE);
        assert!(!dir.path().join("none.db").exists(), "no DB created");
        assert!(err(&s, r#"{"body":""}"#).contains("invalid message: body"));
        let big = json!({ "body": "x".repeat(mailbox::MAIL_BODY_MAX + 1) }).to_string();
        assert!(err(&s, &big).contains("invalid message: body"));
        assert!(err(&s, r#"{"body":"x","key":"a b"}"#).contains("key must match"));
        for n in 0..mailbox::RATE_PER_SENDER_PER_MIN {
            s.send(None, &json!({ "body": format!("m{n}") }).to_string())
                .unwrap();
        }
        assert!(err(&s, r#"{"body":"late"}"#).starts_with("msg_send: rate limited, retry in"));
    }
}
