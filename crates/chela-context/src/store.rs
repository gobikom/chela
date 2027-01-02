use std::collections::HashSet;
use std::fmt::{Display, Formatter};
use std::fs;
use std::io::Write;

/// chela#512: stderr is a final write.
fn stderr() -> chela_transport::scrub::FinalMaskWriter<std::io::Stderr> {
    chela_transport::scrub::FinalMaskWriter::new(std::io::stderr())
}
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};

use crate::json::JsonValue;
use crate::ledger::{LedgerClock, SystemClock};
use crate::mailbox::{self, MailAck, SaveAcks};
use crate::redactor::{folded_form, SecretRedactor};
use crate::session::{ConversationMessage, Session, SessionError};
use crate::usage::Spend;

#[derive(Debug, Clone, PartialEq)]
pub struct ArchivedTaskRecord {
    pub task_number: u32,
    pub started_at_unix_secs: u64,
    pub ended_at_unix_secs: u64,
    pub start_turn: u32,
    pub end_turn: u32,
    /// chela#884/#870: session spend before and after the task, and the task's own; `None`
    /// (stored NULL) when unknown — calls were made and none could be priced — never 0.
    pub start_cost_usd: Option<f64>,
    pub end_cost_usd: Option<f64>,
    pub turns: u32,
    pub cost_usd: Option<f64>,
    /// chela#884: the task's provider calls, and those its cost leaves out.
    pub calls: u32,
    pub unpriced_calls: u32,
    pub usage_missing_calls: u32,
    /// `registry` or `builtin`: where the task's price came from; pre-column rows read `builtin`.
    pub pricing_source: String,
    pub outcome: String,
    pub task_state_json: Option<String>,
    pub delegation_json: Option<String>,
}

#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    Sql(rusqlite::Error),
    /// The WAL switch of a new sessions.db stayed `BUSY` through every retry (chela#162 item 90).
    WalSwitch(rusqlite::Error),
    /// A read-only open that failed: the SQLite error (extended code kept) and whether a `stat`
    /// afterwards found no file there. The `stat` only refines the kind; it never replaces the error.
    Open {
        sql: rusqlite::Error,
        gone: bool,
    },
    Session(SessionError),
    OwnershipLost,
    /// A model `set_goal` tried to replace a goal the operator (or a parent session) set.
    GoalProtected,
    /// The ledger clock an acking save reads could not be read; the save wrote nothing (#95).
    Clock(String),
}

impl Display for StoreError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Sql(e) | Self::Open { sql: e, .. } => write!(f, "{e}"),
            Self::WalSwitch(e) => write!(f, "switching the sessions database to WAL timed out waiting for a lock: {e}"),
            Self::Session(e) => write!(f, "{e}"),
            Self::Clock(e) => write!(f, "ledger clock: {e}"),
            Self::GoalProtected => write!(f, "the session goal was set by the operator or a parent session; set_goal cannot replace it — ask the operator to change it with /goal"),
            Self::OwnershipLost => write!(f, "session ownership was taken by another chela process (heartbeat lapsed >120s) — this session's persistence is now read-only"),
        }
    }
}
/// Why a store call failed, as a closed set (chela#121); [`StoreErrorKind::as_str`] is the fixed,
/// non-secret token the ledger digest's `error` field carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreErrorKind {
    /// The database file is gone.
    MissingDb,
    /// The OS refused access (a file mode, a read-only database).
    Permission,
    /// Another connection holds the lock (`BUSY`, `LOCKED`).
    Locked,
    /// A read-only handle cannot make, lock or recover the WAL or its `-shm` file.
    ReadonlyWal,
    /// The file is damaged or not a database (`CORRUPT`, `NOTADB`).
    Corrupt,
    /// SQLite could not open the file for a reason the OS error does not name.
    CannotOpen,
    /// The disk is full.
    DiskFull,
    /// The OS failed a read, write, sync or lock under SQLite (`IOERR*`).
    IoFailure,
    /// Any other io error.
    Io,
    /// An SQLite result code with no kind of its own; the code is kept.
    Other(i32),
    /// An rusqlite error that is not an SQLite failure (a conversion, a missing row).
    Sql,
    Clock,
    /// Anything else from the session store.
    Store,
}

impl StoreErrorKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingDb => "missing_db",
            Self::Permission => "permission",
            Self::Locked => "locked",
            Self::ReadonlyWal => "readonly_wal",
            Self::Corrupt => "corrupt",
            Self::CannotOpen => "cannot_open",
            Self::DiskFull => "disk_full",
            Self::IoFailure => "io_failure",
            Self::Io => "io",
            Self::Other(_) => "other",
            Self::Sql => "sql",
            Self::Clock => "clock",
            Self::Store => "store",
        }
    }

    /// The token for human-readable text, keeping the SQLite result code for `Other(code)`
    /// (`other(261)`) instead of dropping it (chela#134 Low). `as_str` stays the closed fixed
    /// token that the digest's `error` field carries.
    #[must_use]
    pub fn describe(self) -> String {
        match self {
            Self::Other(code) => format!("other({code})"),
            other => other.as_str().to_owned(),
        }
    }
}

/// The kind of one rusqlite error: a closed match over the result codes it names, and
/// `Other(code)` (the code kept) for one it does not.
fn sql_kind(e: &rusqlite::Error) -> StoreErrorKind {
    use rusqlite::ffi::{self, ErrorCode as C};
    use StoreErrorKind as K;
    let rusqlite::Error::SqliteFailure(f, _) = e else {
        return K::Sql;
    };
    match f.extended_code {
        // A read-only handle that cannot recover, lock, create or place the WAL / -shm.
        ffi::SQLITE_READONLY_RECOVERY
        | ffi::SQLITE_READONLY_CANTLOCK
        | ffi::SQLITE_READONLY_CANTINIT
        | ffi::SQLITE_READONLY_DIRECTORY => return K::ReadonlyWal,
        _ => {}
    }
    match f.code {
        C::DatabaseBusy | C::DatabaseLocked => K::Locked,
        C::DatabaseCorrupt | C::NotADatabase => K::Corrupt,
        C::PermissionDenied | C::ReadOnly | C::AuthorizationForStatementDenied => K::Permission,
        C::CannotOpen => K::CannotOpen,
        C::DiskFull => K::DiskFull,
        C::SystemIoFailure | C::NoLargeFileSupport => K::IoFailure,
        // Every other code (the enum is non-exhaustive) keeps its number.
        _ => K::Other(f.extended_code),
    }
}

impl StoreError {
    /// The failure's kind (never its text, which can quote a path or a statement).
    #[must_use]
    pub fn kind(&self) -> StoreErrorKind {
        use std::io::ErrorKind::{NotFound, PermissionDenied};
        match self {
            Self::Io(e) if e.kind() == NotFound => StoreErrorKind::MissingDb,
            Self::Io(e) if e.kind() == PermissionDenied => StoreErrorKind::Permission,
            Self::Io(_) => StoreErrorKind::Io,
            Self::Open { gone: true, .. } => StoreErrorKind::MissingDb,
            Self::Open { sql, .. } | Self::Sql(sql) | Self::WalSwitch(sql) => sql_kind(sql),
            Self::Clock(_) => StoreErrorKind::Clock,
            Self::Session(_) | Self::OwnershipLost | Self::GoalProtected => StoreErrorKind::Store,
        }
    }
}
impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::WalSwitch(e) => Some(e),
            _ => None,
        }
    }
}
impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sql(e)
    }
}
impl From<SessionError> for StoreError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    pub id: String,
    pub updated_at: String,
    pub model: String,
    pub cwd: String,
    pub status: String,
    pub task_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchResult {
    pub session_id: String,
    pub message_id: u64,
    pub plain_text: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResumedState {
    pub session: Session,
    pub completed_tasks: Vec<String>,
    pub next_task_number: u32,
    pub turn_number: u32,
    /// chela#870: the session's last persisted spend; `None` for a row written before it was
    /// recorded, whose prior spend is therefore unknown.
    pub spend: Option<Spend>,
}

/// Outcome of [`SessionStore::select_for_resume`].
pub enum Selected {
    /// The latest session for the cwd was claimed.
    Resumed(SessionStore),
    /// The latest session was busy but proven goal-free (and, when asked, proactive-free); a
    /// new session row replaced it in the same transaction.
    Fresh(SessionStore),
    /// A fresh replacement is not allowed; the text names the session and the reason. An
    /// empty text means "no resumable session" for the `resume_latest` wrapper.
    Refused(String),
}

/// A session row nobody holds live: what a resume may claim.
const CLAIMABLE: &str =
    "(owner_token IS NULL OR heartbeat_at <= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-120 seconds'))";
/// The row `--continue <id>` (`?1`, cwd `?2`) and a resume of the latest (cwd `?1`) select.
const NAMED_ROW: &str = "FROM sessions WHERE id = ?1 AND cwd = ?2";
const LATEST_ROW: &str = "FROM sessions WHERE cwd = ?1 ORDER BY updated_at DESC, id DESC LIMIT 1";

/// Where [`SessionStore::default_path`] points when `CHELA_HOME` is refused (chela#157). The name
/// says why, for a caller that prints the path itself.
pub const REFUSED_HOME: &str = "/dev/null/chela-home-must-be-an-absolute-path";

/// chela#157: why no store can be opened at `path` when it is under [`REFUSED_HOME`]; `None` for
/// any other path. The user never typed that path, so a message shows this text instead.
#[must_use]
pub fn refused_home(path: &Path) -> Option<std::io::Error> {
    path.starts_with(REFUSED_HOME).then(|| {
        let var = chela_transport::home::CHELA_HOME_ENV;
        let why = format!("{var} must be an absolute path");
        std::io::Error::new(std::io::ErrorKind::InvalidInput, why)
    })
}

/// The most sessions [`SessionStore::list`] and [`list_sessions`] return.
pub const SESSION_LIST_LIMIT: usize = 50;

pub struct SessionStore {
    db: Connection,
    db_path: PathBuf,
    session_id: String,
    owner_token: String,
    degraded: bool,
    heartbeat_stop: Option<Arc<AtomicBool>>,
    heartbeat_handle: Option<JoinHandle<()>>,
}

impl SessionStore {
    /// `<chela home>/sessions.db` when `CHELA_HOME` is set, else under `$XDG_DATA_HOME` or
    /// `~/.local/share`. chela#157: the chela home comes from the one `CHELA_HOME` reader. A
    /// relative value is refused, and this returns [`REFUSED_HOME`]`/sessions.db` instead: no
    /// open, create or read can use a path under `/dev/null`, so callers fail, never the cwd.
    pub fn default_path() -> PathBuf {
        match chela_transport::home::explicit_chela_home() {
            Ok(Some(home)) => return home.join("sessions.db"),
            Ok(None) => {}
            Err(_) => return Path::new(REFUSED_HOME).join("sessions.db"),
        }
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
            .unwrap_or_else(|| PathBuf::from("."))
            .join("chela/sessions.db")
    }

    /// Create or repair the private store directory without opening the database.
    pub fn prepare_home(path: &Path) -> Result<()> {
        #[cfg(unix)]
        let _umask_guard = UmaskGuard::restrictive();
        ensure_private_parent(path)
    }

    pub fn open_or_create(path: &Path, model: &str, cwd: &str) -> Result<Self> {
        #[cfg(unix)]
        let _umask_guard = UmaskGuard::restrictive();
        ensure_private_parent(path)?;
        let db = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        init_db(&db)?;
        let id = make_token();
        let owner_token = make_token();
        db.execute(
            "INSERT INTO sessions (id, created_at, updated_at, model, cwd, status, owner_token, heartbeat_at) VALUES (?1, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ?2, ?3, 'active', ?4, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))",
            params![id, model, cwd, owner_token],
        )?;
        let mut store = Self::from_existing(db, path.to_path_buf(), id, owner_token);
        store.start_heartbeat();
        Ok(store)
    }

    /// The session `--resume`/`--continue` would take for `cwd`, if it is free. A wrapper over
    /// the single-transaction select that never inserts a fresh row.
    pub fn resume_latest(path: &Path, cwd: &str) -> Result<Option<Self>> {
        match Self::select_inner(path, cwd, "", false, false, None)? {
            Selected::Resumed(store) => Ok(Some(store)),
            Selected::Refused(_) => Ok(None),
            Selected::Fresh(_) => unreachable!("resume_latest passes allow_fresh=false"),
        }
    }

    /// SESSION-SELECT-PROOF: in ONE write transaction, select the latest session for `cwd`
    /// (`updated_at DESC, id DESC`), try to claim it, and — when the claim is refused — prove
    /// that same row has no goal (and, with `need_no_proactive`, no `proactive_state` row)
    /// before inserting a fresh session row. Any goal, proactive row or error refuses.
    pub fn select_for_resume(
        path: &Path,
        cwd: &str,
        model: &str,
        need_no_proactive: bool,
    ) -> Result<Selected> {
        Self::select_inner(path, cwd, model, need_no_proactive, true, None)
    }

    /// chela#46: claim the named session `id` for `cwd` (`--continue <id>`, interactive).
    /// Same claim as the latest-session path, but a missing id, another cwd's session or a
    /// live owner is `Refused` with a reason; a fresh row is never inserted in its place.
    pub fn select_named(path: &Path, cwd: &str, id: &str) -> Result<Selected> {
        validate_session_id(id).map_err(|e| StoreError::Io(std::io::Error::other(e)))?;
        Self::select_inner(path, cwd, "", false, false, Some(id))
    }

    fn select_inner(
        path: &Path,
        cwd: &str,
        model: &str,
        need_no_proactive: bool,
        allow_fresh: bool,
        named: Option<&str>,
    ) -> Result<Selected> {
        #[cfg(unix)]
        let _umask_guard = UmaskGuard::restrictive();
        ensure_private_parent(path)?;
        let mut db = Connection::open(path)?;
        init_db(&db)?;
        let owner_token = make_token();
        // An empty reason means "no resumable session"; a named refusal always says why.
        let refused = |why: &str| {
            Selected::Refused(named.map_or_else(String::new, |n| format!("session {n} {why}")))
        };
        let (id, resumed) = {
            let tx = write_transaction(&mut db)?;
            let row: Option<String> = match named {
                Some(n) => tx.query_row(&format!("SELECT id {NAMED_ROW}"), [n, cwd], |r| r.get(0)),
                None => tx.query_row(&format!("SELECT id {LATEST_ROW}"), [cwd], |r| r.get(0)),
            }
            .optional()?;
            if let Some(id) = &row {
                tx.execute(
                    &format!("UPDATE sessions SET status='active', owner_token=?1, heartbeat_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id=?2 AND {CLAIMABLE}"),
                    params![owner_token, id],
                )?;
                if tx.changes() == 1 {
                    tx.commit()?;
                    (id.clone(), true)
                } else {
                    if !allow_fresh {
                        return Ok(refused("is in use by another live chela process"));
                    }
                    if let Some(reason) = fresh_refusal(&tx, id, need_no_proactive)? {
                        return Ok(Selected::Refused(reason));
                    }
                    let fresh = insert_fresh_row(&tx, model, cwd, &owner_token)?;
                    tx.commit()?;
                    (fresh, false)
                }
            } else {
                if !allow_fresh {
                    return Ok(refused("does not exist for this working directory"));
                }
                let fresh = insert_fresh_row(&tx, model, cwd, &owner_token)?;
                tx.commit()?;
                (fresh, false)
            }
        };
        let mut store = Self::from_existing(db, path.to_path_buf(), id, owner_token);
        store.start_heartbeat();
        Ok(if resumed {
            Selected::Resumed(store)
        } else {
            Selected::Fresh(store)
        })
    }

    /// chela#815: the model of the session a resume in `cwd` would claim (`named`, else the
    /// latest). Read only: nothing is created or claimed; `None` when it cannot be told.
    #[must_use]
    pub fn recorded_model(path: &Path, cwd: &str, named: Option<&str>) -> Option<String> {
        let (_, model, free) = Self::resume_row(path, cwd, named)?;
        free.then_some(model)
    }

    /// The id and model of that session, and whether it is free: `false` while another
    /// process holds it. Read only, like `recorded_model`.
    #[must_use]
    pub fn resume_row(
        path: &Path,
        cwd: &str,
        named: Option<&str>,
    ) -> Option<(String, String, bool)> {
        let db = open_read_only(path).ok()?;
        let row = |r: &rusqlite::Row<'_>| {
            let free = r.get::<_, Option<bool>>(2)?.unwrap_or(false);
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, free))
        };
        let select = |from| format!("SELECT id, model, {CLAIMABLE} {from}");
        match named {
            Some(id) => {
                validate_session_id(id).ok()?;
                db.query_row(&select(NAMED_ROW), [id, cwd], row)
            }
            None => db.query_row(&select(LATEST_ROW), [cwd], row),
        }
        .ok()
    }

    /// Why a fresh session may NOT replace THIS (already claimed) session, or `None` when it
    /// may: it has a goal, or `need_no_proactive` and it has a `proactive_state` row.
    pub fn fresh_guard(&self, need_no_proactive: bool) -> Result<Option<String>> {
        fresh_refusal(&self.db, &self.session_id, need_no_proactive)
    }

    pub fn list(path: &Path, cwd: Option<&str>) -> Result<Vec<SessionSummary>> {
        #[cfg(unix)]
        let _umask_guard = UmaskGuard::restrictive();
        ensure_private_parent(path)?;
        let db = Connection::open(path)?;
        init_db(&db)?;
        let (scope, bind): (&str, Vec<String>) = if let Some(cwd) = cwd {
            ("WHERE cwd=?1", vec![cwd.to_string()])
        } else {
            ("", vec![])
        };
        let mut stmt = db.prepare(&format!("SELECT id, updated_at, model, cwd, status, task_count FROM sessions {scope} ORDER BY updated_at DESC LIMIT {SESSION_LIST_LIMIT}"))?;
        let rows = if bind.is_empty() {
            stmt.query_map([], row_to_summary)?
        } else {
            stmt.query_map([&bind[0]], row_to_summary)?
        };
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    fn from_existing(
        db: Connection,
        db_path: PathBuf,
        session_id: String,
        owner_token: String,
    ) -> Self {
        Self {
            db,
            db_path,
            session_id,
            owner_token,
            degraded: false,
            heartbeat_stop: None,
            heartbeat_handle: None,
        }
    }

    pub fn save_turn(&mut self, session: &Session, turn: u32, spend: &Spend) -> Result<()> {
        self.save_turn_acking(session, turn, spend, &[], &SystemClock)
            .map(drop)
    }

    /// `save_turn` that also acks `acks` and reconciles provenance in the same transaction
    /// (`mailbox` I5-ack). An ack outcome never fails the save; an unreadable clock does.
    pub fn save_turn_acking(
        &mut self,
        session: &Session,
        turn: u32,
        spend: &Spend,
        acks: &[MailAck],
        clock: &dyn LedgerClock,
    ) -> Result<SaveAcks> {
        let tx = write_transaction(&mut self.db)?;
        let (sid, tok) = (&self.session_id, &self.owner_token);
        let acked = sync_and_ack_in_tx(&tx, sid, tok, session, turn, acks, clock)?;
        tx.execute(
            &format!("UPDATE sessions SET updated_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), heartbeat_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), {SPEND_SET} WHERE id=?1 AND owner_token=?2"),
            params![self.session_id, self.owner_token, spend.usd, spend.calls, spend.usage_missing_calls, spend.unpriced_calls],
        )?;
        if tx.changes() != 1 {
            return Err(StoreError::OwnershipLost);
        }
        tx.commit()?;
        self.degraded = false;
        Ok(acked)
    }

    pub fn archive_and_save(
        &mut self,
        task: &ArchivedTaskRecord,
        session: &Session,
        turn: u32,
        spend: &Spend,
    ) -> Result<()> {
        self.archive_and_save_acking(task, session, turn, spend, &[], &SystemClock)
            .map(drop)
    }

    /// `archive_and_save` with acks, exactly as [`Self::save_turn_acking`].
    pub fn archive_and_save_acking(
        &mut self,
        task: &ArchivedTaskRecord,
        session: &Session,
        turn: u32,
        spend: &Spend,
        acks: &[MailAck],
        clock: &dyn LedgerClock,
    ) -> Result<SaveAcks> {
        let tx = write_transaction(&mut self.db)?;
        let (sid, tok) = (&self.session_id, &self.owner_token);
        let acked = sync_and_ack_in_tx(&tx, sid, tok, session, turn, acks, clock)?;
        tx.execute(
            "INSERT INTO tasks (session_id, task_number, started_at, ended_at, start_turn, end_turn, start_cost_usd, end_cost_usd, turns, cost_usd, outcome, task_state_json, delegation_json, pricing_source, calls, unpriced_calls, usage_missing_calls) VALUES (?1, ?2, datetime(?3, 'unixepoch'), datetime(?4, 'unixepoch'), ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                self.session_id,
                task.task_number,
                task.started_at_unix_secs,
                task.ended_at_unix_secs,
                task.start_turn,
                task.end_turn,
                task.start_cost_usd,
                task.end_cost_usd,
                task.turns,
                task.cost_usd,
                task.outcome,
                task.task_state_json,
                task.delegation_json,
                task.pricing_source,
                task.calls,
                task.unpriced_calls,
                task.usage_missing_calls,
            ],
        )?;
        tx.execute(
            &format!("UPDATE sessions SET updated_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), heartbeat_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), task_count=(SELECT COUNT(*) FROM tasks WHERE session_id=?1 AND ended_at IS NOT NULL), {SPEND_SET} WHERE id=?1 AND owner_token=?2"),
            params![self.session_id, self.owner_token, spend.usd, spend.calls, spend.usage_missing_calls, spend.unpriced_calls],
        )?;
        if tx.changes() != 1 {
            return Err(StoreError::OwnershipLost);
        }
        tx.commit()?;
        self.degraded = false;
        Ok(acked)
    }

    pub fn save_task_result(&mut self, task_number: u32, result_json: &str) -> Result<bool> {
        let tx = write_transaction(&mut self.db)?;
        tx.execute(
            "UPDATE tasks SET result_json=?1 WHERE session_id=?2 AND task_number=?3",
            params![result_json, self.session_id, task_number],
        )?;
        let updated = tx.changes() == 1;
        tx.execute(
            "UPDATE sessions SET updated_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), heartbeat_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id=?1 AND owner_token=?2",
            params![self.session_id, self.owner_token],
        )?;
        if tx.changes() != 1 {
            return Err(StoreError::OwnershipLost);
        }
        tx.commit()?;
        Ok(updated)
    }

    /// chela#888 P3a: the durable goal of this session, if any.
    pub fn load_goal(&self) -> Result<Option<GoalRow>> {
        Ok(self
            .db
            .query_row(
                "SELECT goal, status, base_commit, set_by FROM goals WHERE session_id=?1",
                [&self.session_id],
                |r| {
                    Ok(GoalRow {
                        goal: r.get(0)?,
                        status: r.get(1)?,
                        base_commit: r.get(2)?,
                        set_by: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    /// chela#888 P3a: upsert the durable goal. `set_by` is `operator`, `model` or `continued`.
    /// Nothing is committed when this process no longer owns the session.
    pub fn set_goal(&mut self, goal: &str, set_by: &str) -> Result<()> {
        let tx = write_transaction(&mut self.db)?;
        // GOAL-OPERATOR-AUTHORITY: a model write only replaces a goal the model itself set,
        // decided in the same statement as the write so a second process cannot race it.
        // chela#999 PR-4 (G13): and never one that is done or blocked — the upsert reopens.
        let guard = if set_by == "model" {
            " WHERE goals.set_by='model' AND goals.status='active'"
        } else {
            ""
        };
        let sql = format!(
            "INSERT INTO goals (session_id, goal, set_by) VALUES (?1, ?2, ?3) \
             ON CONFLICT(session_id) DO UPDATE SET goal=excluded.goal, set_by=excluded.set_by, \
             status='active', base_commit=NULL, updated_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now'){guard}"
        );
        tx.execute(&sql, params![self.session_id, goal, set_by])?;
        if tx.changes() == 0 {
            return Err(StoreError::GoalProtected);
        }
        tx.execute(
            "UPDATE sessions SET updated_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), heartbeat_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id=?1 AND owner_token=?2",
            params![self.session_id, self.owner_token],
        )?;
        if tx.changes() != 1 {
            return Err(StoreError::OwnershipLost);
        }
        tx.commit()?;
        Ok(())
    }

    /// chela#999 PR-4: write `goals.status` (`active`, `done`, `blocked: <why>`). Returns
    /// whether a goal row exists.
    pub fn set_goal_status(&mut self, status: &str) -> Result<bool> {
        self.update_goal(
            "UPDATE goals SET status=?2, updated_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now') \
             WHERE session_id=?1",
            status,
        )
    }

    /// chela#999 PR-4: record the goal's base commit once, while it is active and unset.
    pub fn set_goal_base(&mut self, sha: &str) -> Result<bool> {
        self.update_goal(
            "UPDATE goals SET base_commit=?2 WHERE session_id=?1 AND base_commit IS NULL \
             AND status='active'",
            sha,
        )
    }

    fn update_goal(&mut self, sql: &str, value: &str) -> Result<bool> {
        let tx = write_transaction(&mut self.db)?;
        tx.execute(sql, params![self.session_id, value])?;
        let changed = tx.changes() == 1;
        tx.execute(
            "UPDATE sessions SET updated_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), heartbeat_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id=?1 AND owner_token=?2",
            params![self.session_id, self.owner_token],
        )?;
        if tx.changes() != 1 {
            return Err(StoreError::OwnershipLost);
        }
        tx.commit()?;
        Ok(changed)
    }

    /// chela#888 P3a: delete the durable goal. Returns whether a row existed.
    pub fn clear_goal(&mut self) -> Result<bool> {
        let tx = write_transaction(&mut self.db)?;
        tx.execute("DELETE FROM goals WHERE session_id=?1", [&self.session_id])?;
        let deleted = tx.changes() == 1;
        tx.execute(
            "UPDATE sessions SET updated_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), heartbeat_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id=?1 AND owner_token=?2",
            params![self.session_id, self.owner_token],
        )?;
        if tx.changes() != 1 {
            return Err(StoreError::OwnershipLost);
        }
        tx.commit()?;
        Ok(deleted)
    }

    pub fn load_session(&self) -> Result<Session> {
        let order = message_order(&self.db)?;
        let mut stmt = self.db.prepare(&format!(
            "SELECT message_json FROM messages WHERE session_id=?1 ORDER BY {order}"
        ))?;
        let messages = stmt
            .query_map([&self.session_id], |r| r.get::<_, String>(0))?
            .map(|s| -> Result<ConversationMessage> {
                Ok(ConversationMessage::from_json(
                    &JsonValue::parse(&s?).map_err(SessionError::Json)?,
                )?)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Session::with_messages(1, messages))
    }

    pub fn load_runtime_state(&self) -> Result<ResumedState> {
        let session = self.load_session()?;
        let turn_number = self.db.query_row(
            "SELECT COALESCE(MAX(turn_number), 0) FROM messages WHERE session_id=?1",
            [&self.session_id],
            |r| r.get::<_, u32>(0),
        )?;
        let completed_tasks = self
            .db
            .prepare(
                "SELECT task_number, COALESCE(outcome, 'completed') FROM tasks WHERE session_id=?1 AND ended_at IS NOT NULL ORDER BY task_number",
            )?
            .query_map([&self.session_id], |r| {
                Ok(format!(
                    "task {}: {}",
                    r.get::<_, u32>(0)?,
                    r.get::<_, String>(1)?
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let next_task_number = self.db.query_row(
            "SELECT COALESCE(MAX(task_number), 0) + 1 FROM tasks WHERE session_id=?1",
            [&self.session_id],
            |r| r.get::<_, u32>(0),
        )?;
        let spend = self.db.query_row(
            "SELECT spend_usd, spend_calls, spend_usage_missing_calls, spend_unpriced_calls FROM sessions WHERE id=?1",
            [&self.session_id],
            // chela#870 R1: a save writes all four; a row missing any of them is no record
            // (legacy or inconsistent), so the spend reads unknown, never $0.
            |r| {
                let (usd, calls) = (r.get::<_, Option<f64>>(0)?, r.get::<_, Option<u32>>(1)?);
                let missing = r.get::<_, Option<u32>>(2)?;
                let unpriced = r.get::<_, Option<u32>>(3)?;
                Ok(usd.zip(calls).zip(missing.zip(unpriced)).map(
                    |((usd, calls), (usage_missing_calls, unpriced_calls))| Spend {
                        usd,
                        calls,
                        usage_missing_calls,
                        unpriced_calls,
                    },
                ))
            },
        )?;
        Ok(ResumedState {
            session,
            completed_tasks,
            next_task_number,
            turn_number,
            spend,
        })
    }

    pub fn search_messages(&self, query: &str) -> Result<Vec<SearchResult>> {
        let mut stmt = self.db.prepare("SELECT m.session_id, m.message_id, m.plain_text FROM messages_fts f JOIN messages m ON m.rowid=f.rowid JOIN sessions s ON s.id=m.session_id WHERE messages_fts MATCH ?1 AND s.cwd=(SELECT cwd FROM sessions WHERE id=?2) ORDER BY rank LIMIT 20")?;
        let rows = stmt.query_map(params![query, self.session_id], |r| {
            Ok(SearchResult {
                session_id: r.get(0)?,
                message_id: r.get(1)?,
                plain_text: r.get(2)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn mark_degraded(&mut self) {
        self.degraded = true;
    }
    pub fn is_degraded(&self) -> bool {
        self.degraded
    }
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// P2-b: this session's pending mail to inject now ([`mailbox::pull_pending`]), on the
    /// store's own connection and owner token.
    pub fn mail_pull(
        &self,
        exclude: &HashSet<i64>,
    ) -> std::result::Result<Vec<mailbox::MailRow>, mailbox::MailError> {
        mailbox::pull_pending(&self.db, &self.session_id, &self.owner_token, exclude)
    }

    /// P2-b: one owning-turn attempt on mail row `id` ([`mailbox::bump_attempt`]).
    pub fn mail_bump(
        &mut self,
        id: i64,
    ) -> std::result::Result<mailbox::MailState, mailbox::MailError> {
        mailbox::bump_attempt(&mut self.db, id, &self.session_id, &self.owner_token)
    }

    /// chela#43 P2-c2a: a second connection for the mail wake poller (as the ledger), bound
    /// to this session id and owner token; the token never leaves it.
    pub fn mail_probe(&self) -> Result<MailProbe> {
        let db = Connection::open(&self.db_path)?;
        db.pragma_update(None, "busy_timeout", 5000)?;
        Ok(MailProbe {
            db,
            session_id: self.session_id.clone(),
            owner_token: self.owner_token.clone(),
        })
    }

    /// chela#43 P6-b: a second connection for the ledger digest at compaction, opened
    /// `SQLITE_OPEN_READ_ONLY` without create (plus `query_only`), so it never writes and a
    /// database that has gone missing is an error, not a fresh empty file. The 250 ms
    /// `busy_timeout` applies to each statement, not to the probe as a whole: a stuck writer can
    /// cost each of the digest's statements that long.
    ///
    /// # Errors
    /// The open failed: `StoreError::Open` keeps the SQLite error and its extended code, and
    /// `gone` is set when a `stat` of the path then finds nothing (kind `missing_db`; the stat only
    /// refines the kind). A file the process may not read is `cannot_open`: SQLite does not say
    /// whether it is missing or denied, and the probe does not open the file a second time to ask.
    pub fn ledger_probe(&self) -> Result<LedgerProbe> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let db = Connection::open_with_flags(&self.db_path, flags).map_err(|sql| {
            let gone = std::fs::symlink_metadata(&self.db_path)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
            StoreError::Open { sql, gone }
        })?;
        db.pragma_update(None, "busy_timeout", 250)?;
        db.pragma_update(None, "query_only", 1)?;
        Ok(LedgerProbe { db })
    }

    /// chela#43 P6-d: a second read-write connection for the ledger watch sweep (own handle,
    /// as the heartbeat thread has), with a short 250 ms `busy_timeout` per statement so a
    /// write-locked database cannot hold the sweep past the watch's stop check (the sweep
    /// checks stop between queues and the join stays bounded).
    pub fn ledger_writer(&self) -> Result<Connection> {
        let db = Connection::open(&self.db_path)?;
        db.pragma_update(None, "busy_timeout", 250)?;
        Ok(db)
    }

    /// chela#999 PR-3: a second connection for the `--proactive` budget (own handle, as the
    /// heartbeat thread has), bound to this session id and owner token.
    pub fn proactive_ledger(&self) -> Result<ProactiveLedger> {
        let db = Connection::open(&self.db_path)?;
        db.pragma_update(None, "busy_timeout", 5000)?;
        Ok(ProactiveLedger {
            db,
            session_id: self.session_id.clone(),
            owner_token: self.owner_token.clone(),
        })
    }

    /// chela#999 PR-5: a second connection for this session's proposals (as the ledger).
    pub fn proposal_book(&self) -> Result<ProposalBook> {
        let db = Connection::open(&self.db_path)?;
        db.pragma_update(None, "busy_timeout", 5000)?;
        Ok(ProposalBook {
            db,
            session_id: self.session_id.clone(),
            owner_token: self.owner_token.clone(),
        })
    }

    /// Mark a session as migrated: record the handoff summary and optional WIP commit SHA.
    /// Only updates the row if it belongs to this store's owner_token.
    pub fn mark_migrated(
        &self,
        session_id: &str,
        summary: &str,
        commit_sha: Option<&str>,
    ) -> Result<()> {
        self.db.execute(
            "UPDATE sessions SET status='migrated', migrated_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), handoff_summary=?1, handoff_commit_sha=?2 WHERE id=?3 AND owner_token=?4",
            params![summary, commit_sha, session_id, self.owner_token],
        )?;
        Ok(())
    }

    /// Update the parent and chain_depth on an existing session row.
    /// Used by the `--continue` path in main.rs, where `build_runtime` already
    /// created the session and `seed_from_prior` is not called.
    pub fn update_chain_info(
        &self,
        session_id: &str,
        parent: &str,
        chain_depth: u32,
    ) -> Result<()> {
        self.db.execute(
            "UPDATE sessions SET parent=?1, chain_depth=?2 WHERE id=?3 AND owner_token=?4",
            params![parent, chain_depth, session_id, self.owner_token],
        )?;
        Ok(())
    }

    /// Create a continuation session linked to a parent. Returns `(new_session_id, owner_token)`.
    pub fn create_continued_session(
        &self,
        parent_id: &str,
        parent_chain_depth: u32,
        model: &str,
        cwd: &str,
    ) -> Result<(String, String)> {
        let id = make_token();
        let owner_token = make_token();
        let chain_depth = parent_chain_depth + 1;
        self.db.execute(
            "INSERT INTO sessions (id, created_at, updated_at, model, cwd, status, owner_token, heartbeat_at, parent, chain_depth) VALUES (?1, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ?2, ?3, 'active', ?4, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ?5, ?6)",
            params![id, model, cwd, owner_token, parent_id, chain_depth],
        )?;
        Ok((id, owner_token))
    }

    /// Load the continuation context from a prior (migrated) session.
    pub fn load_for_continue(&self, session_id: &str) -> Result<ContinueContext> {
        let (handoff_summary, handoff_commit_sha, chain_depth): (Option<String>, Option<String>, u32) =
            self.db.query_row(
                "SELECT handoff_summary, handoff_commit_sha, COALESCE(chain_depth, 0) FROM sessions WHERE id=?1",
                [session_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            ).map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => StoreError::Io(
                    std::io::Error::new(std::io::ErrorKind::NotFound, format!("session {session_id} not found")),
                ),
                other => StoreError::Sql(other),
            })?;

        // Load the most recent task_state_json from the prior session's tasks.
        let task_state_json: Option<String> = self.db.query_row(
            "SELECT task_state_json FROM tasks WHERE session_id=?1 ORDER BY task_number DESC LIMIT 1",
            [session_id],
            |r| r.get(0),
        ).optional()?.flatten();

        let task_state = task_state_json.as_deref().and_then(|json| {
            let value = match crate::json::JsonValue::parse(json) {
                Ok(v) => v,
                Err(e) => {
                    let _ = writeln!(
                        stderr(),
                        "[chela] WARNING: load_for_continue({session_id}): task_state JSON parse failed: {e}"
                    );
                    return None;
                }
            };
            match crate::session::task_state_from_json(&value) {
                Ok(ts) => Some(ts),
                Err(e) => {
                    let _ = writeln!(
                        stderr(),
                        "[chela] WARNING: load_for_continue({session_id}): task_state deserialization failed: {e}"
                    );
                    None
                }
            }
        });

        // GOAL-LOAD-FAILCLOSED: a read error is reported, never treated as "no goal".
        // chela#1074 G2: the provenance is read in the same row read as the text.
        let (goal, goal_set_by, goal_error) = match self
            .db
            .query_row(
                "SELECT goal, set_by FROM goals WHERE session_id=?1",
                [session_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()
        {
            Ok(Some((g, by))) => (Some(g), Some(by), None),
            Ok(None) => (None, None, None),
            Err(e) => (None, None, Some(e.to_string())),
        };

        Ok(ContinueContext {
            parent_id: session_id.to_string(),
            handoff_summary,
            task_state,
            handoff_commit_sha,
            chain_depth,
            goal,
            goal_set_by,
            goal_error,
        })
    }

    fn start_heartbeat(&mut self) {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let path = self.db_path.clone();
        let id = self.session_id.clone();
        let owner_token = self.owner_token.clone();
        self.heartbeat_stop = Some(stop);
        let handle = std::thread::Builder::new()
            .name("chela-heartbeat".into())
            .spawn(move || {
                let mut consecutive_failures: u32 = 0;
                let mut was_failing = false;
                while !thread_stop.load(Ordering::Relaxed) {
                    let sleep_secs = if consecutive_failures == 0 { 1 } else { (1u64 << consecutive_failures.min(2)).min(4) };
                    std::thread::sleep(Duration::from_secs(sleep_secs));
                    if thread_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    match beat(&path, &id, &owner_token) {
                        Ok(()) => {
                            if was_failing {
                                let _ = writeln!(stderr(), "[chela] NOTE: session heartbeat recovered after {consecutive_failures} failures");
                            }
                            consecutive_failures = 0;
                            was_failing = false;
                        }
                        Err(error) => {
                            consecutive_failures += 1;
                            if consecutive_failures == 4 && !was_failing { // chela#504: surface only persistent (4+) failures
                                let _ = writeln!(stderr(), "[chela] WARNING: session heartbeat failed: {error}");
                                was_failing = true;
                            }
                        }
                    }
                }
            });
        match handle {
            Ok(h) => self.heartbeat_handle = Some(h),
            Err(error) => {
                let _ = writeln!(stderr(), "[chela] WARNING: heartbeat thread spawn failed: {error} — persistence degraded");
                self.degraded = true;
            }
        }
    }
}

/// One heartbeat on its own connection. Opened without the create flag (chela#545): a database
/// deleted under a running session is an error here, never a new empty file at its path.
fn beat(path: &Path, id: &str, owner_token: &str) -> rusqlite::Result<()> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::default().difference(OpenFlags::SQLITE_OPEN_CREATE),
    )?;
    db.pragma_update(None, "busy_timeout", 5000)?;
    db.execute(
        "UPDATE sessions SET heartbeat_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id=?1 AND owner_token=?2",
        params![id, owner_token],
    )?;
    Ok(())
}

// ---- chela#412 Phase 2b: run-level budget tracking ----

/// Creates a new run row. Returns the run ID.
pub fn create_run(db: &rusqlite::Connection, run_id: &str, budget_max: Option<u64>) -> Result<()> {
    db.execute(
        "INSERT INTO runs (id, budget_max_tokens) VALUES (?1, ?2)",
        params![run_id, budget_max],
    )?;
    Ok(())
}

/// Adds cost tokens to a run and increments its chain_links count.
pub fn add_run_cost(db: &rusqlite::Connection, run_id: &str, tokens: u64) -> Result<()> {
    db.execute(
        "UPDATE runs SET budget_spent_tokens = budget_spent_tokens + ?1, chain_links = chain_links + 1 WHERE id = ?2",
        params![tokens, run_id],
    )?;
    Ok(())
}

/// Returns remaining budget tokens, or None if no budget cap.
pub fn run_budget_remaining(db: &rusqlite::Connection, run_id: &str) -> Result<Option<u64>> {
    let row: (Option<u64>, u64) = db.query_row(
        "SELECT budget_max_tokens, budget_spent_tokens FROM runs WHERE id = ?1",
        params![run_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(row.0.map(|max| max.saturating_sub(row.1)))
}

/// Mark a run as ended.
pub fn end_run(db: &rusqlite::Connection, run_id: &str, status: &str) -> Result<()> {
    db.execute(
        "UPDATE runs SET ended_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), status = ?1 WHERE id = ?2",
        params![status, run_id],
    )?;
    Ok(())
}

/// Find the most recent non-completed, non-owned session for a given cwd.
/// Used by the supervise loop to recover after kill-9 (no result file available).
/// Includes a heartbeat staleness guard (same as `resume_latest`) to avoid
/// grabbing a session that another live chela process is actively using.
pub fn latest_active_session(db: &rusqlite::Connection, cwd: &str) -> Result<Option<String>> {
    use rusqlite::OptionalExtension;
    db.query_row(
        "SELECT id FROM sessions WHERE cwd = ?1 AND status IN ('active', 'migrated') \
         AND (heartbeat_at IS NULL OR heartbeat_at <= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-120 seconds')) \
         ORDER BY updated_at DESC LIMIT 1",
        params![cwd],
        |r| r.get(0),
    )
    .optional()
    .map_err(Into::into)
}

/// A read-only session store. When the WAL has no `-shm`, the connection is a copy
/// in a private directory that is removed when this value is dropped.
pub struct ReadOnlyDb {
    conn: Connection,
    _scratch: Option<ScratchDir>,
}

impl std::ops::Deref for ReadOnlyDb {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.conn
    }
}

impl ReadOnlyDb {
    /// The private scratch directory holding this copy, when the WAL was copied.
    #[must_use]
    pub fn scratch_dir(&self) -> Option<&Path> {
        self._scratch.as_ref().map(|scratch| scratch.path.as_path())
    }
}

/// Removed after the connection, so the copy is closed before its directory goes.
struct ScratchDir {
    path: PathBuf,
    #[cfg(unix)]
    slot: usize,
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        // Stop intercepting signals before the directory is gone: a handler that
        // fired during normal teardown must not race the removal.
        #[cfg(unix)]
        scratch_signal::uninstall(self.slot);
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// SIGINT/SIGTERM/SIGABRT cleanup for the private WAL copies (B58 review round 5).
///
/// A killed process never runs `Drop`, so a copy would outlive it. While any
/// scratch directory exists, these three signals remove every published copy and
/// terminate. SIGKILL still skips this path; [`sweep_stale_scratch`] reclaims
/// those leftovers on the next run.
///
/// The handler is async-signal-safe: it only loads each slot's published flag,
/// then calls `unlink` and `rmdir` (async-signal-safe) before terminating. It
/// takes no lock, allocates nothing, and calls no `std::fs` function. SIGINT and
/// SIGTERM exit `128 + signal`; SIGABRT restores `SIG_DFL` and re-raises so the
/// process remains `WIFSIGNALED` and can still dump core.
#[cfg(unix)]
mod scratch_signal {
    use std::cell::UnsafeCell;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// How many scratch copies can be open (and cleaned) at once. A ninth fails
    /// closed rather than overwriting another copy's slot.
    const SLOT_COUNT: usize = 8;

    /// `PATH_MAX` is 1024 on macOS and 4096 on Linux; 4096 covers both with
    /// room for the NUL.
    const PATH_MAX: usize = 4096;

    /// One fixed NUL-terminated path buffer. The thread that installs the
    /// handler writes it before its slot is published; the bytes live for the
    /// whole process, so the handler never sees freed memory.
    struct PathBuffer {
        bytes: UnsafeCell<[u8; PATH_MAX]>,
    }

    // SAFETY: the only writer is the thread that claims the containing slot, and
    // it finishes every write before publishing; the buffer is a static that is
    // never freed.
    unsafe impl Sync for PathBuffer {}

    impl PathBuffer {
        const fn new() -> Self {
            Self {
                bytes: UnsafeCell::new([0; PATH_MAX]),
            }
        }

        /// Copy `path` and a NUL into the buffer. An over-long path stores an
        /// empty first byte instead of a truncated path, so `unlink`/`rmdir`
        /// see `""` and fail with `ENOENT` rather than acting on another file.
        fn set(&self, path: &Path) {
            let raw = path.as_os_str().as_bytes();
            // SAFETY: written before its slot is published (see `install`).
            let dest = unsafe { &mut *self.bytes.get() };
            if raw.len() >= PATH_MAX {
                dest[0] = 0;
                return;
            }
            dest[..raw.len()].copy_from_slice(raw);
            dest[raw.len()] = 0;
        }

        fn as_ptr(&self) -> *const libc::c_char {
            self.bytes.get().cast::<libc::c_char>()
        }
    }

    /// One cleanup slot: its own claim and publish flags and its own paths, so
    /// concurrent scratch copies never overwrite each other.
    struct ScratchSlot {
        claimed: AtomicBool,
        published: AtomicBool,
        dir: PathBuffer,
        files: [PathBuffer; 4],
    }

    impl ScratchSlot {
        const fn new() -> Self {
            Self {
                claimed: AtomicBool::new(false),
                published: AtomicBool::new(false),
                dir: PathBuffer::new(),
                files: [
                    PathBuffer::new(),
                    PathBuffer::new(),
                    PathBuffer::new(),
                    PathBuffer::new(),
                ],
            }
        }
    }

    static SLOTS: [ScratchSlot; SLOT_COUNT] = [const { ScratchSlot::new() }; SLOT_COUNT];
    /// How many slots currently hold the handler installed.
    static ACTIVE: AtomicUsize = AtomicUsize::new(0);
    /// Serialises the `ACTIVE` transition with the `signal()` calls, so a
    /// concurrent install can never save our own handler as the previous one.
    /// Used only in normal context; the signal handler never takes it.
    static INSTALL_LOCK: Mutex<()> = Mutex::new(());
    static PREVIOUS_INT: AtomicUsize = AtomicUsize::new(0);
    static PREVIOUS_TERM: AtomicUsize = AtomicUsize::new(0);
    static PREVIOUS_ABRT: AtomicUsize = AtomicUsize::new(0);

    /// Test-only probe: the first byte a path leaves in a buffer.
    #[cfg(test)]
    pub(super) fn probe_first_byte(path: &Path) -> u8 {
        static PROBE: PathBuffer = PathBuffer::new();
        PROBE.set(path);
        // SAFETY: test-only, single-threaded access to a static buffer.
        unsafe { (*PROBE.bytes.get())[0] }
    }

    extern "C" fn cleanup_and_stop(signo: libc::c_int) {
        // SAFETY: `unlink`, `rmdir`, `signal`, `raise` and `_exit` are
        // async-signal-safe; every pointer is a static NUL-terminated buffer that
        // outlives the process, and no lock or allocation is taken here.
        unsafe {
            for slot in &SLOTS {
                if slot.published.load(Ordering::Acquire) {
                    for file in &slot.files {
                        libc::unlink(file.as_ptr());
                    }
                    libc::rmdir(slot.dir.as_ptr());
                }
            }
            if signo == libc::SIGABRT {
                // Keep abort semantics: restore the default, unblock ABRT (the
                // kernel masks a signal during its own handler, so a bare raise
                // would only queue it), and re-raise. The process is then
                // WIFSIGNALED and may still dump core. `sigprocmask`, not
                // `pthread_sigmask`: the latter is not async-signal-safe, and on
                // these platforms `sigprocmask` affects the calling thread while
                // `raise` targets that same thread.
                libc::signal(libc::SIGABRT, libc::SIG_DFL);
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGABRT);
                libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
                libc::raise(libc::SIGABRT);
            }
            libc::_exit(128 + signo);
        }
    }

    /// Reserve a free slot with a compare-exchange; `None` means all are taken.
    pub(super) fn claim_slot() -> Option<usize> {
        SLOTS.iter().position(|slot| {
            slot.claimed
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        })
    }

    /// Give a claimed-but-unpublished slot back (a failed setup).
    pub(super) fn release_slot(slot: usize) {
        SLOTS[slot].published.store(false, Ordering::Release);
        SLOTS[slot].claimed.store(false, Ordering::Release);
    }

    /// Fill a claimed slot, publish it, and install the handlers once.
    pub(super) fn install(slot: usize, dir: &Path) {
        let entry = &SLOTS[slot];
        // Unpublish while the fixed buffers are rewritten, so a signal that
        // lands mid-write cannot read a torn path.
        entry.published.store(false, Ordering::Release);
        entry.dir.set(dir);
        for (buffer, name) in entry.files.iter().zip([
            "sessions.db",
            "sessions.db-wal",
            "sessions.db-shm",
            "sessions.db-journal",
        ]) {
            buffer.set(&dir.join(name));
        }
        entry.published.store(true, Ordering::Release);
        // Install once, so the saved dispositions stay the operator's handlers
        // rather than our own. The lock keeps the refcount transition atomic with
        // the `signal()` calls.
        let _guard = INSTALL_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if ACTIVE.fetch_add(1, Ordering::AcqRel) == 0 {
            let handler = cleanup_and_stop as *const () as libc::sighandler_t;
            // SAFETY: runs on the thread that opens the copy and records the
            // dispositions to restore in `uninstall`.
            let (previous_int, previous_term, previous_abrt) = unsafe {
                (
                    libc::signal(libc::SIGINT, handler),
                    libc::signal(libc::SIGTERM, handler),
                    libc::signal(libc::SIGABRT, handler),
                )
            };
            PREVIOUS_INT.store(previous_int, Ordering::SeqCst);
            PREVIOUS_TERM.store(previous_term, Ordering::SeqCst);
            PREVIOUS_ABRT.store(previous_abrt, Ordering::SeqCst);
        }
    }

    /// Unpublish one slot and, when it was the last, restore the handlers.
    pub(super) fn uninstall(slot: usize) {
        SLOTS[slot].published.store(false, Ordering::Release);
        SLOTS[slot].claimed.store(false, Ordering::Release);
        let _guard = INSTALL_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if ACTIVE.fetch_sub(1, Ordering::AcqRel) == 1 {
            // SAFETY: restores the dispositions saved by `install`.
            unsafe {
                libc::signal(libc::SIGINT, PREVIOUS_INT.load(Ordering::SeqCst));
                libc::signal(libc::SIGTERM, PREVIOUS_TERM.load(Ordering::SeqCst));
                libc::signal(libc::SIGABRT, PREVIOUS_ABRT.load(Ordering::SeqCst));
            }
        }
    }
}

/// Remove stale `chela-sessions-ro-<pid>-<nanos>` directories this uid created
/// more than `max_age` ago whose creator pid is gone. A name that does not match
/// the exact shape, a path that is not a real directory, and any other owner are
/// left untouched, so SIGKILL leftovers are reclaimed without ever touching
/// someone else's files.
#[cfg(unix)]
fn sweep_stale_scratch(root: &Path, max_age: Duration) {
    use std::os::unix::fs::MetadataExt;

    const PREFIX: &str = "chela-sessions-ro-";
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some((pid, created)) = name
            .to_str()
            .and_then(|name| parse_scratch_name(name, PREFIX))
        else {
            continue;
        };
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.is_dir() || metadata.uid() != uid {
            continue;
        }
        if now.saturating_sub(created) < max_age.as_nanos() {
            continue;
        }
        if process_is_alive(pid) {
            continue;
        }
        let _ = fs::remove_dir_all(&path);
    }
}

/// Split `chela-sessions-ro-<pid>-<nanos>` into its two numeric fields. Any other
/// shape (an extra dash, a non-digit, an empty field, pid 0) is rejected.
#[cfg(unix)]
fn parse_scratch_name(name: &str, prefix: &str) -> Option<(i32, u128)> {
    let rest = name.strip_prefix(prefix)?;
    let (pid, nanos) = rest.rsplit_once('-')?;
    if pid.is_empty()
        || nanos.is_empty()
        || !pid.bytes().all(|byte| byte.is_ascii_digit())
        || !nanos.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let pid: i32 = pid.parse().ok()?;
    if pid <= 0 {
        return None;
    }
    Some((pid, nanos.parse().ok()?))
}

/// True when `pid` exists and may be signalled by this uid (or exists and belongs
/// to someone else — `EPERM`); false only on `ESRCH`. Every other error keeps the
/// directory, the fail-safe direction.
#[cfg(unix)]
fn process_is_alive(pid: i32) -> bool {
    // SAFETY: signal 0 checks existence and permission; it delivers nothing.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// Read-only open for `chela sessions` (#996). No create flag and no `init_db`.
/// A non-empty `-wal` whose `-shm` is already present is opened in place (`mode=ro`).
/// A non-empty `-wal` with no `-shm` is copied into a private temp directory first, so
/// SQLite's read does not create `-shm` beside the operator's database. No WAL bytes
/// stays `immutable=1`.
pub fn open_read_only(path: &Path) -> Result<ReadOnlyDb> {
    if let Some(refused) = refused_home(path) {
        return Err(refused.into());
    }
    if wal_has_bytes(path) && !sidecar_exists(path, "-shm") {
        return open_wal_copy(path);
    }
    let query = if wal_has_bytes(path) {
        "mode=ro"
    } else {
        "mode=ro&immutable=1"
    };
    let conn = open_uri(path, query)?;
    Ok(ReadOnlyDb {
        conn,
        _scratch: None,
    })
}

fn open_wal_copy(path: &Path) -> Result<ReadOnlyDb> {
    let scratch = private_scratch()?;
    let db = scratch.path.join("sessions.db");
    fs::copy(path, &db)?;
    fs::copy(sidecar(path, "-wal"), scratch.path.join("sessions.db-wal"))?;
    let conn = open_uri(&db, "mode=ro")?;
    Ok(ReadOnlyDb {
        conn,
        _scratch: Some(scratch),
    })
}

fn private_scratch() -> Result<ScratchDir> {
    let root = std::env::temp_dir();
    // Reclaim leftovers from a SIGKILL of an earlier run before making a new
    // copy (B58 review round 5). Only this uid's stale, dead-pid dirs go.
    #[cfg(unix)]
    sweep_stale_scratch(&root, Duration::from_secs(600));
    // Fail closed when every cleanup slot is taken: a ninth copy would have no
    // signal path, so it is refused rather than created unprotected.
    #[cfg(unix)]
    let slot = match scratch_signal::claim_slot() {
        Some(slot) => slot,
        None => {
            return Err(StoreError::Io(std::io::Error::other(
                "cannot open a private session copy: every scratch cleanup slot is in use",
            )))
        }
    };
    let dir = root.join(format!(
        "chela-sessions-ro-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    #[cfg(unix)]
    let fail = |error: std::io::Error| -> StoreError {
        scratch_signal::release_slot(slot);
        StoreError::Io(error)
    };
    #[cfg(not(unix))]
    let fail = StoreError::Io;
    if let Err(error) = fs::create_dir_all(&dir) {
        return Err(fail(error));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)) {
            return Err(fail(error));
        }
    }
    #[cfg(unix)]
    scratch_signal::install(slot, &dir);
    Ok(ScratchDir {
        path: dir,
        #[cfg(unix)]
        slot,
    })
}

fn open_uri(path: &Path, query: &str) -> Result<Connection> {
    let mut uri = String::from("file:");
    for byte in path.to_string_lossy().bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'.' | b'_' | b'-' => {
                uri.push(byte as char);
            }
            _ => uri.push_str(&format!("%{byte:02X}")),
        }
    }
    uri.push('?');
    uri.push_str(query);
    let db = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.pragma_update(None, "busy_timeout", 5000)?;
    db.pragma_update(None, "query_only", 1)?;
    Ok(db)
}

/// True when a committed frame may still sit in the WAL (a live writer, or a crash
/// before checkpoint). An absent or zero-length WAL has nothing `immutable=1` would hide.
fn wal_has_bytes(path: &Path) -> bool {
    fs::metadata(sidecar(path, "-wal")).is_ok_and(|meta| meta.len() > 0)
}

fn sidecar_exists(path: &Path, suffix: &str) -> bool {
    fs::metadata(sidecar(path, suffix)).is_ok()
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// Quote each whitespace-separated term as an FTS5 string. Internal quotes are doubled.
#[must_use]
pub fn fts_quote(query: &str) -> String {
    query
        .split_whitespace()
        .map(|term| format!("\"{}\"", term.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(" ")
}

/// One ranked hit from [`search`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionHit {
    pub session_id: String,
    pub cwd: String,
    pub message_id: i64,
    pub turn_number: Option<i64>,
    pub created_at: String,
    pub snippet: String,
    /// The stored cwd is absolute and names no directory now (NotFound / NotADirectory). Set
    /// only by an unscoped search; a scoped one hides and counts such hits (chela#162 154.2).
    pub dir_missing: bool,
}

/// Why [`search`] failed. A hit whose **stored** cwd cannot be read is skipped and counted,
/// never an error; the caller's own cwd is resolved before `search` as a [`CanonicalCwd`]
/// (chela#129 Amendment A2), so it can never fail here.
#[derive(Debug)]
pub enum SearchError {
    /// `MATCH` failed (the SQLite message, never the statement text).
    InvalidQuery(String),
    /// The store could not be read (prepare, I/O, corruption, a row of the wrong type): never
    /// reported as a query syntax error (A2-B5).
    Store(StoreError),
}

/// The caller's own cwd, obtained once per command at the CLI entry and canonicalised
/// (Invariant I-search-own-cwd, chela#129 Amendment A2). [`search`] and [`session_messages`]
/// only ever receive this resolved value: they never read the process cwd themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalCwd {
    /// The only form a stored cwd is compared with (chela#162 154.4a: no raw-string shortcut).
    canonical: PathBuf,
}

/// Why the caller's own cwd could not be obtained. Every case is fatal for a scoped command.
#[derive(Debug)]
pub enum OwnCwdError {
    /// `getcwd` failed (e.g. the directory was deleted).
    Read(std::io::Error),
    /// The directory could not be canonicalised, does not exist, or is not a directory.
    Resolve(std::io::Error),
}

impl OwnCwdError {
    #[must_use]
    pub fn kind(&self) -> std::io::ErrorKind {
        match self {
            Self::Read(error) | Self::Resolve(error) => error.kind(),
        }
    }
}

/// The side and the kind, never a path (chela#162 154.4c).
impl Display for OwnCwdError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let verb = match self {
            Self::Read(_) => "read",
            Self::Resolve(_) => "resolve",
        };
        write!(f, "cannot {verb} the current directory: {:?}", self.kind())
    }
}

impl std::error::Error for OwnCwdError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read(error) | Self::Resolve(error) => Some(error),
        }
    }
}

impl CanonicalCwd {
    /// The process cwd: a `getcwd` failure is [`OwnCwdError::Read`], never an empty string.
    pub fn current() -> std::result::Result<Self, OwnCwdError> {
        Self::resolve(&std::env::current_dir().map_err(OwnCwdError::Read)?)
    }

    /// `dir` canonicalised. NotFound, NotADirectory and every other failure is an error.
    pub fn resolve(dir: &Path) -> std::result::Result<Self, OwnCwdError> {
        let canonical = fs::canonicalize(dir).map_err(OwnCwdError::Resolve)?;
        if !fs::metadata(&canonical)
            .map_err(OwnCwdError::Resolve)?
            .is_dir()
        {
            let not_dir = std::io::Error::from(std::io::ErrorKind::NotADirectory);
            return Err(OwnCwdError::Resolve(not_dir));
        }
        Ok(Self { canonical })
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.canonical
    }
}

/// What [`search`] skipped because a hit's **stored** cwd could not be read. Each skip keeps
/// its `io::ErrorKind`, never a path; the count is the number of kinds recorded (A2).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SkippedHits {
    kinds: Vec<std::io::ErrorKind>,
    limit_reached: bool,
    /// Distinct sessions a scoped search hid because their stored directory is gone: they are
    /// not this cwd, so they are counted, never listed (chela#162 154.2).
    hidden_missing: Vec<String>,
}

impl SkippedHits {
    pub(crate) fn record(&mut self, kind: std::io::ErrorKind) {
        self.kinds.push(kind);
    }

    /// Number of hits skipped. A lower bound when [`Self::limit_reached`] is true.
    #[must_use]
    pub fn count(&self) -> usize {
        self.kinds.len()
    }

    /// Distinct sessions hidden from a scoped search because their stored directory is gone.
    /// A lower bound when [`Self::limit_reached`] is true.
    #[must_use]
    pub fn hidden_missing(&self) -> usize {
        self.hidden_missing.len()
    }

    /// The `io::ErrorKind` of every skipped hit, in encounter order.
    #[must_use]
    pub fn kinds(&self) -> &[std::io::ErrorKind] {
        &self.kinds
    }

    /// True only when the result limit was reached AND a further row existed, so rows were
    /// left unexamined and [`Self::count`] is a lower bound (A2-B4).
    #[must_use]
    pub fn limit_reached(&self) -> bool {
        self.limit_reached
    }

    /// The distinct causes, in first-seen order, e.g. `PermissionDenied, NotFound`.
    #[must_use]
    pub fn distinct_kinds(&self) -> Vec<std::io::ErrorKind> {
        let mut seen = Vec::new();
        for kind in &self.kinds {
            if !seen.contains(kind) {
                seen.push(*kind);
            }
        }
        seen
    }
}

/// One stored message, in transcript order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMessage {
    pub message_id: i64,
    pub turn_number: Option<i64>,
    pub plain_text: String,
    /// When the row was first saved (UTC, RFC 3339); empty when the store holds no text there.
    pub saved_at: String,
    /// The stored message ([`ConversationMessage::from_stored`]); bytes that are not UTF-8
    /// become replacement characters.
    pub message_json: String,
}

/// A session's transcript from [`session_messages`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTranscript {
    pub messages: Vec<SessionMessage>,
    /// The stored cwd is absolute and names no directory now (chela#162 154.2).
    pub dir_missing: bool,
}

/// Why [`session_messages`] did not return a transcript.
#[derive(Debug)]
pub enum SessionMessagesError {
    NoSuchSession,
    OtherCwd,
    /// A scoped `show` of a session whose absolute stored cwd is gone: foreign, like
    /// [`Self::OtherCwd`], but named as a missing directory (chela#162 154.2).
    DirMissing,
    /// The session's **stored** cwd could not be read (chela#129): the cause is kept. The
    /// caller's own cwd is already resolved and never produces this.
    Cwd(std::io::Error),
    Store(StoreError),
}

/// A row error: SQLite's generic `SQLITE_ERROR` is how FTS5 reports a bad `MATCH`, but a
/// missing FTS5 shadow table fails with the same code (chela#162 154.1). It is a query error
/// only when every shadow table still reads; any other failure (I/O, corruption, busy, a value
/// of the wrong type) is a store error (A2-B5).
fn row_error(db: &Connection, error: rusqlite::Error) -> SearchError {
    match &error {
        rusqlite::Error::SqliteFailure(failure, _)
            if failure.code == rusqlite::ErrorCode::Unknown && fts_tables_read(db) =>
        {
            SearchError::InvalidQuery(error.to_string())
        }
        _ => SearchError::Store(error.into()),
    }
}

/// Every FTS5 shadow table of `messages_fts` answers a one-row read.
fn fts_tables_read(db: &Connection) -> bool {
    ["data", "idx", "docsize", "config"].iter().all(|table| {
        db.query_row(
            &format!("SELECT count(*) FROM (SELECT 1 FROM messages_fts_{table} LIMIT 1)"),
            [],
            |_| Ok(()),
        )
        .is_ok()
    })
}

/// Ranked FTS5 hits and what was skipped because a hit's stored cwd could not be read.
/// `cwd` `None` is every directory; `Some` is the caller's own cwd, already resolved at the
/// CLI entry (chela#129 Amendment A2). `raw` skips [`fts_quote`]. `snippet` is the row's full
/// plain text; the CLI redacts it before windowing. One unreadable stored cwd never aborts the
/// search. At `limit` hits one further row is fetched (no cwd I/O): only when it exists is
/// [`SkippedHits::limit_reached`] set and the skip count a lower bound.
pub fn search(
    db: &Connection,
    query: &str,
    cwd: Option<&CanonicalCwd>,
    raw: bool,
    limit: u32,
) -> std::result::Result<(Vec<SessionHit>, SkippedHits), SearchError> {
    let match_expr = if raw {
        query.to_string()
    } else {
        fts_quote(query)
    };
    let store = |error: rusqlite::Error| SearchError::Store(error.into());
    // The MATCH text is a bound parameter: neither prepare nor bind can be a syntax error.
    let mut stmt = db
        .prepare(
            "SELECT m.session_id, s.cwd, m.message_id, m.turn_number, m.created_at, m.plain_text \
             FROM messages_fts \
             JOIN messages m ON m.rowid = messages_fts.rowid \
             JOIN sessions s ON s.id = m.session_id \
             WHERE messages_fts MATCH ?1 \
               AND NOT CASE WHEN m.plain_text = ?2 AND json_valid(m.message_json) \
                   THEN json_extract(m.message_json, '$.origin') IS 'injected' ELSE 0 END \
             ORDER BY rank, m.rowid",
        )
        .map_err(store)?;
    // Filter the injected interruption note before ranking is sliced by the hit limit.
    let params = params![match_expr, crate::session::INTERRUPTED_TURN_NOTE];
    let mut rows = stmt
        .query_map(params, |row| {
            let cwd = text_cell(row, 1)?;
            let readable = cwd.is_some();
            let hit = SessionHit {
                session_id: row.get(0)?,
                cwd: cwd.unwrap_or_default(),
                message_id: row.get(2)?,
                turn_number: row.get(3)?,
                created_at: row.get(4)?,
                snippet: row.get(5)?,
                dir_missing: false,
            };
            Ok((hit, readable))
        })
        .map_err(store)?;
    let mut hits = Vec::new();
    let mut skipped = SkippedHits::default();
    while let Some(row) = rows.next() {
        let (mut hit, readable) = row.map_err(|error| row_error(db, error))?;
        if !readable {
            // chela#162: a stored cwd that is not UTF-8 text costs its own hit, not the search.
            skipped.kinds.push(std::io::ErrorKind::InvalidData);
            continue;
        }
        hit.dir_missing = match cwd {
            Some(own) => match stored_dir(&hit.cwd, own) {
                Ok(StoredDir::Same) => false,
                Ok(StoredDir::Missing) => {
                    if !skipped.hidden_missing.contains(&hit.session_id) {
                        skipped.hidden_missing.push(hit.session_id);
                    }
                    continue;
                }
                Ok(StoredDir::Other) => continue,
                Err(error) => {
                    skipped.kinds.push(error.kind());
                    continue;
                }
            },
            None => dir_missing(&hit.cwd),
        };
        hits.push(hit);
        if hits.len() >= limit as usize {
            let next = rows.next().transpose();
            skipped.limit_reached = next.map_err(|error| row_error(db, error))?.is_some();
            break;
        }
    }
    Ok((hits, skipped))
}

/// A text cell, or `None` when it does not hold UTF-8 text.
fn text_cell(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<String>> {
    Ok(row.get_ref(index)?.as_str().ok().map(String::from))
}

/// One session of [`list_sessions`], as stored: nothing here is redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedSession {
    pub id: String,
    pub updated_at: String,
    pub model: String,
    pub cwd: String,
    pub status: String,
    /// `None` when the store holds no integer there.
    pub task_count: Option<i64>,
    /// As [`SessionHit::dir_missing`].
    pub dir_missing: bool,
    /// The first non-blank message stored as the user's (never injected text), at most
    /// [`FIRST_PROMPT_BYTES`] of it; `None` when there is none. After a compaction it can be the
    /// summary or the notice chela put at the head, which are stored as the user's too.
    pub first_prompt: Option<String>,
    /// `first_prompt` holds only the start of the message ([`text_start`]).
    pub prompt_cut: bool,
}

/// How much of a first prompt [`list_sessions`] takes (chela#32).
pub const FIRST_PROMPT_BYTES: usize = 64 * 1024;

/// At most `cap` bytes of a stored text, and whether anything was left out. It works on the
/// bytes: SQL `substr` ends a text at a NUL and counts a blob in other units, so a cut could go
/// unseen. What is not UTF-8, as a character split by the cut, becomes a replacement character.
#[must_use]
pub fn text_start(stored: &[u8], cap: usize) -> (String, bool) {
    let start = &stored[..stored.len().min(cap)];
    let text = String::from_utf8_lossy(start).into_owned();
    (text, start.len() < stored.len())
}

/// chela#545: the last place in `text`, which was cut at its end, with at least `guard` bytes
/// between it and the cut; `None` when there is none. It is the least over the views the
/// redactor searches ([`SecretRedactor::one_line_views`]), each counted on its [`folded_form`]
/// with every line break deleted: what the redactor finds a secret across there is no distance.
/// String sequences are read to ST, as ending them at BEL too only leaves more. A sequence the
/// cut left open counts as nothing, as its end may be past the cut. Blanks are left out as well:
/// the redactor joins a value across a tab or a line break, not across a plain space, and
/// leaving out every blank only errs to the safe side.
#[must_use]
pub fn clear_of_cut(text: &str, guard: usize) -> Option<usize> {
    // Ends any sequence still open: a final byte, then a string terminator.
    const CLOSE: &str = "m\u{1b}\\";
    let clear = |(mut view, at): (String, Vec<usize>)| {
        view.push_str(CLOSE);
        let fold = folded_form(&view, true, false, false);
        let solid = |(i, c): (usize, char)| {
            let from = at.get(fold.at[i]).filter(|_| !c.is_whitespace())?;
            Some((*from, c.len_utf8()))
        };
        let mut left = guard;
        let mut solids = fold.text.char_indices().rev().filter_map(solid);
        solids.find_map(|(from, len)| {
            left = left.saturating_sub(len);
            (left == 0).then_some(from)
        })
    };
    let mut views = SecretRedactor::one_line_views(text).into_iter();
    views.try_fold(text.len(), |end, view| Some(end.min(clear(view)?)))
}

/// chela#32: the sessions of `cwd` (`None`: every directory), newest first, at most
/// [`SESSION_LIST_LIMIT`], from a read-only handle. The scope and what is left out follow
/// [`search`]: a gone directory is hidden and counted when scoped and marked when not; a stored
/// cwd or id that is not UTF-8 text is skipped with its kind. [`SkippedHits::limit_reached`] is set only
/// when a further session of this view exists; the two counts are then lower bounds.
pub fn list_sessions(
    db: &Connection,
    cwd: Option<&CanonicalCwd>,
) -> Result<(Vec<ListedSession>, SkippedHits)> {
    list_matching(db, cwd, None)
}

/// The [`list_sessions`] row of one session in any directory, however old. It checks no scope:
/// the caller has, through [`session_messages`]. `None` for an unknown id and for a stored cwd
/// that is not text.
pub fn listed_session(db: &Connection, id: &str) -> Result<Option<ListedSession>> {
    Ok(list_matching(db, None, Some(id))?.0.pop())
}

fn list_matching(
    db: &Connection,
    cwd: Option<&CanonicalCwd>,
    only: Option<&str>,
) -> Result<(Vec<ListedSession>, SkippedHits)> {
    let mut stmt = db.prepare(
        "SELECT rowid, id, updated_at, model, cwd, status, task_count FROM sessions \
         WHERE ?1 IS NULL OR id=?1 ORDER BY updated_at DESC, rowid DESC",
    )?;
    // A damaged `message_json` is no prompt; the CASE keeps the JSON functions off it.
    let order = message_order(db)?;
    let mut prompt = db.prepare(&format!(
        "SELECT plain_text FROM messages \
         WHERE session_id=(SELECT id FROM sessions WHERE rowid=?1) \
         AND CASE WHEN json_valid(message_json) THEN \
           json_extract(message_json, '$.role')='user' \
           AND json_extract(message_json, '$.origin') IS NULL ELSE 0 END \
         AND instr(plain_text, ?2)<>1 AND instr(plain_text, ?3)<>1 \
         AND trim(plain_text, char(9, 10, 13, 32))<>'' ORDER BY {order} LIMIT 1"
    ))?;
    // A display field that is not UTF-8 is shown with replacement characters, never fatal.
    let lossy = |row: &rusqlite::Row<'_>, index: usize| -> rusqlite::Result<String> {
        use rusqlite::types::ValueRef::{Blob, Text};
        Ok(match row.get_ref(index)? {
            Text(bytes) | Blob(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            _ => String::new(),
        })
    };
    let (mut listed, mut skipped) = (Vec::new(), SkippedHits::default());
    let mut rows = stmt.query([only])?;
    while let Some(row) = rows.next()? {
        let (Some(id), Some(stored)) = (text_cell(row, 1)?, text_cell(row, 4)?) else {
            skipped.kinds.push(std::io::ErrorKind::InvalidData);
            continue;
        };
        let missing = match cwd.map(|own| stored_dir(&stored, own)) {
            None => dir_missing(&stored),
            Some(Ok(StoredDir::Same)) => false,
            Some(Ok(StoredDir::Other)) => continue,
            Some(Ok(StoredDir::Missing)) => {
                skipped.hidden_missing.push(id);
                continue;
            }
            Some(Err(error)) => {
                skipped.kinds.push(error.kind());
                continue;
            }
        };
        if listed.len() == SESSION_LIST_LIMIT {
            skipped.limit_reached = true;
            break;
        }
        let start = |r: &rusqlite::Row<'_>| {
            let stored = r.get_ref(0)?.as_bytes().unwrap_or_default();
            Ok(text_start(stored, FIRST_PROMPT_BYTES))
        };
        let first = prompt
            .query_row(
                params![
                    row.get::<_, i64>(0)?,
                    crate::compaction::SUMMARY_PREFIX,
                    crate::compaction::FALLBACK_NOTICE
                ],
                start,
            )
            .optional()?;
        let prompt_cut = first.as_ref().is_some_and(|(_, cut)| *cut);
        let first_prompt = first.map(|(text, _)| text);
        listed.push(ListedSession {
            id,
            updated_at: lossy(row, 2)?,
            model: lossy(row, 3)?,
            cwd: stored,
            status: lossy(row, 5)?,
            task_count: row.get_ref(6)?.as_i64().ok(),
            dir_missing: missing,
            first_prompt,
            prompt_cut,
        });
    }
    Ok((listed, skipped))
}

/// A stored session cwd against the sender's own cwd, which the sender resolved ONCE before
/// the send (chela#162 151.1): only the stored side is canonicalised here, so its error is
/// the stored row's, never the sender's. A missing or relative stored cwd is another
/// directory; any other canonicalize failure is returned, so "another directory" never hides
/// "could not tell" (#92 item 2). No string shortcut, as in [`stored_dir`] (154.4a).
pub(crate) fn stored_cwd_is(stored: &str, own: &crate::ledger::CanonCwd) -> std::io::Result<bool> {
    Ok(canonical_cwd(stored)?.is_some_and(|stored| stored == Path::new(own.as_str())))
}

/// The distinct stored session cwds that [`stored_cwd_is`] (the mailbox send rule) equates with
/// `own`, `own` itself first. A stored cwd that is not UTF-8 or cannot be canonicalised is left
/// out: such a row stays hidden, never widened (chela#166 99.SL1). `own` was resolved once by
/// the caller and is never canonicalised again here (chela#162): a path of it swapped for a
/// symlink since then cannot widen the scope to the link's target.
pub(crate) fn equivalent_cwds(
    db: &Connection,
    own: &crate::ledger::CanonCwd,
) -> rusqlite::Result<Vec<String>> {
    let mut out = vec![own.as_str().to_string()];
    let mut stmt = db.prepare("SELECT DISTINCT cwd FROM sessions")?;
    let text = |r: &rusqlite::Row<'_>| Ok(r.get_ref(0)?.as_str().ok().map(String::from));
    for stored in stmt.query_map([], text)? {
        let Some(stored) = stored? else { continue };
        if stored != own.as_str() && stored_cwd_is(&stored, own).unwrap_or(false) {
            out.push(stored);
        }
    }
    Ok(out)
}

/// Where a stored cwd stands against the caller's own, for `chela sessions` only.
#[derive(Debug, PartialEq, Eq)]
enum StoredDir {
    Same,
    Other,
    /// Absolute, and names no directory now (NotFound / NotADirectory).
    Missing,
}

/// A stored cwd against the caller's own, already resolved cwd: the own side is never re-read.
/// Only the stored side is canonicalised, and its error is the one the caller skips and counts.
/// No string shortcut: a stored string can name another directory now (chela#162 154.4a). A
/// relative stored cwd names no directory and is another one (chela#528 B-L1); an absolute one
/// that is gone is [`StoredDir::Missing`]: never this cwd (which exists), so a scoped view
/// hides and counts it, and only `--all-cwd` lists it, marked (chela#162 154.2).
/// Mail routing never uses this: [`stored_cwd_is`] keeps "gone = another directory".
fn stored_dir(stored: &str, own: &CanonicalCwd) -> std::io::Result<StoredDir> {
    Ok(match canonical_cwd(stored)? {
        Some(path) if path == own.canonical => StoredDir::Same,
        Some(_) => StoredDir::Other,
        None if Path::new(stored).is_absolute() => StoredDir::Missing,
        None => StoredDir::Other,
    })
}

/// `--all-cwd`: whether an absolute stored cwd names no directory now. Any other canonicalize
/// failure is not a missing directory, so it carries no mark (nothing is skipped there).
fn dir_missing(stored: &str) -> bool {
    Path::new(stored).is_absolute() && matches!(canonical_cwd(stored), Ok(None))
}

/// `None` for a cwd that names no directory now, and for a relative one: a stored `.` would
/// resolve against the reader's own cwd and so match every caller (chela#528 B-L1).
pub(crate) fn canonical_cwd(path: &str) -> std::io::Result<Option<std::path::PathBuf>> {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    if !std::path::Path::new(path).is_absolute() {
        return Ok(None);
    }
    let trimmed = path.trim_end_matches('/');
    let candidate = if trimmed.is_empty() { path } else { trimmed };
    match std::fs::canonicalize(candidate) {
        Ok(p) => Ok(Some(p)),
        Err(e) if matches!(e.kind(), NotFound | NotADirectory) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Messages of `session_id` in order. `Some(cwd)` refuses a session from elsewhere: a gone
/// stored directory is [`SessionMessagesError::DirMissing`]. `None` returns it, marked
/// (chela#162 154.2). A stored cwd that is not UTF-8 text is an unreadable one when scoped and
/// does not matter when not.
pub fn session_messages(
    db: &Connection,
    session_id: &str,
    cwd: Option<&CanonicalCwd>,
) -> std::result::Result<SessionTranscript, SessionMessagesError> {
    let stored: Option<Option<String>> = db
        .query_row(
            "SELECT cwd FROM sessions WHERE id=?1",
            [session_id],
            |row| text_cell(row, 0),
        )
        .optional()
        .map_err(|error| SessionMessagesError::Store(error.into()))?;
    let Some(stored) = stored else {
        return Err(SessionMessagesError::NoSuchSession);
    };
    let dir_missing = match (cwd, stored) {
        (Some(own), Some(stored)) => {
            match stored_dir(&stored, own).map_err(SessionMessagesError::Cwd)? {
                StoredDir::Same => false,
                StoredDir::Missing => return Err(SessionMessagesError::DirMissing),
                StoredDir::Other => return Err(SessionMessagesError::OtherCwd),
            }
        }
        (Some(_), None) => {
            let kind = std::io::ErrorKind::InvalidData;
            return Err(SessionMessagesError::Cwd(kind.into()));
        }
        (None, Some(stored)) => dir_missing(&stored),
        (None, None) => false,
    };
    let order = message_order(db).map_err(SessionMessagesError::Store)?;
    let mut stmt = db
        .prepare(&format!(
            "SELECT message_id, turn_number, plain_text, created_at, message_json FROM messages \
             WHERE session_id=?1 ORDER BY {order}"
        ))
        .map_err(|error| SessionMessagesError::Store(error.into()))?;
    let rows = stmt
        .query_map([session_id], |row| {
            Ok(SessionMessage {
                message_id: row.get(0)?,
                turn_number: row.get(1)?,
                plain_text: row.get(2)?,
                saved_at: text_cell(row, 3)?.unwrap_or_default(),
                message_json: String::from_utf8_lossy(
                    row.get_ref(4)?.as_bytes().unwrap_or_default(),
                )
                .into_owned(),
            })
        })
        .map_err(|error| SessionMessagesError::Store(error.into()))?;
    let messages = rows
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|error| SessionMessagesError::Store(error.into()))?;
    Ok(SessionTranscript {
        messages,
        dir_missing,
    })
}

// ---- chela#412 Phase 3: orchestrate task completion ----

pub fn is_task_completed(db: &rusqlite::Connection, dedupe_id: &str) -> Result<bool> {
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM orchestrate_tasks WHERE dedupe_id = ?1 AND exit_code = 0)",
        params![dedupe_id],
        |r| r.get(0),
    )?;
    Ok(exists)
}

pub fn mark_task_completed(
    db: &rusqlite::Connection,
    dedupe_id: &str,
    worker_task_id: &str,
    run_id: &str,
    exit_code: i32,
    result_path: Option<&str>,
) -> Result<()> {
    // chela#489: ON CONFLICT preserves retries column.
    db.execute(
        "INSERT INTO orchestrate_tasks (dedupe_id, worker_task_id, run_id, exit_code, result_path, retries)
         VALUES (?1, ?2, ?3, ?4, ?5, 0)
         ON CONFLICT(dedupe_id) DO UPDATE SET
           worker_task_id = excluded.worker_task_id,
           run_id = excluded.run_id,
           exit_code = excluded.exit_code,
           result_path = excluded.result_path",
        params![dedupe_id, worker_task_id, run_id, exit_code, result_path],
    )?;
    Ok(())
}

/// chela#489: atomically claim a retry slot. Returns true if retry is allowed.
pub fn claim_retry(db: &rusqlite::Connection, dedupe_id: &str, max_retries: u32) -> Result<bool> {
    let updated = db.execute(
        "UPDATE orchestrate_tasks SET retries = retries + 1
         WHERE dedupe_id = ?1 AND retries < ?2",
        params![dedupe_id, max_retries],
    )?;
    Ok(updated > 0)
}

/// chela#999 PR-3: the `--proactive` budget as stored: plain numbers, no budget types.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredProactive {
    pub wakes: u32,
    pub spawns: u32,
    pub forks: u32,
    pub usd: f64,
    pub tokens: u64,
    pub cost_unknown: bool,
    pub usd_unknown: bool,
    pub tokens_unknown: bool,
    pub closed: Option<String>,
    pub max_wakes: u32,
    pub max_spawns: u32,
    pub max_forks: u32,
    pub max_usd: Option<f64>,
    pub max_tokens: Option<u64>,
}

/// chela#43 P2-c2a: the poller's read-only view of this session's mail.
pub struct MailProbe {
    db: Connection,
    session_id: String,
    owner_token: String,
}

impl MailProbe {
    /// Whether a pull now would return a row outside `exclude`: the very query of
    /// [`mailbox::pull_pending`] (route authority, owner token, cwd rule), so it never
    /// disagrees with the drain.
    ///
    /// # Errors
    /// The database could not be read.
    pub fn eligible(
        &self,
        exclude: &HashSet<i64>,
    ) -> std::result::Result<bool, mailbox::MailError> {
        let rows = mailbox::pull_pending(&self.db, &self.session_id, &self.owner_token, exclude)?;
        Ok(!rows.is_empty())
    }
}

/// chela#43 P6-b: a read-only handle for [`ledger::digest`](crate::ledger::digest).
pub struct LedgerProbe {
    db: Connection,
}

impl LedgerProbe {
    /// The ledger digest of `cwd` (the submitter's canonical directory, so never a raw path) at
    /// the clock's now.
    ///
    /// # Errors
    /// An unreadable clock, or as [`ledger::digest`](crate::ledger::digest).
    pub fn digest(
        &self,
        cwd: &crate::ledger::CanonCwd,
        clock: &dyn LedgerClock,
    ) -> std::result::Result<crate::ledger::LedgerDigest, crate::ledger::LedgerError> {
        let opts = crate::ledger::DigestOpts::new(clock.now_ms()?);
        crate::ledger::digest(&self.db, cwd, &opts)
    }
}

/// chela#999 PR-3: write-through store of one session's budget (PROACTIVE-DURABLE). Every
/// write is guarded by the session's `owner_token` and can only raise a counter or narrow
/// a limit; `reopen` is the one path that widens limits (`--proactive-raise-limits`).
pub struct ProactiveLedger {
    db: Connection,
    session_id: String,
    owner_token: String,
}

fn corrupt(what: &str) -> StoreError {
    StoreError::Io(std::io::Error::other(format!(
        "stored proactive state unreadable: {what}"
    )))
}

impl ProactiveLedger {
    /// The stored row, or `None` for a session that was never proactive.
    ///
    /// # Errors
    /// A wrong type, a negative counter or a non-finite money figure is an error, never a default.
    pub fn load(&self) -> Result<Option<StoredProactive>> {
        type Raw = (
            [i64; 7],
            [i64; 3],
            f64,
            Option<String>,
            Option<f64>,
            Option<i64>,
        );
        let raw: Option<Raw> = self
            .db
            .query_row(
                "SELECT wakes, spawns, forks, tokens, max_wakes, max_spawns, max_forks, cost_unknown, usd_unknown, tokens_unknown, usd, closed, max_usd, max_tokens FROM proactive_state WHERE session_id=?1",
                params![self.session_id],
                |r| {
                    Ok((
                        [r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?],
                        [r.get(7)?, r.get(8)?, r.get(9)?],
                        r.get(10)?,
                        r.get(11)?,
                        r.get(12)?,
                        r.get(13)?,
                    ))
                },
            )
            .optional()?;
        let Some((n, flags, usd, closed, max_usd, max_tokens)) = raw else {
            return Ok(None);
        };
        let count = |v: i64| u32::try_from(v).map_err(|_| corrupt("counter out of range"));
        let good = |v: f64| v.is_finite() && v >= 0.0;
        if !good(usd)
            || max_usd.is_some_and(|v| !good(v))
            || flags.iter().any(|f| !(0..=1).contains(f))
        {
            return Err(corrupt("money or flag out of range"));
        }
        Ok(Some(StoredProactive {
            wakes: count(n[0])?,
            spawns: count(n[1])?,
            forks: count(n[2])?,
            usd,
            tokens: u64::try_from(n[3]).map_err(|_| corrupt("tokens"))?,
            cost_unknown: flags[0] == 1,
            usd_unknown: flags[1] == 1,
            tokens_unknown: flags[2] == 1,
            closed,
            max_wakes: count(n[4])?,
            max_spawns: count(n[5])?,
            max_forks: count(n[6])?,
            max_usd,
            max_tokens: max_tokens
                .map(|v| u64::try_from(v).map_err(|_| corrupt("max_tokens")))
                .transpose()?,
        }))
    }

    fn bind(s: &StoredProactive) -> Result<(i64, Option<i64>)> {
        let tokens = i64::try_from(s.tokens).map_err(|_| corrupt("tokens overflow"))?;
        let cap = s
            .max_tokens
            .map(|v| i64::try_from(v).map_err(|_| corrupt("max_tokens overflow")))
            .transpose()?;
        Ok((tokens, cap))
    }

    /// Write the state. A counter never goes down, `closed` is never cleared and a limit
    /// never widens, whatever `s` holds (the rule is in SQL, not in the caller).
    ///
    /// # Errors
    /// `OwnershipLost` when another process holds the session; any SQL or I/O error.
    pub fn save(&self, s: &StoredProactive) -> Result<()> {
        let (tokens, cap) = Self::bind(s)?;
        let n = self.db.execute(
            "INSERT INTO proactive_state (session_id, wakes, spawns, forks, usd, tokens, cost_unknown, usd_unknown, tokens_unknown, closed, max_wakes, max_spawns, max_forks, max_usd, max_tokens, updated_at)
             SELECT ?1, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE EXISTS (SELECT 1 FROM sessions WHERE id=?1 AND owner_token=?2)
             ON CONFLICT(session_id) DO UPDATE SET
               wakes=MAX(proactive_state.wakes, excluded.wakes),
               spawns=MAX(proactive_state.spawns, excluded.spawns),
               forks=MAX(proactive_state.forks, excluded.forks),
               usd=MAX(proactive_state.usd, excluded.usd),
               tokens=MAX(proactive_state.tokens, excluded.tokens),
               cost_unknown=MAX(proactive_state.cost_unknown, excluded.cost_unknown),
               usd_unknown=MAX(proactive_state.usd_unknown, excluded.usd_unknown),
               tokens_unknown=MAX(proactive_state.tokens_unknown, excluded.tokens_unknown),
               closed=COALESCE(proactive_state.closed, excluded.closed),
               max_wakes=MIN(proactive_state.max_wakes, excluded.max_wakes),
               max_spawns=MIN(proactive_state.max_spawns, excluded.max_spawns),
               max_forks=MIN(proactive_state.max_forks, excluded.max_forks),
               max_usd=COALESCE(MIN(proactive_state.max_usd, excluded.max_usd), proactive_state.max_usd, excluded.max_usd),
               max_tokens=COALESCE(MIN(proactive_state.max_tokens, excluded.max_tokens), proactive_state.max_tokens, excluded.max_tokens),
               updated_at=excluded.updated_at",
            params![
                self.session_id, self.owner_token, s.wakes, s.spawns, s.forks, s.usd, tokens,
                s.cost_unknown, s.usd_unknown, s.tokens_unknown, s.closed, s.max_wakes,
                s.max_spawns, s.max_forks, s.max_usd, cap
            ],
        )?;
        if n == 1 {
            Ok(())
        } else {
            Err(StoreError::OwnershipLost)
        }
    }

    /// The raise path only (`--proactive-raise-limits`): set the limits and `closed` exactly
    /// as given. Counters are not touched.
    ///
    /// # Errors
    /// `OwnershipLost` when another process holds the session or the row is missing.
    pub fn reopen(&self, s: &StoredProactive) -> Result<()> {
        let (_, cap) = Self::bind(s)?;
        let n = self.db.execute(
            "UPDATE proactive_state SET closed=?3, max_wakes=?4, max_spawns=?5, max_forks=?6, max_usd=?7, max_tokens=?8, updated_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE session_id=?1 AND EXISTS (SELECT 1 FROM sessions WHERE id=?1 AND owner_token=?2)",
            params![self.session_id, self.owner_token, s.closed, s.max_wakes, s.max_spawns, s.max_forks, s.max_usd, cap],
        )?;
        if n == 1 {
            Ok(())
        } else {
            Err(StoreError::OwnershipLost)
        }
    }
}

/// chela#999 PR-5: one stored proposal (an action an unattended session did not run).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalRow {
    pub id: i64,
    pub tool: String,
    pub input: String,
    pub reason: String,
    pub risk: String,
    pub status: String,
    pub created_at: String,
    pub outcome: Option<String>,
}

/// chela#999 PR-5: the proposals of one session. Writes are guarded by its owner token;
/// a status moves only by compare-and-set, so an id is decided at most once.
pub struct ProposalBook {
    db: Connection,
    session_id: String,
    owner_token: String,
}

impl ProposalBook {
    /// Store an `open` proposal and return its id.
    ///
    /// # Errors
    /// `OwnershipLost` when another process holds the session; any SQL or I/O error.
    pub fn insert(&self, tool: &str, input: &str, reason: &str, risk: &str) -> Result<i64> {
        let n = self.db.execute(
            "INSERT INTO proposals (session_id, tool, input, reason, risk, status, created_at)
             SELECT ?1, ?3, ?4, ?5, ?6, 'open', strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE EXISTS (SELECT 1 FROM sessions WHERE id=?1 AND owner_token=?2)",
            params![self.session_id, self.owner_token, tool, input, reason, risk],
        )?;
        if n == 1 {
            Ok(self.db.last_insert_rowid())
        } else {
            Err(StoreError::OwnershipLost)
        }
    }

    /// Every proposal of this session, oldest first.
    ///
    /// # Errors
    /// Any SQL or I/O error.
    pub fn list(&self) -> Result<Vec<ProposalRow>> {
        let mut stmt = self.db.prepare(
            "SELECT id, tool, input, reason, risk, status, created_at, outcome FROM proposals WHERE session_id=?1 ORDER BY id",
        )?;
        let rows = stmt.query_map(params![self.session_id], proposal_row)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, rusqlite::Error>>()?)
    }

    /// One proposal of this session; `None` for an unknown id or another session's.
    ///
    /// # Errors
    /// Any SQL or I/O error.
    pub fn get(&self, id: i64) -> Result<Option<ProposalRow>> {
        Ok(self
            .db
            .query_row(
                "SELECT id, tool, input, reason, risk, status, created_at, outcome FROM proposals WHERE id=?1 AND session_id=?2",
                params![id, self.session_id],
                proposal_row,
            )
            .optional()?)
    }

    /// Move `id` from `from` to `to` (compare-and-set). `false` when the row is not in
    /// `from` (or not this session's): nothing changed.
    ///
    /// # Errors
    /// `OwnershipLost` when another process holds the session; any SQL or I/O error.
    pub fn transition(&self, id: i64, from: &str, to: &str, outcome: Option<&str>) -> Result<bool> {
        let n = self.db.execute(
            "UPDATE proposals SET status=?4, outcome=COALESCE(?5, outcome), decided_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id=?1 AND session_id=?2 AND status=?3
               AND EXISTS (SELECT 1 FROM sessions WHERE id=?2 AND owner_token=?6)",
            params![id, self.session_id, from, to, outcome, self.owner_token],
        )?;
        if n == 1 {
            Ok(true)
        } else if self.owned()? {
            Ok(false)
        } else {
            Err(StoreError::OwnershipLost)
        }
    }

    fn owned(&self) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND owner_token=?2)",
            params![self.session_id, self.owner_token],
            |r| r.get(0),
        )?)
    }
}

fn proposal_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProposalRow> {
    Ok(ProposalRow {
        id: r.get(0)?,
        tool: r.get(1)?,
        input: r.get(2)?,
        reason: r.get(3)?,
        risk: r.get(4)?,
        status: r.get(5)?,
        created_at: r.get(6)?,
        outcome: r.get(7)?,
    })
}

/// Context loaded from a prior session for `--continue`.
#[derive(Debug, Clone)]
pub struct ContinueContext {
    pub parent_id: String,
    pub handoff_summary: Option<String>,
    pub task_state: Option<crate::session::TaskState>,
    pub handoff_commit_sha: Option<String>,
    pub chain_depth: u32,
    /// chela#888 P3a: the prior session's durable goal text, copied into the child session.
    pub goal: Option<String>,
    /// chela#1074 G2: who set the prior goal (`operator`, `model` or `continued`); `Some`
    /// exactly when `goal` is.
    pub goal_set_by: Option<String>,
    /// chela#888 P3a v2: the goal row could not be read; `goal` is None and the caller must
    /// not start the child session.
    pub goal_error: Option<String>,
}

impl ContinueContext {
    /// For a continuation path that cannot carry a goal: `Err` when the parent has one or its
    /// goal could not be read (SESSION-SELECT-FAILCLOSED), else the context unchanged.
    pub fn require_no_goal(self) -> Result<Self> {
        let why = match (&self.goal_error, &self.goal) {
            (Some(e), _) => format!("parent goal could not be read: {e}"),
            (None, Some(_)) => "this continuation path cannot carry the parent goal".to_string(),
            (None, None) => return Ok(self),
        };
        Err(StoreError::Io(std::io::Error::other(why)))
    }
}

/// chela#888 P3a: one row of the `goals` table. chela#999 PR-4: `status` is `active`, `done`
/// or `blocked: <why>` (the wake gate reads it); `base_commit` is HEAD before the goal's turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalRow {
    pub goal: String,
    pub status: String,
    pub base_commit: Option<String>,
    pub set_by: String,
}

impl Drop for SessionStore {
    /// Releases the row; a `migrated` row keeps its status (P2-a2), so history readers still
    /// see it migrated after the process exits. A successor's `mailbox_set` keys on
    /// `migrated_at`, which this never clears.
    fn drop(&mut self) {
        if let Some(stop) = &self.heartbeat_stop {
            stop.store(true, Ordering::Relaxed);
        }
        if let Some(handle) = self.heartbeat_handle.take() {
            if let Err(payload) = handle.join() {
                let msg = payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("unknown panic");
                let _ = writeln!(
                    stderr(),
                    "[chela] WARNING: heartbeat thread panicked: {msg}"
                );
            }
        }
        if let Err(error) = self.db.execute("UPDATE sessions SET status=CASE WHEN status='migrated' THEN status ELSE 'completed' END, owner_token=NULL, heartbeat_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id=?1 AND owner_token=?2", params![self.session_id, self.owner_token]) {
            let _ = writeln!(stderr(), "[chela] WARNING: session cleanup failed: {error}");
        }
    }
}

fn row_to_summary(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionSummary> {
    Ok(SessionSummary {
        id: r.get(0)?,
        updated_at: r.get(1)?,
        model: r.get(2)?,
        cwd: r.get(3)?,
        status: r.get(4)?,
        task_count: r.get(5)?,
    })
}

#[cfg(unix)]
pub(crate) struct UmaskGuard {
    prev: libc::mode_t,
}

#[cfg(unix)]
impl UmaskGuard {
    pub(crate) fn restrictive() -> Self {
        Self {
            prev: unsafe { libc::umask(0o077) },
        }
    }
}

#[cfg(unix)]
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        unsafe { libc::umask(self.prev) };
    }
}

fn ensure_private_parent(path: &Path) -> Result<()> {
    if let Some(refused) = refused_home(path) {
        return Err(refused.into());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// Whether `table` has `column`, without migrating anything: a read-only reader can meet a
/// database from an older version and must not fail on a column that is not there yet.
fn has_column(db: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = db.prepare(&format!("PRAGMA table_info({table})"))?;
    let names = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for name in names {
        if name? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The `ORDER BY` clause for a session's messages, in conversation order: rows with a stored
/// position first, by position; then rows an older writer left without one; then by
/// `message_id`. A database without the column keeps the old `message_id` order.
fn message_order(db: &Connection) -> Result<&'static str> {
    Ok(if has_column(db, "messages", "position")? {
        "position IS NULL, position, message_id"
    } else {
        "message_id"
    })
}

fn ensure_column(
    db: &Connection,
    table: &'static str,
    column: &'static str,
    decl: &'static str,
) -> Result<()> {
    if !has_column(db, table, column)? {
        let ddl = format!("ALTER TABLE {table} ADD COLUMN {column} {decl}");
        match db.execute_batch(&ddl) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("duplicate column name") => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Ensure the full schema (sessions, messages, tasks, runs) exists on an
/// already-opened connection. Idempotent — safe to call on every open.
/// Used by `supervise.rs` which opens a raw `Connection` outside `SessionStore`.
pub fn ensure_schema(db: &Connection) -> Result<()> {
    init_db(db)
}

/// chela#870: the sessions-row columns a save writes the session spend to (params ?3..?6).
const SPEND_SET: &str =
    "spend_usd=?3, spend_calls=?4, spend_usage_missing_calls=?5, spend_unpriced_calls=?6";

/// SQLite does not always run the busy handler for the journal-mode change, so racing first
/// opens of a new file can still see BUSY: retry BUSY and LOCKED only (<= 50 x 20 ms). The 5 s
/// cap is checked between attempts and one attempt can wait the 5 s busy timeout, so the worst
/// case is about 10 s; then report the WAL switch. Any other error is returned as is.
fn enable_wal(db: &Connection) -> Result<()> {
    let start = std::time::Instant::now();
    let mut tries = 0;
    loop {
        match db.pragma_update(None, "journal_mode", "WAL") {
            Err(e @ rusqlite::Error::SqliteFailure(..))
                if sql_kind(&e) == StoreErrorKind::Locked =>
            {
                if tries >= 50 || start.elapsed() >= std::time::Duration::from_secs(5) {
                    return Err(StoreError::WalSwitch(e));
                }
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            other => return Ok(other?),
        }
    }
}

fn init_db(db: &Connection) -> Result<()> {
    // chela#162 item 90: the timeout comes first so the WAL switch on a brand-new file waits.
    db.pragma_update(None, "busy_timeout", 5000)?;
    enable_wal(db)?;
    db.execute_batch(r#"
CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, model TEXT NOT NULL, cwd TEXT NOT NULL, status TEXT DEFAULT 'active', task_count INTEGER DEFAULT 0, owner_token TEXT, heartbeat_at TEXT, subprocess_session_id TEXT);
CREATE TABLE IF NOT EXISTS messages (rowid INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL REFERENCES sessions(id), message_id INTEGER NOT NULL, message_json TEXT NOT NULL, plain_text TEXT NOT NULL, turn_number INTEGER, created_at TEXT NOT NULL, UNIQUE(session_id, message_id));
CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(plain_text, content=messages, content_rowid=rowid);
CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages BEGIN INSERT INTO messages_fts(rowid, plain_text) VALUES (new.rowid, new.plain_text); END;
CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages BEGIN INSERT INTO messages_fts(messages_fts, rowid, plain_text) VALUES ('delete', old.rowid, old.plain_text); END;
CREATE TRIGGER IF NOT EXISTS messages_au AFTER UPDATE ON messages BEGIN INSERT INTO messages_fts(messages_fts, rowid, plain_text) VALUES ('delete', old.rowid, old.plain_text); INSERT INTO messages_fts(rowid, plain_text) VALUES (new.rowid, new.plain_text); END;
CREATE TABLE IF NOT EXISTS tasks (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL REFERENCES sessions(id), task_number INTEGER NOT NULL, started_at TEXT NOT NULL, ended_at TEXT, start_turn INTEGER, end_turn INTEGER, start_cost_usd REAL, end_cost_usd REAL, turns INTEGER, cost_usd REAL, outcome TEXT, task_state_json TEXT, delegation_json TEXT);
"#)?;
    // chela#768: the index of each message in its session, so a reload keeps the order the
    // live session had (a compaction summary stands first with a newer id). An existing
    // database gains the column at its next writer open.
    ensure_column(db, "messages", "position", "INTEGER")?;
    ensure_column(db, "tasks", "result_json", "TEXT")?;
    ensure_column(
        db,
        "tasks",
        "pricing_source",
        "TEXT NOT NULL DEFAULT 'builtin'",
    )?;
    // chela#884: the task's calls and those its (then NULL-able) cost leaves out.
    for column in ["calls", "unpriced_calls", "usage_missing_calls"] {
        ensure_column(db, "tasks", column, "INTEGER")?;
    }
    // chela#870: the session's last spend, so a resume does not re-price it at today's model.
    ensure_column(db, "sessions", "spend_usd", "REAL")?;
    for column in [
        "spend_calls",
        "spend_usage_missing_calls",
        "spend_unpriced_calls",
    ] {
        ensure_column(db, "sessions", column, "INTEGER")?;
    }
    // chela#412 Phase 2b: run-level budget tracking
    db.execute_batch(
        r#"
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    ended_at TEXT,
    budget_max_tokens INTEGER,
    budget_spent_tokens INTEGER DEFAULT 0,
    chain_links INTEGER DEFAULT 0,
    status TEXT DEFAULT 'active'
);
    "#,
    )?;
    // chela#412 Phase 3: orchestrate task completion tracking
    db.execute_batch(
        r#"
CREATE TABLE IF NOT EXISTS orchestrate_tasks (
    dedupe_id TEXT PRIMARY KEY,
    worker_task_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    completed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    exit_code INTEGER NOT NULL,
    result_path TEXT
);
    "#,
    )?;
    // chela#489: retry tracking for orchestrate tasks.
    ensure_column(db, "orchestrate_tasks", "retries", "INTEGER DEFAULT 0")?;
    // chela#888 P3a: durable session goal (own block; PR-2/PR-3 edit near init_db)
    db.execute_batch(
        r#"
CREATE TABLE IF NOT EXISTS goals (
    session_id TEXT PRIMARY KEY REFERENCES sessions(id),
    goal TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    base_commit TEXT,
    set_by TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
    "#,
    )?;
    // chela#999 PR-3: the `--proactive` budget, one row per session (own block).
    db.execute_batch(
        r#"
CREATE TABLE IF NOT EXISTS proactive_state (
    session_id TEXT PRIMARY KEY REFERENCES sessions(id),
    wakes INTEGER NOT NULL, spawns INTEGER NOT NULL, forks INTEGER NOT NULL,
    usd REAL NOT NULL, tokens INTEGER NOT NULL,
    cost_unknown INTEGER NOT NULL, usd_unknown INTEGER NOT NULL, tokens_unknown INTEGER NOT NULL,
    closed TEXT,
    max_wakes INTEGER NOT NULL, max_spawns INTEGER NOT NULL, max_forks INTEGER NOT NULL,
    max_usd REAL, max_tokens INTEGER,
    updated_at TEXT NOT NULL
);
    "#,
    )?;
    // chela#999 PR-5: actions an unattended session proposed instead of running (own block).
    db.execute_batch(
        r#"
CREATE TABLE IF NOT EXISTS proposals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    tool TEXT NOT NULL, input TEXT NOT NULL, reason TEXT NOT NULL, risk TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('open','approved','rejected','refused','executed','failed')),
    created_at TEXT NOT NULL, decided_at TEXT, outcome TEXT
);
    "#,
    )?;
    // chela#1388 P1: task ledger. Tables and triggers install together, in one transaction.
    install_ledger(db, &LEDGER_TRIGGERS)?;
    // chela#1388 P2: the mailbox, with its indexes and guard triggers, in one transaction.
    install_mailbox(db)?;
    // chela#412 Phase 2: continuation columns
    ensure_column(db, "sessions", "parent", "TEXT")?;
    // chela#166 99.P1: the mailbox `stranded` walk joins `c.parent=d.id` at every hop. Added
    // after the column, so an existing database gains it on its next writer open.
    db.execute_batch("CREATE INDEX IF NOT EXISTS sessions_parent ON sessions(parent);")?;
    ensure_column(db, "sessions", "chain_depth", "INTEGER DEFAULT 0")?;
    ensure_column(db, "sessions", "migrated_at", "TEXT")?;
    ensure_column(db, "sessions", "handoff_summary", "TEXT")?;
    ensure_column(db, "sessions", "handoff_commit_sha", "TEXT")?;
    Ok(())
}

/// The only caller of [`sync_messages_in_tx`] (I5-ack, a test greps for others): write the
/// session's messages, then each ack, then the provenance reconcile, all in `tx`. The clock is
/// read once before the first ack UPDATE; an unreadable clock fails the save and never binds
/// NULL into a delivered field.
fn sync_and_ack_in_tx(
    tx: &rusqlite::Transaction<'_>,
    session_id: &str,
    owner_token: &str,
    session: &Session,
    turn: u32,
    acks: &[MailAck],
    clock: &dyn LedgerClock,
) -> Result<SaveAcks> {
    sync_messages_in_tx(tx, session_id, session, turn)?;
    let mut outcomes = Vec::with_capacity(acks.len());
    if !acks.is_empty() {
        let now = clock
            .now_ms()
            .map_err(|e| StoreError::Clock(e.to_string()))?;
        for &ack in acks {
            let msg = session.messages.iter().find(|m| m.id == ack.message_id);
            let outcome = mailbox::ack_in_tx(tx, session_id, owner_token, msg, ack, now)?;
            outcomes.push((ack, outcome));
        }
    }
    let stripped = mailbox::reconcile_in_tx(tx, session_id, session)?;
    Ok(SaveAcks { outcomes, stripped })
}

fn sync_messages_in_tx(
    tx: &rusqlite::Transaction<'_>,
    session_id: &str,
    session: &Session,
    turn: u32,
) -> Result<()> {
    let ids: HashSet<u64> = session.messages.iter().map(|m| m.id).collect();
    let ids_json = serde_json::to_string(&ids.into_iter().collect::<Vec<_>>())
        .map_err(|e| StoreError::Io(std::io::Error::other(e)))?;
    tx.execute("DELETE FROM messages WHERE session_id=?1 AND message_id NOT IN (SELECT value FROM json_each(?2))", params![session_id, ids_json])?;
    let mut stmt = tx.prepare("INSERT INTO messages (session_id, message_id, message_json, plain_text, turn_number, position, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) ON CONFLICT(session_id, message_id) DO UPDATE SET message_json=excluded.message_json, plain_text=excluded.plain_text, position=excluded.position")?;
    for (position, msg) in session.messages.iter().enumerate() {
        stmt.execute(params![
            session_id,
            msg.id,
            msg.to_json().render(),
            msg.plain_text(),
            turn,
            position as i64,
        ])?;
    }
    Ok(())
}

/// chela#1388 P1: the ledger tables. Created in the same transaction as the triggers, so a
/// ledger table is never committed without its guards.
const LEDGER_TABLES: &str = r#"
CREATE TABLE IF NOT EXISTS ledger_tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cwd TEXT NOT NULL,
    queue TEXT NOT NULL,
    dedupe_key TEXT,
    batch_id TEXT,
    spec_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('queued','leased','running','blocked','done','failed','cancelled')),
    attempt INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3 CHECK(max_attempts >= 1),
    lease_token TEXT,
    lease_owner TEXT,
    lease_expires_ms INTEGER,
    result_json TEXT,
    reason TEXT,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL,
    terminal_ms INTEGER,
    CHECK(attempt <= max_attempts),
    UNIQUE(cwd, queue, dedupe_key)
);
CREATE INDEX IF NOT EXISTS ledger_tasks_sched ON ledger_tasks(cwd, queue, status, lease_expires_ms);
CREATE INDEX IF NOT EXISTS ledger_tasks_batch ON ledger_tasks(batch_id);
CREATE TABLE IF NOT EXISTS ledger_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL,
    from_status TEXT,
    to_status TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    actor TEXT NOT NULL,
    detail TEXT,
    at_ms INTEGER NOT NULL,
    kind TEXT,
    dispatch_id TEXT,
    idempotency_key TEXT,
    payload_json TEXT
);
"#;

/// chela#1388 P1-a2b: the typed-event columns, added by `ALTER TABLE` to a `ledger_events`
/// created before them. A typed row (`kind` set) records no status change (trigger below).
const LEDGER_TYPED_COLUMNS: [&str; 4] = ["kind", "dispatch_id", "idempotency_key", "payload_json"];

/// At most one typed row per `(task_id, idempotency_key)`. Created after the typed columns exist;
/// compared byte for byte with `sqlite_master.sql`, like a trigger body.
const LEDGER_EVENTS_IDEM: &str = "CREATE UNIQUE INDEX ledger_events_idem \
    ON ledger_events(task_id, idempotency_key) WHERE idempotency_key IS NOT NULL";

/// The ledger guard triggers: the single source for install and for drift detection. SQLite
/// stores a trigger as `CREATE TRIGGER <text from the name on>`, so each body here is compared
/// byte for byte with `sqlite_master.sql`. REPLACE conflict resolution deletes the old row
/// without firing DELETE triggers, so a terminal row is also guarded as a REPLACE victim
/// (`INSERT OR REPLACE` and `UPDATE OR REPLACE`, by id or by dedupe identity). Every guard
/// carries its own message so a test can tell which one fired.
pub(crate) const LEDGER_TRIGGERS: [(&str, &str); 9] = [
    (
        "ledger_tasks_terminal_final",
        "CREATE TRIGGER ledger_tasks_terminal_final BEFORE UPDATE ON ledger_tasks
WHEN OLD.status IN ('done','failed','cancelled') AND NOT (
    OLD.status IN ('failed','cancelled') AND NEW.status = 'queued' AND NEW.attempt = 0
    AND NEW.reason IS NULL AND NEW.result_json IS NULL AND NEW.terminal_ms IS NULL
    AND NEW.lease_token IS NULL AND NEW.lease_owner IS NULL AND NEW.lease_expires_ms IS NULL
    AND NEW.id = OLD.id AND NEW.cwd = OLD.cwd AND NEW.queue = OLD.queue
    AND NEW.dedupe_key IS OLD.dedupe_key AND NEW.batch_id IS OLD.batch_id
    AND NEW.spec_json = OLD.spec_json AND NEW.max_attempts = OLD.max_attempts
    AND NEW.created_ms = OLD.created_ms)
BEGIN SELECT RAISE(ABORT, 'ledger: terminal task is final (update)'); END",
    ),
    (
        "ledger_tasks_terminal_no_delete",
        "CREATE TRIGGER ledger_tasks_terminal_no_delete BEFORE DELETE ON ledger_tasks
WHEN OLD.status IN ('done','failed','cancelled')
BEGIN SELECT RAISE(ABORT, 'ledger: terminal task is final (delete)'); END",
    ),
    (
        "ledger_tasks_born_queued",
        "CREATE TRIGGER ledger_tasks_born_queued BEFORE INSERT ON ledger_tasks
WHEN NEW.status <> 'queued' OR NEW.attempt <> 0
BEGIN SELECT RAISE(ABORT, 'ledger: tasks are born queued'); END",
    ),
    (
        "ledger_tasks_no_replace_terminal",
        "CREATE TRIGGER ledger_tasks_no_replace_terminal BEFORE INSERT ON ledger_tasks
WHEN EXISTS (SELECT 1 FROM ledger_tasks t WHERE t.status IN ('done','failed','cancelled')
  AND (t.id = NEW.id OR (NEW.dedupe_key IS NOT NULL AND t.cwd = NEW.cwd
       AND t.queue = NEW.queue AND t.dedupe_key = NEW.dedupe_key)))
BEGIN SELECT RAISE(ABORT, 'ledger: terminal task is final (replace by insert)'); END",
    ),
    (
        "ledger_tasks_no_replace_terminal_upd",
        "CREATE TRIGGER ledger_tasks_no_replace_terminal_upd BEFORE UPDATE ON ledger_tasks
WHEN EXISTS (SELECT 1 FROM ledger_tasks t WHERE t.id <> OLD.id
  AND t.status IN ('done','failed','cancelled')
  AND (t.id = NEW.id OR (NEW.dedupe_key IS NOT NULL AND t.cwd = NEW.cwd
       AND t.queue = NEW.queue AND t.dedupe_key = NEW.dedupe_key)))
BEGIN SELECT RAISE(ABORT, 'ledger: terminal task is final (replace by update)'); END",
    ),
    (
        "ledger_events_append_only_upd",
        "CREATE TRIGGER ledger_events_append_only_upd BEFORE UPDATE ON ledger_events
BEGIN SELECT RAISE(ABORT, 'ledger: events are append-only (update)'); END",
    ),
    (
        "ledger_events_append_only_del",
        "CREATE TRIGGER ledger_events_append_only_del BEFORE DELETE ON ledger_events
BEGIN SELECT RAISE(ABORT, 'ledger: events are append-only (delete)'); END",
    ),
    (
        "ledger_events_typed_no_transition",
        "CREATE TRIGGER ledger_events_typed_no_transition BEFORE INSERT ON ledger_events
WHEN NEW.kind IS NOT NULL AND (NEW.idempotency_key IS NULL
  OR NEW.kind NOT IN ('dispatch_started','gate_decision','budget_observation','nudge')
  OR NEW.from_status IS NOT NEW.to_status
  OR NEW.to_status IS NOT (SELECT status FROM ledger_tasks WHERE id = NEW.task_id))
BEGIN SELECT RAISE(ABORT, 'ledger: typed events need a known kind and a key and record no status change'); END",
    ),
    (
        "ledger_events_no_replace",
        "CREATE TRIGGER ledger_events_no_replace BEFORE INSERT ON ledger_events
WHEN EXISTS (SELECT 1 FROM ledger_events e WHERE e.id = NEW.id OR (NEW.idempotency_key IS NOT NULL
  AND e.task_id = NEW.task_id AND e.idempotency_key = NEW.idempotency_key))
BEGIN SELECT RAISE(ABORT, 'ledger: events are append-only (replace)'); END",
    ),
];

/// Invariant I1-install: whenever another connection can see a ledger table committed, all of
/// `triggers` exist with the expected body. Fast path: read `sqlite_master`, return when nothing
/// drifted, taking no write lock. Slow path: one `BEGIN IMMEDIATE` transaction that re-checks,
/// creates the tables, and replaces only the drifted triggers. DDL is transactional, so readers
/// see the old set or the new set, concurrent openers serialize on the lock, and a failure rolls
/// back to the old triggers.
pub(crate) fn install_ledger(db: &Connection, triggers: &[(&str, &str)]) -> Result<()> {
    if ledger_drift(db, triggers)?.is_none() {
        return Ok(());
    }
    db.execute_batch("BEGIN IMMEDIATE")
        .map_err(|e| ledger_err("begin", &e))?;
    let r = install_ledger_locked(db, triggers).and_then(|notes| {
        db.execute_batch("COMMIT")
            .map_err(|e| ledger_err("commit", &e))?;
        Ok(notes)
    });
    let notes = match r {
        Ok(n) => n,
        Err(e) => {
            if let Err(re) = db.execute_batch("ROLLBACK") {
                if !db.is_autocommit() {
                    return Err(ledger_err(&format!("rollback failed after {e}"), &re));
                }
            }
            return Err(e);
        }
    };
    // Reported only after COMMIT, so the log never describes a rolled-back repair.
    for n in notes {
        let _ = writeln!(stderr(), "chela: {n}");
    }
    Ok(())
}

fn ledger_err(what: &str, e: &rusqlite::Error) -> StoreError {
    let code = match e {
        rusqlite::Error::SqliteFailure(c, _) => *c,
        _ => rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
    };
    let why = format!("ledger install {what}, terminal rows may be unguarded: {e}");
    StoreError::Sql(rusqlite::Error::SqliteFailure(code, Some(why)))
}

fn install_ledger_locked(db: &Connection, triggers: &[(&str, &str)]) -> Result<Vec<String>> {
    let Some((stale, missing, cols)) = ledger_drift(db, triggers)? else {
        return Ok(Vec::new()); // another opener fixed it while this one waited for the lock
    };
    let existed = db
        .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ledger_tasks'")
        .and_then(|mut q| q.exists([]))
        .map_err(|e| ledger_err("table lookup", &e))?;
    // A fresh file has every ledger object missing and is not a repair.
    let existed = existed || missing.len() < LEDGER_OBJECTS.len();
    let mut notes = Vec::new();
    // An older ledger_events lacks the typed columns: what it lacks is new, not lost.
    let gone = if cols.is_empty() {
        "was missing, recreated"
    } else {
        notes.push(format!(
            "ledger events table upgraded: added {}",
            cols.join(", ")
        ));
        "added"
    };
    let idem = missing.iter().any(|(n, _)| *n == "ledger_events_idem");
    let idem_sql = "SELECT 1 FROM sqlite_master WHERE type='index' AND name='ledger_events_idem' COLLATE NOCASE";
    let idem_stale = idem
        && db
            .prepare(idem_sql)
            .and_then(|mut q| q.exists([]))
            .map_err(|e| ledger_err("index lookup", &e))?;
    if existed {
        for (name, kind) in &missing {
            let gone = if idem_stale && *name == "ledger_events_idem" {
                "had a stale definition, replaced"
            } else {
                gone
            };
            notes.push(format!("ledger {kind} {name} {gone}"));
        }
    }
    // Pre-flight: a wrong-type object would make the DDL below fail with a generic error (or,
    // for `CREATE TABLE IF NOT EXISTS`, silently do nothing), so name the conflict first.
    check_ledger_objects(db, false)?;
    db.execute_batch(LEDGER_TABLES)
        .map_err(|e| ledger_err("create tables", &e))?;
    for col in cols {
        let add = format!("ALTER TABLE ledger_events ADD COLUMN {col} TEXT");
        db.execute_batch(&add)
            .map_err(|e| ledger_err(&format!("add column {col}"), &e))?;
    }
    // A stale same-named index is dropped and recreated; duplicate keys make that a conflict.
    if idem {
        let ddl = format!("DROP INDEX IF EXISTS ledger_events_idem; {LEDGER_EVENTS_IDEM}");
        let dup = "ledger_events has duplicate (task_id, idempotency_key) rows, so index \
                   ledger_events_idem cannot be built";
        db.execute_batch(&ddl)
            .map_err(|e| match e.sqlite_error_code() {
                Some(rusqlite::ErrorCode::ConstraintViolation) => ledger_conflict(dup),
                _ => ledger_err("create index ledger_events_idem", &e),
            })?;
    }
    for i in stale {
        let (name, sql) = triggers[i];
        let stale_body = db
            .prepare("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name=?1")
            .and_then(|mut q| q.exists([name]))
            .map_err(|e| ledger_err(&format!("trigger {name} lookup"), &e))?;
        if stale_body {
            notes.push(format!("ledger trigger {name} had a stale body, replaced"));
        } else if existed {
            notes.push(format!("ledger trigger {name} {gone}"));
        }
        let failed = |e: rusqlite::Error| ledger_err(&format!("trigger {name}"), &e);
        db.execute_batch(&format!("DROP TRIGGER IF EXISTS {name}"))
            .map_err(failed)?;
        db.execute_batch(sql).map_err(failed)?;
    }
    check_ledger_objects(db, true)?;
    Ok(notes)
}

/// Invariant I1-install-honest (#64): before COMMIT, every ledger table and index exists with its
/// own type. `CREATE … IF NOT EXISTS` is a silent no-op when another object (a view, say) holds the
/// name, and `CREATE INDEX` fails with a generic error, so the install checks each name before the
/// DDL (`must_exist = false`: absent is fine, a wrong type is a named conflict) and again after it
/// (`must_exist = true`, the post-condition). The conflicting object is left in place.
fn check_ledger_objects(db: &Connection, must_exist: bool) -> Result<()> {
    for (name, kind) in LEDGER_OBJECTS {
        let found: Option<String> = db
            .query_row(
                "SELECT type FROM sqlite_master WHERE name=?1 COLLATE NOCASE AND type<>'trigger'",
                [name],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ledger_err(&format!("{kind} {name} lookup"), &e))?;
        match found.as_deref() {
            Some(t) if t == kind => {}
            Some(t) => {
                return Err(ledger_conflict(&format!(
                    "ledger {kind} {name} is blocked by a {t} of that name"
                )))
            }
            None if must_exist => {
                return Err(ledger_conflict(&format!("ledger {kind} {name} is missing")))
            }
            None => {}
        }
    }
    Ok(())
}

/// A schema conflict chela will not resolve by dropping the operator's object.
fn ledger_conflict(why: &str) -> StoreError {
    let code = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR);
    let why =
        format!("ledger schema conflict: {why}; rename or drop it to let chela install the ledger");
    StoreError::Sql(rusqlite::Error::SqliteFailure(code, Some(why)))
}

const LEDGER_OBJECTS: [(&str, &str); 5] = [
    ("ledger_tasks", "table"),
    ("ledger_events", "table"),
    ("ledger_tasks_sched", "index"),
    ("ledger_tasks_batch", "index"),
    ("ledger_events_idem", "index"),
];

/// Stale or missing trigger indexes, the missing (name, kind) tables and indexes, and the typed
/// columns an existing `ledger_events` lacks.
type LedgerDrift = (
    Vec<usize>,
    Vec<(&'static str, &'static str)>,
    Vec<&'static str>,
);

/// The typed-event columns an existing `ledger_events` lacks; empty when it has them all or
/// does not exist (its `CREATE TABLE` has them).
fn missing_typed_columns(db: &Connection) -> rusqlite::Result<Vec<&'static str>> {
    let have: Vec<String> = db
        .prepare("SELECT name FROM pragma_table_info('ledger_events')")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let lacks = |c: &&str| !have.is_empty() && !have.iter().any(|h| h.eq_ignore_ascii_case(c));
    Ok(LEDGER_TYPED_COLUMNS.into_iter().filter(lacks).collect())
}

/// `None` when every ledger table, index and trigger is present and every trigger body equals
/// its expected text; otherwise the indexes into `triggers` that are missing or stale (empty
/// when only a table or index is missing), the names of the missing tables and indexes, and
/// the missing typed-event columns (so the fast path never skips an un-upgraded table).
fn ledger_drift(db: &Connection, triggers: &[(&str, &str)]) -> Result<Option<LedgerDrift>> {
    let drift_err = |e: rusqlite::Error| ledger_err("drift check", &e);
    let mut stmt = db
        .prepare("SELECT type, name, sql FROM sqlite_master WHERE name LIKE 'ledger!_%' ESCAPE '!'")
        .map_err(drift_err)?;
    let rows: Vec<(String, String, String)> = stmt
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get::<_, Option<String>>(2)?.unwrap_or_default(),
            ))
        })
        .map_err(drift_err)?
        .collect::<std::result::Result<_, _>>()
        .map_err(drift_err)?;
    // Triggers are matched by name; tables and indexes by type and name, case-insensitively,
    // as SQLite resolves them (a trigger may share an index's name); the idem index by its SQL.
    let found: std::collections::HashMap<&str, &str> = rows
        .iter()
        .filter(|(t, _, _)| t == "trigger")
        .map(|(_, n, sql)| (n.as_str(), sql.as_str()))
        .collect();
    let missing: Vec<(&'static str, &'static str)> = LEDGER_OBJECTS
        .iter()
        .copied()
        .filter(|(n, k)| {
            !rows.iter().any(|(t, rn, sql)| {
                t == k
                    && rn.eq_ignore_ascii_case(n)
                    && (*n != "ledger_events_idem" || sql == LEDGER_EVENTS_IDEM)
            })
        })
        .collect();
    let stale: Vec<usize> = (0..triggers.len())
        .filter(|&i| {
            found.get(triggers[i].0).map(|s| s.trim_end()) != Some(triggers[i].1.trim_end())
        })
        .collect();
    let cols = missing_typed_columns(db).map_err(drift_err)?;
    let drift = !missing.is_empty() || !stale.is_empty() || !cols.is_empty();
    Ok(drift.then_some((stale, missing, cols)))
}

/// The `MAIL_TABLE` text version `mail_drift` names. A later column change bumps this and the
/// text together, with a migration: an existing table is never rebuilt in place.
const MAIL_TABLE_VERSION: u32 = 1;

/// #254: the side table that correlates a mail row with the supervisor dispatch that caused it.
/// It is a separate table, not a `mail_messages` column, because `mail_drift` compares that
/// table's full SQL, so a new column would make every older binary refuse the store. Rows are
/// written only by `mailbox::send` (never by `chela msg send`); it is created idempotently.
pub(crate) const MAIL_DISPATCH_TABLE: &str = "CREATE TABLE IF NOT EXISTS mail_dispatch (
  mail_id INTEGER PRIMARY KEY,
  dispatch_id TEXT NOT NULL CHECK (length(dispatch_id) BETWEEN 1 AND 64),
  seq INTEGER NOT NULL CHECK (seq >= 0)
)";

/// chela#1388 P2 (I5-store, `mailbox.rs`): the mailbox table, never committed without its guards.
const MAIL_TABLE: &str = "CREATE TABLE IF NOT EXISTS mail_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    addressed_session_id TEXT NOT NULL,
    sender TEXT NOT NULL,
    cwd TEXT NOT NULL,
    cross_cwd INTEGER NOT NULL DEFAULT 0 CHECK(cross_cwd IN (0,1)),
    dedupe_key TEXT,
    body TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK(state IN ('pending','delivered','cancelled','poisoned')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
    delivered_msg_id INTEGER,
    delivered_session_id TEXT,
    delivered_at_ms INTEGER,
    terminal_reason TEXT,
    CHECK((state='delivered') = (delivered_msg_id IS NOT NULL)),
    CHECK((delivered_msg_id IS NULL) = (delivered_at_ms IS NULL)
      AND (delivered_msg_id IS NULL) = (delivered_session_id IS NULL))
)";

/// The mailbox indexes, compared by full SQL text: a same-named stale one is rebuilt, never kept.
pub(crate) const MAIL_INDEXES: [(&str, &str); 3] = [
    (
        "mail_dedupe",
        "CREATE UNIQUE INDEX mail_dedupe ON mail_messages(addressed_session_id, sender, \
         dedupe_key) WHERE dedupe_key IS NOT NULL",
    ),
    (
        "mail_pending",
        "CREATE INDEX mail_pending ON mail_messages(addressed_session_id, state, id)",
    ),
    (
        "mail_rate",
        "CREATE INDEX mail_rate ON mail_messages(addressed_session_id, sender, created_ms)",
    ),
];

/// The mailbox guard triggers (I5-store), compared like the ledger's. Every transition term is
/// `IS`-based or on a NOT NULL column, so a NULL cannot skip it. An UPDATE cannot change an
/// identity column, so only `INSERT OR REPLACE` can replace a row and needs its own guard: it
/// refuses any existing row, pending too (#89), so a REPLACE never resets `attempts`. The guard
/// keeps its #88 name so the drift repair replaces it in place.
pub(crate) const MAIL_TRIGGERS: [(&str, &str); 4] = [
    (
        "mail_transition",
        "CREATE TRIGGER mail_transition BEFORE UPDATE ON mail_messages
WHEN OLD.state <> 'pending'
  OR NEW.id IS NOT OLD.id OR NEW.addressed_session_id IS NOT OLD.addressed_session_id
  OR NEW.sender IS NOT OLD.sender OR NEW.cwd IS NOT OLD.cwd OR NEW.cross_cwd IS NOT OLD.cross_cwd
  OR NEW.dedupe_key IS NOT OLD.dedupe_key OR NEW.body IS NOT OLD.body
  OR NEW.created_ms IS NOT OLD.created_ms
  OR NOT (CASE NEW.state
    WHEN 'pending' THEN NEW.attempts IS OLD.attempts + 1 AND OLD.attempts < 4
      AND NEW.terminal_reason IS NULL
    WHEN 'poisoned' THEN NEW.attempts IS 5 AND OLD.attempts = 4
    WHEN 'cancelled' THEN NEW.attempts IS OLD.attempts
    WHEN 'delivered' THEN NEW.attempts IS OLD.attempts AND NEW.delivered_msg_id IS NOT NULL
      AND NEW.delivered_session_id IS NOT NULL AND NEW.delivered_at_ms IS NOT NULL
    ELSE 0 END)
  OR (NEW.state IS NOT 'delivered' AND (NEW.delivered_msg_id IS NOT NULL
      OR NEW.delivered_session_id IS NOT NULL OR NEW.delivered_at_ms IS NOT NULL))
  OR (NEW.state = 'poisoned') <> (NEW.attempts = 5)
BEGIN SELECT RAISE(ABORT, 'mail: only a pending row changes, by an allowed transition'); END",
    ),
    (
        "mail_born_pending",
        "CREATE TRIGGER mail_born_pending BEFORE INSERT ON mail_messages
WHEN NEW.state IS NOT 'pending' OR NEW.attempts IS NOT 0 OR NEW.delivered_msg_id IS NOT NULL
  OR NEW.delivered_session_id IS NOT NULL OR NEW.delivered_at_ms IS NOT NULL
  OR NEW.terminal_reason IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'mail: rows are born pending'); END",
    ),
    (
        "mail_no_delete_terminal",
        "CREATE TRIGGER mail_no_delete_terminal BEFORE DELETE ON mail_messages
WHEN OLD.state <> 'pending'
BEGIN SELECT RAISE(ABORT, 'mail: terminal rows are final (delete)'); END",
    ),
    (
        "mail_no_replace_terminal",
        "CREATE TRIGGER mail_no_replace_terminal BEFORE INSERT ON mail_messages
WHEN EXISTS (SELECT 1 FROM mail_messages m WHERE m.id = NEW.id
  OR (NEW.dedupe_key IS NOT NULL AND m.dedupe_key = NEW.dedupe_key
      AND m.addressed_session_id = NEW.addressed_session_id AND m.sender = NEW.sender))
BEGIN SELECT RAISE(ABORT, 'mail: rows are final (replace)'); END",
    ),
];

/// Invariant I5-install: whenever another connection can see `mail_messages` committed, every
/// index in `MAIL_INDEXES` and every trigger in `MAIL_TRIGGERS` exists with its expected SQL. Shaped
/// as `install_ledger`: a lock-free drift check, then one `BEGIN IMMEDIATE` transaction that
/// re-checks and replaces only the drifted guards; notes are printed after COMMIT.
pub(crate) fn install_mailbox(db: &Connection) -> Result<()> {
    if mail_drift(db)?.is_none() {
        return Ok(());
    }
    db.execute_batch("BEGIN IMMEDIATE")
        .map_err(|e| mail_err("begin", &e))?;
    let r = install_mailbox_locked(db).and_then(|notes| {
        db.execute_batch("COMMIT")
            .map_err(|e| mail_err("commit", &e))?;
        Ok(notes)
    });
    let notes = match r {
        Ok(n) => n,
        Err(e) => {
            if let Err(re) = db.execute_batch("ROLLBACK") {
                if !db.is_autocommit() {
                    return Err(mail_err(&format!("rollback failed after {e}"), &re));
                }
            }
            return Err(e);
        }
    };
    for n in notes {
        let _ = writeln!(stderr(), "chela: {n}");
    }
    Ok(())
}

pub(crate) fn install_mailbox_locked(db: &Connection) -> Result<Vec<String>> {
    let Some((existed, stale)) = mail_drift(db)? else {
        return Ok(Vec::new()); // another opener fixed it while this one waited for the lock
    };
    check_mail_objects(db)?;
    db.execute_batch(MAIL_TABLE)
        .map_err(|e| mail_err("create table", &e))?;
    db.execute_batch(MAIL_DISPATCH_TABLE)
        .map_err(|e| mail_err("create table mail_dispatch", &e))?;
    let mut notes = Vec::new();
    for (name, kind, sql) in stale {
        // Dropping the table drops its guards, so a fresh table (no notes) has none to repair.
        if existed {
            notes.push(format!(
                "mailbox {kind} {name} was missing or stale, replaced"
            ));
        }
        let ddl = format!("DROP {kind} IF EXISTS {name}; {sql}");
        db.execute_batch(&ddl)
            .map_err(|e| match e.sqlite_error_code() {
                Some(rusqlite::ErrorCode::ConstraintViolation) => mail_conflict(&format!(
                    "mail_messages has rows that {kind} {name} rejects"
                )),
                _ => mail_err(&format!("{kind} {name}"), &e),
            })?;
    }
    // #89: the post-condition re-reads every guard's full SQL, not only that it exists.
    match mail_drift(db)? {
        None => Ok(notes),
        Some((false, _)) => Err(mail_conflict("mailbox table mail_messages is missing")),
        Some((true, stale)) => {
            let (name, kind) = stale
                .first()
                .map_or(("mail_dispatch", "table"), |s| (s.0, s.1));
            Err(mail_conflict(&format!(
                "mailbox {kind} {name} does not match its expected SQL after install"
            )))
        }
    }
}

/// Before the DDL a mailbox name held by another object type is a named conflict (absent is
/// fine). The conflicting object is left in place.
fn check_mail_objects(db: &Connection) -> Result<()> {
    let indexes = MAIL_INDEXES.iter().map(|(n, _)| (*n, "index"));
    let tables = [("mail_messages", "table"), ("mail_dispatch", "table")];
    for (name, kind) in tables.into_iter().chain(indexes) {
        let q = "SELECT type FROM sqlite_master WHERE name=?1 COLLATE NOCASE AND type<>'trigger'";
        let found = db
            .query_row(q, [name], |r| r.get::<_, String>(0))
            .optional();
        let found = found.map_err(|e| mail_err(&format!("{kind} {name} lookup"), &e))?;
        let why = match found.as_deref() {
            Some(t) if t != kind => {
                format!("mailbox {kind} {name} is blocked by a {t} of that name")
            }
            _ => continue,
        };
        return Err(mail_conflict(&why));
    }
    Ok(())
}

fn mail_err(what: &str, e: &rusqlite::Error) -> StoreError {
    let code = match e {
        rusqlite::Error::SqliteFailure(c, _) => *c,
        _ => rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
    };
    let why = format!("mailbox install {what}, mail rows may be unguarded: {e}");
    StoreError::Sql(rusqlite::Error::SqliteFailure(code, Some(why)))
}

fn mail_conflict(why: &str) -> StoreError {
    let code = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR);
    let why = format!(
        "mailbox schema conflict: {why}; rename or drop it to let chela install the mailbox"
    );
    StoreError::Sql(rusqlite::Error::SqliteFailure(code, Some(why)))
}

/// Whether `mail_messages` is a table, and the guards (name, kind, SQL) to (re)create.
type MailDrift = (bool, Vec<(&'static str, &'static str, &'static str)>);

/// `None` when `mail_messages` is a table and every index and trigger is present, matched by
/// type, case-insensitive name and its full SQL text. A table with other SQL is an error.
pub(crate) fn mail_drift(db: &Connection) -> Result<Option<MailDrift>> {
    let drift_err = |e: rusqlite::Error| mail_err("drift check", &e);
    let mut stmt = db
        .prepare("SELECT type, name, sql FROM sqlite_master WHERE name LIKE 'mail!_%' ESCAPE '!'")
        .map_err(drift_err)?;
    let rows: Vec<(String, String, String)> = stmt
        .query_map([], |r| {
            // A NULL sql (auto-index) reads as "": never equal to a wanted text, so a NULL
            // table is a conflict and a NULL index or trigger is stale.
            let sql: Option<String> = r.get(2)?;
            Ok((r.get(0)?, r.get(1)?, sql.unwrap_or_default()))
        })
        .map_err(drift_err)?
        .collect::<std::result::Result<_, _>>()
        .map_err(drift_err)?;
    let table = rows
        .iter()
        .find(|(t, n, _)| t == "table" && n.eq_ignore_ascii_case("mail_messages"));
    // #89: the table's own SQL (its columns and CHECKs) is verified too. It is never rebuilt
    // in place, so drift is a named conflict, like a wrong-type ledger table.
    let want = MAIL_TABLE.replacen("CREATE TABLE IF NOT EXISTS", "CREATE TABLE", 1);
    if table.is_some_and(|(_, _, sql)| sql.trim_end() != want.trim_end()) {
        return Err(mail_conflict(&format!(
            "mailbox table mail_messages does not match its expected v{MAIL_TABLE_VERSION} \
             definition"
        )));
    }
    // A wrong-shaped side table is a named conflict too (#267 A-L1); it is never rebuilt.
    let side_want = MAIL_DISPATCH_TABLE.replacen("CREATE TABLE IF NOT EXISTS", "CREATE TABLE", 1);
    let side_sql = rows
        .iter()
        .find(|(t, n, _)| t == "table" && n.eq_ignore_ascii_case("mail_dispatch"));
    if side_sql.is_some_and(|(_, _, sql)| sql.trim_end() != side_want.trim_end()) {
        return Err(mail_conflict(
            "mailbox table mail_dispatch does not match its expected definition",
        ));
    }
    let stale: Vec<_> = MAIL_INDEXES
        .iter()
        .map(|&(n, sql)| (n, "index", sql))
        .chain(MAIL_TRIGGERS.iter().map(|&(n, sql)| (n, "trigger", sql)))
        .filter(|(name, kind, sql)| {
            !rows.iter().any(|(t, n, s)| {
                t == kind && n.eq_ignore_ascii_case(name) && s.trim_end() == sql.trim_end()
            })
        })
        .collect();
    let side = rows
        .iter()
        .any(|(t, n, _)| t == "table" && n.eq_ignore_ascii_case("mail_dispatch"));
    Ok((table.is_none() || !side || !stale.is_empty()).then_some((table.is_some(), stale)))
}

/// A transaction that takes the write lock at `BEGIN IMMEDIATE`, under the busy timeout.
/// In a deferred one, the first statement on a connection that reaches `messages_fts` (the
/// `messages` triggers) opens a read transaction while it is prepared — FTS5 loads its
/// config — so its write is a read→write upgrade, which SQLite never busy-waits: it failed at
/// once with `database is locked` (BUSY, or BUSY_SNAPSHOT after a commit) whenever the
/// heartbeat connection held or had just taken the write lock — a one-shot's first save (its
/// error-path save) was lost that way.
pub(crate) fn write_transaction(db: &mut Connection) -> Result<rusqlite::Transaction<'_>> {
    Ok(db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?)
}

fn fresh_refusal(db: &Connection, id: &str, need_no_proactive: bool) -> Result<Option<String>> {
    let has_goal: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM goals WHERE session_id = ?1)",
        [id],
        |r| r.get(0),
    )?;
    if has_goal {
        return Ok(Some(format!(
            "session {id} has a goal and a fresh session would drop it; retry when that session is free, or start without --resume/--continue"
        )));
    }
    if need_no_proactive {
        let has_proactive: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM proactive_state WHERE session_id = ?1)",
            [id],
            |r| r.get(0),
        )?;
        if has_proactive {
            return Ok(Some(format!(
                "session {id} has proactive budget state and a fresh session would reset it; retry when that session is free, or start without --resume/--continue"
            )));
        }
    }
    Ok(None)
}

fn insert_fresh_row(db: &Connection, model: &str, cwd: &str, owner_token: &str) -> Result<String> {
    let id = make_token();
    db.execute(
        "INSERT INTO sessions (id, created_at, updated_at, model, cwd, status, owner_token, heartbeat_at) VALUES (?1, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ?2, ?3, 'active', ?4, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))",
        params![id, model, cwd, owner_token],
    )?;
    Ok(id)
}

/// chela#46: a session id from the command line is untrusted. It is only ever bound as an SQL
/// parameter, but it is also echoed in messages, so accept just the characters ids are made of.
pub fn validate_session_id(id: &str) -> std::result::Result<(), String> {
    let ok = !id.is_empty()
        && id.len() <= 128
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok {
        Ok(())
    } else {
        Err("invalid session id: use only letters, digits, '-', '_' and '.' (at most 128, no '..' or path separators)".to_string())
    }
}

fn make_token() -> String {
    // A per-process counter keeps two threads in the same nanosecond from minting one id.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}-{nanos}-{seq}", std::process::id())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn temp_db(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("chela-store-{name}-{}", make_token()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("sessions.db")
    }

    fn message_ids(session: &Session) -> Vec<u64> {
        session.messages.iter().map(|m| m.id).collect()
    }

    /// An older store: the `messages` table as chela wrote it before `position`, with one
    /// session and one row per text, ids 1..=len.
    fn old_store_with_messages(path: &Path, session_id: &str, cwd: &str, texts: &[&str]) {
        let db = Connection::open(path).unwrap();
        db.execute_batch(
            "CREATE TABLE sessions (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, \
             updated_at TEXT NOT NULL, model TEXT NOT NULL, cwd TEXT NOT NULL, \
             status TEXT DEFAULT 'active', task_count INTEGER DEFAULT 0, owner_token TEXT, \
             heartbeat_at TEXT, subprocess_session_id TEXT); \
             CREATE TABLE messages (rowid INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL REFERENCES sessions(id), message_id INTEGER NOT NULL, message_json TEXT NOT NULL, plain_text TEXT NOT NULL, turn_number INTEGER, created_at TEXT NOT NULL, UNIQUE(session_id, message_id)); \
             CREATE VIRTUAL TABLE messages_fts USING fts5(plain_text, content=messages, content_rowid=rowid); \
             CREATE TRIGGER messages_ai AFTER INSERT ON messages BEGIN INSERT INTO messages_fts(rowid, plain_text) VALUES (new.rowid, new.plain_text); END; \
             CREATE TRIGGER messages_ad AFTER DELETE ON messages BEGIN INSERT INTO messages_fts(messages_fts, rowid, plain_text) VALUES ('delete', old.rowid, old.plain_text); END; \
             CREATE TRIGGER messages_au AFTER UPDATE ON messages BEGIN INSERT INTO messages_fts(messages_fts, rowid, plain_text) VALUES ('delete', old.rowid, old.plain_text); INSERT INTO messages_fts(rowid, plain_text) VALUES (new.rowid, new.plain_text); END;",
        )
        .unwrap();
        db.execute(
            "INSERT INTO sessions (id, created_at, updated_at, model, cwd) \
             VALUES (?1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'm', ?2)",
            params![session_id, cwd],
        )
        .unwrap();
        for (index, text) in texts.iter().enumerate() {
            let mut msg = ConversationMessage::user_text(*text);
            msg.id = (index + 1) as u64;
            db.execute(
                "INSERT INTO messages (session_id, message_id, message_json, plain_text, turn_number, created_at) \
                 VALUES (?1, ?2, ?3, ?4, 1, '2026-01-01T00:00:00Z')",
                params![session_id, msg.id, msg.to_json().render(), msg.plain_text()],
            )
            .unwrap();
        }
    }

    /// Refs #545: a heartbeat updates its own row, and fails on a deleted database without
    /// putting a new empty file at the path.
    #[test]
    fn a_heartbeat_never_recreates_a_deleted_database() {
        let path = temp_db("beat-no-create");
        let store = SessionStore::open_or_create(&path, "m", "/tmp/chela-store-beat").unwrap();
        let id = store.session_id().to_string();
        drop(store); // ends the store's own heartbeat thread
        let db = Connection::open(&path).unwrap();
        db.execute(
            "UPDATE sessions SET owner_token='tok', heartbeat_at='old' WHERE id=?1",
            [&id],
        )
        .unwrap();
        let beat_at = || -> String {
            db.query_row(
                "SELECT heartbeat_at FROM sessions WHERE id=?1",
                [&id],
                |r| r.get(0),
            )
            .unwrap()
        };
        beat(&path, &id, "other").unwrap();
        assert_eq!(beat_at(), "old", "another owner's row is left alone");
        beat(&path, &id, "tok").unwrap();
        assert_ne!(beat_at(), "old");
        drop(db);
        fs::remove_file(&path).unwrap();
        assert!(beat(&path, &id, "tok").is_err());
        assert!(!path.exists(), "the heartbeat must not create the file");
    }

    /// Refs #768: compaction puts a summary with a newer id in front of the messages it
    /// kept; a reload must keep that in-memory order and keep allocating fresh ids.
    #[test]
    fn reloaded_session_keeps_the_order_it_had_after_compaction() {
        use crate::compaction::{rebuild_session, SUMMARY_PREFIX};
        let path = temp_db("order-after-compaction");
        let cwd = "/tmp/chela-store-order";
        let mut store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("one"));
        session.push(ConversationMessage::assistant(vec![
            crate::session::ContentBlock::Text {
                text: "two".to_string(),
            },
        ]));
        session.push(ConversationMessage::user_text("three"));
        let kept = session.messages[2].clone();
        let summary = ConversationMessage::user_text(format!("{SUMMARY_PREFIX}\n\ntwo kept"));
        let compacted = rebuild_session(&session, vec![summary, kept]);
        assert_eq!(
            message_ids(&compacted),
            vec![4, 3],
            "the summary stands in front with a higher id"
        );
        store.save_turn(&compacted, 1, &Spend::default()).unwrap();
        drop(store);

        let store = SessionStore::resume_latest(&path, cwd).unwrap().unwrap();
        let loaded = store.load_session().unwrap();
        assert_eq!(message_ids(&loaded), message_ids(&compacted));
        assert_eq!(loaded.messages, compacted.messages);
        let mut next = loaded;
        assert_eq!(
            next.push(ConversationMessage::user_text("four")),
            5,
            "the next message takes the id after the highest one in use"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Refs #768: the order survives further messages and a second compaction.
    #[test]
    fn order_survives_more_messages_and_a_second_compaction() {
        use crate::compaction::{rebuild_session, SUMMARY_PREFIX};
        let path = temp_db("order-second-compaction");
        let cwd = "/tmp/chela-store-order-second";
        let mut store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("one"));
        session.push(ConversationMessage::user_text("two"));
        session.push(ConversationMessage::user_text("three"));
        let kept: Vec<_> = session.messages[1..].to_vec();
        let summary = ConversationMessage::user_text(format!("{SUMMARY_PREFIX}\n\nfirst"));
        let first = rebuild_session(&session, vec![summary, kept[0].clone(), kept[1].clone()]);
        store.save_turn(&first, 1, &Spend::default()).unwrap();
        drop(store);

        let mut store = SessionStore::resume_latest(&path, cwd).unwrap().unwrap();
        let mut session = store.load_session().unwrap();
        assert_eq!(message_ids(&session), message_ids(&first));
        session.push(ConversationMessage::user_text("four"));
        session.push(ConversationMessage::user_text("five"));
        store.save_turn(&session, 2, &Spend::default()).unwrap();

        let kept: Vec<_> = session.messages[session.messages.len() - 2..].to_vec();
        let summary = ConversationMessage::user_text(format!("{SUMMARY_PREFIX}\n\nsecond"));
        let second = rebuild_session(&session, vec![summary, kept[0].clone(), kept[1].clone()]);
        assert!(second.messages[0].id > kept[1].id);
        store.save_turn(&second, 3, &Spend::default()).unwrap();
        drop(store);

        let store = SessionStore::resume_latest(&path, cwd).unwrap().unwrap();
        let loaded = store.load_session().unwrap();
        assert_eq!(message_ids(&loaded), message_ids(&second));
        assert_eq!(loaded.messages, second.messages);
        drop(store);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Refs #768: a database from before the column gains it on the next writer open, loads
    /// its rows in id order, and a save then fills every position.
    #[test]
    fn writer_open_adds_position_and_a_save_fills_it() {
        let path = temp_db("old-store-writer");
        let cwd = "/tmp/chela-store-old-writer";
        old_store_with_messages(&path, "old-session", cwd, &["first", "second"]);
        let Selected::Resumed(mut store) =
            SessionStore::select_named(&path, cwd, "old-session").unwrap()
        else {
            panic!("the old session resumes");
        };
        let column: Vec<String> = store
            .db
            .prepare("PRAGMA table_info(messages)")
            .unwrap()
            .query_map([], |r| r.get(1))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert!(column.iter().any(|name| name == "position"), "{column:?}");
        let mut session = store.load_session().unwrap();
        assert_eq!(message_ids(&session), vec![1, 2], "rows load in id order");
        let positions: Vec<Option<i64>> = store
            .db
            .prepare("SELECT position FROM messages ORDER BY message_id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(
            positions,
            vec![None, None],
            "old rows start without a position"
        );

        session.push(ConversationMessage::user_text("third"));
        store.save_turn(&session, 2, &Spend::default()).unwrap();
        let rows: Vec<(i64, Option<i64>)> = store
            .db
            .prepare("SELECT message_id, position FROM messages ORDER BY message_id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(rows, vec![(1, Some(0)), (2, Some(1)), (3, Some(2))]);
        drop(store);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Refs #768: read-only readers never migrate, so on a store without `position` the
    /// list and transcript still work in the old order and the file is untouched.
    #[test]
    fn read_only_on_old_store_works_and_changes_nothing() {
        let path = temp_db("old-store-read-only");
        let dir = path.parent().unwrap().to_path_buf();
        let cwd = "/tmp/chela-store-old-ro";
        old_store_with_messages(
            &path,
            "old-session",
            cwd,
            &["first prompt", "second prompt"],
        );
        let before = std::fs::read(&path).unwrap();
        let names_before = dir_names(&dir);
        let db = super::open_read_only(&path).unwrap();
        let listed = super::list_sessions(&db, None).unwrap().0;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].first_prompt.as_deref(), Some("first prompt"));
        let transcript = super::session_messages(&db, "old-session", None).unwrap();
        let texts: Vec<&str> = transcript
            .messages
            .iter()
            .map(|m| m.plain_text.as_str())
            .collect();
        assert_eq!(texts, vec!["first prompt", "second prompt"]);
        drop(db);
        assert_eq!(std::fs::read(&path).unwrap(), before, "the file changed");
        assert_eq!(dir_names(&dir), names_before, "a file was created");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Refs #768: an older chela's INSERT leaves the position NULL; that row loads after
    /// the positioned ones instead of sorting ahead of them.
    #[test]
    fn old_writer_row_without_position_loads_last() {
        let path = temp_db("old-writer-row");
        let cwd = "/tmp/chela-store-old-row";
        let mut store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        let id = store.session_id().to_string();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("one"));
        session.push(ConversationMessage::user_text("two"));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        let mut late = ConversationMessage::user_text("from an older writer");
        late.id = 3;
        store
            .db
            .execute(
                "INSERT INTO messages (session_id, message_id, message_json, plain_text, turn_number, created_at) \
                 VALUES (?1, 3, ?2, ?3, 2, '2026-01-01T00:00:00Z')",
                params![id, late.to_json().render(), late.plain_text()],
            )
            .unwrap();
        let loaded = store.load_session().unwrap();
        let texts: Vec<String> = loaded
            .messages
            .iter()
            .map(ConversationMessage::plain_text)
            .collect();
        assert_eq!(texts, vec!["one", "two", "from an older writer"]);
        let position: Option<i64> = store
            .db
            .query_row(
                "SELECT position FROM messages WHERE session_id=?1 AND message_id=3",
                [&id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(position, None);
        // A save from the new writer gives it a position and keeps it last.
        store.save_turn(&loaded, 2, &Spend::default()).unwrap();
        let loaded = store.load_session().unwrap();
        let texts: Vec<String> = loaded
            .messages
            .iter()
            .map(ConversationMessage::plain_text)
            .collect();
        assert_eq!(texts, vec!["one", "two", "from an older writer"]);
        let stored: Vec<(i64, Option<i64>)> = store
            .db
            .prepare("SELECT message_id, position FROM messages ORDER BY message_id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(stored, vec![(1, Some(0)), (2, Some(1)), (3, Some(2))]);
        drop(store);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn has_column_propagates_a_failed_column_name_read() {
        let path = temp_db("has-column-read-error");
        let db = Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE t (\"a\" TEXT); PRAGMA writable_schema=ON;")
            .unwrap();
        let sql = b"CREATE TABLE t (\"a\xff\" TEXT)";
        db.execute(
            "UPDATE sqlite_master SET sql=CAST(?1 AS TEXT) WHERE type='table' AND name='t'",
            params![sql.as_slice()],
        )
        .unwrap();
        db.execute_batch("PRAGMA schema_version=2;").unwrap();
        drop(db);
        let db = Connection::open(&path).unwrap();
        assert!(
            has_column(&db, "t", "a").is_err(),
            "a failed column name read was reported as absence"
        );
        drop(db);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Refs #768: a save that moves positions still updates and deletes the full-text index.
    #[test]
    fn fts_finds_and_deletes_messages_when_positions_change() {
        use crate::session::ContentBlock;
        let path = temp_db("fts-position");
        let cwd = "/tmp/chela-store-fts-position";
        let mut store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("alpha marker"));
        session.push(ConversationMessage::user_text("beta marker"));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        assert_eq!(store.search_messages("alpha").unwrap().len(), 1);

        // Swap the two messages (positions change) and edit one's text.
        let mut first = session.messages[0].clone();
        first.blocks = vec![ContentBlock::Text {
            text: "gamma marker".to_string(),
        }];
        session.messages = vec![session.messages[1].clone(), first];
        store.save_turn(&session, 2, &Spend::default()).unwrap();
        let positions: Vec<(i64, Option<i64>)> = store
            .db
            .prepare("SELECT message_id, position FROM messages ORDER BY message_id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(positions, vec![(1, Some(1)), (2, Some(0))]);
        assert_eq!(store.search_messages("alpha").unwrap().len(), 0);
        assert_eq!(store.search_messages("gamma").unwrap().len(), 1);
        assert_eq!(store.search_messages("beta").unwrap().len(), 1);

        session.messages.remove(1);
        store.save_turn(&session, 3, &Spend::default()).unwrap();
        assert_eq!(store.search_messages("gamma").unwrap().len(), 0);
        assert_eq!(store.search_messages("beta").unwrap().len(), 1);
        drop(store);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn list_preview_skips_compaction_heads() {
        use crate::compaction::{rebuild_session, FALLBACK_NOTICE, SUMMARY_PREFIX};
        let path = temp_db("compacted-preview");
        let mut store = SessionStore::open_or_create(&path, "m", ".").unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("old prompt"));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        let stored = list_sessions(&store.db, None).unwrap().0;
        assert_eq!(stored[0].first_prompt.as_deref(), Some("old prompt"));
        let later = format!("What does {SUMMARY_PREFIX} mean?");
        for head in [
            format!("{SUMMARY_PREFIX}\n\nsummary"),
            FALLBACK_NOTICE.to_string(),
        ] {
            session = rebuild_session(&session, vec![ConversationMessage::user_text(head)]);
            for expected in [None, Some(later.as_str())] {
                if let Some(text) = expected {
                    session.push(ConversationMessage::user_text(text));
                }
                store.save_turn(&session, 2, &Spend::default()).unwrap();
                let rows = list_sessions(&store.db, None).unwrap().0;
                assert_eq!(rows[0].first_prompt.as_deref(), expected);
            }
        }
        drop(store);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// chela#162 item 90: several threads opening one brand-new sessions.db at once must all
    /// succeed (the WAL switch runs under the busy timeout, not before it).
    #[test]
    fn concurrent_first_open_of_new_db_all_succeed() {
        const THREADS: usize = 8;
        for round in 0..170 {
            let path = temp_db(&format!("first-open-{round}"));
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
            let handles: Vec<_> = (0..THREADS)
                .map(|_| {
                    let (path, barrier) = (path.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        SessionStore::open_or_create(&path, "m", "/tmp/chela-first-open")
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    })
                })
                .collect();
            for h in handles {
                h.join()
                    .unwrap()
                    .unwrap_or_else(|e| panic!("round {round}: concurrent first open failed: {e}"));
            }
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        }
    }

    /// A reader holding a SHARED lock on a rollback-journal file, so the WAL switch cannot
    /// take its exclusive lock for as long as the returned connection keeps it.
    fn hold_shared_lock(path: &Path) -> Connection {
        let holder = Connection::open(path).unwrap();
        holder.execute_batch("CREATE TABLE held (x)").unwrap();
        holder.execute_batch("BEGIN; SELECT * FROM held").unwrap();
        holder
    }

    /// A lock that outlasts the retries is reported as the WAL switch, the SQLite error kept.
    #[test]
    fn first_open_blocked_past_the_retries_names_the_wal_switch() {
        use std::error::Error as _;
        let path = temp_db("first-open-blocked");
        let holder = hold_shared_lock(&path);
        let err = SessionStore::open_or_create(&path, "m", "/tmp/chela-first-open")
            .err()
            .expect("the open must fail while the lock is held");
        assert!(matches!(err, StoreError::WalSwitch(_)), "{err:?}");
        assert!(err.to_string().contains("WAL"), "{err}");
        assert!(err.source().is_some());
        assert_eq!(err.kind(), StoreErrorKind::Locked);
        drop(holder);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Serialises tests that hold an in-process scratch copy, so the eight-slot
    /// table is not exhausted by a concurrent test.
    fn scratch_test_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A repaired ledger object is reported by name; a fresh install reports nothing.
    fn ledger_repair_notes(db: &Connection) -> Vec<String> {
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let notes = install_ledger_locked(db, &LEDGER_TRIGGERS).unwrap();
        db.execute_batch("COMMIT").unwrap();
        notes
    }

    /// chela#1416: a dropped table is recreated with a note that names it.
    #[test]
    fn dropped_ledger_table_is_repaired_with_a_named_note() {
        let db = Connection::open_in_memory().unwrap();
        assert!(
            ledger_repair_notes(&db).is_empty(),
            "fresh install is silent"
        );
        db.execute_batch("DROP TABLE ledger_events").unwrap();
        let notes = ledger_repair_notes(&db);
        assert!(
            notes.contains(&"ledger table ledger_events was missing, recreated".to_string()),
            "{notes:?}"
        );
        assert!(ledger_repair_notes(&db).is_empty(), "repair is idempotent");
    }

    /// The `ledger_events` of P1-a1a..P1-a2, before the typed-event columns (chela#1388 P1-a2b),
    /// with one row. Dropping the table also drops its index and triggers: the P1-a2 shape.
    fn p1a2_events(db: &Connection) {
        db.execute_batch(
            "DROP TABLE ledger_events; CREATE TABLE ledger_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL, from_status TEXT,
                to_status TEXT NOT NULL, attempt INTEGER NOT NULL, actor TEXT NOT NULL,
                detail TEXT, at_ms INTEGER NOT NULL);
             INSERT INTO ledger_events (task_id, to_status, attempt, actor, at_ms)
                VALUES (1, 'queued', 0, 'old', 1);",
        )
        .unwrap();
    }

    fn event_actors(db: &Connection) -> Vec<String> {
        let mut q = db.prepare("SELECT actor FROM ledger_events").unwrap();
        let rows = q.query_map([], |r| r.get(0)).unwrap();
        rows.collect::<rusqlite::Result<_>>().unwrap()
    }

    /// E1: a fresh install has the typed columns, all eight triggers and the idempotency index.
    #[test]
    fn fresh_install_has_typed_columns() {
        let db = Connection::open_in_memory().unwrap();
        assert!(ledger_repair_notes(&db).is_empty());
        assert!(missing_typed_columns(&db).unwrap().is_empty());
        assert!(ledger_drift(&db, &LEDGER_TRIGGERS).unwrap().is_none());
        check_ledger_objects(&db, true).unwrap();
    }

    /// E2: a P1-a2 table gains the columns (rows kept), the index and the three event triggers,
    /// each reported as "added"; the fast path does not skip a table that only lacks a column.
    #[test]
    fn upgrade_from_p1a2_schema_adds_columns_and_triggers() {
        let db = Connection::open_in_memory().unwrap();
        ledger_repair_notes(&db);
        p1a2_events(&db);
        let mut want = vec![
            "ledger events table upgraded: added kind, dispatch_id, idempotency_key, payload_json"
                .to_string(),
            "ledger index ledger_events_idem added".to_string(),
        ];
        want.extend(
            LEDGER_TRIGGERS[5..]
                .iter()
                .map(|(n, _)| format!("ledger trigger {n} added")),
        );
        assert_eq!(ledger_repair_notes(&db), want);
        assert!(ledger_drift(&db, &LEDGER_TRIGGERS).unwrap().is_none());
        assert_eq!(event_actors(&db), ["old"]);
        db.execute_batch("ALTER TABLE ledger_events DROP COLUMN payload_json")
            .unwrap();
        install_ledger(&db, &LEDGER_TRIGGERS).unwrap();
        assert!(missing_typed_columns(&db).unwrap().is_empty());
    }

    static UPGRADE_WAITING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// Busy handler for E3: counts the openers waiting on the write lock, then retries.
    fn upgrade_busy(n: i32) -> bool {
        if n == 0 {
            UPGRADE_WAITING.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        std::thread::yield_now();
        n < 50_000_000
    }

    /// E3: two openers upgrading one P1-a2 file at once both succeed, with one schema. The
    /// write lock is held until both have seen the drift and wait on it, so the race is forced.
    #[test]
    fn ensure_schema_concurrent_upgrade() {
        let path = temp_db("ledger-upgrade-race");
        let db = Connection::open(&path).unwrap();
        db.pragma_update(None, "journal_mode", "WAL").unwrap();
        ensure_schema(&db).unwrap();
        p1a2_events(&db);
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
        let runs: Vec<_> = (0..2)
            .map(|_| {
                let (path, gate) = (path.clone(), gate.clone());
                std::thread::spawn(move || {
                    let db = Connection::open(path).unwrap();
                    db.busy_handler(Some(upgrade_busy)).unwrap();
                    gate.wait();
                    install_ledger(&db, &LEDGER_TRIGGERS).map_err(|e| e.to_string())
                })
            })
            .collect();
        while UPGRADE_WAITING.load(std::sync::atomic::Ordering::SeqCst) < 2 {
            std::thread::yield_now();
        }
        db.execute_batch("COMMIT").unwrap();
        for run in runs {
            assert_eq!(run.join().unwrap(), Ok(()));
        }
        assert!(ledger_drift(&db, &LEDGER_TRIGGERS).unwrap().is_none());
        assert_eq!(event_actors(&db), ["old"]);
    }

    /// A1-2: a same-named `ledger_events_idem` with another definition (non-unique, one column).
    fn plant_wrong_idem(db: &Connection) {
        ledger_repair_notes(db);
        let sql = "DROP INDEX ledger_events_idem; CREATE INDEX ledger_events_idem ON ledger_events(task_id)";
        db.execute_batch(sql).unwrap();
    }

    #[test]
    fn idem_index_fast_path_detects_drift() {
        let db = Connection::open_in_memory().unwrap();
        plant_wrong_idem(&db);
        assert!(ledger_drift(&db, &LEDGER_TRIGGERS).unwrap().is_some());
        install_ledger(&db, &LEDGER_TRIGGERS).unwrap();
        assert!(ledger_drift(&db, &LEDGER_TRIGGERS).unwrap().is_none());
    }

    #[test]
    fn idem_index_wrong_definition_replaced() {
        let db = Connection::open_in_memory().unwrap();
        plant_wrong_idem(&db);
        let want = ["ledger index ledger_events_idem had a stale definition, replaced"];
        assert_eq!(ledger_repair_notes(&db), want);
        let sql = "SELECT sql FROM sqlite_master WHERE name='ledger_events_idem'";
        let got: String = db.query_row(sql, [], |r| r.get(0)).unwrap();
        assert_eq!(got, LEDGER_EVENTS_IDEM);
        // Duplicate keys make the rebuild a named conflict, rolled back.
        plant_wrong_idem(&db);
        db.execute_batch(
            "DROP TRIGGER ledger_events_no_replace;
             INSERT INTO ledger_tasks (cwd, queue, spec_json, status, created_ms, updated_ms)
                VALUES ('/w', 'q', '{}', 'queued', 1, 1);
             INSERT INTO ledger_events (task_id, from_status, to_status, attempt, actor, at_ms,
                kind, idempotency_key) VALUES (1, 'queued', 'queued', 0, 'a', 1, 'gate_decision', 'k'),
                (1, 'queued', 'queued', 0, 'a', 1, 'gate_decision', 'k');",
        )
        .unwrap();
        let e = install_ledger(&db, &LEDGER_TRIGGERS)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("duplicate (task_id, idempotency_key) rows"),
            "{e}"
        );
        assert!(db.is_autocommit());
    }

    /// chela#1416: a dropped index is recreated with a note that names it.
    #[test]
    fn dropped_ledger_index_is_repaired_with_a_named_note() {
        let db = Connection::open_in_memory().unwrap();
        ledger_repair_notes(&db);
        db.execute_batch("DROP INDEX ledger_tasks_sched").unwrap();
        let notes = ledger_repair_notes(&db);
        assert_eq!(
            notes,
            vec!["ledger index ledger_tasks_sched was missing, recreated".to_string()]
        );
    }

    /// chela#1416: an index present under another case is neither reported nor recreated.
    #[test]
    fn differently_cased_ledger_index_is_not_reported_missing() {
        let db = Connection::open_in_memory().unwrap();
        ledger_repair_notes(&db);
        db.execute_batch(
            "DROP INDEX ledger_tasks_sched; CREATE INDEX LEDGER_TASKS_SCHED ON ledger_tasks(status)",
        )
        .unwrap();
        assert!(ledger_repair_notes(&db).is_empty());
    }

    /// chela#1416: a trigger that shares the index's name does not stand in for the index.
    #[test]
    fn trigger_named_like_a_missing_index_does_not_hide_it() {
        let db = Connection::open_in_memory().unwrap();
        ledger_repair_notes(&db);
        db.execute_batch(
            "DROP INDEX ledger_tasks_sched; \
             CREATE TRIGGER ledger_tasks_sched BEFORE DELETE ON ledger_events BEGIN SELECT 1; END",
        )
        .unwrap();
        let notes = ledger_repair_notes(&db);
        assert!(
            notes.contains(&"ledger index ledger_tasks_sched was missing, recreated".to_string()),
            "{notes:?}"
        );
    }

    /// #64: a view holding a ledger table's name is a named schema conflict, not a repair. The
    /// install rolls back, the view is kept, and no "recreated" note is reported.
    #[test]
    fn ledger_view_conflict_is_named_error_not_repair() {
        let path = temp_db("ledger-view");
        let db = Connection::open(&path).unwrap();
        ensure_schema(&db).unwrap();
        db.execute(
            "INSERT INTO ledger_tasks (cwd, queue, spec_json, status, attempt, created_ms, \
             updated_ms) VALUES ('/w','q','{}','queued',0,1,1)",
            [],
        )
        .unwrap();
        db.execute_batch("DROP TABLE ledger_events; CREATE VIEW ledger_events AS SELECT 1 AS x;")
            .unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let e = install_ledger_locked(&db, &LEDGER_TRIGGERS)
            .unwrap_err()
            .to_string();
        db.execute_batch("ROLLBACK").unwrap();
        assert!(e.contains("ledger_events") && e.contains("view"), "{e}");
        assert!(!e.contains("recreated") && !e.contains("unguarded"), "{e}");
        drop(db);
        let db = Connection::open(&path).unwrap();
        let e = ensure_schema(&db).unwrap_err().to_string();
        assert!(
            e.contains("ledger table ledger_events is blocked by a view"),
            "{e}"
        );
        assert!(db.is_autocommit());
        let kind: String = db
            .query_row(
                "SELECT type FROM sqlite_master WHERE name='ledger_events'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(kind, "view");
        let tasks: i64 = db
            .query_row("SELECT COUNT(*) FROM ledger_tasks", [], |r| r.get(0))
            .unwrap();
        assert_eq!(tasks, 1);
    }

    /// #64: every ledger table and index name held by an object of another type is a named
    /// conflict (object, expected kind, found type), raised before the DDL; the install rolls
    /// back and the blocking object is kept.
    #[test]
    fn ledger_wrong_type_objects_are_named_conflicts() {
        let cases = [
            (
                "DROP TABLE ledger_tasks",
                "CREATE VIEW ledger_tasks AS SELECT 1",
                "table",
                "ledger_tasks",
                "view",
            ),
            (
                "DROP TABLE ledger_events",
                "CREATE VIEW ledger_events AS SELECT 1",
                "table",
                "ledger_events",
                "view",
            ),
            (
                "DROP INDEX ledger_tasks_sched",
                "CREATE VIEW ledger_tasks_sched AS SELECT 1",
                "index",
                "ledger_tasks_sched",
                "view",
            ),
            (
                "DROP INDEX ledger_tasks_batch",
                "CREATE VIEW ledger_tasks_batch AS SELECT 1",
                "index",
                "ledger_tasks_batch",
                "view",
            ),
            (
                "DROP INDEX ledger_tasks_batch",
                "CREATE TABLE ledger_tasks_batch (x)",
                "index",
                "ledger_tasks_batch",
                "table",
            ),
        ];
        for (drop, block, kind, name, found) in cases {
            let db = Connection::open_in_memory().unwrap();
            ledger_repair_notes(&db);
            db.execute_batch(&format!("{drop}; {block};")).unwrap();
            let e = install_ledger(&db, &LEDGER_TRIGGERS)
                .unwrap_err()
                .to_string();
            let want = format!("ledger {kind} {name} is blocked by a {found} of that name");
            assert!(e.contains(&want), "{name}: {e}");
            assert!(
                !e.contains("unguarded") && !e.contains("recreated"),
                "{name}: {e}"
            );
            assert!(db.is_autocommit(), "{name}: transaction left open");
            let kept: String = db
                .query_row(
                    "SELECT type FROM sqlite_master WHERE name=?1 AND type<>'trigger'",
                    [name],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(kept, found, "{name}: blocking object not preserved");
        }
    }

    /// #64 post-condition: after the DDL every ledger table and index must exist; a missing one
    /// is a named error rather than a silent commit.
    #[test]
    fn ledger_post_condition_requires_every_object() {
        let db = Connection::open_in_memory().unwrap();
        ledger_repair_notes(&db);
        check_ledger_objects(&db, true).unwrap();
        db.execute_batch("DROP INDEX ledger_tasks_batch").unwrap();
        check_ledger_objects(&db, false).unwrap();
        let e = check_ledger_objects(&db, true).unwrap_err().to_string();
        assert!(
            e.contains("ledger index ledger_tasks_batch is missing"),
            "{e}"
        );
    }

    /// chela#1416: the existing trigger repair notes keep firing.
    #[test]
    fn missing_and_stale_ledger_triggers_emit_their_notes() {
        let db = Connection::open_in_memory().unwrap();
        ledger_repair_notes(&db);
        let (missing, _) = LEDGER_TRIGGERS[0];
        let (stale, stale_sql) = LEDGER_TRIGGERS[1];
        let near = stale_sql.replacen("ledger:", "ledgr:", 1);
        db.execute_batch(&format!(
            "DROP TRIGGER {missing}; DROP TRIGGER {stale}; {near}"
        ))
        .unwrap();
        let notes = ledger_repair_notes(&db);
        assert!(
            notes.contains(&format!("ledger trigger {missing} was missing, recreated")),
            "{notes:?}"
        );
        assert!(
            notes.contains(&format!(
                "ledger trigger {stale} had a stale body, replaced"
            )),
            "{notes:?}"
        );
    }

    /// R11: the first save on a connection, while another connection holds the write lock
    /// (as the heartbeat does each second), waits for it under the busy timeout. In a
    /// deferred transaction the `DELETE` that reaches `messages_fts` opens a read transaction
    /// at prepare (FTS5 loads its config), and the upgrade to write failed at once.
    #[test]
    fn first_save_waits_for_another_connections_write_lock() {
        let path = temp_db("first-save-lock");
        let mut store = SessionStore::open_or_create(&path, "m", "/tmp/chela-first-save").unwrap();
        let other = Connection::open(&path).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        other
            .execute("UPDATE sessions SET heartbeat_at=heartbeat_at", [])
            .unwrap();
        let holder = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            other.execute_batch("COMMIT").unwrap();
        });
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("saved"));
        let saved = store.save_turn(&session, 1, &Spend::default());
        holder.join().unwrap();
        saved.expect("the save waits for the other connection's write lock");
    }

    /// R12: so does `save_task_result`, its first write on the connection. No FTS trigger
    /// reaches `tasks`, so a deferred transaction passes too: this guards a later edit.
    #[test]
    fn first_task_result_save_waits_for_another_connections_write_lock() {
        let path = temp_db("first-result-lock");
        let store = SessionStore::open_or_create(&path, "m", "/tmp/chela-first-result");
        let mut store = store.unwrap();
        store
            .db
            .execute(
                "INSERT INTO tasks (session_id, task_number, started_at, ended_at, outcome) VALUES (?1, 1, '2026-09-04T00:00:00Z', '2026-09-04T00:01:00Z', 'done')",
                params![store.session_id()],
            )
            .unwrap();
        let other = Connection::open(&path).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        other
            .execute("UPDATE sessions SET heartbeat_at=heartbeat_at", [])
            .unwrap();
        let holder = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            other.execute_batch("COMMIT").unwrap();
        });
        let saved = store.save_task_result(1, r#"{"status":"completed"}"#);
        holder.join().unwrap();
        assert!(saved.expect("the save waits for the other connection's write lock"));
    }

    #[test]
    fn save_load_and_fts_update_delete() {
        let path = temp_db("fts");
        let cwd = "/tmp/chela-store-test";
        let mut store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("alpha text"));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        assert_eq!(store.search_messages("alpha").unwrap().len(), 1);
        session.messages[0] = ConversationMessage {
            id: 1,
            ..ConversationMessage::user_text("beta text")
        };
        store.save_turn(&session, 2, &Spend::default()).unwrap();
        assert_eq!(store.search_messages("beta").unwrap().len(), 1);
        assert_eq!(store.search_messages("alpha").unwrap().len(), 0);
        session.messages.clear();
        store.save_turn(&session, 3, &Spend::default()).unwrap();
        assert_eq!(store.search_messages("beta").unwrap().len(), 0);
    }

    #[test]
    fn resume_latest_after_drop_loads_session() {
        let path = temp_db("resume");
        let cwd = "/tmp/chela-store-resume";
        {
            let mut store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
            let mut s = Session::new();
            s.push(ConversationMessage::user_text("persist me"));
            store.save_turn(&s, 7, &Spend::default()).unwrap();
        }
        let store = SessionStore::resume_latest(&path, cwd).unwrap().unwrap();
        let state = store.load_runtime_state().unwrap();
        assert_eq!(state.turn_number, 7);
        assert_eq!(state.session.messages[0].plain_text(), "persist me");
    }

    /// chela#1288 F2: an injected message keeps its origin through a real SQLite save and a
    /// reopen; the prompt stays a prompt.
    #[test]
    fn injected_origin_survives_store_save_and_load() {
        use crate::session::MessageOrigin;
        let path = temp_db("origin");
        let cwd = "/tmp/chela-store-origin";
        {
            let mut store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
            let mut s = Session::new();
            s.push(ConversationMessage::user_text("go"));
            s.push(ConversationMessage::injected_text("note"));
            store.save_turn(&s, 1, &Spend::default()).unwrap();
        }
        let store = SessionStore::resume_latest(&path, cwd).unwrap().unwrap();
        let loaded = store.load_runtime_state().unwrap().session;
        let got: Vec<(String, MessageOrigin)> = loaded
            .messages
            .iter()
            .map(|m| (m.plain_text(), m.origin))
            .collect();
        assert_eq!(
            got,
            vec![
                ("go".to_string(), MessageOrigin::Prompt),
                ("note".to_string(), MessageOrigin::Injected),
            ]
        );
    }

    #[test]
    fn resume_latest_returns_none_when_owner_is_fresh() {
        let path = temp_db("resume-fresh-owner");
        let cwd = "/tmp/chela-store-resume-fresh-owner";
        let store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        assert!(SessionStore::resume_latest(&path, cwd).unwrap().is_none());
        assert_eq!(
            count_sessions(&path),
            1,
            "resume_latest never inserts a row"
        );
        drop(store);
    }

    /// chela#46: a named id claims exactly that session (not the latest); anything else is
    /// refused with a reason and never inserts a row.
    #[test]
    fn select_named_claims_only_the_named_free_session_of_this_cwd() {
        let path = temp_db("select-named");
        let cwd = "/tmp/chela-store-select-named";
        let older = SessionStore::open_or_create(&path, "m", cwd)
            .unwrap()
            .session_id()
            .to_string();
        let db = Connection::open(&path).unwrap();
        db.execute(
            "UPDATE sessions SET updated_at='2000-01-01T00:00:00Z' WHERE id=?1",
            [&older],
        )
        .unwrap();
        let newer = SessionStore::open_or_create(&path, "m", cwd)
            .unwrap()
            .session_id()
            .to_string();
        let other = SessionStore::open_or_create(&path, "m", "/tmp/elsewhere")
            .unwrap()
            .session_id()
            .to_string();
        let refused = |id: &str| match SessionStore::select_named(&path, cwd, id).unwrap() {
            Selected::Refused(why) => why,
            _ => panic!("{id} must be refused"),
        };
        assert!(refused("nope").contains("does not exist"));
        assert!(
            refused(&other).contains("does not exist"),
            "another cwd's session"
        );
        let Selected::Resumed(store) = SessionStore::select_named(&path, cwd, &older).unwrap()
        else {
            panic!("the named free session resumes");
        };
        assert_eq!(store.session_id(), older);
        assert_ne!(older, newer);
        assert!(refused(&older).contains("in use by another live chela process"));
        assert_eq!(count_sessions(&path), 3, "no fresh row was inserted");
        drop(store);
    }

    #[test]
    fn validate_session_id_refuses_paths_and_oddities() {
        for ok in ["abc", "1234-5678-9", "a_b.c-d", &"x".repeat(128)] {
            assert_eq!(validate_session_id(ok), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "..",
            "a..b",
            "../x",
            "a/b",
            "a\\b",
            "a b",
            "a\0b",
            "é",
            &"x".repeat(129),
        ] {
            assert!(validate_session_id(bad).is_err(), "{bad:?}");
        }
        let path = temp_db("select-named-bad");
        assert!(SessionStore::select_named(&path, "/tmp/x", "../x").is_err());
    }

    #[test]
    fn archive_and_save_persists_task_and_cleared_session_atomically() {
        let path = temp_db("archive-save");
        let cwd = "/tmp/chela-store-archive-save";
        let mut store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("context survives task done"));
        session.task_state = None;
        let task = ArchivedTaskRecord {
            task_number: 1,
            started_at_unix_secs: 1_700_000_000,
            ended_at_unix_secs: 1_700_000_060,
            start_turn: 0,
            end_turn: 2,
            start_cost_usd: Some(0.0),
            end_cost_usd: Some(0.25),
            turns: 2,
            cost_usd: Some(0.25),
            calls: 2,
            unpriced_calls: 0,
            usage_missing_calls: 0,
            pricing_source: "registry".to_string(),
            outcome: "done".to_string(),
            task_state_json: Some(r#"{"goal":"g"}"#.to_string()),
            delegation_json: Some(r#"{"caller":"psak"}"#.to_string()),
        };

        store
            .archive_and_save(&task, &session, 2, &Spend::default())
            .unwrap();

        let state = store.load_runtime_state().unwrap();
        assert_eq!(state.completed_tasks, vec!["task 1: done"]);
        assert_eq!(state.next_task_number, 2);
        assert_eq!(state.turn_number, 2);
        assert_eq!(
            state.session.messages[0].plain_text(),
            "context survives task done"
        );
        assert!(state.session.task_state.is_none());
        let (turns, cost, task_state_json, delegation_json): (u32, f64, String, String) = store
            .db
            .query_row(
                "SELECT turns, cost_usd, task_state_json, delegation_json FROM tasks WHERE session_id=?1 AND task_number=1",
                params![store.session_id()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(turns, 2);
        assert_eq!(cost, 0.25);
        assert!(task_state_json.contains("goal"));
        assert!(delegation_json.contains("psak"));
    }

    /// chela#884: an all-unpriced task's cost is stored NULL — not 0.0 — with its counters.
    #[test]
    fn unknown_task_cost_is_stored_as_null_with_counters() {
        let path = temp_db("unknown-cost");
        let mut store =
            SessionStore::open_or_create(&path, "m", "/tmp/chela-store-unknown").unwrap();
        let task = ArchivedTaskRecord {
            task_number: 1,
            started_at_unix_secs: 1_700_000_000,
            ended_at_unix_secs: 1_700_000_060,
            start_turn: 0,
            end_turn: 1,
            start_cost_usd: Some(0.0),
            end_cost_usd: None,
            turns: 1,
            cost_usd: None,
            calls: 3,
            unpriced_calls: 2,
            usage_missing_calls: 1,
            pricing_source: "unpriced".to_string(),
            outcome: "done".to_string(),
            task_state_json: None,
            delegation_json: None,
        };
        store
            .archive_and_save(&task, &Session::new(), 1, &Spend::unknown(2))
            .unwrap();
        type Row = (Option<f64>, Option<f64>, u32, u32, u32);
        let row: Row = store
            .db
            .query_row(
                "SELECT cost_usd, end_cost_usd, calls, unpriced_calls, usage_missing_calls FROM tasks WHERE session_id=?1",
                params![store.session_id()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!(row, (None, None, 3, 2, 1));
    }

    /// chela#870: the session row carries the last saved spend into a resume; a row written
    /// before that column existed reads `None` (unknown), not a zero spend.
    #[test]
    fn session_spend_round_trips_through_resume() {
        let path = temp_db("spend-resume");
        let cwd = "/tmp/chela-store-spend-resume";
        let spend = Spend {
            usd: 1.5,
            calls: 4,
            usage_missing_calls: 1,
            unpriced_calls: 2,
        };
        {
            let store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
            assert_eq!(
                store.load_runtime_state().unwrap().spend,
                None,
                "never saved"
            );
            let mut store = store;
            store.save_turn(&Session::new(), 1, &spend).unwrap();
        }
        let store = SessionStore::resume_latest(&path, cwd).unwrap().unwrap();
        assert_eq!(store.load_runtime_state().unwrap().spend, Some(spend));
        // chela#870 R1: a row with counters but no spend_usd is no record — unknown, not $0.
        store
            .db
            .execute("UPDATE sessions SET spend_usd=NULL", [])
            .unwrap();
        assert_eq!(store.load_runtime_state().unwrap().spend, None);
    }

    /// chela#884/#870 R1: a database written before B1 (no task counters, no session spend)
    /// opens, migrates, keeps its old task row with NULL counters, reads no session spend,
    /// and then saves and resumes the new columns.
    #[test]
    fn pre_b1_database_migrates_with_unknown_spend() {
        let path = temp_db("pre-b1");
        let cwd = "/tmp/chela-store-pre-b1";
        let store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        store.db.execute(
            "INSERT INTO tasks (session_id, task_number, started_at, ended_at, cost_usd, outcome) VALUES (?1, 1, '2026-09-04T00:00:00Z', '2026-09-04T00:01:00Z', 0.5, 'done')",
            params![store.session_id()],
        ).unwrap();
        for (table, column) in [
            ("tasks", "calls"),
            ("tasks", "unpriced_calls"),
            ("tasks", "usage_missing_calls"),
            ("sessions", "spend_usd"),
            ("sessions", "spend_calls"),
            ("sessions", "spend_usage_missing_calls"),
            ("sessions", "spend_unpriced_calls"),
        ] {
            store
                .db
                .execute_batch(&format!("ALTER TABLE {table} DROP COLUMN {column}"))
                .unwrap();
        }
        drop(store);
        let mut store = SessionStore::resume_latest(&path, cwd).unwrap().unwrap();
        type Row = (Option<f64>, Option<u32>, Option<u32>, Option<u32>);
        let row: Row = store
            .db
            .query_row(
                "SELECT cost_usd, calls, unpriced_calls, usage_missing_calls FROM tasks",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            row,
            (Some(0.5), None, None, None),
            "old row kept as written"
        );
        let state = store.load_runtime_state().unwrap();
        assert_eq!(state.spend, None, "no recorded spend: unknown");
        assert_eq!(state.next_task_number, 2);
        store
            .save_turn(&Session::new(), 1, &Spend::unknown(1))
            .unwrap();
        assert_eq!(
            store.load_runtime_state().unwrap().spend,
            Some(Spend::unknown(1))
        );
    }

    #[test]
    fn runtime_state_uses_persisted_task_rows() {
        let path = temp_db("runtime-tasks");
        let cwd = "/tmp/chela-store-runtime-tasks";
        let store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        store.db.execute(
            "INSERT INTO tasks (session_id, task_number, started_at, ended_at, outcome) VALUES (?1, 3, '2026-08-26T00:00:00Z', '2026-08-26T00:00:00Z', 'ok')",
            params![store.session_id()],
        ).unwrap();
        let state = store.load_runtime_state().unwrap();
        assert_eq!(state.completed_tasks, vec!["task 3: ok"]);
        assert_eq!(state.next_task_number, 4);
    }

    #[test]
    fn ensure_column_idempotent_on_second_open() {
        let path = temp_db("ensure-col");
        let cwd = "/tmp/chela-store-ensure-col";
        {
            let _store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        }
        let store2 = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        let has_col: bool = store2
            .db
            .prepare("PRAGMA table_info(tasks)")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .any(|name| name.as_deref() == Ok("result_json"));
        assert!(has_col, "result_json column should exist");
    }

    #[test]
    fn task_rows_written_before_pricing_source_read_as_builtin() {
        let path = temp_db("pricing-source");
        let cwd = "/tmp/chela-store-pricing-source";
        let store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        store
            .db
            .execute(
                "INSERT INTO tasks (session_id, task_number, started_at) VALUES (?1, 1, '2026-09-04T00:00:00Z')",
                params![store.session_id()],
            )
            .unwrap();
        store
            .db
            .execute_batch("ALTER TABLE tasks DROP COLUMN pricing_source")
            .unwrap();
        drop(store);
        let store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        let source: String = store
            .db
            .query_row("SELECT pricing_source FROM tasks", [], |r| r.get(0))
            .unwrap();
        assert_eq!(source, "builtin");
    }

    #[test]
    fn ensure_column_tolerates_duplicate_alter() {
        let path = temp_db("ensure-dup");
        let cwd = "/tmp/chela-store-ensure-dup";
        let store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        store
            .db
            .execute_batch("ALTER TABLE tasks ADD COLUMN result_json TEXT")
            .unwrap_or(());
        drop(store);
        let _store2 = SessionStore::open_or_create(&path, "m", cwd).unwrap();
    }

    #[test]
    fn save_task_result_round_trips() {
        let path = temp_db("save-result");
        let cwd = "/tmp/chela-store-save-result";
        let mut store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        store
            .db
            .execute(
                "INSERT INTO tasks (session_id, task_number, started_at, ended_at, outcome) VALUES (?1, 1, '2026-09-04T00:00:00Z', '2026-09-04T00:01:00Z', 'done')",
                params![store.session_id()],
            )
            .unwrap();
        let result = store
            .save_task_result(1, r#"{"status":"completed"}"#)
            .unwrap();
        assert!(result, "should update exactly one row");
        let json: String = store
            .db
            .query_row(
                "SELECT result_json FROM tasks WHERE session_id=?1 AND task_number=?2",
                params![store.session_id(), 1],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(json, r#"{"status":"completed"}"#);
    }

    #[test]
    fn save_task_result_unknown_task_returns_false() {
        let path = temp_db("save-result-miss");
        let cwd = "/tmp/chela-store-save-result-miss";
        let mut store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        let result = store.save_task_result(999, r#"{}"#).unwrap();
        assert!(!result, "no row should be updated");
    }

    #[test]
    fn save_task_result_ownership_lost() {
        let path = temp_db("save-result-owner");
        let cwd = "/tmp/chela-store-save-result-owner";
        let mut store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        store
            .db
            .execute(
                "INSERT INTO tasks (session_id, task_number, started_at, ended_at, outcome) VALUES (?1, 1, '2026-09-04T00:00:00Z', '2026-09-04T00:01:00Z', 'done')",
                params![store.session_id()],
            )
            .unwrap();
        store
            .db
            .execute(
                "UPDATE sessions SET owner_token='stolen' WHERE id=?1",
                params![store.session_id()],
            )
            .unwrap();
        let err = store.save_task_result(1, r#"{}"#);
        assert!(matches!(err, Err(StoreError::OwnershipLost)));
    }

    // ---- chela#888 P3a: durable goal ----

    #[test]
    fn goal_roundtrip_upsert_and_clear() {
        let path = temp_db("goal-rt");
        let mut store = SessionStore::open_or_create(&path, "m", "/tmp/chela-goal-rt").unwrap();
        assert_eq!(store.load_goal().unwrap(), None);
        store.set_goal("ship it", "operator").unwrap();
        let row = store.load_goal().unwrap().unwrap();
        assert_eq!(row.goal, "ship it");
        assert_eq!(row.status, "active");
        assert_eq!(row.base_commit, None);
        assert_eq!(row.set_by, "operator");
        // upsert: second set replaces, still one row
        store.set_goal("ship it better", "operator").unwrap();
        let row = store.load_goal().unwrap().unwrap();
        assert_eq!(
            (row.goal.as_str(), row.set_by.as_str()),
            ("ship it better", "operator")
        );
        let n: i64 = store
            .db
            .query_row("SELECT COUNT(*) FROM goals", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
        // clear
        assert!(store.clear_goal().unwrap());
        assert!(!store.clear_goal().unwrap());
        assert_eq!(store.load_goal().unwrap(), None);
    }

    #[test]
    fn goal_write_with_foreign_owner_is_refused_and_row_unchanged() {
        let path = temp_db("goal-owner");
        let mut store = SessionStore::open_or_create(&path, "m", "/tmp/chela-goal-owner").unwrap();
        store.set_goal("mine", "model").unwrap();
        let other = Connection::open(&path).unwrap();
        other
            .execute(
                "UPDATE sessions SET owner_token='stolen' WHERE id=?1",
                params![store.session_id()],
            )
            .unwrap();
        assert!(matches!(
            store.set_goal("theirs", "model"),
            Err(StoreError::OwnershipLost)
        ));
        assert!(matches!(store.clear_goal(), Err(StoreError::OwnershipLost)));
        assert_eq!(store.load_goal().unwrap().unwrap().goal, "mine");
    }

    #[test]
    fn goals_table_is_created_on_an_older_db_and_reopen_is_a_noop() {
        let path = temp_db("goal-migrate");
        let cwd = "/tmp/chela-goal-migrate";
        let store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        store.db.execute_batch("DROP TABLE goals").unwrap();
        drop(store);
        let mut second = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        second.set_goal("g", "operator").unwrap();
        let cols: Vec<String> = second
            .db
            .prepare("SELECT name FROM pragma_table_info('goals') ORDER BY cid")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(
            cols,
            [
                "session_id",
                "goal",
                "status",
                "base_commit",
                "set_by",
                "created_at",
                "updated_at"
            ]
        );
        drop(second);
        let third = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        assert_eq!(
            third.load_goal().unwrap(),
            None,
            "a new session has its own (empty) goal"
        );
    }

    #[test]
    fn goals_are_isolated_between_sessions() {
        let path = temp_db("goal-iso");
        let mut a = SessionStore::open_or_create(&path, "m", "/tmp/chela-goal-iso-a").unwrap();
        let mut b = SessionStore::open_or_create(&path, "m", "/tmp/chela-goal-iso-b").unwrap();
        a.set_goal("goal a", "operator").unwrap();
        assert_eq!(b.load_goal().unwrap(), None);
        b.set_goal("goal b", "operator").unwrap();
        assert_eq!(a.load_goal().unwrap().unwrap().goal, "goal a");
        assert!(b.clear_goal().unwrap());
        assert_eq!(a.load_goal().unwrap().unwrap().goal, "goal a");
    }

    #[test]
    fn load_for_continue_carries_the_goal() {
        let path = temp_db("goal-continue");
        let cwd = "/tmp/chela-goal-continue";
        let mut parent = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        let bare =
            SessionStore::open_or_create(&path, "m", "/tmp/chela-goal-continue-bare").unwrap();
        assert_eq!(
            parent.load_for_continue(parent.session_id()).unwrap().goal,
            None
        );
        parent.set_goal("carry me", "operator").unwrap();
        let ctx = parent.load_for_continue(parent.session_id()).unwrap();
        assert_eq!(ctx.goal.as_deref(), Some("carry me"));
        assert_eq!(
            bare.load_for_continue(bare.session_id()).unwrap().goal,
            None
        );
    }

    /// chela#1074 G2: the parent goal's provenance is read with its text, in one row read.
    #[test]
    fn load_for_continue_carries_the_goal_provenance() {
        let path = temp_db("goal-continue-by");
        let mut parent =
            SessionStore::open_or_create(&path, "m", "/tmp/chela-goal-continue-by").unwrap();
        let ctx = parent.load_for_continue(parent.session_id()).unwrap();
        assert_eq!((ctx.goal, ctx.goal_set_by), (None, None));
        for by in ["model", "operator", "continued"] {
            parent.set_goal("g", by).unwrap();
            let ctx = parent.load_for_continue(parent.session_id()).unwrap();
            assert_eq!(
                (ctx.goal.as_deref(), ctx.goal_set_by.as_deref()),
                (Some("g"), Some(by))
            );
        }
    }

    // ---- chela#999 PR-4a: SESSION-SELECT-PROOF ----

    /// Two live-owned-by-this-process rows for `cwd` with identical `updated_at`.
    fn tied_pair(name: &str, cwd: &str) -> (PathBuf, SessionStore, SessionStore) {
        let path = temp_db(name);
        let a = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        let b = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        assert!(b.session_id() > a.session_id(), "tiebreak needs b > a");
        let db = Connection::open(&path).unwrap();
        db.execute("UPDATE sessions SET updated_at='2030-01-01T00:00:00Z'", [])
            .unwrap();
        (path, a, b)
    }

    fn free_owner(path: &Path, id: &str) {
        Connection::open(path)
            .unwrap()
            .execute("UPDATE sessions SET owner_token=NULL WHERE id=?1", [id])
            .unwrap();
    }

    fn add_proactive_row(path: &Path, id: &str, closed: Option<&str>) {
        Connection::open(path)
            .unwrap()
            .execute(
                "INSERT INTO proactive_state (session_id, wakes, spawns, forks, usd, tokens, cost_unknown, usd_unknown, tokens_unknown, closed, max_wakes, max_spawns, max_forks, updated_at) VALUES (?1,0,0,0,0,0,0,0,0,?2,1,1,1,'2030-01-01T00:00:00Z')",
                params![id, closed],
            )
            .unwrap();
    }

    fn count_sessions(path: &Path) -> i64 {
        Connection::open(path)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
            .unwrap()
    }

    /// chela#999 PR-5 T-resume: a resumed session lists its open proposals with the same
    /// ids; another session sees none of them and cannot decide them.
    #[test]
    fn proposals_survive_resume_and_stay_in_their_session() {
        let (path, cwd) = (temp_db("prop-resume"), "/tmp/prop-resume");
        let (id, pid) = {
            let s = SessionStore::open_or_create(&path, "m", cwd).unwrap();
            let book = s.proposal_book().unwrap();
            let pid = book
                .insert("bash", r#"{"command":"ls"}"#, "asks", "tier.bash")
                .unwrap();
            (s.session_id().to_string(), pid)
        };
        let Selected::Resumed(s) = SessionStore::select_for_resume(&path, cwd, "m", false).unwrap()
        else {
            panic!("expected Resumed");
        };
        assert_eq!(s.session_id(), id);
        let rows = s.proposal_book().unwrap().list().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].id, rows[0].status.as_str()), (pid, "open"));
        assert_eq!(rows[0].input, r#"{"command":"ls"}"#);
        let other = SessionStore::open_or_create(&path, "m", "/tmp/prop-other").unwrap();
        let other = other.proposal_book().unwrap();
        assert!(other.list().unwrap().is_empty());
        assert_eq!(other.get(pid).unwrap(), None);
        assert!(!other.transition(pid, "open", "rejected", None).unwrap());
        assert_eq!(
            s.proposal_book().unwrap().get(pid).unwrap().unwrap().status,
            "open"
        );
    }

    /// chela#999 PR-5: a status moves once (CAS); a second approve changes nothing, and a
    /// book whose session was taken over cannot write.
    #[test]
    fn proposal_transition_is_compare_and_set() {
        let path = temp_db("prop-cas");
        let s = SessionStore::open_or_create(&path, "m", "/tmp/prop-cas").unwrap();
        let book = s.proposal_book().unwrap();
        let pid = book.insert("bash", "{}", "asks", "tier.bash").unwrap();
        assert!(book.transition(pid, "open", "approved", None).unwrap());
        assert!(!book.transition(pid, "open", "approved", None).unwrap());
        assert!(book
            .transition(pid, "approved", "executed", Some("ok"))
            .unwrap());
        let row = book.get(pid).unwrap().unwrap();
        assert_eq!(
            (row.status.as_str(), row.outcome.as_deref()),
            ("executed", Some("ok"))
        );
        assert!(book.get(pid + 1).unwrap().is_none());
        Connection::open(&path)
            .unwrap()
            .execute("UPDATE sessions SET owner_token='thief'", [])
            .unwrap();
        assert!(matches!(
            book.insert("bash", "{}", "asks", "tier.bash"),
            Err(StoreError::OwnershipLost)
        ));
        assert!(matches!(
            book.transition(pid, "executed", "failed", None),
            Err(StoreError::OwnershipLost)
        ));
    }

    #[test]
    fn recorded_model_is_the_one_a_resume_would_claim() {
        let dir = std::env::temp_dir().join(format!("chela-815-rec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sessions.db");
        let read = |cwd: &str, id| SessionStore::recorded_model(&path, cwd, id);
        assert_eq!(read("/w", None), None);
        assert!(!path.exists(), "a look creates no store");
        let first = SessionStore::open_or_create(&path, "model-a", "/w").unwrap();
        let first_id = first.session_id().to_string();
        assert_eq!(read("/w", None), None, "held by a live process");
        drop(first);
        assert_eq!(read("/w", None).as_deref(), Some("model-a"));
        assert_eq!(read("/w", Some(&first_id)).as_deref(), Some("model-a"));
        assert_eq!(read("/other", Some(&first_id)), None);
        assert_eq!(read("/w", Some("no-such")), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn select_b1_no_row_is_fresh() {
        let path = temp_db("sel-b1");
        match SessionStore::select_for_resume(&path, "/tmp/sel-b1", "m", false).unwrap() {
            Selected::Fresh(s) => assert_eq!(count_sessions(&path), 1, "{}", s.session_id()),
            _ => panic!("expected Fresh"),
        }
    }

    #[test]
    fn select_b2_free_row_is_claimed() {
        let (path, cwd) = (temp_db("sel-b2"), "/tmp/sel-b2");
        let id = {
            let s = SessionStore::open_or_create(&path, "m", cwd).unwrap();
            s.session_id().to_string()
        };
        match SessionStore::select_for_resume(&path, cwd, "m", true).unwrap() {
            Selected::Resumed(s) => assert_eq!(s.session_id(), id),
            _ => panic!("expected Resumed"),
        }
        assert_eq!(count_sessions(&path), 1);
    }

    #[test]
    fn select_b3_busy_clean_row_is_fresh_in_the_same_tx_and_old_row_untouched() {
        let (path, cwd) = (temp_db("sel-b3"), "/tmp/sel-b3");
        let busy = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        match SessionStore::select_for_resume(&path, cwd, "m", true).unwrap() {
            Selected::Fresh(s) => {
                assert_ne!(s.session_id(), busy.session_id());
                assert_eq!(count_sessions(&path), 2);
            }
            _ => panic!("expected Fresh"),
        }
        let owner: Option<String> = Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT owner_token FROM sessions WHERE id=?1",
                [busy.session_id()],
                |r| r.get(0),
            )
            .unwrap();
        assert!(owner.is_some(), "the busy row keeps its owner");
    }

    #[test]
    fn select_b4_busy_row_with_goal_is_refused() {
        let (path, cwd) = (temp_db("sel-b4"), "/tmp/sel-b4");
        let mut busy = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        busy.set_goal("g", "operator").unwrap();
        match SessionStore::select_for_resume(&path, cwd, "m", false).unwrap() {
            Selected::Refused(m) => assert!(m.contains(busy.session_id()), "{m}"),
            _ => panic!("expected Refused"),
        }
        assert_eq!(count_sessions(&path), 1, "a refusal inserts nothing");
    }

    #[test]
    fn select_b5_tied_updated_at_proof_is_about_the_higher_id() {
        // `_a` stays alive: it owns the lower-id row for the whole test
        let (path, _a, mut b) = tied_pair("sel-b5", "/tmp/sel-b5");
        b.set_goal("g", "operator").unwrap();
        // set_goal bumps b's updated_at; re-tie both rows
        Connection::open(&path)
            .unwrap()
            .execute("UPDATE sessions SET updated_at='2030-01-01T00:00:00Z'", [])
            .unwrap();
        match SessionStore::select_for_resume(&path, "/tmp/sel-b5", "m", false).unwrap() {
            Selected::Refused(m) => assert!(m.contains(b.session_id()), "{m}"),
            _ => panic!("expected Refused for the higher id"),
        }
    }

    #[test]
    fn select_b6_tied_updated_at_claims_the_higher_id() {
        let (path, a, b) = tied_pair("sel-b6", "/tmp/sel-b6");
        let (a_id, b_id) = (a.session_id().to_string(), b.session_id().to_string());
        drop(b);
        free_owner(&path, &b_id);
        drop(a);
        // a is now free too; make only b free by re-owning a
        Connection::open(&path)
            .unwrap()
            .execute(
                "UPDATE sessions SET owner_token='x', heartbeat_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id=?1",
                [&a_id],
            )
            .unwrap();
        match SessionStore::select_for_resume(&path, "/tmp/sel-b6", "m", false).unwrap() {
            Selected::Resumed(s) => assert_eq!(s.session_id(), b_id),
            _ => panic!("expected Resumed"),
        }
    }

    #[test]
    fn select_b7_b8_proactive_row_blocks_fresh_only_under_proactive() {
        for closed in [None, Some("done")] {
            let (path, cwd) = (temp_db("sel-b7"), "/tmp/sel-b7");
            let busy = SessionStore::open_or_create(&path, "m", cwd).unwrap();
            add_proactive_row(&path, busy.session_id(), closed);
            match SessionStore::select_for_resume(&path, cwd, "m", true).unwrap() {
                Selected::Refused(m) => assert!(m.contains(busy.session_id()), "{m}"),
                _ => panic!("B7: expected Refused (closed={closed:?})"),
            }
            assert_eq!(count_sessions(&path), 1);
            // B8: a non-proactive run spends no budget
            assert!(matches!(
                SessionStore::select_for_resume(&path, cwd, "m", false).unwrap(),
                Selected::Fresh(_)
            ));
        }
    }

    #[test]
    fn select_b9_fresh_guard_checks_the_claimed_row() {
        let (path, cwd) = (temp_db("sel-b9"), "/tmp/sel-b9");
        let mut s = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        assert_eq!(s.fresh_guard(true).unwrap(), None);
        add_proactive_row(&path, s.session_id(), None);
        assert!(s.fresh_guard(true).unwrap().is_some());
        assert_eq!(s.fresh_guard(false).unwrap(), None);
        s.set_goal("g", "operator").unwrap();
        assert!(s.fresh_guard(false).unwrap().is_some());
    }

    #[test]
    fn select_b10_store_error_is_an_error() {
        let path = temp_db("sel-b10");
        std::fs::write(path.with_file_name("f"), b"x").unwrap();
        assert!(
            SessionStore::select_for_resume(&path.with_file_name("f/s.db"), "/c", "m", false)
                .is_err()
        );
    }

    // ---- chela#999 PR-4a: GOAL-OPERATOR-AUTHORITY ----

    #[test]
    fn goal_b11_b12_model_sets_and_replaces_its_own_goal() {
        let path = temp_db("goal-b11");
        let mut s = SessionStore::open_or_create(&path, "m", "/tmp/goal-b11").unwrap();
        s.set_goal("first", "model").unwrap();
        assert_eq!(s.load_goal().unwrap().unwrap().set_by, "model");
        s.set_goal("second", "model").unwrap();
        assert_eq!(s.load_goal().unwrap().unwrap().goal, "second");
    }

    #[test]
    fn goal_b13_model_cannot_replace_operator_or_continued_goal() {
        for by in ["operator", "continued"] {
            let path = temp_db("goal-b13");
            let mut s = SessionStore::open_or_create(&path, "m", "/tmp/goal-b13").unwrap();
            s.set_goal("mine", by).unwrap();
            assert!(matches!(
                s.set_goal("theirs", "model"),
                Err(StoreError::GoalProtected)
            ));
            let row = s.load_goal().unwrap().unwrap();
            assert_eq!((row.goal.as_str(), row.set_by.as_str()), ("mine", by));
        }
    }

    #[test]
    fn goal_b14_operator_replaces_model_goal_and_clear_works() {
        let path = temp_db("goal-b14");
        let mut s = SessionStore::open_or_create(&path, "m", "/tmp/goal-b14").unwrap();
        s.set_goal("m", "model").unwrap();
        s.set_goal("op", "operator").unwrap();
        assert_eq!(s.load_goal().unwrap().unwrap().set_by, "operator");
        assert!(s.clear_goal().unwrap());
    }

    #[test]
    fn require_no_goal_arms() {
        let c = |goal: Option<&str>, e: Option<&str>| ContinueContext {
            parent_id: "p".into(),
            handoff_summary: None,
            task_state: None,
            handoff_commit_sha: None,
            chain_depth: 0,
            goal: goal.map(Into::into),
            goal_set_by: goal.map(|_| "operator".into()),
            goal_error: e.map(Into::into),
        };
        assert!(c(None, None).require_no_goal().is_ok());
        assert!(c(Some("g"), None).require_no_goal().is_err());
        assert!(c(None, Some("x")).require_no_goal().is_err());
    }

    fn raw_status(path: &Path) -> (String, Option<String>) {
        rusqlite::Connection::open(path)
            .unwrap()
            .query_row("SELECT status, base_commit FROM goals", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap()
    }

    /// chela#999 PR-4 (G3, AC2): a status write commits at once and needs a goal row.
    #[test]
    fn goal_status_write_persists_and_needs_a_row() {
        let path = temp_db("goal-status");
        let mut store = SessionStore::open_or_create(&path, "m", "/tmp/chela-goal-status").unwrap();
        assert!(!store.set_goal_status("done").unwrap(), "no row");
        store.set_goal("g", "model").unwrap();
        assert!(store.set_goal_status("blocked: ci red").unwrap());
        assert_eq!(raw_status(&path).0, "blocked: ci red");
        assert_eq!(
            store.load_goal().unwrap().unwrap().status,
            "blocked: ci red"
        );
    }

    /// chela#999 PR-4 (G13, store layer): the model upsert never reopens a done or blocked
    /// goal; the operator's does (G12).
    #[test]
    fn store_model_set_goal_does_not_reopen_done() {
        let path = temp_db("goal-g13");
        let mut store = SessionStore::open_or_create(&path, "m", "/tmp/chela-goal-g13").unwrap();
        store.set_goal("mine", "model").unwrap();
        for status in ["done", "blocked: stuck"] {
            store.set_goal_status(status).unwrap();
            assert!(matches!(
                store.set_goal("reopen", "model"),
                Err(StoreError::GoalProtected)
            ));
            let row = store.load_goal().unwrap().unwrap();
            assert_eq!((row.goal.as_str(), row.status.as_str()), ("mine", status));
        }
        store.set_goal("operator reopens", "operator").unwrap();
        assert_eq!(store.load_goal().unwrap().unwrap().status, "active");
    }

    /// chela#999 PR-4 (Decision 6): the base is written once, only while active and unset.
    #[test]
    fn set_goal_base_only_when_null_and_active() {
        let path = temp_db("goal-base");
        let mut store = SessionStore::open_or_create(&path, "m", "/tmp/chela-goal-base").unwrap();
        let (a, b) = ("a".repeat(40), "b".repeat(40));
        assert!(!store.set_goal_base(&a).unwrap(), "no row");
        store.set_goal("g", "operator").unwrap();
        assert!(store.set_goal_base(&a).unwrap());
        assert!(!store.set_goal_base(&b).unwrap(), "already set");
        assert_eq!(raw_status(&path).1.as_deref(), Some(a.as_str()));
        store.set_goal("g2", "operator").unwrap();
        store.set_goal_status("done").unwrap();
        assert!(!store.set_goal_base(&b).unwrap(), "not active");
        assert_eq!(raw_status(&path).1, None);
    }

    // GOAL-LOAD-FAILCLOSED (B6/B7): a goal read error is reported distinctly, not as "no goal".
    #[test]
    fn load_for_continue_reports_a_goal_read_error() {
        let path = temp_db("goal-continue-err");
        let mut parent =
            SessionStore::open_or_create(&path, "m", "/tmp/chela-goal-continue-err").unwrap();
        parent.set_goal("carry me", "operator").unwrap();
        let ctx = parent.load_for_continue(parent.session_id()).unwrap();
        assert_eq!(ctx.goal.as_deref(), Some("carry me"));
        assert_eq!(ctx.goal_error, None);
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("DROP TABLE goals", [])
            .unwrap();
        let ctx = parent.load_for_continue(parent.session_id()).unwrap();
        assert_eq!(ctx.goal, None);
        assert!(ctx.goal_error.is_some());
    }

    #[test]
    fn claim_retry_atomic_increment() {
        let path = temp_db("claim-retry");
        let cwd = "/tmp/chela-store-claim-retry";
        let store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        mark_task_completed(&store.db, "abc123", "w1", "r1", 1, None).unwrap();
        // First claim succeeds (0 < 1).
        assert!(claim_retry(&store.db, "abc123", 1).unwrap());
        // Second claim fails (1 < 1 is false).
        assert!(!claim_retry(&store.db, "abc123", 1).unwrap());
    }

    #[test]
    fn mark_task_completed_preserves_retries() {
        let path = temp_db("upsert-retries");
        let cwd = "/tmp/chela-store-upsert-retries";
        let store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        mark_task_completed(&store.db, "xyz789", "w1", "r1", 1, None).unwrap();
        // Claim a retry slot.
        assert!(claim_retry(&store.db, "xyz789", 2).unwrap());
        // Re-completion via UPSERT must NOT reset retries.
        mark_task_completed(&store.db, "xyz789", "w2", "r2", 0, None).unwrap();
        let retries: i64 = store
            .db
            .query_row(
                "SELECT retries FROM orchestrate_tasks WHERE dedupe_id='xyz789'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(retries, 1, "UPSERT must preserve retries column");
    }

    #[test]
    fn ensure_retries_column_on_existing_db() {
        let path = temp_db("retries-col");
        let cwd = "/tmp/chela-store-retries-col";
        let store = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        let has_col: bool = store
            .db
            .prepare("PRAGMA table_info(orchestrate_tasks)")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .any(|name| name.as_deref() == Ok("retries"));
        assert!(has_col, "retries column must exist after schema init");
    }

    fn row(wakes: u32, closed: Option<&str>) -> StoredProactive {
        StoredProactive {
            wakes,
            spawns: 1,
            forks: 0,
            usd: 0.5,
            tokens: 10,
            cost_unknown: false,
            usd_unknown: false,
            tokens_unknown: false,
            closed: closed.map(str::to_string),
            max_wakes: 5,
            max_spawns: 5,
            max_forks: 5,
            max_usd: Some(2.0),
            max_tokens: None,
        }
    }

    fn proactive_store(name: &str) -> (PathBuf, SessionStore, ProactiveLedger) {
        let path = temp_db(name);
        let store = SessionStore::open_or_create(&path, "m", "/tmp/chela-proactive").unwrap();
        let ledger = store.proactive_ledger().unwrap();
        (path, store, ledger)
    }

    /// chela#43 P6-d: the ledger watch's own read-write connection has the short 250 ms
    /// busy timeout and can write the ledger tables (unlike the read-only digest probe).
    #[test]
    fn ledger_writer_opens_read_write_with_busy_timeout() {
        let path = temp_db("ledger-writer");
        let store = SessionStore::open_or_create(&path, "m", "/tmp/chela-ledger-writer").unwrap();
        let conn = store.ledger_writer().unwrap();
        let timeout: i64 = conn
            .pragma_query_value(None, "busy_timeout", |r| r.get(0))
            .unwrap();
        assert_eq!(timeout, 250);
        conn.execute("CREATE TABLE ledger_writer_probe (x INTEGER)", [])
            .expect("the watch connection is read-write");
        conn.execute("INSERT INTO ledger_writer_probe (x) VALUES (1)", [])
            .unwrap();
        let n: i64 = store
            .db
            .query_row("SELECT COUNT(*) FROM ledger_writer_probe", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1, "the write lands in the store's database");
    }

    /// T-MISSING (B9): a session that never had a budget loads `None`.
    #[test]
    fn proactive_missing_row_loads_none() {
        let (_p, _s, ledger) = proactive_store("pro-missing");
        assert_eq!(ledger.load().unwrap(), None);
    }

    /// T-MONO-SQL: a lower counter, a wider limit or a cleared `closed` never changes the row.
    #[test]
    fn proactive_save_is_monotone_in_sql() {
        let (_p, _s, ledger) = proactive_store("pro-mono");
        ledger.save(&row(3, Some("max_wakes 3 reached"))).unwrap();
        let mut lower = row(1, None);
        lower.max_wakes = 99;
        lower.max_usd = None;
        lower.usd = 0.0;
        ledger.save(&lower).unwrap();
        let held = ledger.load().unwrap().unwrap();
        assert_eq!(held.wakes, 3);
        assert_eq!(held.usd, 0.5);
        assert_eq!(held.closed.as_deref(), Some("max_wakes 3 reached"));
        assert_eq!((held.max_wakes, held.max_usd), (5, Some(2.0)));
        let mut narrower = row(3, None);
        narrower.max_wakes = 2;
        narrower.max_tokens = Some(7);
        ledger.save(&narrower).unwrap();
        let held = ledger.load().unwrap().unwrap();
        assert_eq!((held.max_wakes, held.max_tokens), (2, Some(7)));
    }

    /// T-REOPEN: `reopen` sets the limits and `closed` exactly; counters keep their value.
    #[test]
    fn proactive_reopen_sets_limits_and_closed_only() {
        let (_p, _s, ledger) = proactive_store("pro-reopen");
        ledger.save(&row(3, Some("max_wakes 5 reached"))).unwrap();
        let mut raised = row(0, None);
        raised.max_wakes = 50;
        raised.max_usd = None;
        ledger.reopen(&raised).unwrap();
        let held = ledger.load().unwrap().unwrap();
        assert_eq!((held.wakes, held.closed), (3, None));
        assert_eq!((held.max_wakes, held.max_usd), (50, None));
    }

    /// T-OWNER (B11): another owner's session is never written, by `save` or `reopen`.
    #[test]
    fn proactive_write_without_ownership_is_refused() {
        let (path, store, ledger) = proactive_store("pro-owner");
        ledger.save(&row(1, None)).unwrap();
        let other = Connection::open(&path).unwrap();
        other
            .execute(
                "UPDATE sessions SET owner_token='stolen' WHERE id=?1",
                params![store.session_id()],
            )
            .unwrap();
        assert!(matches!(
            ledger.save(&row(2, None)),
            Err(StoreError::OwnershipLost)
        ));
        assert!(matches!(
            ledger.reopen(&row(2, None)),
            Err(StoreError::OwnershipLost)
        ));
        assert_eq!(ledger.load().unwrap().unwrap().wakes, 1);
    }

    /// T-CORRUPT (B8): a wrong type or a negative figure is an error, never a default.
    #[test]
    fn proactive_corrupt_row_is_an_error() {
        for (name, set) in [
            ("pro-corrupt-type", "wakes='x'"),
            ("pro-corrupt-usd", "usd=-1"),
            ("pro-corrupt-count", "spawns=-3"),
        ] {
            let (path, store, ledger) = proactive_store(name);
            ledger.save(&row(1, None)).unwrap();
            Connection::open(&path)
                .unwrap()
                .execute(
                    &format!("UPDATE proactive_state SET {set} WHERE session_id=?1"),
                    params![store.session_id()],
                )
                .unwrap();
            assert!(ledger.load().is_err(), "{set}");
        }
    }

    /// T-MIGRATE (B12): a database made before this table gains it on open.
    #[test]
    fn proactive_table_migrates_into_an_old_database() {
        let path = temp_db("pro-migrate");
        {
            let store = SessionStore::open_or_create(&path, "m", "/tmp/chela-proactive").unwrap();
            drop(store);
            Connection::open(&path)
                .unwrap()
                .execute_batch("DROP TABLE proactive_state;")
                .unwrap();
        }
        let store = SessionStore::resume_latest(&path, "/tmp/chela-proactive")
            .unwrap()
            .unwrap();
        assert_eq!(store.proactive_ledger().unwrap().load().unwrap(), None);
    }

    /// 166-99.P1: a database made before `sessions.parent` (or before its index) gains the
    /// `sessions_parent` index on the next schema check, keeps its rows, and the `stranded`
    /// walk's `c.parent=?` step searches the index instead of scanning `sessions`.
    #[test]
    fn existing_db_gains_the_sessions_parent_index() {
        let path = temp_db("parent-index");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE sessions (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, \
             updated_at TEXT NOT NULL, model TEXT NOT NULL, cwd TEXT NOT NULL, \
             status TEXT DEFAULT 'active', task_count INTEGER DEFAULT 0, owner_token TEXT, \
             heartbeat_at TEXT, subprocess_session_id TEXT); \
             INSERT INTO sessions (id, created_at, updated_at, model, cwd) \
             VALUES ('old', 't', 't', 'm', '/w');",
        )
        .unwrap();
        for _ in 0..2 {
            ensure_schema(&db).unwrap();
        }
        let sql: String = db
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='index' AND name='sessions_parent'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sql, "CREATE INDEX sessions_parent ON sessions(parent)");
        let kept: String = db
            .query_row("SELECT cwd FROM sessions WHERE id='old'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kept, "/w");
        let plan: String = db
            .query_row(
                "EXPLAIN QUERY PLAN SELECT id FROM sessions WHERE parent=?1",
                ["old"],
                |r| r.get(3),
            )
            .unwrap();
        assert!(plan.contains("INDEX sessions_parent"), "{plan}");
    }

    /// T7 (B7) at the store: a missing path is an error and nothing is created.
    #[test]
    fn open_read_only_does_not_create_a_missing_db() {
        let path = temp_db("ro-missing");
        assert!(super::open_read_only(&path).is_err());
        assert!(!path.exists());
    }

    /// T4 (B4) quoting: hostile terms become FTS strings and cannot be syntax.
    #[test]
    fn fts_quote_wraps_every_term() {
        assert_eq!(super::fts_quote("foo\""), "\"foo\"\"\"");
        assert_eq!(super::fts_quote("AND"), "\"AND\"");
        assert_eq!(super::fts_quote("a NEAR("), "\"a\" \"NEAR(\"");
        assert_eq!(super::fts_quote("col:x"), "\"col:x\"");
        assert_eq!(super::fts_quote("*"), "\"*\"");
        assert_eq!(super::fts_quote("chela-context"), "\"chela-context\"");
    }

    /// I1: a committed row still in the WAL is visible, and the read creates nothing.
    #[test]
    fn open_read_only_reads_uncheckpointed_wal_without_new_files() {
        let path = temp_db("wal-visible");
        let dir = path.parent().unwrap().to_path_buf();
        let cwd = dir.join("cwd-wal");
        std::fs::create_dir_all(&cwd).unwrap();
        let mut store = SessionStore::open_or_create(&path, "m", &cwd.to_string_lossy()).unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("wal-marker-unique"));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        let id = store.session_id().to_string();
        let before = dir_names(&dir);
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let db = super::open_read_only(&path).unwrap();
        // chela#162 154.4b: the own cwd is built only through `resolve`, never a literal.
        let own = super::CanonicalCwd::resolve(&cwd).unwrap();
        let (hits, skipped) =
            super::search(&db, "wal-marker-unique", Some(&own), false, 20).unwrap();
        assert_eq!(skipped.count(), 0);
        assert!(
            hits.iter()
                .any(|hit| hit.snippet.contains("wal-marker-unique")),
            "committed wal row must be visible, got {hits:?}"
        );
        let msgs = super::session_messages(&db, &id, Some(&own)).unwrap();
        assert!(!msgs.dir_missing);
        assert!(msgs
            .messages
            .iter()
            .any(|m| m.plain_text.contains("wal-marker-unique")));
        drop(db);
        assert_eq!(dir_names(&dir), before, "read-only open created a file");
        assert_eq!(std::fs::metadata(&path).unwrap().modified().unwrap(), mtime);
        drop(store);
    }

    /// B8: a WAL with no `-shm` is readable and the read adds no file beside the db.
    #[test]
    fn open_read_only_missing_shm_does_not_create_one() {
        let _guard = scratch_test_lock();
        let path = temp_db("wal-no-shm");
        let dir = path.parent().unwrap().to_path_buf();
        let mut store = SessionStore::open_or_create(&path, "m", "/cwd-wal").unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("wal-no-shm-marker"));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        let wal = path.with_file_name(format!(
            "{}-wal",
            path.file_name().unwrap().to_string_lossy()
        ));
        let shm = path.with_file_name(format!(
            "{}-shm",
            path.file_name().unwrap().to_string_lossy()
        ));
        let isolated = std::env::temp_dir().join(format!(
            "chela-b58-noshm-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&isolated).unwrap();
        let copy = isolated.join("sessions.db");
        std::fs::copy(&path, &copy).unwrap();
        std::fs::copy(&wal, isolated.join("sessions.db-wal")).unwrap();
        assert!(!isolated.join("sessions.db-shm").exists());
        let before = dir_names(&isolated);
        let db = super::open_read_only(&copy).unwrap();
        let (hits, _) = super::search(&db, "wal-no-shm-marker", None, false, 20).unwrap();
        assert!(
            hits.iter()
                .any(|hit| hit.snippet.contains("wal-no-shm-marker")),
            "{hits:?}"
        );
        drop(db);
        assert_eq!(
            dir_names(&isolated),
            before,
            "read created a file beside the db"
        );
        assert!(!isolated.join("sessions.db-shm").exists());
        let _ = shm;
        drop(store);
        let _ = std::fs::remove_dir_all(&isolated);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// B58 fix round 6 (S2): a ninth concurrent scratch copy fails closed with a
    /// clear error instead of creating an unprotected copy.
    #[cfg(unix)]
    #[test]
    fn ninth_scratch_copy_fails_closed() {
        let _guard = scratch_test_lock();
        let path = temp_db("ninth");
        let dir = path.parent().unwrap().to_path_buf();
        let mut store = SessionStore::open_or_create(&path, "m", "/cwd-ninth").unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("ninth-marker"));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        let wal = path.with_file_name(format!(
            "{}-wal",
            path.file_name().unwrap().to_string_lossy()
        ));
        let isolated = std::env::temp_dir().join(format!("chela-b58-ninth-{}", make_token()));
        std::fs::create_dir_all(&isolated).unwrap();
        let copy = isolated.join("sessions.db");
        std::fs::copy(&path, &copy).unwrap();
        std::fs::copy(&wal, isolated.join("sessions.db-wal")).unwrap();
        assert!(!isolated.join("sessions.db-shm").exists());

        let mut held = Vec::new();
        for index in 0..8 {
            let db = super::open_read_only(&copy)
                .unwrap_or_else(|error| panic!("slot {index} must open: {error}"));
            held.push(db);
        }
        let error = match super::open_read_only(&copy) {
            Ok(_) => panic!("the ninth copy must fail closed"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("every scratch cleanup slot is in use"),
            "{error}"
        );

        drop(held);
        drop(store);
        let _ = std::fs::remove_dir_all(&isolated);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn dir_names(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// B58 review round 3: the startup sweep removes only this uid's stale
    /// `chela-sessions-ro-<pid>-<nanos>` dirs whose creator pid is gone.
    #[cfg(unix)]
    #[test]
    fn sweep_removes_only_stale_dead_pid_scratch_dirs() {
        let root = std::env::temp_dir();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let old = now - 11 * 60 * 1_000_000_000;
        // A pid far beyond any kernel pid_t is reliably dead (kill reports ESRCH).
        let dead = i32::MAX;
        let own = std::process::id();
        let stale = root.join(format!("chela-sessions-ro-{dead}-{old}"));
        let live = root.join(format!("chela-sessions-ro-{own}-{old}"));
        let fresh = root.join(format!("chela-sessions-ro-{dead}-{now}"));
        let bad_pid = root.join(format!("chela-sessions-ro-not-a-pid-{old}"));
        let bad_prefix = root.join(format!("chela-other-{dead}-{old}"));
        let dirs = [&stale, &live, &fresh, &bad_pid, &bad_prefix];
        for dir in dirs {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("sessions.db"), b"x").unwrap();
        }
        super::sweep_stale_scratch(&root, std::time::Duration::from_secs(600));
        assert!(!stale.exists(), "stale dead-pid dir must be swept");
        assert!(live.exists(), "a live creator pid must keep the dir");
        assert!(fresh.exists(), "a recent dir must be kept");
        assert!(bad_pid.exists(), "a name that does not parse must be kept");
        assert!(bad_prefix.exists(), "an unrelated prefix must be kept");
        for dir in [&live, &fresh, &bad_pid, &bad_prefix] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// Seed a DB with a non-empty WAL and no `-shm`, then copy db+wal into an
    /// isolated dir so opening it takes the private-copy path. Returns the copy
    /// path, the writer store (kept alive to hold the lock) and its dir.
    #[cfg(unix)]
    fn seed_wal_copy(name: &str) -> (PathBuf, SessionStore, PathBuf) {
        let path = temp_db(name);
        let dir = path.parent().unwrap().to_path_buf();
        let mut store = SessionStore::open_or_create(&path, "m", "/cwd-signals").unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("signals-marker"));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        let wal = path.with_file_name(format!(
            "{}-wal",
            path.file_name().unwrap().to_string_lossy()
        ));
        let isolated = std::env::temp_dir().join(format!("chela-b58-{name}-{}", make_token()));
        std::fs::create_dir_all(&isolated).unwrap();
        let copy = isolated.join("sessions.db");
        std::fs::copy(&path, &copy).unwrap();
        std::fs::copy(&wal, isolated.join("sessions.db-wal")).unwrap();
        assert!(!isolated.join("sessions.db-shm").exists());
        (copy, store, dir)
    }

    /// Spawn the re-exec child holding one (or two) copies, wait for READY, send
    /// `signo`, and return its status plus the published scratch dirs.
    #[cfg(unix)]
    fn spawn_and_signal(
        db: &Path,
        db2: Option<&Path>,
        signo: libc::c_int,
    ) -> (std::process::ExitStatus, Vec<PathBuf>) {
        use std::io::{BufRead, BufReader};

        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "store::tests::signals_remove_every_scratch_copy",
                "--nocapture",
            ])
            .env("CHELA_B58_SCRATCH_HOLD_DB", db)
            .current_dir(std::env::temp_dir())
            .stdout(std::process::Stdio::piped());
        if let Some(db2) = db2 {
            command.env("CHELA_B58_SCRATCH_HOLD_DB2", db2);
        }
        let mut child = command.spawn().unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut scrubbed = Vec::new();
        let mut line = String::new();
        loop {
            line.clear();
            let read = reader.read_line(&mut line).unwrap();
            assert!(read > 0, "child exited before READY");
            let text = line.trim_end();
            if let Some(path) = text.strip_prefix("SCRATCH:") {
                scrubbed.push(PathBuf::from(path));
            }
            if text == "READY" {
                break;
            }
        }
        assert!(!scrubbed.is_empty(), "child published no scratch dir");
        // SAFETY: signal to the child this test spawned.
        let sent = unsafe { libc::kill(child.id() as libc::pid_t, signo) };
        assert_eq!(sent, 0, "kill({signo}) failed");
        (child.wait().unwrap(), scrubbed)
    }

    /// B58 fix round 5 (review I1/S3): every published scratch slot is cleaned.
    /// Two concurrent copies are both removed by one SIGTERM, and the three
    /// signals give the conventional outcome: SIGINT/SIGTERM exit `128 + n`,
    /// while SIGABRT is re-raised so `WIFSIGNALED` (and core dumps) still hold.
    #[cfg(unix)]
    #[test]
    fn signals_remove_every_scratch_copy() {
        use std::os::unix::process::ExitStatusExt;

        const CHILD: &str = "CHELA_B58_SCRATCH_HOLD_DB";
        const CHILD2: &str = "CHELA_B58_SCRATCH_HOLD_DB2";
        if let Ok(db) = std::env::var(CHILD) {
            let db = super::open_read_only(std::path::Path::new(&db)).expect("open scratch copy");
            println!(
                "SCRATCH:{}",
                db.scratch_dir().expect("scratch dir").display()
            );
            let second = std::env::var(CHILD2).ok().map(|path| {
                super::open_read_only(std::path::Path::new(&path)).expect("open copy 2")
            });
            if let Some(second) = &second {
                println!(
                    "SCRATCH:{}",
                    second.scratch_dir().expect("second scratch dir").display()
                );
            }
            println!("READY");
            // Keep the copies alive until the signal arrives.
            std::thread::sleep(std::time::Duration::from_secs(60));
            drop(second);
            drop(db);
            return;
        }

        let (copy_a, keep_a, dir_a) = seed_wal_copy("signals-a");
        let (copy_b, keep_b, dir_b) = seed_wal_copy("signals-b");

        for (signo, code) in [
            (libc::SIGINT, 128 + libc::SIGINT),
            (libc::SIGTERM, 128 + libc::SIGTERM),
            (libc::SIGABRT, 128 + libc::SIGABRT),
        ] {
            let (status, scrubbed) = spawn_and_signal(&copy_a, None, signo);
            if signo == libc::SIGABRT {
                assert_eq!(
                    status.signal(),
                    Some(libc::SIGABRT),
                    "SIGABRT must be re-raised: {status:?}"
                );
            } else {
                assert_eq!(status.code(), Some(code), "signal {signo}: {status:?}");
            }
            assert_eq!(scrubbed.len(), 1, "signal {signo}");
            for dir in &scrubbed {
                assert!(
                    !dir.exists(),
                    "signal {signo} must remove the copy: {}",
                    dir.display()
                );
            }
        }

        // Two copies open at once: one SIGTERM must remove both.
        let (status, scrubbed) = spawn_and_signal(&copy_a, Some(&copy_b), libc::SIGTERM);
        assert_eq!(status.code(), Some(128 + libc::SIGTERM), "{status:?}");
        assert_eq!(scrubbed.len(), 2, "the child must report both copies");
        for dir in &scrubbed {
            assert!(
                !dir.exists(),
                "one SIGTERM must remove every copy, left {}",
                dir.display()
            );
        }

        drop(keep_a);
        drop(keep_b);
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    /// B58 fix round 5 (S2): a path at or over `PATH_MAX` is never truncated
    /// into some other valid path; the buffer stores an empty first byte, so
    /// `unlink("")` returns ENOENT and nothing is removed.
    #[cfg(unix)]
    #[test]
    fn oversize_scratch_path_is_not_truncated() {
        let long = format!("/tmp/{}", "x".repeat(5000));
        assert!(long.len() > 4096);
        assert_eq!(
            super::scratch_signal::probe_first_byte(std::path::Path::new(&long)),
            0,
            "an over-long path must store an empty first byte"
        );
        assert_eq!(
            super::scratch_signal::probe_first_byte(std::path::Path::new("/tmp/ok")),
            b'/',
            "a normal path keeps its first byte"
        );
    }

    /// chela#43 P6-b: the digest probe cannot write, and never creates a missing database.
    #[test]
    fn ledger_probe_is_read_only_and_never_creates_the_database() {
        let path = temp_db("ledger-probe");
        let store = SessionStore::open_or_create(&path, "m", "/w").unwrap();
        let probe = store.ledger_probe().unwrap();
        let write = probe.db.execute_batch("CREATE TABLE p6b_x (a)");
        assert!(write.is_err(), "the probe must refuse a write");
        assert!(probe.db.execute_batch("DELETE FROM sessions").is_err());
        drop(probe);
        std::fs::remove_file(&path).unwrap();
        let gone = store.ledger_probe();
        let kept = matches!(&gone, Err(StoreError::Open { sql, gone: true })
            if sql.sqlite_error_code() == Some(rusqlite::ErrorCode::CannotOpen));
        assert!(kept, "the SQLite error is kept, with the stat as a hint");
        assert_eq!(
            gone.err().map(|e| e.kind()),
            Some(StoreErrorKind::MissingDb)
        );
        assert!(!path.exists(), "a missing database is not recreated");
    }

    /// chela#121: the probe classifies from the SQLite open error, with no second open.
    #[test]
    fn ledger_probe_classifies_open_failures() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_db("ledger-probe-kinds");
        let store = SessionStore::open_or_create(&path, "m", "/w").unwrap();
        let mode = |m| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m));
        mode(0o000).unwrap();
        let denied = store.ledger_probe().err();
        mode(0o600).unwrap();
        // As root the open succeeds and there is nothing to classify; otherwise the SQLite
        // error is kept and the kind is `cannot_open`, not `missing_db`.
        if let Some(e) = &denied {
            assert!(matches!(e, StoreError::Open { gone: false, .. }), "{e:?}");
            assert_eq!(e.kind(), StoreErrorKind::CannotOpen);
        }
        assert!(store.ledger_probe().is_ok());
        // A file that is not a database is `corrupt`, not a generic `sql`.
        let mut store = store;
        store.db_path = temp_db("ledger-probe-junk");
        std::fs::write(&store.db_path, vec![b'x'; 4096]).unwrap();
        let read = |p: LedgerProbe| {
            p.db.query_row("SELECT 1 FROM sqlite_master", [], |r| r.get::<_, i64>(0))
        };
        let got = store
            .ledger_probe()
            .and_then(|p| read(p).map_err(StoreError::from));
        assert_eq!(got.map_err(|e| e.kind()), Err(StoreErrorKind::Corrupt));
    }

    /// A looped directory under `dir` (ELOOP on canonicalize), as a stored cwd string.
    #[cfg(unix)]
    fn looped_cwd(dir: &std::path::Path, stem: &str) -> String {
        let a = dir.join(format!("{stem}-a"));
        std::os::unix::fs::symlink(dir.join(format!("{stem}-b")), &a).unwrap();
        std::os::unix::fs::symlink(&a, dir.join(format!("{stem}-b"))).unwrap();
        a.to_string_lossy().into_owned()
    }

    /// Seed one session at `cwd` with one message `text` (rowid insertion order kept).
    #[cfg(unix)]
    fn seed_hit(path: &std::path::Path, cwd: &str, text: &str) {
        let mut store = SessionStore::open_or_create(path, "m", cwd).unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text(text));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
    }

    /// chela#129 A1-B2: one hit whose stored cwd cannot be read is skipped, the count keeps
    /// its `io::ErrorKind`, the other hit still returns, and the loop did not hit the limit.
    #[cfg(unix)]
    #[test]
    fn search_skips_unreadable_cwd_and_counts_it() {
        let path = temp_db("search-skip-cwd");
        let dir = path.parent().unwrap().to_path_buf();
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let looped = looped_cwd(&dir, "loop");
        let kind = std::fs::canonicalize(&looped).unwrap_err().kind();
        let own = own_cwd(&real);
        let real = real.to_string_lossy().into_owned();
        seed_hit(&path, &real, "alpha keep");
        seed_hit(&path, &looped, "alpha skip");
        let db = super::open_read_only(&path).unwrap();
        let (hits, skipped) = super::search(&db, "alpha", Some(&own), false, 20).unwrap();
        assert_eq!((skipped.count(), hits.len()), (1, 1), "{hits:?}");
        assert_eq!(skipped.kinds(), [kind], "the cause is kept");
        assert!(!skipped.limit_reached());
        assert!(hits[0].snippet.contains("alpha keep"), "{hits:?}");
        let (all, none) = super::search(&db, "alpha", None, false, 20).unwrap();
        assert_eq!(
            (all.len(), none.count()),
            (2, 0),
            "unscoped search skips nothing"
        );
    }

    /// chela#162: one stored cwd that is not UTF-8 text costs only its own hit, scoped or not:
    /// it is counted as `InvalidData` and the rest is returned. By id, `show` names the cause
    /// when scoped and still reads the transcript when not.
    #[cfg(unix)]
    #[test]
    fn a_stored_cwd_that_is_not_utf8_costs_only_its_own_row() {
        let path = temp_db("search-bad-utf8");
        let real = path.parent().unwrap().join("real");
        std::fs::create_dir_all(&real).unwrap();
        let own = own_cwd(&real);
        let real = real.to_string_lossy().into_owned();
        for (cwd, text) in [
            ("/bad-text", "alpha text"),
            ("/bad-blob", "alpha blob"),
            (real.as_str(), "alpha keep"),
        ] {
            seed_hit(&path, cwd, text);
        }
        let rw = Connection::open(&path).unwrap();
        rw.execute_batch(
            "UPDATE sessions SET cwd=CAST(x'2FFF' AS TEXT) WHERE cwd='/bad-text';
             UPDATE sessions SET cwd=x'2FFF' WHERE cwd='/bad-blob';",
        )
        .unwrap();
        drop(rw);
        let db = super::open_read_only(&path).unwrap();
        for scope in [Some(&own), None] {
            let (hits, skipped) = super::search(&db, "alpha", scope, false, 20).unwrap();
            let kept: Vec<&str> = hits.iter().map(|h| h.snippet.as_str()).collect();
            assert_eq!(kept, ["alpha keep"]);
            assert_eq!(skipped.kinds(), [std::io::ErrorKind::InvalidData; 2]);
        }
        let ids: Vec<String> = db
            .prepare("SELECT id FROM sessions WHERE CAST(cwd AS BLOB)=x'2FFF'")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|id| id.unwrap())
            .collect();
        assert_eq!(ids.len(), 2);
        for id in &ids {
            let scoped = super::session_messages(&db, id, Some(&own));
            assert!(
                matches!(&scoped, Err(super::SessionMessagesError::Cwd(e))
                    if e.kind() == std::io::ErrorKind::InvalidData),
                "{scoped:?}"
            );
            let all = super::session_messages(&db, id, None).unwrap();
            assert_eq!((all.messages.len(), all.dir_missing), (1, false));
        }
    }

    /// chela#157: every open of the refused home says what is wrong with `CHELA_HOME`, not a
    /// path the user never typed.
    #[test]
    fn opening_the_refused_home_names_chela_home() {
        let path = Path::new(super::REFUSED_HOME).join("sessions.db");
        let texts = [
            SessionStore::open_or_create(&path, "m", "/w").err(),
            SessionStore::list(&path, None).err(),
            super::open_read_only(&path).err(),
        ]
        .map(|e| e.unwrap().to_string());
        assert_eq!(texts, ["CHELA_HOME must be an absolute path"; 3]);
    }

    /// The own cwd of a test, resolved like the CLI entry resolves it.
    #[cfg(unix)]
    fn own_cwd(dir: &std::path::Path) -> super::CanonicalCwd {
        super::CanonicalCwd::resolve(dir).unwrap()
    }

    /// chela#129 A2 (I-search-own-cwd): the own cwd is resolved strictly, once, before
    /// `search`: NotFound, NotADirectory and a locked parent are all errors with their kind
    /// (A1-B1 moved here from `search`, which can no longer see an own-cwd failure).
    #[cfg(unix)]
    #[test]
    fn canonical_cwd_resolve_fails_on_every_own_cwd_error() {
        use std::io::ErrorKind;
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("chela-own-cwd-{}", make_token()));
        let (file, locked) = (dir.join("file"), dir.join("locked"));
        std::fs::create_dir_all(locked.join("own")).unwrap();
        std::fs::write(&file, "x").unwrap();
        let kind = |p: &std::path::Path| super::CanonicalCwd::resolve(p).unwrap_err().kind();
        assert_eq!(kind(&dir.join("missing")), ErrorKind::NotFound);
        assert_eq!(kind(&file), ErrorKind::NotADirectory);
        assert_eq!(kind(std::path::Path::new("")), ErrorKind::NotFound);
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&dir, &alias).unwrap();
        assert_eq!(own_cwd(&alias).as_path(), own_cwd(&dir).as_path());
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping the chmod half of canonical_cwd_resolve_fails_on_every_own_cwd_error: running as root ignores mode 000");
        } else {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
            let got = kind(&locked.join("own"));
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(got, ErrorKind::PermissionDenied);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#129 A1-B3: two unreadable stored cwds are two skips, with both distinct causes
    /// kept, while an in-scope hit still returns. As root (mode 000 blocks nothing) the
    /// second cause is an over-long name instead, so the test still asserts (chela#162 154.4e).
    #[cfg(unix)]
    #[test]
    fn search_counts_two_skips_and_keeps_both_kinds() {
        use std::os::unix::fs::PermissionsExt;
        let as_root = unsafe { libc::geteuid() } == 0;
        let path = temp_db("search-two-skips");
        let dir = path.parent().unwrap().to_path_buf();
        let real = dir.join("real");
        let locked = dir.join("locked");
        std::fs::create_dir_all(&real).unwrap();
        let (blocked, blocked_kind) = if as_root {
            let long = dir.join("n".repeat(300));
            (long, std::io::ErrorKind::InvalidFilename)
        } else {
            let denied = locked.join("denied");
            std::fs::create_dir_all(&denied).unwrap();
            (denied, std::io::ErrorKind::PermissionDenied)
        };
        let looped = looped_cwd(&dir, "loop");
        let loop_kind = std::fs::canonicalize(&looped).unwrap_err().kind();
        let real_s = real.to_string_lossy().into_owned();
        let blocked_s = blocked.to_string_lossy().into_owned();
        seed_hit(&path, &real_s, "alpha keep");
        seed_hit(&path, &looped, "alpha loop");
        seed_hit(&path, &blocked_s, "alpha denied");
        let own = own_cwd(&real);
        let mode = |m| std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(m));
        if !as_root {
            mode(0o000).unwrap();
        }
        let db = super::open_read_only(&path).unwrap();
        let got = super::search(&db, "alpha", Some(&own), false, 20);
        if !as_root {
            mode(0o755).unwrap();
        }
        let (hits, skipped) = got.unwrap();
        assert_eq!((skipped.count(), hits.len()), (2, 1), "{hits:?}");
        assert!(!skipped.limit_reached());
        let mut kinds = skipped.distinct_kinds();
        kinds.sort_by_key(|kind| format!("{kind:?}"));
        let mut want = vec![loop_kind, blocked_kind];
        want.sort_by_key(|kind| format!("{kind:?}"));
        assert_eq!(kinds, want, "both causes kept, distinct");
        assert_eq!(skipped.kinds().len(), 2);
        assert!(hits[0].snippet.contains("alpha keep"), "{hits:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#129 A1-B4 / A2-B4: at the result limit the skipped count is a lower bound only
    /// when a further row exists (`limit_reached`); with no row left it is exact.
    #[cfg(unix)]
    #[test]
    fn search_at_the_limit_reports_skipped_as_a_lower_bound() {
        let path = temp_db("search-limit-skip");
        let dir = path.parent().unwrap().to_path_buf();
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let looped = looped_cwd(&dir, "loop");
        let real_s = real.to_string_lossy().into_owned();
        // The bad hit ranks first (denser query term), then the in-scope hit takes the one
        // allowed slot, so the loop stops at the limit with one skip already counted.
        seed_hit(&path, &looped, "alpha alpha alpha");
        seed_hit(&path, &real_s, "alpha keep");
        let own = own_cwd(&real);
        let db = super::open_read_only(&path).unwrap();
        let (hits, skipped) = super::search(&db, "alpha", Some(&own), false, 1).unwrap();
        assert_eq!((skipped.count(), hits.len()), (1, 1), "{hits:?}");
        assert!(!skipped.limit_reached(), "no row left: the count is exact");
        drop(db);
        // Another directory that exists (a gone one would be shown, chela#162 154.2).
        let other = dir.join("other");
        std::fs::create_dir_all(&other).unwrap();
        let other_s = other.to_string_lossy().into_owned();
        seed_hit(&path, &other_s, "alpha and a long tail of other words");
        let db = super::open_read_only(&path).unwrap();
        let (hits, skipped) = super::search(&db, "alpha", Some(&own), false, 1).unwrap();
        assert_eq!((skipped.count(), hits.len()), (1, 1), "{hits:?}");
        assert!(skipped.limit_reached(), "a further row was left unexamined");
        let (hits, skipped) = super::search(&db, "alpha", Some(&own), false, 20).unwrap();
        assert_eq!((skipped.count(), hits.len()), (1, 1), "{hits:?}");
        assert!(!skipped.limit_reached());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#162 151.1: `stored_cwd_is` — the stored side equal, with a trailing slash, or a
    /// symlink alias is the sender's dir; a missing or relative one is not; a canonicalize
    /// failure of the stored side keeps its cause.
    #[cfg(unix)]
    #[test]
    fn stored_cwd_is_compares_and_keeps_the_error() {
        let dir = std::env::temp_dir().join(format!("chela-cwd-same-{}", make_token()));
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, dir.join("alias")).unwrap();
        let own = crate::ledger::canonical_cwd(&real).unwrap();
        let is = |stored: &str| super::stored_cwd_is(stored, &own);
        let (r, l) = (
            real.to_string_lossy().into_owned(),
            dir.join("alias").to_string_lossy().into_owned(),
        );
        assert!(is(own.as_str()).unwrap());
        assert!(is(&r).unwrap());
        assert!(is(&format!("{r}/")).unwrap(), "trailing slash");
        assert!(is(&l).unwrap(), "symlink alias");
        assert!(!is("/nonexistent-chela-a").unwrap());
        assert!(
            !is(".").unwrap(),
            "a relative stored cwd names no directory"
        );
        let other = dir.join("other");
        std::fs::create_dir_all(&other).unwrap();
        assert!(!is(&other.to_string_lossy()).unwrap());
        let a = dir.join("loop-a");
        std::os::unix::fs::symlink(dir.join("loop-b"), &a).unwrap();
        std::os::unix::fs::symlink(&a, dir.join("loop-b")).unwrap();
        let err = is(&a.to_string_lossy()).expect_err("a loop has no cwd");
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#129: `session_messages` keeps the cwd comparison's cause (`Cwd`), not a
    /// generic store error.
    #[cfg(unix)]
    #[test]
    fn session_messages_keeps_cwd_error_cause() {
        let path = temp_db("session-messages-cwd-cause");
        let dir = path.parent().unwrap().to_path_buf();
        let a = dir.join("loop-a");
        std::os::unix::fs::symlink(dir.join("loop-b"), &a).unwrap();
        std::os::unix::fs::symlink(&a, dir.join("loop-b")).unwrap();
        let mut bad = SessionStore::open_or_create(&path, "m", &a.to_string_lossy()).unwrap();
        let id = bad.session_id().to_string();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("hi"));
        bad.save_turn(&session, 1, &Spend::default()).unwrap();
        drop(bad);
        let db = super::open_read_only(&path).unwrap();
        let own = own_cwd(&dir);
        let err = super::session_messages(&db, &id, Some(&own)).unwrap_err();
        let SessionMessagesError::Cwd(io) = err else {
            panic!("expected Cwd, got {err:?}");
        };
        assert_eq!(io.raw_os_error(), Some(libc::ELOOP), "{io}");
        assert_eq!(
            super::session_messages(&db, &id, None)
                .unwrap()
                .messages
                .len(),
            1
        );
    }

    /// chela#129 A2-B5: a row that cannot be read is `SearchError::Store`, never
    /// `InvalidQuery`; a bad `--raw` MATCH still is `InvalidQuery`.
    #[test]
    fn search_store_error_is_not_invalid_query() {
        let path = temp_db("search-store-error");
        let mut store = SessionStore::open_or_create(&path, "m", "/cwd-x").unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("alpha one"));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        drop(store);
        let db = super::open_read_only(&path).unwrap();
        let got = super::search(&db, "alpha AND", None, true, 20);
        assert!(matches!(got, Err(SearchError::InvalidQuery(_))), "{got:?}");
        drop(db);
        let rw = Connection::open(&path).unwrap();
        rw.execute("UPDATE messages SET turn_number = 'x'", [])
            .unwrap();
        drop(rw);
        let db = super::open_read_only(&path).unwrap();
        let got = super::search(&db, "alpha", None, false, 20);
        assert!(matches!(got, Err(SearchError::Store(_))), "{got:?}");
    }

    /// chela#404: a token in a tool result never reaches the `messages` table.
    #[test]
    fn a_tool_result_token_is_not_persisted() {
        let path = temp_db("tool-result-token");
        let mut store = SessionStore::open_or_create(&path, "m", "/tmp/chela-404").unwrap();
        let token = format!("ghp_{}", "J".repeat(36));
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("run it"));
        session.push(ConversationMessage::tool_result(
            "tu_1",
            "bash",
            format!("out {token} end"),
            false,
        ));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        let raw = Connection::open(&path).unwrap();
        let mut stmt = raw
            .prepare("SELECT message_json || plain_text FROM messages")
            .unwrap();
        let rows: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        assert!(
            rows.iter().any(|c| c.contains("[REDACTED:github-token]")),
            "{rows:?}"
        );
        assert!(rows.iter().all(|c| !c.contains(&token)), "{rows:?}");
        let loaded = store.load_session().unwrap();
        let json = format!("{:?}", loaded.messages);
        assert!(!json.contains(&token));
    }

    /// chela#162 (154.1): a missing FTS5 shadow table fails the `MATCH` with SQLite's generic
    /// code, the same code as a syntax error. It is a store error in both modes, never
    /// `InvalidQuery`; a real syntax error on a healthy store still is.
    #[test]
    fn search_missing_fts_shadow_table_is_a_store_error() {
        for table in ["messages_fts_idx", "messages_fts_docsize"] {
            let path = temp_db("search-shadow-table");
            seed_one(&path, "/cwd-x", "alpha one");
            let db = super::open_read_only(&path).unwrap();
            let got = super::search(&db, "alpha AND", None, true, 20);
            assert!(matches!(got, Err(SearchError::InvalidQuery(_))), "{got:?}");
            drop(db);
            let rw = Connection::open(&path).unwrap();
            rw.execute_batch(&format!("DROP TABLE {table};")).unwrap();
            drop(rw);
            let db = super::open_read_only(&path).unwrap();
            for raw in [false, true] {
                let got = super::search(&db, "alpha", None, raw, 20);
                assert!(
                    matches!(got, Err(SearchError::Store(_))),
                    "{table} raw={raw}: {got:?}"
                );
            }
        }
    }

    /// Seed one session at `cwd` with one message `text`.
    fn seed_one(path: &std::path::Path, cwd: &str, text: &str) -> String {
        let mut store = SessionStore::open_or_create(path, "m", cwd).unwrap();
        let mut session = Session::new();
        session.push(ConversationMessage::user_text(text));
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        store.session_id().to_string()
    }

    /// chela#162 (154.4a): a stored cwd is compared with the own cwd's canonical path only.
    /// The own cwd was resolved through a link that now points elsewhere: the same string
    /// stored no longer names this directory, so it does not match. Mutation: the
    /// `stored == own.raw` shortcut matches it (red).
    #[cfg(unix)]
    #[test]
    fn cwd_matches_compares_canonical_paths_only() {
        let path = temp_db("cwd-raw-shortcut");
        let dir = path.parent().unwrap().to_path_buf();
        let (here, there, link) = (dir.join("here"), dir.join("there"), dir.join("link"));
        std::fs::create_dir_all(&here).unwrap();
        std::fs::create_dir_all(&there).unwrap();
        std::os::unix::fs::symlink(&here, &link).unwrap();
        let own = own_cwd(&link);
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&there, &link).unwrap();
        let id = seed_one(&path, &link.to_string_lossy(), "alpha moved");
        let db = super::open_read_only(&path).unwrap();
        let (hits, skipped) = super::search(&db, "alpha", Some(&own), false, 20).unwrap();
        assert_eq!((hits.len(), skipped.count()), (0, 0), "{hits:?}");
        let got = super::session_messages(&db, &id, Some(&own));
        assert!(
            matches!(got, Err(SessionMessagesError::OtherCwd)),
            "{got:?}"
        );
        let own_here = own_cwd(&here);
        let (hits, _) = super::search(&db, "alpha", Some(&own_here), false, 20).unwrap();
        assert!(hits.is_empty(), "the link names `there` now: {hits:?}");
        // The own cwd's canonical string, stored, after that path became a link elsewhere.
        drop(db);
        let canonical = own_here.as_path().to_string_lossy().into_owned();
        seed_one(&path, &canonical, "alpha canonical");
        std::fs::rename(&here, dir.join("here-moved")).unwrap();
        std::os::unix::fs::symlink(&there, &here).unwrap();
        let db = super::open_read_only(&path).unwrap();
        let (hits, _) = super::search(&db, "alpha", Some(&own_here), false, 20).unwrap();
        assert!(
            hits.is_empty(),
            "the canonical string names `there` now: {hits:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#162 (154.4c): `OwnCwdError` displays the side (read / resolve) and the kind,
    /// never a path, and keeps the io error as its source.
    #[test]
    fn own_cwd_error_displays_side_and_kind() {
        use std::error::Error as _;
        use std::io::{Error, ErrorKind};
        let read = super::OwnCwdError::Read(Error::from(ErrorKind::NotFound));
        assert_eq!(
            read.to_string(),
            "cannot read the current directory: NotFound"
        );
        let resolve = super::OwnCwdError::Resolve(Error::from(ErrorKind::NotADirectory));
        assert_eq!(
            resolve.to_string(),
            "cannot resolve the current directory: NotADirectory"
        );
        assert!(resolve.source().is_some());
        let dir = std::env::temp_dir().join(format!("chela-own-cwd-display-{}", make_token()));
        let err = super::CanonicalCwd::resolve(&dir.join("missing")).unwrap_err();
        assert!(!err.to_string().contains("chela-own-cwd-display"), "{err}");
    }

    /// chela#162 (144.5b): negative symlinks. A stored cwd that is a dangling link names no
    /// directory now: hidden from the scoped view and counted, not skipped, and a scoped
    /// `show` says DirMissing (154.2). A link to a file
    /// resolves to that file, another path (no hit, no skip, `show` says OtherCwd); a link to
    /// the own cwd is the same directory. As the own cwd, a dangling link is NotFound and a
    /// link to a file is NotADirectory.
    #[cfg(unix)]
    #[test]
    fn negative_symlinks_are_other_directories() {
        use std::io::ErrorKind;
        use std::os::unix::fs::symlink;
        let path = temp_db("negative-symlinks");
        let dir = path.parent().unwrap().to_path_buf();
        let (real, file) = (dir.join("real"), dir.join("file"));
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(&file, "x").unwrap();
        let (dangling, to_file, to_real) = (
            dir.join("dangling"),
            dir.join("to-file"),
            dir.join("to-real"),
        );
        symlink(dir.join("gone"), &dangling).unwrap();
        symlink(&file, &to_file).unwrap();
        symlink(&real, &to_real).unwrap();
        let s = |p: &std::path::Path| p.to_string_lossy().into_owned();
        let dangling_id = seed_one(&path, &s(&dangling), "alpha dangling");
        let file_id = seed_one(&path, &s(&to_file), "alpha file");
        let alias_id = seed_one(&path, &s(&to_real), "alpha alias");
        let own = own_cwd(&real);
        let db = super::open_read_only(&path).unwrap();
        let (hits, skipped) = super::search(&db, "alpha", Some(&own), false, 20).unwrap();
        assert_eq!(
            (hits.len(), skipped.count(), skipped.hidden_missing()),
            (1, 0, 1),
            "{hits:?} {skipped:?}"
        );
        assert!(hits[0].snippet.contains("alpha alias") && !hits[0].dir_missing);
        let got = super::session_messages(&db, &file_id, Some(&own));
        assert!(
            matches!(got, Err(SessionMessagesError::OtherCwd)),
            "{got:?}"
        );
        let got = super::session_messages(&db, &dangling_id, Some(&own));
        assert!(
            matches!(got, Err(SessionMessagesError::DirMissing)),
            "{got:?}"
        );
        let gone = super::session_messages(&db, &dangling_id, None).unwrap();
        assert!(gone.dir_missing && gone.messages.len() == 1, "{gone:?}");
        let alias = super::session_messages(&db, &alias_id, Some(&own)).unwrap();
        assert!(!alias.dir_missing && alias.messages.len() == 1, "{alias:?}");
        let kind = |p: &std::path::Path| super::CanonicalCwd::resolve(p).unwrap_err().kind();
        assert_eq!(kind(&dangling), ErrorKind::NotFound);
        assert_eq!(kind(&to_file), ErrorKind::NotADirectory);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#162 154.2: a session whose absolute stored cwd is gone (NotFound) or runs through
    /// a file (NotADirectory) is never this cwd: a scoped search hides it and counts each such
    /// session once (not as a skip), a scoped `show` says DirMissing, and only `--all-cwd`
    /// lists and shows it, marked. A relative stored cwd still names no directory and stays
    /// another one, unmarked (#528), and mail routing still treats a gone cwd as another
    /// directory (#539).
    #[test]
    fn dir_missing_sessions_are_hidden_when_scoped_and_marked_when_not() {
        let path = temp_db("dir-missing");
        let dir = path.parent().unwrap().to_path_buf();
        let (here, file) = (dir.join("here"), dir.join("file"));
        std::fs::create_dir_all(&here).unwrap();
        std::fs::write(&file, "x").unwrap();
        let s = |p: &std::path::Path| p.to_string_lossy().into_owned();
        let gone_id = seed_one(&path, &s(&dir.join("gone")), "alpha gone");
        // Two matching messages in one gone session: counted once.
        let gone_again = {
            let mut store =
                SessionStore::open_or_create(&path, "m", &s(&dir.join("gone"))).unwrap();
            let mut session = Session::new();
            session.push(ConversationMessage::user_text("alpha gone again"));
            session.push(ConversationMessage::user_text("alpha twice"));
            store.save_turn(&session, 1, &Spend::default()).unwrap();
            store.session_id().to_string()
        };
        let notdir_id = seed_one(&path, &s(&file.join("sub")), "alpha notdir");
        let relative_id = seed_one(&path, "rel/dir", "alpha relative");
        let here_id = seed_one(&path, &s(&here), "alpha here");
        let own = own_cwd(&here);
        let db = super::open_read_only(&path).unwrap();
        let (hits, skipped) = super::search(&db, "alpha", Some(&own), false, 20).unwrap();
        let seen: Vec<(&str, bool)> = hits
            .iter()
            .map(|h| (h.session_id.as_str(), h.dir_missing))
            .collect();
        assert_eq!(seen, vec![(here_id.as_str(), false)], "{hits:?}");
        assert_eq!((skipped.count(), skipped.hidden_missing()), (0, 3));
        let (all, _) = super::search(&db, "alpha", None, false, 20).unwrap();
        let mark = |id: &str| all.iter().find(|h| h.session_id == id).unwrap().dir_missing;
        assert!(mark(&gone_id) && mark(&gone_again) && mark(&notdir_id));
        assert!(!mark(&here_id) && !mark(&relative_id));
        for id in [&gone_id, &notdir_id] {
            let got = super::session_messages(&db, id, Some(&own));
            assert!(
                matches!(got, Err(SessionMessagesError::DirMissing)),
                "{got:?}"
            );
            let got = super::session_messages(&db, id, None).unwrap();
            assert!(got.dir_missing && got.messages.len() == 1, "{got:?}");
        }
        let got = super::session_messages(&db, &relative_id, Some(&own));
        assert!(
            matches!(got, Err(SessionMessagesError::OtherCwd)),
            "{got:?}"
        );
        let canon = crate::ledger::canonical_cwd(&here).unwrap();
        assert!(!super::stored_cwd_is(&s(&dir.join("gone")), &canon).unwrap());
        assert!(!super::stored_cwd_is(&s(&file.join("sub")), &canon).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#157: `default_path` takes `CHELA_HOME` from the one reader. Absolute is kept, empty
    /// means unset (the XDG path), relative is refused: the path sits under `/dev/null`, the
    /// store cannot be created, and nothing is written in the cwd. Run in a child process so
    /// the env and the cwd are its own.
    #[test]
    fn default_path_takes_chela_home_from_the_authority() {
        let base = std::env::temp_dir().join(format!("chela-p157-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (cwd, xdg) = (base.join("cwd"), base.join("xdg"));
        std::fs::create_dir_all(&cwd).unwrap();
        let abs = base.join("abs").to_string_lossy().into_owned();
        for (case, home) in [("relative", "rel-home"), ("empty", ""), ("absolute", &abs)] {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "store::tests::default_path_child", "--nocapture"])
                .current_dir(&cwd)
                .env("CHELA_HOME", home)
                .env("XDG_DATA_HOME", &xdg)
                .env("P157_HOME_CASE", case)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains(&format!("p157-case={case}")),
                "{case}: {stdout}\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(std::fs::read_dir(&cwd).unwrap().count(), 0, "{case}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Body of the test above; a no-op unless the parent set its case.
    #[test]
    fn default_path_child() {
        let Ok(case) = std::env::var("P157_HOME_CASE") else {
            return;
        };
        println!("p157-case={case}");
        let path = SessionStore::default_path();
        let var = |k: &str| PathBuf::from(std::env::var_os(k).unwrap());
        match case.as_str() {
            "relative" => {
                assert_eq!(path, Path::new(super::REFUSED_HOME).join("sessions.db"));
                assert!(
                    path.starts_with("/dev/null"),
                    "no path a store could be made at"
                );
                assert!(SessionStore::open_or_create(&path, "m", "/w").is_err());
            }
            "empty" => assert_eq!(path, var("XDG_DATA_HOME").join("chela/sessions.db")),
            _ => assert_eq!(path, var("CHELA_HOME").join("sessions.db")),
        }
    }

    /// chela#545: the exact place `clear_of_cut` finds: only what the redactor's folded form
    /// keeps is distance, blanks aside, and an open sequence hides all that follows it.
    #[test]
    fn clear_of_cut_counts_only_what_the_redactor_keeps() {
        let nothing = [
            "\u{1b}[0m",
            "\u{1b}]0;t\u{7}",
            "\u{1b}(B",
            "\u{9b}1;2m",
            "\u{1b}Pq\u{7}q\u{1b}\\",
            "\\u001b[0m",
            "\\u009b0m",
            "\\u200b",
            "\\n",
            "\u{200b}",
            "\t\n ",
        ];
        // The sanitize step makes a split escape whole; the last mixes raw and written forms.
        let split = [
            "\\u200\u{ad}b",
            "\\\u{7f}t",
            "\\u00\u{1}1b[0m",
            "\u{1b}[0m\\u200b",
        ];
        for unit in nothing.into_iter().chain(split) {
            let text = format!("abc{}de", unit.repeat(9));
            assert_eq!(clear_of_cut(&text, 1), Some(text.len() - 1), "{unit:?}");
            assert_eq!(clear_of_cut(&text, 3), Some(2), "{unit:?}");
            assert_eq!(clear_of_cut(&text, 5), Some(0), "{unit:?}");
            assert_eq!(clear_of_cut(&text, 6), None, "{unit:?}");
        }
        for open in [
            "\u{1b}",
            "\u{1b}[0;1",
            "\u{1b}( ",
            "\u{1b}]0;tt",
            "\u{1b}Pt\u{7}t",
            "\u{9d}t",
            "\\u001b]t",
        ] {
            assert_eq!(clear_of_cut(&format!("abc{open}"), 1), Some(2), "{open:?}");
        }
        // Several bytes to a character, and a view whose bytes are fewer than the text's.
        assert_eq!(clear_of_cut("a\u{e01}\u{e02}", 4), Some(1));
        assert_eq!(clear_of_cut("a\\u0e01\\u0e02", 4), Some(1));
        assert_eq!(clear_of_cut("", 0), None);
    }
}
