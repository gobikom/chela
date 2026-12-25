//! Worker trait and dispatch identifiers (chela#43 P3-c1, contract X3).
//!
//! **X3 — one dispatch, one result.** [`Worker::collect`] yields at most one [`WorkerResult`]
//! per handle, and only after [`Worker::heartbeat`] reported [`Liveness::Exited`]. A dispatch
//! consumes its [`Granted`] capability, so a grant cannot back two dispatches (a compile-time
//! property: [`Granted`] is not `Clone`). A [`Job`] carries no lease token and no field that
//! could hold one; [`Job::call_id`] is the ledger key, derived from the task and the
//! non-secret [`DispatchId`].
//!
//! Loss and cancel failure are representable: [`Collected::Lost`] distinguishes "exited with
//! no result" from [`Collected::AlreadyTaken`] ("the result was already taken"), and
//! [`Worker::cancel`] returns `Result` so a failed stop signal is reported rather than
//! swallowed. [`WorkerError`] reason text is for logs and carries no secrets.

use crate::capability::{check_enforceable, Enforces, Granted};
use std::time::Instant;

pub use chela_context::WorkerResult;

/// A dispatch's public identifier: 128 random bits as 32 lowercase hex characters. Non-secret,
/// and never derived from a lease token.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DispatchId(String);

impl DispatchId {
    /// Mint an id from the OS random source.
    ///
    /// # Errors
    /// [`WorkerError::Spec`] naming the random-source failure — fail closed, never an all-zero
    /// or partial id.
    pub fn try_mint() -> Result<Self, WorkerError> {
        Self::try_mint_with(|bytes| getrandom::fill(bytes).map_err(|e| e.to_string()))
    }

    /// The seam [`Self::try_mint`] fills its 16 bytes through.
    fn try_mint_with(
        fill: impl FnOnce(&mut [u8]) -> Result<(), String>,
    ) -> Result<Self, WorkerError> {
        let mut bytes = [0u8; 16];
        fill(&mut bytes)
            .map_err(|e| WorkerError::Spec(format!("dispatch id random source failed: {e}")))?;
        let mut hex = String::with_capacity(32);
        for byte in bytes {
            hex.push_str(&format!("{byte:02x}"));
        }
        Ok(Self(hex))
    }

    /// Mint an id, panicking with the source's error when the OS random source fails.
    ///
    /// # Panics
    /// On random-source failure (see [`Self::try_mint`]).
    #[must_use]
    pub fn mint() -> Self {
        Self::try_mint().unwrap_or_else(|e| panic!("mint: {e}"))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for DispatchId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// One dispatched job: the task attempt it runs, its dispatch id, and the plain-text spec JSON.
/// It holds no lease token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub task_id: i64,
    pub attempt: i64,
    pub dispatch_id: DispatchId,
    pub spec_json: String,
    pub irreversible_grant: Option<IrreversibleGrant>,
}

pub const IRREVERSIBLE_GRANT_ENV: &str = "CHELA_IRREVERSIBLE_GRANT";

/// The call id is not secret. Replay protection is ledger consumption plus a take-once slot.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IrreversibleGrant {
    pub v: u8,
    pub call_id: String,
    pub tool: String,
    pub action: String,
    pub sha256: String,
}

impl IrreversibleGrant {
    #[must_use]
    pub fn render(&self) -> String {
        serde_json::to_string(self).expect("grant contains only JSON primitives")
    }

    pub(crate) fn read(parent: Option<&std::ffi::OsStr>, encoded: Option<&str>) -> Option<Self> {
        let parent = parent?.to_str()?;
        let grant: Self = serde_json::from_str(encoded?).ok()?;
        (parent.starts_with(LEDGER_CALL_ID_PREFIX)
            && grant.v == 1
            && grant.call_id == parent
            && valid_command_digest(&grant.sha256))
        .then_some(grant)
    }
}

#[must_use]
pub fn valid_command_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Prefix shared by ledger dispatch call IDs and their consumers.
pub const LEDGER_CALL_ID_PREFIX: &str = "ledger-";

impl Job {
    /// The ledger call id for this dispatch: `ledger-<task_id>-<dispatch_id>`.
    #[must_use]
    pub fn call_id(&self) -> String {
        format!(
            "{LEDGER_CALL_ID_PREFIX}{}-{}",
            self.task_id, self.dispatch_id
        )
    }
}

/// A non-blocking liveness probe's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liveness {
    Alive { progressed: bool },
    Exited,
}

/// The result of [`Worker::collect`].
// The contract (X3) returns `WorkerResult` inline; boxing it would change the API P3-c2 and P4
// implement against, and one terminal answer per handle never sits in a hot collection.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum Collected {
    /// The worker has not exited yet (or has not produced a terminal answer yet).
    NotReady,
    /// The one result for this handle.
    Result(WorkerResult),
    /// The worker exited with no result (crash or lost transport); `reason` carries no secrets.
    Lost { reason: String },
    /// A terminal answer (`Result` or `Lost`) was already taken for this handle.
    AlreadyTaken,
}

/// What [`Worker::nudge`] did (P6-e).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NudgeOutcome {
    /// The nudge was delivered to the running worker.
    Delivered,
    /// The worker cannot accept nudges (the default).
    Unsupported,
    /// The nudge could not be delivered; `reason` is worker-supplied and is never
    /// persisted to the ledger (only the closed `failed` outcome token is recorded).
    Failed(String),
}

/// Context for one [`Worker::nudge`] call: the task, its dispatch, the one-based nudge
/// number `n` and how long the worker has been stalled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NudgeCtx {
    pub task_id: i64,
    pub dispatch_id: DispatchId,
    pub n: u32,
    pub stalled_ms: u64,
}

/// A dispatch, cancel, or lost-worker failure; the reason text is for logs and carries no
/// secrets.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerError {
    Spawn(String),
    Spec(String),
    Lost(String),
    Cancel(String),
}

impl std::fmt::Display for WorkerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(reason) => write!(f, "spawn failed: {reason:?}"),
            Self::Spec(reason) => write!(f, "spec error: {reason:?}"),
            Self::Lost(reason) => write!(f, "worker lost: {reason:?}"),
            Self::Cancel(reason) => write!(f, "cancel failed: {reason:?}"),
        }
    }
}

impl std::error::Error for WorkerError {}

/// One job runner. Implemented outside this crate (see `tests/worker_external_impl.rs`).
pub trait Worker: Send {
    /// The implementor's own handle type; opaque to the supervisor.
    type Handle: Send;

    /// Short name of the transport or worker kind.
    fn kind(&self) -> &'static str;

    /// The capability dimensions this worker can enforce on a dispatched [`Granted`]. A
    /// grant needing a dimension this worker lacks is refused by the supervisor before
    /// spawn (chela#43 P4-a, X4). Required, never defaulted: a new transport must decide
    /// explicitly.
    fn enforces(&self) -> Enforces;

    /// Admission before dispatch (chela#43 P4-c2). The supervisor asks this after the
    /// ceiling admitted the request and before `ledger.start`, `dispatch_started` or
    /// `dispatch`. Default: the X4 check — refuse the first dimension the grant needs and
    /// this worker does not enforce (`unenforceable:<what>`), so non-foreign workers are
    /// unchanged. A foreign-child worker (gate-only, enforces nothing) overrides it with
    /// [`Granted::foreign_admissible`]; a refusal drops the grant and refunds its carve.
    fn admit(&self, granted: &Granted) -> Result<(), String> {
        check_enforceable(granted.needs(), self.enforces())
            .map_err(|what| format!("unenforceable:{what}"))
    }

    /// Start `job`, consuming `grant` so it cannot back a second dispatch.
    ///
    /// A dispatch consumes the [`Granted`] grant, so it cannot be used twice:
    /// ```compile_fail
    /// use chela_kernel::worker::{Job, Worker};
    /// fn twice(w: &mut impl Worker, j: &Job, g: chela_kernel::capability::Granted) {
    ///     let _ = w.dispatch(j, g);
    ///     let _ = w.dispatch(j, g);
    /// }
    /// ```
    /// Positive twin — one grant, one dispatch:
    /// ```no_run
    /// use chela_kernel::worker::{Job, Worker};
    /// fn once(w: &mut impl Worker, j: &Job, g: chela_kernel::capability::Granted) {
    ///     let _ = w.dispatch(j, g);
    /// }
    /// ```
    ///
    /// # Errors
    /// The kind-specific failure ([`WorkerError::Spawn`], [`WorkerError::Spec`], ...), with a
    /// reason that carries no secrets.
    fn dispatch(&mut self, job: &Job, grant: Granted) -> Result<Self::Handle, WorkerError>;

    /// Non-blocking liveness probe; `Exited` is sticky once reported.
    fn heartbeat(&mut self, h: &Self::Handle) -> Liveness;

    /// Ask the worker to stop; idempotent — a repeat on an already-stopped handle is `Ok`.
    ///
    /// # Errors
    /// [`WorkerError::Cancel`] when the stop signal could not be sent.
    fn cancel(&mut self, h: &Self::Handle) -> Result<(), WorkerError>;

    /// Take the handle's one terminal answer; [`Collected::NotReady`] before exit,
    /// [`Collected::AlreadyTaken`] after the terminal answer was taken once.
    fn collect(&mut self, h: &Self::Handle) -> Collected;

    /// Ask a running worker to make progress (P6-e). Non-blocking and best effort; the
    /// default reports [`NudgeOutcome::Unsupported`] so existing implementors keep
    /// compiling.
    fn nudge(&mut self, _h: &Self::Handle, _ctx: &NudgeCtx) -> NudgeOutcome {
        NudgeOutcome::Unsupported
    }
}

/// The monotonic clock seam for cadence timers.
pub trait CadenceClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Production clock: monotonic milliseconds since this clock's construction instant.
#[derive(Debug)]
pub struct InstantClock {
    start: Instant,
}

impl InstantClock {
    #[must_use]
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for InstantClock {
    fn default() -> Self {
        Self::new()
    }
}

impl CadenceClock for InstantClock {
    fn now_ms(&self) -> u64 {
        elapsed_ms(self.start, Instant::now())
    }
}

/// Milliseconds from `start` to `now`, saturating: an earlier `now` reads 0, so the result
/// never wraps backwards.
fn elapsed_ms(start: Instant, now: Instant) -> u64 {
    u64::try_from(now.saturating_duration_since(start).as_millis()).unwrap_or(u64::MAX)
}

#[cfg(any(test, feature = "test-hooks"))]
mod fake {
    use super::{
        CadenceClock, Collected, DispatchId, Job, Liveness, NudgeCtx, NudgeOutcome, Worker,
        WorkerError, WorkerResult,
    };
    use crate::capability::{Enforces, Granted};
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::atomic::{AtomicU64, Ordering};

    /// The scripted terminal answer of one fake dispatch.
    #[derive(Debug, Clone)]
    pub enum FakeOutcome {
        Result(Box<WorkerResult>),
        Lost(String),
    }

    /// One dispatch's script: liveness steps (the last one repeats `Exited` stickily, and an
    /// exhausted script is `Exited`), then the terminal outcome; `cancel_fails` makes the
    /// first `cancel` return [`WorkerError::Cancel`].
    #[derive(Debug, Clone)]
    pub struct FakeDispatch {
        pub liveness: Vec<Liveness>,
        pub outcome: FakeOutcome,
        pub cancel_fails: bool,
    }

    impl FakeDispatch {
        #[must_use]
        pub fn result(liveness: &[Liveness], result: WorkerResult) -> Self {
            Self {
                liveness: liveness.to_vec(),
                outcome: FakeOutcome::Result(Box::new(result)),
                cancel_fails: false,
            }
        }

        #[must_use]
        pub fn lost(liveness: &[Liveness], reason: &str) -> Self {
            Self {
                liveness: liveness.to_vec(),
                outcome: FakeOutcome::Lost(reason.to_owned()),
                cancel_fails: false,
            }
        }

        #[must_use]
        pub fn cancel_fails(mut self) -> Self {
            self.cancel_fails = true;
            self
        }
    }

    /// A recorded call on [`FakeWorker`], in order.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum FakeCall {
        Dispatch {
            call_id: String,
        },
        Heartbeat {
            handle: u64,
        },
        Cancel {
            handle: u64,
        },
        Collect {
            handle: u64,
        },
        Nudge {
            handle: u64,
            task_id: i64,
            dispatch_id: DispatchId,
            n: u32,
            stalled_ms: u64,
        },
    }

    /// The fake's handle: the dispatch ordinal.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct FakeHandle(u64);

    impl FakeHandle {
        #[must_use]
        pub fn id(self) -> u64 {
            self.0
        }
    }

    #[derive(Debug)]
    struct FakeState {
        script: FakeDispatch,
        step: usize,
        exited: bool,
        taken: bool,
        cancels_sent: u32,
    }

    /// A scriptable [`Worker`] for tests: per-dispatch liveness script then a result (or
    /// `Lost`), a one-shot `dispatch` failure, and a recorded call log. It enforces X3:
    /// `collect` is `NotReady` before `Exited`, returns the terminal answer once, then
    /// `AlreadyTaken`.
    #[derive(Debug)]
    pub struct FakeWorker {
        kind: &'static str,
        /// What this fake claims to enforce; default [`Enforces::ALL`] so tests that do not
        /// model a weak worker behave as on main.
        enforces: Enforces,
        scripts: VecDeque<FakeDispatch>,
        fail_dispatch: Option<WorkerError>,
        nudge_outcome: NudgeOutcome,
        next_handle: u64,
        states: BTreeMap<u64, FakeState>,
        calls: Vec<FakeCall>,
    }

    impl FakeWorker {
        #[must_use]
        pub fn new(kind: &'static str) -> Self {
            Self {
                kind,
                enforces: Enforces::ALL,
                scripts: VecDeque::new(),
                fail_dispatch: None,
                nudge_outcome: NudgeOutcome::Unsupported,
                next_handle: 0,
                states: BTreeMap::new(),
                calls: Vec::new(),
            }
        }

        /// Make this fake model a worker with a weaker (or no) enforcement contract.
        #[must_use]
        pub fn with_enforces(mut self, enforces: Enforces) -> Self {
            self.enforces = enforces;
            self
        }

        /// Queue the script for the next dispatch.
        #[must_use]
        pub fn script(mut self, script: FakeDispatch) -> Self {
            self.scripts.push_back(script);
            self
        }

        /// Make the next `dispatch` fail with `err` (one shot).
        #[must_use]
        pub fn fail_dispatch(mut self, err: WorkerError) -> Self {
            self.fail_dispatch = Some(err);
            self
        }

        /// Script the result every `nudge` call returns (default [`NudgeOutcome::Unsupported`]).
        #[must_use]
        pub fn with_nudge_outcome(mut self, outcome: NudgeOutcome) -> Self {
            self.nudge_outcome = outcome;
            self
        }

        /// Every call recorded so far, in order.
        #[must_use]
        pub fn calls(&self) -> &[FakeCall] {
            &self.calls
        }

        /// Effective cancels reaching the fake for `h` (at most one: repeats are idempotent).
        #[must_use]
        pub fn cancels_sent(&self, h: &FakeHandle) -> u32 {
            self.states.get(&h.0).map_or(0, |s| s.cancels_sent)
        }

        fn state(&mut self, h: &FakeHandle) -> &mut FakeState {
            self.states
                .get_mut(&h.0)
                .expect("FakeWorker: unknown handle")
        }
    }

    impl Worker for FakeWorker {
        type Handle = FakeHandle;

        fn kind(&self) -> &'static str {
            self.kind
        }

        fn enforces(&self) -> Enforces {
            self.enforces
        }

        fn dispatch(&mut self, job: &Job, grant: Granted) -> Result<FakeHandle, WorkerError> {
            let _grant = grant; // consumed: one grant backs one dispatch
            self.calls.push(FakeCall::Dispatch {
                call_id: job.call_id(),
            });
            if let Some(err) = self.fail_dispatch.take() {
                return Err(err);
            }
            let script = self
                .scripts
                .pop_front()
                .expect("FakeWorker: no dispatch script queued");
            let id = self.next_handle;
            self.next_handle += 1;
            self.states.insert(
                id,
                FakeState {
                    script,
                    step: 0,
                    exited: false,
                    taken: false,
                    cancels_sent: 0,
                },
            );
            Ok(FakeHandle(id))
        }

        fn heartbeat(&mut self, h: &FakeHandle) -> Liveness {
            self.calls.push(FakeCall::Heartbeat { handle: h.0 });
            let s = self.state(h);
            if s.exited {
                return Liveness::Exited;
            }
            let next = s.script.liveness.get(s.step).copied();
            s.step += 1;
            match next {
                Some(Liveness::Alive { progressed }) => Liveness::Alive { progressed },
                Some(Liveness::Exited) | None => {
                    s.exited = true;
                    Liveness::Exited
                }
            }
        }

        fn cancel(&mut self, h: &FakeHandle) -> Result<(), WorkerError> {
            self.calls.push(FakeCall::Cancel { handle: h.0 });
            let s = self.state(h);
            if s.exited || s.cancels_sent > 0 {
                return Ok(());
            }
            if s.script.cancel_fails {
                return Err(WorkerError::Cancel("fake cancel send failed".into()));
            }
            s.cancels_sent += 1;
            Ok(())
        }

        fn collect(&mut self, h: &FakeHandle) -> Collected {
            self.calls.push(FakeCall::Collect { handle: h.0 });
            let s = self.state(h);
            if !s.exited {
                return Collected::NotReady;
            }
            if s.taken {
                return Collected::AlreadyTaken;
            }
            s.taken = true;
            match &s.script.outcome {
                FakeOutcome::Result(r) => Collected::Result((**r).clone()),
                FakeOutcome::Lost(reason) => Collected::Lost {
                    reason: reason.clone(),
                },
            }
        }

        fn nudge(&mut self, h: &FakeHandle, ctx: &NudgeCtx) -> NudgeOutcome {
            assert!(self.states.contains_key(&h.0), "FakeWorker: unknown handle");
            self.calls.push(FakeCall::Nudge {
                handle: h.0,
                task_id: ctx.task_id,
                dispatch_id: ctx.dispatch_id.clone(),
                n: ctx.n,
                stalled_ms: ctx.stalled_ms,
            });
            self.nudge_outcome.clone()
        }
    }

    /// A settable [`CadenceClock`] for tests.
    #[derive(Debug, Default)]
    pub struct FakeCadence {
        now_ms: AtomicU64,
    }

    impl FakeCadence {
        #[must_use]
        pub fn new(start_ms: u64) -> Self {
            Self {
                now_ms: AtomicU64::new(start_ms),
            }
        }

        pub fn advance(&self, ms: u64) {
            self.now_ms.fetch_add(ms, Ordering::Relaxed);
        }

        /// Moves the clock to `ms`. Panics if that is earlier than now (157-160.3a): the
        /// monotonic clock this stands in for never runs backwards. An equal time is allowed.
        pub fn set(&self, ms: u64) {
            let now = self.now_ms.load(Ordering::Relaxed);
            assert!(
                ms >= now,
                "FakeCadence::set: time would move backwards ({now} ms -> {ms} ms)"
            );
            self.now_ms.store(ms, Ordering::Relaxed);
        }
    }

    impl CadenceClock for FakeCadence {
        fn now_ms(&self) -> u64 {
            self.now_ms.load(Ordering::Relaxed)
        }
    }
}

#[cfg(any(test, feature = "test-hooks"))]
pub use fake::{FakeCadence, FakeCall, FakeDispatch, FakeHandle, FakeOutcome, FakeWorker};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{Capabilities, Ceiling, PolicyLevel, Request};
    use chela_context::worker_result::{CostSummary, WORKER_RESULT_SCHEMA};
    use chela_context::WorkerStatus;
    use std::collections::{BTreeSet, HashSet};
    use std::time::Duration;

    /// chela#240: the policy scrub removes exactly the variable the supervisor sets.
    #[test]
    fn p240_grant_env_literal_matches_policy_scrub() {
        assert_eq!(
            IRREVERSIBLE_GRANT_ENV,
            chela_policy::child_env::IRREVERSIBLE_GRANT_ENV
        );
    }

    /// chela#240: the child reads a grant only when its digest is lowercase 64-hex.
    #[test]
    fn p240_grant_read_refuses_malformed_digest() {
        let read = |sha256: &str| {
            let grant = IrreversibleGrant {
                v: 1,
                call_id: "ledger-1-d".into(),
                tool: "bash".into(),
                action: "git_push".into(),
                sha256: sha256.into(),
            };
            IrreversibleGrant::read(Some("ledger-1-d".as_ref()), Some(&grant.render()))
        };
        assert!(read(&"A".repeat(64)).is_none(), "upper-case digest");
        assert!(read(&"a".repeat(63)).is_none(), "short digest");
        assert!(
            read(&"a".repeat(64)).is_some(),
            "control: a valid digest reads"
        );
    }

    fn sample_result(summary: &str) -> WorkerResult {
        WorkerResult {
            schema: WORKER_RESULT_SCHEMA,
            task_id: "task-1".into(),
            session_id: None,
            status: WorkerStatus::Completed,
            exit_reason: "done".into(),
            exit_code: 0,
            summary: summary.into(),
            artifacts: Vec::new(),
            decisions: Vec::new(),
            irreversible_requests: Vec::new(),
            pending: Vec::new(),
            git: None,
            chain_depth: 0,
            context_pct_at_exit: 0,
            cost: CostSummary::ZERO,
            duration_secs: 0.0,
            truncated: false,
            persisted: false,
        }
    }

    fn job(task_id: i64) -> Job {
        Job {
            task_id,
            attempt: 1,
            dispatch_id: DispatchId::mint(),
            spec_json: r#"{"task":1}"#.into(),
            irreversible_grant: None,
        }
    }

    fn granted() -> Granted {
        let caps = Capabilities {
            tools: BTreeSet::new(),
            policy: PolicyLevel::AllowAll,
            policy_explicit: true,
            profile: None,
            trusted_paths: Vec::new(),
            task_state_root: None,
            ping_reply_root: None,
            sandbox: None,
            gh_flags: Vec::new(),
            tmux_flags: Vec::new(),
            approval_tools: BTreeSet::new(),
            attended: false,
            subscription_auth: false,
            session_id: None,
        };
        Ceiling::new(caps, str::to_owned)
            .admit(&Request::default())
            .expect("admit a default request")
    }

    #[test]
    fn dispatch_id_is_32_lower_hex_and_unique() {
        let mut seen = HashSet::new();
        for _ in 0..1000 {
            let id = DispatchId::mint();
            let s = id.as_str().to_owned();
            assert_eq!(s.len(), 32, "{s}");
            assert!(
                s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{s}"
            );
            assert_eq!(id.to_string(), s);
            assert!(seen.insert(id), "duplicate dispatch id {s}");
        }
    }

    #[test]
    fn dispatch_id_try_mint_fails_closed_on_random_source_error() {
        let err = DispatchId::try_mint_with(|_| Err("no entropy".into())).unwrap_err();
        assert!(
            matches!(&err, WorkerError::Spec(r) if r.contains("no entropy")),
            "{err:?}"
        );
        assert!(err.to_string().contains("no entropy"));
        let ok = DispatchId::try_mint_with(|bytes| {
            bytes.fill(0xab);
            Ok(())
        })
        .expect("seam fill succeeds");
        assert_eq!(ok.as_str(), "ab".repeat(16));
    }

    #[test]
    fn call_id_format() {
        let mut j = job(42);
        j.dispatch_id = DispatchId::try_mint_with(|bytes| {
            bytes.fill(0x0f);
            Ok(())
        })
        .expect("seam fill succeeds");
        assert_eq!(j.call_id(), format!("ledger-42-{}", "0f".repeat(16)));
    }

    #[test]
    fn fake_collect_none_before_exit() {
        let mut w = FakeWorker::new("fake").script(FakeDispatch::result(
            &[Liveness::Alive { progressed: false }],
            sample_result("ok"),
        ));
        let h = w.dispatch(&job(1), granted()).expect("dispatch");
        assert_eq!(w.heartbeat(&h), Liveness::Alive { progressed: false });
        assert_eq!(w.collect(&h), Collected::NotReady);
    }

    #[test]
    fn fake_collect_once_after_exit() {
        let mut w = FakeWorker::new("fake").script(FakeDispatch::result(
            &[Liveness::Alive { progressed: true }],
            sample_result("ok"),
        ));
        let h = w.dispatch(&job(1), granted()).expect("dispatch");
        assert_eq!(w.heartbeat(&h), Liveness::Alive { progressed: true });
        assert_eq!(w.heartbeat(&h), Liveness::Exited);
        assert_eq!(w.collect(&h), Collected::Result(sample_result("ok")));
        assert_eq!(w.collect(&h), Collected::AlreadyTaken);
        // Exited is sticky.
        assert_eq!(w.heartbeat(&h), Liveness::Exited);
    }

    #[test]
    fn fake_lost_script_returns_lost_once() {
        let mut w =
            FakeWorker::new("fake").script(FakeDispatch::lost(&[Liveness::Exited], "crashed"));
        let h = w.dispatch(&job(1), granted()).expect("dispatch");
        assert_eq!(w.heartbeat(&h), Liveness::Exited);
        assert_eq!(
            w.collect(&h),
            Collected::Lost {
                reason: "crashed".into()
            }
        );
        assert_eq!(w.collect(&h), Collected::AlreadyTaken);
    }

    #[test]
    fn fake_cancel_is_idempotent() {
        let mut w = FakeWorker::new("fake").script(FakeDispatch::result(&[], sample_result("ok")));
        let h = w.dispatch(&job(1), granted()).expect("dispatch");
        assert_eq!(w.cancel(&h), Ok(()));
        assert_eq!(w.cancel(&h), Ok(()));
        assert_eq!(w.cancels_sent(&h), 1);
        let cancels: Vec<_> = w
            .calls()
            .iter()
            .filter(|c| matches!(c, FakeCall::Cancel { .. }))
            .collect();
        assert_eq!(cancels.len(), 2);
    }

    #[test]
    fn fake_cancel_error_propagates_and_repeat_after_stop_is_ok() {
        let mut w = FakeWorker::new("fake")
            .script(FakeDispatch::result(&[], sample_result("ok")).cancel_fails());
        let h = w.dispatch(&job(1), granted()).expect("dispatch");
        let err = w.cancel(&h).unwrap_err();
        assert!(
            matches!(&err, WorkerError::Cancel(r) if r.contains("fake cancel")),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!("cancel failed: {:?}", "fake cancel send failed")
        );
        assert_eq!(w.cancels_sent(&h), 0);
    }

    #[test]
    fn fake_cancel_repeat_after_exit_is_ok() {
        let mut w = FakeWorker::new("fake")
            .script(FakeDispatch::result(&[], sample_result("ok")).cancel_fails());
        let h = w.dispatch(&job(1), granted()).expect("dispatch");
        assert_eq!(w.heartbeat(&h), Liveness::Exited);
        assert_eq!(w.cancel(&h), Ok(()));
        assert_eq!(w.cancel(&h), Ok(()));
    }

    #[test]
    fn fake_dispatch_error_preserves_kind() {
        let err = WorkerError::Spawn("exec failed".into());
        let mut w = FakeWorker::new("fake").fail_dispatch(err.clone());
        let j = job(1);
        assert_eq!(w.dispatch(&j, granted()), Err(err.clone()));
        assert_eq!(
            w.calls(),
            [FakeCall::Dispatch {
                call_id: j.call_id()
            }]
        );
        // The failure is one-shot: the next dispatch takes a queued script.
        let mut w = w.script(FakeDispatch::result(&[], sample_result("ok")));
        let h = w
            .dispatch(&j, granted())
            .expect("dispatch after one-shot failure");
        assert_eq!(w.heartbeat(&h), Liveness::Exited);
    }

    #[test]
    fn fake_records_calls_in_order() {
        let mut w = FakeWorker::new("fake").script(FakeDispatch::result(&[], sample_result("ok")));
        let j = job(9);
        let h = w.dispatch(&j, granted()).expect("dispatch");
        assert_eq!(w.kind(), "fake");
        w.heartbeat(&h);
        let _ = w.collect(&h);
        let _ = w.cancel(&h);
        let id = h.id();
        assert_eq!(
            w.calls(),
            [
                FakeCall::Dispatch {
                    call_id: j.call_id()
                },
                FakeCall::Heartbeat { handle: id },
                FakeCall::Collect { handle: id },
                FakeCall::Cancel { handle: id },
            ]
        );
    }

    #[test]
    fn instant_clock_is_monotonic() {
        // Drive the clock arithmetic with synthetic instants, spanning sub-ms, past the
        // u32-ms wrap (~49.7 days) and far beyond, so a narrowing/wrapping bug is caught.
        let start = Instant::now();
        let offsets_ms: [u64; 9] = [
            0,
            1,
            999,
            1_000,
            86_400_000,
            u64::from(u32::MAX) - 1,
            u64::from(u32::MAX),
            u64::from(u32::MAX) + 1,
            10 * u64::from(u32::MAX),
        ];
        let mut prev = 0;
        for off in offsets_ms {
            let now = start + Duration::from_millis(off);
            let got = elapsed_ms(start, now);
            assert_eq!(got, off, "elapsed must equal the offset");
            assert!(got >= prev, "{got} < {prev}");
            prev = got;
        }
        // A reading before `start` must clamp to 0, never wrap or panic.
        let later = start + Duration::from_millis(50);
        assert_eq!(elapsed_ms(later, start), 0);
        // The real clock stays monotonic and Default constructs.
        let clock = InstantClock::new();
        let mut prev = 0;
        for _ in 0..1000 {
            let now = clock.now_ms();
            assert!(now >= prev, "{now} < {prev}");
            prev = now;
        }
        let _ = InstantClock::default().now_ms();
        // The real clock advances: swapped `elapsed_ms` arguments would read 0 forever.
        std::thread::sleep(Duration::from_millis(5));
        assert!(clock.now_ms() >= 1, "the real clock did not advance");
    }

    #[test]
    fn fake_cadence_reads_advance_and_set() {
        let clock = FakeCadence::new(100);
        assert_eq!(clock.now_ms(), 100);
        clock.advance(25);
        assert_eq!(clock.now_ms(), 125);
        clock.set(125);
        assert_eq!(clock.now_ms(), 125, "an equal set is allowed");
        clock.set(500);
        assert_eq!(clock.now_ms(), 500);
    }

    /// 157-160.3a: a fake clock never runs backwards, as the monotonic clock it stands in
    /// for cannot.
    #[test]
    #[should_panic(expected = "FakeCadence::set: time would move backwards (125 ms -> 5 ms)")]
    fn fake_cadence_set_backwards_panics() {
        let clock = FakeCadence::new(100);
        clock.advance(25);
        clock.set(5);
    }

    /// 157-160.3a boundary: even a 1 ms rewind panics.
    #[test]
    #[should_panic(expected = "FakeCadence::set: time would move backwards (125 ms -> 124 ms)")]
    fn fake_cadence_set_one_ms_back_panics() {
        let clock = FakeCadence::new(125);
        clock.set(124);
    }

    #[test]
    fn clock_seams_are_send_and_sync() {
        fn assert_clock<T: CadenceClock + Send + Sync>() {}
        assert_clock::<InstantClock>();
        assert_clock::<FakeCadence>();
        fn assert_worker_send<T: Worker + Send>() {}
        assert_worker_send::<FakeWorker>();
    }
}
