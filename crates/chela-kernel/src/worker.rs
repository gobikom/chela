//! Worker contract (chela#1388 P3-c1, invariant X3): one dispatch, one grant, one result.
//!
//! A [`Worker::dispatch`] consumes its [`Granted`] by value, so a grant authorises one
//! dispatch (a second use does not compile). [`Worker::collect`] yields `Some(result)` at
//! most once per handle and only after [`Worker::heartbeat`] reported
//! [`Liveness::Exited`]. A [`Job`] has no lease-token field or method.

use std::fmt;
use std::time::Instant;

use chela_context::WorkerResult;

use crate::capability::Granted;

/// Dispatch identity (R1 §4): 128 random bits as 32 lowercase hex chars. Non-secret, never
/// derived from the lease token.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DispatchId(String);

impl DispatchId {
    /// Mint from the OS random source; fails closed (a clear panic) on a read error or
    /// all-zero entropy, never an all-zero id.
    #[must_use]
    pub fn mint() -> Self {
        Self::mint_with(fill_os_random)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn mint_with(fill: impl FnOnce(&mut [u8; 16]) -> std::io::Result<()>) -> Self {
        let mut bytes = [0u8; 16];
        if let Err(e) = fill(&mut bytes) {
            panic!("chela: DispatchId random source failed: {e}");
        }
        if bytes == [0u8; 16] {
            panic!("chela: DispatchId random source returned all zeros; refusing an all-zero id");
        }
        Self::from_bytes(bytes)
    }

    fn from_bytes(bytes: [u8; 16]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut hex = String::with_capacity(32);
        for b in bytes {
            hex.push(char::from(HEX[usize::from(b >> 4)]));
            hex.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        Self(hex)
    }
}

impl fmt::Display for DispatchId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(unix)]
fn fill_os_random(buf: &mut [u8; 16]) -> std::io::Result<()> {
    use std::io::Read as _;
    std::fs::File::open("/dev/urandom")?.read_exact(buf)
}

#[cfg(not(unix))]
fn fill_os_random(_buf: &mut [u8; 16]) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "no OS random source on this platform",
    ))
}

/// One unit of work for a [`Worker`]: the ledger row's identity and spec plus the minted
/// [`DispatchId`]. No lease token: the supervisor keeps it, and a `Job` cannot reach it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub task_id: i64,
    pub attempt: i64,
    pub dispatch_id: DispatchId,
    pub spec_json: String,
}

impl Job {
    /// The ledger correlation id: `ledger-<task_id>-<dispatch_id>` (R1 §4).
    #[must_use]
    pub fn call_id(&self) -> String {
        format!("ledger-{}-{}", self.task_id, self.dispatch_id)
    }
}

/// A worker's non-blocking liveness answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Liveness {
    Alive { progressed: bool },
    Exited,
}

/// A refused dispatch or a lost worker. `String` reasons are log text and carry no secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkerError {
    Spawn(String),
    Spec(String),
    Lost,
}

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(why) => write!(f, "worker spawn failed: {why}"),
            Self::Spec(why) => write!(f, "worker spec refused: {why}"),
            Self::Lost => f.write_str("worker lost"),
        }
    }
}

impl std::error::Error for WorkerError {}

/// One worker the supervisor can dispatch a job to, probe, cancel and collect. The handle
/// type is the implementor's: anything `Send`.
pub trait Worker: Send {
    type Handle: Send;

    /// A stable worker kind for logs, e.g. `"subagent"` or `"fork"`.
    fn kind(&self) -> &'static str;

    /// Start `job` with `grant`, consuming it: one grant authorises one dispatch, so a
    /// second `dispatch(job, g)` with the same grant does not compile:
    ///
    /// ```compile_fail
    /// use chela_kernel::capability::Granted;
    /// use chela_kernel::worker::{Job, Liveness, Worker, WorkerError};
    /// struct W;
    /// impl Worker for W {
    ///     type Handle = u64;
    ///     fn kind(&self) -> &'static str { "test" }
    ///     fn dispatch(&mut self, _: &Job, _: Granted) -> Result<u64, WorkerError> { Ok(1) }
    ///     fn heartbeat(&mut self, _: &u64) -> Liveness { Liveness::Exited }
    ///     fn cancel(&mut self, _: &u64) {}
    ///     fn collect(&mut self, _: &u64) -> Option<chela_context::WorkerResult> { None }
    /// }
    /// fn twice(w: &mut W, job: &Job, g: Granted) { let _ = w.dispatch(job, g); let _ = w.dispatch(job, g); }
    /// ```
    ///
    /// Positive twin: one grant, one dispatch.
    ///
    /// ```
    /// use chela_kernel::capability::Granted;
    /// use chela_kernel::worker::{Job, Liveness, Worker, WorkerError};
    /// struct W;
    /// impl Worker for W {
    ///     type Handle = u64;
    ///     fn kind(&self) -> &'static str { "test" }
    ///     fn dispatch(&mut self, _: &Job, _: Granted) -> Result<u64, WorkerError> { Ok(1) }
    ///     fn heartbeat(&mut self, _: &u64) -> Liveness { Liveness::Exited }
    ///     fn cancel(&mut self, _: &u64) {}
    ///     fn collect(&mut self, _: &u64) -> Option<chela_context::WorkerResult> { None }
    /// }
    /// fn once(w: &mut W, job: &Job, g: Granted) { let _ = w.dispatch(job, g); }
    /// ```
    ///
    /// `Err` creates no handle; the error kind is preserved.
    fn dispatch(&mut self, job: &Job, grant: Granted) -> Result<Self::Handle, WorkerError>;

    /// Probe liveness without blocking.
    fn heartbeat(&mut self, h: &Self::Handle) -> Liveness;

    /// Ask the worker to stop. Idempotent; returns once the signal is sent.
    fn cancel(&mut self, h: &Self::Handle);

    /// `Some` at most once per handle, only after [`Self::heartbeat`] returned
    /// [`Liveness::Exited`]; `None` before that and on every later call (X3).
    fn collect(&mut self, h: &Self::Handle) -> Option<WorkerResult>;
}

/// Monotonic millisecond clock for a driver's heartbeat cadence (R1 §6).
pub trait CadenceClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Production [`CadenceClock`] over [`Instant`]: milliseconds since construction.
#[derive(Clone, Copy, Debug)]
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
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

#[cfg(any(test, feature = "test-hooks"))]
mod fake {
    use std::collections::{HashMap, VecDeque};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{CadenceClock, DispatchId, Granted, Job, Liveness, Worker, WorkerError};
    use chela_context::WorkerResult;

    /// One dispatch's script for a [`FakeWorker`]: `heartbeat` answers `steps` in order (the
    /// last repeats), then `collect` yields `result` once after `Exited`.
    #[derive(Clone, Debug)]
    pub struct FakeScript {
        steps: Vec<Liveness>,
        result: Option<WorkerResult>,
        dispatch_error: Option<WorkerError>,
    }

    impl FakeScript {
        #[must_use]
        pub fn new(steps: impl IntoIterator<Item = Liveness>, result: WorkerResult) -> Self {
            Self {
                steps: steps.into_iter().collect(),
                result: Some(result),
                dispatch_error: None,
            }
        }

        /// A script whose `dispatch` returns `err` and creates no handle.
        #[must_use]
        pub fn fail_dispatch(err: WorkerError) -> Self {
            Self {
                steps: Vec::new(),
                result: None,
                dispatch_error: Some(err),
            }
        }
    }

    /// A recorded call on a [`FakeWorker`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum FakeCall {
        /// `handle` is `None` when the scripted dispatch error was returned.
        Dispatch {
            dispatch_id: DispatchId,
            handle: Option<u64>,
        },
        Heartbeat {
            handle: u64,
            liveness: Liveness,
        },
        /// `effective` is false on repeats: cancel is idempotent.
        Cancel {
            handle: u64,
            effective: bool,
        },
        Collect {
            handle: u64,
            yielded: bool,
        },
    }

    #[derive(Debug)]
    struct FakeSlot {
        steps: Vec<Liveness>,
        step: usize,
        result: Option<WorkerResult>,
        exited: bool,
        cancelled: bool,
    }

    /// Scripted [`Worker`] for tests: one [`FakeScript`] per dispatch, every call recorded
    /// for order/count assertions, and the X3 contract enforced.
    #[derive(Debug, Default)]
    pub struct FakeWorker {
        scripts: VecDeque<FakeScript>,
        slots: HashMap<u64, FakeSlot>,
        next_handle: u64,
        calls: Vec<FakeCall>,
    }

    impl FakeWorker {
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Queue `script` for the next `dispatch`.
        pub fn push_script(&mut self, script: FakeScript) {
            self.scripts.push_back(script);
        }

        /// Every recorded call, in order.
        #[must_use]
        pub fn calls(&self) -> &[FakeCall] {
            &self.calls
        }
    }

    impl Worker for FakeWorker {
        type Handle = u64;

        fn kind(&self) -> &'static str {
            "fake"
        }

        fn dispatch(&mut self, job: &Job, _grant: Granted) -> Result<u64, WorkerError> {
            let script = self
                .scripts
                .pop_front()
                .expect("FakeWorker: dispatch with no scripted entry");
            if let Some(error) = script.dispatch_error {
                self.calls.push(FakeCall::Dispatch {
                    dispatch_id: job.dispatch_id.clone(),
                    handle: None,
                });
                return Err(error);
            }
            let handle = self.next_handle;
            self.next_handle += 1;
            self.slots.insert(
                handle,
                FakeSlot {
                    steps: script.steps,
                    step: 0,
                    result: script.result,
                    exited: false,
                    cancelled: false,
                },
            );
            self.calls.push(FakeCall::Dispatch {
                dispatch_id: job.dispatch_id.clone(),
                handle: Some(handle),
            });
            Ok(handle)
        }

        fn heartbeat(&mut self, h: &u64) -> Liveness {
            let slot = self
                .slots
                .get_mut(h)
                .unwrap_or_else(|| panic!("FakeWorker: heartbeat on unknown handle {h}"));
            let i = slot.step.min(slot.steps.len().saturating_sub(1));
            let liveness = *slot
                .steps
                .get(i)
                .unwrap_or_else(|| panic!("FakeWorker: script has no liveness steps"));
            slot.step += 1;
            if liveness == Liveness::Exited {
                slot.exited = true;
            }
            self.calls.push(FakeCall::Heartbeat {
                handle: *h,
                liveness,
            });
            liveness
        }

        fn cancel(&mut self, h: &u64) {
            let slot = self
                .slots
                .get_mut(h)
                .unwrap_or_else(|| panic!("FakeWorker: cancel on unknown handle {h}"));
            let effective = !slot.cancelled;
            slot.cancelled = true;
            self.calls.push(FakeCall::Cancel {
                handle: *h,
                effective,
            });
        }

        fn collect(&mut self, h: &u64) -> Option<WorkerResult> {
            let slot = self
                .slots
                .get_mut(h)
                .unwrap_or_else(|| panic!("FakeWorker: collect on unknown handle {h}"));
            let yielded = if slot.exited {
                slot.result.take()
            } else {
                None
            };
            self.calls.push(FakeCall::Collect {
                handle: *h,
                yielded: yielded.is_some(),
            });
            yielded
        }
    }

    /// Manual [`CadenceClock`] for tests: no sleeps; the test advances it.
    #[derive(Debug, Default)]
    pub struct FakeCadence(AtomicU64);

    impl FakeCadence {
        #[must_use]
        pub fn new(start_ms: u64) -> Self {
            Self(AtomicU64::new(start_ms))
        }

        /// Advance by `delta_ms` (saturating) and return the new value.
        pub fn advance(&self, delta_ms: u64) -> u64 {
            let after = self.0.load(Ordering::SeqCst).saturating_add(delta_ms);
            self.0.store(after, Ordering::SeqCst);
            after
        }

        pub fn set(&self, now_ms: u64) {
            self.0.store(now_ms, Ordering::SeqCst);
        }
    }

    impl CadenceClock for FakeCadence {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }
}

#[cfg(any(test, feature = "test-hooks"))]
pub use fake::{FakeCadence, FakeCall, FakeScript, FakeWorker};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{Capabilities, Ceiling, PolicyLevel, Request};
    use chela_context::worker_result::{CostSummary, WORKER_RESULT_SCHEMA};
    use chela_context::WorkerStatus;
    use std::collections::{BTreeSet, HashSet};

    fn grant() -> Granted {
        let parent = Capabilities {
            tools: BTreeSet::new(),
            policy: PolicyLevel::AllowAll,
            policy_explicit: false,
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
        Ceiling::new(parent, |name| name.to_owned())
            .admit(&Request::default())
            .expect("an inherit request is admitted")
    }

    fn job(task_id: i64) -> Job {
        Job {
            task_id,
            attempt: 1,
            dispatch_id: DispatchId::from_bytes([0x5a; 16]),
            spec_json: "{\"kind\":\"subagent\"}".into(),
        }
    }

    fn outcome(summary: &str) -> WorkerResult {
        WorkerResult {
            schema: WORKER_RESULT_SCHEMA,
            task_id: "task".into(),
            session_id: None,
            status: WorkerStatus::Completed,
            exit_reason: "done".into(),
            exit_code: 0,
            summary: summary.into(),
            artifacts: Vec::new(),
            decisions: Vec::new(),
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

    #[test]
    fn fake_collect_none_before_exit() {
        let mut w = FakeWorker::new();
        w.push_script(FakeScript::new(
            [
                Liveness::Alive { progressed: false },
                Liveness::Alive { progressed: true },
                Liveness::Exited,
            ],
            outcome("done"),
        ));
        let h = w.dispatch(&job(1), grant()).expect("dispatch");
        assert!(w.collect(&h).is_none());
        assert_eq!(w.heartbeat(&h), Liveness::Alive { progressed: false });
        assert!(w.collect(&h).is_none());
        assert_eq!(w.heartbeat(&h), Liveness::Alive { progressed: true });
        assert!(w.collect(&h).is_none());
        assert_eq!(w.heartbeat(&h), Liveness::Exited);
        assert_eq!(w.collect(&h).expect("after Exited").summary, "done");
    }

    #[test]
    fn fake_collect_once_after_exit() {
        let mut w = FakeWorker::new();
        w.push_script(FakeScript::new([Liveness::Exited], outcome("once")));
        let h = w.dispatch(&job(2), grant()).expect("dispatch");
        assert!(w.collect(&h).is_none(), "before heartbeat saw Exited");
        assert_eq!(w.heartbeat(&h), Liveness::Exited);
        assert_eq!(
            w.collect(&h).expect("first collect after Exited").summary,
            "once"
        );
        assert!(
            w.collect(&h).is_none(),
            "second collect after Exited is None"
        );
        assert!(w.collect(&h).is_none());
        assert_eq!(w.heartbeat(&h), Liveness::Exited, "Exited is sticky");
    }

    #[test]
    fn fake_cancel_is_idempotent() {
        let mut w = FakeWorker::new();
        w.push_script(FakeScript::new(
            [Liveness::Alive { progressed: true }, Liveness::Exited],
            outcome("c"),
        ));
        let h = w.dispatch(&job(3), grant()).expect("dispatch");
        w.cancel(&h);
        w.cancel(&h);
        let eff: Vec<bool> = w
            .calls()
            .iter()
            .filter_map(|c| match c {
                FakeCall::Cancel { effective, .. } => Some(*effective),
                _ => None,
            })
            .collect();
        assert_eq!(eff, vec![true, false], "one effective cancel");
        assert_eq!(w.heartbeat(&h), Liveness::Alive { progressed: true });
    }

    #[test]
    fn fake_dispatch_error_preserves_kind() {
        let mut w = FakeWorker::new();
        w.push_script(FakeScript::fail_dispatch(WorkerError::Spec("bad".into())));
        w.push_script(FakeScript::fail_dispatch(WorkerError::Spawn("gone".into())));
        w.push_script(FakeScript::new([Liveness::Exited], outcome("third")));
        let j = job(4);
        let err = w.dispatch(&j, grant()).unwrap_err();
        assert_eq!(err, WorkerError::Spec("bad".into()));
        assert_eq!(err.to_string(), "worker spec refused: bad");
        let err = w.dispatch(&j, grant()).unwrap_err();
        assert_eq!(err, WorkerError::Spawn("gone".into()));
        assert_eq!(err.to_string(), "worker spawn failed: gone");
        let handles: Vec<Option<u64>> = w
            .calls()
            .iter()
            .filter_map(|c| match c {
                FakeCall::Dispatch { handle, .. } => Some(*handle),
                _ => None,
            })
            .collect();
        assert_eq!(
            handles,
            vec![None, None],
            "a failed dispatch creates no handle"
        );
        assert_eq!(w.dispatch(&j, grant()).expect("third dispatch"), 0);
    }

    #[test]
    fn fake_cadence_advances_and_sets() {
        let c = FakeCadence::new(100);
        assert_eq!((c.now_ms(), c.advance(25), c.now_ms()), (100, 125, 125));
        c.set(7);
        assert_eq!(c.now_ms(), 7);
        assert_eq!(FakeCadence::default().now_ms(), 0);
    }

    #[test]
    fn instant_clock_is_monotonic_over_1000_reads() {
        let clock = InstantClock::new();
        let mut prev = clock.now_ms();
        for _ in 0..1000 {
            let now = clock.now_ms();
            assert!(now >= prev);
            prev = now;
        }
        let _ = InstantClock::default();
    }

    #[test]
    #[should_panic(expected = "DispatchId random source failed")]
    fn dispatch_id_fails_closed_when_the_random_source_errors() {
        let _ = DispatchId::mint_with(|_| Err(std::io::Error::other("unavailable")));
    }

    #[test]
    #[should_panic(expected = "random source returned all zeros")]
    fn dispatch_id_fails_closed_on_all_zero_entropy() {
        let _ = DispatchId::mint_with(|b| {
            *b = [0u8; 16];
            Ok(())
        });
    }

    #[test]
    fn dispatch_id_is_32_lower_hex_and_unique() {
        let mut seen = HashSet::new();
        for _ in 0..1000 {
            let id = DispatchId::mint();
            let s = id.as_str();
            assert_eq!(s.len(), 32);
            assert!(
                s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{s}"
            );
            assert_ne!(s, "0".repeat(32));
            assert!(seen.insert(id.clone()), "duplicate {s}");
            assert_eq!(id.to_string(), s);
        }
        assert_eq!(seen.len(), 1000);
    }

    #[test]
    fn call_id_format() {
        let id = DispatchId::from_bytes([0xab; 16]);
        assert_eq!(id.as_str(), "ab".repeat(16));
        let j = Job {
            task_id: 42,
            attempt: 3,
            dispatch_id: id,
            spec_json: "{}".into(),
        };
        assert_eq!(j.call_id(), format!("ledger-42-{}", "ab".repeat(16)));
        // The attempt is not part of the correlation id.
        assert_eq!(
            Job {
                attempt: 9,
                ..j.clone()
            }
            .call_id(),
            j.call_id()
        );
    }
}
