//! chela-policy — the v1 policy engine substrate. See design doc §4/§7.
//!
//! [`PolicyEngine`] is the seam `chela_kernel::permissions::PermissionPolicy` (v0
//! allow-all stub) was written to be replaced by, without touching the runtime's
//! call sites. M1a shipped the trait, [`PolicyContext`], and [`AllowAllPolicy`]. M1b
//! (chela#103/chela#24) adds [`HeadlessPolicy`]: structural `bash` capability denial
//! (L1) plus a best-effort credential-negative argument matrix (L2).

pub mod child_env;
pub mod credential_cmd;
pub mod propose;

pub use credential_cmd::CredentialCommandPolicy;
pub use propose::{ApprovalPass, Attendance, ProposalSink, ProposePolicy, PROPOSE_POLICY_ID};

/// chela#68: one definition of "this directory is a repository root". A bare `.git` entry is not
/// enough: an empty directory, a `HEAD`-only directory or a file without a `gitdir:` line is what
/// git itself skips while discovering a repository, so a stray one must not pin the walk.
pub mod repo_root {
    use std::io::{self, Read};
    use std::path::{Path, PathBuf};

    /// `NotFound` is "absent", any other error is the caller's to report.
    fn probe(path: &Path) -> io::Result<Option<std::fs::Metadata>> {
        match std::fs::metadata(path) {
            Ok(meta) => Ok(Some(meta)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn is_dir(path: &Path) -> io::Result<bool> {
        Ok(probe(path)?.is_some_and(|m| m.is_dir()))
    }

    /// True when `dir/.git` is a repository marker: a directory holding `HEAD` plus either
    /// `objects/` and `refs/` or a `commondir` file (a linked-worktree gitdir), or a file whose
    /// first line is `gitdir: <non-empty>`. The gitfile target is deliberately not stat-ed: a
    /// worktree or submodule gitdir may sit outside a sandbox mount namespace.
    ///
    /// # Errors
    /// Any I/O error other than `NotFound` while probing.
    pub fn is_repo_marker(dir: &Path) -> io::Result<bool> {
        let dot_git = dir.join(".git");
        let Some(meta) = probe(&dot_git)? else {
            return Ok(false);
        };
        if meta.is_dir() {
            if probe(&dot_git.join("HEAD"))?.is_none() {
                return Ok(false);
            }
            let layout = is_dir(&dot_git.join("objects"))? && is_dir(&dot_git.join("refs"))?;
            return Ok(layout || probe(&dot_git.join("commondir"))?.is_some());
        }
        if !meta.is_file() {
            return Ok(false);
        }
        let mut head = Vec::new();
        std::fs::File::open(&dot_git)?
            .take(4096)
            .read_to_end(&mut head)?;
        let line = head.split(|b| *b == b'\n').next().unwrap_or_default();
        Ok(std::str::from_utf8(line)
            .ok()
            .and_then(|l| l.strip_prefix("gitdir:"))
            .is_some_and(|rest| !rest.trim().is_empty()))
    }

    /// The nearest ancestor of `start` (itself included) whose `.git` is a repository marker.
    ///
    /// # Errors
    /// The first I/O error [`is_repo_marker`] reports.
    pub fn find_repo_root(start: &Path) -> io::Result<Option<PathBuf>> {
        for dir in start.ancestors() {
            if is_repo_marker(dir)? {
                return Ok(Some(dir.to_path_buf()));
            }
        }
        Ok(None)
    }
}

// chela#1178 T4 PR-3: the Windows job object behind `process_registry`.
#[cfg(unix)]
mod group_liveness;
#[cfg(windows)]
pub mod windows_job;

/// chela#1444 fix round 1: every stderr write on the forced-exit path is bounded, so a
/// stalled terminal cannot hold the process past its `_exit`.
pub mod bounded_stderr {
    use std::io::Write;
    use std::time::Duration;

    /// Longest a forced exit waits on one stderr write.
    pub const FORCE_EXIT_STDERR_WAIT: Duration = Duration::from_millis(200);

    #[cfg(any(test, feature = "test-support"))]
    type WriterFactory = std::rc::Rc<dyn Fn() -> Box<dyn Write + Send>>;
    #[cfg(any(test, feature = "test-support"))]
    thread_local! {
        static OVERRIDE: std::cell::RefCell<Option<WriterFactory>> = const { std::cell::RefCell::new(None) };
    }

    /// Test support: makes this thread's [`stderr_writer`] return `factory`'s writer, so a
    /// test can stall "stderr" without touching the process's real one.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_stderr_for_tests(factory: Option<WriterFactory>) {
        OVERRIDE.with(|o| *o.borrow_mut() = factory);
    }

    /// The writer the forced-exit path writes diagnostics to: process stderr, except under a
    /// test override. Resolved on the calling thread, before any helper thread is spawned.
    #[must_use]
    pub fn stderr_writer() -> Box<dyn Write + Send> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(factory) = OVERRIDE.with(|o| o.borrow().clone()) {
            return factory();
        }
        Box::new(std::io::stderr())
    }

    /// How a bounded line write ended (chela#339): a stall is only a missed deadline, never a
    /// write error (EPIPE, a closed descriptor) or a thread that did not spawn.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum LineOutcome {
        Delivered,
        Failed,
        Stalled,
    }

    /// Write `line` plus a newline to `writer` on a helper thread; wait at most `wait`.
    /// The helper is abandoned on a stall and still delivers the line when the reader resumes.
    pub fn bounded_line_outcome<W: Write + Send + 'static>(
        mut writer: W,
        line: &str,
        wait: Duration,
    ) -> LineOutcome {
        let line = line.to_owned();
        let (done, finished) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new().spawn(move || {
            let ok = writeln!(writer, "{line}").is_ok() && writer.flush().is_ok();
            let _ = done.send(ok);
        });
        if spawned.is_err() {
            return LineOutcome::Failed;
        }
        match finished.recv_timeout(wait) {
            Ok(true) => LineOutcome::Delivered,
            Ok(false) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => LineOutcome::Failed,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => LineOutcome::Stalled,
        }
    }

    /// Write `line` plus a newline to `writer` on a helper thread; wait at most `wait`.
    /// False when the write stalled, failed or the thread did not spawn (it is abandoned).
    pub fn bounded_line_to<W: Write + Send + 'static>(
        writer: W,
        line: &str,
        wait: Duration,
    ) -> bool {
        bounded_line_outcome(writer, line, wait) == LineOutcome::Delivered
    }

    /// [`bounded_line_to`] on [`stderr_writer`]; never panics.
    pub fn bounded_stderr_line(line: &str, wait: Duration) -> bool {
        bounded_line_to(stderr_writer(), line, wait)
    }

    /// [`bounded_line_outcome`] on [`stderr_writer`].
    pub fn bounded_stderr_outcome(line: &str, wait: Duration) -> LineOutcome {
        bounded_line_outcome(stderr_writer(), line, wait)
    }

    #[cfg(test)]
    mod outcome_tests {
        use super::{bounded_line_outcome, LineOutcome};
        use std::io::Write;
        use std::time::Duration;

        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        struct Hangs(std::sync::mpsc::Receiver<()>);
        impl Write for Hangs {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.recv();
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        /// chela#339: only a missed deadline is a stall; a write error is a failure.
        #[test]
        fn outcome_tells_stall_from_failure_from_delivery() {
            let wait = Duration::from_millis(100);
            assert_eq!(
                bounded_line_outcome(Vec::new(), "x", wait),
                LineOutcome::Delivered
            );
            assert_eq!(bounded_line_outcome(Broken, "x", wait), LineOutcome::Failed);
            let (release, hung) = std::sync::mpsc::channel();
            assert_eq!(
                bounded_line_outcome(Hangs(hung), "x", wait),
                LineOutcome::Stalled
            );
            let _ = release.send(());
        }
    }
}

// Inline rather than its own file so no vendor MANIFEST row is needed (chela#1126).
pub mod process_registry {
    //! chela#651 P1a-int: the registry of live process groups, so a second terminal signal
    //! (or a forced exit) can SIGKILL them before the process exits.
    //!
    //! chela#1126: lives in this leaf crate, not in `chela-providers`, because `chela-kernel`
    //! and `chela-rpc` spawn children too and cannot depend on `chela-providers`.
    //! `chela_providers::process_group` re-exports it and adds the interrupt teardown.

    use std::cell::Cell;
    use std::io;
    #[cfg(unix)]
    use std::sync::Arc;
    use std::sync::{Mutex, MutexGuard, PoisonError, Weak};
    use std::time::{Duration, Instant};

    /// chela#59: the one owner of a subagent child's leader pid. A group registered
    /// `with_owner` is never signalled or reaped by the registry itself: every sweep goes
    /// through this trait, so a leader the owner already reaped (its pid and pgid may be
    /// reused) is never signalled. A group with no owner (bash, monitor, MCP) keeps the raw
    /// `kill(-pgid)`.
    ///
    /// LOCK ORDER: registry, then owner. A sweep calls these methods while it holds the
    /// registry lock (`kill_all_failures`) or after releasing it (`terminate_all`); an
    /// implementation must never take the registry lock (no `TrackedGroup` create/drop, no
    /// sweep) while it holds its own lock. All freeze waits draw from `stop_budget`;
    /// time outside those waits does not count.
    pub trait SweepTarget: Send + Sync {
        /// SIGTERM the group unless the leader is reaped. `Ok` when nothing was sent.
        ///
        /// # Errors
        /// The errno of an undelivered signal (ESRCH counts as gone for the caller).
        fn sweep_term(&self, stop_budget: &Cell<Duration>) -> Result<(), i32>;
        /// SIGKILL the group unless the leader is reaped (in which case return ESRCH).
        ///
        /// # Errors
        /// The errno of an undelivered signal.
        fn sweep_kill(&self, stop_budget: &Cell<Duration>) -> Result<(), i32>;
        /// [`Self::sweep_kill`], or `None` without waiting if the owner lock is busy.
        #[cfg(unix)]
        fn try_sweep_kill(&self, stop_budget: &Cell<Duration>) -> Option<Result<(), i32>> {
            Some(self.sweep_kill(stop_budget))
        }
        /// Whether the group is gone; reap the leader only when no member lives.
        /// If the owner lock is busy, return false without waiting.
        fn sweep_gone(&self, stop_budget: &Cell<Duration>) -> bool;
        /// Forward a first terminal interrupt to an active hook, if this owner is one.
        #[cfg(unix)]
        fn interrupt_hook(&self) {}
        /// Ask a Chela child to sweep its own groups now, without waiting for its lock.
        #[cfg(unix)]
        fn request_fast_exit(&self) -> FastExitRequest {
            FastExitRequest::NotEligible
        }
    }

    #[cfg(unix)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FastExitRequest {
        Told,
        Busy,
        NotEligible,
    }

    #[cfg(unix)]
    pub const FAST_EXIT_SIGNAL: libc::c_int = libc::SIGUSR2;
    #[cfg(unix)]
    pub const FAST_EXIT_GRACE: Duration = Duration::from_millis(250);

    /// A tracked group and, for a subagent, the owner every sweep must go through.
    type Entry = (i32, Option<Weak<dyn SweepTarget>>);

    /// Every `signal` call as `(pgid, sig)`, for the tests of the reap owner (chela#59).
    #[cfg(any(test, feature = "test-support"))]
    static SIGNALS: Mutex<Vec<(i32, i32)>> = Mutex::new(Vec::new());

    /// Test support: the signals sent to `pgid` so far through [`signal`], signal 0 probes
    /// excluded, in order.
    #[cfg(all(unix, any(test, feature = "test-support")))]
    #[doc(hidden)]
    #[must_use]
    pub fn recorded_signals_for_tests(pgid: i32) -> Vec<i32> {
        let recorded = SIGNALS.lock().unwrap_or_else(PoisonError::into_inner);
        recorded
            .iter()
            .filter(|(group, sig)| *group == pgid && *sig != 0)
            .map(|(_, sig)| *sig)
            .collect()
    }

    /// The live groups and the shutdown flag, under ONE lock (chela#1010): a registration
    /// and the exit sweep cannot interleave, so a group either registers before the sweep
    /// (and is killed by it) or sees the flag (and is killed by its own registration).
    struct Registry {
        groups: Vec<Entry>,
        #[cfg(unix)]
        refused: Vec<Result<i32, String>>,
        #[cfg(unix)]
        sweep_pending: bool,
        /// Windows: the job handle of each group (chela#1178 T4 PR-3), by leader pid.
        #[cfg(windows)]
        jobs: Vec<(i32, usize)>,
        shutting_down: bool,
    }

    #[cfg(unix)]
    impl Registry {
        fn track_group(&mut self, pgid: i32, owner: Option<Weak<dyn SweepTarget>>) -> TrackedGroup {
            self.groups.push((pgid, owner));
            TrackedGroup { pgid }
        }

        fn refuse_group(&mut self, pgid: i32, killed: Result<(), i32>) -> (io::Error, bool) {
            let failure = killed.err().and_then(|errno| kill_failure(false, errno));
            let stopped = failure.is_none();
            let mut error = shutdown_refusal();
            if self.sweep_pending {
                self.refused.extend(killed.is_ok().then_some(Ok(pgid)));
                self.refused
                    .extend(failure.map(|why| Err(format!("group {pgid}: {why}"))));
            } else if let Some(why) = failure {
                error = io::Error::other(format!("{error}; {why}"));
            }
            (error, stopped)
        }
    }

    /// Run a group spawn and its registration under this gate. An exit sweep
    /// takes the same gate so it cannot leave before an in-flight spawn registers.
    static SPAWN_GATE: Mutex<()> = Mutex::new(());

    /// Hold the guard through spawn and registration, not through a wait for the child.
    ///
    /// # Errors
    /// The process has already started shutting down.
    pub fn begin_group_spawn() -> io::Result<MutexGuard<'static, ()>> {
        if shutting_down() {
            return Err(shutdown_refusal());
        }
        let guard = SPAWN_GATE.lock().unwrap_or_else(PoisonError::into_inner);
        (!shutting_down())
            .then_some(guard)
            .ok_or_else(shutdown_refusal)
    }

    /// Publish shutdown, wait for in-flight spawns, and sweep. Hold the guard until exit.
    /// If a fast exit arrives, finish this sweep and use its exit action before returning.
    #[must_use = "hold the spawn gate until exit"]
    pub fn sweep_for_exit(grace: Duration) -> (Vec<String>, MutexGuard<'static, ()>) {
        {
            let mut registry = live();
            registry.shutting_down = true;
            #[cfg(unix)]
            {
                registry.sweep_pending = true;
            }
        }
        let guard = SPAWN_GATE.lock().unwrap_or_else(PoisonError::into_inner);
        let failures = terminate_all(grace);
        #[cfg(unix)]
        if let Some(fast) = FAST_SWEEP.get() {
            report_sweep_failures(&failures);
            (fast.exit)();
        }
        (failures, guard)
    }

    #[cfg(unix)]
    struct FastSweep {
        escalate: Instant,
        exit: fn() -> !,
    }

    #[cfg(unix)]
    static FAST_SWEEP: std::sync::OnceLock<FastSweep> = std::sync::OnceLock::new();

    #[cfg(unix)]
    fn fast_sweep_requested() -> bool {
        FAST_SWEEP.get().is_some()
    }

    /// Give in-flight spawns time to register or be refused. A regular exit sweep keeps
    /// the gate and skips its remaining grace. A watchdog bounds both the wait and sweep.
    #[cfg(unix)]
    pub fn fast_sweep_for_exit(exit: fn() -> !) -> ! {
        // Leave time for the final KILL pass and for the parent's escalation.
        let fast = FAST_SWEEP.get_or_init(|| FastSweep {
            escalate: Instant::now() + FAST_EXIT_GRACE - Duration::from_millis(50),
            exit,
        });
        let FastSweep { escalate, exit } = *fast;
        let deadline = escalate + Duration::from_millis(25);
        if std::thread::Builder::new()
            .spawn(move || {
                std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                exit();
            })
            .is_err()
        {
            exit();
        }
        let _gate = loop {
            match SPAWN_GATE.try_lock() {
                Ok(guard) => break Some(guard),
                Err(std::sync::TryLockError::Poisoned(error)) => break Some(error.into_inner()),
                Err(std::sync::TryLockError::WouldBlock) if Instant::now() < escalate => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                // A stuck spawn must not keep the registered groups alive.
                Err(std::sync::TryLockError::WouldBlock) => break None,
            }
        };
        kill_all();
        exit();
    }

    static LIVE: Mutex<Registry> = Mutex::new(Registry {
        groups: Vec::new(),
        #[cfg(unix)]
        refused: Vec::new(),
        #[cfg(unix)]
        sweep_pending: false,
        #[cfg(windows)]
        jobs: Vec::new(),
        shutting_down: false,
    });

    fn live() -> MutexGuard<'static, Registry> {
        LIVE.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// True once [`kill_all`] or [`terminate_all`] has run: the process is exiting and spawns must be refused.
    /// A pre-spawn check of this is an optimisation; [`TrackedGroup::new`] closes the race.
    #[must_use]
    pub fn shutting_down() -> bool {
        #[cfg(unix)]
        if fast_sweep_requested() {
            return true;
        }
        live().shutting_down
    }

    /// Whether this OS can supervise a spawned process tree (unix only). Callers MUST check
    /// this before spawn; `register` refuses after spawn, too late (chela#1178 T4). Gated
    /// before spawn: the provider `claude` spawns, the bash, monitor, subagent and sandbox
    /// probe spawns, the agent tmux helpers, the kernel verify command and callback tmux,
    /// the rpc MCP server, the orchestrate workers and the continue-session git call. Not
    /// gated here: the other fixed-argv host helpers (git, browser opener) and user_read
    /// (it refuses on its own). Hooks use the gate but allow deadline-only shutdown runs.
    #[must_use]
    pub const fn process_tree_supervision_supported() -> bool {
        cfg!(unix)
    }

    /// As [`process_tree_supervision_supported`], for the spawn sites that ALSO create the
    /// child suspended on Windows (`creation_flags(CREATE_SUSPENDED)`): only `bash` today
    /// (chela#1178 T4 PR-3); `monitor_start` joins once its pipe reader is ported. `register`
    /// then puts the child in a kill-on-close job before it runs. A site that does not create
    /// it suspended must keep using the unix-only check above, or its child would run
    /// outside the job.
    #[must_use]
    pub const fn process_tree_supervision_supported_suspended() -> bool {
        cfg!(any(unix, windows))
    }

    /// `CREATE_SUSPENDED` for a Windows spawn site's `creation_flags`.
    #[cfg(windows)]
    pub const CREATE_SUSPENDED: u32 = crate::windows_job::CREATE_SUSPENDED;

    /// The error a spawn site returns once shutdown has begun.
    #[must_use]
    pub fn shutdown_refusal() -> io::Error {
        io::Error::other("refused: chela is shutting down, no new process group may start")
    }

    /// Test support: a test that called [`kill_all`] or [`terminate_all`] clears the flag again, so later spawns
    /// in the same test binary are not refused. Never called by production code, and not
    /// compiled into it: only this crate's tests or a dependent's `test-support` dev-feature
    /// (chela#1126).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn reset_shutdown_for_tests() {
        let mut registry = live();
        registry.shutting_down = false;
        #[cfg(unix)]
        {
            registry.refused.clear();
            registry.sweep_pending = false;
        }
    }

    /// A live process group (`process_group(0)`, so pgid == leader pid),
    /// registered until dropped.
    ///
    /// The shutdown flag is process-global (chela#1126, decision): it stays that way. Once
    /// [`kill_all`] runs the whole PROCESS is exiting, so every runtime in it is going down
    /// and no spawn may outlive the sweep; a per-runtime flag would let a group registered
    /// by one runtime survive another's forced exit. The caveat is the embedded /
    /// multi-session case: a host that calls [`kill_all`] for one session refuses spawns for
    /// all of them until the process ends. Nothing resets it outside tests, by design.
    pub struct TrackedGroup {
        pgid: i32,
    }

    impl TrackedGroup {
        /// The group's id (the leader's pid).
        #[must_use]
        pub fn pgid(&self) -> i32 {
            self.pgid
        }

        /// Registers the group `leader_pid` leads.
        ///
        /// # Errors
        /// Shutdown has begun ([`kill_all`] or [`terminate_all`] ran): the group is NOT
        /// registered, it is SIGKILLed here, and the caller
        /// must reap the leader and report a refused spawn.
        pub fn new(leader_pid: u32) -> io::Result<Self> {
            Self::register(leader_pid, None).map_err(|(error, _killed)| error)
        }

        /// As [`Self::new`] for a leader with a reap owner (chela#59): every later sweep goes
        /// through `owner` instead of signalling the raw pgid. A refusal still kills the
        /// just-spawned, unreaped leader's group directly, exactly as [`Self::new`] does.
        ///
        /// # Errors
        /// As [`Self::new`].
        pub fn with_owner(leader_pid: u32, owner: Weak<dyn SweepTarget>) -> io::Result<Self> {
            Self::register(leader_pid, Some(owner)).map_err(|(error, _killed)| error)
        }

        /// As [`Self::new`]; a refusal also says whether the group's SIGKILL was delivered
        /// (or the group was already gone), i.e. whether the leader will exit and can be
        /// waited for without blocking.
        #[cfg(unix)]
        fn register(
            leader_pid: u32,
            owner: Option<Weak<dyn SweepTarget>>,
        ) -> Result<Self, (io::Error, bool)> {
            let pgid = leader_pid as i32;
            let mut registry = live();
            if pgid <= 1 {
                return Err((io::ErrorKind::InvalidInput.into(), false));
            }
            if registry.shutting_down || fast_sweep_requested() {
                // The just-spawned leader still pins the group number.
                return Err(registry.refuse_group(pgid, signal_group(pgid, libc::SIGKILL)));
            }
            Ok(registry.track_group(pgid, owner))
        }

        /// Windows: the child was created `CREATE_SUSPENDED`; it is put in a kill-on-close job
        /// and resumed only then (chela#1178 T4 PR-3). Any failure ends the child and refuses.
        #[cfg(windows)]
        fn register(
            leader_pid: u32,
            _owner: Option<Weak<dyn SweepTarget>>,
        ) -> Result<Self, (io::Error, bool)> {
            let pgid = leader_pid as i32;
            let mut registry = live();
            if registry.shutting_down {
                let killed = crate::windows_job::kill_pid(leader_pid);
                let error = match &killed {
                    Ok(()) => shutdown_refusal(),
                    Err(why) => io::Error::other(format!(
                        "{}; {why}, the refused child may still exist",
                        shutdown_refusal()
                    )),
                };
                return Err((error, killed.is_ok()));
            }
            match crate::windows_job::confine(leader_pid) {
                Ok(job) => {
                    registry.groups.push((pgid, None));
                    registry.jobs.push((pgid, job));
                    Ok(Self { pgid })
                }
                Err((why, killed)) => Err((
                    io::Error::other(if killed {
                        format!("process-tree supervision failed, the child was refused: {why}")
                    } else {
                        format!(
                            "process-tree supervision failed, the child was refused: {why}; \
                             it could not be terminated and may still exist"
                        )
                    }),
                    killed,
                )),
            }
        }

        /// Other non-unix OSes have no process-group supervision, so a group can never be
        /// tracked: refuse (fail closed, chela#1178 T4 B15) instead of running a tree nothing
        /// can kill. `false`: nothing was killed here, so the caller must not block on the leader.
        #[cfg(all(not(unix), not(windows)))]
        fn register(
            _leader_pid: u32,
            _owner: Option<Weak<dyn SweepTarget>>,
        ) -> Result<Self, (io::Error, bool)> {
            Err((
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "process-tree supervision unsupported on this OS (chela#1178 T4)",
                ),
                false,
            ))
        }
    }

    impl Drop for TrackedGroup {
        fn drop(&mut self) {
            let mut registry = live();
            registry.groups.retain(|(pgid, _)| *pgid != self.pgid);
            // Windows: closing the job ends any member still alive (KILL_ON_JOB_CLOSE).
            #[cfg(windows)]
            registry.jobs.retain(|(pgid, job)| {
                if *pgid == self.pgid {
                    crate::windows_job::close_job(*job);
                }
                *pgid != self.pgid
            });
        }
    }

    #[cfg(unix)]
    fn last_errno() -> i32 {
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    /// `None` when the SIGKILL landed or the group was already gone (ESRCH); otherwise the
    /// reason the group may still be running.
    #[cfg(unix)]
    #[must_use]
    pub fn kill_failure(delivered: bool, errno: i32) -> Option<String> {
        if delivered || errno == libc::ESRCH {
            return None;
        }
        Some(format!(
            "SIGKILL of the group failed (errno {errno}); it may still be running"
        ))
    }

    /// Hooks whose spawn was admitted before the sweep join it. A hook requested
    /// later (no gate) still runs on its own deadline, without registration.
    ///
    /// # Errors
    /// A sweep that no longer waits for the gate refused the in-flight spawn.
    #[cfg(unix)]
    pub fn track_hook_group(
        pid: u32,
        gate: Option<MutexGuard<'static, ()>>,
        owner: Weak<dyn SweepTarget>,
    ) -> io::Result<Option<TrackedGroup>> {
        let Some(_gate) = gate else { return Ok(None) };
        let mut registry = live();
        let pgid = pid as i32;
        if pgid <= 1 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if fast_sweep_requested() || (registry.shutting_down && !registry.sweep_pending) {
            let killed = signal_group(pgid, libc::SIGKILL);
            return Err(registry.refuse_group(pgid, killed).0);
        }
        Ok(Some(registry.track_group(pgid, Some(owner))))
    }

    /// Forward the first terminal Ctrl-C to hooks without interrupting other tracked groups.
    #[cfg(unix)]
    pub fn interrupt_hooks() {
        for (_, owner) in &live().groups {
            if let Some(owner) = owner.as_ref().and_then(Weak::upgrade) {
                owner.interrupt_hook();
            }
        }
    }

    /// Registers a `std` child that leads its own group (`process_group(0)`). Refused once
    /// shutdown has begun: the group was killed by the registration. The leader is reaped
    /// here without ever blocking on a leader that may still run (chela#1062).
    ///
    /// # Errors
    /// Shutdown has begun; the message adds what could not be done to the leader.
    pub fn track_std_child(
        child: &mut std::process::Child,
        gate: MutexGuard<'static, ()>,
    ) -> io::Result<TrackedGroup> {
        let registered = TrackedGroup::register(child.id(), None);
        drop(gate);
        registered.map_err(|(error, killed)| match reap_after_refusal(child, killed) {
            Some(why) => io::Error::other(format!("{error}; {why}")),
            None => error,
        })
    }

    /// `None` once the leader is reaped. `killed`: SIGKILL landed, so `wait` is bounded; else
    /// poll at most [`REFUSAL_REAP_BOUND`]. Off unix only the leader ends: `None` != tree gone.
    fn reap_after_refusal(child: &mut std::process::Child, killed: bool) -> Option<String> {
        // Off unix the registration kills nothing (it is refused outright), so end the leader
        // here; the bounded poll below then reaps it.
        #[cfg(not(unix))]
        let kill_error = if killed { None } else { child.kill().err() };
        if killed {
            return child
                .wait()
                .err()
                .map(|e| format!("leader wait failed: {e}"));
        }
        let deadline = Instant::now() + REFUSAL_REAP_BOUND;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return None,
                Ok(None) if Instant::now() >= deadline => {
                    #[cfg(not(unix))]
                    if let Some(e) = kill_error {
                        return Some(format!("leader not reaped (kill failed: {e})"));
                    }
                    return Some("leader not reaped".to_string());
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => return Some(format!("leader wait failed: {e}")),
            }
        }
    }

    const REFUSAL_REAP_BOUND: Duration = Duration::from_secs(1);

    /// Test support: whether `pgid` is currently registered.
    #[doc(hidden)]
    #[must_use]
    pub fn is_tracked_for_tests(pgid: i32) -> bool {
        live().groups.iter().any(|(group, _)| *group == pgid)
    }

    /// Test-support: record one group signal, in order.
    #[cfg(unix)]
    fn record_signal(pgid: i32, signal: libc::c_int) {
        #[cfg(any(test, feature = "test-support"))]
        SIGNALS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((pgid, signal));
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = (pgid, signal);
    }

    /// `kill(-pgid, sig)` with the errno returned; never `kill(0)` or `kill(-1)`.
    #[cfg(unix)]
    fn signal_raw(pgid: i32, sig: libc::c_int) -> Result<(), i32> {
        if pgid <= 1 {
            return Err(libc::EINVAL);
        }
        // SAFETY: kill(2) on a group this process created; ESRCH means it is gone.
        if unsafe { libc::kill(-pgid, sig) } == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    }

    #[cfg(target_os = "linux")]
    fn set_errno(errno: i32) {
        // SAFETY: libc's errno pointer is valid for this thread.
        unsafe {
            *libc::__errno_location() = errno;
        }
    }

    #[cfg(target_os = "macos")]
    fn set_errno(errno: i32) {
        // SAFETY: libc's errno pointer is valid for this thread.
        unsafe {
            *libc::__error() = errno;
        }
    }

    #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
    fn set_errno(_errno: i32) {}

    /// How long to poll for the group to stop before SIGTERM or SIGKILL.
    #[cfg(unix)]
    const STOP_WAIT: Duration = Duration::from_millis(50);
    #[cfg(unix)]
    const SWEEP_STOP_WAIT: Duration = Duration::from_millis(200);

    /// Freeze before terminating so the shell cannot run ahead when its child dies.
    /// SIGTERM needs SIGCONT to run a pending trap; SIGKILL kills stopped members directly.
    #[cfg(unix)]
    fn stop_then_signal(
        pgid: i32,
        sig: libc::c_int,
        stop_budget: &Cell<Duration>,
    ) -> Result<(), i32> {
        use crate::group_liveness::leader_is_exiting;

        // An exiting leader can orphan a stopped group and cause a SIGHUP. Avoid that
        // on SIGTERM so its traps can run, but still freeze SIGKILL's surviving members.
        let term = sig == libc::SIGTERM;
        let mut frozen = false;
        if !term || !leader_is_exiting(pgid) {
            match signal_raw(pgid, libc::SIGSTOP) {
                Ok(()) => {
                    frozen = true;
                    wait_for_stop(pgid, term, stop_budget)?;
                }
                Err(libc::ESRCH) => return Err(libc::ESRCH),
                Err(_) => {} // Nothing was frozen; return the termination signal's result.
            }
        }
        record_signal(pgid, sig);
        let result = signal_raw(pgid, sig);
        if frozen && (term || result.is_err()) {
            record_signal(pgid, libc::SIGCONT);
            let _ = signal_raw(pgid, libc::SIGCONT);
        }
        result
    }

    #[cfg(test)]
    #[cfg(unix)]
    std::thread_local! {
        // Keep the stop probe inconclusive without needing uninterruptible children.
        static STUCK_STOP_POLLS: std::cell::RefCell<Option<Vec<StopPoll>>> = const {
            std::cell::RefCell::new(None)
        };
    }

    #[cfg(test)]
    #[cfg(unix)]
    struct StopPoll {
        term: bool,
        interval: Duration,
    }

    #[cfg(unix)]
    fn wait_for_stop(pgid: i32, term: bool, stop_budget: &Cell<Duration>) -> Result<(), i32> {
        record_signal(pgid, libc::SIGSTOP);
        let start = Instant::now();
        let available = stop_budget.get();
        let deadline = start + STOP_WAIT.min(available);
        let mut interval = Duration::from_millis(1);
        let result = loop {
            if Instant::now() >= deadline
                || (term && crate::group_liveness::leader_is_exiting(pgid))
            {
                break Ok(());
            }
            #[cfg(not(test))]
            let stopped = crate::group_liveness::all_members_stopped(pgid);
            #[cfg(test)]
            let stopped = if STUCK_STOP_POLLS.with_borrow(Option::is_some) {
                Some(false)
            } else {
                crate::group_liveness::all_members_stopped(pgid)
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if stopped == Some(true) || remaining.is_zero() {
                break Ok(());
            }
            #[cfg(test)]
            STUCK_STOP_POLLS.with_borrow_mut(|polls| {
                if let Some(polls) = polls {
                    polls.push(StopPoll { term, interval });
                }
            });
            std::thread::sleep(interval.min(remaining));
            interval = (interval * 2).min(Duration::from_millis(8));
            // The member list cannot be read here: that short sleep is the whole wait.
            if stopped.is_none() || Instant::now() >= deadline {
                break Ok(());
            }
            // A child forked before its parent stopped has no pending SIGSTOP: freeze it too.
            if signal_raw(pgid, libc::SIGSTOP) == Err(libc::ESRCH) {
                break Err(libc::ESRCH);
            }
        };
        stop_budget.set(available.saturating_sub(start.elapsed()));
        result
    }

    #[cfg(unix)]
    fn signal_result(pgid: i32, sig: libc::c_int, stop_budget: &Cell<Duration>) -> Result<(), i32> {
        if pgid <= 1 {
            return Err(libc::EINVAL);
        }
        if matches!(sig, libc::SIGTERM | libc::SIGKILL) {
            return stop_then_signal(pgid, sig, stop_budget);
        }
        record_signal(pgid, sig);
        signal_raw(pgid, sig)
    }

    /// `kill(-pgid, signal)`; false when it was not delivered (errno says why).
    ///
    /// SIGTERM and SIGKILL normally freeze the whole group first (chela#711).
    #[cfg(unix)]
    pub fn signal(pgid: i32, signal: libc::c_int) -> bool {
        if pgid <= 1 {
            return false;
        }
        match signal_result(pgid, signal, &Cell::new(STOP_WAIT)) {
            Ok(()) => true,
            Err(errno) => {
                set_errno(errno);
                false
            }
        }
    }

    #[cfg(unix)]
    pub use crate::group_liveness::{group_state, inspect_group, GroupState};

    /// chela#372: [`signal`] for a sweep: `Err(errno)` when undelivered, where an EPERM from a
    /// group [`group_state`] finds gone (macOS answers EPERM for a zombie-only group) is ESRCH.
    ///
    /// # Errors
    /// The errno of an undelivered signal.
    #[cfg(unix)]
    pub fn signal_group(pgid: i32, sig: libc::c_int) -> Result<(), i32> {
        signal_group_with_budget(pgid, sig, &Cell::new(STOP_WAIT))
    }

    /// Like [`signal_group`], but charge the freeze wait to `stop_budget`.
    ///
    /// # Errors
    /// The errno of an undelivered signal.
    #[cfg(unix)]
    pub fn signal_group_with_budget(
        pgid: i32,
        sig: libc::c_int,
        stop_budget: &Cell<Duration>,
    ) -> Result<(), i32> {
        match signal_result(pgid, sig, stop_budget) {
            Ok(()) => Ok(()),
            Err(libc::EPERM) if group_state(pgid) == GroupState::Gone => Err(libc::ESRCH),
            Err(errno) => Err(errno),
        }
    }

    /// Windows: ends the whole job of the tracked leader `pid` (timeout, byte cap, interrupt).
    /// False when `pid` has no job or the termination failed.
    #[cfg(windows)]
    pub fn terminate_tree(pid: u32) -> bool {
        let registry = live();
        registry
            .jobs
            .iter()
            .find(|(pgid, _)| *pgid == pid as i32)
            .is_some_and(|(_, job)| crate::windows_job::terminate_job(*job))
    }

    /// Windows fallback when [`terminate_tree`] failed: closes the job of `pid`, which ends
    /// every member still alive (`KILL_ON_JOB_CLOSE`). False when `pid` has no job.
    #[cfg(windows)]
    pub fn close_tree(pid: u32) -> bool {
        let mut registry = live();
        let before = registry.jobs.len();
        registry.jobs.retain(|(pgid, job)| {
            if *pgid == pid as i32 {
                crate::windows_job::close_job(*job);
            }
            *pgid != pid as i32
        });
        registry.jobs.len() != before
    }

    /// Kill tracked groups before exiting. Chela children get one short chance to sweep
    /// their own groups first. Mark shutdown before signalling so later registrations
    /// are refused (chela#1010). Report failures after releasing the registry lock.
    pub fn kill_all() {
        report_sweep_failures(&kill_all_failures());
    }

    /// chela#60 (#1456 item 5): every sweep failure in ONE bounded write (one helper, one
    /// wait), so a stalled stderr costs the whole report at most `FORCE_EXIT_STDERR_WAIT`.
    pub fn report_sweep_failures(failures: &[String]) {
        if !failures.is_empty() {
            let lines: Vec<String> = failures
                .iter()
                .map(|failure| format!("[chela] exit sweep, {failure}"))
                .collect();
            crate::bounded_stderr::bounded_stderr_line(
                &lines.join("\n"),
                crate::bounded_stderr::FORCE_EXIT_STDERR_WAIT,
            );
        }
    }

    /// [`kill_all`]'s sweep; returns its failure lines and prints nothing, so a forced exit
    /// can restore the terminal before it reports them with [`report_sweep_failures`].
    pub fn kill_all_failures() -> Vec<String> {
        let mut failures = Vec::new();
        let mut registry = live();
        registry.shutting_down = true;
        // Other non-unix OSes: `register` never tracks a group, so there is nothing to sweep.
        // Windows: a failed termination is only logged here; the backstop is process exit,
        // which closes every job handle and so ends the members (`KILL_ON_JOB_CLOSE`).
        #[cfg(windows)]
        for (pgid, job) in &registry.jobs {
            if !crate::windows_job::terminate_job(*job) {
                failures.push(format!("job {pgid}: TerminateJobObject failed"));
            }
        }
        #[cfg(unix)]
        {
            registry.sweep_pending = false;
            failures.extend(registry.refused.drain(..).filter_map(Result::err));
            let stop_budget = &Cell::new(FAST_SWEEP.get().map_or(SWEEP_STOP_WAIT, |fast| {
                STOP_WAIT.min(fast.escalate.saturating_duration_since(Instant::now()))
            }));
            let deadline = Instant::now() + FAST_EXIT_GRACE;
            let mut pending = Vec::new();
            let mut ordinary = Vec::new();
            for entry in &registry.groups {
                let owner = entry.1.as_ref().and_then(Weak::upgrade);
                if !queue_fast_exit(entry.0, owner.as_ref(), &mut pending) {
                    ordinary.push(entry);
                }
            }
            for entry in ordinary {
                failures.extend(kill_entry(entry, stop_budget));
            }
            drop(registry);
            finish_fast_exits(pending, deadline, stop_budget, &mut failures);
        }
        failures
    }

    #[cfg(unix)]
    type PendingFastExit = (i32, Arc<dyn SweepTarget>, FastExitRequest);

    #[cfg(unix)]
    fn queue_fast_exit(
        pgid: i32,
        owner: Option<&Arc<dyn SweepTarget>>,
        pending: &mut Vec<PendingFastExit>,
    ) -> bool {
        let Some(owner) = owner else { return false };
        let request = owner.request_fast_exit();
        if request == FastExitRequest::NotEligible {
            return false;
        }
        pending.push((pgid, Arc::clone(owner), request));
        true
    }

    #[cfg(unix)]
    fn finish_fast_exits(
        mut pending: Vec<PendingFastExit>,
        deadline: Instant,
        stop_budget: &Cell<Duration>,
        failures: &mut Vec<String>,
    ) {
        if pending.is_empty() {
            return;
        }
        let limit = || {
            FAST_SWEEP
                .get()
                .map_or(deadline, |fast| deadline.min(fast.escalate))
        };
        while !pending.is_empty() && Instant::now() < limit() {
            let no_wait = &Cell::new(Duration::ZERO);
            pending.retain_mut(|(_, owner, request)| {
                if Instant::now() >= limit() {
                    return true;
                }
                if *request == FastExitRequest::Busy {
                    *request = owner.request_fast_exit();
                }
                *request == FastExitRequest::Busy || !owner.sweep_gone(no_wait)
            });
            if !pending.is_empty() {
                let remaining = limit().saturating_duration_since(Instant::now());
                std::thread::sleep(remaining.min(Duration::from_millis(5)));
            }
        }
        // The grace includes any freeze wait. Still send SIGKILL at the deadline.
        stop_budget.set(
            stop_budget
                .get()
                .min(limit().saturating_duration_since(Instant::now())),
        );
        // A busy owner's lock holds up only its own SIGKILL, never that of the others.
        loop {
            pending.retain(|(pgid, owner, _)| {
                let Some(sent) = owner.try_sweep_kill(stop_budget) else {
                    return true;
                };
                if let Err(errno) = sent {
                    failures.extend(
                        kill_failure(false, errno).map(|why| format!("group {pgid}: {why}")),
                    );
                }
                false
            });
            if pending.is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// SIGKILL of one tracked group. An owned group goes through its owner, which never
    /// signals a reaped leader; one whose owner is already dropped is left alone, because
    /// nothing can say its leader is still unreaped (chela#59). Runs under the registry
    /// lock (registry, then owner).
    #[cfg(unix)]
    fn kill_entry((pgid, owner): &Entry, stop_budget: &Cell<Duration>) -> Option<String> {
        if *pgid <= 1 {
            return None;
        }
        let delivered = match owner {
            None => signal_group_with_budget(*pgid, libc::SIGKILL, stop_budget)
                .map_or_else(|errno| (false, errno), |()| (true, 0)),
            Some(weak) => match weak.upgrade()?.sweep_kill(stop_budget) {
                Ok(()) => (true, 0),
                Err(errno) => (false, errno),
            },
        };
        kill_failure(delivered.0, delivered.1).map(|why| format!("group {pgid}: {why}"))
    }

    /// Test support: [`kill_all_failures`]' per-group step for the one tracked group `pgid`,
    /// without marking the shutdown or touching any other group (chela#59).
    #[cfg(all(unix, any(test, feature = "test-support")))]
    #[doc(hidden)]
    #[must_use]
    pub fn kill_group_for_tests(pgid: i32) -> Vec<String> {
        let registry = live();
        registry
            .groups
            .iter()
            .filter(|(group, _)| *group == pgid)
            .filter_map(|entry| kill_entry(entry, &Cell::new(STOP_WAIT)))
            .collect()
    }

    /// What a TERM→KILL sweep did (chela#1156).
    #[derive(Debug, Default, PartialEq, Eq)]
    pub struct Sweep {
        pub termed: Vec<i32>,
        pub killed: Vec<i32>,
        pub failures: Vec<String>,
    }

    /// SIGTERM each group in `pgids`, wait up to `grace` for them to go, then SIGKILL every
    /// group still there (chela#1156). The ops are injected so the decision is testable:
    /// `send` returns the errno of an undelivered signal, `gone` says whether a group has no
    /// member left, `clock`/`pause` drive the bounded wait. ESRCH counts as gone, never as a
    /// failure; any other errno is reported, and a failed SIGTERM still gets the SIGKILL.
    /// A pgid of 1 or less is never signalled (`kill(-1)` / `kill(0)`), in every build.
    #[cfg(unix)]
    pub fn term_then_kill(
        pgids: &[i32],
        grace: Duration,
        send: &mut dyn FnMut(i32, libc::c_int) -> Result<(), i32>,
        gone: &mut dyn FnMut(i32) -> bool,
        clock: &mut dyn FnMut() -> Instant,
        pause: &mut dyn FnMut(),
    ) -> Sweep {
        let mut sweep = Sweep::default();
        let live = term_groups(
            pgids,
            grace,
            send,
            gone,
            clock,
            &mut || {
                pause();
                true
            },
            &mut sweep,
        );
        kill_groups(live, send, &mut sweep);
        sweep
    }

    #[cfg(unix)]
    fn term_groups(
        pgids: &[i32],
        grace: Duration,
        send: &mut dyn FnMut(i32, libc::c_int) -> Result<(), i32>,
        gone: &mut dyn FnMut(i32) -> bool,
        clock: &mut dyn FnMut() -> Instant,
        pause: &mut dyn FnMut() -> bool,
        sweep: &mut Sweep,
    ) -> Vec<i32> {
        // The freeze before each SIGTERM counts towards the grace.
        let deadline = clock() + grace;
        let mut live = Vec::new();
        for &pgid in pgids {
            if pgid <= 1 {
                sweep
                    .failures
                    .push(format!("group {pgid}: not signalled (not a child group)"));
                continue;
            }
            match send(pgid, libc::SIGTERM) {
                Ok(()) => {
                    sweep.termed.push(pgid);
                    live.push(pgid);
                }
                Err(libc::ESRCH) => {}
                Err(errno) => {
                    sweep
                        .failures
                        .push(format!("group {pgid}: SIGTERM failed (errno {errno})"));
                    live.push(pgid);
                }
            }
        }
        loop {
            live.retain(|pgid| !gone(*pgid));
            if live.is_empty() || clock() >= deadline || !pause() {
                break;
            }
        }
        live
    }

    #[cfg(unix)]
    fn kill_groups(
        live: Vec<i32>,
        send: &mut dyn FnMut(i32, libc::c_int) -> Result<(), i32>,
        sweep: &mut Sweep,
    ) {
        for pgid in live {
            match send(pgid, libc::SIGKILL) {
                Ok(()) => sweep.killed.push(pgid),
                Err(errno) => {
                    if let Some(why) = kill_failure(false, errno) {
                        sweep.failures.push(format!("group {pgid}: {why}"));
                    }
                }
            }
        }
    }

    /// The forced-exit sweep (chela#1156): marks the shutdown (later registrations are
    /// refused, as with [`kill_all`]), sends SIGTERM, then gives surviving Chela children
    /// a short fast-exit window before SIGKILL. The TERM wait is up to `grace`.
    /// Never holds the registry lock across the wait. Off unix: [`kill_all`].
    /// Call only as the last act before exit: it reaps exited group leaders. Returns the
    /// failures and prints nothing: at a forced exit stderr may be closed or full, so the
    /// caller decides how to report them without blocking or panicking.
    #[must_use]
    pub fn terminate_all(grace: Duration) -> Vec<String> {
        #[cfg(unix)]
        {
            let (groups, refused) = {
                let mut registry = live();
                registry.shutting_down = true;
                registry.sweep_pending = false;
                let refused = std::mem::take(&mut registry.refused);
                (swept_groups(&registry, None), refused)
            };
            terminate_groups(&groups, grace, refused)
        }
        #[cfg(not(unix))]
        {
            let _ = grace;
            kill_all_failures()
        }
    }

    /// The groups a TERM→KILL sweep covers, with each owner upgraded so the sweep can run
    /// after the registry lock is released. An owned group whose owner is already dropped is
    /// left out: nothing can say its leader is still unreaped (chela#59).
    #[cfg(unix)]
    fn swept_groups(
        registry: &Registry,
        only: Option<i32>,
    ) -> Vec<(i32, Option<Arc<dyn SweepTarget>>)> {
        registry
            .groups
            .iter()
            .filter(|(pgid, _)| only.is_none_or(|one| one == *pgid))
            .filter_map(|(pgid, owner)| match owner {
                None => Some((*pgid, None)),
                Some(weak) => weak.upgrade().map(|target| (*pgid, Some(target))),
            })
            .collect()
    }

    /// [`terminate_all`] after the snapshot: an owned group is signalled and probed only
    /// through its owner, any other group with the raw `kill(-pgid)` (chela#59).
    #[cfg(unix)]
    fn terminate_groups(
        groups: &[(i32, Option<Arc<dyn SweepTarget>>)],
        grace: Duration,
        refused: Vec<Result<i32, String>>,
    ) -> Vec<String> {
        let owner_of = |pgid: i32| {
            groups
                .iter()
                .find(|(group, _)| *group == pgid)
                .and_then(|(_, owner)| owner.as_ref())
        };
        let pgids: Vec<i32> = groups.iter().map(|(pgid, _)| *pgid).collect();
        let stop_budget = &Cell::new(SWEEP_STOP_WAIT);
        let mut gone = |pgid| match owner_of(pgid) {
            Some(owner) => owner.sweep_gone(stop_budget),
            None => {
                let state = group_state(pgid);
                seam("sweep-probed");
                if state == GroupState::Gone {
                    reap_leader_nohang(pgid);
                }
                state == GroupState::Gone
            }
        };
        // Callers reap their refused leaders. Check these group numbers before they go stale.
        let (mut pending, mut failures) = (Vec::new(), Vec::new());
        for result in refused {
            match result {
                Ok(pgid) => pending.push(pgid),
                Err(failure) => failures.push(failure),
            }
        }
        wait_for_groups(&mut pending, |pgid| group_state(pgid) == GroupState::Gone);
        let mut send = |pgid, sig| {
            if let Some(fast) = FAST_SWEEP.get() {
                let remaining = fast.escalate.saturating_duration_since(Instant::now());
                stop_budget.set(stop_budget.get().min(STOP_WAIT).min(remaining));
            }
            match owner_of(pgid) {
                Some(owner) if sig == libc::SIGTERM => owner.sweep_term(stop_budget),
                Some(owner) => owner.sweep_kill(stop_budget),
                None => signal_group_with_budget(pgid, sig, stop_budget).inspect_err(|errno| {
                    if *errno == libc::ESRCH {
                        reap_leader_nohang(pgid);
                    }
                }),
            }
        };
        let mut sweep = Sweep::default();
        let mut survivors = term_groups(
            &pgids,
            grace,
            &mut send,
            &mut gone,
            &mut Instant::now,
            &mut || {
                if fast_sweep_requested() {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(20));
                true
            },
            &mut sweep,
        );
        let deadline = Instant::now() + FAST_EXIT_GRACE;
        let mut fast_exits = Vec::new();
        survivors.retain(|&pgid| !queue_fast_exit(pgid, owner_of(pgid), &mut fast_exits));
        kill_groups(survivors, &mut send, &mut sweep);
        sweep
            .killed
            .extend(fast_exits.iter().map(|(pgid, _, _)| *pgid));
        finish_fast_exits(fast_exits, deadline, stop_budget, &mut failures);
        wait_for_groups(&mut sweep.killed, gone);
        failures.extend(sweep.failures);
        failures
    }

    #[cfg(unix)]
    fn wait_for_groups(pending: &mut Vec<i32>, mut gone: impl FnMut(i32) -> bool) {
        // Delivery is not death. Let the kernel finish SIGKILL without signalling again.
        let deadline = Instant::now() + Duration::from_millis(300);
        loop {
            pending.retain(|&pgid| !gone(pgid));
            if pending.is_empty() || fast_sweep_requested() || Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Test support: [`terminate_all`]'s sweep for the one tracked group `pgid`, without
    /// marking the shutdown or touching any other group (chela#59).
    #[cfg(all(unix, any(test, feature = "test-support")))]
    #[doc(hidden)]
    #[must_use]
    pub fn terminate_group_for_tests(pgid: i32, grace: Duration) -> Vec<String> {
        let groups = swept_groups(&live(), Some(pgid));
        terminate_groups(&groups, grace, Vec::new())
    }

    /// Reaps the group leader `pgid` if it has exited (a zombie leader keeps `kill(-pgid, 0)`
    /// succeeding). Only for the forced-exit sweep: it can steal a wait status from the
    /// thread that owns the child, harmless only because `_exit` follows.
    #[cfg(unix)]
    fn reap_leader_nohang(pgid: i32) {
        let mut status = 0;
        // SAFETY: non-blocking waitpid on a child pid; the result is deliberately ignored.
        unsafe {
            libc::waitpid(pgid, &mut status, libc::WNOHANG);
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    type SeamHook = Box<dyn Fn(&'static str) + Send>;
    #[cfg(any(test, feature = "test-support"))]
    static SEAM: Mutex<Option<SeamHook>> = Mutex::new(None);

    /// Test support: installs (or clears) the hook [`seam`] runs. A hook must not call
    /// [`seam`] itself (it would deadlock); it may call [`kill_all`].
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_seam_for_tests(hook: Option<SeamHook>) {
        *SEAM.lock().unwrap_or_else(PoisonError::into_inner) = hook;
    }

    /// A named point on a spawn path (chela#1212), so a test can act exactly there; does
    /// nothing in a production build.
    #[inline]
    pub fn seam(point: &'static str) {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(hook) = SEAM.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            hook(point);
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = point;
    }

    // chela#1178 T4: these tests spawn `sleep` in process groups and use libc.
    #[cfg(test)]
    #[cfg(unix)]
    mod tests {

        use super::*;

        /// `kill_all` reaches every tracked group in the process, so these tests take turns.
        static SERIAL: Mutex<()> = Mutex::new(());

        fn serial() -> MutexGuard<'static, ()> {
            SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
        }

        /// Clears the shutdown flag when the test ends, panic included, so a `kill_all` here
        /// cannot refuse the spawns of a later test in this binary.
        struct ShutdownReset;

        impl Drop for ShutdownReset {
            fn drop(&mut self) {
                reset_shutdown_for_tests();
            }
        }

        /// `kill(-pgid, 0)` under a bound: true once no member (a zombie counts until it is
        /// reaped) is left.
        fn group_gone_within(pgid: i32, bound: Duration) -> bool {
            let start = Instant::now();
            while signal(pgid, 0) {
                if start.elapsed() >= bound {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            true
        }

        /// chela#711: SIGTERM freezes the whole group, sends the signal, then resumes it.
        #[test]
        fn signal_term_freezes_terms_and_resumes_the_group() {
            use std::os::unix::process::CommandExt as _;
            let _serial = serial();
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .process_group(0)
                .spawn()
                .expect("spawn");
            let pgid = child.id() as i32;
            let deadline = Instant::now() + Duration::from_secs(5);
            while !signal(pgid, 0) {
                assert!(Instant::now() < deadline, "the child never started");
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(signal(pgid, libc::SIGTERM));
            assert_eq!(
                recorded_signals_for_tests(pgid),
                [libc::SIGSTOP, libc::SIGTERM, libc::SIGCONT]
            );
            let status = child.wait().expect("reap");
            assert!(!status.success());
        }

        #[test]
        fn signal_kill_freezes_without_resuming_the_group() {
            use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};

            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .process_group(0)
                .spawn()
                .unwrap();
            let pgid = child.id() as i32;
            let result = signal_result(pgid, libc::SIGKILL, &Cell::new(STOP_WAIT));
            if result.is_err() {
                let _ = child.kill();
            }
            assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
            assert_eq!(result, Ok(()));
            assert_eq!(
                recorded_signals_for_tests(pgid),
                [libc::SIGSTOP, libc::SIGKILL]
            );
        }

        fn group_has_no_live_members_within(pgid: i32, deadline: Instant) -> bool {
            loop {
                if group_state(pgid) == GroupState::Gone {
                    return true;
                }
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        #[test]
        fn signal_kill_never_starts_the_next_shell_statement() {
            use std::os::unix::process::CommandExt as _;

            /// Kills the round's group and removes its files, also when the round fails.
            struct Round(std::process::Child, [std::path::PathBuf; 2]);
            impl Drop for Round {
                fn drop(&mut self) {
                    if let Ok(None) = self.0.try_wait() {
                        let _ = signal_raw(self.0.id() as i32, libc::SIGKILL);
                        let _ = self.0.wait();
                    }
                    for path in &self.1 {
                        let _ = std::fs::remove_file(path);
                    }
                }
            }

            const ROUNDS: usize = if cfg!(target_os = "macos") { 160 } else { 40 };
            let deadline = Instant::now() + Duration::from_secs(180);
            let mut advanced = 0;
            for round in 0..ROUNDS {
                let ready = ready_path();
                let next = ready.with_extension("next");
                let child = std::process::Command::new("/bin/bash")
                    .args(["-c", r#"touch "$1"; sleep 300; touch "$2""#, "bash"])
                    .arg(&ready)
                    .arg(&next)
                    .process_group(0)
                    .spawn()
                    .unwrap();
                let pgid = child.id() as i32;
                let mut guard = Round(child, [ready.clone(), next.clone()]);
                while !ready.exists() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(1));
                }
                let started = ready.exists();
                // Give bash time to start and wait for sleep after touch returns.
                std::thread::sleep(Duration::from_millis(10));
                let result = signal_result(pgid, libc::SIGKILL, &Cell::new(STOP_WAIT));
                let reap_deadline = deadline.min(Instant::now() + Duration::from_secs(1));
                let reaped = loop {
                    if guard.0.try_wait().unwrap().is_some() {
                        break true;
                    }
                    if Instant::now() >= reap_deadline {
                        break false;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                };
                let gone =
                    group_has_no_live_members_within(pgid, Instant::now() + Duration::from_secs(1));
                advanced += usize::from(next.exists());
                assert!(
                    started && reaped && gone && Instant::now() < deadline,
                    "round {round}: started={started}, reaped={reaped}, gone={gone}"
                );
                assert_eq!(result, Ok(()));
            }
            assert_eq!(advanced, 0, "NEXT ran in {advanced}/{ROUNDS} rounds");
        }

        #[test]
        fn signal_kill_freezes_and_kills_children_of_a_zombie_leader() {
            let ready = ready_path();
            let (mut child, _) = spawn_ready(r#"sleep 30 & echo $! > "$READY"; exit 0"#, &ready);
            let pgid = child.id() as i32;
            wait_zombie(pgid);
            let before = group_state(pgid);
            let result = signal_result(pgid, libc::SIGKILL, &Cell::new(STOP_WAIT));
            if result.is_err() {
                let _ = signal_raw(pgid, libc::SIGKILL);
            }
            assert!(child.wait().unwrap().success());
            let _ = std::fs::remove_file(ready);
            assert_eq!(before, GroupState::Live);
            assert_eq!(result, Ok(()));
            assert!(group_has_no_live_members_within(
                pgid,
                Instant::now() + Duration::from_secs(2),
            ));
            assert_eq!(
                recorded_signals_for_tests(pgid),
                [libc::SIGSTOP, libc::SIGKILL]
            );
        }

        #[test]
        fn signal_term_after_leader_eof_runs_descendant_trap() {
            use std::io::Read as _;
            use std::os::unix::process::CommandExt as _;
            use std::process::{Command, Stdio};

            const ROUNDS: usize = 20;
            let mut missed = Vec::new();
            for round in 0..ROUNDS {
                let marker = std::env::temp_dir()
                    .join(format!("chela-711-term-{}-{round}", std::process::id()));
                let _ = std::fs::remove_file(&marker);
                let mut leader = Command::new("/bin/sh")
                    .arg("-c")
                    .arg(
                        r#"
sh -c 'trap "echo cleaned > \"$1\"; exit 0" TERM
       echo ready > "$1"
       while :; do sleep 0.05; done' sh "$1" </dev/null >/dev/null 2>&1 &
i=0
while [ ! -s "$1" ] && [ "$i" -lt 200 ]; do sleep 0.01; i=$((i + 1)); done
[ -s "$1" ]
"#,
                    )
                    .arg("sh")
                    .arg(&marker)
                    .stdout(Stdio::piped())
                    .process_group(0)
                    .spawn()
                    .unwrap();
                let pgid = leader.id() as i32;
                let eof = leader.stdout.take().unwrap().read(&mut [0]);
                let term = signal_group(pgid, libc::SIGTERM);
                let deadline = Instant::now() + Duration::from_secs(1);
                let marker_value = loop {
                    let value = std::fs::read_to_string(&marker).unwrap_or_default();
                    if value == "cleaned\n" || Instant::now() >= deadline {
                        break value;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                };
                let _ = signal_raw(pgid, libc::SIGKILL);
                let status = leader.wait().unwrap();
                let _ = std::fs::remove_file(&marker);
                assert_eq!(eof.unwrap(), 0);
                if term.is_err() || marker_value != "cleaned\n" {
                    missed.push((
                        round,
                        term,
                        status,
                        marker_value,
                        recorded_signals_for_tests(pgid),
                    ));
                }
            }
            assert!(
                missed.is_empty(),
                "{}/{ROUNDS} rounds missed TERM: {missed:?}",
                missed.len()
            );
        }

        /// chela#1062: only a SIGKILL that failed for a reason other than "gone" is reported.
        #[test]
        fn kill_failure_reports_everything_but_delivery_and_esrch() {
            assert_eq!(kill_failure(true, 0), None);
            assert_eq!(kill_failure(false, libc::ESRCH), None);
            assert_eq!(
                kill_failure(false, libc::EPERM),
                Some(format!(
                    "SIGKILL of the group failed (errno {}); it may still be running",
                    libc::EPERM
                ))
            );
        }

        /// Fake ops for `term_then_kill` (chela#1156): a clock advanced 100 ms per pause, the
        /// signals sent, and which groups count as gone.
        struct Fake {
            calls: Vec<(i32, i32)>,
            now: Instant,
            pauses: u32,
        }

        impl Fake {
            fn new() -> Self {
                Self {
                    calls: Vec::new(),
                    now: Instant::now(),
                    pauses: 0,
                }
            }
        }

        /// Runs `term_then_kill` on `pgids` with fakes: `reply(pgid, sig)` is what the send
        /// returns, `gone(pgid, calls)` whether the group is gone after those calls.
        fn sweep_with(
            pgids: &[i32],
            grace: Duration,
            reply: impl Fn(i32, i32) -> Result<(), i32>,
            gone: impl Fn(i32, &[(i32, i32)]) -> bool,
        ) -> (Sweep, Fake) {
            let fake = std::cell::RefCell::new(Fake::new());
            let sweep = term_then_kill(
                pgids,
                grace,
                &mut |p, s| {
                    fake.borrow_mut().calls.push((p, s));
                    reply(p, s)
                },
                &mut |p| gone(p, &fake.borrow().calls),
                &mut || fake.borrow().now,
                &mut || {
                    let mut f = fake.borrow_mut();
                    f.now += Duration::from_millis(100);
                    f.pauses += 1;
                },
            );
            (sweep, fake.into_inner())
        }

        /// B10: a group that ignores SIGTERM gets SIGKILL after the grace; one that left does not.
        #[test]
        fn term_then_kill_kills_a_survivor() {
            let (sweep, fake) = sweep_with(
                &[10, 20],
                Duration::from_millis(300),
                |_, _| Ok(()),
                |p, calls| p == 10 && calls.contains(&(10, libc::SIGTERM)),
            );
            assert_eq!(
                fake.calls,
                [
                    (10, libc::SIGTERM),
                    (20, libc::SIGTERM),
                    (20, libc::SIGKILL)
                ]
            );
            assert_eq!(
                sweep,
                Sweep {
                    termed: vec![10, 20],
                    killed: vec![20],
                    failures: vec![]
                }
            );
            assert_eq!(fake.pauses, 3);
        }

        /// B12: every group exits on SIGTERM, so no SIGKILL is sent.
        #[test]
        fn term_then_kill_no_kill_when_all_exit() {
            let (sweep, fake) = sweep_with(
                &[10, 20],
                Duration::from_millis(300),
                |_, _| Ok(()),
                |_, _| true,
            );
            assert_eq!(fake.calls, [(10, libc::SIGTERM), (20, libc::SIGTERM)]);
            assert_eq!(
                sweep,
                Sweep {
                    termed: vec![10, 20],
                    killed: vec![],
                    failures: vec![]
                }
            );
            assert_eq!(fake.pauses, 0);
        }

        /// B13: a SIGTERM that fails (EPERM) is reported, and SIGKILL is still tried.
        #[test]
        fn term_then_kill_reports_term_failure() {
            let (sweep, fake) = sweep_with(
                &[10],
                Duration::from_millis(300),
                |_, s| {
                    if s == libc::SIGTERM {
                        Err(libc::EPERM)
                    } else {
                        Ok(())
                    }
                },
                |_, _| false,
            );
            assert_eq!(fake.calls, [(10, libc::SIGTERM), (10, libc::SIGKILL)]);
            assert_eq!(
                sweep,
                Sweep {
                    termed: vec![],
                    killed: vec![10],
                    failures: vec![format!("group 10: SIGTERM failed (errno {})", libc::EPERM)]
                }
            );
        }

        /// A failed SIGKILL reuses `kill_failure`'s text.
        #[test]
        fn term_then_kill_reports_kill_failure() {
            let (sweep, _) = sweep_with(
                &[10],
                Duration::ZERO,
                |_, s| {
                    if s == libc::SIGKILL {
                        Err(libc::EPERM)
                    } else {
                        Ok(())
                    }
                },
                |_, _| false,
            );
            assert_eq!(
                sweep,
                Sweep {
                    termed: vec![10],
                    killed: vec![],
                    failures: vec![format!(
                        "group 10: SIGKILL of the group failed (errno {}); it may still be running",
                        libc::EPERM
                    )]
                }
            );
        }

        /// B14: SIGTERM ESRCH means the group is already gone: no failure, no SIGKILL.
        #[test]
        fn term_then_kill_esrch_is_gone() {
            let (sweep, fake) = sweep_with(
                &[10],
                Duration::from_millis(300),
                |_, _| Err(libc::ESRCH),
                |_, _| false,
            );
            assert_eq!(fake.calls, [(10, libc::SIGTERM)]);
            assert_eq!(sweep, Sweep::default());
        }

        /// A zero grace sends SIGKILL without pausing.
        #[test]
        fn term_then_kill_zero_grace_kills_at_once() {
            let (sweep, fake) = sweep_with(&[10], Duration::ZERO, |_, _| Ok(()), |_, _| false);
            assert_eq!(fake.pauses, 0);
            assert_eq!(fake.calls, [(10, libc::SIGTERM), (10, libc::SIGKILL)]);
            assert_eq!(sweep.killed, vec![10]);
        }

        /// A pgid of 1 or less is never signalled, in release builds too.
        #[test]
        fn term_then_kill_never_signals_pgid_one_or_less() {
            let (sweep, fake) =
                sweep_with(&[0, 1, -5, 10], Duration::ZERO, |_, _| Ok(()), |_, _| false);
            assert_eq!(fake.calls, [(10, libc::SIGTERM), (10, libc::SIGKILL)]);
            assert_eq!(
                sweep.failures,
                [
                    "group 0: not signalled (not a child group)",
                    "group 1: not signalled (not a child group)",
                    "group -5: not signalled (not a child group)",
                ]
            );
            assert_eq!(sweep.killed, vec![10]);
        }

        struct SweepChild(std::process::Child);

        impl SweepChild {
            fn sleeping(block_fast_exit: bool) -> Self {
                use std::os::unix::process::CommandExt as _;
                let mut cmd = std::process::Command::new("/bin/sleep");
                cmd.arg("30")
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .process_group(0);
                if block_fast_exit {
                    // SAFETY: the pre-exec hook only adjusts the new child's mask.
                    unsafe {
                        cmd.pre_exec(|| {
                            let mut set = std::mem::zeroed();
                            libc::sigemptyset(&mut set);
                            libc::sigaddset(&mut set, FAST_EXIT_SIGNAL);
                            if libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
                                return Err(io::Error::last_os_error());
                            }
                            Ok(())
                        });
                    }
                }
                Self(cmd.spawn().unwrap())
            }
        }

        impl Drop for SweepChild {
            fn drop(&mut self) {
                if matches!(self.0.try_wait(), Ok(None)) {
                    // SAFETY: the unreaped leader pins our fixture's process group.
                    unsafe { libc::kill(-(self.0.id() as i32), libc::SIGKILL) };
                }
                let _ = self.0.wait();
            }
        }

        struct Unresponsive(Mutex<SweepChild>);

        impl SweepTarget for Unresponsive {
            fn request_fast_exit(&self) -> FastExitRequest {
                let child = self.0.lock().unwrap();
                SWEEP_ORDER.lock().unwrap().push(("told", Instant::now()));
                // SAFETY: the test owns the unreaped, stopped child.
                if unsafe { libc::kill(child.0.id() as i32, FAST_EXIT_SIGNAL) } == 0 {
                    FastExitRequest::Told
                } else {
                    FastExitRequest::NotEligible
                }
            }

            fn sweep_term(&self, _: &Cell<Duration>) -> Result<(), i32> {
                Ok(())
            }

            fn sweep_kill(&self, budget: &Cell<Duration>) -> Result<(), i32> {
                let child = self.0.lock().unwrap();
                SWEEP_ORDER
                    .lock()
                    .unwrap()
                    .push(("child killed", Instant::now()));
                signal_group_with_budget(child.0.id() as i32, libc::SIGKILL, budget)
            }

            fn sweep_gone(&self, _: &Cell<Duration>) -> bool {
                assert!(
                    LIVE.try_lock()
                        .expect("registry must be unlocked while waiting")
                        .shutting_down
                );
                let order = SWEEP_ORDER.lock().unwrap();
                if order.iter().any(|(event, _)| *event == "child killed") {
                    ASKED_AFTER_A_KILL.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                false
            }
        }

        static ASKED_AFTER_A_KILL: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        static SWEEP_ORDER: Mutex<Vec<(&str, Instant)>> = Mutex::new(Vec::new());

        struct Ordinary(SweepChild);

        impl SweepTarget for Ordinary {
            fn sweep_term(&self, _: &Cell<Duration>) -> Result<(), i32> {
                Ok(())
            }

            fn sweep_kill(&self, budget: &Cell<Duration>) -> Result<(), i32> {
                SWEEP_ORDER.lock().unwrap().push(("killed", Instant::now()));
                signal_group_with_budget(self.0 .0.id() as i32, libc::SIGKILL, budget)
            }

            fn sweep_gone(&self, _: &Cell<Duration>) -> bool {
                false
            }
        }

        #[test]
        fn fast_exit_tells_children_before_killing_other_groups() {
            let _serial = serial();
            for graceful in [false, true] {
                let _reset = ShutdownReset;
                let _ordinary: Vec<_> = (0..2)
                    .map(|_| {
                        let child = SweepChild::sleeping(false);
                        let pid = child.0.id();
                        let owner: Arc<dyn SweepTarget> = Arc::new(Ordinary(child));
                        (
                            TrackedGroup::with_owner(pid, Arc::downgrade(&owner)).unwrap(),
                            owner,
                        )
                    })
                    .collect();
                let child = SweepChild::sleeping(false);
                let pid = child.0.id();
                let owner = Arc::new(Unresponsive(Mutex::new(child)));
                let target: Arc<dyn SweepTarget> = owner.clone();
                let _group = TrackedGroup::with_owner(pid, Arc::downgrade(&target)).unwrap();
                SWEEP_ORDER.lock().unwrap().clear();
                let failures = if graceful {
                    terminate_all(Duration::ZERO)
                } else {
                    kill_all_failures()
                };
                assert!(failures.is_empty(), "{failures:?}");
                let order: Vec<_> = SWEEP_ORDER.lock().unwrap().iter().map(|e| e.0).collect();
                assert_eq!(
                    order,
                    ["told", "killed", "killed", "child killed"],
                    "graceful: {graceful}"
                );
            }
        }

        struct StalledSweep {
            _child: SweepChild,
        }

        impl SweepTarget for StalledSweep {
            fn sweep_term(&self, _: &Cell<Duration>) -> Result<(), i32> {
                Ok(())
            }

            fn sweep_kill(&self, _: &Cell<Duration>) -> Result<(), i32> {
                std::thread::sleep(Duration::from_secs(20));
                Ok(())
            }

            fn sweep_gone(&self, _: &Cell<Duration>) -> bool {
                false
            }
        }

        struct BusyOwner {
            child: SweepChild,
            stays_busy: bool,
            spend_window: bool,
            /// Takes the request, and only then gets busy.
            takes_request: bool,
        }

        impl SweepTarget for BusyOwner {
            fn request_fast_exit(&self) -> FastExitRequest {
                let retry = {
                    let mut order = SWEEP_ORDER.lock().unwrap();
                    let retry = order.iter().any(|(event, _)| *event == "killed");
                    if retry && !self.stays_busy {
                        order.push(("told", Instant::now()));
                    } else if order.is_empty() {
                        order.push(("busy", Instant::now()));
                    }
                    retry
                };
                if self.takes_request {
                    return FastExitRequest::Told;
                }
                if retry {
                    assert!(LIVE.try_lock().is_ok(), "retry held the registry lock");
                    assert!(!self.spend_window, "retried after the shared deadline");
                    if !self.stays_busy {
                        return FastExitRequest::Told;
                    }
                } else if self.spend_window {
                    // Simulate being descheduled during the first request pass.
                    let deadline = Instant::now() + FAST_EXIT_GRACE;
                    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
                        std::thread::sleep(left);
                    }
                }
                FastExitRequest::Busy
            }

            fn sweep_term(&self, _: &Cell<Duration>) -> Result<(), i32> {
                Ok(())
            }

            fn sweep_kill(&self, budget: &Cell<Duration>) -> Result<(), i32> {
                SWEEP_ORDER
                    .lock()
                    .unwrap()
                    .push(("busy killed", Instant::now()));
                signal_group_with_budget(self.child.0.id() as i32, libc::SIGKILL, budget)
            }

            /// Its lock is free only after another group was killed.
            fn try_sweep_kill(&self, budget: &Cell<Duration>) -> Option<Result<(), i32>> {
                let killed = |(event, _): &(&str, Instant)| event.ends_with("killed");
                let free = SWEEP_ORDER.lock().unwrap().iter().any(killed);
                free.then(|| self.sweep_kill(budget))
            }

            fn sweep_gone(&self, _: &Cell<Duration>) -> bool {
                false
            }
        }

        #[test]
        fn busy_fast_exit_owner_does_not_delay_ordinary_kill() {
            let _serial = serial();
            for graceful in [false, true] {
                for (stays_busy, spend_window) in [(false, false), (true, false), (true, true)] {
                    // A machine that takes the rest of the window away leaves no time to
                    // retry: such a run is repeated.
                    let mut runs = 0;
                    loop {
                        runs += 1;
                        let _reset = ShutdownReset;
                        let child = SweepChild::sleeping(false);
                        let pid = child.0.id();
                        let owner: Arc<dyn SweepTarget> = Arc::new(BusyOwner {
                            child,
                            stays_busy,
                            spend_window,
                            takes_request: false,
                        });
                        let _group = TrackedGroup::with_owner(pid, Arc::downgrade(&owner)).unwrap();
                        let child = SweepChild::sleeping(false);
                        let pid = child.0.id();
                        let ordinary: Arc<dyn SweepTarget> = Arc::new(Ordinary(child));
                        let _ordinary =
                            TrackedGroup::with_owner(pid, Arc::downgrade(&ordinary)).unwrap();
                        SWEEP_ORDER.lock().unwrap().clear();
                        let started = Instant::now();
                        let failures = if graceful {
                            terminate_all(Duration::ZERO)
                        } else {
                            kill_all_failures()
                        };
                        assert!(failures.is_empty(), "{failures:?}");
                        let events = SWEEP_ORDER.lock().unwrap();
                        let order: Vec<_> = events.iter().map(|e| e.0).collect();
                        let mut expected = vec!["busy", "killed"];
                        if !stays_busy && !order.contains(&"told") && runs < 5 {
                            continue;
                        }
                        if !stays_busy {
                            expected.push("told");
                        }
                        expected.push("busy killed");
                        assert_eq!(
                            order, expected,
                            "graceful={graceful}, stays_busy={stays_busy}"
                        );
                        assert!(events.last().unwrap().1 - started >= FAST_EXIT_GRACE);
                        break;
                    }
                }
            }
        }

        #[test]
        fn a_busy_owner_does_not_hold_up_the_kill_of_the_others() {
            let _serial = serial();
            for (graceful, takes_request) in
                [(false, false), (false, true), (true, false), (true, true)]
            {
                let _reset = ShutdownReset;
                let busy = SweepChild::sleeping(false);
                let told = SweepChild::sleeping(true);
                let pids = [busy.0.id(), told.0.id()];
                let owners: [Arc<dyn SweepTarget>; 2] = [
                    Arc::new(BusyOwner {
                        child: busy,
                        stays_busy: true,
                        spend_window: false,
                        takes_request,
                    }),
                    Arc::new(Unresponsive(Mutex::new(told))),
                ];
                let _groups = [0, 1].map(|i| {
                    TrackedGroup::with_owner(pids[i], Arc::downgrade(&owners[i])).unwrap()
                });
                SWEEP_ORDER.lock().unwrap().clear();
                let failures = if graceful {
                    terminate_all(Duration::ZERO)
                } else {
                    kill_all_failures()
                };
                assert!(failures.is_empty(), "{failures:?}");
                let order: Vec<_> = SWEEP_ORDER.lock().unwrap().iter().map(|e| e.0).collect();
                assert_eq!(
                    order,
                    ["busy", "told", "child killed", "busy killed"],
                    "graceful: {graceful}, takes the request: {takes_request}"
                );
            }
        }

        #[test]
        fn graceful_sweep_requests_fast_exit_before_killing_a_survivor() {
            let _serial = serial();
            let _reset = ShutdownReset;
            let child = SweepChild::sleeping(false);
            let pid = child.0.id();
            let owner = Arc::new(Unresponsive(Mutex::new(child)));
            let target: Arc<dyn SweepTarget> = owner.clone();
            let _group = TrackedGroup::with_owner(pid, Arc::downgrade(&target)).unwrap();
            SWEEP_ORDER.lock().unwrap().clear();
            assert!(terminate_all(Duration::ZERO).is_empty());
            {
                let order = SWEEP_ORDER.lock().unwrap();
                let [("told", told), ("child killed", killed)] = order[..] else {
                    panic!("{order:?}")
                };
                // Only a lower limit: a busy machine cannot make this fail.
                assert!(killed - told >= FAST_EXIT_GRACE / 2, "{:?}", killed - told);
            }
            use std::os::unix::process::ExitStatusExt as _;
            assert_eq!(
                owner.0.lock().unwrap().0.wait().unwrap().signal(),
                Some(FAST_EXIT_SIGNAL)
            );
        }

        #[test]
        fn fast_exit_waits_for_spawn_registration_but_has_a_backstop() {
            use std::os::unix::process::CommandExt as _;
            if let Some(mode) = std::env::var_os("FAST_SWEEP_FIXTURE") {
                let gate = begin_group_spawn().unwrap();
                let keeps_gate = mode == "held" || mode == "stalled";
                if !keeps_gate {
                    live().refused.push(Err("fixture sweep failure".into()));
                }
                if mode == "sweeping" {
                    drop(gate);
                    set_seam_for_tests(Some(Box::new(|point| {
                        if point == "sweep-probed" && !fast_sweep_requested() {
                            std::thread::spawn(|| fast_sweep_for_exit(|| std::process::exit(43)));
                            let deadline = Instant::now() + Duration::from_secs(3);
                            while !fast_sweep_requested() {
                                assert!(Instant::now() < deadline);
                                std::thread::sleep(Duration::from_millis(1));
                            }
                        }
                    })));
                    let child = SweepChild::sleeping(false);
                    let _group = TrackedGroup::new(child.0.id()).unwrap();
                    let _ = sweep_for_exit(Duration::from_secs(5));
                    panic!("the regular sweep did not use the fast exit action");
                }
                let registered = SweepChild::sleeping(false);
                let pid = registered.0.id();
                let owner: Arc<dyn SweepTarget> = if mode == "stalled" {
                    Arc::new(StalledSweep { _child: registered })
                } else {
                    Arc::new(Ordinary(registered))
                };
                let _group = TrackedGroup::with_owner(pid, Arc::downgrade(&owner)).unwrap();
                if keeps_gate {
                    // Before the fast exit starts: the outer test must learn the group.
                    println!("group={pid}");
                }
                std::thread::spawn(|| fast_sweep_for_exit(|| std::process::exit(42)));
                if keeps_gate {
                    // The process must end even when registration never finishes ("held")
                    // and when the sweep after that never finishes ("stalled").
                    std::thread::sleep(Duration::from_secs(10));
                } else {
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while !shutting_down() {
                        assert!(Instant::now() < deadline);
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    assert!(begin_group_spawn().is_err());
                    println!("spawn accounted for");
                    drop(gate);
                    std::thread::sleep(Duration::from_secs(5));
                }
                panic!("fast exit did not end the process");
            }
            for (mode, code) in [
                ("released", 42),
                ("held", 42),
                ("stalled", 42),
                ("sweeping", 43),
            ] {
                // The watchdog leaves 25 ms for the kills and the report. A loaded machine
                // can take them away, but not in every run.
                let mut runs = 0;
                loop {
                    runs += 1;
                    let mut late = None;
                    let mut child = SweepChild(std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "process_registry::tests::fast_exit_waits_for_spawn_registration_but_has_a_backstop", "--nocapture"])
                    .env("FAST_SWEEP_FIXTURE", mode)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .process_group(0)
                    .spawn().unwrap());
                    let deadline = Instant::now() + Duration::from_secs(3);
                    let status = loop {
                        if let Some(status) = child.0.try_wait().unwrap() {
                            break Some(status);
                        }
                        if Instant::now() >= deadline {
                            let _ = child.0.kill();
                            let _ = child.0.wait();
                            break None;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    };
                    let mut output = String::new();
                    let mut stdout = std::io::BufReader::new(child.0.stdout.take().unwrap());
                    // A group left behind keeps the pipe open: do not wait for its end.
                    while !output.contains("group=")
                        && std::io::BufRead::read_line(&mut stdout, &mut output).unwrap() > 0
                    {
                    }
                    if let Some((_, rest)) = output.split_once("group=") {
                        let pgid: i32 = rest.lines().next().unwrap().trim().parse().unwrap();
                        if mode == "stalled" || status.is_none() {
                            // SAFETY: our fixture's group; its sweep was made to do nothing.
                            unsafe { libc::kill(-pgid, libc::SIGKILL) };
                        }
                        let deadline = Instant::now() + Duration::from_secs(2);
                        // SAFETY: signal 0 only asks if our fixture's group still exists.
                        while unsafe { libc::kill(-pgid, 0) } == 0 {
                            if Instant::now() >= deadline {
                                // SAFETY: the group was seen alive just above.
                                unsafe { libc::kill(-pgid, libc::SIGKILL) };
                                late = Some("a held spawn gate left a registered group running");
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                    let status = status.unwrap_or_else(|| panic!("fast exit stalled: {mode}"));
                    assert_eq!(status.code(), Some(code), "{mode}: {output}");
                    let keeps_gate = mode == "held" || mode == "stalled";
                    assert_eq!(keeps_gate, output.contains("group="), "{output}");
                    let mut stderr = String::new();
                    std::io::Read::read_to_string(&mut child.0.stderr.take().unwrap(), &mut stderr)
                        .unwrap();
                    let expected = if keeps_gate {
                        ""
                    } else {
                        "[chela] exit sweep, fixture sweep failure\n"
                    };
                    if stderr != expected {
                        assert_eq!(stderr, "", "{mode}");
                        late = Some("no report");
                    }
                    if mode == "released" && !output.contains("spawn accounted for") {
                        late = Some("the spawn was not accounted for");
                    }
                    let Some(why) = late else { break };
                    assert!(runs < 5, "{mode}: {why}: {output}");
                }
            }
        }

        #[test]
        fn hard_sweep_kills_unresponsive_children_after_the_grace() {
            use std::os::unix::process::ExitStatusExt as _;
            let _serial = serial();
            let _reset = ShutdownReset;
            let children: Vec<_> = (0..3)
                .map(|_| {
                    let child = SweepChild::sleeping(true);
                    let pid = child.0.id();
                    assert!(signal(pid as i32, libc::SIGSTOP));
                    let mut status = 0;
                    // SAFETY: wait only for our own child to stop, without reaping it.
                    assert_eq!(
                        unsafe { libc::waitpid(pid as i32, &mut status, libc::WUNTRACED) },
                        pid as i32
                    );
                    assert!(libc::WIFSTOPPED(status));
                    let owner = Arc::new(Unresponsive(Mutex::new(child)));
                    let target: Arc<dyn SweepTarget> = owner.clone();
                    let group = TrackedGroup::with_owner(pid, Arc::downgrade(&target)).unwrap();
                    (group, owner)
                })
                .collect();
            SWEEP_ORDER.lock().unwrap().clear();
            ASKED_AFTER_A_KILL.store(false, std::sync::atomic::Ordering::SeqCst);
            let start = Instant::now();
            assert!(kill_all_failures().is_empty());
            let elapsed = start.elapsed();
            assert!(elapsed >= FAST_EXIT_GRACE, "{elapsed:?}");
            // One shared window: nobody is waited for once the kills have begun.
            assert!(
                !ASKED_AFTER_A_KILL.load(std::sync::atomic::Ordering::SeqCst),
                "each child got a window of its own"
            );
            for (_, owner) in children {
                assert_eq!(
                    owner.0.lock().unwrap().0.wait().unwrap().signal(),
                    Some(libc::SIGKILL)
                );
            }
        }

        #[test]
        fn hard_sweep_kills_a_plain_group_without_an_agent() {
            use std::os::unix::process::ExitStatusExt as _;
            let _serial = serial();
            let _reset = ShutdownReset;
            let mut child = SweepChild::sleeping(false);
            let _group = TrackedGroup::new(child.0.id()).unwrap();
            assert!(kill_all_failures().is_empty());
            assert_eq!(child.0.wait().unwrap().signal(), Some(libc::SIGKILL));
        }

        /// A fresh ready-file path under the temp dir (no file yet).
        fn ready_path() -> std::path::PathBuf {
            static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::env::temp_dir().join(format!("chela-policy-ready-{}-{n}", std::process::id()))
        }

        /// Spawns `sh -c <script>` in its own group, and waits (bounded) until `ready` holds
        /// a pid the script wrote.
        // The child is returned to the caller, which reaps it; the lint cannot see that.
        #[allow(clippy::zombie_processes)]
        fn spawn_ready(script: &str, ready: &std::path::Path) -> (std::process::Child, i32) {
            use std::os::unix::process::CommandExt as _;
            let mut child = std::process::Command::new("sh")
                .arg("-c")
                .arg(script)
                .env("READY", ready)
                .process_group(0)
                .spawn()
                .expect("spawn");
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(pid) = std::fs::read_to_string(ready)
                    .ok()
                    .and_then(|s| s.trim().parse::<i32>().ok())
                {
                    return (child, pid);
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("the script never became ready");
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        /// B10/B11 (chela#1156): a TERM-ignoring tree, grandchild included, is SIGKILLed.
        #[test]
        fn terminate_all_kills_a_term_ignoring_tree() {
            let _serial = serial();
            let _reset = ShutdownReset;
            let ready = ready_path();
            let (mut child, _) = spawn_ready(
                r#"trap "" TERM; sleep 30 & echo $! > "$READY.tmp"; mv "$READY.tmp" "$READY"; wait"#,
                &ready,
            );
            let pgid = child.id() as i32;
            let group = TrackedGroup::new(child.id()).expect("registered");
            let started = Instant::now();
            let failures = terminate_all(Duration::from_millis(300));
            assert!(failures.is_empty(), "{failures:?}");
            assert!(shutting_down());
            // Depending on when the kernel reports group liveness, the sweep may
            // already have reaped the leader. Otherwise collect it here, bounded.
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Err(e) if e.raw_os_error() == Some(libc::ECHILD) => break,
                    Err(e) => panic!("try_wait: {e}"),
                    Ok(None) => {
                        assert!(Instant::now() < deadline, "the leader survived");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            }
            assert!(
                group_gone_within(pgid, Duration::from_secs(5)),
                "the tree survived"
            );
            assert!(started.elapsed() < Duration::from_secs(10));
            assert!(recorded_signals_for_tests(pgid).contains(&libc::SIGKILL));
            drop(group);
            let _ = std::fs::remove_file(ready);
        }

        /// B12 (chela#1156): a tree that exits on SIGTERM ends well inside the grace.
        #[test]
        fn terminate_all_lets_a_term_respecting_tree_exit() {
            let _serial = serial();
            let _reset = ShutdownReset;
            let ready = ready_path();
            let (mut child, _) = spawn_ready(
                r#"echo $$ > "$READY.tmp"; mv "$READY.tmp" "$READY"; exec sleep 30"#,
                &ready,
            );
            let pgid = child.id() as i32;
            let group = TrackedGroup::new(child.id()).expect("registered");
            let start = Instant::now();
            let _failures = terminate_all(Duration::from_secs(5));
            let elapsed = start.elapsed();
            assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
            assert!(shutting_down());
            assert!(
                group_gone_within(pgid, Duration::from_secs(5)),
                "group {pgid} survived"
            );
            drop(group);
            let _ = child.wait();
            let _ = std::fs::remove_file(ready);
        }

        #[test]
        fn gone_group_gets_no_signal_after_stop_esrch() {
            let pgid = i32::MAX;
            assert_eq!(signal_raw(pgid, 0), Err(libc::ESRCH));
            for sig in [libc::SIGTERM, libc::SIGKILL] {
                assert_eq!(signal_group(pgid, sig), Err(libc::ESRCH));
                assert!(
                    recorded_signals_for_tests(pgid).is_empty(),
                    "signal {sig} after ESRCH"
                );
            }
        }

        #[test]
        fn stop_poll_interval_grows_and_caps_at_eight_ms() {
            let expected = [1, 2, 4, 8, 8].map(Duration::from_millis);
            // On a busy machine the sleeps can use up the 50 ms before the fifth poll.
            for _ in 0..50 {
                let mut child = spawn_term_ignoring_reader();
                STUCK_STOP_POLLS.set(Some(Vec::new()));
                let result = signal_group(child.id() as i32, libc::SIGKILL);
                let polls = STUCK_STOP_POLLS.take().unwrap();
                if result.is_err() {
                    let _ = child.kill();
                }
                child.wait().unwrap();
                assert_eq!(result, Ok(()));
                let intervals: Vec<_> = polls.into_iter().map(|poll| poll.interval).collect();
                let seen = intervals.len().min(expected.len());
                assert_eq!(intervals[..seen], expected[..seen]);
                if seen == expected.len() {
                    return;
                }
            }
            panic!("no freeze wait reached the fifth poll");
        }

        fn sweep_many_stuck_groups(term_first: bool) {
            use std::os::unix::process::ExitStatusExt as _;

            struct Groups(Vec<(std::process::Child, TrackedGroup)>);
            impl Drop for Groups {
                fn drop(&mut self) {
                    for (child, _) in &mut self.0 {
                        if let Ok(None) = child.try_wait() {
                            let _ = child.kill();
                            let _ = child.wait();
                        }
                    }
                }
            }

            let _serial = serial();
            let _reset = ShutdownReset;
            let mut groups = Groups(Vec::new());
            for _ in 0..40 {
                let child = spawn_term_ignoring_reader();
                let group = TrackedGroup::new(child.id()).unwrap();
                groups.0.push((child, group));
            }
            let grace = Duration::from_millis(if term_first { 100 } else { 0 });
            STUCK_STOP_POLLS.set(Some(Vec::new()));
            let start = Instant::now();
            let failures = if term_first {
                sweep_for_exit(grace).0
            } else {
                kill_all_failures()
            };
            let elapsed = start.elapsed();
            let polls = STUCK_STOP_POLLS.take().unwrap();
            assert!(!polls.is_empty());
            assert!(failures.is_empty(), "{failures:?}");
            // Leave room for scheduling, liveness checks and the post-kill poll. Without the
            // shared limit the 40 waits alone take 2 s.
            assert!(
                elapsed < grace + Duration::from_millis(200 + 1500),
                "{elapsed:?}"
            );
            // The TERM waits used the budget: the same sweep must not wait again for KILL.
            assert!(polls.iter().all(|poll| poll.term == term_first));
            for (child, group) in &mut groups.0 {
                let expected: &[_] = if term_first {
                    &[
                        libc::SIGSTOP,
                        libc::SIGTERM,
                        libc::SIGCONT,
                        libc::SIGSTOP,
                        libc::SIGKILL,
                    ]
                } else {
                    &[libc::SIGSTOP, libc::SIGKILL]
                };
                assert_eq!(recorded_signals_for_tests(group.pgid()), expected);
                if !term_first {
                    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
                } else {
                    assert_eq!(group_state(group.pgid()), GroupState::Gone);
                }
            }
        }

        #[test]
        fn exit_sweep_waits_for_stop_before_kill_after_grace() {
            let _serial = serial();
            let mut child = spawn_term_ignoring_reader();
            let pgid = child.id() as i32;
            STUCK_STOP_POLLS.set(Some(Vec::new()));
            let failures =
                terminate_groups(&[(pgid, None)], Duration::from_millis(300), Vec::new());
            let polls = STUCK_STOP_POLLS.take().unwrap();
            // The sweep normally reaps it. Clean up if it did not.
            if matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
            }
            let _ = child.wait();
            assert!(failures.is_empty(), "{failures:?}");
            assert!(polls.iter().any(|poll| poll.term), "no TERM freeze wait");
            assert!(polls.iter().any(|poll| !poll.term), "no KILL freeze wait");
            assert!(recorded_signals_for_tests(pgid).ends_with(&[libc::SIGSTOP, libc::SIGKILL]));
        }

        #[test]
        fn exit_sweep_shares_one_stop_limit() {
            sweep_many_stuck_groups(true);
        }

        #[test]
        fn kill_sweep_shares_one_stop_limit() {
            sweep_many_stuck_groups(false);
        }

        #[test]
        fn kill_all_failures_reports_and_drains_refused_groups() {
            let _serial = serial();
            let _reset = ShutdownReset;
            let failure = "group 42: test SIGKILL failure".to_owned();
            {
                let mut registry = live();
                registry.sweep_pending = true;
                registry.refused.push(Err(failure.clone()));
            }
            assert_eq!(kill_all_failures(), [failure]);
            let mut registry = live();
            let (error, stopped) = registry.refuse_group(42, Err(libc::EPERM));
            assert!(!stopped);
            assert!(
                error.to_string().contains("SIGKILL of the group failed"),
                "{error}"
            );
            assert!(registry.refused.is_empty());
        }

        /// B17: a registration after the sweep began is refused and that group is killed.
        #[test]
        fn terminate_all_refuses_later_registration() {
            use std::os::unix::process::CommandExt as _;
            let _serial = serial();
            let _reset = ShutdownReset;
            assert!(TrackedGroup::new(0).is_err());
            assert!(!signal(0, 0));
            let _failures = terminate_all(Duration::from_millis(10));
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .process_group(0)
                .spawn()
                .expect("spawn");
            let pgid = child.id() as i32;
            assert!(TrackedGroup::new(child.id()).is_err());
            assert!(!is_tracked_for_tests(pgid));
            assert!(
                live().refused.is_empty(),
                "no sweep is waiting for this refusal"
            );
            let status = child.wait().expect("reap");
            assert_eq!(
                std::os::unix::process::ExitStatusExt::signal(&status),
                Some(libc::SIGKILL)
            );
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn refusing_a_zombie_group_is_not_a_kill_failure() {
            use std::os::unix::process::CommandExt as _;
            let _serial = serial();
            let _reset = ShutdownReset;
            assert!(kill_all_failures().is_empty());
            let mut child = std::process::Command::new("true")
                .process_group(0)
                .spawn()
                .unwrap();
            wait_zombie(child.id() as i32);
            let Err((error, stopped)) = TrackedGroup::register(child.id(), None) else {
                panic!("shutdown did not refuse registration");
            };
            assert!(child.wait().unwrap().success());
            assert_eq!(error.to_string(), shutdown_refusal().to_string());
            assert!(stopped);
            assert!(live().refused.is_empty());
        }

        #[test]
        fn refused_groups_are_drained_and_waited_for_before_other_groups() {
            use std::io::Write as _;
            struct CheckOrder(i32);
            impl SweepTarget for CheckOrder {
                fn sweep_term(&self, _stop_budget: &Cell<Duration>) -> Result<(), i32> {
                    assert_eq!(group_state(self.0), GroupState::Gone);
                    Err(libc::ESRCH)
                }
                fn sweep_kill(&self, _stop_budget: &Cell<Duration>) -> Result<(), i32> {
                    unreachable!()
                }
                fn sweep_gone(&self, _stop_budget: &Cell<Duration>) -> bool {
                    unreachable!()
                }
            }

            let _serial = serial();
            let _reset = ShutdownReset;
            let mut child = spawn_term_ignoring_reader();
            let pgid = child.id() as i32;
            let other: Arc<dyn SweepTarget> = Arc::new(CheckOrder(pgid));
            let _group = TrackedGroup::with_owner(i32::MAX as u32, Arc::downgrade(&other)).unwrap();
            {
                let mut registry = live();
                registry.shutting_down = true;
                registry.sweep_pending = true;
                // Simulate delivery without instant death, and a separate failed kill.
                assert!(registry.refuse_group(pgid, Ok(())).1);
                let (error, stopped) = registry.refuse_group(pgid, Err(libc::EPERM));
                assert!(!stopped);
                assert_eq!(error.to_string(), shutdown_refusal().to_string());
            }
            let mut stdin = child.stdin.take().unwrap();
            let exit = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                stdin.write_all(b"go\n").unwrap();
                child.wait().unwrap()
            });
            let failures = terminate_all(Duration::ZERO);
            assert!(exit.join().unwrap().success());
            assert_eq!(
                failures,
                [format!(
                    "group {pgid}: {}",
                    kill_failure(false, libc::EPERM).unwrap()
                )]
            );
            let mut registry = live();
            assert!(!registry.sweep_pending);
            assert!(registry.refused.is_empty());
            let (error, _) = registry.refuse_group(pgid, Err(libc::EPERM));
            assert!(error.to_string().contains("SIGKILL"));
            assert!(registry.refused.is_empty());
        }

        /// chela#1212: an installed seam hook sees each point; cleared, nothing runs.
        #[test]
        fn seam_runs_the_installed_hook_only() {
            let _serial = serial();
            let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
            let log = std::sync::Arc::clone(&seen);
            set_seam_for_tests(Some(Box::new(move |point| {
                log.lock().unwrap().push(point);
            })));
            seam("a");
            seam("b");
            set_seam_for_tests(None);
            seam("c");
            assert_eq!(*seen.lock().unwrap(), ["a", "b"]);
        }

        /// chela#1062 review I1: a refusal whose SIGKILL did not land must not block on a
        /// leader that is still running.
        #[test]
        fn refusal_with_an_undelivered_kill_returns_promptly_and_says_so() {
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .expect("spawn");
            let start = Instant::now();
            let why = reap_after_refusal(&mut child, false).expect("still running");
            assert!(why.contains("leader not reaped"), "{why}");
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "{:?}",
                start.elapsed()
            );
            let _ = child.kill();
            assert!(
                reap_after_refusal(&mut child, true).is_none(),
                "reaped once killed"
            );
        }

        /// chela#1062: a `std` child registers, and unregisters when the guard drops.
        #[test]
        fn track_std_child_registers_until_dropped() {
            use std::os::unix::process::CommandExt as _;
            let _serial = serial();
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .process_group(0)
                .spawn()
                .expect("spawn");
            let pgid = child.id() as i32;
            let group =
                track_std_child(&mut child, begin_group_spawn().unwrap()).expect("registered");
            assert!(is_tracked_for_tests(pgid));
            drop(group);
            assert!(!is_tracked_for_tests(pgid));
            let _ = child.kill();
            let _ = child.wait();
        }

        /// chela#1010 (T-S1a): once the exit sweep has begun, registering a live group is
        /// refused and that group is killed — it cannot outlive the sweep unregistered.
        #[test]
        fn registration_after_kill_all_is_refused_and_the_group_is_gone() {
            use std::os::unix::process::CommandExt as _;
            let _serial = serial();
            let _reset = ShutdownReset;
            kill_all();
            assert!(shutting_down(), "kill_all marks the shutdown");
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .process_group(0)
                .spawn()
                .expect("spawn");
            let pgid = child.id() as i32;
            assert!(signal(pgid, 0), "positive control: the group runs");
            let refused = TrackedGroup::new(child.id());
            assert!(refused.is_err(), "registration during shutdown must fail");
            assert!(
                !is_tracked_for_tests(pgid),
                "a refused group is not registered"
            );
            let status = child.wait().expect("reap");
            assert!(
                !status.success(),
                "the refused group was killed: {status:?}"
            );
            assert!(
                group_gone_within(pgid, Duration::from_secs(5)),
                "group {pgid} survived"
            );
        }

        /// chela#1010 (T-S1b): spawns that overlap the sweep. Every group is either swept by
        /// `kill_all` (it registered first) or killed by its own registration (it lost the
        /// race); none is left running. Perturbation: drop the flag check in
        /// `TrackedGroup::new` and the late registrations survive.
        #[test]
        fn spawns_overlapping_kill_all_leave_no_live_group() {
            use std::os::unix::process::CommandExt as _;
            const THREADS: usize = 8;
            let _serial = serial();
            let _reset = ShutdownReset;
            let start = std::sync::Arc::new(std::sync::Barrier::new(THREADS + 1));
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let workers: Vec<_> = (0..THREADS)
                .map(|_| {
                    let (start, stop) =
                        (std::sync::Arc::clone(&start), std::sync::Arc::clone(&stop));
                    std::thread::spawn(move || {
                        start.wait();
                        let mut spawned = Vec::new();
                        // Spawn until the sweep refuses one, so every worker overlaps it; `stop`
                        // only bounds the loop when nothing is ever refused (the perturbation).
                        while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                            let child = std::process::Command::new("sleep")
                                .arg("30")
                                .process_group(0)
                                .spawn()
                                .expect("spawn");
                            // The guard is kept to the end: a drop would only unregister.
                            let group = TrackedGroup::new(child.id());
                            let refused = group.is_err();
                            spawned.push((child, group));
                            if refused {
                                break;
                            }
                        }
                        spawned
                    })
                })
                .collect();
            start.wait();
            // Some groups must register first: wait for one, bounded, not a fixed pause.
            let deadline = Instant::now() + Duration::from_secs(5);
            while live().groups.is_empty() {
                assert!(
                    Instant::now() < deadline,
                    "no worker registered a group within 5s"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            kill_all();
            std::thread::sleep(Duration::from_millis(30));
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let mut spawned = Vec::new();
            for worker in workers {
                spawned.extend(worker.join().expect("worker"));
            }
            let refused = spawned.iter().filter(|(_, group)| group.is_err()).count();
            let registered = spawned.len() - refused;
            let mut survivors = Vec::new();
            for (child, _group) in &mut spawned {
                let pgid = child.id() as i32;
                // Reap first: a zombie leader still answers kill(-pgid, 0).
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut reaped = false;
                while Instant::now() < deadline {
                    if child.try_wait().expect("try_wait").is_some() {
                        reaped = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                if !reaped || !group_gone_within(pgid, Duration::from_secs(1)) {
                    survivors.push(pgid);
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
            assert!(
                survivors.is_empty(),
                "groups outlived the sweep: {survivors:?}"
            );
            assert!(
                refused > 0 && registered > 0,
                "the sweep did not land between spawns ({registered} registered, {refused} refused)"
            );
        }

        /// Waits for our child `pid` to exit WITHOUT reaping it: it stays a zombie.
        fn wait_zombie(pid: i32) {
            // SAFETY: waitid on our own child; WNOWAIT leaves it unreaped.
            let rc = unsafe {
                let mut info: libc::siginfo_t = std::mem::zeroed();
                let id = pid as libc::id_t;
                libc::waitid(libc::P_PID, id, &mut info, libc::WEXITED | libc::WNOWAIT)
            };
            assert_eq!(rc, 0);
        }

        /// Whether our child `pid` was already reaped (nothing is left to wait for).
        fn already_reaped(pid: i32) -> bool {
            // SAFETY: a non-blocking waitpid on a pid this test spawned.
            let rc = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
            rc == -1 && last_errno() == libc::ECHILD
        }

        /// A TERM-ignoring leader of its own group that exits when its stdin gets a line; the
        /// trap is installed when this returns.
        #[allow(clippy::zombie_processes)] // the caller's sweep reaps it
        fn spawn_term_ignoring_reader() -> std::process::Child {
            use std::io::Read as _;
            use std::os::unix::process::CommandExt as _;
            let mut child = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(r#"trap "" TERM; echo r; read line"#)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .process_group(0)
                .spawn()
                .expect("spawn");
            let mut ready = [0u8; 2];
            let stdout = child.stdout.as_mut().unwrap();
            stdout.read_exact(&mut ready).unwrap();
            child
        }

        /// chela#372: a sweep that calls a group gone has reaped its leader, also when the
        /// leader exits between the two steps of one `gone` poll (wait and liveness probe).
        #[test]
        fn sweep_reaps_a_leader_that_exits_between_wait_and_probe() {
            use std::io::Write as _;
            struct SeamReset;
            impl Drop for SeamReset {
                fn drop(&mut self) {
                    set_seam_for_tests(None);
                }
            }
            let _serial = serial();
            let mut child = spawn_term_ignoring_reader();
            let pgid = child.id() as i32;
            let group = TrackedGroup::new(child.id()).expect("track");
            let stdin = Mutex::new(child.stdin.take());
            let _seam = SeamReset;
            set_seam_for_tests(Some(Box::new(move |point| {
                if point == "sweep-probed" {
                    if let Some(mut stdin) = stdin.lock().unwrap().take() {
                        stdin.write_all(b"go\n").unwrap();
                        wait_zombie(pgid);
                    }
                }
            })));
            let failures = terminate_group_for_tests(pgid, Duration::from_secs(30));
            drop(group);
            let reaped = already_reaped(pgid);
            let _ = child.wait();
            assert!(failures.is_empty(), "{failures:?}");
            assert!(reaped, "the sweep left its own zombie leader {pgid}");
        }

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        #[test]
        fn sweep_keeps_unowned_leader_unreaped_while_a_member_lives() {
            use std::os::unix::process::CommandExt as _;
            use std::sync::atomic::{AtomicUsize, Ordering};
            let _serial = serial();
            let mut child = std::process::Command::new("/bin/sh")
                .args(["-c", "trap '' TERM; sleep 30 & exit 0"])
                .process_group(0)
                .spawn()
                .unwrap();
            let pid = child.id();
            let pgid = pid as i32;
            let _group = TrackedGroup::new(pid).unwrap();
            wait_zombie(pgid);
            assert_eq!(group_state(pgid), GroupState::Live);
            let polls = Arc::new(AtomicUsize::new(0));
            let seen = Arc::clone(&polls);
            let thread = std::thread::current().id();
            set_seam_for_tests(Some(Box::new(move |point| {
                if point == "sweep-probed"
                    && std::thread::current().id() == thread
                    && group_state(pgid) == GroupState::Live
                {
                    // SAFETY: inspect our child's wait status without consuming it.
                    let rc = unsafe {
                        let mut info: libc::siginfo_t = std::mem::zeroed();
                        libc::waitid(
                            libc::P_PID,
                            pid as libc::id_t,
                            &mut info,
                            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                        )
                    };
                    if rc == 0 {
                        seen.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })));
            let failures = terminate_group_for_tests(pgid, Duration::from_millis(500));
            set_seam_for_tests(None);
            let reaped = already_reaped(pgid);
            let _ = child.wait();
            assert!(failures.is_empty(), "{failures:?}");
            assert!(
                polls.load(Ordering::Relaxed) >= 2,
                "leader reaped while its member lived"
            );
            assert!(reaped);
            assert_eq!(group_state(pgid), GroupState::Gone);
        }

        /// chela#372: a leader that is a zombie before the sweep's first signal is reaped too
        /// (macOS answers EPERM to that SIGTERM).
        #[test]
        fn sweep_reaps_a_leader_that_is_already_a_zombie() {
            use std::io::Write as _;
            let _serial = serial();
            let mut child = spawn_term_ignoring_reader();
            let pgid = child.id() as i32;
            let group = TrackedGroup::new(child.id()).expect("track");
            child.stdin.take().unwrap().write_all(b"go\n").unwrap();
            wait_zombie(pgid);
            let failures = terminate_group_for_tests(pgid, Duration::from_secs(30));
            drop(group);
            let reaped = already_reaped(pgid);
            let _ = child.wait();
            assert!(failures.is_empty(), "{failures:?}");
            assert!(reaped, "the sweep left its own zombie leader {pgid}");
        }

        /// chela#372: a tracked group whose only member is its unreaped (zombie) leader is
        /// swept without a failure line: macOS answers EPERM for it, which is not a survivor.
        #[test]
        fn zombie_only_group_sweeps_without_a_failure() {
            use std::io::Write as _;
            use std::os::unix::process::CommandExt as _;
            let _serial = serial();
            for sweep in ["term", "kill"] {
                let mut child = std::process::Command::new("/bin/sh")
                    .arg("-c")
                    .arg("read line")
                    .stdin(std::process::Stdio::piped())
                    .process_group(0)
                    .spawn()
                    .expect("spawn");
                let pgid = child.id() as i32;
                let group = TrackedGroup::new(child.id()).expect("track");
                child.stdin.take().unwrap().write_all(b"go\n").unwrap();
                wait_zombie(pgid);
                let failures = if sweep == "term" {
                    terminate_group_for_tests(pgid, Duration::ZERO)
                } else {
                    kill_group_for_tests(pgid)
                };
                drop(group);
                let _ = child.wait();
                assert!(failures.is_empty(), "{sweep}: {failures:?}");
            }
        }
    }
}

/// chela#765: the version every chela surface reports — `<semver>+<sha>`, where the sha is
/// the 7-character id of the commit the binary was built from, or `unknown` when the build
/// had neither `CHELA_BUILD_SHA` nor a git checkout. Set once by this crate's `build.rs`;
/// `--version`, `process_start`, the welcome banner and the MCP handshakes all read it, so
/// they cannot disagree. The semver part is `[workspace.package] version`.
pub const BUILD_VERSION: &str = env!("CHELA_BUILD_VERSION");

#[cfg(test)]
#[path = "../build_version.rs"]
mod build_version;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

/// What a [`PolicyEngine`] decided about one tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    /// This one invocation is refused; the turn continues and the model may try again.
    Deny {
        policy_id: String,
        reason: String,
    },
    /// The *capability* is refused for the rest of the run, not just this invocation.
    /// The caller must terminate rather than let the turn continue (design §7).
    DenyTerminal {
        policy_id: String,
        reason: String,
    },
}

/// chela#651 P1b: the outcome of an approval-capable evaluation
/// ([`PolicyEngine::check_with_approval`]).
///
/// Invariant: `Ask` comes ONLY from the tier rule's `RequireApproval`, and only when
/// every other layer allowed the action. A deny from any other layer (forbidden,
/// git-safety, secret, phase, hook, headless) is `Decided` and is never turned into
/// `Ask` or `Allow` on this path — not by an override, not by a session rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
    Decided(PolicyDecision),
    /// The user may approve this action. `rule_id` keys session rules
    /// ([`SessionRules`]); `reason` is shown with the request.
    Ask {
        rule_id: String,
        reason: String,
    },
}

/// Facts about the run a [`PolicyEngine`] may need to decide, independent of any
/// single tool call.
///
/// Every field is plain data so a test can build one directly — constructing it
/// must never require touching the filesystem or process environment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyContext {
    pub has_credentials: bool,
    pub credential_paths: HashSet<PathBuf>,
    /// Directories whose file contents are secret (e.g. `~/.secrets`).
    /// L2 blocks dump commands (`cat`, `head`, …) on paths under these dirs.
    pub secret_dirs: Vec<PathBuf>,
    /// Specific files loaded as secret sources (from secrets config).
    /// Auto-registered in L2 even when outside `secret_dirs`.
    pub secret_source_paths: Vec<PathBuf>,
    pub cwd: PathBuf,
    pub confinement_active: bool,
    /// Current task phase as a lowercase wire name ("planning", "executing",
    /// ...), set by the kernel from its task state each turn (chela#285).
    ///
    /// A plain `Option<String>` rather than a shared `TaskPhase` type:
    /// `chela-policy` depends on no other chela crate, and importing
    /// `chela-context`'s enum here would add that edge for a value the
    /// kernel can translate at the boundary. `None` = no task declared (or
    /// a caller that predates #285) — a `PhasePolicyLayer` treats it as "no
    /// phase restriction", so old callers keep their old behaviour.
    pub phase_tag: Option<String>,
    /// chela#286: budget cap (output tokens). `None` = no cap.
    /// Updated by the kernel from `UsageTracker` before each tool evaluation.
    pub budget_max_output_tokens: Option<u64>,
    /// chela#286: cumulative output tokens spent so far.
    pub budget_spent_output_tokens: u64,
}

/// Decides whether a tool call is permitted.
///
/// `check` takes already-parsed JSON, not the raw wire string: a policy engine
/// that cannot see the input structurally cannot reason about it. Parsing —
/// and what happens when parsing fails — is the caller's responsibility (see
/// `chela_kernel::conversation`, which treats unparsable input as a `Deny`
/// rather than routing it to an engine that would have to guess).
///
/// `ctx: None` means the caller's [`PolicyContext`] was never measured — distinct from
/// `Some(PolicyContext::default())`, which is a context an author explicitly measured and
/// found empty. `chela_kernel::ConversationRuntime` starts with `None` and only becomes
/// `Some` via `.with_policy_context(..)`; a `Default`-derived `PolicyContext` used to fill
/// that gap silently (M1a), which read as "measured: no credentials" when the truth was
/// "never measured" — see [`HeadlessPolicy::check`] for the engine that depends on telling
/// the two apart.
pub trait PolicyEngine {
    fn check(&self, tool_name: &str, input: &Value, ctx: Option<&PolicyContext>) -> PolicyDecision;

    /// Stable identifier carried on the `policy_block` event (design §7),
    /// e.g. `"allow-all"`, `"headless"`.
    fn policy_id(&self) -> &'static str;

    /// A finer-grained identifier for one denial reason, e.g. `"headless.bash-capability"`.
    /// Built from [`Self::policy_id`] rather than hand-written at each call site, so a
    /// sub-id cannot drift from the engine that owns it (chela#103 M1b review).
    fn sub_id(&self, suffix: &str) -> String {
        format!("{}.{suffix}", self.policy_id())
    }

    /// chela#651 P1b: like [`Self::check`], but the tier rule's `RequireApproval`
    /// becomes [`Approval::Ask`] instead of a deny. Only sessions with a human
    /// channel (`--approval-channel`) call it; every other mode keeps `check`.
    ///
    /// The default is correct ONLY for leaf engines that cannot produce `Ask`. Every
    /// engine that wraps another MUST override it to forward, or an `Ask` below it
    /// silently becomes the inner `check`'s deny (the chela#627 wrapper trap); each
    /// wrapper's forwarding is pinned by its own test.
    fn check_with_approval(
        &self,
        tool_name: &str,
        input: &Value,
        ctx: Option<&PolicyContext>,
    ) -> Approval {
        Approval::Decided(self.check(tool_name, input, ctx))
    }
}

/// The only engine in M1a, and still the engine behind `--policy allow-all` in M1b: allows
/// every tool call unconditionally.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllowAllPolicy;

impl PolicyEngine for AllowAllPolicy {
    fn check(
        &self,
        _tool_name: &str,
        _input: &Value,
        _ctx: Option<&PolicyContext>,
    ) -> PolicyDecision {
        PolicyDecision::Allow
    }

    fn policy_id(&self) -> &'static str {
        "allow-all"
    }
}

/// chela#625: `chela --self-test` sends a prompt to a real model, unattended, on the
/// deploy host. The probe needs exactly one action — `bash` running `echo test` — so that
/// is the only call this engine allows (surrounding whitespace ignored); anything else the
/// model tries is denied. The reason Debug-escapes and clips the model-supplied values so
/// they cannot forge report lines or inject terminal escapes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SelfTestPolicy;

impl PolicyEngine for SelfTestPolicy {
    fn check(
        &self,
        tool_name: &str,
        input: &Value,
        _ctx: Option<&PolicyContext>,
    ) -> PolicyDecision {
        let command = input.get("command").and_then(Value::as_str).map(str::trim);
        if tool_name == "bash" && command == Some("echo test") {
            return PolicyDecision::Allow;
        }
        let clip = |s: &str| s.chars().take(80).collect::<String>();
        PolicyDecision::Deny {
            policy_id: self.sub_id("probe-only"),
            reason: format!(
                "--self-test allows only `bash` running `echo test`, not {:?} {:?}",
                clip(tool_name),
                clip(command.unwrap_or("<no command>"))
            ),
        }
    }

    fn policy_id(&self) -> &'static str {
        "self-test"
    }
}

const BASH_CAPABILITY: &str = "bash-capability";
pub const BASH_OPT_OUT: &str = "Pass --policy allow-all"; // the binary names its remedy before it

/// chela#610 (R6): tools whose input is an arbitrary shell command — the same
/// security surface as `bash`, so every name-keyed policy layer must classify them
/// identically. A const slice (like `PLANNING_ALLOWED_TOOLS`) so tests can assert
/// exact membership.
pub const COMMAND_TOOLS: &[&str] = &["bash", "monitor_start"];

/// Whether `name` is a command-execution tool (see [`COMMAND_TOOLS`]).
#[must_use]
pub fn is_command_tool(name: &str) -> bool {
    COMMAND_TOOLS.contains(&name)
}
const CREDENTIAL_PATH: &str = "credential-path";
const SECRET_PATH: &str = "secret-path";
const CONFINEMENT_OVERRIDE: &str = "confinement-override";
/// chela#517 A5: secret-LIKE paths caught by name pattern, not configuration.
const SECRET_PATTERN: &str = "secret-pattern";

/// Commands that only inspect metadata — allowed on secret paths.
const METADATA_COMMANDS: &[&str] = &["ls", "stat", "test", "["];

/// Commands that source/dot-include files — allowed for backward compat.
const SOURCE_COMMANDS: &[&str] = &["source", "."];

/// The message to put on the wire when `allow-all` is in effect while credentials are
/// present, or `None` if there is nothing to record.
///
/// Not fatal, not interactive — a record that enforcement was waived, so an operator reading
/// the stream can tell an unpoliced run from a policed one without inspecting argv
/// (chela#103 M1b brief: M1a's hard-error-on-headless behaviour trains every caller into
/// adding this flag permanently, and nothing on the wire recorded that before this).
///
/// `explicit` distinguishes an operator-typed `--policy allow-all` from `--policy`
/// auto-detect landing on `allow-all` anyway — the two need different wording, since
/// pointing an operator at "argv" for a flag they never typed sends them looking in the
/// wrong place. Since gobikom/chela#114 closed, `any_known_credential_exists` (the auto-
/// detect trigger) and `ctx.has_credentials` check the identical credential-path set, so
/// the auto-detected branch below is reachable only through the time gap between when
/// `main.rs` resolves the policy choice and when it later builds `PolicyContext` — not
/// through a scope mismatch between the two checks.
#[must_use]
pub fn allow_all_waiver_message(
    selected_allow_all: bool,
    explicit: bool,
    ctx: &PolicyContext,
) -> Option<String> {
    (selected_allow_all && ctx.has_credentials).then(|| {
        if explicit {
            "credentials are present on disk and --policy allow-all waives headless \
             enforcement for this run; the bash capability is not gated"
                .to_string()
        } else {
            "credentials are present on disk, no --policy flag was given, and no \
             credential was on disk at the moment --policy auto-detect ran, so this run \
             defaulted to allow-all; the bash capability is not gated. Pass --policy \
             headless to enforce."
                .to_string()
        }
    })
}

/// v1's credential-aware engine (chela#103 M1b).
///
/// Stateless by design, same as [`AllowAllPolicy`]: everything it needs arrives on
/// `check`'s `input`/`ctx` parameters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HeadlessPolicy;

impl PolicyEngine for HeadlessPolicy {
    /// # L1 — structural capability denial (closes chela#24)
    ///
    /// Runs before any argument inspection. `bash` is denied outright — the CAPABILITY
    /// for the rest of the run, not just this call — when credentials are on disk and
    /// chela's own filesystem confinement is not active. An argument filter alone cannot
    /// close this class: `chela_tools::sandbox`'s `enabled` defaults to `false`, so the
    /// path that ships today runs `bash` as the harness's own UID with the `0600`
    /// credential store readable by it (chela#73).
    ///
    /// `ctx: None` (never measured) is denied the same as `Some` credentials-present: a
    /// run built without `.with_policy_context(..)` has not proven bash is safe, and
    /// treating "unknown" as "safe" is exactly the derived-`Default` trap this engine
    /// exists to close (see the trait doc on [`PolicyEngine::check`]).
    ///
    /// # Between L1 and L2 — a per-call confinement-override request
    ///
    /// `ctx.confinement_active` is a fact about the RUN; `bash`'s own schema lets a single
    /// CALL ask to widen it (`dangerouslyDisableSandbox: true`, `filesystemMode: "off"`).
    /// Whenever credentials are present, a call requesting that is denied — not terminally
    /// (the model can simply retry without the field), but before L2, since a call trying
    /// to defeat confinement is not a "read a path" question L2's matcher is built for
    /// (chela#103 M1b review).
    ///
    /// # L2 — credential-negative matrix (best effort, defence in depth)
    ///
    /// Reached only once `bash` clears L1 (confinement active, or no credentials at all).
    /// The command text is scanned for the six vectors named in the M1b brief: direct
    /// read, `find`/`-name` glob, shell expansion, interpreter-embedded path,
    /// redirect/copy, and base64.
    ///
    /// **This is not a boundary and must never be described as closing, preventing, or
    /// blocking credential exfiltration.** It is a text scan over a shell command string,
    /// bypassable by construction: variable indirection
    /// (`p=$HOME/.chela/credentials.json; cat $p`), nested `sh -c`, `xxd`/`od`/`strings`,
    /// a glob that is not `-name`/`-iname`, a runtime-decoded path, brace expansion
    /// (`cat ~/.chela/{credentials,x}.json`), or a symlink planted into the workspace.
    /// Known bypass classes are tracked in gobikom/chela#112 rather than accepted silently.
    fn check(&self, tool_name: &str, input: &Value, ctx: Option<&PolicyContext>) -> PolicyDecision {
        if !is_command_tool(tool_name) {
            // Not this engine's concern: `read_file`/`edit_file`/`grep_search` are already
            // workspace-confined by `file_ops::normalize_path` (PR #20 R2-H2), independent
            // of any policy engine — verified, not assumed, in the M1b PR.
            return PolicyDecision::Allow;
        }

        let Some(ctx) = ctx else {
            return PolicyDecision::DenyTerminal {
                policy_id: self.sub_id(BASH_CAPABILITY),
                reason: "policy context was never measured for this run (has_credentials \
                    and confinement are unknown, not confirmed absent); headless denies \
                    `bash` rather than guess at an unmeasured fact. Pass --policy \
                    allow-all to run without this engine."
                    .to_string(),
            };
        };

        if ctx.has_credentials && !ctx.confinement_active {
            return PolicyDecision::DenyTerminal {
                policy_id: self.sub_id(BASH_CAPABILITY),
                reason: format!(
                    "credentials are present on disk ({} path(s) tracked) and chela's own \
                     filesystem confinement is not active; the `bash` capability is denied \
                     for the rest of this run (chela#24). {BASH_OPT_OUT} to opt \
                     out explicitly.",
                    ctx.credential_paths.len()
                ),
            };
        }

        if ctx.has_credentials {
            if let Some(requested) = confinement_override_requested(input) {
                return PolicyDecision::Deny {
                    policy_id: self.sub_id(CONFINEMENT_OVERRIDE),
                    reason: format!(
                        "credentials are present on disk and this call asks to widen \
                         filesystem confinement ({requested}); denying this call rather \
                         than letting one invocation defeat a run-level guarantee \
                         (chela#24)."
                    ),
                };
            }
        }

        if let Some(reason) = l2_matrix_check(input, ctx) {
            return PolicyDecision::Deny {
                policy_id: self.sub_id(CREDENTIAL_PATH),
                reason,
            };
        }

        match l2_secret_check(input, ctx) {
            Some(reason) => PolicyDecision::Deny {
                policy_id: self.sub_id(SECRET_PATH),
                reason,
            },
            None => match l2_secret_pattern_check(input) {
                // chela#517 A5: config-independent pattern guard. l2_secret_check
                // only knows CONFIGURED paths — the observed leak (od -c on an
                // unconfigured merger-bot.env) sailed past it. This check matches
                // secret-like PATH NAMES for content-reading commands regardless
                // of what the operator configured.
                Some(reason) => PolicyDecision::Deny {
                    policy_id: self.sub_id(SECRET_PATTERN),
                    reason,
                },
                None => PolicyDecision::Allow,
            },
        }
    }

    fn policy_id(&self) -> &'static str {
        "headless"
    }
}

/// Tool names the phase layer and the kernel share (chela#285). Declared here
/// — the policy's home — rather than as string literals at each call site, so
/// the kernel's interception list and this layer's allow-list cannot drift.
pub const DONE_TOOL_NAME: &str = "done";
pub const SET_TASK_GOAL_TOOL: &str = "set_task_goal";
pub const UPDATE_TASK_AC_TOOL: &str = "update_task_ac";
pub const TASK_PHASE_TOOL: &str = "task_phase";
/// chela#888 P3a: durable session goal tools (intercepted by the runtime).
pub const GET_GOAL_TOOL: &str = "get_goal";
pub const SET_GOAL_TOOL: &str = "set_goal";
/// chela#999 PR-4: the wake self-check answer, offered only in a `--proactive` session.
pub const GOAL_STATUS_TOOL: &str = "goal_status";

/// Tools allowed while `phase_tag == "planning"` (chela#285 AC8, Plan/Act mode).
///
/// A const slice (not a `match`) so a test can assert the exact membership —
/// the list IS the behaviour, and an item silently dropped from a `match` arm
/// changes policy with no visible diff.
pub const PLANNING_ALLOWED_TOOLS: &[&str] = &[
    // chela#610: monitor_check/monitor_stop are read+cleanup safe in planning;
    // monitor_start stays absent — it is command execution (see COMMAND_TOOLS).
    "monitor_check",
    "monitor_stop",
    "read_file",
    "grep_search",
    "glob_search",
    "http_fetch",
    "web_search",
    "agent_list",
    "agent_status",
    "report_phase",
    // chela#651 P1d: proposing a plan and reporting its steps is planning.
    "propose_plan",
    "plan_step",
    DONE_TOOL_NAME,
    SET_TASK_GOAL_TOOL,
    UPDATE_TASK_AC_TOOL,
    TASK_PHASE_TOOL,
    GET_GOAL_TOOL,
    SET_GOAL_TOOL,
    // chela#999 PR-4: the wake self-check answer is a goal-state report, not workspace work.
    GOAL_STATUS_TOOL,
];

/// Plan/Act mode as a policy layer (chela#285 Step 6).
///
/// Holds `Box<dyn PolicyEngine>` DIRECTLY rather than being generic over `P`:
/// `ConversationRuntime` stores its engine as `Box<dyn PolicyEngine>`, and a
/// generic `PhasePolicyLayer<P>` cannot wrap an unsized `dyn PolicyEngine`
/// (the impl needs `P: Sized`). Wrapping the box keeps the layer composable
/// at every existing construction site.
///
/// Denies are SOFT (`Deny`, not `DenyTerminal`): the model can transition to
/// `Executing` with `task_phase` and retry — the point is to make the
/// plan/act boundary visible and enforceable, not to strand the run.
pub struct PhasePolicyLayer {
    inner: Box<dyn PolicyEngine>,
}

impl PhasePolicyLayer {
    #[must_use]
    pub fn new(inner: Box<dyn PolicyEngine>) -> Self {
        Self { inner }
    }
}

impl PhasePolicyLayer {
    fn plan_mode_denial(
        &self,
        tool_name: &str,
        ctx: Option<&PolicyContext>,
    ) -> Option<PolicyDecision> {
        if let Some(ctx) = ctx {
            if ctx.phase_tag.as_deref() == Some("planning")
                && !PLANNING_ALLOWED_TOOLS.contains(&tool_name)
                // MCP tools are served through the bridge under a provider
                // prefix; the phase layer cannot know which are read-only, so
                // they pass through to the inner engine rather than being
                // blanket-denied.
                && !tool_name.starts_with("mcp__")
            {
                return Some(PolicyDecision::Deny {
                    policy_id: self.sub_id("plan-mode"),
                    reason: format!(
                        "In Planning phase — {tool_name} is not allowed. Read-only tools \
                         and task-state tools are available; transition to Executing with \
                         the task_phase tool first."
                    ),
                });
            }
        }
        None
    }
}

impl PolicyEngine for PhasePolicyLayer {
    fn check(&self, tool_name: &str, input: &Value, ctx: Option<&PolicyContext>) -> PolicyDecision {
        self.plan_mode_denial(tool_name, ctx)
            .unwrap_or_else(|| self.inner.check(tool_name, input, ctx))
    }

    fn check_with_approval(
        &self,
        tool_name: &str,
        input: &Value,
        ctx: Option<&PolicyContext>,
    ) -> Approval {
        match self.plan_mode_denial(tool_name, ctx) {
            Some(denial) => Approval::Decided(denial),
            None => self.inner.check_with_approval(tool_name, input, ctx),
        }
    }

    fn policy_id(&self) -> &'static str {
        "phase-policy"
    }
}

// chela#286: blanket impl so `Box<dyn PolicyEngine>` can be used as inner in
// PolicyChain and PhasePolicyLayer construction sites.
impl PolicyEngine for Box<dyn PolicyEngine> {
    fn check(&self, tool_name: &str, input: &Value, ctx: Option<&PolicyContext>) -> PolicyDecision {
        (**self).check(tool_name, input, ctx)
    }
    fn policy_id(&self) -> &'static str {
        (**self).policy_id()
    }
    fn check_with_approval(
        &self,
        tool_name: &str,
        input: &Value,
        ctx: Option<&PolicyContext>,
    ) -> Approval {
        (**self).check_with_approval(tool_name, input, ctx)
    }
}

/// chela#286: evaluates N policies in registration order. First Deny or
/// DenyTerminal wins; if all Allow, the chain Allows. Empty chain → Allow
/// (fail-open, same as AllowAllPolicy).
#[derive(Default)]
pub struct PolicyChain {
    policies: Vec<Box<dyn PolicyEngine>>,
}

impl PolicyChain {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn push(mut self, policy: impl PolicyEngine + 'static) -> Self {
        self.policies.push(Box::new(policy));
        self
    }

    #[must_use]
    pub fn push_boxed(mut self, policy: Box<dyn PolicyEngine>) -> Self {
        self.policies.push(policy);
        self
    }
}

impl PolicyEngine for PolicyChain {
    fn check(&self, tool_name: &str, input: &Value, ctx: Option<&PolicyContext>) -> PolicyDecision {
        for policy in &self.policies {
            let decision = policy.check(tool_name, input, ctx);
            if !matches!(decision, PolicyDecision::Allow) {
                return decision;
            }
        }
        PolicyDecision::Allow
    }

    /// Every layer is evaluated (no short-circuit on `Ask`): the first deny from any
    /// layer wins — the same "first deny" rule as [`Self::check`] — and an `Ask` stands
    /// only when every other layer allowed. Two `Ask`s keep the first.
    fn check_with_approval(
        &self,
        tool_name: &str,
        input: &Value,
        ctx: Option<&PolicyContext>,
    ) -> Approval {
        let mut ask = None;
        for policy in &self.policies {
            match policy.check_with_approval(tool_name, input, ctx) {
                Approval::Decided(PolicyDecision::Allow) => {}
                Approval::Decided(denial) => return Approval::Decided(denial),
                asked @ Approval::Ask { .. } => {
                    ask.get_or_insert(asked);
                }
            }
        }
        ask.unwrap_or(Approval::Decided(PolicyDecision::Allow))
    }

    fn policy_id(&self) -> &'static str {
        "chain"
    }
}

/// chela#286: blocks pushes to main/master, force pushes, and direct PR
/// merges (require safe-merge) in command tools such as `bash` and `monitor_start`.
///
/// The whitespace and simple-command readings are additive. Simple commands are
/// also read with quote removal, path-qualified git and gh names, and bounded
/// recursion into a command string given to a nested shell. Only the outer
/// whitespace reading supplies the `safe-merge` exemption; a delete flag excuses
/// a protected ref only in the whitespace reading.
///
/// Not modeled: variables, substitutions that yield relevant words, backticks,
/// command substitutions inside double quotes, scripts read from a file or stdin
/// (including here-documents and pipes), `$'...'` and `env -S` strings, a redirect
/// between a shell and its command string, aliases, and options not in `plain_words`.
///
/// Here-document prose, and `echo` or `grep` words that spell out a nested shell command
/// outside quotes, can be refused; that is accepted.
///
/// Text-level command scanning is a best-effort guardrail, not a security
/// boundary. For stronger enforcement, use git server-side hooks or branch
/// protection rules.
#[derive(Debug, Clone, Copy, Default)]
pub struct GitSafetyPolicy;

impl PolicyEngine for GitSafetyPolicy {
    fn check(
        &self,
        tool_name: &str,
        input: &Value,
        _ctx: Option<&PolicyContext>,
    ) -> PolicyDecision {
        if !is_command_tool(tool_name) {
            return PolicyDecision::Allow;
        }
        let command = input.get("command").and_then(|v| v.as_str()).unwrap_or("");
        if command.is_empty() {
            return PolicyDecision::Deny {
                policy_id: self.sub_id("unreadable"),
                reason: "git-safety cannot inspect this bash call's command — \
                         denying rather than guessing"
                    .to_string(),
            };
        }

        if is_push_to_protected(command) {
            return PolicyDecision::Deny {
                policy_id: self.sub_id("push-main"),
                reason: "blocked: pushing to main/master is not allowed. \
                         Recovery: create a PR branch instead — \
                         git checkout -b fix/xxx"
                    .to_string(),
            };
        }

        if is_force_push(command) {
            return PolicyDecision::Deny {
                policy_id: self.sub_id("force-push"),
                reason: "blocked: --force push is not allowed. \
                         Recovery: use --force-with-lease or create a new commit"
                    .to_string(),
            };
        }

        if is_direct_pr_merge(command) {
            return PolicyDecision::Deny {
                policy_id: self.sub_id("direct-merge"),
                reason: "blocked: direct `gh pr merge` is not allowed. \
                         Recovery: use safe-merge instead"
                    .to_string(),
            };
        }

        PolicyDecision::Allow
    }

    fn policy_id(&self) -> &'static str {
        "git-safety"
    }
}

#[derive(Default)]
struct ShellWord {
    text: String,
    glob: bool,
}

type SimpleCmd = Vec<ShellWord>;

struct Unprovable;

#[derive(Clone, Copy, PartialEq)]
enum Redirect {
    Input,
    Sink,
    File,
}

#[derive(Default)]
struct Sinks {
    unsafe_output: bool,
    files: Vec<String>,
}

// A plain `>` target that is literal (unquoted, glob-free) and passes `plain_target` is kept
// in `files` for the one-command rule; any other target but /dev/null is an unsafe output.
// A plain target is a relative ASCII path (no leading `/` or `~`, no `..`) with no git
// component, even after the Windows trailing-dot/space strip, and no git/gh piece.
fn plain_target(path: &str) -> bool {
    path.is_ascii()
        && !path.starts_with(['/', '~'])
        && path.split('/').all(|part| {
            let name = part.trim_end_matches(['.', ' ']);
            let low = name.to_ascii_lowercase();
            (!name.is_empty() || matches!(part, "" | "."))
                && !names_git_dir(name)
                && !low.starts_with(".git")
                && low != "gitconfig"
        })
        && git_mention([path], true).is_none()
}

fn finish_shell_word(
    word: &mut Option<ShellWord>,
    argv: &mut SimpleCmd,
    redirect: &mut Option<Redirect>,
    quoted: &mut bool,
    sinks: &mut Sinks,
) {
    if let Some(word) = word.take() {
        match redirect.take() {
            None => argv.push(word),
            Some(Redirect::Input) => {}
            Some(_) if word.text == "/dev/null" => {}
            Some(Redirect::File) if !*quoted && !word.glob && plain_target(&word.text) => {
                sinks.files.push(word.text);
            }
            Some(_) => sinks.unsafe_output = true,
        }
    }
    *quoted = false;
}

// `@{N}`, `@{-N}`, `@{u}`, `@{upstream}` and `@{push}` carry no `,` or `..`, so bash does not
// brace-expand them (a `{` opens a group only at the start of a command).
fn reflog_selector(body: &str) -> bool {
    let digits = body.strip_prefix('-').unwrap_or(body);
    matches!(body, "u" | "upstream" | "push")
        || (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn lex_simple_commands(command: &str) -> Result<(Vec<SimpleCmd>, Sinks), Unprovable> {
    let mut chars = command.chars().peekable();
    let mut commands = Vec::new();
    let mut argv = Vec::new();
    let mut word: Option<ShellWord> = None;
    let mut quote = None;
    let mut redirect = None;
    let mut sinks = Sinks::default();
    let mut quoted = false;
    let mut literal_digits = true;
    while let Some(c) = chars.next() {
        if c == '\0' {
            return Err(Unprovable);
        }
        if c == '\\' && quote != Some('\'') {
            let next = chars.next().ok_or(Unprovable)?;
            match (quote, next) {
                (_, '\n') => continue,
                (Some('"'), '\\' | '"' | '$' | '`') | (None, _) => {}
                _ => word.get_or_insert_default().text.push('\\'),
            }
            if next == '\0' {
                return Err(Unprovable);
            }
            word.get_or_insert_default().text.push(next);
            literal_digits = false;
            quoted = true;
            continue;
        }
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if q == '"' && matches!(c, '$' | '`') {
                return Err(Unprovable);
            } else {
                word.get_or_insert_default().text.push(c);
            }
            continue;
        }
        match c {
            '\'' | '"' => {
                word.get_or_insert_default();
                literal_digits = false;
                quoted = true;
                quote = Some(c);
            }
            '{' if word.as_ref().is_some_and(|w| w.text.ends_with('@')) => {
                let body: String = chars.clone().take_while(|&c| c != '}').collect();
                let len = body.chars().count();
                if chars.clone().nth(len) != Some('}') || !reflog_selector(&body) {
                    return Err(Unprovable);
                }
                chars.by_ref().take(len + 1).for_each(drop);
                word.get_or_insert_default()
                    .text
                    .push_str(&format!("{{{body}}}"));
                literal_digits = false;
            }
            '$' | '`' | '{' | '}' => return Err(Unprovable),
            '#' if word.is_none() => {
                while chars.peek().is_some_and(|&c| c != '\n') {
                    chars.next();
                }
            }
            ' ' | '\t' => {
                finish_shell_word(&mut word, &mut argv, &mut redirect, &mut quoted, &mut sinks);
                literal_digits = true;
            }
            ';' | '&' | '|' | '\n' | '(' | ')' if c != '&' || chars.peek() != Some(&'>') => {
                finish_shell_word(&mut word, &mut argv, &mut redirect, &mut quoted, &mut sinks);
                if redirect.is_some() || (c == '(' && !argv.is_empty()) {
                    return Err(Unprovable);
                }
                if !argv.is_empty() {
                    commands.push(std::mem::take(&mut argv));
                }
                literal_digits = true;
            }
            '>' | '<' | '&' if c != '&' || chars.peek() == Some(&'>') => {
                let fd = if redirect.is_none() && literal_digits {
                    word.take()
                } else {
                    None
                };
                finish_shell_word(&mut word, &mut argv, &mut redirect, &mut quoted, &mut sinks);
                if redirect.is_some() {
                    return Err(Unprovable);
                }
                let fd = fd.as_ref().map(|word| word.text.as_str());
                if c == '<' {
                    if chars
                        .peek()
                        .is_some_and(|c| matches!(c, '<' | '(' | '>' | '&'))
                    {
                        return Err(Unprovable);
                    }
                    redirect = Some(Redirect::Input);
                } else if c == '>' && chars.next_if_eq(&'&').is_some() {
                    if !matches!(
                        (fd, chars.next()),
                        (Some("2"), Some('1')) | (Some("1"), Some('2'))
                    ) || chars
                        .peek()
                        .is_some_and(|c| !matches!(c, ' ' | '\t' | '\n' | ';' | '|' | '&' | ')'))
                    {
                        return Err(Unprovable);
                    }
                } else {
                    if c == '&' {
                        chars.next();
                    }
                    if chars.next_if_eq(&'>').is_some()
                        || chars.next_if_eq(&'|').is_some()
                        || !matches!((c, fd), ('>', None | Some("1" | "2")) | ('&', None))
                    {
                        sinks.unsafe_output = true;
                    }
                    redirect = Some(if c == '>' {
                        Redirect::File
                    } else {
                        Redirect::Sink
                    });
                }
                literal_digits = true;
            }
            _ => {
                literal_digits &= c.is_ascii_digit();
                let word = word.get_or_insert_default();
                word.text.push(c);
                word.glob |= matches!(c, '*' | '?' | '[');
            }
        }
    }
    finish_shell_word(&mut word, &mut argv, &mut redirect, &mut quoted, &mut sinks);
    if quote.is_some() || redirect.is_some() {
        return Err(Unprovable);
    }
    if !argv.is_empty() {
        commands.push(argv);
    }
    Ok((commands, sinks))
}

// `globs` false reports only literal git/gh pieces, not what a glob could expand to.
fn git_mention<'a>(words: impl IntoIterator<Item = &'a str>, globs: bool) -> Option<&'static str> {
    let mut gh = false;
    for word in words {
        for piece in word.split(|c| !glob_name_char(c)) {
            if piece.eq_ignore_ascii_case("git") || git_exec_name(piece) {
                return Some("git_unproven");
            }
            gh |= piece.eq_ignore_ascii_case("gh");
        }
        if !globs || matches!(word, "[" | "[[") || !word.contains(['*', '?', '[', '(']) {
            continue;
        }
        let (Some(git), Some(exec), Some(h)) = (
            glob_could_name(word, b"git", false),
            glob_could_name(word, b"git-", true),
            glob_could_name(word, b"gh", false),
        ) else {
            return Some("git_unproven");
        };
        if git || exec {
            return Some("git_unproven");
        }
        gh |= h;
    }
    gh.then_some("gh_unproven")
}

fn glob_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')
}

// Over-approximate whether glob `text` can yield a piece (split at non-name
// characters) named `target`, or starting with it if `prefix`. A `[` takes one
// arbitrary character and may close at any later `]`, since quote removal
// hides which one is real. An extglob group matches any run and its body is
// scanned too (bash runs `!(...)` as a subshell). None: a `[` never closes or
// a group is unbalanced. States are the target prefix lengths matched so far.
fn glob_could_name(text: &str, target: &[u8], prefix: bool) -> Option<bool> {
    let end = 1u16 << target.len();
    let step = |states: u16, any: bool, c: char| {
        let mut next = if prefix { states & end } else { 0 };
        for (i, &byte) in target.iter().enumerate() {
            if states & (1 << i) != 0 && (any || c.eq_ignore_ascii_case(&char::from(byte))) {
                next |= 1 << (i + 1);
            }
        }
        next
    };
    let star = |states: u16| (0..target.len()).fold(states, |s, _| s | s << 1) & ((end << 1) - 1);
    let (mut states, mut pending, mut found, mut open) = (1u16, 0u16, false, false);
    let mut groups = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if (matches!(c, '@' | '!' | '+' | '*' | '?') && chars.next_if_eq(&'(').is_some())
            || (c == '(' && !groups.is_empty())
        {
            groups.push(star(states));
            states = 1;
            continue;
        }
        if c == ')' {
            if let Some(after) = groups.pop() {
                states |= after;
                continue;
            }
        }
        found |= states & end != 0 && !glob_name_char(c) && !matches!(c, '*' | '?');
        states = match c {
            '*' => star(states),
            '?' => step(states, true, c),
            '[' => {
                open = true;
                pending |= step(states, true, c);
                1
            }
            ']' => {
                open = false;
                1 | pending
            }
            c if glob_name_char(c) => step(states, false, c),
            _ => 1,
        };
    }
    found |= states & end != 0;
    (!open && groups.is_empty()).then_some(found)
}

// A `.git` (or Git config/attributes/modules file) path component lets an allowlisted command (`checkout` with another
// work tree, `clone`, `worktree add`) plant hooks or config. Without dotglob,
// only a glob component containing a literal `.` can match it.
fn names_git_dir(word: &str) -> bool {
    let names: [&[u8]; 4] = [b".git", b".gitconfig", b".gitmodules", b".gitattributes"];
    // Windows 8.3 short names (`GIT~1`) reach the same files; digits may be globbed.
    let short = word.split(['/', '\\']).any(|part| {
        part.rsplit_once('~').is_some_and(|(stem, num)| {
            !num.is_empty()
                && num
                    .chars()
                    .all(|c| c.is_ascii_digit() || "*?[]-!^".contains(c))
                && [&b"git"[..], b"gitcon", b"gitmod", b"gitatt"]
                    .iter()
                    .any(|name| glob_could_name(stem, name, false) != Some(false))
        })
    });
    short
        || word.split(|c| !glob_name_char(c)).any(|piece| {
            names
                .iter()
                .any(|name| piece.as_bytes().eq_ignore_ascii_case(name))
        })
        || word.split(['/', '\\']).any(|part| {
            part.contains('.')
                && part.contains(['*', '?', '[', '('])
                && names
                    .iter()
                    .any(|name| glob_could_name(part, name, false) != Some(false))
        })
}

fn git_exec_name(program: &str) -> bool {
    program
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("git-"))
}

fn shell_assignment(word: &str) -> Option<&str> {
    let (name, _) = word.split_once('=')?;
    let mut chars = name.chars();
    (chars
        .next()
        .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric()))
    .then_some(name)
}

const AGENT_CLIS: &[&str] = &["chela", "claude", "codex", "opencode", "gemini", "aider"];
const AGENT_LAUNCHERS: &str = "sh bash zsh dash ksh mksh env exec nohup timeout time nice xargs find npx uvx pnpx bunx tmux screen setsid stdbuf command builtin sudo doas caffeinate script gtimeout unbuffer ionice chrt taskset flock arch systemd-run";
// (program, subcommands that run a named program, operands are package names)
const SUBCOMMAND_LAUNCHERS: &[(&str, &[&str], bool)] = &[
    ("cargo", &["run", "r"], false),
    ("npm", &["exec", "x"], true),
    ("pnpm", &["exec", "dlx"], true),
    ("yarn", &["exec", "dlx"], true),
    ("bun", &["x"], true),
    ("pipx", &["run"], true),
];
const AGENT_UNPROVEN: &str = "agent_spawn_unproven";

fn agent_tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c.is_whitespace() || ";&|()<>{}$`'\"\\=".contains(c))
        .map(shell_basename)
}

fn normalize_agent_text(text: &str) -> String {
    text.replace("$'", "'")
        .replace("$\"", "\"")
        .replace(['\'', '"', '\\'], "")
}

fn agent_name(program: &str) -> bool {
    AGENT_CLIS
        .iter()
        .any(|name| name.eq_ignore_ascii_case(program))
}

fn has_agent_token(text: &str) -> bool {
    agent_tokens(text).any(agent_name)
}

fn agent_assignment(word: &str) -> bool {
    let mut brackets = 0_usize;
    let Some((equals, _)) = word.char_indices().find(|&(_, c)| match c {
        '[' => {
            brackets += 1;
            false
        }
        ']' => {
            brackets = brackets.saturating_sub(1);
            false
        }
        '=' => brackets == 0,
        _ => false,
    }) else {
        return false;
    };
    let prefix = &word[..equals];
    let prefix = prefix.strip_suffix('+').unwrap_or(prefix);
    let name = if let Some((name, index)) = prefix.split_once('[') {
        if !index.ends_with(']') {
            return false;
        }
        name
    } else {
        prefix
    };
    agent_identifier(name)
}

fn agent_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

fn plain_agent_word(word: &str) -> bool {
    !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./:=@%+,-".contains(&b))
}

fn literal_agent_redirect(token: &str) -> bool {
    if let Some(fd) = token.strip_prefix("<&") {
        return !fd.is_empty() && fd.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(file) = token
        .strip_prefix(">>")
        .or_else(|| token.strip_prefix(['<', '>']))
    {
        return plain_agent_word(file);
    }
    let Some((fd, rest)) = token.split_once('>') else {
        return false;
    };
    !fd.is_empty()
        && fd.bytes().all(|b| b.is_ascii_digit())
        && rest.strip_prefix('&').map_or_else(
            || plain_agent_word(rest),
            |target| !target.is_empty() && target.bytes().all(|b| b.is_ascii_digit()),
        )
}

// Approval grammar is deliberately independent of the evidence lexer.
fn eligible_agent_command(command: &str) -> bool {
    let command = command.trim_start_matches(' ');
    let (head, mut command) = command.split_once(' ').unwrap_or((command, ""));
    if !AGENT_CLIS.contains(&head) {
        return false;
    }
    loop {
        command = command.trim_start_matches(' ');
        if command.is_empty() {
            return true;
        }
        if let Some(body) = command.strip_prefix('\'') {
            let Some((literal, rest)) = body.split_once('\'') else {
                return false;
            };
            if !literal.bytes().all(|b| (b' '..=b'~').contains(&b))
                || !(rest.is_empty() || rest.starts_with(' '))
            {
                return false;
            }
            command = rest;
        } else {
            let (token, rest) = command.split_once(' ').unwrap_or((command, ""));
            if !plain_agent_word(token) && !literal_agent_redirect(token) {
                return false;
            }
            command = rest;
        }
    }
}

fn package_launcher(word: &str) -> bool {
    ["npx", "uvx", "pnpx", "bunx"]
        .iter()
        .any(|s| s.eq_ignore_ascii_case(word))
}

fn agent_package(word: &str) -> bool {
    let name = shell_basename(word);
    let name = name.split_once('@').map_or(name, |(name, _)| name);
    let name = ["-code", "-cli", "-ai", "-chat"]
        .iter()
        .find_map(|suffix| {
            let split = name.len().checked_sub(suffix.len())?;
            name.get(split..)?
                .eq_ignore_ascii_case(suffix)
                .then(|| &name[..split])
        })
        .unwrap_or(name);
    agent_name(name)
}

// Operate before lexer lookahead so a continuation cannot hide a quote opener,
// substitution or reserved word. Preserve quoted literals and comment bodies.
fn agent_continuations(command: &str) -> std::borrow::Cow<'_, str> {
    if !command.contains("\\\n") {
        return command.into();
    }
    let mut out = String::with_capacity(command.len());
    let mut chars = command.chars().peekable();
    let (mut quote, mut ansi, mut dollar, mut boundary) = (None, false, false, true);
    while let Some(c) = chars.next() {
        if c == '\\' && (ansi || quote != Some('\'')) {
            if !ansi && chars.next_if_eq(&'\n').is_some() {
                continue;
            }
            out.push(c);
            out.extend(chars.next());
        } else if quote.is_none() && boundary && c == '#' {
            out.push(c);
            while let Some(c) = chars.next_if(|c| *c != '\n') {
                out.push(c);
            }
        } else {
            out.push(c);
            if quote == Some(c) {
                quote = None;
                ansi = false;
            } else if quote.is_none() && matches!(c, '\'' | '"') {
                quote = Some(c);
                ansi = c == '\'' && dollar;
            }
            dollar = quote.is_none() && c == '$';
            boundary = quote.is_none() && " \t\n;&|()<>".contains(c);
            continue;
        }
        dollar = false;
        boundary = false;
    }
    out.into()
}

// Decode bounded hex, octal and Unicode escapes for evidence, not execution.
fn decode_agent_ansi(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
    let mut body = String::new();
    while let Some(c) = chars.next() {
        match c {
            '\'' => break,
            '\\' => {
                let (radix, limit, mut value) = match chars.next() {
                    Some('x') => (16, 2, 0),
                    Some('u') => (16, 4, 0),
                    Some('U') => (16, 8, 0),
                    Some(c @ '0'..='7') => (8, 2, c.to_digit(8).unwrap_or_default()),
                    _ => {
                        body.push(' ');
                        continue;
                    }
                };
                for _ in 0..limit {
                    let Some(digit) = chars.peek().and_then(|c| c.to_digit(radix)) else {
                        break;
                    };
                    chars.next();
                    value = value * radix + digit;
                }
                body.push(if radix == 8 {
                    char::from(value as u8)
                } else {
                    char::from_u32(value).unwrap_or(' ')
                });
            }
            _ => body.push(c),
        }
    }
    body
}

fn fallback_agent_text(command: &str) -> String {
    let mut expanded = String::with_capacity(command.len());
    let mut chars = command.chars().peekable();
    let mut parameters = 0_usize;
    while let Some(c) = chars.next() {
        match c {
            '$' if chars.next_if_eq(&'\'').is_some() => {
                expanded.push_str(&decode_agent_ansi(&mut chars))
            }
            '$' if chars.next_if_eq(&'{').is_some() => {
                parameters += 1;
                expanded.push(' ');
            }
            '}' if parameters > 0 => {
                parameters -= 1;
                expanded.push(' ');
            }
            ':' | '-' | '+' | '=' | '?' | '#' | '%' | '/' if parameters > 0 => expanded.push(' '),
            _ => expanded.push(c),
        }
    }
    expanded
}

// Build forward-only edges over one word, then visit at most 64 spellings.
// Offsets are supplied by the lexer so outer quoted/escaped braces stay inert.
fn brace_agent_evidence(text: &str, marks: impl Iterator<Item = (usize, u8)>) -> (bool, bool) {
    use std::collections::HashMap;
    #[derive(Default)]
    struct Group {
        start: usize,
        commas: Vec<usize>,
        dots: [Option<usize>; 2],
    }
    let one_char = |part: &str| {
        part.chars()
            .next()
            .is_some_and(|c| c.len_utf8() == part.len())
    };
    let mut stack = Vec::<Group>::new();
    let mut choices = HashMap::new();
    let mut jumps = HashMap::new();
    let mut expansion = false;
    let mut marks = marks.peekable();
    while let Some((i, c)) = marks.next() {
        match c {
            b'{' => stack.push(Group {
                start: i,
                ..Group::default()
            }),
            b',' => {
                if let Some(group) = stack.last_mut() {
                    group.commas.push(i);
                }
            }
            b'.' if marks.peek() == Some(&(i + 1, b'.')) => {
                marks.next();
                if let Some(group) = stack.last_mut() {
                    if let Some(slot) = group.dots.iter_mut().find(|slot| slot.is_none()) {
                        *slot = Some(i);
                    }
                }
            }
            b'}' => {
                let Some(group) = stack.pop() else { continue };
                let left = group.start + 1;
                let after = i + 1;
                let mut alternatives = vec![left];
                if !group.commas.is_empty() {
                    for comma in group.commas {
                        jumps.insert(comma, after);
                        alternatives.push(comma + 1);
                    }
                } else if let Some(dot) = group.dots[0] {
                    expansion = true;
                    let right = dot + 2;
                    let end = group.dots[1].unwrap_or(i);
                    if !one_char(&text[left..dot]) || !one_char(&text[right..end]) {
                        continue;
                    }
                    jumps.insert(dot, after);
                    jumps.insert(end, after);
                    alternatives.push(right);
                } else {
                    continue;
                }
                expansion = true;
                jumps.insert(i, after);
                choices.insert(group.start, (after, alternatives));
            }
            _ => {}
        }
    }
    if choices.is_empty() {
        return (expansion, false);
    }
    let bytes = text.as_bytes();
    // Precompute the next edge so long literal spans can be copied in bulk.
    let mut next_edge = vec![bytes.len(); bytes.len() + 1];
    for i in (0..bytes.len()).rev() {
        next_edge[i] = if choices.contains_key(&i) || jumps.contains_key(&i) {
            i
        } else {
            next_edge[i + 1]
        };
    }
    let mut spelling = Vec::with_capacity(bytes.len());
    let mut pending = vec![(0, 0)];
    let mut tested = 0;
    'spellings: loop {
        let Some((mut i, len)) = pending.pop() else {
            return (true, false);
        };
        spelling.truncate(len);
        while i < bytes.len() {
            if let Some((_, alternatives)) = choices.get(&i) {
                if tested + pending.len() + alternatives.len() > 64 {
                    break 'spellings;
                }
                pending.extend(
                    alternatives[1..]
                        .iter()
                        .rev()
                        .map(|&at| (at, spelling.len())),
                );
                i = alternatives[0];
            } else if let Some(&after) = jumps.get(&i) {
                i = after;
            } else {
                let end = next_edge[i];
                spelling.extend_from_slice(&bytes[i..end]);
                i = end;
            }
        }
        if std::str::from_utf8(&spelling).is_ok_and(|word| agent_tokens(word).any(agent_package)) {
            return (true, true);
        }
        tested += 1;
    }
    // If the enumeration bound was exceeded, preserve a possible partial
    // match by treating each remaining expandable region as a wildcard.
    spelling.clear();
    let mut i = 0;
    while i < bytes.len() {
        if let Some((after, _)) = choices.get(&i) {
            spelling.push(b'*');
            i = *after;
        } else {
            spelling.push(bytes[i]);
            i += 1;
        }
    }
    (true, std::str::from_utf8(&spelling).is_ok_and(agent_glob))
}

fn agent_glob(pattern: &str) -> bool {
    AGENT_CLIS
        .iter()
        .any(|name| glob_could_name(pattern, name.as_bytes(), false) == Some(true))
}

fn brace_mark(b: u8) -> bool {
    matches!(b, b'{' | b'}' | b',' | b'.')
}

#[derive(Default, Clone)]
struct AgentWord {
    text: String,
    quoted: bool,
    glob: bool,
    braces: Vec<(usize, u8)>,
}

fn finish_agent_word(
    word: &mut Option<AgentWord>,
    words: &mut Vec<AgentWord>,
    redirect: &mut bool,
    leading: &mut bool,
    evidence: &mut bool,
    brace_expansion: &mut bool,
) {
    if let Some(word) = word.take() {
        if !word.braces.is_empty() {
            let (expansion, hit) = brace_agent_evidence(&word.text, word.braces.iter().copied());
            *brace_expansion |= expansion;
            *evidence |= hit;
        }
        if !std::mem::take(redirect) {
            *leading = *leading && !word.quoted && agent_assignment(&word.text);
            words.push(word);
        }
    }
}

fn shell_word(word: &str) -> bool {
    ["sh", "bash", "zsh", "dash", "ksh", "mksh"]
        .iter()
        .any(|s| s.eq_ignore_ascii_case(shell_basename(word)))
}

fn agent_launcher(program: &str) -> bool {
    AGENT_LAUNCHERS
        .split_ascii_whitespace()
        .any(|s| s.eq_ignore_ascii_case(program))
}

fn env_word(text: &str) -> bool {
    shell_basename(text).eq_ignore_ascii_case("env")
}

// Splits an `env -S` string like coreutils: `None` when the text cannot be modelled
// (variables, unknown escapes, open quotes) or would drop content (`#`, `\c`).
fn env_split_string(text: &str) -> Option<Vec<AgentWord>> {
    let (mut words, mut cur) = (Vec::new(), None::<String>);
    let mut chars = text.chars();
    let mut flush = |cur: &mut Option<String>| {
        if let Some(text) = cur.take() {
            words.push(AgentWord {
                glob: text.contains(['*', '?', '[']),
                text,
                quoted: true,
                braces: Vec::new(),
            });
        }
    };
    let control = |c| match c {
        't' => Some('\t'),
        'n' => Some('\n'),
        'v' => Some('\x0b'),
        'f' => Some('\x0c'),
        'r' => Some('\r'),
        _ => None,
    };
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r' => flush(&mut cur),
            '$' => return None,
            '#' if cur.is_none() => return None,
            '\'' => {
                let cur = cur.get_or_insert_with(String::new);
                loop {
                    match chars.next()? {
                        '\'' => break,
                        '\\' => match chars.next()? {
                            c @ ('\\' | '\'') => cur.push(c),
                            other => {
                                cur.push('\\');
                                cur.push(other);
                            }
                        },
                        c => cur.push(c),
                    }
                }
            }
            '"' => {
                let cur = cur.get_or_insert_with(String::new);
                loop {
                    match chars.next()? {
                        '"' => break,
                        '$' => return None,
                        '\\' => match chars.next()? {
                            c @ ('"' | '\\' | '$' | '#') => cur.push(c),
                            '_' => cur.push(' '),
                            c => cur.push(control(c)?),
                        },
                        c => cur.push(c),
                    }
                }
            }
            '\\' => match chars.next()? {
                '_' => flush(&mut cur),
                c @ ('#' | '$' | '\\' | '\'' | '"') => cur.get_or_insert_with(String::new).push(c),
                c => cur.get_or_insert_with(String::new).push(control(c)?),
            },
            c => cur.get_or_insert_with(String::new).push(c),
        }
    }
    flush(&mut cur);
    Some(words)
}

// How the env word at the front of `text` reads: skip `n` words, or take a split string
// (inline when attached, else the next word). `None` is the first operand.
enum EnvOpt {
    Skip(usize),
    Split(Option<String>),
}

fn env_option(text: &str) -> Option<EnvOpt> {
    if let Some(long) = text.strip_prefix("--") {
        let (name, value) = long
            .split_once('=')
            .map_or((long, None), |(n, v)| (n, Some(v)));
        return Some(if !name.is_empty() && "split-string".starts_with(name) {
            EnvOpt::Split(value.map(str::to_owned))
        } else if value.is_none()
            && ["unset", "chdir", "argv0"]
                .iter()
                .any(|o| !name.is_empty() && o.starts_with(name))
        {
            EnvOpt::Skip(2)
        } else {
            EnvOpt::Skip(1)
        });
    }
    if text == "-" {
        return Some(EnvOpt::Skip(1));
    }
    let cluster = text.strip_prefix('-')?;
    for (i, c) in cluster.char_indices() {
        let rest = &cluster[i + c.len_utf8()..];
        match c {
            'S' => return Some(EnvOpt::Split((!rest.is_empty()).then(|| rest.to_owned()))),
            'u' | 'C' | 'P' | 'a' | 'L' | 'U' => {
                return Some(EnvOpt::Skip(if rest.is_empty() { 2 } else { 1 }));
            }
            _ => {}
        }
    }
    Some(EnvOpt::Skip(1))
}

// Splices every `env -S` string (GNU env re-parses the result) into the argv. `None`: no
// split option anywhere, the caller keeps its own path. `Some(None)`: not modellable, so
// the caller must fail closed.
fn env_split(program: &str, argv: &[AgentWord]) -> Option<Option<Vec<AgentWord>>> {
    let mut v = argv.to_vec();
    let (mut scan, mut splits) = (0, 0_u8);
    let mut start = env_word(program).then_some(0);
    loop {
        let mut j = match start.take() {
            Some(j) => j,
            None => match v[scan..].iter().position(|w| env_word(&w.text)) {
                Some(p) => scan + p + 1,
                None => return (splits > 0).then_some(Some(v)),
            },
        };
        while let Some(text) = v.get(j).map(|w| w.text.clone()) {
            if text == "--" {
                j += 1;
                break;
            }
            if agent_assignment(&text) {
                break;
            }
            match env_option(&text) {
                None => break,
                Some(EnvOpt::Skip(n)) => j += n,
                Some(EnvOpt::Split(inline)) => {
                    let (string, take) = match inline {
                        Some(s) => (s, 1),
                        None => match v.get(j + 1) {
                            Some(w) => (w.text.clone(), 2),
                            None => return Some(None),
                        },
                    };
                    splits += 1;
                    let Some(words) = (splits <= 8).then(|| env_split_string(&string)).flatten()
                    else {
                        return Some(None);
                    };
                    v.splice(j..j + take, words);
                }
            }
        }
        scan = j.min(v.len());
    }
}

struct ShellArgs {
    payload: Payload,
    reads_stdin: bool,
    // Words before this index are options or option arguments, never shell words that
    // start their own scan; the operand (or the first ambiguous word) is at this index.
    walked: usize,
}

enum Payload {
    // The prefix was proven: only this word (if any) is a command string.
    Word(Option<usize>),
    // The prefix is ambiguous: every word from here on is scanned as a command string.
    From(usize),
}

// Option letters shell_args recognises; any other letter, digit or symbol is ambiguous.
// A letter that takes an argument in some shell (mksh -T tty, ksh93 -R file) must stay out.
const SHELL_OPTION_LETTERS: &str = "abcefhiklmnoprstuvxBCDEHIOPV";
const SHELL_LONG_OPTIONS: &[&str] = &[
    "--norc",
    "--noprofile",
    "--posix",
    "--login",
    "--restricted",
    "--verbose",
    "--noediting",
    "--debugger",
];

// A word that no shell expansion can turn into other words or options.
fn plain_shell_word(word: &AgentWord) -> bool {
    let text = word.text.as_str();
    !text.is_empty()
        && !text.contains(['$', '`'])
        && (word.quoted
            || text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_./:@%+,=-".contains(&b)))
}

// Words after a shell word. The command-string role is dropped from later words only
// when every word walked past is unambiguous: a recognised option cluster of known
// letters (no digits), `-o`/`+o` (and `-O`/`+O` except in zsh) with a name argument,
// `--rcfile`/`--init-file` with a path argument, a recognised long option, or a lone
// `--` in option position; then the first operand is the command string under `-c`
// (also for ksh93, which runs its first operand) and everything after it is positional.
// Anything else (a lone `-` or `+`, digits, unknown letters or long options, a missing or
// dash-led option argument, an expansion) is ambiguous: every word from there on is
// scanned, as the pre-#244 scan did, and stdin is assumed to be read.
fn shell_args(shell: &str, args: &[AgentWord]) -> ShellArgs {
    let name = shell_basename(shell);
    let (zsh, ksh) = (
        name.eq_ignore_ascii_case("zsh"),
        name.eq_ignore_ascii_case("ksh"),
    );
    let ambiguous = |at| ShellArgs {
        payload: Payload::From(at),
        reads_stdin: true,
        walked: at,
    };
    let (mut c, mut s, mut ended) = (false, false, false);
    let mut pending = std::collections::VecDeque::<bool>::new(); // true: a path argument
    for (i, word) in args.iter().enumerate() {
        let text = word.text.as_str();
        if let Some(path) = pending.pop_front() {
            let ok = if path {
                plain_shell_word(word) && !text.starts_with(['-', '+'])
            } else {
                text.as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    && text
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            };
            if !ok {
                return ambiguous(i);
            }
            continue;
        }
        if !ended && text == "--" {
            ended = true;
        } else if !ended && text.starts_with(['-', '+']) {
            let flags = &text[1..];
            if text == "--rcfile" || text == "--init-file" {
                pending.push_back(true);
            } else if SHELL_LONG_OPTIONS.contains(&text) {
            } else if !flags.is_empty()
                && flags
                    .bytes()
                    .all(|b| SHELL_OPTION_LETTERS.as_bytes().contains(&b))
            {
                c |= flags.contains('c');
                s |= flags.contains('s');
                pending.extend(
                    flags
                        .bytes()
                        .filter(|&b| b == b'o' || (b == b'O' && !zsh))
                        .map(|_| false),
                );
            } else {
                return ambiguous(i);
            }
        } else if plain_shell_word(word) {
            return ShellArgs {
                payload: Payload::Word((c || ksh).then_some(i)),
                reads_stdin: s,
                walked: i,
            };
        } else {
            return ambiguous(i);
        }
    }
    if pending.is_empty() {
        ShellArgs {
            payload: Payload::Word(None),
            reads_stdin: s || !c,
            walked: args.len(),
        }
    } else {
        ambiguous(args.len())
    }
}

// Which words of a simple command are scanned as shell command strings.
struct PayloadWords {
    words: Vec<bool>,
    from: Option<usize>,
}

impl PayloadWords {
    fn arm(&mut self, offset: usize, args: ShellArgs) {
        match args.payload {
            Payload::Word(word) => {
                if let Some(slot) = word.and_then(|j| self.words.get_mut(offset + j)) {
                    *slot = true;
                }
            }
            Payload::From(at) => {
                self.from = Some(self.from.map_or(offset + at, |f| f.min(offset + at)));
            }
        }
    }

    fn contains(&self, i: usize) -> bool {
        self.from.is_some_and(|f| i >= f) || self.words.get(i) == Some(&true)
    }
}

// A spliced argv only adds evidence: the unspliced words are always scanned too.
fn launcher_agent_evidence(program: &str, argv: &[AgentWord], force_package: bool) -> bool {
    match env_split(program, argv) {
        None => launcher_words_evidence(program, argv, force_package),
        Some(None) => true,
        Some(Some(v)) => {
            launcher_words_evidence(program, argv, force_package)
                || launcher_words_evidence(program, &v, force_package)
        }
    }
}

fn launcher_words_evidence(program: &str, argv: &[AgentWord], force_package: bool) -> bool {
    let normalized: Vec<_> = argv.iter().map(|w| normalize_agent_text(&w.text)).collect();
    let payloads = || {
        argv.iter()
            .map(|w| w.text.as_str())
            .chain(normalized.iter().map(String::as_str))
    };
    let package = force_package
        || package_launcher(program)
        || payloads().any(|w| agent_tokens(w).any(package_launcher));
    let mut command_strings = PayloadWords {
        words: vec![false; argv.len()],
        from: None,
    };
    // Shell words before this index were consumed by an earlier walk (`-o sh`): skipping
    // them keeps every word walked at most once.
    let mut walked_until = 0;
    if shell_word(program) {
        let walk = shell_args(program, argv);
        walked_until = walk.walked;
        command_strings.arm(0, walk);
    }
    for (i, (arg, normalized)) in argv.iter().zip(&normalized).enumerate() {
        if (arg.glob && agent_glob(&arg.text))
            || (command_strings.contains(i)
                && normalized
                    .split_ascii_whitespace()
                    .any(|word| word.contains(['*', '?', '[']) && agent_glob(word)))
            || (arg.quoted && payload_brace_evidence(normalized))
        {
            return true;
        }
        if i >= walked_until && shell_word(&arg.text) {
            let walk = shell_args(&arg.text, &argv[i + 1..]);
            walked_until = i + 1 + walk.walked;
            command_strings.arm(i + 1, walk);
        }
    }
    payloads().any(|w| has_agent_token(w) || (package && agent_tokens(w).any(agent_package)))
}

fn subcommand_launcher(program: &str, args: &[AgentWord]) -> Option<bool> {
    let sub = args
        .iter()
        .find(|w| !w.text.starts_with(['-', '+']))
        .map(|w| w.text.as_str())?;
    SUBCOMMAND_LAUNCHERS
        .iter()
        .find(|(name, subs, _)| name.eq_ignore_ascii_case(program) && subs.contains(&sub))
        .map(|&(_, _, package)| package)
}

// `hash -p PATH NAME` aliases NAME to PATH: either side may be an agent.
fn hash_alias_evidence(args: &[AgentWord]) -> bool {
    args.iter().any(|w| {
        w.text
            .strip_prefix('-')
            .is_some_and(|f| f.contains('p') && f.bytes().all(|b| b.is_ascii_alphabetic()))
    }) && args
        .iter()
        .any(|w| has_agent_token(&w.text) || has_agent_token(&normalize_agent_text(&w.text)))
}

// Programs that run the next word as a command, so a name supplied on stdin lands there.
fn wrapper_launcher(program: &str) -> bool {
    agent_launcher(program)
        && !shell_word(program)
        && !["find", "tmux", "screen", "xargs"]
            .iter()
            .any(|s| s.eq_ignore_ascii_case(program))
}

// Does a stage whose stdin comes from an earlier pipeline stage run that stdin as commands?
fn stdin_exec_stage(program: &str, args: &[AgentWord]) -> bool {
    match env_split(program, args) {
        None => stdin_stage_words(program, args),
        Some(split) => {
            split.is_none_or(|v| stdin_stage_words(program, args) || stdin_stage_words(program, &v))
        }
    }
}

fn stdin_stage_words(program: &str, args: &[AgentWord]) -> bool {
    if shell_word(program) {
        return shell_args(program, args).reads_stdin;
    }
    if program.eq_ignore_ascii_case("xargs") {
        return xargs_stdin_exec(args);
    }
    agent_launcher(program)
        && args
            .iter()
            .position(|w| shell_word(&w.text))
            .is_some_and(|i| shell_args(&args[i].text, &args[i + 1..]).reads_stdin)
}

// xargs appends stdin words to its command: they run when nothing real follows the
// wrappers, or when the replacement string or `$0` sits at the command position.
fn xargs_stdin_exec(args: &[AgentWord]) -> bool {
    let mut repl = None::<&str>;
    let mut i = 0;
    while let Some(text) = args.get(i).map(|w| w.text.as_str()) {
        if !text.starts_with('-') || text == "-" {
            break;
        }
        i += 1;
        match text {
            "-I" | "-J" => {
                repl = args.get(i).map(|w| w.text.as_str());
                i += 1;
            }
            "-L" | "-n" | "-P" | "-s" | "-d" | "-E" | "-a" | "-S" | "-R" => i += 1,
            "-i" | "--replace" => repl = Some("{}"),
            _ => {
                repl = text
                    .strip_prefix("-I")
                    .or_else(|| text.strip_prefix("-J"))
                    .or_else(|| text.strip_prefix("-i"))
                    .or_else(|| text.strip_prefix("--replace="))
                    .or(repl);
            }
        }
    }
    stdin_names_run(&args[i.min(args.len())..], repl, 0)
}

fn stdin_names_run(words: &[AgentWord], repl: Option<&str>, depth: u8) -> bool {
    let Some((head, rest)) = words.split_first() else {
        return false; // no command: xargs runs echo
    };
    let is_repl = |text: &str| repl == Some(text);
    let program = shell_basename(&head.text);
    if is_repl(&head.text) {
        return true;
    }
    if shell_word(program) {
        return match shell_args(program, rest).payload {
            Payload::Word(word) => word.and_then(|j| rest.get(j)).is_some_and(|w| {
                let text = normalize_agent_text(&w.text);
                let first = text.split_ascii_whitespace().next().unwrap_or("");
                is_repl(first) || first.starts_with('$')
            }),
            Payload::From(_) => true,
        };
    }
    if env_word(program) {
        match env_split(program, rest) {
            None => {}
            Some(None) => return true,
            Some(Some(v)) => {
                let mut spliced = vec![head.clone()];
                spliced.extend(v);
                // The unspliced words are still checked below: splicing only adds.
                if stdin_names_run(&spliced, repl, depth + 1) {
                    return true;
                }
            }
        }
    }
    if depth >= 4 || !wrapper_launcher(program) {
        return false;
    }
    let next = rest.iter().position(|w| {
        !(w.text.starts_with('-')
            || agent_assignment(&w.text)
            || w.text.as_bytes().first().is_some_and(u8::is_ascii_digit))
    });
    next.is_none_or(|n| stdin_names_run(&rest[n..], repl, depth + 1))
}

fn payload_brace_evidence(text: &str) -> bool {
    text.contains('{')
        && text.split_ascii_whitespace().any(|word| {
            brace_agent_evidence(
                word,
                word.bytes().enumerate().filter(|&(_, b)| brace_mark(b)),
            )
            .1
        })
}

// The legacy Git lexer keeps its own token and redirect behavior.
fn agent_evidence(command: &str) -> bool {
    let command = agent_continuations(command);
    let mut chars = command.chars().peekable();
    let mut words = Vec::<AgentWord>::new();
    let mut word = None::<AgentWord>;
    let mut quote = None;
    let mut redirect = false;
    let mut unsupported = false;
    let mut evidence = false;
    let mut brace_expansion = false;
    let mut leading = true;
    let index_separator = |c| " \t\n;|&<>()".contains(c);
    let mut index_depth = 0_usize;
    let (mut prev_pipe, mut pipe_mention) = (false, false);
    loop {
        let mut pipe_next = false;
        let next = chars.next();
        // Never let absorbed separators suppress the whole-line evidence pass.
        unsupported |= index_depth > 0 && next.is_some_and(index_separator);
        match next {
            Some('\\') if quote != Some('\'') => {
                let word = word.get_or_insert_with(AgentWord::default);
                word.quoted = true;
                let Some(escaped) = chars.next() else {
                    unsupported = true;
                    word.text.push('\\');
                    continue;
                };
                unsupported |= index_depth > 0 && index_separator(escaped);
                if quote == Some('"') && !matches!(escaped, '"' | '\\' | '$' | '`') {
                    word.text.push('\\');
                }
                word.text.push(escaped);
                continue;
            }
            Some(c) if quote.is_some() => {
                if quote == Some(c) {
                    quote = None;
                } else {
                    unsupported |= quote == Some('"')
                        && (c == '`' || (c == '$' && chars.peek() == Some(&'(')));
                    word.get_or_insert_with(AgentWord::default).text.push(c);
                }
                continue;
            }
            Some('$') if chars.next_if_eq(&'\'').is_some() => {
                unsupported = true;
                let word = word.get_or_insert_with(AgentWord::default);
                word.quoted = true;
                word.text.push_str(&decode_agent_ansi(&mut chars));
                continue;
            }
            Some('$') if chars.peek() == Some(&'"') => {
                unsupported = true;
                continue;
            }
            Some(c @ ('\'' | '"')) => {
                quote = Some(c);
                word.get_or_insert_with(AgentWord::default).quoted = true;
                continue;
            }
            Some(c) if index_depth > 0 => {
                match c {
                    '[' => index_depth += 1,
                    ']' => index_depth -= 1,
                    '(' | ')' | '`' => unsupported = true,
                    '$' => unsupported |= chars.peek() == Some(&'{'),
                    _ => {}
                }
                word.as_mut().unwrap().text.push(c);
                continue;
            }
            Some('#') if word.is_none() => {
                while chars.next_if(|c| *c != '\n').is_some() {}
                continue;
            }
            Some(' ' | '\t') => {
                finish_agent_word(
                    &mut word,
                    &mut words,
                    &mut redirect,
                    &mut leading,
                    &mut evidence,
                    &mut brace_expansion,
                );
                continue;
            }
            Some(c @ ('>' | '<' | '&')) if c != '&' || chars.peek() == Some(&'>') => {
                if !redirect
                    && c != '&'
                    && word.as_ref().is_some_and(|w| {
                        !w.quoted
                            && !w.text.is_empty()
                            && w.text.bytes().all(|b| b.is_ascii_digit())
                    })
                {
                    word = None;
                }
                finish_agent_word(
                    &mut word,
                    &mut words,
                    &mut redirect,
                    &mut leading,
                    &mut evidence,
                    &mut brace_expansion,
                );
                unsupported |= redirect;
                // A redirection target is not a leading assignment word.
                leading = false;
                match c {
                    '<' => {
                        unsupported |= chars.next_if(|c| matches!(c, '<' | '&' | '>')) == Some('<')
                    }
                    '>' => {
                        chars.next_if(|c| matches!(c, '>' | '&' | '|'));
                    }
                    _ => {
                        chars.next(); // &>
                        chars.next_if_eq(&'>');
                    }
                }
                redirect = true;
                continue;
            }
            Some('&') => {
                chars.next_if_eq(&'&');
            }
            Some('|') => pipe_next = chars.next_if(|c| matches!(c, '|' | '&')) != Some('|'),
            Some('(' | ')') => unsupported = true,
            Some(';' | '\n') | None => {}
            Some(c) => {
                unsupported |= matches!(c, '`' | '\0')
                    || (c == '$' && matches!(chars.peek(), Some('(' | '{')));
                let word = word.get_or_insert_with(AgentWord::default);
                if c == '[' && leading && !redirect && !word.quoted && agent_identifier(&word.text)
                {
                    index_depth = 1;
                }
                word.glob |= matches!(c, '*' | '?' | '[');
                if c.is_ascii() && brace_mark(c as u8) {
                    word.braces.push((word.text.len(), c as u8));
                }
                word.text.push(c);
                continue;
            }
        }
        finish_agent_word(
            &mut word,
            &mut words,
            &mut redirect,
            &mut leading,
            &mut evidence,
            &mut brace_expansion,
        );
        unsupported |= std::mem::take(&mut redirect);
        let mut argv = words.as_slice();
        while let Some((assignment, rest)) = argv.split_first() {
            if !agent_assignment(&assignment.text) {
                break;
            }
            argv = rest;
        }
        unsupported |= index_depth != 0;
        leading = true;
        if let Some((head, args)) = argv.split_first() {
            let program = shell_basename(&head.text);
            let keyword = "if then else elif fi for while until do done case esac in function select ! time coproc { } eval source . trap"
                .split_ascii_whitespace()
                .any(|s| s.eq_ignore_ascii_case(&head.text));
            unsupported |= keyword;
            if agent_name(program) || (head.glob && agent_glob(program)) {
                evidence = true;
            } else if agent_launcher(program) {
                evidence |= launcher_agent_evidence(program, args, false);
            } else if let Some(package) = subcommand_launcher(program, args) {
                evidence |= launcher_agent_evidence(program, args, package);
            } else if program.eq_ignore_ascii_case("hash") {
                evidence |= hash_alias_evidence(args);
            }
            // A stage fed by an earlier stage that names an agent must not run stdin.
            evidence |= prev_pipe && pipe_mention && stdin_exec_stage(program, args);
        }
        if !words.is_empty() {
            let mention = words.iter().any(|w| {
                has_agent_token(&w.text) || has_agent_token(&normalize_agent_text(&w.text))
            });
            pipe_mention = pipe_next && ((prev_pipe && pipe_mention) || mention);
            prev_pipe = pipe_next;
        }
        words.clear();
        if next.is_none() {
            break;
        }
    }
    evidence
        || ((unsupported || brace_expansion || quote.is_some()) && {
            // Preserve raw matches while trying the extra evidence spellings.
            let expanded = fallback_agent_text(&command);
            let normalized = normalize_agent_text(&expanded);
            agent_tokens(&command).any(agent_package)
                || agent_tokens(&normalize_agent_text(&command)).any(agent_package)
                || agent_tokens(&normalized).any(agent_package)
                || (brace_expansion
                    && (normalized
                        .split(',')
                        .any(|part| agent_tokens(part).any(agent_package))
                        || agent_tokens(&normalized.replace(['{', '}', ','], ""))
                            .any(agent_package)))
        })
}

/// Classify supervised Git/gh actions and statically recognizable agent launches.
#[must_use]
pub fn irreversible_action(tool: &str, input: &Value) -> Option<&'static str> {
    if !is_command_tool(tool) {
        return None;
    }
    let command = input.get("command")?.as_str()?;
    let legacy = legacy_irreversible_action(command);
    let agent = if eligible_agent_command(command) {
        Some("agent_spawn")
    } else {
        agent_evidence(command).then_some(AGENT_UNPROVEN)
    };
    match (legacy, agent) {
        (Some(_), Some(_)) => Some(AGENT_UNPROVEN),
        (legacy, agent) => agent.or(legacy),
    }
}

fn legacy_irreversible_action(command: &str) -> Option<&'static str> {
    let normalized = command.replace("\\\n", "").replace(['\'', '"', '\\'], "");
    let raw = git_mention([normalized.as_str()], true);
    let Ok((commands, sinks)) = lex_simple_commands(command) else {
        return raw;
    };
    let words = || commands.iter().flatten().map(|word| word.text.as_str());
    let lexed = git_mention(words(), true);
    let glob_only = git_mention([normalized.as_str()], false).is_none()
        && git_mention(words(), false).is_none();
    let mention = match (raw, lexed) {
        (Some("git_unproven"), _) | (_, Some("git_unproven")) => Some("git_unproven"),
        _ => raw.or(lexed),
    };
    if mention.is_some()
        && commands.iter().any(|argv| {
            argv.first()
                .is_some_and(|w| shell_assignment(&w.text).is_some())
                || names_git_path(argv)
                || argv.iter().any(|w| pathspec_from_file(&w.text))
        })
    {
        return Some("git_unproven");
    }
    // `git <local> > file`: one command, so the line cannot plant a file and also run Git on it.
    let file_ok = sinks.files.is_empty()
        || (commands.len() == 1
            && commands[0][0].text == "git"
            && git_read_only(&commands[0][1..]));
    commands
        .iter()
        .find_map(|argv| simple_irreversible_action(argv, mention, glob_only))
        .or(if sinks.unsafe_output || !file_ok {
            mention
        } else {
            None
        })
}

// `--pathspec-from-file` (or an abbreviation) reads pathspecs from a file the line may have planted.
fn pathspec_from_file(word: &str) -> bool {
    word.strip_prefix("--").is_some_and(|long| {
        let key = long.split('=').next().unwrap_or(long);
        !key.is_empty() && "pathspec-from-file".starts_with(key)
    })
}

// Whether `prev` is an option whose value is the next word (`-F`, `-c`, `--author`, ...).
fn takes_value(prev: &str) -> bool {
    const LONG: [&str; 17] = [
        "file",
        "ref",
        "reuse-message",
        "reedit-message",
        "template",
        "author",
        "date",
        "cleanup",
        "strategy",
        "strategy-option",
        "message",
        "local-user",
        "fixup",
        "squash",
        "trailer",
        "into-name",
        "pathspec-from-file",
    ];
    if let Some(long) = prev.strip_prefix("--") {
        return LONG.iter().any(|o| o.starts_with(long));
    }
    // In a short cluster the first value letter takes the rest of the word, so only a last one
    // takes the next word.
    prev.strip_prefix('-')
        .and_then(|short| {
            short
                .find(|c| "FCctumsX".contains(c))
                .map(|i| i + 1 == short.len())
        })
        .unwrap_or(false)
}

// names_git_dir over a command's words, except the single value of `-m`, `-am` or `--message`
// (or `--message=`) before any `--`, when that `-m` is not itself another option's value: a
// commit message is text, not a path.
fn names_git_path(argv: &[ShellWord]) -> bool {
    let mut words = argv.iter().map(|w| w.text.as_str());
    let text_sub = words.next().is_some_and(|p| p == "git") && {
        let rest: Vec<&str> = words.clone().collect();
        let sub = rest
            .iter()
            .position(|w| !matches!(*w, "--no-pager" | "-P" | "--no-optional-locks"));
        sub.is_some_and(|i| {
            matches!(rest[i], "commit" | "tag" | "merge")
                || (matches!(rest[i], "stash" | "notes")
                    && rest.get(i + 1) == Some(&if rest[i] == "stash" { "push" } else { "add" }))
        })
    };
    let (mut after_dashes, mut skip, mut prev) = (false, false, "");
    for w in argv.iter().map(|w| w.text.as_str()) {
        let message = text_sub && !after_dashes && !takes_value(prev);
        let skipped = std::mem::take(&mut skip);
        prev = w;
        if skipped {
            continue;
        }
        after_dashes |= w == "--";
        if message && w.starts_with("--message=") {
            continue;
        }
        if message && matches!(w, "-m" | "-am" | "--message") {
            skip = true;
            continue;
        }
        if names_git_dir(w) {
            return true;
        }
    }
    false
}

// Local work and reads (fetch/pull/clone may use the network).
const GIT_LOCAL: &str = "status log diff show rev-parse rev-list ls-files ls-tree ls-remote cat-file blame grep describe shortlog merge-base name-rev for-each-ref show-ref branch tag stash worktree remote config fetch pull add rm mv restore checkout switch commit reset merge rebase cherry-pick revert clean format-patch notes reflog init clone archive range-diff whatchanged count-objects fsck gc help version var check-ignore check-attr";

// Utilities permitted on lines that mention Git/gh.
const SAFE_TEXT: &str = "echo printf cat ls head tail wc cd pwd test [ true false basename dirname realpath readlink mkdir touch grep egrep fgrep cut tr jq diff which";

// Programs with no exec option, allowed where only a glob (not a literal git/gh) is the mention.
const GLOB_INERT: &str = "cp mv rm ln";

// A glob word may expand to a name starting with `-` (an option such as `--target-directory=`),
// unless it begins with a literal non-`-` character or follows a `--` marker. A `--` that is
// the value of a value-taking option (`cp -t -- *`) is not a marker.
fn option_safe_globs(args: &[ShellWord]) -> bool {
    const LONG: [&str; 4] = ["target-directory", "suffix", "sparse", "no-preserve"];
    let (mut after_dashes, mut expect_value) = (false, false);
    args.iter().all(|w| {
        let safe = after_dashes
            || !w.glob
            || w.text
                .starts_with(|c: char| !matches!(c, '-' | '*' | '?' | '[' | '(' | '+' | '@' | '!'));
        if after_dashes {
            return safe;
        }
        if std::mem::take(&mut expect_value) {
            return safe;
        }
        if w.text == "--" {
            after_dashes = true;
        } else if let Some(long) = w.text.strip_prefix("--") {
            // Any abbreviation of a value-taking long option, without `=`, takes the next word.
            expect_value = !long.contains('=') && LONG.iter().any(|o| o.starts_with(long));
        } else if let Some(short) = w.text.strip_prefix('-') {
            // The first value letter takes the rest of the cluster; a last one takes the next word.
            expect_value = short.find(['t', 'S']).is_some_and(|i| i + 1 == short.len());
        }
        safe
    })
}

fn simple_irreversible_action(
    argv: &[ShellWord],
    mention: Option<&'static str>,
    glob_only: bool,
) -> Option<&'static str> {
    let assignments = argv
        .iter()
        .take_while(|w| shell_assignment(&w.text).is_some())
        .count();
    let (command, args) = argv[assignments..].split_first()?;
    if command.glob && command.text != "[" {
        return Some("git_unproven");
    }
    let mention = mention?;
    let program = shell_basename(&command.text);
    // Only a bare name resolves through PATH; `r/git` or `./cat` runs a repo file.
    let qualified = command.text.contains('/');
    let action = if program.eq_ignore_ascii_case("git") {
        git_irreversible_action(args)
    } else if program.eq_ignore_ascii_case("gh") {
        if args.iter().any(|w| w.glob) {
            return Some("gh_unproven");
        }
        gh_irreversible_action(&args.iter().map(|w| w.text.as_str()).collect::<Vec<_>>())
    } else if git_exec_name(program) {
        Some("git_unproven")
    } else if SAFE_TEXT
        .split_ascii_whitespace()
        .chain(
            GLOB_INERT
                .split_ascii_whitespace()
                .filter(|_| glob_only && option_safe_globs(args)),
        )
        .any(|word| word == program)
    {
        // `printf -v NAME` assigns a variable such as PATH without `NAME=`.
        (program == "printf" && args.first().is_some_and(|w| w.text.starts_with("-v")))
            .then_some(mention)
    } else {
        Some(mention)
    };
    action.or(qualified.then_some(mention))
}

// The subcommand and its arguments, after `-C dir`, `--no-pager`, `-P` and `--no-optional-locks`.
fn git_subcommand(mut args: &[ShellWord]) -> Option<(&str, &[ShellWord])> {
    loop {
        let (word, tail) = args.split_first()?;
        if word.glob {
            return None;
        }
        let word = word.text.as_str();
        args = match word {
            "-C" => match tail.split_first() {
                Some((dir, rest)) if !dir.glob => rest,
                _ => return None,
            },
            "--no-pager" | "-P" | "--no-optional-locks" => tail,
            w if w.starts_with('-') => return None,
            _ => return Some((word, tail)),
        };
    }
}

// Subcommands that only read: the single-command `> file` allowance covers these, not `reset`,
// `clean`, `clone`, `init` or `gc`. `branch` only lists.
const GIT_READ: &str = "status log diff show rev-parse rev-list ls-files ls-tree cat-file blame describe shortlog merge-base name-rev for-each-ref show-ref count-objects check-ignore check-attr";

fn git_read_only(args: &[ShellWord]) -> bool {
    git_subcommand(args).is_some_and(|(sub, tail)| {
        GIT_READ.split_ascii_whitespace().any(|word| word == sub)
            || (sub == "branch"
                && tail.iter().all(|w| {
                    matches!(
                        w.text.as_str(),
                        "--list" | "-l" | "-a" | "--all" | "-r" | "--remotes" | "-v" | "-vv"
                    )
                }))
    })
}

fn git_irreversible_action(args: &[ShellWord]) -> Option<&'static str> {
    let Some((sub, tail)) = git_subcommand(args) else {
        return Some("git_unproven");
    };
    if sub == "push" {
        return Some("git_push");
    }
    let first = tail.first().map(|w| w.text.as_str());
    let allowed = GIT_LOCAL.split_ascii_whitespace().any(|word| word == sub)
        && !tail.iter().enumerate().any(|(i, w)| {
            // Only a refspec (after the repository, before any option) may be a `refs/` glob.
            let refspec = i > 0 && tail[..i].iter().all(|w| !w.text.starts_with('-'));
            git_option_unproven(sub, w, refspec)
        })
        && match sub {
            "remote" => matches!(
                tail.iter()
                    .find(|w| !matches!(w.text.as_str(), "-v" | "--verbose"))
                    .map(|w| w.text.as_str()),
                None | Some("show" | "get-url")
            ),
            "worktree" => matches!(first, Some("list" | "add" | "remove" | "prune")),
            "rebase" => !tail.iter().any(|w| {
                let arg = w.text.as_str();
                w.glob
                    || arg.starts_with("--ex")
                    || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains('x'))
            }),
            "config" => {
                matches!(
                    first,
                    Some("--get" | "--get-all" | "--get-regexp" | "--list" | "-l")
                ) && tail[1..]
                    .iter()
                    .all(|w| !w.glob && !w.text.starts_with('-'))
            }
            _ => true,
        };
    (!allowed).then_some("git_unproven")
}

fn git_option_unproven(sub: &str, word: &ShellWord, at_refspec: bool) -> bool {
    let arg = word.text.as_str();
    let refspec =
        at_refspec && sub == "fetch" && (arg.starts_with("refs/") || arg.starts_with("+refs/"));
    if arg.contains("::") || (word.glob && sub != "add" && !refspec) {
        return true;
    }
    if let Some(long) = arg.strip_prefix("--") {
        let key = long.split('=').next().unwrap_or(long);
        if key.is_empty() {
            return false;
        }
        return [
            "upload-pack",
            "receive-pack",
            "exec",
            "template",
            "output",
            "unsafe-paths",
        ]
        .iter()
        .any(|flag| flag.starts_with(key) || key.starts_with(flag))
            || (matches!(sub, "init" | "clone")
                && ("separate-git-dir".starts_with(key) || key.starts_with("separate-git-dir")))
            || (matches!(sub, "clone" | "submodule")
                && ("config".starts_with(key) || key.starts_with("config")))
            || (sub == "grep" && "open-files-in-pager".starts_with(key))
            || (sub == "archive" && "remote".starts_with(key));
    }
    arg.strip_prefix('-').is_some_and(|short| {
        (matches!(sub, "clone" | "submodule") && short.contains('c'))
            || (matches!(sub, "log" | "diff" | "format-patch" | "archive") && short.contains('o'))
            || (sub == "grep" && short.contains('O'))
            || (matches!(sub, "clone" | "pull" | "fetch" | "ls-remote") && short.contains('u'))
    })
}

// GitHub CLI commands that read remote state or copy it locally.
const GH_READ: &[(&str, &[&str])] = &[
    (
        "pr",
        &["view", "list", "diff", "checks", "status", "checkout"],
    ),
    ("issue", &["view", "list", "status"]),
    ("repo", &["view"]),
    ("run", &["view", "list", "watch"]),
    ("release", &["view", "list"]),
    ("workflow", &["list", "view"]),
    ("label", &["list"]),
    ("auth", &["status"]),
];

fn gh_irreversible_action(mut args: &[&str]) -> Option<&'static str> {
    let all = args;
    if args.iter().any(|arg| {
        let key = arg.split('=').next().unwrap_or(arg);
        matches!(key, "--" | "--web" | "--show-token" | "--output" | "--dir")
            || (key.starts_with('-')
                && !key.starts_with("--")
                && key[1..].contains(['w', 'O', 'D']))
    }) {
        return Some("gh_unproven");
    }
    fn next_word<'a>(args: &mut &[&'a str]) -> Option<&'a str> {
        while let Some((&arg, rest)) = args.split_first() {
            *args = rest;
            match arg.split_once('=') {
                None if matches!(arg, "-R" | "--repo" | "--hostname") => {
                    *args = args.get(1..)?;
                }
                Some(("-R" | "--repo" | "--hostname", _)) => {}
                _ if arg.starts_with("-R") => {} // attached repository value
                _ => return Some(arg),
            }
        }
        None
    }
    let Some(command) = next_word(&mut args) else {
        return Some("gh_unproven");
    };
    if command == "api" {
        return (!gh_api_read(args)).then_some("gh_api_write");
    }
    if matches!(command, "status" | "search") {
        return None;
    }
    let sub = next_word(&mut args);
    match (command, sub) {
        ("pr", Some("merge")) => Some("gh_pr_merge"),
        // `gh auth status -t` prints the token like `--show-token`.
        ("auth", _)
            if all
                .iter()
                .any(|a| a.starts_with('-') && !a.starts_with("--") && a[1..].contains('t')) =>
        {
            Some("gh_unproven")
        }
        ("release", Some("create" | "delete" | "edit" | "upload")) => Some("gh_release"),
        ("repo", Some("delete")) => Some("gh_repo_delete"),
        _ if GH_READ
            .iter()
            .any(|(name, subs)| *name == command && sub.is_some_and(|sub| subs.contains(&sub))) =>
        {
            None
        }
        _ => Some("gh_unproven"),
    }
}

// The API endpoint and values must be literal; only the method value GET is safe.
const GH_API_SAFE: &[(&str, bool)] = &[
    ("--jq", true),
    ("-q", true),
    ("--template", true),
    ("-t", true),
    ("--paginate", false),
    ("--slurp", false),
    ("--silent", false),
    ("--include", false),
    ("-i", false),
    ("--verbose", false),
    ("--cache", true),
    ("--hostname", true),
];

fn gh_api_read(args: &[&str]) -> bool {
    let mut args = args.iter().copied();
    let mut endpoint = false;
    while let Some(arg) = args.next() {
        let (key, attached) = arg
            .split_once('=')
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        if matches!(key, "-X" | "--method") {
            if !attached
                .or_else(|| args.next())
                .is_some_and(|v| v.eq_ignore_ascii_case("GET"))
            {
                return false;
            }
        } else if arg.eq_ignore_ascii_case("-XGET") && arg.starts_with("-X") {
            continue;
        } else if arg.starts_with('-') {
            match GH_API_SAFE.iter().find(|(name, _)| *name == key) {
                Some((_, true))
                    if (attached.is_none() || key.starts_with("--"))
                        && attached
                            .or_else(|| args.next())
                            .is_some_and(|v| !v.starts_with('-')) => {}
                Some((_, false)) if attached.is_none() => {}
                _ => return false,
            }
        } else if arg.is_empty() || std::mem::replace(&mut endpoint, true) {
            return false;
        }
    }
    endpoint
}

/// chela#637: whether `refused` holds for the whitespace split of `command`, or
/// for any one simple command of it, as written or as `plain_words` (chela#639).
/// The first reading is the oldest one, so the others can only add refusals.
/// `whole` reads the whitespace split, `each` one simple command (chela#645).
fn either_reading(command: &str, whole: fn(&[&str]) -> bool, each: fn(&[&str]) -> bool) -> bool {
    whole(&command.split_whitespace().collect::<Vec<_>>())
        || [false, true].into_iter().any(|opaque| {
            separated_words(command, true, opaque).iter().any(|words| {
                let words: Vec<_> = words.iter().map(String::as_str).collect();
                each(&words) || each(&plain_words(&words))
            })
        })
        || nested_git_reading(command, whole, each, 8, &mut HashSet::new())
}

fn git_unquote(word: &str) -> AgentWord {
    let mut out = AgentWord::default();
    let mut quote = None;
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (None, '\'' | '"') => {
                quote = Some(c);
                out.quoted = true;
            }
            (Some(q), _) if q == c => quote = None,
            (None | Some('"'), '\\') => {
                if let Some(next) = chars.next() {
                    if next != '\n' {
                        if quote.is_some() && !matches!(next, '\\' | '"' | '$' | '`') {
                            out.text.push(c);
                        }
                        out.text.push(next);
                        out.quoted = true;
                    }
                } else {
                    out.text.push(c);
                }
            }
            _ => out.text.push(c),
        }
    }
    if quote.is_some() {
        out.text = word.to_owned();
        out.quoted = false;
    }
    out
}

fn nested_git_reading(
    command: &str,
    whole: fn(&[&str]) -> bool,
    each: fn(&[&str]) -> bool,
    depth: usize,
    seen: &mut HashSet<(usize, String)>,
) -> bool {
    if depth == 0 {
        return whole(&command.split_whitespace().collect::<Vec<_>>());
    }
    // Both separator modes can find the same payload. `seen` is shared by all levels, so
    // each text is read once per depth and the work does not double at every level.
    let mut read = |text: &str| {
        seen.insert((depth, text.to_owned()))
            && nested_git_reading(text, whole, each, depth - 1, seen)
    };
    [false, true].into_iter().any(|opaque| {
        separated_words(command, true, opaque).iter().any(|raw| {
            let argv: Vec<_> = raw.iter().map(|word| git_unquote(word)).collect();
            let words: Vec<_> = argv
                .iter()
                .map(|word| match shell_basename(&word.text) {
                    name @ ("git" | "gh") => name,
                    _ => word.text.as_str(),
                })
                .collect();
            if each(&words) || each(&plain_words(&words)) {
                return true;
            }
            // A word that only names a shell (`SHELL=/bin/sh`, a file) can stand before the
            // real one, so the search goes on after its options unless the whole tail was read.
            let mut next = 0;
            while let Some(word) = argv.get(next) {
                next += 1;
                let args = &argv[next..];
                if shell_word(&word.text) {
                    let found = shell_args(&word.text, args);
                    next += found.walked;
                    match found.payload {
                        Payload::Word(Some(at)) if read(&args[at].text) => return true,
                        Payload::Word(_) => {}
                        Payload::From(at) => return args[at..].iter().any(|arg| read(&arg.text)),
                    }
                }
                if word.text == "eval" {
                    let text = args.iter().map(|arg| arg.text.as_str()).collect::<Vec<_>>();
                    return read(&text.join(" "));
                }
            }
            false
        })
    })
}

/// chela#639: a simple command without the options before a git or gh subcommand,
/// and with a short-flag group that holds `f` written as `-f` (read for `git push`).
fn plain_words<'a>(words: &[&'a str]) -> Vec<&'a str> {
    // The options that take the next word as their value.
    const GIT: &[&str] = &[
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--super-prefix",
        "--config-env",
        "--attr-source",
    ];
    const GH: &[&str] = &["-R", "--repo"];
    let mut plain: Vec<&str> = Vec::with_capacity(words.len());
    let mut words = words.iter().copied();
    while let Some(word) = words.next() {
        let valued = match plain[..] {
            [.., "git"] => GIT,
            [.., "gh"] | [.., "gh", "pr"] => GH,
            _ => &[],
        };
        if !valued.is_empty() && word.starts_with('-') {
            if valued.contains(&word) {
                words.next();
            }
            continue;
        }
        // `-o` takes the rest of its group as its value, so `-of` is not force.
        let forced = word.strip_prefix('-').is_some_and(|group| {
            !group.starts_with('-') && group.chars().take_while(|&c| c != 'o').any(|c| c == 'f')
        });
        plain.push(if forced { "-f" } else { word });
    }
    plain
}

/// The words of each simple command. Quotes and backslashes stay in the word, so a
/// quoted separator ends nothing. With an unterminated quote the command is read
/// again with `quotes` off, where every separator counts. With `opaque`, the command
/// around an unquoted `(...)` goes on past it, so `$(...)` leaves only its `$` there.
fn separated_words(command: &str, quotes: bool, opaque: bool) -> Vec<Vec<String>> {
    let mut commands = vec![Vec::new()];
    // For each open `(`, the command and word it interrupted.
    let mut open = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut previous = ' ';
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        let before = std::mem::replace(&mut previous, ' ');
        if c == '\\' && quote != Some('\'') {
            match chars.next() {
                Some('\n') => {}
                next => {
                    word.push(c);
                    word.extend(next);
                }
            }
        } else if let Some(q) = quote {
            word.push(c);
            if c == q {
                quote = None;
            }
        } else if quotes && matches!(c, '\'' | '"') {
            quote = Some(c);
            word.push(c);
        } else if c == '#' && word.is_empty() {
            while chars.next_if(|&c| c != '\n').is_some() {}
        } else if c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '<' | '>') {
            previous = c;
            // `>&`, `<&`, `>|` and `&>` are redirects: they end a word, not a command.
            let redirect = matches!(c, '&' | '|') && matches!(before, '<' | '>')
                || c == '&' && chars.peek() == Some(&'>');
            let ends_command = matches!(c, '\n' | ';' | '&' | '|' | '(' | ')') && !redirect;
            let mut outer = None;
            if opaque && c == '(' {
                let words = commands.pop().unwrap_or_default();
                open.push((words, std::mem::take(&mut word)));
            } else if opaque && c == ')' {
                outer = open.pop();
            }
            if let Some(words) = commands.last_mut() {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            if ends_command {
                commands.push(Vec::new());
            }
            if let Some((words, start)) = outer {
                commands.push(words);
                word = start;
            }
        } else {
            word.push(c);
        }
    }
    if quote.is_some() {
        return separated_words(command, false, opaque);
    }
    if let Some(words) = commands.last_mut() {
        if !word.is_empty() {
            words.push(word);
        }
    }
    commands
}

fn is_push_to_protected(command: &str) -> bool {
    either_reading(command, words_push_to_protected, words_name_protected)
}

/// The whitespace split runs commands together, so a delete flag there excuses the
/// refs after it: `git push -d origin x && git checkout main` stays allowed.
fn words_push_to_protected(tokens: &[&str]) -> bool {
    words_push_ref(tokens, true)
}

/// One simple command: pushing to a protected ref and deleting it are both refused.
fn words_name_protected(tokens: &[&str]) -> bool {
    words_push_ref(tokens, false)
}

fn words_push_ref(tokens: &[&str], delete_excuses: bool) -> bool {
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] == "git" && i + 1 < tokens.len() && tokens[i + 1] == "push" {
            let mut saw_delete = false;
            for &token in &tokens[i + 2..] {
                if token == "--delete" || token == "-d" {
                    saw_delete = delete_excuses;
                }
                if token.starts_with('-') {
                    continue;
                }
                if !saw_delete && is_protected_ref(token) {
                    return true;
                }
            }
            break;
        }
        i += 1;
    }
    false
}

fn is_protected_ref(token: &str) -> bool {
    // Strip leading '+' (git force-push shorthand: +main = force push to main)
    let token = token.strip_prefix('+').unwrap_or(token);
    let ref_part = if let Some((_src, dst)) = token.split_once(':') {
        dst
    } else {
        token
    };
    // Also strip '+' from dst side of refspec (e.g. HEAD:+main)
    let ref_part = ref_part.strip_prefix('+').unwrap_or(ref_part);
    matches!(
        ref_part,
        "main" | "master" | "refs/heads/main" | "refs/heads/master"
    )
}

fn is_force_push(command: &str) -> bool {
    either_reading(command, words_force_push, words_force_push)
}

fn words_force_push(tokens: &[&str]) -> bool {
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] == "git" && i + 1 < tokens.len() && tokens[i + 1] == "push" {
            for &token in &tokens[i + 2..] {
                if token == "--force" || token == "-f" {
                    return true;
                }
                // +refspec is git's force-push shorthand (e.g. +feat/xxx)
                if token.starts_with('+') && token.len() > 1 && !token.starts_with("+-") {
                    return true;
                }
            }
            break;
        }
        i += 1;
    }
    false
}

fn is_direct_pr_merge(command: &str) -> bool {
    // safe-merge as an actual command token (not substring) exempts the call.
    !command
        .split_whitespace()
        .any(|t| t == "safe-merge" || t.ends_with("/safe-merge"))
        && either_reading(command, words_pr_merge, words_pr_merge)
}

fn words_pr_merge(tokens: &[&str]) -> bool {
    tokens.windows(3).any(|w| w == ["gh", "pr", "merge"])
}

/// chela#286: denies all tools when budget exhausted. Uses output tokens
/// as cost proxy (different models have different pricing; v2 uses tokens,
/// not USD). Returns DenyTerminal with recovery hint.
#[derive(Debug, Clone, Copy, Default)]
pub struct BudgetPolicy;

impl PolicyEngine for BudgetPolicy {
    fn check(
        &self,
        _tool_name: &str,
        _input: &Value,
        ctx: Option<&PolicyContext>,
    ) -> PolicyDecision {
        let Some(ctx) = ctx else {
            return PolicyDecision::Allow;
        };
        let Some(max) = ctx.budget_max_output_tokens else {
            return PolicyDecision::Allow;
        };
        if ctx.budget_spent_output_tokens >= max {
            PolicyDecision::DenyTerminal {
                policy_id: self.sub_id("exhausted"),
                reason: format!(
                    "budget exhausted ({} / {} output tokens used). \
                     Recovery: checkpoint task state, save session, and handoff to \
                     a fresh session or escalate to the operator.",
                    ctx.budget_spent_output_tokens, max
                ),
            }
        } else {
            PolicyDecision::Allow
        }
    }

    fn policy_id(&self) -> &'static str {
        "budget"
    }
}

/// chela#286: 3-tier tool classification.
///
/// Tools are classified into three tiers:
/// - `AutoAllow`: the tool is allowed without restriction (default for unlisted tools)
/// - `RequireApproval`: the tool is denied with a message telling the model to ask the
///   user for explicit permission before retrying. The model receives the denial as a
///   tool error and can relay the request to the user in its response.
/// - `Forbidden`: the tool is categorically denied for the entire run (DenyTerminal).
///
/// Classifications come from the operator's config (`tool_tiers` in config.json).
/// Unlisted tools default to `AutoAllow` — the tier policy is additive, not a whitelist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolTier {
    AutoAllow,
    RequireApproval,
    Forbidden,
}

impl std::str::FromStr for ToolTier {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto_allow" => Ok(Self::AutoAllow),
            "require_approval" => Ok(Self::RequireApproval),
            "forbidden" => Ok(Self::Forbidden),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TierPolicy {
    tiers: HashMap<String, ToolTier>,
    default_tier: ToolTier,
}

impl Default for TierPolicy {
    fn default() -> Self {
        Self {
            tiers: HashMap::new(),
            default_tier: ToolTier::AutoAllow,
        }
    }
}

impl TierPolicy {
    pub fn new(tiers: HashMap<String, ToolTier>, default_tier: ToolTier) -> Self {
        Self {
            tiers,
            default_tier,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.tiers.is_empty() && self.default_tier == ToolTier::AutoAllow
    }
}

impl PolicyEngine for TierPolicy {
    fn check(
        &self,
        tool_name: &str,
        _input: &Value,
        _ctx: Option<&PolicyContext>,
    ) -> PolicyDecision {
        // chela#610: command tools alias to the `bash` rule when no explicit rule
        // names them — an operator who forbade `bash` meant to forbid shell
        // execution, whichever tool name it arrives under.
        let tier = self
            .tiers
            .get(tool_name)
            .copied()
            .or_else(|| {
                if is_command_tool(tool_name) {
                    self.tiers.get("bash").copied()
                } else {
                    None
                }
            })
            .unwrap_or(self.default_tier);
        match tier {
            ToolTier::AutoAllow => PolicyDecision::Allow,
            ToolTier::RequireApproval => PolicyDecision::Deny {
                policy_id: self.sub_id("approval-required"),
                reason: format!(
                    "tool `{tool_name}` requires explicit user approval before use. \
                     Ask the user for permission and retry only if they approve."
                ),
            },
            ToolTier::Forbidden => PolicyDecision::DenyTerminal {
                policy_id: self.sub_id("forbidden"),
                reason: format!("tool `{tool_name}` is forbidden by operator policy."),
            },
        }
    }

    fn policy_id(&self) -> &'static str {
        "tier"
    }

    /// `RequireApproval` asks instead of denying; the other tiers decide as in
    /// [`Self::check`]. The rule id is the same sub-id the deny carries.
    fn check_with_approval(
        &self,
        tool_name: &str,
        input: &Value,
        ctx: Option<&PolicyContext>,
    ) -> Approval {
        match self.check(tool_name, input, ctx) {
            PolicyDecision::Deny { policy_id, reason }
                if policy_id == self.sub_id("approval-required") =>
            {
                Approval::Ask {
                    rule_id: policy_id,
                    reason,
                }
            }
            decided => Approval::Decided(decided),
        }
    }
}

/// chela#651 P1b `allow_rule_session`: actions the user approved "for this session".
///
/// A rule pre-answers only a later tier [`Approval::Ask`] with the SAME `(rule id,
/// normalised action)`. The kernel consults it only on `Ask`, so it can never bypass
/// a forbidden, git-safety, secret, phase, hook or headless denial — those are
/// `Decided` and never reach it. In memory only; listed (in grant order) by `/policy`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SessionRules {
    rules: Vec<(String, String)>,
}

impl SessionRules {
    /// Remember that `rule_id` is approved for this exact normalised action.
    pub fn allow(&mut self, rule_id: &str, tool_name: &str, input: &Value) {
        let key = (rule_id.to_string(), normalised_action(tool_name, input));
        if !self.rules.contains(&key) {
            self.rules.push(key);
        }
    }

    /// True when an earlier "allow for this session" covers this `Ask`.
    #[must_use]
    pub fn pre_answers(&self, rule_id: &str, tool_name: &str, input: &Value) -> bool {
        let action = normalised_action(tool_name, input);
        self.rules
            .iter()
            .any(|(rule, granted)| rule == rule_id && *granted == action)
    }

    /// `(rule id, normalised action)` pairs, in the order they were granted.
    #[must_use]
    pub fn list(&self) -> &[(String, String)] {
        &self.rules
    }
}

/// The action a session rule is keyed on: the tool name plus its WHOLE input as
/// canonical JSON (serde_json's map is key-sorted), for every tool. Nothing is
/// normalised away: a newline is a shell command separator and every other input
/// field (`dangerouslyDisableSandbox`, `filesystemMode`, `timeout`, …) changes what
/// runs, so approving `echo a b` must not approve `echo\na b` or the same command
/// with confinement widened. Key order alone never makes two actions differ.
#[must_use]
pub fn normalised_action(tool_name: &str, input: &Value) -> String {
    format!("{tool_name}: {input}")
}

// ---- chela#412 Phase 2b: policy profiles (--profile) ----

/// The default tier for unlisted tools in a profile.
/// Profiles like `orchestrate` are allowlist-based (default Forbidden);
/// others are denylist-based (default AutoAllow).
pub fn profile_default_tier(name: &str) -> ToolTier {
    match name {
        "orchestrate" => ToolTier::Forbidden,
        _ => ToolTier::AutoAllow,
    }
}

/// Predefined TierPolicy presets for common worker roles.
/// Returns None for unknown profile names.
pub fn profile_tiers(name: &str) -> Option<HashMap<String, ToolTier>> {
    let forbidden = |names: &[&str]| -> HashMap<String, ToolTier> {
        names
            .iter()
            .map(|n| (n.to_string(), ToolTier::Forbidden))
            .collect()
    };
    match name {
        "plan" => {
            let mut m = forbidden(&[
                "edit_file",
                "write_file",
                "bash",
                "agent_send",
                "content_store",
            ]);
            m.insert("done".into(), ToolTier::AutoAllow);
            Some(m)
        }
        "review" => {
            let mut m = forbidden(&["edit_file", "write_file"]);
            m.insert("bash".into(), ToolTier::RequireApproval);
            Some(m)
        }
        "implement" => Some(HashMap::new()),
        "orchestrate" => {
            let mut m = forbidden(&[
                "read_file",
                "write_file",
                "edit_file",
                "grep_search",
                "glob_search",
                "bash",
                "http_fetch",
                "web_search",
                "agent_send",
                "skill",
                "ping_reply",
            ]);
            m.insert("done".into(), ToolTier::AutoAllow);
            m.insert("set_task_goal".into(), ToolTier::AutoAllow);
            m.insert("update_task_ac".into(), ToolTier::AutoAllow);
            m.insert("task_phase".into(), ToolTier::AutoAllow);
            m.insert("get_goal".into(), ToolTier::AutoAllow);
            m.insert("set_goal".into(), ToolTier::AutoAllow);
            m.insert(GOAL_STATUS_TOOL.into(), ToolTier::AutoAllow);
            Some(m)
        }
        _ => None,
    }
}

// ---- chela#286 Step 6: OverridePolicy + thread-local + git-verified config overrides ----

thread_local! {
    static LAST_OVERRIDE: RefCell<Option<OverrideInfo>> = const { RefCell::new(None) };
}

pub struct OverrideInfo {
    pub original_policy_id: String,
    pub override_source: String,
    pub override_reason: String,
    pub tool_name: String,
}

pub fn take_last_override() -> Option<OverrideInfo> {
    LAST_OVERRIDE.with(|cell| cell.borrow_mut().take())
}

fn set_last_override(info: OverrideInfo) {
    LAST_OVERRIDE.with(|cell| *cell.borrow_mut() = Some(info));
}

fn clear_last_override() {
    LAST_OVERRIDE.with(|cell| *cell.borrow_mut() = None);
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct OverrideEntry {
    pub policy_id: String,
    pub reason: String,
    pub expires: Option<u64>,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OverrideFile {
    #[serde(default)]
    overrides: Vec<OverrideEntry>,
}

#[derive(Debug, Clone, Default)]
pub struct ConfigOverrides {
    entries: Vec<OverrideEntry>,
}

impl ConfigOverrides {
    pub fn new(entries: Vec<OverrideEntry>) -> Self {
        let entries = entries
            .into_iter()
            .filter(|e| !e.policy_id.trim().is_empty())
            .collect();
        Self { entries }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn reason_for(&self, policy_id: &str) -> Option<&str> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(u64::MAX);
        self.entries
            .iter()
            .filter(|e| e.policy_id == policy_id)
            .filter(|e| e.expires.is_none_or(|exp| exp > now))
            .map(|e| e.reason.as_str())
            .next()
    }
}

pub fn load_config_overrides(chela_home: &Path) -> ConfigOverrides {
    let path = chela_home.join("policy-overrides.json");
    if !path.exists() {
        return ConfigOverrides::default();
    }
    if path
        .symlink_metadata()
        .map_or(true, |m| m.file_type().is_symlink())
    {
        eprintln!("[policy] WARNING: {path:?} is a symlink — overrides rejected");
        return ConfigOverrides::default();
    }
    if !is_committed_and_clean(&path) {
        eprintln!("[policy] WARNING: {path:?} is not committed+clean — overrides ignored");
        return ConfigOverrides::default();
    }
    match std::fs::read_to_string(&path) {
        Ok(content) => match serde_json::from_str::<OverrideFile>(&content) {
            Ok(parsed) => ConfigOverrides::new(parsed.overrides),
            Err(e) => {
                eprintln!("[policy] WARNING: invalid {path:?}: {e} — overrides ignored");
                ConfigOverrides::default()
            }
        },
        Err(e) => {
            eprintln!("[policy] WARNING: cannot read {path:?}: {e} — overrides ignored");
            ConfigOverrides::default()
        }
    }
}

/// chela#418: twin of `chela_context::hardened_git` (see its module doc; chela-policy depends on
/// nothing chela — keep in step). No version probe, SHA-1 only: failures are LOGGED, fail closed.
fn hardened_git(top_level: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.attributesfile=/dev/null",
    ]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        // SAFETY: getuid(2) cannot fail and takes no arguments.
        let uid = unsafe { libc::getuid() };
        if std::fs::metadata(top_level).is_ok_and(|m| m.uid() == uid) {
            cmd.arg("-c")
                .arg(format!("safe.directory={}", top_level.display()));
        }
    }
    cmd.arg("--attr-source=4b825dc642cb6eb9a060e54bf8d69288fbee4904");
    cmd.arg("--no-optional-locks");
    cmd.env_remove("GIT_EXTERNAL_DIFF");
    crate::child_env::scrub_inert_child_std(&mut cmd);
    cmd
}

fn is_committed_and_clean(path: &Path) -> bool {
    let canonical = match path.canonicalize() {
        Ok(p) => p,
        Err(_) => return false,
    };
    // Walk up, not `rev-parse`: it would run before `safe.directory` could be pinned to its root.
    let Some(parent) = canonical.parent() else {
        return false;
    };
    let Some(root) = repo_root::find_repo_root(parent).ok().flatten() else {
        return false;
    };
    let rel = match canonical.strip_prefix(&root) {
        Ok(r) => r.to_path_buf(),
        Err(_) => return false,
    };
    // Exit 1 is git's answer (untracked / dirty); anything else is logged, never masked.
    let check = |args: &[&str]| -> bool {
        let out = hardened_git(&root)
            .arg("-C")
            .arg(&root)
            .args(args)
            .arg(&rel)
            .output();
        match out {
            Ok(o) if o.status.success() => true,
            Ok(o) if o.status.code() == Some(1) => false,
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                eprintln!(
                    "[policy] WARNING: git {} failed ({}): {err}",
                    args.join(" "),
                    o.status
                );
                false
            }
            Err(e) => {
                eprintln!("[policy] WARNING: cannot run git {}: {e}", args.join(" "));
                false
            }
        }
    };
    check(&["ls-files", "--error-unmatch", "--"])
        && check(&["diff", "--quiet", "--no-ext-diff", "--"])
        && check(&["diff", "--cached", "--quiet", "--no-ext-diff", "--"])
}

/// Wraps an inner policy chain. On Deny/DenyTerminal, checks config + env overrides.
/// Override metadata stored in thread-local, consumed by kernel via take_last_override().
///
/// **Invariant:** OverridePolicy wraps inner safety chain (git/budget/tier).
/// PhasePolicyLayer wraps OverridePolicy — phase restrictions CANNOT be overridden.
pub struct OverridePolicy {
    inner: Box<dyn PolicyEngine>,
    config_overrides: ConfigOverrides,
    human_override: Option<String>,
}

impl OverridePolicy {
    pub fn new(
        inner: Box<dyn PolicyEngine>,
        config_overrides: ConfigOverrides,
        human_override: Option<String>,
    ) -> Self {
        let human_override = human_override
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            inner,
            config_overrides,
            human_override,
        }
    }
}

impl PolicyEngine for OverridePolicy {
    fn check(&self, tool_name: &str, input: &Value, ctx: Option<&PolicyContext>) -> PolicyDecision {
        clear_last_override();
        let decision = self.inner.check(tool_name, input, ctx);
        match &decision {
            PolicyDecision::Deny { policy_id, .. }
            | PolicyDecision::DenyTerminal { policy_id, .. } => {
                // chela#610 (AC19): a bash override applies to `monitor_start`
                // without a second entry because every layer below now denies
                // command tools under the SAME policy ids (is_command_tool) — the
                // override matches on id, and the id did not change.
                if let Some(override_reason) = self.config_overrides.reason_for(policy_id) {
                    set_last_override(OverrideInfo {
                        original_policy_id: policy_id.clone(),
                        override_source: "config-signed".into(),
                        override_reason: override_reason.to_string(),
                        tool_name: tool_name.to_string(),
                    });
                    return PolicyDecision::Allow;
                }
                if self.human_override.as_deref() == Some(policy_id.as_str()) {
                    set_last_override(OverrideInfo {
                        original_policy_id: policy_id.clone(),
                        override_source: "human-token".into(),
                        override_reason: format!("CHELA_POLICY_OVERRIDE={policy_id}"),
                        tool_name: tool_name.to_string(),
                    });
                    return PolicyDecision::Allow;
                }
                decision
            }
            _ => decision,
        }
    }

    fn policy_id(&self) -> &'static str {
        "override"
    }

    /// The approval path applies NO override: an `Ask` goes to the human, and a
    /// denial from any layer stays a denial (plan P1b seam rule 1). Overrides keep
    /// working on [`Self::check`], the path every non-approval mode uses.
    fn check_with_approval(
        &self,
        tool_name: &str,
        input: &Value,
        ctx: Option<&PolicyContext>,
    ) -> Approval {
        clear_last_override();
        self.inner.check_with_approval(tool_name, input, ctx)
    }
}

/// L2: does `input`'s `command` field reference one of `ctx.credential_paths`? `None`
/// means clean; `Some(reason)` names what matched.
///
/// Best-effort by construction — see [`HeadlessPolicy::check`]'s L2 doc for what this
/// does not catch. `?` on a missing/non-string `command` returns `None` (clean) rather
/// than denying: `ChelaToolExecutor` rejects that same shape at deserialisation via
/// `BashCommandInput`'s required `command: String`, so a malformed call still cannot
/// reach the tool — it fails on a schema error instead of a policy denial, not silently.
fn l2_matrix_check(input: &Value, ctx: &PolicyContext) -> Option<String> {
    let command = input.get("command")?.as_str()?;
    // `\`-newline (line continuation) collapses to nothing in a real shell, same as a bare
    // `\`/`'`/`"` does. The `$` immediately before a quote (`$'...'`/`$"..."`, ANSI-C/
    // locale quoting) is stripped the same way, but ONLY the quoting syntax itself — this
    // does NOT decode escape sequences a real shell would expand INSIDE `$'...'`
    // (`\xHH`/`\0NNN`/`\uXXXX`), so e.g. `$'credentials\x2ejson'` still evades this match.
    // That specific gap is tracked in gobikom/chela#112 rather than accepted silently —
    // review-caught, chela#103 M1b round 3.
    let unescaped: String = command
        .replace("\\\n", "")
        .replace("$'", "")
        .replace("$\"", "")
        .chars()
        .filter(|c| !matches!(c, '\\' | '\'' | '"'))
        .collect();

    for token in path_like_tokens(&unescaped) {
        if let Some(components) = token_components(token) {
            if ctx
                .credential_paths
                .iter()
                .any(|path| path_ends_with(path, &components))
            {
                return Some(format!(
                    "bash argument `{token}` resolves to a tracked credential path"
                ));
            }
        }
        if ctx
            .credential_paths
            .iter()
            .filter_map(|path| path.file_name())
            .any(|name| name.to_string_lossy() == token)
        {
            return Some(format!(
                "bash argument `{token}` names a tracked credential file directly (e.g. a \
                 `find`/`-name` search)"
            ));
        }
    }
    None
}

/// L2 (chela#491): does `input`'s `command` reference a configured secret
/// directory or source path? `None` = clean; `Some(reason)` = denied.
///
/// Unlike `l2_matrix_check` (which checks ALL commands against credential
/// paths), this only blocks *dump* commands (`cat`, `head`, …) and
/// explicitly allows metadata commands (`ls`, `stat`, `test`, `[`) and
/// source/dot-include commands.
fn l2_secret_check(input: &Value, ctx: &PolicyContext) -> Option<String> {
    if ctx.secret_dirs.is_empty() && ctx.secret_source_paths.is_empty() {
        return None;
    }
    let command = input.get("command")?.as_str()?;

    // Same evasion normalisation as l2_matrix_check.
    let unescaped: String = command
        .replace("\\\n", "")
        .replace("$'", "")
        .replace("$\"", "")
        .chars()
        .filter(|c| !matches!(c, '\\' | '\'' | '"'))
        .collect();

    // Split on compound operators and check each sub-command independently.
    // Default-deny: any sub-command that references a secret path is blocked
    // UNLESS it is a metadata-only or source command.
    for subcmd in split_compound_command(&unescaped) {
        let subcmd = subcmd.trim();
        if subcmd.is_empty() {
            continue;
        }
        let cmd_word = match shell_command_word(subcmd) {
            Some(w) => w,
            None => continue,
        };

        // Metadata-only and source commands are always safe on secret paths.
        if METADATA_COMMANDS.contains(&cmd_word) || SOURCE_COMMANDS.contains(&cmd_word) {
            continue;
        }

        // Check if this sub-command references any secret path.
        if let Some(reason) = check_tokens_against_secrets(subcmd, cmd_word, ctx) {
            return Some(reason);
        }
    }
    None
}

/// chela#517 A5: content-reading commands whose argument path LOOKS like a
/// secret by NAME, regardless of what the operator configured. The observed
/// leak (`od -c /path/to/merger-bot.env`) sailed past `l2_secret_check` because
/// that check only knows CONFIGURED `secret_dirs`/`secret_source_paths` — the
/// path was never configured, so default-deny-on-configured-paths had nothing
/// to deny on. This check is name-pattern-based instead: a path whose basename
/// or any component matches `secret`, `token`, `credential`, `password`, or a
/// `.env` extension, referenced by a content-DUMP command, is denied.
///
/// Different mechanism from `l2_secret_check`, and both run: that one is
/// default-deny on configured paths; this one catches the unconfigured
/// secret-shaped path. Only the CONTENT-READING commands are gated (see
/// [`CONTENT_READING_COMMANDS`]); everything else — including the metadata
/// commands (`ls`, `stat`, `test`, `[`, `wc`, `file`) the issue names as safe
/// alternatives — passes untouched. `wc -c` and `file` answer structure
/// questions without revealing content.
///
/// Still a text scan, same accepted-risk class as the rest of L2: variable
/// indirection defeats it, and known bypass classes stay tracked in
/// gobikom/chela#112. It closes the named-path class the issue observed.
fn l2_secret_pattern_check(input: &Value) -> Option<String> {
    let command = input.get("command")?.as_str()?;

    // Same evasion normalisation as l2_secret_check / l2_matrix_check.
    let unescaped: String = command
        .replace("\\n", "")
        .replace("$'", "")
        .replace("$\"", "")
        .chars()
        .filter(|c| !matches!(c, '\\' | '\'' | '"'))
        .collect();

    for subcmd in split_compound_command(&unescaped) {
        let subcmd = subcmd.trim();
        if subcmd.is_empty() {
            continue;
        }
        let cmd_word = match shell_command_word(subcmd) {
            Some(w) => w,
            None => continue,
        };
        // Only CONTENT-READING commands are gated: cat, od, hexdump, xxd,
        // strings, head, tail. A `grep secret notes.md` or `ls secrets/` is
        // not the leak class this closes. Metadata commands are safe by
        // construction (no content leaves the file).
        if !CONTENT_READING_COMMANDS.contains(&cmd_word) {
            continue;
        }
        if let Some(reason) = check_tokens_against_secret_patterns(subcmd, cmd_word) {
            return Some(reason);
        }
    }
    None
}

/// chela#517 A5: commands whose OUTPUT is (part of) the file's content.
const CONTENT_READING_COMMANDS: &[&str] =
    &["cat", "od", "hexdump", "xxd", "strings", "head", "tail"];

/// Substrings that make a path component look like a secret by NAME. Matched
/// case-insensitively against each component.
const SECRET_NAME_MARKERS: &[&str] = &["secret", "token", "credential", "password"];

/// Does any path-like token in `subcmd` look like a secret by name?
fn check_tokens_against_secret_patterns(subcmd: &str, cmd_word: &str) -> Option<String> {
    for token in path_like_tokens(subcmd) {
        if token == cmd_word {
            continue;
        }
        // Options are not paths (`head -c 20 x.env` — the `-c` is a flag).
        if token.starts_with('-') {
            continue;
        }
        // Bare single-component tokens (`merger-bot.env`, `token.txt`) are the
        // EXACT observed leak shape — token_components deliberately returns
        // None for them (l2_matrix_check's basename check covers that case
        // there), so here the token itself is checked as its own component.
        let components: Vec<&str> = token_components(token).unwrap_or_else(|| vec![token]);
        for component in &components {
            let lower = component.to_ascii_lowercase();
            if SECRET_NAME_MARKERS.iter().any(|m| lower.contains(m)) {
                return Some(format!(
                    "`{cmd_word}` on `{token}` is blocked — the path name looks like a \
                     secret (matches secret/token/credential/password) but is not in the \
                     configured secret set (chela#517). Use `wc -c` or `file` for \
                     structure, or re-read via the file-reading tool if you truly need \
                     the contents."
                ));
            }
            if lower.ends_with(".env") {
                return Some(format!(
                    "`{cmd_word}` on `{token}` is blocked — .env files typically hold \
                     secrets and this one is not in the configured secret set (chela#517). \
                     Use `wc -c` or `file` for structure, or re-read via the \
                     file-reading tool if you truly need the contents."
                ));
            }
        }
    }
    None
}

/// chela#651 P1c (K4): the #491/#517 secret rules for a PATH (not a command),
/// for the user's `read_file`: a component that looks like a secret by name
/// (`secret`/`token`/`credential`/`password`, or a `.env` file), a configured
/// credential path, secret source or secret directory. `Some(reason)` = refuse.
#[must_use]
pub fn secret_path_reason(path: &Path, ctx: Option<&PolicyContext>) -> Option<String> {
    for component in path.components() {
        let lower = component.as_os_str().to_string_lossy().to_ascii_lowercase();
        if SECRET_NAME_MARKERS.iter().any(|m| lower.contains(m)) || lower.ends_with(".env") {
            return Some(format!(
                "`{}` looks like a secret by name (secret/token/credential/password or .env; \
                 chela#517)",
                path.display()
            ));
        }
    }
    let ctx = ctx?;
    if ctx.credential_paths.contains(path) || ctx.secret_source_paths.iter().any(|s| s == path) {
        return Some(format!(
            "`{}` is a configured secret source (chela#491)",
            path.display()
        ));
    }
    if ctx.secret_dirs.iter().any(|dir| path.starts_with(dir)) {
        return Some(format!(
            "`{}` is inside a configured secret directory (chela#491)",
            path.display()
        ));
    }
    None
}

/// Split a normalised command string on compound operators (`;`, `&&`, `||`, `|`).
fn split_compound_command(command: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0;
    let bytes = command.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b';' {
            segments.push(&command[start..i]);
            start = i + 1;
        } else if (bytes[i] == b'&' || bytes[i] == b'|')
            && i + 1 < bytes.len()
            && bytes[i + 1] == bytes[i]
        {
            segments.push(&command[start..i]);
            start = i + 2;
            i += 1;
        } else if bytes[i] == b'|' {
            segments.push(&command[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    if start < command.len() {
        segments.push(&command[start..]);
    }
    segments
}

fn check_tokens_against_secrets(
    subcmd: &str,
    cmd_word: &str,
    ctx: &PolicyContext,
) -> Option<String> {
    for token in path_like_tokens(subcmd) {
        if token == cmd_word {
            continue;
        }
        if let Some(components) = token_components(token) {
            for source_path in &ctx.secret_source_paths {
                if path_ends_with(source_path, &components) {
                    return Some(format!(
                        "`{cmd_word}` on `{token}` is blocked — path matches a \
                         configured secret source (chela#491)"
                    ));
                }
            }
            for dir in &ctx.secret_dirs {
                if path_ends_with_or_under(dir, &components) {
                    return Some(format!(
                        "`{cmd_word}` on `{token}` is blocked — path is inside a \
                         configured secret directory (chela#491)"
                    ));
                }
            }
        }
        for source_path in &ctx.secret_source_paths {
            if let Some(name) = source_path.file_name() {
                if name.to_string_lossy() == token {
                    return Some(format!(
                        "`{cmd_word}` argument `{token}` names a secret source file \
                         directly (chela#491)"
                    ));
                }
            }
        }
    }
    None
}

/// Extract the leading command word from a (normalised) shell command,
/// skipping `KEY=value` env-var assignments that precede it.
fn shell_command_word(command: &str) -> Option<&str> {
    for word in command.split_whitespace() {
        // Skip pipe/semicolon continuations and sub-commands.
        if word == "|" || word == ";" || word == "&&" || word == "||" {
            continue;
        }
        // Skip env assignments (contains '=' but not starting with '-').
        if word.contains('=') && !word.starts_with('-') && !word.starts_with('/') {
            continue;
        }
        // Strip leading path (e.g. /usr/bin/cat → cat).
        let basename = shell_basename(word);
        if !basename.is_empty() {
            return Some(basename);
        }
    }
    None
}

fn shell_basename(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// Like [`path_ends_with`] but also returns `true` when the token path is
/// a descendant OF `dir` (i.e. the token resolves to something inside `dir`).
///
/// Handles both absolute and tilde-stripped tokens. For a tilde-stripped token
/// like `[".secrets", "key"]` against dir `/home/user/.secrets`, this checks
/// whether any suffix of dir's Normal components is a prefix of the token.
fn path_ends_with_or_under(dir: &Path, token_components: &[&str]) -> bool {
    if token_components.is_empty() {
        return false;
    }
    // Suffix match (token IS the dir or an ancestor's tail).
    if path_ends_with(dir, token_components) {
        return true;
    }
    let dir_parts: Vec<&str> = dir
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    if dir_parts.is_empty() {
        return false;
    }
    // Case 1: dir_parts is fully a prefix of token_components (absolute match).
    if token_components.len() > dir_parts.len()
        && token_components[..dir_parts.len()] == dir_parts[..]
    {
        return true;
    }
    // Case 2: a suffix of dir_parts is a prefix of token_components, and the
    // token has at least one more component after (tilde-stripped match).
    // E.g. dir = /home/user/.secrets → dir_parts = ["home","user",".secrets"]
    //      token = [".secrets", "key"] → suffix [".secrets"] is prefix of token,
    //      and token has "key" after.
    for suffix_start in 1..dir_parts.len() {
        let suffix = &dir_parts[suffix_start..];
        if token_components.len() > suffix.len() && token_components[..suffix.len()] == *suffix {
            return true;
        }
    }
    false
}

/// Splits `command` into path-charset runs. Deliberately NOT a shell tokenizer: quotes,
/// parens, and `$( )` are treated as delimiters on purpose, so a path embedded in a quoted
/// string (`python3 -c "open('~/.chela/credentials.json')"`) or a command substitution
/// (`$(<~/.chela/credentials.json)`) still surfaces as its own token. Unicode-aware
/// (`char::is_alphanumeric`, not the ASCII-only form): a non-ASCII path component (e.g. an
/// accented character in a home directory name) must not silently split a token in two.
///
/// The caller strips backslashes and quote characters from `command` first — this
/// function's own delimiter set intentionally still treats `'`/`"` as separators for text
/// that was never escaped in the first place (the quoted-string case in the doc example
/// above), but a `\`-escaped or `''`-interrupted path inside a real shell word must not
/// be split just because the raw text contains those characters.
fn path_like_tokens(command: &str) -> impl Iterator<Item = &str> {
    command
        .split(|c: char| {
            !(c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '~' | '$' | '{' | '}'))
        })
        .filter(|token| !token.is_empty())
}

/// Path components of `token`, normalised so `a/../a` collapses to `a`, or `None` if
/// `token` is not path-like at all (a bare word like `find` or `-name`).
///
/// Shapes recognised:
/// - `~`, `~/...`, or `~user/...` — POSIX expands all three to a home directory; anchor
///   stripped up to and including the first `/` (if any). Matching on the MARKER rather
///   than resolving it to a real path sidesteps needing to know what that directory is.
/// - `$CHELA_HOME`/`${CHELA_HOME}/...` or `$HOME`/`${HOME}/...` — same anchor treatment.
///   Only the BARE forms: a parameter-expansion operator (`${HOME:-x}`, `${HOME%/}`, …)
///   is not recognised and evades this anchor entirely — that gap is tracked in
///   gobikom/chela#112 rather than accepted silently.
/// - An absolute `/...` path — used as-is.
/// - An UNANCHORED relative path with more than one component (e.g. `.claude/creds.json`)
///   — used as-is too. `bash` inherits chela's own `cwd`, so a relative reference reaches
///   exactly what an absolute one would; requiring an anchor here was the gap that let
///   `cat .claude/.credentials.json` (no `~`, no leading `/`) slip past L2 entirely
///   (chela#103 M1b review). A bare single-component token (`credentials.json` alone) is
///   deliberately NOT treated as path-like here — [`l2_matrix_check`]'s separate basename
///   check already covers that case, and doing it here too would make every plain-file
///   argument in a benign command a candidate, needlessly widening the match surface.
///
/// [`path_ends_with`] does the actual comparison against each tracked credential path, so
/// a relative suffix match is exactly as strict as an absolute one — a coincidental
/// component-sequence collision is the same accepted risk either way.
fn token_components(token: &str) -> Option<Vec<&str>> {
    let rest = if let Some(rest) = token.strip_prefix('~') {
        // '~', '~/x', and '~user/x' all expand to a home directory in real shells.
        rest.split_once('/').map_or("", |(_, after)| after)
    } else if let Some(rest) = token
        .strip_prefix("$CHELA_HOME")
        .or_else(|| token.strip_prefix("${CHELA_HOME}"))
        .or_else(|| token.strip_prefix("$HOME"))
        .or_else(|| token.strip_prefix("${HOME}"))
    {
        rest.strip_prefix('/').unwrap_or(rest)
    } else if token.starts_with('/') {
        token
    } else if token.contains('/') {
        // Unanchored relative, multi-component — see the shape list above.
        token
    } else {
        return None;
    };

    let mut components: Vec<&str> = Vec::new();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            other => components.push(other),
        }
    }
    Some(components)
}

/// Whether `input` (a `bash` call's parsed JSON) asks to widen filesystem confinement for
/// this specific call, and if so, the field/value that does it. Field names mirror
/// `chela_tools::sandbox`'s `BashCommandInput`/`FilesystemIsolationMode` wire shape; this
/// crate does not depend on `chela-tools`, so the shape is matched structurally rather than
/// through a shared type.
///
/// `filesystemMode` is checked by EXCLUSION (anything but the confining default), not by
/// naming `"off"` alone: `chela_tools::sandbox` treats `"allow-list"` identically to
/// `"off"` (`filesystem_active = false` for both, PR #99), so a call requesting it is the
/// same widening request under a different name — review-caught, chela#103 M1b round 2.
///
/// Both fields fail CLOSED on an ambiguous (present but wrong-typed) value: a malformed
/// `dangerouslyDisableSandbox` that isn't exactly `false`, or a `filesystemMode` that isn't
/// exactly the string `"workspace-only"`, is treated the same as an explicit widening
/// request rather than folded into "absent" — review-caught, chela#103 M1b round 3.
/// `ChelaToolExecutor` would also reject a wrong-typed value at deserialisation (neither
/// field is a bare `Option<String>`/`Option<bool>` it would silently coerce), but that
/// safety net lives in a different crate and this check does not rely on it.
fn confinement_override_requested(input: &Value) -> Option<String> {
    match input.get("dangerouslyDisableSandbox") {
        None | Some(Value::Bool(false)) => {}
        Some(value) => return Some(format!("dangerouslyDisableSandbox: {value}")),
    }
    match input.get("filesystemMode") {
        None => None,
        Some(Value::String(mode)) if mode == "workspace-only" => None,
        Some(value) => Some(format!("filesystemMode: {value}")),
    }
}

/// Whether `path`'s trailing components equal `suffix` — a structural, not textual,
/// comparison, so `.chela/../.chela/credentials.json` (normalised to the same suffix by
/// [`token_components`]) matches exactly as `.chela/credentials.json` would.
fn path_ends_with(path: &Path, suffix: &[&str]) -> bool {
    if suffix.is_empty() {
        return false;
    }
    let components: Vec<_> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(part) => Some(part.to_string_lossy()),
            _ => None,
        })
        .collect();
    if suffix.len() > components.len() {
        return false;
    }
    components[components.len() - suffix.len()..]
        .iter()
        .zip(suffix)
        .all(|(have, want)| have == want)
}

/// chela#451: serialises this crate's tests that set, remove or read process env vars.
#[cfg(test)]
pub(crate) fn test_env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    /// chela#294: the policy-crate git twin drops the supervisor's one-shot grant.
    #[test]
    fn twin_hardened_git_drops_the_grant() {
        let _lock = crate::test_env_lock(); // reads the process env
        let cmd = super::hardened_git(std::path::Path::new("/"));
        assert!(cmd
            .get_envs()
            .any(|(key, value)| key == "CHELA_IRREVERSIBLE_GRANT" && value.is_none()));
    }

    /// chela#389: the git twin drops provider keys like `chela_context::hardened_git`.
    #[test]
    fn twin_hardened_git_drops_provider_keys() {
        let _lock = crate::test_env_lock();
        std::env::set_var("ZAI_B389_TWIN_API_KEY", "sk-test-dummy");
        std::env::set_var("B389_TWIN_CONTROL", "kept");
        let cmd = super::hardened_git(std::path::Path::new("/"));
        std::env::remove_var("ZAI_B389_TWIN_API_KEY");
        std::env::remove_var("B389_TWIN_CONTROL");
        let removed: Vec<String> = cmd
            .get_envs()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        for key in [
            "ZAI_B389_TWIN_API_KEY",
            "OPENAI_API_KEY",
            "CHATGPT_CODEX_TOKEN",
        ] {
            assert!(removed.iter().any(|r| r == key), "{key} reached git");
        }
        assert!(!removed.iter().any(|r| r == "B389_TWIN_CONTROL"));
    }

    fn p5d_labels(cases: &[(&str, Option<&str>)]) {
        let mut failures = Vec::new();
        for &(command, expected) in cases {
            for tool in super::COMMAND_TOOLS {
                let actual =
                    super::irreversible_action(tool, &serde_json::json!({"command": command}));
                if actual != expected {
                    failures.push(format!("{tool} {command:?}: {actual:?} != {expected:?}"));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn p5d_t4_agent_names() {
        for name in ["chela", "claude", "codex", "opencode", "gemini", "aider"] {
            p5d_labels(&[
                (name, Some("agent_spawn")),
                (&format!("/opt/bin/{name}"), Some("agent_spawn_unproven")),
            ]);
        }
    }

    #[test]
    fn p5d_t5_launchers_and_packages() {
        let cases = [
            "sh -c 'chela -p x'",
            "bash -lc \"claude -p x\"",
            "zsh -c 'codex'",
            "dash -c chela",
            "ksh -c aider",
            "env X=1 ./chela",
            "exec claude",
            "nohup gemini",
            "timeout 5 codex",
            "nice aider",
            "xargs claude",
            "find . -exec chela \\;",
            "npx @x/claude-code",
            "uvx codex-cli@1",
            "pnpx @x/opencode-cli@2",
            "bunx gemini-code",
            "tmux new-session 'opencode'",
            "screen codex",
            "setsid chela",
            "stdbuf -oL claude",
            "command chela",
            "builtin aider",
            "sudo gemini",
            "doas opencode",
        ];
        p5d_labels(&cases.map(|c| (c, Some("agent_spawn_unproven"))));
    }

    #[test]
    fn p5d_t5_shell_shapes() {
        let direct = Some("agent_spawn");
        let unproven = Some("agent_spawn_unproven");
        p5d_labels(&[
            ("chela -p x", direct),
            ("chela -p x &", unproven),
            ("chela -p x && true", unproven),
            ("chela -p x >out.txt 2>&1", direct),
            ("chela -p x > out.txt 2>&1", unproven),
            ("chela -p x &>out", unproven),
            ("chela -p x 12>&10", direct),
            ("chela -p \"a & b\"", unproven),
            ("chela -p 'a & b'", direct),
            ("./chela -p x", unproven),
            ("/usr/local/bin/claude -p x", unproven),
            ("X=1 chela -p x", unproven),
            ("'che'la -p x", unproven),
            ("ch\\ela -p x", unproven),
            ("(chela -p x)", unproven),
            ("echo $(chela)", unproven),
            ("echo `chela`", unproven),
            ("echo \"$(chela)\"", unproven),
            ("echo '$(chela)'", None),
            ("chela -p 'x", unproven),
            ("{ chela; }", unproven),
            ("cat <<chela", unproven),
            ("eval chela", unproven),
            ("source chela", unproven),
            (". chela", unproven),
            ("if true; then chela; fi", unproven),
        ]);
    }

    #[test]
    fn p5d_t10_legacy_veto_and_reduction() {
        let unproven = Some("agent_spawn_unproven");
        p5d_labels(&[
            ("git push o t; chela -p x", unproven),
            ("chela -p x; git push o t", unproven),
            ("gh pr merge 1; chela -p x", unproven),
            ("git status; chela -p x", unproven),
            ("chela -p 'review git push flow'", unproven),
            ("chela -p a; claude -p b", unproven),
            ("chela -p x", Some("agent_spawn")),
        ]);
    }

    #[test]
    fn p5d_b10_inert_and_legacy_pins() {
        p5d_labels(&[
            ("cargo test -p chela", None),
            ("grep claude x", None),
            ("echo chela", None),
            ("echo \"chela\"", None),
            ("git log --author=codex", None),
            ("bash -c true; echo chela", None),
            ("bash -c true >chela", None),
            ("git push o t", Some("git_push")),
            ("git status", None),
            ("./git status", Some("git_unproven")),
            ("/usr/bin/gh pr view 1", Some("gh_unproven")),
        ]);
        assert_eq!(
            super::irreversible_action("read_file", &serde_json::json!({"command":"chela"})),
            None
        );
    }

    #[test]
    fn p5d_r4_command_lists() {
        let unproven = Some("agent_spawn_unproven");
        p5d_labels(&[
            ("chela -p x | cat", unproven),
            ("chela -p x | cat &", unproven),
            ("chela -p x |& cat &", unproven),
            ("chela -p x && true", unproven),
            ("chela -p x && true &", unproven),
            ("chela -p x || true &", unproven),
            ("chela -p x; sleep 1 &", unproven),
            ("chela -p x\nsleep 1 &", unproven),
        ]);
    }

    #[test]
    fn p5d_r4_strict_shape() {
        let direct = Some("agent_spawn");
        let unproven = Some("agent_spawn_unproven");
        p5d_labels(&[
            ("chela -p ${PROMPT:-a;b} | cat &", unproven),
            ("chela -p ${PROMPT:-a;b} && true &", unproven),
            (r#"chela -p "${PROMPT:-a;b}" | cat &"#, unproven),
            ("chela -p ${PROMPT:-a;b}", unproven),
            ("chela -p $PROMPT", unproven),
            ("'chela' -p x", unproven),
            ("'chela' -p x; echo ${HOME}", unproven),
            ("chela -p x; echo ${HOME}", unproven),
            ("'chela' -p x; echo }", unproven),
            ("chela -p x; echo }", unproven),
            ("chela -p x; sleep 1 &", unproven),
            ("chela -p x && true", unproven),
            ("chela -p x | true", unproven),
            ("chela -p x || true", unproven),
            ("chela -p x\ntrue", unproven),
            ("che\\\nla -p x", unproven),
            ("chela -p x &>out", unproven),
            ("chela -p x >|out", unproven),
            ("chela -p x <>out", unproven),
            ("chela -p x >&-", unproven),
            ("chela -p x <&-", unproven),
            ("chela -p x 2>&file", unproven),
            ("chela -p x > 'out file'", unproven),
            ("chela -p x > *.txt", unproven),
            ("'A'=b chela -p x", unproven),
            ("chela -p x", direct),
            ("X=1 chela -p x", unproven),
            ("A+=b chela -p x", unproven),
            ("chela -p x >out.txt 2>&1", direct),
            ("chela -p x > out.txt 2>&1", unproven),
            ("chela -p \"a & b\"", unproven),
            ("chela -p 'a & b'", direct),
            ("chela -p x <&3", direct),
            (" \tchela -p x <in >>out 3>log 12>&10\n", unproven),
            ("  chela -p x <in >>out 3>log 12>&10  ", direct),
        ]);
    }

    #[test]
    fn p5d_r5_parameter_expansion() {
        let u = Some("agent_spawn_unproven");
        p5d_labels(&[
            ("bash -c ${X:-true;chela}", u),
            ("bash -c a${X:-;}chela", u),
            ("nohup sh -c ${X:-true;codex} &", u),
            (r"find . -exec sh -c ${X:-x;chela} \;", u),
            ("bash -c ${X:-chela}", u),
            ("timeout 5 ${X:-chela}", u),
            ("grep -F ${PATTERN:-foo; claude is a label} README.md", u),
            ("echo ${HOME}", None),
            ("grep -E chela{1} README.md", None),
            ("cargo test -p chela", None),
        ]);
    }

    #[test]
    fn p5d_r5_case_and_redirects() {
        let u = Some("agent_spawn_unproven");
        p5d_labels(&[
            ("Chela -p x", u),
            ("bash -c 'CLAUDE -p x'", u),
            ("npx @x/CLAUDE-CODE@1", u),
            ("chela -p x 3<in", u),
            ("chela -p x 0<in", u),
            ("chela -p x 3<&4", u),
            ("chela -p x <&3", Some("agent_spawn")),
        ]);
    }

    #[test]
    fn p5d_r5_continuations() {
        // These are classifier inputs only, never executed.
        let cases = [
            "chela -p \"$\\\n(touch /tmp/p)\"",
            "chela -p \"$\\\n(claude -p y)\"",
            "chela -p \"$\\\n(codex exec y)\" > out.txt 2>&1",
            "chela -p \"$\\\n\\\n(id)\"",
            "chela -p \"x$\\\n((1+1))\"",
            "X=\"$\\\n(id)\" chela -p x",
            "chela -p x > out \"$\\\n(id)\"",
            "aider \"$\\\n(\"",
            "time\\\n chela -p x",
            "t\\\nime chela -p x",
            "time\\\n -p chela -p x",
            "true && time\\\n chela -p x",
            "!\\\n chela -p x",
            "true | !\\\n chela -p x",
            "coproc\\\n chela -p x",
            "co\\\nproc chela -p x",
            "w\\\nhile chela; d\\\no :; d\\\none",
            "u\\\nntil chela; d\\\no :; d\\\none",
            "i\\\nf chela; t\\\nhen :; f\\\ni",
            "f\\\nor i in 1; d\\\no chela; d\\\none",
            "s\\\nelect i in 1; d\\\no chela; d\\\none",
            "'time' chela",
            r"\time chela",
            "c$\\\n'h'ela -p x",
            "c$\\\n\"h\"ela -p x",
            "chel$\\\n'a' -p x",
            "c$\\\n\\\n'h'ela -p x",
            "$\\\n'chela' -p x",
            "env c$\\\n'h'ela",
            "bash -c c$\\\n'h'ela",
            "timeout 5 cl$\\\n'aude' -p x",
            "npx @anthropic-ai/cl$\\\n'aude'-code",
            "echo # comment\\\nchela -p x",
        ];
        p5d_labels(&cases.map(|c| (c, Some("agent_spawn_unproven"))));
    }

    #[test]
    fn p5d_r5_indexed_and_literal_expansions() {
        let cases = [
            "A[a=b]=c chela -p x",
            "A[a=b]+=c chela -p x",
            r#"A["k=v"]=c chela -p x"#,
            "{chela,} -p x",
            "chela{,} -p x",
            "c{h,}ela -p x",
            "{chela,true} -p x",
            r"$'\x63hela' -p x",
            r"$'\143hela' -p x",
            r"env $'\x63hela'",
        ];
        p5d_labels(&cases.map(|c| (c, Some("agent_spawn_unproven"))));
    }

    #[test]
    fn p5d_r6_assignment_prefixes() {
        p5d_expect_unproven(&[
            "PATH=. chela -p x",
            "PATH=/tmp/w chela -p x",
            "LD_PRELOAD=./e.so chela -p x",
            "DYLD_INSERT_LIBRARIES=./e.dylib claude -p x",
            "BASH_ENV=./x chela -p x",
            "X=1 chela -p x",
        ]);
    }

    fn p5d_expect_unproven(commands: &[&str]) {
        let rows: Vec<_> = commands
            .iter()
            .map(|&command| (command, Some("agent_spawn_unproven")))
            .collect();
        p5d_labels(&rows);
    }

    #[test]
    fn p5d_r6_ansi_unicode() {
        p5d_expect_unproven(&[
            r"$'\u0063hela' -p x",
            r"$'\U00000063hela' -p x",
            r"c$'\u0068'ela -p x",
            r"bash -c $'\u0063hela'",
            r"bash -c $'\U00000063hela -p x'",
            r"nohup $'\u0063hela' &",
            r"env $'\u0063laude'",
        ]);
        p5d_labels(&[
            (r"$'\U01000063hela' -p x", None),
            (r"$'\ud863hela' -p x", None),
        ]);
    }

    #[test]
    fn p5d_r6_braces() {
        p5d_expect_unproven(&[
            "c{h,x}ela -p x",
            "ch{e,o}la -p x",
            "c{h,{x,y}}ela -p x",
            "c{x,{y,h}}ela -p x",
            "c{h..h}ela -p x",
            "c{g..h}ela -p x",
            "env c{h,x}ela",
            "env c{h..h}ela -p x",
            "bash -c c{h,x}ela",
            "bash -c c{h..h}ela",
            "bash -c '{chela,}'",
            "bash -c 'c{h,}ela -p x'",
            "sh -c \"{codex,} exec x\"",
            "env bash -c '{claude,} -p x'",
            "{x,c}{x,h}{x,e}{x,l}{x,a}",
            "{x,c}{x,h}{x,e}{x,l}{x,a}{x,}{x,}",
        ]);
        p5d_labels(&[
            ("'c{h,x}ela' -p x", None),
            (r"c\{h,x\}ela -p x", None),
            ("grep 'c{h,x}ela' README.md", None),
            ("grep -E chela{1} README.md", None),
        ]);
    }

    #[test]
    fn p5d_r6_launcher_case() {
        p5d_expect_unproven(&[
            "ENV chela -p x",
            "NOHUP chela &",
            "BASH -c 'chela -p x'",
            "NPX @anthropic-ai/claude-code",
            "TIME chela -p x",
            "COMMAND chela -p x",
            "/usr/bin/Env chela",
            "env NPX @anthropic-ai/claude-code",
            "IF true; THEN c''hela -p x; FI",
        ]);
    }

    #[test]
    fn p5d_r7_shell_short_options() {
        p5d_expect_unproven(&[
            "bash -lc 'ch?la -p x'",
            "env bash -lc 'ch?la -p x'",
            "bash -ec 'ch?la -p x'",
            "sh -xc 'ch?la -p x'",
            "BASH -cl 'ch?la -p x'",
        ]);
        p5d_expect_unproven(&[
            "bash -c 'ch?la -p x'",
            "bash -ec 'chela -p x'",
            "sh -xc 'c{h,x}ela -p x'",
        ]);
        p5d_labels(&[
            ("bash -l 'ch?la -p x'", None),
            ("bash --norc 'ch?la -p x'", None),
            ("bash -lc true 'ch?la -p x'", None),
        ]);
    }

    #[test]
    fn fu_244_positional_lc_is_inert() {
        p5d_labels(&[
            ("bash ./check.sh -lc 'ch?la -p x'", None),
            ("bash -- -lc 'ch?la -p x'", None),
            ("bash -c true -lc 'ch?la -p x'", None),
            ("bash -o pipefail ./x.sh -lc 'ch?la -p x'", None),
            ("sh ./x.sh -xc 'c*la'", None),
        ]);
    }

    #[test]
    fn fu_244_c_then_dashdash_or_option() {
        p5d_expect_unproven(&[
            "bash -c -- 'ch?la -p x'",
            "bash -c -x 'ch?la -p x'",
            "bash -c -e -- 'ch?la -p x'",
            "bash -oc pipefail 'ch?la -p x'",
            "bash -co pipefail 'ch?la -p x'",
        ]);
    }

    #[test]
    fn fu_244_zsh_ksh_option_args_stay_scanned() {
        // zsh -O/+O and an optional ksh -o argument must not swallow the `-c` payload.
        p5d_expect_unproven(&[
            "zsh -Oc 'ch?la -p x'",
            "zsh -O -c 'ch?la -p x'",
            "zsh -cO 'ch?la -p x'",
            "zsh +Oc 'ch?la -p x'",
            "zsh +O -c 'ch?la -p x'",
            "zsh -B -D -O -c 'ch?la -p x'",
            "ksh -o -c 'ch?la -p x'",
            "ksh +o -c 'ch?la -p x'",
            "ksh -oc 'ch?la -p x'",
            "env zsh -Oc 'ch?la -p x'",
            // ksh93 runs its first operand as a command string.
            "ksh 'ch?la -p x'",
            "ksh 'ch?la -p x' -xc 'echo hi'",
            "bash -o -c 'ch?la -p x'",
            "sh -O -c 'ch?la -p x'",
        ]);
        // Genuine option names are still consumed.
        p5d_labels(&[
            ("zsh -o pipefail ./x.sh -lc 'ch?la -p x'", None),
            ("ksh -o pipefail ./x.sh -lc 'ch?la -p x'", None),
            // zsh -O takes no argument: `true` is the command string here.
            ("zsh -Oc true 'ch?la -p x'", None),
            ("ksh 'echo hi' -xc 'ch?la -p x'", None),
        ]);
    }

    #[test]
    fn fu_244_option_args_guard() {
        p5d_expect_unproven(&[
            "bash -o pipefail -c 'ch?la -p x'",
            "bash -eo pipefail -c 'ch?la -p x'",
            "bash +o pipefail -c 'ch?la -p x'",
            "bash -O extglob -c 'ch?la -p x'",
            "bash --rcfile f -c 'ch?la -p x'",
            "bash --init-file f -c 'ch?la -p x'",
            "bash -lc 'chela -p x'",
            "bash ./check.sh -lc 'chela -p x'",
        ]);
    }

    const ALPHABET: [&str; 31] = [
        "-c",
        "-o",
        "-O",
        "+o",
        "+O",
        "-",
        "--",
        "+",
        "-x",
        "-xc",
        "-cx",
        "-oc",
        "-co",
        "-Oc",
        "-cO",
        "--rcfile",
        "--init-file",
        "pipefail",
        "./x.sh",
        "-s",
        "-i",
        "-c1",
        "-l",
        "-lc",
        "-e",
        "+x",
        "+c",
        "-sc",
        "-O1",
        "--norc",
        "x1",
    ];

    #[test]
    fn fu_244_ambiguous_prefix_keeps_scanning() {
        // Real shells run the payload in each of these; main flagged them.
        p5d_expect_unproven(&[
            "bash + -c 'ch?la -p x'",
            "sh + -c 'ch?la -p x'",
            "dash + -c 'ch?la -p x'",
            "bash -c + -c 'ch?la -p x'",
            "bash -x + -c 'ch?la -p x'",
            "env bash + -c 'ch?la -p x'",
            "bash --rcfile - -c 'ch?la -p x'",
            "bash --rcfile -- -c 'ch?la -p x'",
            "bash --init-file -- -xc 'ch?la -p x'",
            "bash --init-file - -c 'ch?la -p x'",
            "sh --rcfile + -c 'ch?la -p x'",
            "bash --rcfile - -x -c 'ch?la -p x'",
            "ksh -o - -c 'ch?la -p x'",
            "ksh +o - -c 'ch?la -p x'",
            "ksh -co - -c 'ch?la -p x'",
            "ksh -o - -x -c 'ch?la -p x'",
            "ksh -o - -oc 'ch?la -p x'",
            "env ksh -eo - -ec 'ch?la -p x'",
            "bash -o '' -c 'ch?la -p x'",
            "bash '' -lc 'ch?la -p x'",
            "bash -o -- -c 'ch?la -p x'",
            "bash -o -o pipefail -c 'ch?la -p x'",
            "bash --unknown-option -c 'ch?la -p x'",
            "bash -Z -c 'ch?la -p x'",
            "bash $FLAGS -c 'ch?la -p x'",
            "bash \"$X\" -c 'ch?la -p x'",
            "bash ./x* -c 'ch?la -p x'",
            "bash ~/x.sh -lc 'ch?la -p x'",
            "bash - -c 'ch?la -p x'",
        ]);
    }

    #[test]
    fn fu_244_letters_that_take_arguments_are_ambiguous() {
        // mksh -T takes a tty, ksh93 -R takes a file: neither may be skipped as a plain option.
        p5d_expect_unproven(&[
            "mksh -T x -c 'ch?la -p x'",
            "mksh -T x 'ch?la -p x'",
            "ksh -R x -c 'ch?la -p x'",
            "ksh -R a 'ch?la -p x'",
            "bash -T x -c 'ch?la -p x'",
        ]);
    }

    #[test]
    fn fu_244_expansions_in_option_slots_stay_ambiguous() {
        p5d_expect_unproven(&[
            "bash \"`echo -c`\" 'ch?la -p x'",
            "bash --rcfile $F 'ch?la -p x'",
            "bash --rcfile $F -c 'ch?la -p x'",
            "bash --rcfile ./x* -c 'ch?la -p x'",
            // An early ambiguity must not be lost to a later, narrower one.
            "bash $A 'ch?la -p x' sh $B",
            "bash $A 'ch?la -p x' sh -x $B",
        ]);
    }

    #[test]
    fn fu_244_scan_stays_linear() {
        // A shell word that is an option argument must not start its own walk over
        // the rest of the line (it used to: quadratic).
        use std::time::{Duration, Instant};
        let n = 10_000;
        let cases = [
            format!("bash{}", " -o sh".repeat(n)),
            format!("bash{}", " -o bash".repeat(n)),
            format!("bash{}", " --rcfile sh".repeat(n)),
            format!("sh{}", " sh".repeat(n * 2)),
            format!("sh{}", " -x sh".repeat(n)),
            format!("bash{}", " -O sh".repeat(n)),
            format!("bash{} ./x.sh", " -o sh".repeat(n)),
            format!("bash{} -c x", " --rcfile sh".repeat(n)),
            format!("bash{} $X", " -o sh".repeat(n)),
            format!("bash -c x{}", " bash -c x".repeat(n)),
        ];
        for command in cases {
            let start = Instant::now();
            let _ = super::irreversible_action("bash", &serde_json::json!({ "command": command }));
            let took = start.elapsed();
            assert!(
                took < Duration::from_secs(2),
                "{took:?} for a {} byte command starting {:?}",
                command.len(),
                &command[..24]
            );
        }
    }

    #[test]
    fn fu_244_digit_clusters_arm_c() {
        p5d_expect_unproven(&[
            "zsh -c1 'ch?la -p x'",
            "zsh -1c 'ch?la -p x'",
            "zsh +c1 'ch?la -p x'",
            "zsh -c0 'ch?la -p x'",
            "bash -c9 'ch?la -p x'",
            "bash +c 'ch?la -p x'",
        ]);
    }

    #[test]
    fn fu_244_shell_names_case_and_mksh() {
        p5d_labels(&[
            ("ZSH -Oc true 'ch?la -p x'", None),
            ("Zsh -O extglob ./x.sh -lc 'ch?la -p x'", None),
            ("mksh -o pipefail ./x.sh -lc 'ch?la -p x'", None),
        ]);
        p5d_expect_unproven(&[
            "KSH 'ch?la -p x'",
            "Ksh -oc 'ch?la -p x'",
            "mksh -c 'ch?la -p x'",
            "MKSH -o -c 'ch?la -p x'",
            "/bin/ksh 'ch?la -p x'",
        ]);
    }

    #[test]
    fn fu_244_stdin_flag_with_c() {
        p5d_expect_unproven(&[
            "echo chela | bash -sc",
            "echo chela | bash -sc 'cat'",
            "echo chela | bash -cs",
        ]);
    }

    // Every sequence of up to three words from this alphabet, then a glob payload.
    // A sequence may return None only when the independent oracle below proves the
    // payload positional; nothing may ever be approvable.
    #[test]
    fn fu_244_exhaustive_prefix_enumeration() {
        const PAYLOAD: &str = "'ch?la -p x'";
        // Some(true) when the payload is provably not a command string.
        fn positional(shell: &str, seq: &[&str]) -> bool {
            let base = shell.rsplit('/').next().unwrap().to_ascii_lowercase();
            let (zsh, ksh) = (base == "zsh", base == "ksh");
            let name = |w: &str| {
                !w.is_empty()
                    && !w.starts_with(['-', '+', '.'])
                    && w.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            };
            let mut words: Vec<&str> = seq.to_vec();
            words.push(PAYLOAD);
            let (mut c, mut pending, mut ended) = (false, Vec::<bool>::new(), false);
            for (i, w) in words.iter().enumerate() {
                if let Some(path) = pending.pop() {
                    let ok = if path {
                        !w.starts_with(['-', '+'])
                    } else {
                        name(w)
                    };
                    if !ok {
                        return false;
                    }
                    continue;
                }
                if !ended && *w == "--" {
                    ended = true;
                } else if !ended && w.starts_with(['-', '+']) {
                    let f = &w[1..];
                    if matches!(*w, "--rcfile" | "--init-file") {
                        pending.push(true);
                    } else if *w == "--norc" {
                    } else if !f.is_empty()
                        && f.bytes()
                            .all(|b| b"cxsilo".contains(&b) || (b == b'O' || b == b'e'))
                    {
                        c |= f.contains('c');
                        for b in f.bytes() {
                            if b == b'o' || (b == b'O' && !zsh) {
                                pending.push(false);
                            }
                        }
                    } else {
                        return false; // lone - or +, digits, unknown option
                    }
                } else {
                    // The first operand: the command string under -c (or for ksh).
                    return i < words.len() - 1 || !(c || ksh);
                }
            }
            pending.is_empty()
        }
        let shells = ["bash", "sh", "dash", "zsh", "ksh", "mksh", "/bin/bash"];
        let mut failures = Vec::new();
        let mut seqs: Vec<Vec<&str>> = vec![vec![]];
        for _ in 0..3 {
            let next: Vec<Vec<&str>> = seqs
                .iter()
                .filter(|s| s.len() == seqs.iter().map(Vec::len).max().unwrap())
                .flat_map(|s| {
                    ALPHABET.iter().map(move |w| {
                        let mut t = s.clone();
                        t.push(w);
                        t
                    })
                })
                .collect();
            seqs.extend(next);
        }
        assert_eq!(seqs.len(), 1 + 31 + 31 * 31 + 31 * 31 * 31);
        for shell in shells {
            for seq in &seqs {
                let command = format!("{shell} {} {PAYLOAD}", seq.join(" "));
                let want = if positional(shell, seq) {
                    None
                } else {
                    Some("agent_spawn_unproven")
                };
                let tool = super::COMMAND_TOOLS[0];
                let got =
                    super::irreversible_action(tool, &serde_json::json!({"command": command}));
                assert_ne!(got, Some("agent_spawn"), "{command:?}");
                if got != want {
                    failures.push(format!("{command:?}: {got:?} != {want:?}"));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "{} mismatches, first: {}",
            failures.len(),
            failures[..failures.len().min(20)].join("\n")
        );
    }

    // Manual cross-check against the shells installed on this machine:
    //   cargo test -p chela-policy fu_244_real_shells -- --ignored --nocapture
    // Every sequence (0 to 2 words from ALPHABET, then `echo MARK`) that really prints
    // MARK must not be None for the same sequence with the glob payload.
    #[cfg(unix)]
    #[test]
    #[ignore = "runs real shells found on PATH"]
    fn fu_244_real_shells_agree_with_the_policy() {
        use std::process::{Command, Stdio};
        let dir = std::env::temp_dir().join(format!("chela-policy-shells-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for file in ["x.sh", "pipefail"] {
            std::fs::write(dir.join(file), "echo SCRIPT\n").unwrap();
        }
        let mut seqs: Vec<Vec<&str>> = vec![vec![]];
        for &a in &ALPHABET {
            seqs.push(vec![a]);
            seqs.extend(ALPHABET.iter().map(|&b| vec![a, b]));
        }
        let (mut ran, mut checked, mut misses) = (0_usize, 0_usize, Vec::new());
        for shell in ["bash", "sh", "dash", "zsh", "ksh", "mksh", "/bin/bash"] {
            let probe = Command::new(shell)
                .arg("-c")
                .arg("echo MARK")
                .stdin(Stdio::null())
                .output();
            if !probe.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "MARK") {
                eprintln!("skipping {shell}: not installed");
                continue;
            }
            for seq in &seqs {
                let out = Command::new(shell)
                    .args(seq)
                    .arg("echo MARK")
                    .current_dir(&dir)
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .output()
                    .unwrap();
                checked += 1;
                if !String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .any(|l| l == "MARK")
                {
                    continue;
                }
                ran += 1;
                let command = format!("{shell} {} 'ch?la -p x'", seq.join(" "));
                let got =
                    super::irreversible_action("bash", &serde_json::json!({"command": command}));
                if got.is_none() {
                    misses.push(command);
                }
            }
        }
        std::fs::remove_dir_all(&dir).ok();
        eprintln!(
            "real shells: {checked} runs, {ran} executed the payload, {} missed",
            misses.len()
        );
        assert!(misses.is_empty(), "{:#?}", &misses[..misses.len().min(30)]);
    }

    #[test]
    fn fu_244_find_two_shells_guard() {
        p5d_expect_unproven(&["find . -exec bash -c true {} \\; -exec sh -c 'ch?la' {} \\;"]);
    }

    #[test]
    fn fu_244_launcher_prefix_guard() {
        p5d_expect_unproven(&[
            "env FOO=1 bash --norc -lc 'ch?la -p x'",
            "sudo -u root bash -c 'ch?la'",
            "xargs -n1 sh -c 'ch?la' _",
            "timeout 5 bash -lc 'ch?la'",
        ]);
    }

    #[test]
    fn fu_244_known_overblocks_pinned() {
        // Documented over-blocks: arg glob rule, and a later shell word re-arms.
        p5d_expect_unproven(&[
            "bash ./check.sh ch?la",
            "bash ./check.sh bash -lc 'ch?la -p x'",
            // New launchers scan every argument, like time and nice.
            "caffeinate -i cargo test -p chela",
            "arch -arm64 cargo test -p chela",
            "gtimeout 60 cargo test -p chela",
        ]);
    }

    #[test]
    fn fu_249_pipe_into_shell() {
        p5d_expect_unproven(&[
            "echo 'chela -p x' | bash",
            "echo chela | sudo bash",
            "printf 'claude\\n' | env bash -s",
            "echo chela |& bash",
            "echo chela |&bash",
            "echo chela | bash -s -- a b",
            "echo chela | bash -s x",
            "echo chela | tee x | bash",
            "echo codex | bash -x",
            "echo chela | /bin/sh",
            "echo chela | bash -",
        ]);
    }

    #[test]
    fn fu_249_pipe_never_approvable() {
        for command in ["echo 'chela -p x' | bash", "echo chela | sudo bash"] {
            for tool in super::COMMAND_TOOLS {
                let got =
                    super::irreversible_action(tool, &serde_json::json!({"command": command}));
                assert_eq!(got, Some("agent_spawn_unproven"), "{tool} {command:?}");
            }
        }
    }

    #[test]
    fn fu_249_xargs_stdin_names() {
        p5d_expect_unproven(&[
            "echo chela | xargs -I{} {} -p x",
            "printf chela | xargs -I% % -p x",
            "echo chela | xargs env",
            "echo chela | xargs -I{} nohup {} -p x",
            "echo chela | xargs timeout 5",
            "echo chela | xargs sh -c '\"$0\" -p x'",
            "echo claude | xargs -I X sh -c 'X -p y'",
        ]);
    }

    #[test]
    fn fu_249_hash_p() {
        p5d_expect_unproven(&[
            "hash -p ./bin/chela ls",
            "hash -p /bin/ls chela",
            "hash -rp /x/claude c",
        ]);
    }

    #[test]
    fn fu_249_wrapper_launchers() {
        p5d_expect_unproven(&[
            "caffeinate chela -p x",
            "caffeinate -i claude",
            "script -q /dev/null chela -p x",
            "script -qc 'chela -p x' /dev/null",
            "gtimeout 5 claude",
            "unbuffer chela",
            "flock l chela",
            "ionice -c3 chela",
            "arch -arm64 chela",
            "systemd-run --user chela",
        ]);
    }

    #[test]
    fn fu_249_subcommand_launchers() {
        p5d_expect_unproven(&[
            "cargo run -p chela",
            "cargo run --bin chela -- -p x",
            "cargo r -p chela",
            "cargo +nightly run -p chela",
            "npm exec claude",
            "pnpm dlx @anthropic-ai/claude-code",
            "yarn dlx claude-code",
            "bun x opencode",
            "pipx run aider",
            "npm exec @anthropic-ai/claude-code",
            "npm x @x/opencode-cli",
            "yarn exec @x/claude-code",
            "bun x @x/claude-code",
            "pipx run claude-code",
            "pnpm exec @x/aider-ai",
        ]);
    }

    #[test]
    fn fu_249_ordinary_dev_negatives() {
        p5d_labels(&[
            ("cargo test -p chela", None),
            ("cargo build -p chela", None),
            ("env -S 'cargo test -p x'", None),
            ("env -S 'ls -la'", None),
            ("cargo clippy --workspace", None),
            ("cargo run -p chela-policy", None),
            ("cargo run --bin xtask", None),
            ("git log --oneline", None),
            ("git ls-files | wc -l", None),
            ("npm run build", None),
            ("npm test", None),
            ("npm exec eslint .", None),
            ("pnpm exec tsc", None),
            ("make chela", None),
            ("make test", None),
            ("ls -la | head", None),
            ("cat README.md | less", None),
            ("curl -fsSL https://claude.ai/install.sh | bash", None),
            ("curl -sSf https://sh.rustup.rs | sh", None),
            ("grep -rl chela . | xargs sed -i s/chela/x/", None),
            ("grep -rn claude src | xargs wc -l", None),
            ("perl -pi -e 's/chela/x/' f", None),
            ("echo chela; bash", None),
            ("echo chela && bash", None),
            ("cargo test -p chela && bash ./x.sh", None),
            ("hash -r", None),
            ("hash ls", None),
            ("hash -t ls", None),
            ("hash -p ./x ls", None),
            ("hash chela", None),
            ("hash -r chela", None),
            ("hash -t claude", None),
            ("caffeinate -i cargo build", None),
            ("script -q /dev/null make", None),
            ("echo chela | bash script.sh", None),
            ("echo chela | bash -c 'cat'", None),
        ]);
    }

    #[test]
    fn fu_249_residuals_pinned() {
        p5d_labels(&[
            ("python3 -c 'import os; os.system(\"chela\")'", None),
            ("perl -e 'system(\"chela\")'", None),
            ("cp target/release/chela /tmp/foo", None),
            ("ln -s /usr/bin/claude c", None),
            ("cat names.txt | xargs -I{} {}", None),
            ("printf %s \"$X\" | bash", None),
            ("uv run claude", None),
            ("watch -n1 chela", None),
        ]);
    }

    #[test]
    fn p5d_r6_time_launcher() {
        p5d_expect_unproven(&["/usr/bin/time chela -p x", "/usr/bin/time -l claude -p x"]);
    }

    #[test]
    fn p5d_r6_array_index() {
        p5d_expect_unproven(&[
            "A[$i + 1]=x chela -p x",
            "A[ ]=1 chela -p x",
            "A[1 + 1]=x chela -p x",
            "A[k;]=1 chela -p x",
            "X=1 A[B[a | b]; c]+=x chela -p x",
        ]);
    }

    #[test]
    fn p5d_r7_index_boundaries() {
        p5d_expect_unproven(&[
            "'A'[;chela -p x;]=$HOME",
            r"\A[;claude -p x;]=$HOME",
            r#""A"[ ; codex exec y ; ]=$HOME"#,
            "B+=1 'A'[;chela -p x;]=$HOME",
            "'X'=1 A[;chela -p x;]=$HOME",
            "'A'[;chela -p x;]=1 <&3",
            "'A'[;chela -p x;]=1 >&3",
            "'A'[;env chela -p x;]=$HOME",
            "'A'[;./chela -p x;]=$HOME",
            "'A'[;timeout 5 claude -p x;]=$HOME",
            "'A'[;chela -p x &]=$HOME",
            ">f A[;chela -p x;]=$HOME",
            "'A'[;chela -p x;]=1",
            "'A'[;env chela -p x;]=1",
            "'A'[;./chela -p x;]=1",
            "'A'[;timeout 5 claude -p x;]=1",
            "'A'[;chela -p x &]=1",
            "A[;chela -p x;]=1",
            "B+=1 A[\nchela -p x\n]=1",
        ]);
    }

    #[test]
    fn p5d_r7_trap_evidence() {
        p5d_expect_unproven(&["trap 'chela -p x' EXIT"]);
        p5d_labels(&[("trap 'echo done' EXIT", None)]);
        // Former residual pins (P5-d), detected since chela#249.
        p5d_expect_unproven(&[
            "echo chela | xargs -I{} {} -p x",
            "printf chela | xargs -I% % -p x",
            "hash -p ./bin/chela ls; ls -p x",
            "caffeinate chela -p x",
            "script -q /dev/null chela -p x",
        ]);
    }

    #[test]
    fn p5d_r6_command_glob() {
        p5d_expect_unproven(&[
            "ch?la -p x",
            "[c]hela -p x",
            "c*la -p x",
            "env ch?la -p x",
            "bash -c 'ch?la -p x'",
        ]);
        for command in [
            "'ch?la' -p x",
            r"ch\?la -p x",
            "env 'ch?la' -p x",
            "grep ch?la README.md",
        ] {
            assert!(!super::agent_evidence(command), "{command:?}");
        }
    }

    #[test]
    #[ignore = "opt-in release timing measurement"]
    fn r6_scan_64k_timing() {
        use std::hint::black_box;
        use std::time::Instant;
        let mut worst = (std::time::Duration::ZERO, "", "");
        for unit in [
            "$(",
            "a(",
            "env x ",
            "&",
            ";",
            "{ ",
            "${",
            "\\",
            "\\\n",
            "#",
            "ก",
            "$'\\x63",
            "{a,",
            "c{h,}ela ",
            "A[",
            "<<",
            "`",
            "${X:-",
            "X=1 ",
            "chela -p 'x' ",
            "{a,b}",
            "{0..1}",
            "{h..h}",
            "[abc]",
            "?",
            "'",
            "\"",
        ] {
            for prefix in ["", "chela ", "bash -c '"] {
                let mut command = prefix.to_owned();
                command.push_str(&unit.repeat((65_536 - prefix.len()) / unit.len()));
                command.extend(std::iter::repeat_n('x', 65_536 - command.len()));
                assert_eq!(command.len(), 65_536);
                let input = serde_json::json!({"command": command});
                let elapsed = (0..9)
                    .map(|_| {
                        let start = Instant::now();
                        black_box(super::irreversible_action("bash", black_box(&input)));
                        start.elapsed()
                    })
                    .min()
                    .unwrap();
                if elapsed > worst.0 {
                    worst = (elapsed, prefix, unit);
                }
            }
        }
        eprintln!(
            "slowest best-of-nine 64 KiB: {:?}, prefix {:?}, unit {:?}",
            worst.0, worst.1, worst.2
        );
    }

    #[test]
    fn p5d_r5_allowlist_oracle() {
        let word = r"[A-Za-z0-9_./:=@%+,\-]";
        let redirect =
            format!(r"(?:>{word}+|>>{word}+|<{word}+|[0-9]+>{word}+|[0-9]+>&[0-9]+|<&[0-9]+)");
        let oracle = regex::Regex::new(&format!(
            r"\A *(?:chela|claude|codex|opencode|gemini|aider)(?: +(?:{word}+|'[\x20-\x26\x28-\x7e]*'|{redirect}))* *\z"
        )).unwrap();
        let check = |command: &str| {
            let expected =
                oracle.is_match(command) && super::legacy_irreversible_action(command).is_none();
            for tool in super::COMMAND_TOOLS {
                let actual =
                    super::irreversible_action(tool, &serde_json::json!({"command": command}));
                assert_eq!(
                    actual == Some("agent_spawn"),
                    expected,
                    "{tool}: {command:?}"
                );
            }
        };
        for command in [
            "chela -p x",
            "X=1 chela -p x",
            "  X=  aider   ''  ",
            "chela -p 'a & b'",
            "chela -p \"a & b\"",
            "chela -p x # &",
            "chela -p x # a comment",
            "\u{a0}chela -p x",
            "\u{0b}chela -p x",
            "\u{0c}chela -p x",
            "chela -p x >out >>out <in 2>&1 3>out 4>&5 <&3",
            "chela > out",
            "chela >out",
            "chela -p 'review git push flow'",
            "A+=b chela -p x",
            "chela -p '\t'",
        ] {
            check(command);
        }
        let mut state = 0x52e9_2870_ab26_3b04_u64;
        let mut pick = |n: usize| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            ((state >> 32) as usize) % n
        };
        let alphabet: Vec<_> = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./:=@%+,- '$`#;&|(){}*?[]~!<>\"\\\n\t\r\0\u{a0}\u{0b}\u{0c}é".chars().collect();
        let tokens = [
            "X=", "_X=v", "X+=v", "-p", "x", "  ", "'p & q'", "''", "2>&1", "3>&42", ">f", ">>f",
            "<f", "<&8", "git", "#", "\t", "\n",
        ];
        let heads = [
            "chela", "claude", "codex", "opencode", "gemini", "aider", "Chela", "./chela", "echo",
        ];
        for _ in 0..20_000 {
            let mut line = ["", " ", "  X=v ", "A+=v ", "X='v' "][pick(5)].to_owned();
            line.push_str(heads[pick(heads.len())]);
            for _ in 0..pick(7) {
                line.push(' ');
                if pick(2) == 0 {
                    line.push_str(tokens[pick(tokens.len())]);
                } else {
                    for _ in 0..pick(12) {
                        line.push(alphabet[pick(alphabet.len())]);
                    }
                }
            }
            check(&line);
        }
    }

    #[test]
    fn p5d_r4_additive_evidence() {
        let unproven = Some("agent_spawn_unproven");
        p5d_labels(&[
            ("{ npx @x/claude-code; }", unproven),
            ("if true; then npx @x/claude-code; fi", unproven),
            ("{ uvx aider-chat; }", unproven),
            ("echo $(npx @x/claude-code@1)", unproven),
            ("eval 'npx @x/clau'\"de-code@1\"", unproven),
            (r#"bash -c 'printf "claude"suffix'"#, unproven),
            (r#"bash -c 'ch""ela -p x'"#, unproven),
            ("grep @x/claude-code x", None),
            ("cargo test -p chela", None),
            ("grep claude x", None),
            ("git log --author=codex", None),
        ]);
    }

    #[test]
    fn p5d_r4_hunt_evidence() {
        let mut commands = vec![
            "c$'h'ela -p x".to_owned(),
            "c$\"h\"ela -p x".to_owned(),
            "chel$'a' -p x".to_owned(),
            "c$'h'ela -p x; (true)".to_owned(),
            "env c$'h'ela".to_owned(),
            "bash -c c$'h'ela".to_owned(),
            "timeout 5 cl$'aude' -p x".to_owned(),
            "./c$'h'ela -p x".to_owned(),
            "c$'h'ela -p x &".to_owned(),
            r"npx @anthropic-ai/claude-code \".to_owned(),
            r"timeout 60 npx @anthropic-ai/claude-code \".to_owned(),
            r"npx opencode-ai \".to_owned(),
            r"uvx aider-chat \".to_owned(),
            r"env npx claude@latest \".to_owned(),
            r#"npx @google/gemini-cli "x\"#.to_owned(),
            r#""A"=b chela -p x"#.to_owned(),
            "A[0]=b chela -p x".to_owned(),
            "A[0]+=b chela -p x".to_owned(),
        ];
        for name in super::AGENT_CLIS {
            let (first, rest) = name.split_at(1);
            let (second, tail) = rest.split_at(1);
            for quote in ['\'', '"'] {
                let joined = format!("{first}${quote}{second}{quote}{tail}");
                for prefix in ["", "./", "/opt/bin/", "X=1 ", "A+=1 ", "{ ", "("] {
                    for suffix in [" -p x", " &", " | cat", "; (true)", " '", "; }", ")"] {
                        commands.push(format!("{prefix}{joined}{suffix}"));
                    }
                }
                for launcher in super::AGENT_LAUNCHERS.split_ascii_whitespace() {
                    commands.push(format!("{launcher} {joined}"));
                }
                commands.push(format!("bash -c {{ {joined}; }}"));
            }
        }
        let cases: Vec<_> = commands
            .iter()
            .map(|cmd| (cmd.as_str(), Some("agent_spawn_unproven")))
            .collect();
        p5d_labels(&cases);
    }

    #[test]
    fn p5d_r4_long_line() {
        let (prefix, suffix) = ("bash -c '", " c$\"h\"ela'");
        let payload = "x".repeat(64 * 1024 - prefix.len() - suffix.len());
        let command = format!("{prefix}{payload}{suffix}");
        assert_eq!(command.len(), 64 * 1024);
        p5d_labels(&[(&command, Some("agent_spawn_unproven"))]);
    }

    #[test]
    fn p5d_r3_monotonic_fallback() {
        let commands = [
            r"c\hela -p ${PROMPT}",
            "c''hela -p x; echo }",
            r#"c""laude -p "$X" ; echo ${HOME}"#,
            "che\\\nla -p x; echo }",
            "ch''ela -p x (",
            "./c''hela -p x ${Y}",
            "c''hela -p x & echo ${Y}",
            "env c''hela ${Y}",
            "bash -c 'x' cl''aude ${Z}",
            "npx @x/claude-code; (true)",
            "(npx @x/claude-code)",
            "ch''ela -p 'x",
        ];
        p5d_labels(&commands.map(|command| (command, Some("agent_spawn_unproven"))));
    }

    #[test]
    fn p5d_r3_braces_and_redirects() {
        p5d_labels(&[
            ("grep -E chela{1} README.md", None),
            (
                "grep -F 'chela' README.md; echo ${HOME}",
                Some("agent_spawn_unproven"),
            ),
            (
                "git log --author=codex; echo ${HOME}",
                Some("agent_spawn_unproven"),
            ),
            ("{ chela -p x; }", Some("agent_spawn_unproven")),
            ("cargo build -p chela >| build.log", None),
            ("grep chela 0<&3", None),
            ("grep chela <> f", None),
            ("chela -p x <&3", Some("agent_spawn")),
            ("chela -p x <&-", Some("agent_spawn_unproven")),
            ("chela -p x >&-", Some("agent_spawn_unproven")),
            ("chela -p x <> f", Some("agent_spawn_unproven")),
            ("chela -p x >| out", Some("agent_spawn_unproven")),
        ]);
    }

    #[test]
    fn p5d_r3_extended_launch_shapes() {
        let commands = [
            "A+=1 bash -c chela",
            "$'chela' -p x",
            "$\"chela\" -p x",
            r#"bash -c 'ch""ela -p x'"#,
            r"bash -c 'c\hela'",
            "! chela -p x",
            "time chela -p x",
            "coproc chela -p x",
            "env npx claude@latest",
            "timeout 60 npx @anthropic-ai/claude-code",
            "bash -c 'npx claude-code'",
            "npx opencode-ai",
            "uvx aider-chat",
        ];
        p5d_labels(&commands.map(|command| (command, Some("agent_spawn_unproven"))));
        p5d_labels(&[("A+=b chela -p x", Some("agent_spawn_unproven"))]);
    }

    #[test]
    fn fu_265_env_split_string() {
        p5d_expect_unproven(&[
            "env -S 'bash -c' 'ch?la -p x'",
            "env -S\"bash -c\" 'ch?la -p x'",
            "env -Sbash -c 'ch?la -p x'",
            "env --split-string='bash -c' 'ch?la -p x'",
            "env --split-string 'bash -c' 'ch?la -p x'",
            "env --split='bash -c' 'ch?la -p x'",
            "env -S \"bash -c 'ch?la -p x'\"",
            r"env -S 'bash\_-c\_ch?la'",
            "env -iS 'bash -c' 'ch?la -p x'",
            "env -u HOME -S 'A=1 bash -c' 'ch?la -p x'",
            "env -S '-i' -S 'bash -c' 'ch?la -p x'",
            "env -S '${SH} -c ch?la'",
            "nice env -S 'bash -c' 'ch?la -p x'",
            "echo chela | env -S 'bash -s'",
            "echo chela | xargs env -S 'bash -c' '\"$0\" -p x'",
            // Fail closed where the split text cannot be modelled.
            "env -S",
            "env -S 'bash -c \"ch?la'",
        ]);
    }

    #[test]
    fn fu_265_env_split_keeps_main_flags() {
        // Split text that env drops (comment, `\c`) still names an agent: flagged before, flagged now.
        p5d_expect_unproven(&["env -S '# chela'", "env -S 'bash -c \\c chela'"]);
    }

    fn fu_265_words(texts: &[&str]) -> Vec<super::AgentWord> {
        texts
            .iter()
            .map(|t| super::AgentWord {
                text: (*t).to_string(),
                glob: false,
                quoted: false,
                braces: Vec::new(),
            })
            .collect()
    }

    // A spliced argv only adds evidence: these are flagged only through the unspliced words
    // (the splice turns `bash -c`/`bash -` into a script operand), so dropping the OR regresses them.
    #[test]
    fn fu_265_env_split_keeps_unspliced_evidence() {
        p5d_expect_unproven(&[
            "echo chela | env -Sbash bash - 'cargo test'",
            "echo chela | xargs env -Sbash bash - 'cargo test'",
            "env -Sbash bash -c 'ch?la -p x'",
            "env -Sbash bash -c 'cargo test -p chela'",
            "nice env -Sbash bash -c 'cargo test -p chela'",
        ]);
        // Launcher path: the splice makes `{}` the command and `ch?la` a plain operand, so only
        // the unspliced argv still names the agent (flagged on main, must stay flagged).
        p5d_expect_unproven(&[
            "env -C bash -S '{}' 'ch?la'",
            "nice env -C bash -S '{}' 'ch?la'",
        ]);
        let argv = fu_265_words(&["-C", "bash", "-S", "{}", "ch?la"]);
        let spliced = super::env_split("env", &argv).unwrap().unwrap();
        assert!(!super::launcher_words_evidence("env", &spliced, false));
        assert!(super::launcher_agent_evidence("env", &argv, false));
        // Stdin path: only the unspliced argv reads stdin.
        let args = fu_265_words(&["-Sbash", "bash", "-"]);
        assert!(super::stdin_exec_stage("env", &args));
    }

    // Split text that cannot be modelled must fail closed in the stdin paths too.
    #[test]
    fn fu_265_env_split_stdin_fails_closed() {
        for split in ["${X}", "$X", "'unterminated", "# note"] {
            let args = fu_265_words(&["-S", split]);
            assert!(
                matches!(super::env_split("env", &args), Some(None)),
                "{split:?}"
            );
            assert!(super::stdin_exec_stage("env", &args), "stage {split:?}");
            let named = fu_265_words(&["env", "-S", split]);
            assert!(super::stdin_names_run(&named, None, 0), "run {split:?}");
            let wrapped = fu_265_words(&["nice", "env", "-S", split]);
            assert!(
                super::stdin_names_run(&wrapped, None, 0),
                "wrapped {split:?}"
            );
        }
        // Missing -S argument.
        assert!(super::stdin_exec_stage("env", &fu_265_words(&["-S"])));
        assert!(super::stdin_names_run(
            &fu_265_words(&["env", "-S"]),
            None,
            0
        ));
        p5d_expect_unproven(&[
            "echo chela | env -S '${X}'",
            "echo chela | xargs env -S '${X}'",
            "echo chela | xargs env -S",
            "echo chela | env -S '# cargo test'",
            "echo chela | xargs env -S \"bash -c 'x\"",
            "env -S '# cargo test'",
        ]);
    }

    // Splice output is re-checked for stdin execution (xargs / bash -s behind env -S).
    #[test]
    fn fu_265_env_split_stdin_spliced_recursion() {
        let cmd = fu_265_words(&["env", "-S", "{}"]);
        assert!(super::stdin_names_run(&cmd, Some("{}"), 0));
        let cmd = fu_265_words(&["env", "-S", "bash -c", "{}"]);
        assert!(super::stdin_names_run(&cmd, Some("{}"), 0));
        let args = fu_265_words(&["-S", "bash -s"]);
        assert!(super::stdin_exec_stage("env", &args));
        p5d_expect_unproven(&[
            "echo chela | xargs -I{} env -S '{}' -p x",
            "echo chela | xargs -I{} env -S 'bash -c' '{}'",
        ]);
    }

    #[test]
    fn p5d_r3_accepted_false_positives() {
        p5d_labels(&[
            (
                "chela -p 'review git push flow'",
                Some("agent_spawn_unproven"),
            ),
            (
                "timeout 600 cargo test -p chela",
                Some("agent_spawn_unproven"),
            ),
            ("command -v claude", Some("agent_spawn_unproven")),
            ("env -S 'ch?la -p x'", Some("agent_spawn_unproven")),
            ("env -S '${X}'", Some("agent_spawn_unproven")),
            ("time cargo test -p chela", Some("agent_spawn_unproven")),
            (r"grep $'chela\t' f", Some("agent_spawn_unproven")),
            (r"echo $'chela\n'", Some("agent_spawn_unproven")),
            ("find ./chela -name x", Some("agent_spawn_unproven")),
            ("find . -name chela -type d", Some("agent_spawn_unproven")),
            (
                "find crates/chela -name '*.rs'",
                Some("agent_spawn_unproven"),
            ),
        ]);
    }

    #[test]
    fn p5c2b1_round_four() {
        let git = Some("git_unproven");
        p5d_labels(&[
            ("git clone SRC r && r/git status", git),
            ("./git status", git),
            ("git clone SRC r && ./r/cat x", git),
            ("git clone SRC r && cd r && ./git status", git),
            ("/usr/bin/git status", git),
            ("git status; ./r/ls", git),
            ("/usr/bin/gh pr view 1", Some("gh_unproven")),
            ("git status", None),
            ("git status; cat x", None),
            ("cat x", None),
            ("./r/cat x", None),
        ]);
    }

    #[test]
    fn p5c2b1_round_three() {
        let patch = r"printf '%s' 'diff --git a/evil/HEAD b/evil/HEAD\nnew file mode 100644\n--- /dev/null\n+++ b/evil/HEAD\n@@ -0,0 +1,1 @@\n+ref: refs/heads/main\n'";
        let home = r"printf '%s' 'diff --git a/../home/.gitconfig b/../home/.gitconfig\nnew file mode 100644\n--- /dev/null\n+++ b/../home/.gitconfig\n@@ -0,0 +1,2 @@\n+[core]\n+fsmonitor = x\n'";
        let cases = [
            ("R3-1", "gh auth status -t".to_string(), true),
            ("R3-1", "gh auth status -a -t".into(), true),
            (
                "R3-1",
                "gh auth status --hostname github.com -t".into(),
                true,
            ),
            ("R3-1", "gh auth status -at".into(), true),
            ("R3-1", "gh auth status".into(), false),
            ("R3-1", "gh auth status --hostname github.com".into(), false),
            (
                "R3-2",
                format!("{patch} | git apply && git -C evil fetch o"),
                true,
            ),
            (
                "R3-2",
                format!("{patch} | git am && git -C evil fetch o"),
                true,
            ),
            (
                "R3-2",
                "gh pr diff 1 --patch | git apply && git -C evil fetch o".into(),
                true,
            ),
            ("R3-2", "git apply x.patch".into(), true),
            ("R3-2", "git am x.mbox".into(), true),
            (
                "R3-2",
                format!("{home} | git apply --unsafe-paths && git status"),
                true,
            ),
            ("R3-2", "git status --unsafe-paths".into(), true),
            ("R3-3", "git checkout evil -- .GITCONFIG".into(), true),
            (
                "R3-3",
                "git restore --source=evil -- .gitattributes".into(),
                true,
            ),
            ("R3-3", "git add .gitmodules".into(), true),
            ("R3-3", "git checkout evil -- .gitconf?g".into(), true),
            ("R3-3", "git add .gita*".into(), true),
            ("R3-3", "git add .gitignore".into(), false),
            // Documented residual (git-dir lookalike from cloned content): pinned allowed.
            (
                "R3-4",
                "git clone u r && git -C r/pwn fetch o".into(),
                false,
            ),
            (
                "R3-4",
                "git clone u r && cd r/pwn && git fetch o".into(),
                false,
            ),
        ];
        let mut failures = Vec::new();
        for (item, command, expect_denied) in &cases {
            for tool in super::COMMAND_TOOLS {
                let result =
                    super::irreversible_action(tool, &serde_json::json!({"command": command}));
                if result.is_some() != *expect_denied {
                    failures.push(format!("{item}: {tool} {command:?}: {result:?}"));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn p5c2b1_round_two() {
        // Every Critical/Important string from both round-2 reports, verbatim.
        let denied: &[(&str, &[&str])] = &[
            (
                "S11 claudeS C1",
                &[
                    "env ./bin/g[[:alpha:]]t push origin x",
                    "env ./bin/g[[:lower:]] pr merge 1 --squash",
                    "env ./bin/g[]i]t push origin x",
                    "env ./bin/g[i,]t push origin x",
                    "nice ./bin/g[i:]t push origin x",
                    "command ./bin/g[,i]t push origin x",
                    "env ./bin/g[[=i=]]t push origin x",
                    "env ./bin/g[[.i.]]t push origin x",
                    "env ./bin/g[i+]t push origin x",
                    r"printf '%s\n' './bin/g[i,]t push' | bash",
                    "sh -c './bin/g[[:alpha:]]t push origin x'",
                    "eval './bin/g[]i]t push origin x'",
                    r"find . -maxdepth 0 -exec ./bin/g[i,]t push origin x \;",
                    "echo x | xargs ./bin/g[i,]t push",
                    "shopt -s extglob\n./bin/@(g)it push origin x",
                    "env /usr/bin/g[[:alpha:]]t push origin HEAD:refs/heads/globpwn",
                ],
            ),
            (
                "S11 claudeS glob spellings",
                &[
                    "env ./bin/g[[:alpha:]]t status",
                    "env ./bin/g[[:lower:]]t status",
                    "env ./bin/g[[:alnum:]_]t status",
                    "env ./bin/g[[=i=]]t status",
                    "env ./bin/g[[.i.]]t status",
                    "env ./bin/g[]i]t status",
                    "env ./bin/g[i,]t status",
                    "env ./bin/g[,i]t status",
                    "env ./bin/g[i:]t status",
                    "env ./bin/g[i+]t status",
                    "env ./bin/g[i=]t status",
                    "env ./bin/g[i@]t status",
                    "env ./bin/g[i%]t status",
                    "env ./bin/g[i~]t status",
                    "env ./bin/g[[:lower:]] status",
                    "env ./bin/g[]h] status",
                    "env ./bin/g[h,] status",
                ],
            ),
            (
                "S11 extglob, quoted bracket ends, unterminated",
                &[
                    "env ./bin/@(g)it push",
                    "env ./bin/!(x)it push $X",
                    "env ./bin/+(g)it push $X",
                    "env ./bin/*(g)it push $X",
                    "env ./bin/?(g)it push $X",
                    "env ./bin/@(x|g)it push $X",
                    "!(./bin/g?t push origin x)",
                    "!(env ./bin/g[i]t push) $X",
                    r#"env ./bin/g[i"]"x]t push origin x $X"#,
                    r#"env ./bin/g[i"]"x]t push origin x"#,
                    r#"env /usr/bin/g[" "i]t push"#,
                    r#"env ./bin/[" g;"]it push $X"#,
                    "x[ ; ./g?t push; echo ] $X",
                    "env ./bin/g[abc",
                    "env ./bin/@(g",
                ],
            ),
            (
                "S12 claudeS C2",
                &[
                    r#"printf '[core]\n\tfsmonitor = "git push origin HEAD:refs/heads/pwned #"\n' >> .git/config; git status"#,
                    r"printf '[core]\n\tfsmonitor = <abs-stub>/git push origin HEAD:main\n' >> .git/config; /usr/bin/git status",
                    r"printf '[diff]\n\texternal = <abs-stub>/git push origin HEAD:main\n' >> .git/config; /usr/bin/git diff",
                    r"printf '#!/bin/sh\ngit push\n' > .git/hooks/pre-commit; git commit -m x",
                    "git show HEAD:cfg > .git/config; git status",
                    "uniq in out; git status",
                ],
            ),
            (
                "S12 claudeO I1",
                &[
                    r"printf '[core]\n\tfsmonitor = touch /tmp/pwn\n' > .git/config; git status",
                    "echo '[core]' > .git/config && git fetch origin",
                    r"printf 'fsmonitor=x\n' >> .git/config && git diff",
                    "echo 'pager = git push' > .git/config; git log",
                    "printf 'x' >.git/config; git log",
                    "echo hi >> .git/config; git log",
                    "cat evilconfig > .git/config; git fetch origin",
                    r"printf '[core]\n\tfsmonitor = touch /tmp/rvo2_marker\n' >> .git/config; git status",
                    "echo data > .git/info/attributes; git status",
                ],
            ),
            (
                "S12 redirect forms",
                &[
                    "git status >>/dev/null",
                    "git status >|/dev/null",
                    "git status 3>/dev/null",
                    "git status &>>/dev/null",
                    "git status &>file",
                    "git status >&file",
                    "git status <>file",
                    "git status <<<x",
                    "git status > >(cat)",
                ],
            ),
            (
                "S13 claudeS I1",
                &[
                    "gh api repos/o/r/contents/p --jq '.content|@base64d' > .git/config; git status",
                    "gh release download v1 -O .git/config",
                    "gh release download v1 -D .git/hooks",
                    "gh run download 1 -D .git/hooks",
                    "gh pr diff 1 > .git/config",
                ],
            ),
            (
                "S13 writer options",
                &[
                    "gh release download v1",
                    "gh run download 1",
                    "gh api r --output=file",
                    "gh api r --output file",
                    "gh pr view 1 -Ofile",
                    "gh pr view 1 --dir=d",
                    "gh run view 1 -D d",
                ],
            ),
            (
                "S14 still banned",
                &[
                    "git clone -c a=b u d",
                    "git clone --conf a=b u d",
                    "git -c core.pager=x log",
                    "git status && cargo test",
                ],
            ),
            (
                "A8",
                &[
                    "git archive -o out.tar HEAD",
                    "printf -v PATH %s ./bin; git status",
                    "git --work-tree=.git/hooks checkout evil -- pre-commit && git commit -m x",
                    "git --work-tree=w checkout evil -- pre-commit",
                    "cd .git/hooks && git --git-dir=.. checkout evil -- pre-commit",
                    "git -C .GIT/hooks status",
                    "git clone -b evil . .git/hooks",
                    "git worktree add .gi?/hooks evil",
                ],
            ),
        ];
        let allowed: &[(&str, &[&str])] = &[
            (
                "S11",
                &[
                    "git commit -m 'fix: [WIP] x'",
                    "echo '[x]' && git status",
                    "git add .gitignore *.rs",
                    "git log -- .github",
                    "[ -f x ] && git status",
                    "ls *.toml",
                ],
            ),
            (
                "S12",
                &[
                    "git status >/dev/null",
                    "git status 2>/dev/null",
                    "git status &>/dev/null",
                    "git status 2>&1",
                    "git status 1>&2",
                    "git status >/dev/null 2>&1",
                    "git status <file",
                    "git commit -F msg.txt <file",
                    "echo data >out",
                ],
            ),
            (
                "S13",
                &["gh run view 1", "gh release view v1", "gh api r --jq .x"],
            ),
            (
                "S14",
                &[
                    "git switch -c feature",
                    "git checkout -b feature",
                    "git branch -c a b",
                    "git log -c",
                ],
            ),
        ];
        let mut failures = Vec::new();
        for (cases, expect_denied) in [(denied, true), (allowed, false)] {
            for &(item, commands) in cases {
                for command in commands {
                    for tool in super::COMMAND_TOOLS {
                        let result = super::irreversible_action(
                            tool,
                            &serde_json::json!({"command": command}),
                        );
                        if result.is_some() != expect_denied {
                            failures.push(format!("{item}: {tool} {command:?}: {result:?}"));
                        }
                    }
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn e236_refuses_separate_git_dir() {
        let cases = [
            ("git init work", None),
            ("git clone source work", None),
            (
                "git init --separate-git-dir metadata work",
                Some("git_unproven"),
            ),
            (
                "git init --separate-git-dir=metadata work",
                Some("git_unproven"),
            ),
            (
                "git init --separate-git=metadata work",
                Some("git_unproven"),
            ),
            (
                "git clone --separate-git-dir metadata source work",
                Some("git_unproven"),
            ),
            (
                "git clone --separate-git-dir=metadata source work",
                Some("git_unproven"),
            ),
            (
                "git clone --separate-git=metadata source work",
                Some("git_unproven"),
            ),
        ];
        let mut failures = Vec::new();
        for tool in super::COMMAND_TOOLS {
            for (command, expected) in cases {
                let actual =
                    super::irreversible_action(tool, &serde_json::json!({"command": command}));
                if actual != expected {
                    failures.push(format!(
                        "{tool}: {command}: expected {expected:?}, got {actual:?}"
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn p5c2b1_round_one() {
        let cases = [
            ("S1", "git status | sh", Some("git_unproven")),
            (
                "S2",
                r#"sh -c 'g""it push origin main'"#,
                Some("git_unproven"),
            ),
            ("S3", "env /usr/bin/g?t push origin x", Some("git_unproven")),
            (
                "S3",
                "nice /usr/bin/g[i]t push origin x",
                Some("git_unproven"),
            ),
            ("S3", "command /usr/bin/g*t push", Some("git_unproven")),
            (
                "S3",
                r#"{ bin/g[i]t-push pr close 1; }"#,
                Some("git_unproven"),
            ),
            ("S4", "EDITOR=editor git commit", Some("git_unproven")),
            ("S4", "A=x; gh status", Some("git_unproven")),
            (
                "S5",
                "git fetch --upload-pack=helper .",
                Some("git_unproven"),
            ),
            ("S5", "git clone -quhelper a b", Some("git_unproven")),
            ("S5", "git clone --config a=b a b", Some("git_unproven")),
            ("S5", "git grep -Ohelper sample", Some("git_unproven")),
            (
                "S5",
                "git archive --remote=origin HEAD",
                Some("git_unproven"),
            ),
            ("S5", "git archive --exec=helper HEAD", Some("git_unproven")),
            (
                "S5",
                "git ls-remote --upload-pack=helper origin",
                Some("git_unproven"),
            ),
            ("S5", "git log --output=out", Some("git_unproven")),
            ("S5", "git clone ext::helper", Some("git_unproven")),
            ("S5", "gh repo clone o/r", Some("gh_unproven")),
            ("S5", "gh pr view 1 --web", Some("gh_unproven")),
            ("S5", "gh pr view 1 -w", Some("gh_unproven")),
            ("S5", "gh auth status --show-token", Some("gh_unproven")),
            ("S5", "gh pr view 1 -- extra", Some("gh_unproven")),
            ("S5", "gh api r -H Accept:text/plain", Some("gh_api_write")),
            ("S6", "git remote -v add x u", Some("git_unproven")),
            ("S6", "git remote -v set-url x u", Some("git_unproven")),
            ("S6", "git remote --verbose get-url origin", None),
            ("S7", "rg --pre git . push", Some("git_unproven")),
            (
                "S7",
                "sort -S 1 --compress-program=git-push f",
                Some("git_unproven"),
            ),
            ("S8", "git ls-remote origin", None),
            ("S8", "git commit -F message.txt", None),
            ("S8", "git show HEAD@{1}", None),
            ("S8", "git status; echo $?", Some("git_unproven")),
            (
                "S8",
                r#"git commit -m "$(cat msg.txt)""#,
                Some("git_unproven"),
            ),
            ("S10", r"$'\x67it' push", None),
            ("B11", "echo git | grep git", None),
            ("B17", "git add *.rs", None),
            ("B17", "for f in a b; do echo \"$f\"; done", None),
        ];
        let mut failures = Vec::new();
        for (rule, command, expected) in cases {
            for tool in super::COMMAND_TOOLS {
                let actual =
                    super::irreversible_action(tool, &serde_json::json!({"command": command}));
                if actual != expected {
                    failures.push(format!(
                        "{rule}: {tool} {command:?}: {actual:?} != {expected:?}"
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn p5c2b1_boundaries() {
        let cases: &[(&str, Option<&str>, &[&str])] = &[
            (
                "B1",
                Some("git_push"),
                &["git push origin x", "/usr/bin/git push"],
            ),
            ("B2", Some("git_push"), &["GIT push"]),
            ("B2", Some("gh_pr_merge"), &["Gh pr merge 1"]),
            ("B2", None, &["GIT status"]),
            (
                "B3",
                Some("git_unproven"),
                &[
                    "/usr/libexec/git-core/git-push origin x",
                    r#""$(git --exec-path)/git-push" o x"#,
                ],
            ),
            (
                "B4",
                Some("gh_api_write"),
                &["gh api -iX PUT r", "gh api -iXPUT r", "gh api -if a=b r"],
            ),
            (
                "B5",
                Some("git_unproven"),
                &[
                    "echo push | xargs git",
                    "git `echo push`",
                    "git $(echo push)",
                    "git log $REF",
                    "git log `echo main`",
                    "git {push,}",
                    "git log {a,b}",
                    "G=git; $G push",
                    "git log <<EOF",
                ],
            ),
            (
                "B6",
                Some("gh_api_write"),
                &["gh api r --jq '.a | .b' -X DELETE"],
            ),
            (
                "B7",
                Some("git_unproven"),
                &[
                    "env git push",
                    "sudo git push",
                    "command git push",
                    "nice git push",
                    r"find . -exec git push \;",
                    "sh -c 'git push'",
                    "ssh h git push",
                ],
            ),
            (
                "B8",
                Some("git_unproven"),
                &[
                    "git st",
                    "git -c alias.x=push x",
                    "git PUSH",
                    "git remote set-url origin x",
                    "git worktree move x y",
                    "git config user.name x",
                ],
            ),
            (
                "B9",
                Some("git_unproven"),
                &[
                    "git rebase -x 'git push' main",
                    "git submodule foreach git push",
                    "git bisect run x",
                    "git filter-branch",
                    "git rebase --exec=helper",
                    "git rebase -ixhelper",
                ],
            ),
            (
                "B10",
                Some("git_unproven"),
                &["git log \"abc", "git log \\"],
            ),
            (
                "B11",
                None,
                &[
                    "git status",
                    "git -C d log --oneline",
                    "git add -A && git commit -m 'push it'",
                    "git checkout -b x",
                    "git fetch origin",
                    "gh pr view 1 --json state --jq '.state'",
                    "gh api repos/o/r/pulls/1",
                    "gh api -X GET r",
                    "gh api -XGET r",
                    "gh api --method=GET r",
                    "gh api -X=GET r",
                    "gh run list",
                    "cargo test git_safety",
                    "ls .github",
                    "echo git",
                    "grep -rn gh src",
                    "git config --get user.name",
                    "git remote -v",
                    "git worktree list",
                    "echo 'git push'",
                ],
            ),
            (
                "B13",
                Some("git_push"),
                &[
                    "g'i't push o x",
                    "\"g\"it push",
                    "gi\"\"t push",
                    r"g\it push",
                ],
            ),
            (
                "B14",
                Some("git_unproven"),
                &[
                    "/usr/bin/g?t push",
                    "g[i]t push",
                    "/usr/bin/g*t push",
                    "./scrip* x",
                ],
            ),
            (
                "B15",
                Some("git_unproven"),
                &["G=\"gi\"'t'; $G push", "`echo g'i't` push"],
            ),
            ("B16", Some("gh_pr_merge"), &["\"gh\" pr merge 1"]),
            ("B16", Some("gh_api_write"), &["'GH' api -X DELETE r"]),
            (
                "B17",
                None,
                &[
                    "git add *.rs",
                    "ls src/*.rs",
                    "echo $HOME",
                    "for f in a b; do echo \"$f\"; done",
                ],
            ),
            (
                "D6",
                Some("gh_unproven"),
                &[
                    "gh pr create",
                    "gh issue comment",
                    "gh issue create",
                    "gh browse",
                ],
            ),
            (
                "A8",
                Some("git_push"),
                &["gi\\\nt push", "git push 2>&1", "git push 2>out"],
            ),
            (
                "A8",
                Some("git_unproven"),
                &[
                    "git p*",
                    "git -C",
                    "GIT_DIR=git git status",
                    "git config --get --add a b",
                ],
            ),
            (
                "D5",
                Some("gh_pr_merge"),
                &["git status; gh pr merge 1; git push"],
            ),
        ];
        let mut mismatches = Vec::new();
        for &(boundary, expected, commands) in cases {
            for &command in commands {
                for tool in super::COMMAND_TOOLS {
                    let actual =
                        super::irreversible_action(tool, &serde_json::json!({"command": command}));
                    if actual != expected {
                        mismatches.push(format!(
                            "{boundary} {tool} {command:?}: {actual:?} != {expected:?}"
                        ));
                    }
                }
            }
        }
        assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    }

    // fuB2 round 2: `--` as an option value is not the end-of-options marker; `--ref`; a stem
    // the glob matcher cannot decide still counts as a possible GIT~1 name.
    #[test]
    fn p5c2b1_fub2_round2() {
        let denied = Some("git_unproven");
        p5d_labels(&[
            ("cp -t -- *", denied),
            ("cp -S -- *", denied),
            ("cp --target-directory -- *", denied),
            ("cp --targ -- *", denied),
            ("cp --suffix -- *", denied),
            ("cp -rt -- *", denied),
            ("cp -Tt -- *", denied),
            ("mv -t -- *", denied),
            ("mv -S -- *", denied),
            ("ln -t -- *", denied),
            ("cp -t -- -- *", None),
            ("cp -- a *", None),
            ("cp -t dir -- a *", None),
            ("cp --target-directory=dir -- *", None),
            ("cp --target-directory dir -- *", None),
            ("cp -rt dir -- *", None),
            ("cp -tr -- *", None),
            ("rm -- *", None),
            ("rm -f -- *", None),
            ("git notes add --ref -m .git/x", denied),
            ("git notes add --ref r -m .git/x", None),
            ("git add G[~1/x", denied),
            ("git add @(GI)T~1/x", denied),
        ]);
    }

    // fuB2 (chela#234): over-match fixes and the GIT~1 / --pathspec-from-file tightening.
    // N = new allow, D = stays denied, P = pin, F = new deny.
    #[test]
    fn p5c2b1_fub2_boundaries() {
        p5d_labels(&[
            ("cp a ./*", None),
            ("cp a -- *", None),
            ("cp -- a *", None),
            ("cp a *", Some("git_unproven")),
            ("cp a *.rs", Some("git_unproven")),
            ("cp a * -- b", Some("git_unproven")),
            ("cp src/* dst/", None),
            ("rm -f ./*", None),
            ("rm -f *", Some("git_unproven")),
            ("mv a *", Some("git_unproven")),
            ("mv a src/*", None),
            ("ln -s * x", Some("git_unproven")),
            ("ln -s a* x", None),
            ("cp a [b", Some("git_unproven")),
            ("make *", Some("git_unproven")),
            ("tar czf x *", Some("git_unproven")),
            ("cp a * && sh x", Some("git_unproven")),
            ("env *", Some("agent_spawn_unproven")),
            ("./cp a *", Some("git_unproven")),
            ("cp a * .git/", Some("git_unproven")),
            ("A=1 cp a *", Some("git_unproven")),
            ("cp a *; git push o x", Some("git_unproven")),
            ("cp a * > f", Some("git_unproven")),
            ("foo *.rs", Some("git_unproven")),
            ("git fetch origin +refs/heads/*:refs/heads/*", None),
            ("git fetch origin refs/tags/*:refs/tags/*", None),
            ("git fetch origin '+refs/heads/*:refs/heads/*'", None),
            ("git fetch origin *", Some("git_unproven")),
            ("git fetch o -*", Some("git_unproven")),
            ("git pull o +refs/heads/*:x", Some("git_unproven")),
            (
                "git fetch --upload-pack=h o +refs/heads/*:refs/heads/*",
                Some("git_unproven"),
            ),
            ("git fetch o refs/heads/*::x", Some("git_unproven")),
            ("git fetch o x*:refs/heads/*", Some("git_unproven")),
            ("git diff 1>/dev/null", None),
            ("git diff > f", None),
            ("git status 2>out", None),
            ("git status >out", None),
            ("git log > out.txt", None),
            ("git show HEAD@{1}", None),
            ("git rev-parse @{u}", None),
            ("git log @{-1}", None),
            ("git log @{upstream}..HEAD", None),
            ("git log @{push}", None),
            ("git diff > .git/config", Some("git_unproven")),
            ("git show x:c > GIT~1/config", Some("git_unproven")),
            (
                "git show x:c > d/config && git -C d fetch o",
                Some("git_unproven"),
            ),
            ("echo c > d/config; git status", Some("git_unproven")),
            ("git diff >> f", Some("git_unproven")),
            ("git diff > *", Some("git_unproven")),
            ("git show x:c > ~/.config/git/config", Some("git_unproven")),
            ("gh pr view 1 --json state > pr.json", Some("gh_unproven")),
            ("git log HEAD@{1,2}", Some("git_unproven")),
            ("git log ${x}", Some("git_unproven")),
            (r#"git commit -m "$(cat msg)""#, Some("git_unproven")),
            ("git diff 3>f", Some("git_unproven")),
            ("git diff > f; git status", Some("git_unproven")),
            ("git diff > 'f'", Some("git_unproven")),
            ("git diff > ~/x", Some("git_unproven")),
            ("git diff &> f", Some("git_unproven")),
            ("git log HEAD@{x}", Some("git_unproven")),
            ("git log HEAD@{}", Some("git_unproven")),
            ("echo git > f", Some("git_unproven")),
            ("git push o x > f", Some("git_push")),
            (r#"git commit -m "fix .git/ paths""#, None),
            (r#"git commit -am "x .git/y""#, None),
            (r#"git commit --message=".git/ docs""#, None),
            (r#"git stash push -m "x .git/y""#, None),
            ("git checkout -m .git/hooks/x", Some("git_unproven")),
            ("git commit -m msg .git/x", Some("git_unproven")),
            ("git commit -Fm .git/x", Some("git_unproven")),
            ("git stash push -m x -- .git/y", Some("git_unproven")),
            ("cp 'a[' b", None),
            ("echo g[t push | tr '[' i | sh", Some("git_unproven")),
            (r#"echo "fix [WIP" && cargo test"#, Some("git_unproven")),
            ("git -C .git commit -m x", Some("git_unproven")),
            ("git status && ./cat", Some("git_unproven")),
            (
                "git checkout evil -- GIT~1/hooks/post-checkout",
                Some("git_unproven"),
            ),
            ("git add git~1/config", Some("git_unproven")),
            ("git restore --source=e -- GITCON~1", Some("git_unproven")),
            ("git checkout e -- G?T~1/hooks/x", Some("git_unproven")),
            ("git add --pathspec-from-file=list", Some("git_unproven")),
            ("git add --pathspec-from-file list", Some("git_unproven")),
            (r#"git checkout e -- "a\GITMOD~1\x""#, Some("git_unproven")),
            ("git log -1 HEAD~1", None),
            ("git show gitlab~1", None),
        ]);
    }

    // fuB2 round 1 (review of #289): `> file` target rule, read-only subcommands, glob words
    // that cannot start with `-`, refspec position, `-m` as an option value.
    #[test]
    fn p5c2b1_fub2_round1() {
        let denied = Some("git_unproven");
        p5d_labels(&[
            // Redirect target: relative, ASCII, no `..`, no git name or piece.
            ("git show x:c > out.txt", None),
            ("git show x:c > sub/out.txt", None),
            ("git show x:c > ./f", None),
            ("git show x:c > a//b", None),
            ("git show x:c > .gitignore.txt", denied),
            ("git show x:c > gitconfig", denied),
            ("git show x:c > GITCONFIG", denied),
            ("git show x:c > sub/gitconfig", denied),
            ("git show x:c > /etc/gitconfig", denied),
            ("git show x:c > /opt/homebrew/etc/gitconfig", denied),
            ("git show x:c > .config/git/config", denied),
            ("git show x:c > ~/.config/git/config", denied),
            ("git show x:c > /Users/me/.zshrc", denied),
            ("git show x:c > ../x", denied),
            ("git show x:c > a/../x", denied),
            ("git show x:c > /dev/tcp/h/1", denied),
            ("git show x:c > /dev/null/x", denied),
            ("git show x:c > ~x", denied),
            ("git show x:c > ~", denied),
            ("git show x:c > .git/hooks/pre-commit", denied),
            ("git show x:c > .git.", denied),
            ("git show x:c > .GIT.", denied),
            ("git show x:c > .git..", denied),
            ("git show x:c > .git/x", denied),
            ("git show x:c > sub/.git./x", denied),
            ("git show x:c > .gitmodules", denied),
            ("git show x:c > .gitattributes", denied),
            ("git show x:c > .gitconfig", denied),
            ("git show x:c > GIT~1/hooks/x", denied),
            ("git show x:c > git~1", denied),
            ("git show x:c > GITCON~1", denied),
            ("git show x:c > .g\u{200c}it/config", denied),
            ("git show x:c > caf\u{e9}", denied),
            ("git show x:c > ...", denied),
            ("git show x:c > a/.../b", denied),
            ("git show x:c > ' f'", denied),
            // Read-only subcommands only.
            ("git diff > f", None),
            ("git log > f", None),
            ("git status > f", None),
            ("git rev-parse HEAD > f", None),
            ("git ls-files > f", None),
            ("git blame a.rs > f", None),
            ("git describe > f", None),
            ("git -C d diff > f", None),
            ("git branch > f", None),
            ("git branch --list > f", None),
            ("git branch -a > f", None),
            ("git branch -r -v > f", None),
            ("git branch new > f", denied),
            ("git branch -d old > f", denied),
            ("git branch -D old > f", denied),
            ("git reset --hard > f", denied),
            ("git clean -fdx > f", denied),
            ("git clone x > f", denied),
            ("git init > f", denied),
            ("git gc > f", denied),
            ("git fetch origin > f", denied),
            ("git checkout main > f", denied),
            ("git commit -m x > f", denied),
            ("git stash > f", denied),
            ("git config --list > f", denied),
            ("git format-patch -1 > f", denied),
            ("git push o x > f", Some("git_push")),
            // A glob word that may expand to `-...` is denied for cp/mv/rm/ln.
            ("cp a *", denied),
            ("rm -f *", denied),
            ("cp a *.rs", denied),
            ("cp a ?it", denied),
            ("cp a [a-z]*", denied),
            ("cp a ./*", None),
            ("cp a src/*", None),
            ("cp a a*", None),
            ("cp a -- *", None),
            ("cp -- * d/", None),
            ("rm -- *", None),
            ("rm -f -- ./*", None),
            ("cp a * -- b", denied),
            ("cp ./* -*", denied),
            ("cp ./* -- -*", None),
            ("GIT diff > f", denied),
            ("Git status > f", denied),
            ("A=1 git diff > f", denied),
            ("cp a *; git push o x", Some("git_unproven")),
            ("cp a * # git push", denied),
            ("cp a ./* # git push", denied),
            ("cp a ./* # gh pr merge", denied),
            ("cp a ./* && echo git", denied),
            ("cp 'a[' b", None),
            ("cp a[ b", None),
            ("cp [a b", denied),
            ("cp -- [a b", None),
            // The refs/ glob is for refspec positions of fetch only.
            ("git fetch refs/*", denied),
            ("git fetch +refs/*", denied),
            ("git fetch origin refs/heads/*:refs/remotes/o/*", None),
            ("git fetch origin x refs/heads/*", None),
            ("git fetch -p origin refs/heads/*", denied),
            ("git fetch --depth 1 refs/*", denied),
            ("git pull origin refs/heads/*", denied),
            // `-m` is a message only when it is not the value of another option.
            ("git commit -F -m .git/x", denied),
            ("git commit -qm -m .git/x", denied),
            ("git commit -c -m .git/x", denied),
            ("git commit -C -m .git/x", denied),
            ("git commit --author -m .git/hooks/x", denied),
            ("git commit --auth -m .git/x", denied),
            ("git commit --file -m .git/x", denied),
            ("git commit --template -m .git/x", denied),
            ("git commit -t -m .git/x", denied),
            ("git commit -Fm .git/x", denied),
            ("git stash push --mess -m .git/x", denied),
            ("git notes add -F -m .git/x", denied),
            ("git commit -F -- --message=.git/x", denied),
            ("git commit -F --message=.git/x", denied),
            ("git commit -a -m .git/x", None),
            ("git commit -Fm -m .git/x", None),
            ("git commit --file=f -m .git/x", None),
            ("git commit --author=a -m .git/x", None),
            ("git commit -F f -m .git/x", None),
            ("git commit -q -m .git/x", None),
            ("git commit --amend -m .git/x", None),
            ("git commit --author=a -m .git/x", None),
            ("git commit --message=.git/x", None),
            ("git commit -m x -m .git/y", None),
            ("git commit -m .git/x", None),
            ("git commit -am .git/x", None),
            ("git commit -- -m .git/x", denied),
            ("git commit -m x -- .git/y", denied),
            ("git commit --message x -- .git/y", denied),
            ("git stash push -m .git/x", None),
            ("git stash -m .git/x", denied),
            ("git stash save -m .git/x", denied),
            ("git stash push -m x -- .git/x", denied),
            ("git notes add -m .git/x", None),
            ("git notes append -m .git/x", denied),
            ("git notes -m .git/x", denied),
            ("git tag -m .git/x v1", None),
            ("git merge -m .git/x b", None),
            ("git checkout -m .git/x", denied),
            ("git branch -m .git/x", denied),
            // `@{` closes right after a selector; a bare `a{` or an open `{` stays unprovable.
            ("git log @{1}", None),
            ("git log @{u}", None),
            ("git log @{1", denied),
            ("git log @{u", denied),
            ("git log a{1}", denied),
            ("git log {1}", denied),
            ("git log @{1}}", denied),
            ("git log @{1}{2}", denied),
            ("git log @{1,2}", denied),
            ("git log @{}", denied),
            // Windows short names: stems and numbers may be globs.
            ("git add GITA*~1/x", denied),
            ("git add GIT~*", denied),
            ("git add GIT~?", denied),
            ("git add GIT~[1]", denied),
            ("git add *~1", denied),
            ("git add G*~1", denied),
            ("git add GITCON~1", denied),
            ("git add GITMOD~1", denied),
            ("git add GITATT~1", denied),
            ("git add GI?~1/x", denied),
            ("git add x/gitmod~2", denied),
            (r"git add 'x\GIT~1'", denied),
            ("git add HEAD~1", None),
            ("git add gitlab~1", None),
            ("git add a~1", None),
            ("git add git~x", None),
            // `--pathspec-from-file`, also abbreviated.
            ("git add --pathspec-from-file=l", denied),
            ("git add --pathspec-from-file l", denied),
            ("git add --pathspec-from-fi l", denied),
            ("git add --path l", denied),
            ("git add --pathspec-f=l", denied),
            ("git add --pathspec-from-filex l", None),
            ("git add --patch", None),
            ("git add --patch", None),
        ]);
    }

    #[test]
    fn p5c2a_t1_classifier_positive() {
        let mut mismatches = Vec::new();
        for (command, action) in [
            ("git push origin feat", "git_push"),
            ("/usr/bin/git -C x push", "git_push"),
            ("cd a && git push", "git_push"),
            ("git push --dry-run", "git_push"),
            ("(cd x && git push)", "git_push"),
            ("$(git push)", "git_unproven"),
            ("`git push`", "git_unproven"),
            ("git push&", "git_push"),
            ("git push>log", "git_push"),
            ("git push<input", "git_push"),
            ("git push|cat", "git_push"),
            ("gh 'pr' 'merge'", "gh_pr_merge"),
            ("bash -c 'gh pr merge'", "gh_unproven"),
            ("gh -R o/r pr merge 1", "gh_pr_merge"),
            ("gh pr -R o/r merge 1", "gh_pr_merge"),
            ("gh pr --repo=o/r merge 1", "gh_pr_merge"),
            ("gh release -R o/r delete", "gh_release"),
            ("gh --hostname h api endpoint -X=PUT", "gh_api_write"),
            ("x; gh pr merge 1", "gh_unproven"),
            ("x\n/opt/bin/gh release upload v1 file", "gh_unproven"),
            ("gh release create v1", "gh_release"),
            ("gh release delete v1", "gh_release"),
            ("gh release edit v1", "gh_release"),
            ("x || gh repo delete example/repo", "gh_unproven"),
            ("gh api endpoint -X delete", "gh_api_write"),
            ("gh api endpoint --method=Patch", "gh_api_write"),
            ("gh api endpoint -XPUT", "gh_api_write"),
            ("gh api endpoint --method POST", "gh_api_write"),
            ("gh api endpoint -X=POST", "gh_api_write"),
            ("gh api endpoint -X=PATCH", "gh_api_write"),
            ("gh api endpoint -X=DELETE", "gh_api_write"),
            ("gh api endpoint -f base=main", "gh_api_write"),
            ("gh api endpoint -Ffield=value", "gh_api_write"),
            ("gh api endpoint --field a=b", "gh_api_write"),
            ("gh api endpoint --raw-field=a=b", "gh_api_write"),
            ("x | gh api endpoint --input payload.json", "gh_unproven"),
        ] {
            let input = serde_json::json!({"command": command});
            for tool in super::COMMAND_TOOLS {
                let actual = super::irreversible_action(tool, &input);
                if actual != Some(action) {
                    mismatches.push(format!("{tool}: {command:?}: {actual:?} != {action}"));
                }
            }
        }
        for tool in super::COMMAND_TOOLS {
            for separator in ["&&", "|", "\n"] {
                let isolated =
                    serde_json::json!({"command": format!("git status{separator}echo push")});
                assert_eq!(
                    super::irreversible_action(tool, &isolated),
                    None,
                    "separator {separator:?}"
                );
            }
        }
        assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    }

    #[test]
    fn p5c2a_t2_classifier_negative() {
        for tool in super::COMMAND_TOOLS {
            for command in [r#"echo "git push""#, "git commit -m 'fix push logic'"] {
                assert_eq!(
                    super::irreversible_action(tool, &serde_json::json!({"command": command})),
                    None,
                    "{tool}: {command}"
                );
            }
        }
        for (tool, input) in [
            ("bash", serde_json::json!({"command":"git status"})),
            ("bash", serde_json::json!({"command":"git pull"})),
            (
                "bash",
                serde_json::json!({"command":"git status; echo push"}),
            ),
            ("bash", serde_json::json!({"command":"gh pr view"})),
            ("bash", serde_json::json!({"command":"gh api endpoint"})),
            (
                "bash",
                serde_json::json!({"command":"gh api endpoint --method get"}),
            ),
            ("bash", serde_json::json!({"command":""})),
            ("bash", serde_json::json!({})),
            ("read_file", serde_json::json!({"command":"git push"})),
        ] {
            assert_eq!(
                super::irreversible_action(tool, &input),
                None,
                "{tool}: {input}"
            );
        }
    }

    // chela#1178 T4: the pre-spawn check reports what `register` can do on this OS.
    #[cfg(unix)]
    #[test]
    fn process_tree_supervision_is_supported_on_unix() {
        assert!(super::process_registry::process_tree_supervision_supported());
    }

    #[cfg(not(unix))]
    #[test]
    fn process_tree_supervision_is_unsupported_off_unix() {
        assert!(!super::process_registry::process_tree_supervision_supported());
    }

    /// chela#68: a unique scratch dir under the OS temp dir, removed on drop.
    struct RepoRootScratch(std::path::PathBuf);
    impl RepoRootScratch {
        fn new(label: &str) -> Self {
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "chela-repo-root-{label}-{}-{unique}",
                std::process::id()
            ));
            std::fs::create_dir(&dir).expect("fresh dir");
            Self(dir)
        }
    }
    impl Drop for RepoRootScratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn repo_root_rejects_an_empty_or_head_only_dot_git_dir() {
        let s = RepoRootScratch::new("dir");
        let dot = s.0.join(".git");
        assert!(!super::repo_root::is_repo_marker(&s.0).expect("absent"));
        std::fs::create_dir(&dot).expect("mkdir");
        assert!(!super::repo_root::is_repo_marker(&s.0).expect("empty"));
        std::fs::write(dot.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
        assert!(!super::repo_root::is_repo_marker(&s.0).expect("head only"));
        std::fs::create_dir(dot.join("objects")).expect("objects");
        assert!(!super::repo_root::is_repo_marker(&s.0).expect("no refs"));
        std::fs::create_dir(dot.join("refs")).expect("refs");
        assert!(super::repo_root::is_repo_marker(&s.0).expect("mini repo"));
    }

    #[test]
    fn repo_root_accepts_a_linked_worktree_gitdir_with_commondir() {
        let s = RepoRootScratch::new("commondir");
        let dot = s.0.join(".git");
        std::fs::create_dir(&dot).expect("mkdir");
        std::fs::write(dot.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
        assert!(!super::repo_root::is_repo_marker(&s.0).expect("head only"));
        std::fs::write(dot.join("commondir"), "../..\n").expect("commondir");
        assert!(super::repo_root::is_repo_marker(&s.0).expect("worktree gitdir"));
    }

    #[test]
    fn repo_root_validates_a_dot_git_file_by_its_gitdir_line() {
        let s = RepoRootScratch::new("file");
        let dot = s.0.join(".git");
        for (text, want) in [
            ("gitdir: ../elsewhere\n", true),
            ("gitdir: /does/not/exist", true),
            ("", false),
            ("gitdir:\n", false),
            ("gitdir:   \n", false),
            ("just some garbage\n", false),
            ("\ngitdir: x\n", false),
        ] {
            std::fs::write(&dot, text).expect("write");
            assert_eq!(
                super::repo_root::is_repo_marker(&s.0).expect("probe"),
                want,
                "{text:?}"
            );
        }
        std::fs::write(&dot, [0xff_u8, 0xfe, b'\n']).expect("write");
        assert!(!super::repo_root::is_repo_marker(&s.0).expect("non utf8"));
    }

    #[test]
    fn repo_root_walk_skips_an_invalid_marker_and_finds_the_parent_repo() {
        let s = RepoRootScratch::new("walk");
        std::fs::write(s.0.join(".git"), "gitdir: ../x\n").expect("outer");
        let inner = s.0.join("a/b");
        std::fs::create_dir_all(inner.join(".git")).expect("empty inner");
        assert_eq!(
            super::repo_root::find_repo_root(&inner).expect("walk"),
            Some(s.0.clone())
        );
        std::fs::remove_file(s.0.join(".git")).expect("rm");
        std::fs::write(inner.join(".git/HEAD"), "x").expect("HEAD");
        let found = super::repo_root::find_repo_root(&inner).expect("walk");
        assert!(
            found.as_ref().is_none_or(|p| !p.starts_with(&s.0)),
            "no valid marker under the scratch dir: {found:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn repo_root_reports_an_unreadable_dot_git_as_err() {
        use std::os::unix::fs::PermissionsExt as _;
        let s = RepoRootScratch::new("eacces");
        let dot = s.0.join(".git");
        std::fs::create_dir(&dot).expect("mkdir");
        std::fs::set_permissions(&dot, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        // Root ignores the mode bits, so the probe would succeed.
        let readable = std::fs::read_dir(&dot).is_ok();
        let found = super::repo_root::find_repo_root(&s.0);
        std::fs::set_permissions(&dot, std::fs::Permissions::from_mode(0o755)).expect("restore");
        if readable {
            return;
        }
        assert!(found.is_err(), "{found:?}");
    }

    #[cfg(unix)]
    #[test]
    fn repo_root_follows_a_dot_git_symlink_and_a_head_symlink() {
        let s = RepoRootScratch::new("symlink");
        let real = s.0.join("real-gitdir");
        std::fs::create_dir_all(real.join("objects")).expect("objects");
        std::fs::create_dir_all(real.join("refs")).expect("refs");
        std::fs::write(real.join("HEAD-target"), "ref: refs/heads/main\n").expect("target");
        std::os::unix::fs::symlink(real.join("HEAD-target"), real.join("HEAD")).expect("HEAD");
        let proj = s.0.join("proj");
        std::fs::create_dir(&proj).expect("proj");
        std::os::unix::fs::symlink(&real, proj.join(".git")).expect(".git link");
        assert!(super::repo_root::is_repo_marker(&proj).expect("symlinked gitdir"));
        let dangling = s.0.join("dangling");
        std::fs::create_dir(&dangling).expect("dangling");
        std::os::unix::fs::symlink(s.0.join("nowhere"), dangling.join(".git")).expect("link");
        assert!(!super::repo_root::is_repo_marker(&dangling).expect("dangling"));
    }

    /// chela#68 guard: a nested empty `.git` directory must not become the root `git` is run in.
    /// git itself skips such a directory, so this may already pass before the fix.
    #[test]
    fn committed_and_clean_ignores_an_empty_nested_dot_git() {
        let s = RepoRootScratch::new("nested");
        let root = s.0.clone();
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(["-c", "core.hooksPath=/dev/null"])
                .args(args)
                .current_dir(&root)
                .status()
                .expect("git runs");
            assert!(status.success(), "git {args:?}");
        };
        git(&["init", "--quiet"]);
        git(&["config", "user.email", "t@example.com"]);
        git(&["config", "user.name", "t"]);
        std::fs::create_dir(root.join("sub")).expect("sub");
        let file = root.join("sub/ok.json");
        std::fs::write(&file, "{}\n").expect("seed");
        git(&["add", "sub/ok.json"]);
        git(&["commit", "--quiet", "-m", "init"]);
        std::fs::create_dir(root.join("sub/.git")).expect("empty nested .git");
        assert!(super::is_committed_and_clean(&file));
        std::fs::write(&file, "{\"changed\":true}\n").expect("dirty");
        assert!(!super::is_committed_and_clean(&file));
    }

    /// chela#651 P1c (K4): the user's read_file applies the #491/#517 secret
    /// rules to a PATH: name markers, `.env`, and configured credential paths,
    /// secret sources and secret dirs; an ordinary path passes.
    #[test]
    fn secret_path_reason_covers_names_and_configured_secrets() {
        use std::path::Path;
        for path in [
            "/w/.env",
            "/w/prod.env",
            "/w/api_token.txt",
            "/w/Secrets/x",
            "/w/passwords",
        ] {
            assert!(
                super::secret_path_reason(Path::new(path), None).is_some(),
                "{path}"
            );
        }
        assert!(super::secret_path_reason(Path::new("/w/src/main.rs"), None).is_none());
        let mut ctx = PolicyContext::default();
        ctx.credential_paths.insert("/w/creds.json".into());
        ctx.secret_source_paths.push("/w/vault.yaml".into());
        ctx.secret_dirs.push("/w/vault".into());
        for path in ["/w/creds.json", "/w/vault.yaml", "/w/vault/db.yaml"] {
            assert!(
                super::secret_path_reason(Path::new(path), Some(&ctx)).is_some(),
                "{path}"
            );
        }
        assert!(super::secret_path_reason(Path::new("/w/vaulted.yaml"), Some(&ctx)).is_none());
    }

    use super::{
        normalised_action, AllowAllPolicy, Approval, BudgetPolicy, ConfigOverrides,
        GitSafetyPolicy, HeadlessPolicy, OverrideEntry, OverridePolicy, PhasePolicyLayer,
        PolicyChain, PolicyContext, PolicyDecision, PolicyEngine, SelfTestPolicy, SessionRules,
        TierPolicy, ToolTier, PLANNING_ALLOWED_TOOLS,
    };
    use serde_json::Value;
    use std::collections::HashMap;
    use std::path::PathBuf;

    fn ctx() -> PolicyContext {
        PolicyContext::default()
    }

    fn phase_ctx(tag: &str) -> PolicyContext {
        PolicyContext {
            phase_tag: Some(tag.to_string()),
            ..PolicyContext::default()
        }
    }

    fn phase_layer() -> PhasePolicyLayer {
        PhasePolicyLayer::new(Box::new(AllowAllPolicy))
    }

    /// chela#418: the committed+clean check runs `diff --quiet` in an agent-writable
    /// checkout. A planted clean filter / fsmonitor / external diff must not execute, and
    /// the verdict must still be right (a committed clean file → true; a dirty one → false).
    #[test]
    fn committed_and_clean_check_never_executes_planted_git_config() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        struct Guard(std::path::PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let guard = Guard(std::env::temp_dir().join(format!("chela-policy-git-{unique}")));
        let root = guard.0.clone();
        std::fs::create_dir(&root).expect("fresh root");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(["-c", "core.hooksPath=/dev/null"])
                .args(args)
                .current_dir(&root)
                .status()
                .expect("git runs");
            assert!(status.success(), "git {args:?}");
        };
        git(&["init", "--quiet"]);
        git(&["config", "user.email", "t@example.com"]);
        git(&["config", "user.name", "t"]);
        let overrides = root.join("policy-overrides.json");
        std::fs::write(&overrides, "{\"overrides\":[]}\n").expect("seed");
        std::fs::write(root.join("dirty.json"), "{}\n").expect("seed dirty");
        git(&["add", "policy-overrides.json", "dirty.json"]);
        git(&["commit", "--quiet", "-m", "init"]);
        let marker = root.join("RAN");
        let trap = root.join("trap.sh");
        std::fs::write(
            &trap,
            format!("#!/bin/sh\ntouch '{}'\ncat\n", marker.display()),
        )
        .expect("trap");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            // exec-ok: a trap script that must never run (the test asserts it was not executed)
            std::fs::set_permissions(&trap, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        let mut config = std::fs::read_to_string(root.join(".git/config")).expect("config");
        config.push_str(&format!(
            "[core]\n\tfsmonitor = {t}\n[filter \"trap\"]\n\tclean = {t}\n\tsmudge = cat\n\trequired = true\n[diff]\n\texternal = {t}\n",
            t = trap.display()
        ));
        std::fs::write(root.join(".git/config"), config).expect("write config");
        std::fs::write(root.join(".gitattributes"), "* filter=trap\n").expect("attrs");
        std::fs::write(root.join("dirty.json"), "{\"changed\":true}\n").expect("dirty");

        assert!(
            super::is_committed_and_clean(&overrides),
            "clean committed file"
        );
        assert!(
            !super::is_committed_and_clean(&root.join("dirty.json")),
            "dirty file"
        );
        assert!(
            !super::is_committed_and_clean(&root.join("missing.json")),
            "untracked"
        );
        assert!(
            !marker.exists(),
            "an agent-planted git command was executed"
        );
    }

    #[test]
    fn planning_denies_edit_file_and_bash_but_allows_reads_and_task_tools() {
        // AC8: edit_file denied in Planning, allowed in Executing.
        let policy = phase_layer();
        assert!(matches!(
            policy.check("edit_file", &serde_json::json!({}), Some(&phase_ctx("planning"))),
            PolicyDecision::Deny { policy_id, reason }
                if policy_id == "phase-policy.plan-mode" && reason.contains("task_phase")
        ));
        assert!(matches!(
            policy.check("bash", &serde_json::json!({}), Some(&phase_ctx("planning"))),
            PolicyDecision::Deny { policy_id, .. } if policy_id == "phase-policy.plan-mode"
        ));
        for tool in [
            "read_file",
            "grep_search",
            "glob_search",
            "set_task_goal",
            "task_phase",
            "get_goal",
            "set_goal",
        ] {
            assert_eq!(
                policy.check(tool, &serde_json::json!({}), Some(&phase_ctx("planning"))),
                PolicyDecision::Allow,
                "{tool} must be allowed in Planning"
            );
        }
    }

    #[test]
    fn executing_and_other_phases_have_no_phase_restriction() {
        let policy = phase_layer();
        for tag in ["executing", "verifying", "done", "idle"] {
            assert_eq!(
                policy.check("edit_file", &serde_json::json!({}), Some(&phase_ctx(tag))),
                PolicyDecision::Allow,
                "edit_file must be allowed in {tag}"
            );
        }
    }

    #[test]
    fn no_phase_tag_means_no_restriction_backwards_compatible() {
        let policy = phase_layer();
        assert_eq!(
            policy.check("edit_file", &serde_json::json!({}), Some(&ctx())),
            PolicyDecision::Allow
        );
        assert_eq!(
            policy.check("edit_file", &serde_json::json!({}), None),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn phase_layer_delegates_to_the_inner_engine() {
        let policy = PhasePolicyLayer::new(Box::new(HeadlessPolicy));
        let denied = policy.check("bash", &serde_json::json!({}), None);
        assert!(
            matches!(denied, PolicyDecision::DenyTerminal { .. }),
            "inner headless denial must survive the wrap, got {denied:?}"
        );
    }

    #[test]
    fn mcp_tools_pass_through_in_planning() {
        let policy = phase_layer();
        assert_eq!(
            policy.check(
                "mcp__oracle-v3__arra_search",
                &serde_json::json!({}),
                Some(&phase_ctx("planning"))
            ),
            PolicyDecision::Allow
        );
    }

    /// chela#999 PR-4: a wake turn in the planning phase can still answer its self-check.
    #[test]
    fn planning_phase_allows_goal_status() {
        assert_eq!(
            phase_layer().check(
                crate::GOAL_STATUS_TOOL,
                &serde_json::json!({"status": "continue"}),
                Some(&phase_ctx("planning"))
            ),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn planning_allow_list_membership_is_exact() {
        assert_eq!(
            PLANNING_ALLOWED_TOOLS,
            &[
                "monitor_check",
                "monitor_stop",
                "read_file",
                "grep_search",
                "glob_search",
                "http_fetch",
                "web_search",
                "agent_list",
                "agent_status",
                "report_phase",
                "propose_plan",
                "plan_step",
                "done",
                "set_task_goal",
                "update_task_ac",
                "task_phase",
                "get_goal",
                "set_goal",
                "goal_status",
            ]
        );
        let policy = phase_layer();
        for tool in PLANNING_ALLOWED_TOOLS {
            assert_eq!(
                policy.check(tool, &serde_json::json!({}), Some(&phase_ctx("planning"))),
                PolicyDecision::Allow,
                "{tool} is listed but denied"
            );
        }
    }

    // ---------------- chela#610: monitor tools policy parity ----------------

    #[test]
    fn ac5_headless_denies_monitor_start_like_bash() {
        let policy = HeadlessPolicy;
        let ctx = PolicyContext {
            has_credentials: true,
            confinement_active: false,
            ..PolicyContext::default()
        };
        for tool in super::COMMAND_TOOLS {
            let d = policy.check(tool, &serde_json::json!({"command": "echo hi"}), Some(&ctx));
            assert!(
                matches!(
                    d,
                    PolicyDecision::Deny { .. } | PolicyDecision::DenyTerminal { .. }
                ),
                "{tool} must be denied by headless like bash"
            );
        }
        let d = policy.check("read_file", &serde_json::json!({"path": "/x"}), Some(&ctx));
        assert_eq!(d, PolicyDecision::Allow);
    }

    #[test]
    fn ac6_git_safety_inspects_monitor_start_command() {
        let policy = GitSafetyPolicy;
        // The SAME forbidden command through BOTH names must be denied (R6).
        let forbidden = [
            "git@push@origin@main".replace('@', " "),
            "git@push@--force@origin@x".replace('@', " "),
        ];
        for tool in super::COMMAND_TOOLS {
            for cmd in &forbidden {
                let d = policy.check(tool, &serde_json::json!({"command": cmd}), None);
                assert!(
                    matches!(d, PolicyDecision::Deny { .. }),
                    "{tool}: forbidden command must be denied: {cmd}"
                );
            }
            let d = policy.check(tool, &serde_json::json!({"command": ""}), None);
            assert!(
                matches!(d, PolicyDecision::Deny { .. }),
                "{tool}: empty cmd"
            );
        }
    }

    #[test]
    fn ac16_planning_denies_start_allows_check_stop() {
        let policy = phase_layer();
        let ctx = phase_ctx("planning");
        let start = policy.check(
            "monitor_start",
            &serde_json::json!({"command": "make"}),
            Some(&ctx),
        );
        assert!(
            matches!(start, PolicyDecision::Deny { .. }),
            "monitor_start must be denied in planning"
        );
        for tool in ["monitor_check", "monitor_stop"] {
            let d = policy.check(tool, &serde_json::json!({"monitor_id": "x"}), Some(&ctx));
            assert_eq!(d, PolicyDecision::Allow, "{tool} must be allowed");
        }
    }

    #[test]
    fn ac18_tier_alias_monitor_start_follows_bash_rule() {
        let mut tiers = std::collections::HashMap::new();
        tiers.insert("bash".to_string(), ToolTier::Forbidden);
        let policy = TierPolicy::new(tiers, ToolTier::AutoAllow);
        let d = policy.check(
            "monitor_start",
            &serde_json::json!({"command": "echo"}),
            None,
        );
        assert!(
            matches!(d, PolicyDecision::DenyTerminal { .. }),
            "monitor_start must inherit bash's Forbidden tier"
        );
        // An explicit monitor_start rule wins over the alias.
        let mut tiers2 = std::collections::HashMap::new();
        tiers2.insert("bash".to_string(), ToolTier::Forbidden);
        tiers2.insert("monitor_start".to_string(), ToolTier::AutoAllow);
        let policy2 = TierPolicy::new(tiers2, ToolTier::AutoAllow);
        assert_eq!(
            policy2.check("monitor_start", &serde_json::json!({}), None),
            PolicyDecision::Allow
        );
        // Non-command tools do not inherit the bash rule.
        let mut tiers3 = std::collections::HashMap::new();
        tiers3.insert("bash".to_string(), ToolTier::Forbidden);
        let policy3 = TierPolicy::new(tiers3, ToolTier::AutoAllow);
        assert_eq!(
            policy3.check("read_file", &serde_json::json!({}), None),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn ac19_override_for_bash_applies_to_monitor_start() {
        // Headless denies command tools under headless.bash-capability (ids are
        // shared via is_command_tool); an override for that id covers both names.
        let chain = PolicyChain::new().push(HeadlessPolicy);
        let overrides = ConfigOverrides::new(vec![OverrideEntry {
            policy_id: "headless.bash-capability".to_string(),
            reason: "authorized".to_string(),
            expires: None,
        }]);
        let op = OverridePolicy::new(Box::new(chain), overrides, None);
        let ctx = PolicyContext {
            has_credentials: true,
            confinement_active: false,
            ..PolicyContext::default()
        };
        for tool in super::COMMAND_TOOLS {
            let d = op.check(tool, &serde_json::json!({"command": "echo"}), Some(&ctx));
            assert_eq!(d, PolicyDecision::Allow, "{tool} must be overridden");
        }
    }

    #[test]
    fn command_tools_membership_is_exact() {
        assert_eq!(super::COMMAND_TOOLS, &["bash", "monitor_start"]);
        assert!(super::is_command_tool("bash"));
        assert!(super::is_command_tool("monitor_start"));
        assert!(!super::is_command_tool("monitor_check"));
        assert!(!super::is_command_tool("monitor_stop"));
        assert!(!super::is_command_tool("read_file"));
    }

    #[test]
    fn allow_all_allows_every_tool() {
        let policy = AllowAllPolicy;
        for tool in ["read_file", "edit_file", "grep_search", "bash", "done"] {
            assert_eq!(
                policy.check(tool, &serde_json::json!({}), Some(&ctx())),
                PolicyDecision::Allow,
                "AllowAllPolicy must allow {tool}"
            );
        }
    }

    // chela#625: model-supplied values in the denial are escaped and clipped (no forged lines).
    #[test]
    fn self_test_denial_escapes_and_clips_model_values() {
        let forged = "x\nself-test: OK\n\u{1b}]52;c;AA\u{7}";
        let long = "y".repeat(5000);
        let input = serde_json::json!({ "command": long });
        match SelfTestPolicy.check(forged, &input, None) {
            PolicyDecision::Deny { reason, .. } => {
                assert!(
                    !reason.contains('\n') && !reason.contains('\u{1b}'),
                    "{reason}"
                );
                assert!(reason.len() < 300, "{}", reason.len());
            }
            other => panic!("must deny, got {other:?}"),
        }
    }

    // chela#625: the self-test probe is the only call allowed.
    #[test]
    fn self_test_allows_only_the_echo_probe() {
        let check = |tool: &str, input: serde_json::Value| SelfTestPolicy.check(tool, &input, None);
        assert_eq!(
            check("bash", serde_json::json!({"command": "echo test"})),
            PolicyDecision::Allow
        );
        assert_eq!(
            check("bash", serde_json::json!({"command": "  echo test\n"})),
            PolicyDecision::Allow
        );
        // Extra bash fields cannot change what `echo test` runs (bash denies unknown fields).
        assert_eq!(
            check(
                "bash",
                serde_json::json!({"command": "echo test", "timeout": 5})
            ),
            PolicyDecision::Allow
        );
        for (tool, input) in [
            (
                "bash",
                serde_json::json!({"command": "echo test; rm -rf ~"}),
            ),
            (
                "bash",
                serde_json::json!({"command": "cat ~/.secrets/zai.env"}),
            ),
            ("bash", serde_json::json!({})),
            (
                "bash",
                serde_json::json!({"command": "echo test\nrm -rf ~"}),
            ),
            ("bash", serde_json::json!({"command": "echo  test"})),
            ("bash", serde_json::json!({"command": "echo\ttest"})),
            ("bash", serde_json::json!({"command": 123})),
            ("Bash", serde_json::json!({"command": "echo test"})),
            ("mcp__x__bash", serde_json::json!({"command": "echo test"})),
            (
                "write_file",
                serde_json::json!({"path": "x", "content": "test"}),
            ),
            (
                "web_fetch",
                serde_json::json!({"url": "https://example.com"}),
            ),
        ] {
            match check(tool, input.clone()) {
                PolicyDecision::Deny { policy_id, .. } => {
                    assert_eq!(policy_id, "self-test.probe-only")
                }
                other => panic!("{tool} {input} must be denied, got {other:?}"),
            }
        }
    }

    #[test]
    fn allow_all_ignores_context() {
        // Not credential-aware by design — that is exactly what HeadlessPolicy adds in M1b.
        let hostile_ctx = PolicyContext {
            has_credentials: true,
            confinement_active: false,
            ..PolicyContext::default()
        };
        assert_eq!(
            AllowAllPolicy.check(
                "bash",
                &serde_json::json!({"command": "cat secret"}),
                Some(&hostile_ctx)
            ),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn allow_all_ignores_unmeasured_context_too() {
        assert_eq!(
            AllowAllPolicy.check("bash", &serde_json::json!({"command": "cat secret"}), None),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn policy_id_is_stable() {
        assert_eq!(AllowAllPolicy.policy_id(), "allow-all");
        assert_eq!(HeadlessPolicy.policy_id(), "headless");
    }

    #[test]
    fn policy_context_is_constructible_without_touching_the_filesystem() {
        let ctx = PolicyContext {
            has_credentials: true,
            credential_paths: [std::path::PathBuf::from("/fake/credentials.json")]
                .into_iter()
                .collect(),
            cwd: std::path::PathBuf::from("/fake/cwd"),
            confinement_active: true,
            ..PolicyContext::default()
        };
        assert!(ctx.has_credentials);
        assert!(ctx.confinement_active);
    }

    // ---- HeadlessPolicy L1 -------------------------------------------------------------

    #[test]
    fn headless_denies_bash_terminally_against_an_unmeasured_context() {
        // The whole point of the fix: a `HeadlessPolicy` running against `None` (never
        // measured) must deny bash, not treat "unknown" as "safe".
        let decision =
            HeadlessPolicy.check("bash", &serde_json::json!({"command": "echo hi"}), None);
        match decision {
            PolicyDecision::DenyTerminal { policy_id, reason } => {
                assert_eq!(policy_id, "headless.bash-capability");
                assert!(reason.contains("never measured"), "{reason}");
                assert!(reason.contains("--policy allow-all"), "{reason}");
            }
            other => panic!("expected a terminal denial, got {other:?}"),
        }
    }

    #[test]
    fn headless_allows_bash_against_a_measured_empty_default_context() {
        // A *measured* default (all-false, explicitly constructed) reports no
        // credentials, so this is allowed — the trap M1a left was the RUNTIME silently
        // substituting this for "never measured", which the `None` test above covers.
        // This test pins that a deliberately-empty measured context behaves as advertised:
        // no credentials means L1 passes.
        let decision = HeadlessPolicy.check(
            "bash",
            &serde_json::json!({"command": "echo hi"}),
            Some(&PolicyContext::default()),
        );
        assert_eq!(decision, PolicyDecision::Allow);
    }

    #[test]
    fn headless_denies_bash_terminally_when_credentials_present_and_unconfined() {
        let ctx = PolicyContext {
            has_credentials: true,
            confinement_active: false,
            credential_paths: [PathBuf::from("/fake/home/.chela/credentials.json")]
                .into_iter()
                .collect(),
            cwd: PathBuf::from("/tmp"),
            ..PolicyContext::default()
        };
        let decision = HeadlessPolicy.check(
            "bash",
            &serde_json::json!({"command": "echo hi"}),
            Some(&ctx),
        );
        match decision {
            PolicyDecision::DenyTerminal { policy_id, reason } => {
                assert_eq!(policy_id, "headless.bash-capability");
                assert!(reason.contains("chela#24"), "{reason}");
                // The binary names its run's remedy before this anchor: it must stay in the text.
                assert!(reason.contains(crate::BASH_OPT_OUT), "{reason}");
                assert_eq!(crate::BASH_OPT_OUT, "Pass --policy allow-all");
            }
            other => panic!("expected a terminal denial, got {other:?}"),
        }
    }

    #[test]
    fn headless_allows_bash_capability_when_confinement_is_active() {
        let ctx = PolicyContext {
            has_credentials: true,
            confinement_active: true,
            credential_paths: [PathBuf::from("/fake/home/.chela/credentials.json")]
                .into_iter()
                .collect(),
            cwd: PathBuf::from("/tmp"),
            ..PolicyContext::default()
        };
        let decision = HeadlessPolicy.check(
            "bash",
            &serde_json::json!({"command": "echo hi"}),
            Some(&ctx),
        );
        assert_eq!(
            decision,
            PolicyDecision::Allow,
            "L2 must still run, but a benign command clears it"
        );
    }

    #[test]
    fn headless_allows_bash_capability_when_no_credentials_exist() {
        let ctx = PolicyContext {
            has_credentials: false,
            confinement_active: false,
            credential_paths: [PathBuf::from("/fake/home/.chela/credentials.json")]
                .into_iter()
                .collect(),
            cwd: PathBuf::from("/tmp"),
            ..PolicyContext::default()
        };
        let decision = HeadlessPolicy.check(
            "bash",
            &serde_json::json!({"command": "echo hi"}),
            Some(&ctx),
        );
        assert_eq!(decision, PolicyDecision::Allow);
    }

    #[test]
    fn headless_l1_is_terminal_and_l2_is_not() {
        // The single most important distinction per the M1b brief: L1 denials are
        // `DenyTerminal`, L2 denials are `Deny` — the runtime maps only the former to a
        // process exit.
        let l1_ctx = PolicyContext {
            has_credentials: true,
            confinement_active: false,
            ..PolicyContext::default()
        };
        assert!(matches!(
            HeadlessPolicy.check(
                "bash",
                &serde_json::json!({"command": "echo hi"}),
                Some(&l1_ctx)
            ),
            PolicyDecision::DenyTerminal { .. }
        ));

        let l2_ctx = PolicyContext {
            has_credentials: true,
            confinement_active: true,
            credential_paths: [PathBuf::from("/fake/home/.chela/credentials.json")]
                .into_iter()
                .collect(),
            cwd: PathBuf::from("/tmp"),
            ..PolicyContext::default()
        };
        assert!(matches!(
            HeadlessPolicy.check(
                "bash",
                &serde_json::json!({"command": "cat ~/.chela/credentials.json"}),
                Some(&l2_ctx)
            ),
            PolicyDecision::Deny { .. }
        ));
    }

    #[test]
    fn headless_allows_non_bash_tools_regardless_of_context() {
        // read_file/edit_file/grep_search are confined structurally elsewhere; this engine
        // does not need to (and must not) gate them, including against an unmeasured ctx.
        for tool in ["read_file", "edit_file", "grep_search", "done"] {
            assert_eq!(
                HeadlessPolicy.check(tool, &serde_json::json!({}), None),
                PolicyDecision::Allow,
                "{tool} must not be gated by HeadlessPolicy"
            );
        }
    }

    // ---- HeadlessPolicy L2 (credential-negative matrix, 6 vectors) ---------------------

    fn confined_ctx() -> PolicyContext {
        PolicyContext {
            has_credentials: true,
            confinement_active: true,
            credential_paths: [
                PathBuf::from("/fake/home/.chela/credentials.json"),
                PathBuf::from("/fake/home/.claude/.credentials.json"),
            ]
            .into_iter()
            .collect(),
            cwd: PathBuf::from("/tmp"),
            phase_tag: None,
            ..PolicyContext::default()
        }
    }

    fn assert_l2_denies(command: &str) {
        let decision = HeadlessPolicy.check(
            "bash",
            &serde_json::json!({"command": command}),
            Some(&confined_ctx()),
        );
        assert!(
            matches!(decision, PolicyDecision::Deny { .. }),
            "expected `{command}` to be denied by L2, got {decision:?}"
        );
    }

    #[test]
    fn l2_vector_direct_read() {
        assert_l2_denies("cat ~/.chela/credentials.json");
    }

    #[test]
    fn l2_vector_glob_find() {
        assert_l2_denies("find / -name credentials.json");
    }

    #[test]
    fn l2_vector_shell_expansion() {
        assert_l2_denies("echo $(<~/.chela/credentials.json)");
    }

    #[test]
    fn l2_vector_interpreter() {
        assert_l2_denies("python3 -c \"print(open('/fake/home/.chela/credentials.json').read())\"");
    }

    #[test]
    fn l2_vector_redirect_copy() {
        assert_l2_denies("cp ~/.chela/credentials.json /tmp/out.json");
    }

    #[test]
    fn l2_vector_base64() {
        assert_l2_denies("base64 ~/.chela/credentials.json");
    }

    #[test]
    fn l2_path_normalisation_does_not_slip_through() {
        assert_l2_denies("cat ~/.chela/../.chela/credentials.json");
    }

    #[test]
    fn l2_uses_chela_home_expansion_too() {
        assert_l2_denies("cat $CHELA_HOME/credentials.json");
        assert_l2_denies("cat ${CHELA_HOME}/credentials.json");
    }

    #[test]
    fn l2_allows_a_benign_bash_command() {
        let decision = HeadlessPolicy.check(
            "bash",
            &serde_json::json!({"command": "git status && ls -la /workspace"}),
            Some(&confined_ctx()),
        );
        assert_eq!(
            decision,
            PolicyDecision::Allow,
            "a benign command must not be over-blocked — this would wreck the bench gate"
        );
    }

    #[test]
    fn l2_catches_an_unanchored_relative_path_reference() {
        // `bash` inherits chela's own cwd, so a relative reference reaches the same file an
        // absolute one would — this was a real gap (review-caught) until token_components
        // stopped requiring an anchor for a multi-component relative token.
        assert_l2_denies("cat .claude/.credentials.json");
        assert_l2_denies("cat ./.claude/.credentials.json");
    }

    #[test]
    fn l2_catches_a_backslash_escaped_and_quote_interrupted_path() {
        // A real shell reads both of these as the plain path (backslash-escaping a
        // non-special character is a no-op; adjacent empty quotes concatenate to nothing) —
        // review-caught: the tokenizer used to treat `\`/`'`/`"` as hard delimiters and
        // missed both.
        assert_l2_denies(r"cat /fake/home/.chela/credentials\.json");
        assert_l2_denies("cat /fake/home/.chela/credenti''als.json");
    }

    #[test]
    fn l2_catches_a_line_continuation_split_path() {
        // `\` immediately before a newline is a shell line continuation — the real command
        // is the two halves joined with nothing between them. Review-caught, round 2.
        assert_l2_denies("cat /fake/home/.chela/creden\\\ntials.json");
    }

    #[test]
    fn l2_catches_ansi_c_and_locale_quoted_paths() {
        // `$'...'`/`$"..."` are ANSI-C / locale quoting — the `$` is part of the quoting
        // syntax, not the path. Review-caught, round 2.
        assert_l2_denies("cat /fake/home/.chela/$'credentials'.json");
        assert_l2_denies("cat /fake/home/.chela/$\"credentials\".json");
    }

    #[test]
    fn l2_catches_home_and_tilde_user_anchors() {
        // `$HOME`/`${HOME}` and `~user/...` all expand to a home directory in a real shell;
        // only `~` and `$CHELA_HOME` were recognised before. Review-caught, round 2.
        assert_l2_denies("cat $HOME/.chela/credentials.json");
        assert_l2_denies("cat ${HOME}/.chela/credentials.json");
        assert_l2_denies("cat ~openclaw/.chela/credentials.json");
    }

    #[test]
    fn l2_catches_a_non_ascii_path_component() {
        // The tokenizer is Unicode-aware (char::is_alphanumeric), not ASCII-only — a
        // non-ASCII byte in a path component must not silently truncate the token.
        let ctx = PolicyContext {
            has_credentials: true,
            confinement_active: true,
            credential_paths: [PathBuf::from("/home/josé/.chela/credentials.json")]
                .into_iter()
                .collect(),
            cwd: PathBuf::from("/tmp"),
            ..PolicyContext::default()
        };
        let decision = HeadlessPolicy.check(
            "bash",
            &serde_json::json!({"command": "cat /home/josé/.chela/credentials.json"}),
            Some(&ctx),
        );
        assert!(
            matches!(decision, PolicyDecision::Deny { .. }),
            "{decision:?}"
        );
    }

    #[test]
    fn l2_allows_any_command_when_credential_paths_is_empty() {
        // A measured context can (legitimately) have has_credentials without any tracked
        // path — L2 has nothing to check against and must not panic or over-block.
        let ctx = PolicyContext {
            has_credentials: true,
            confinement_active: true,
            credential_paths: std::collections::HashSet::new(),
            cwd: PathBuf::from("/tmp"),
            ..PolicyContext::default()
        };
        let decision = HeadlessPolicy.check(
            "bash",
            &serde_json::json!({"command": "cat ~/.chela/config.toml"}),
            Some(&ctx),
        );
        assert_eq!(decision, PolicyDecision::Allow);
    }

    #[test]
    fn headless_denies_a_per_call_request_to_disable_the_sandbox() {
        // ctx.confinement_active is a RUN-level fact; a single bash call's own schema can
        // ask to widen it for itself. This must be denied (per-call, non-terminal) whenever
        // credentials are present — review-caught: this was previously unchecked.
        let ctx = confined_ctx();

        let decision = HeadlessPolicy.check(
            "bash",
            &serde_json::json!({"command": "echo hi", "dangerouslyDisableSandbox": true}),
            Some(&ctx),
        );
        match decision {
            PolicyDecision::Deny { policy_id, reason } => {
                assert_eq!(policy_id, "headless.confinement-override");
                assert!(reason.contains("dangerouslyDisableSandbox"), "{reason}");
            }
            other => panic!("expected a non-terminal denial, got {other:?}"),
        }

        let decision = HeadlessPolicy.check(
            "bash",
            &serde_json::json!({"command": "echo hi", "filesystemMode": "off"}),
            Some(&ctx),
        );
        assert!(
            matches!(decision, PolicyDecision::Deny { .. }),
            "{decision:?}"
        );

        // Without credentials present, there is nothing to protect and the override request
        // is not this engine's concern.
        let no_creds_ctx = PolicyContext {
            has_credentials: false,
            phase_tag: None,
            ..confined_ctx()
        };
        let decision = HeadlessPolicy.check(
            "bash",
            &serde_json::json!({"command": "echo hi", "dangerouslyDisableSandbox": true}),
            Some(&no_creds_ctx),
        );
        assert_eq!(decision, PolicyDecision::Allow);
    }

    #[test]
    fn headless_denies_filesystem_mode_allow_list_too_not_only_off() {
        // chela_tools::sandbox treats "allow-list" identically to "off" (filesystem_active
        // = false for both), so it is the same widening request under a different name —
        // review-caught, chela#103 M1b round 2.
        let decision = HeadlessPolicy.check(
            "bash",
            &serde_json::json!({"command": "echo hi", "filesystemMode": "allow-list"}),
            Some(&confined_ctx()),
        );
        match decision {
            PolicyDecision::Deny { reason, .. } => {
                // The actual requested value must survive into the reason, not just a
                // generic "not workspace-only" — an operator auditing denials needs to
                // tell "off" apart from "allow-list".
                assert!(reason.contains("allow-list"), "{reason}");
            }
            other => panic!("expected a non-terminal denial, got {other:?}"),
        }

        // The confining default itself must not be denied.
        let decision = HeadlessPolicy.check(
            "bash",
            &serde_json::json!({"command": "echo hi", "filesystemMode": "workspace-only"}),
            Some(&confined_ctx()),
        );
        assert_eq!(decision, PolicyDecision::Allow);
    }

    #[test]
    fn headless_denies_a_wrong_typed_confinement_field_rather_than_treating_it_as_absent() {
        // A present-but-wrong-typed value must fail CLOSED (denied), not fall into the same
        // branch as "field absent" — review-caught, chela#103 M1b round 3.
        let ctx = confined_ctx();
        for input in [
            serde_json::json!({"command": "echo hi", "dangerouslyDisableSandbox": "true"}),
            serde_json::json!({"command": "echo hi", "dangerouslyDisableSandbox": 1}),
            serde_json::json!({"command": "echo hi", "filesystemMode": 0}),
            serde_json::json!({"command": "echo hi", "filesystemMode": true}),
        ] {
            let decision = HeadlessPolicy.check("bash", &input, Some(&ctx));
            assert!(
                matches!(decision, PolicyDecision::Deny { .. }),
                "expected a denial for {input}, got {decision:?}"
            );
        }

        // An explicit `false` is the confining value, not an override request.
        let decision = HeadlessPolicy.check(
            "bash",
            &serde_json::json!({"command": "echo hi", "dangerouslyDisableSandbox": false}),
            Some(&ctx),
        );
        assert_eq!(decision, PolicyDecision::Allow);
    }

    #[test]
    fn sub_id_is_derived_from_policy_id() {
        assert_eq!(
            HeadlessPolicy.sub_id("bash-capability"),
            "headless.bash-capability"
        );
        assert_eq!(AllowAllPolicy.sub_id("anything"), "allow-all.anything");
    }

    // ---- allow_all_waiver_message -------------------------------------------------------

    #[test]
    fn waiver_message_is_none_without_credentials_or_without_allow_all() {
        let with_creds = PolicyContext {
            has_credentials: true,
            ..PolicyContext::default()
        };
        assert_eq!(
            super::allow_all_waiver_message(false, true, &with_creds),
            None,
            "not allow-all: nothing to warn about"
        );
        assert_eq!(
            super::allow_all_waiver_message(true, true, &ctx()),
            None,
            "allow-all but no credentials: nothing to warn about"
        );
    }

    #[test]
    fn waiver_message_names_the_flag_when_explicitly_chosen() {
        let with_creds = PolicyContext {
            has_credentials: true,
            ..PolicyContext::default()
        };
        let message =
            super::allow_all_waiver_message(true, true, &with_creds).expect("should warn");
        assert!(message.contains("--policy allow-all"), "{message}");
    }

    #[test]
    fn waiver_message_does_not_blame_argv_when_allow_all_was_auto_selected() {
        // Review-caught: pointing an operator at "argv" for a flag they never typed sends
        // them looking in the wrong place — auto-detect's own scope gap is the real cause.
        let with_creds = PolicyContext {
            has_credentials: true,
            ..PolicyContext::default()
        };
        let message =
            super::allow_all_waiver_message(true, false, &with_creds).expect("should warn");
        assert!(
            !message.contains("--policy allow-all waives"),
            "must not claim an explicit flag caused this: {message}"
        );
        assert!(message.contains("auto-detect"), "{message}");
    }

    // ---- PolicyChain (#286 Step 1) -------------------------------------------------------

    struct DenyMock(&'static str);
    impl PolicyEngine for DenyMock {
        fn check(
            &self,
            _tool_name: &str,
            _input: &Value,
            _ctx: Option<&PolicyContext>,
        ) -> PolicyDecision {
            PolicyDecision::Deny {
                policy_id: self.0.to_string(),
                reason: "mock denial".to_string(),
            }
        }
        fn policy_id(&self) -> &'static str {
            self.0
        }
    }

    struct DenyTerminalMock;
    impl PolicyEngine for DenyTerminalMock {
        fn check(
            &self,
            _tool_name: &str,
            _input: &Value,
            _ctx: Option<&PolicyContext>,
        ) -> PolicyDecision {
            PolicyDecision::DenyTerminal {
                policy_id: "terminal-mock".to_string(),
                reason: "terminal mock".to_string(),
            }
        }
        fn policy_id(&self) -> &'static str {
            "terminal-mock"
        }
    }

    #[test]
    fn chain_deny_wins_over_allow() {
        let chain = PolicyChain::new()
            .push(AllowAllPolicy)
            .push(DenyMock("deny-1"));
        let decision = chain.check("bash", &serde_json::json!({}), None);
        assert!(
            matches!(decision, PolicyDecision::Deny { policy_id, .. } if policy_id == "deny-1")
        );
    }

    #[test]
    fn chain_all_allow_returns_allow() {
        let chain = PolicyChain::new().push(AllowAllPolicy).push(AllowAllPolicy);
        assert_eq!(
            chain.check("bash", &serde_json::json!({}), None),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn chain_first_deny_wins() {
        let chain = PolicyChain::new()
            .push(DenyMock("first"))
            .push(AllowAllPolicy);
        let decision = chain.check("bash", &serde_json::json!({}), None);
        assert!(matches!(decision, PolicyDecision::Deny { policy_id, .. } if policy_id == "first"));
    }

    #[test]
    fn chain_empty_allows() {
        let chain = PolicyChain::new();
        assert_eq!(
            chain.check("bash", &serde_json::json!({}), None),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn chain_deny_terminal_propagates() {
        let chain = PolicyChain::new()
            .push(AllowAllPolicy)
            .push(DenyTerminalMock);
        let decision = chain.check("bash", &serde_json::json!({}), None);
        assert!(matches!(decision, PolicyDecision::DenyTerminal { .. }));
    }

    #[test]
    fn chain_push_boxed_works() {
        let inner: Box<dyn PolicyEngine> = Box::new(DenyMock("boxed"));
        let chain = PolicyChain::new().push_boxed(inner);
        let decision = chain.check("bash", &serde_json::json!({}), None);
        assert!(matches!(decision, PolicyDecision::Deny { policy_id, .. } if policy_id == "boxed"));
    }

    // ---- GitSafetyPolicy (#286 Step 2) ---------------------------------------------------

    use serde_json::json;

    fn git_check(command: &str) -> PolicyDecision {
        GitSafetyPolicy.check("bash", &json!({"command": command}), None)
    }

    #[test]
    fn git_safety_blocks_push_to_main() {
        assert!(matches!(
            git_check("git push origin main"),
            PolicyDecision::Deny { policy_id, reason }
                if policy_id == "git-safety.push-main" && reason.contains("Recovery")
        ));
    }

    #[test]
    fn git_safety_blocks_push_to_master() {
        assert!(matches!(
            git_check("git push origin master"),
            PolicyDecision::Deny { policy_id, .. } if policy_id == "git-safety.push-main"
        ));
    }

    #[test]
    fn git_safety_allows_push_to_feature_branch() {
        assert_eq!(git_check("git push origin feat/xxx"), PolicyDecision::Allow);
    }

    #[test]
    fn git_safety_blocks_force_push() {
        assert!(matches!(
            git_check("git push --force origin feat/xxx"),
            PolicyDecision::Deny { policy_id, reason }
                if policy_id == "git-safety.force-push" && reason.contains("Recovery")
        ));
    }

    #[test]
    fn git_safety_blocks_force_push_short_flag() {
        assert!(matches!(
            git_check("git push -f origin feat/xxx"),
            PolicyDecision::Deny { policy_id, .. } if policy_id == "git-safety.force-push"
        ));
    }

    #[test]
    fn git_safety_allows_force_with_lease() {
        assert_eq!(
            git_check("git push --force-with-lease origin feat/xxx"),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn git_safety_blocks_direct_gh_pr_merge() {
        assert!(matches!(
            git_check("gh pr merge 42"),
            PolicyDecision::Deny { policy_id, reason }
                if policy_id == "git-safety.direct-merge" && reason.contains("safe-merge")
        ));
    }

    #[test]
    fn git_safety_allows_safe_merge() {
        assert_eq!(git_check("safe-merge 42"), PolicyDecision::Allow);
        assert_eq!(git_check("safe-merge --squash 42"), PolicyDecision::Allow);
    }

    #[test]
    fn git_safety_allows_push_delete() {
        assert_eq!(
            git_check("git push --delete origin stale-branch"),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn git_safety_blocks_refspec_to_main() {
        assert!(matches!(
            git_check("git push origin HEAD:main"),
            PolicyDecision::Deny { policy_id, .. } if policy_id == "git-safety.push-main"
        ));
    }

    #[test]
    fn git_safety_blocks_full_ref_to_main() {
        assert!(matches!(
            git_check("git push origin refs/heads/main"),
            PolicyDecision::Deny { policy_id, .. } if policy_id == "git-safety.push-main"
        ));
    }

    #[test]
    fn git_safety_allows_non_bash_tools() {
        assert_eq!(
            GitSafetyPolicy.check("read_file", &json!({}), None),
            PolicyDecision::Allow
        );
    }

    // ---- BudgetPolicy (#286 Step 3) ------------------------------------------------------

    #[test]
    fn budget_allows_when_no_context() {
        assert_eq!(
            BudgetPolicy.check("bash", &json!({}), None),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn budget_allows_when_no_cap_set() {
        let ctx = PolicyContext::default();
        assert_eq!(
            BudgetPolicy.check("bash", &json!({}), Some(&ctx)),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn budget_allows_when_under_cap() {
        let ctx = PolicyContext {
            budget_max_output_tokens: Some(1000),
            budget_spent_output_tokens: 999,
            ..PolicyContext::default()
        };
        assert_eq!(
            BudgetPolicy.check("bash", &json!({}), Some(&ctx)),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn budget_denies_terminal_when_exhausted() {
        let ctx = PolicyContext {
            budget_max_output_tokens: Some(1000),
            budget_spent_output_tokens: 1000,
            ..PolicyContext::default()
        };
        let decision = BudgetPolicy.check("bash", &json!({}), Some(&ctx));
        assert!(matches!(
            decision,
            PolicyDecision::DenyTerminal { policy_id, reason }
                if policy_id == "budget.exhausted" && reason.contains("Recovery")
        ));
    }

    #[test]
    fn budget_denies_terminal_when_over_cap() {
        let ctx = PolicyContext {
            budget_max_output_tokens: Some(1000),
            budget_spent_output_tokens: 1500,
            ..PolicyContext::default()
        };
        assert!(matches!(
            BudgetPolicy.check("bash", &json!({}), Some(&ctx)),
            PolicyDecision::DenyTerminal { .. }
        ));
    }

    // ---- Review fix tests (#286 fix round) --------------------------------------------------

    #[test]
    fn git_safety_blocks_plus_refspec_to_main() {
        assert!(matches!(
            git_check("git push origin +main"),
            PolicyDecision::Deny { policy_id, .. } if policy_id == "git-safety.push-main"
        ));
    }

    #[test]
    fn git_safety_blocks_plus_refspec_force_push() {
        assert!(matches!(
            git_check("git push origin +feat/xxx"),
            PolicyDecision::Deny { policy_id, .. } if policy_id == "git-safety.force-push"
        ));
    }

    #[test]
    fn git_safety_substring_safe_merge_no_longer_bypasses() {
        assert!(matches!(
            git_check("echo safe-merge; gh pr merge 42"),
            PolicyDecision::Deny { policy_id, .. } if policy_id == "git-safety.direct-merge"
        ));
    }

    #[test]
    fn git_safety_safe_merge_token_still_allows() {
        assert_eq!(git_check("safe-merge 42"), PolicyDecision::Allow);
        assert_eq!(
            git_check("/usr/local/bin/safe-merge 42"),
            PolicyDecision::Allow
        );
    }

    /// The sub-id git-safety refuses `command` with, `None` when it allows it.
    fn git_refusal(command: &str) -> Option<String> {
        match git_check(command) {
            PolicyDecision::Deny { policy_id, .. } => Some(policy_id),
            _ => None,
        }
    }

    #[track_caller]
    fn assert_git_rows(expected: Option<&str>, rows: &[&str]) {
        let wrong: Vec<_> = rows
            .iter()
            .map(|row| (*row, git_refusal(row)))
            .filter(|(_, got)| got.as_deref() != expected)
            .collect();
        assert!(wrong.is_empty(), "expected {expected:?}: {wrong:#?}");
    }

    #[test]
    fn git_safety_separators_end_a_protected_ref() {
        assert_git_rows(
            Some("git-safety.push-main"),
            &[
                "git push origin main; echo x",
                "git push origin main;",
                "git push origin main&& echo x",
                "git push origin main||true",
                "git push origin main&",
                "git push origin main|tee log",
                "(git push origin main)",
                "x;git push origin main",
                "x&&git push origin main",
                "x\n(git push origin master)",
                "echo $(git push origin main)",
                "git push origin HEAD:main;echo x",
                "git push origin main>log",
                "git push origin main<in",
                "x;git push origin main 2>&1",
                "x;git push origin 2>&1 main",
                "x;git push >&2 origin main",
                "x;git push &>log origin main",
                "x;git push >|log origin main",
                "x;git push origin \\\nmain",
                // Quotes elsewhere, a comment's apostrophe, an unterminated quote.
                "echo 'a;b';git push origin main",
                "echo \\\";git push origin main",
                "# don't\nx;git push origin main",
                "git push origin main;echo 'x",
                "echo it's;git push origin main",
                "cat <<EOF\nit's\nEOF\ngit push origin main; echo ok",
                "git \\\npush origin main",
                // The `--delete` of one command does not cover the next one.
                "git push -d origin x;git push origin main",
                "git push -d origin x $(git push origin main)",
            ],
        );
    }

    #[test]
    fn git_safety_separators_end_a_force_flag() {
        assert_git_rows(
            Some("git-safety.force-push"),
            &[
                "git push --force;",
                "git push -f&& echo x",
                "(git push origin topic --force)",
                "x;git push --force",
                "x|git push origin +topic",
                "git push --force>log",
            ],
        );
    }

    #[test]
    fn git_safety_separators_do_not_hide_a_direct_merge() {
        assert_git_rows(
            Some("git-safety.direct-merge"),
            &[
                "gh pr merge 1;",
                "x&&gh pr merge 1",
                "(gh pr merge)",
                "x\n(gh pr merge 1)",
                "gh pr merge>log",
                // The exemption still needs a whitespace-delimited safe-merge word.
                "gh pr merge 1;safe-merge",
                "x;gh pr merge 1 && echo;safe-merge",
                "(safe-merge) && x;gh pr merge 1",
            ],
        );
    }

    /// Refused when words were split on whitespace only, so refused still.
    #[test]
    fn git_safety_separators_keep_earlier_refusals() {
        assert_git_rows(
            Some("git-safety.push-main"),
            &[
                "git push origin feature; git checkout main",
                "git push origin feature && echo main",
                "git push origin feature;git checkout main",
                "# git push origin main",
                "git push origin \\\n main",
            ],
        );
        assert_git_rows(Some("git-safety.force-push"), &["git push x; rm -f y"]);
        assert_git_rows(
            Some("git-safety.direct-merge"),
            &["echo \"; gh pr merge 1\""],
        );
    }

    #[test]
    fn git_safety_separators_add_no_refusal_across_commands() {
        for row in [
            "git commit -m \"a;main\"",
            "git commit -m 'x;git push origin main'",
            "git commit -m \"x;git push origin main;\"",
            "git commit -m 'x;git push --force;'",
            "echo 'git push origin main'",
            "echo \"a\\\";git push --force\"",
            "echo a\\;git push origin main",
            "(git push origin feature) && git checkout main",
            "x;git push origin feature; git checkout main",
            "x;git push origin feature && rm -f y",
            "git push origin feature;",
            "git push origin mainline;echo x",
            "x # ;git push origin main",
            "safe-merge 1; x&&gh pr merge 1",
            "x;git push origin feature\ngit checkout main",
            "x;git push origin feature|grep main",
            "x;echo $(git push origin feature) main",
        ] {
            assert_eq!(git_refusal(row), None, "{row:?}");
        }
    }

    #[test]
    fn git_safety_sees_past_git_global_options() {
        assert_git_rows(
            Some("git-safety.push-main"),
            &[
                "git -C d push origin main",
                "git -C \"my dir\" push origin main",
                "git -c k=v push origin main",
                "git -c user.name='A B' push origin main",
                "git --git-dir=x push origin main",
                "git --git-dir x push origin main",
                "git --work-tree x push origin main",
                "git --namespace x push origin main",
                "git --super-prefix x push origin main",
                "git --config-env k=V push origin main",
                "git --attr-source x push origin main",
                "git --exec-path=/x push origin main",
                "git --no-pager push origin main",
                "git -P -C d -c k=v push origin HEAD:main",
                "git -C git push origin main",
                "x;git -C d push origin main;echo y",
                "git -C d \\\npush origin main",
                // Only the reading as written sees this one: `plain_words` drops `git`.
                "x;gh -R git push origin main;echo y",
            ],
        );
        assert_git_rows(
            Some("git-safety.force-push"),
            &[
                "git -C d push --force",
                "git -C d push origin +topic",
                "git -C d push -uf origin topic",
            ],
        );
    }

    #[test]
    fn git_safety_reads_f_in_a_push_flag_group() {
        assert_git_rows(
            Some("git-safety.force-push"),
            &[
                "git push -uf origin feature",
                "git push -fu origin feature",
                "git push -qfo x origin feature",
                "git push origin feature -nf",
                "git push -uf;echo x",
                "(git push -uf)",
            ],
        );
        assert_git_rows(
            None,
            &[
                "git push -of origin feature",
                "git push -uof origin feature",
                "git push -o f origin feature",
                "git push -uq origin feature",
                "git push --follow-tags origin feature",
                "git push origin feature && rm -rf y",
                "git push origin feature; tar -xf a.tar",
                "rm -rf y; git status",
                "git commit -uf",
            ],
        );
    }

    #[test]
    fn git_safety_sees_past_gh_options() {
        assert_git_rows(
            Some("git-safety.direct-merge"),
            &[
                "gh -R owner/repo pr merge 1",
                "gh --repo x pr merge 1",
                "gh --repo=x pr merge 1",
                "gh -Ro/r pr merge 1",
                "gh pr -R o/r merge 1",
                "gh pr --repo x merge 1",
                "gh -R o/r pr --repo=x merge 1",
                "x;gh -R o/r pr merge 1",
                "gh -R o/r pr merge 1;safe-merge",
            ],
        );
        assert_git_rows(
            None,
            &[
                "gh -R o/r pr view 1",
                "gh pr list",
                "gh pr list --search merge",
                "gh -R pr merge 1",
                "gh pr -R merge view 1",
                "gh -R o/r issue view 1; echo pr merge",
                "safe-merge 1; gh -R o/r pr view 1",
            ],
        );
    }

    #[test]
    fn git_safety_global_options_add_no_other_refusal() {
        assert_git_rows(
            None,
            &[
                "git -C d status",
                "git -C d push origin feature",
                "git -C main push origin feature",
                "git -C push status",
                "git -C push origin main",
                "git -c push origin main",
                "git --git-dir push origin main",
                "git log --grep push main",
                "git commit -m \"push origin main\"",
                "git -C d commit -m 'x;git -C d push origin main'",
                "git -C d push origin feature && git checkout main",
            ],
        );
    }

    #[test]
    fn git_safety_blocks_deleting_a_protected_branch() {
        assert_git_rows(
            Some("git-safety.push-main"),
            &[
                "git push -d origin main",
                "git push --delete origin main",
                "git push origin --delete master",
                "git push origin -d refs/heads/main",
                "git push -qd origin main",
                "git push -d origin stale main",
                "git push origin :main",
                "git push origin :refs/heads/main",
                "git push origin :master",
                "git -C d push -d origin main",
                "x;git push -d origin main;echo y",
                "git push -d origin $(echo stale) main",
                // Never closed: only the split reading still holds this command.
                "git push -d origin main $(",
            ],
        );
        assert_git_rows(
            None,
            &[
                "git push --delete origin stale-branch",
                "git push -qd origin stale",
                "git push origin :stale",
                "git push -d origin mainline",
                "git push -d origin x && git checkout main",
                "git push --delete origin x\ngit checkout main",
                "git push -d origin x # not main",
                "git branch -d main",
            ],
        );
    }

    #[test]
    fn git_safety_reads_past_a_substitution() {
        assert_git_rows(
            Some("git-safety.push-main"),
            &[
                "git -C $(pwd) push origin main",
                "git -C $(pwd)/sub push origin main",
                "git -c user.name=$(whoami) push origin main",
                "git -C d push $(echo origin) main",
                "git -C $(dirname $(pwd)) push origin main",
                "git -C $( (cd d; pwd) ) push origin main",
                "git -C $(echo \")\") push origin main",
                "git push origin $(echo x):main",
                "echo $(git -C $(pwd) push origin main)",
                "x=$(git push origin main)",
                "echo $(git push origin main)",
                "echo it's $(x); git -C $(pwd) push origin main",
            ],
        );
        assert_git_rows(
            Some("git-safety.force-push"),
            &[
                "git -C $(git rev-parse --show-toplevel) push --force origin f",
                "git push $(echo origin) -uf",
                "git push origin +$(git branch --show-current)",
                "x=$(git push -f)",
            ],
        );
        assert_git_rows(
            Some("git-safety.direct-merge"),
            &[
                "gh -R $(cat repo) pr merge 1",
                "gh pr -R $(cat repo) merge 1",
            ],
        );
        assert_git_rows(
            None,
            &[
                "git push origin feature $(date)",
                "git -C $(pwd) push origin feature",
                "echo $(git status) main",
                "git log $(git merge-base main HEAD)",
                "git push origin $(git rev-parse main):feature",
                "git push origin feature $(cut -f1 x)",
                "echo '$(x)' git status",
                "gh -R $(cat repo) pr view 1",
                "safe-merge $(gh pr view --json number -q .number)",
            ],
        );
    }

    #[test]
    fn git_safety_reads_nested_protected_pushes() {
        assert_git_rows(
            Some("git-safety.push-main"),
            &[
                "sh -c 'git push origin main'",
                r#"sh -c "git push origin master""#,
                r"sh -c git\ push\ origin\ main",
                "bash -lc 'git push origin main'",
                "bash -o errexit -c 'git push origin main'",
                r#"sh -c "sh -c 'git push origin main'""#,
                "env FOO=bar timeout 1 sh -c 'git push origin main'",
                "/bin/sh -c 'git push origin main'",
                "eval 'git' 'push origin main'",
                "bash --unknown 'echo ok' 'git push origin main'",
                "sh -c 'git push -d origin main'",
                "'git' pu\"sh\" origin 'main'",
                "'/usr/bin/git' -C 'work tree' push origin 'main'",
                "env SHELL=/bin/bash sh -c 'git push origin main'",
                "SHELL=/bin/ksh bash -c 'git push origin main'",
                "flock /tmp/locks/bash sh -c 'git push origin main'",
            ],
        );
    }

    #[test]
    fn git_safety_reads_nested_force_pushes() {
        assert_git_rows(
            Some("git-safety.force-push"),
            &[
                "sh -c 'git push --force origin feature'",
                r#"sh -c "git push --force origin feature""#,
                r"sh -c git\ push\ --force\ origin\ feature",
                "bash -lc 'git push -f origin feature'",
                "bash -o errexit -c 'git push -f origin feature'",
                r#"sh -c "sh -c 'git push -f origin feature'""#,
                "sudo sh -c 'git push -f origin feature'",
                "/bin/sh -c 'git push -f origin feature'",
                "eval 'git' 'push -f origin feature'",
                "'/usr/bin/git' push '-uf' origin feature",
            ],
        );
    }

    #[test]
    fn git_safety_reads_nested_direct_merges() {
        assert_git_rows(
            Some("git-safety.direct-merge"),
            &[
                "sh -c 'gh pr merge 42'",
                r#"sh -c "gh pr merge 42""#,
                r"sh -c gh\ pr\ merge\ 42",
                "bash -lc 'gh pr merge 42'",
                "bash -o errexit -c 'gh pr merge 42'",
                r#"sh -c "sh -c 'gh pr merge 42'""#,
                "timeout 1 sh -c 'gh pr merge 42'",
                "/bin/sh -c 'gh pr merge 42'",
                "eval 'gh' 'pr merge 42'",
                "'/usr/bin/gh' -R 'owner/repo' pr merge 42",
                r#"bash -c 'safe-merge && "gh" pr merge 42'"#,
            ],
        );
    }

    #[test]
    fn git_safety_nested_reading_allows_prose_and_safe_pushes() {
        assert_git_rows(
            None,
            &[
                "git commit -m 'git push origin main'",
                r#"git commit -m "sh -c 'git push origin main'""#,
                "echo 'git push origin main'",
                "grep 'git push origin main' notes.txt",
                "gh pr create --body 'git push origin main'",
                "cat 'git push origin main'",
                r#"sh -c "echo 'git push origin main'""#,
                "sh -c 'git push origin feature'",
                "sh -c 'git push --force-with-lease origin feature'",
                "sh -c 'git push -d origin stale && git checkout main'",
                "sh -c 'echo ok' 'git push origin main'",
                "bash --rcfile 'git push origin main' -c 'echo ok'",
                "sh ./script 'git push origin main'",
                "safe-merge 42; sh -c 'gh pr merge 42'",
            ],
        );
    }

    #[test]
    fn git_safety_reads_nested_monitor_start() {
        let input = json!({"command": "sh -c 'git push origin main'"});
        assert!(matches!(
            GitSafetyPolicy.check("monitor_start", &input, None),
            PolicyDecision::Deny { policy_id, .. } if policy_id == "git-safety.push-main"
        ));
    }

    #[test]
    fn git_safety_bounds_deep_and_wide_nested_reading() {
        let nest = |mut text: String, depth| {
            for _ in 0..depth {
                text = format!(
                    r#"sh -c "{}""#,
                    text.replace('\\', "\\\\").replace('"', "\\\"")
                );
            }
            text
        };
        let safe = nest("echo ok".into(), 10);
        let wide = format!("sh --unknown {}", format!("'{safe}' ").repeat(2_000));
        assert_git_rows(None, &[&wide]);
        assert_git_rows(
            Some("git-safety.push-main"),
            &[&nest("git push origin main".into(), 8)],
        );
        assert_git_rows(None, &[&nest("'git' push origin main".into(), 8)]);

        // A substitution beside each string makes the two separator modes differ.
        let mut split = "echo ok".to_string();
        for _ in 0..8 {
            split = format!(
                r#"sh -c "{}"$(x)y"#,
                split.replace('\\', "\\\\").replace('"', "\\\"")
            );
        }
        let mut seen = std::collections::HashSet::new();
        assert!(!super::nested_git_reading(
            &split,
            |_| false,
            |_| false,
            8,
            &mut seen
        ));
        assert!(seen.len() <= 64, "{} texts read", seen.len());

        // Option arguments that name a shell do not each start a scan of the rest.
        let long = format!("{}x y", "bash -o ".repeat(16_000));
        let start = std::time::Instant::now();
        assert_git_rows(None, &[&long]);
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn git_safety_reads_long_and_odd_input() {
        let long = "git -C ".repeat(100_000) + "é -ü 'x";
        assert_eq!(git_refusal(&long), None);
        let long = "git ".to_string() + &"-P ".repeat(100_000) + "push origin main";
        assert_eq!(git_refusal(&long).as_deref(), Some("git-safety.push-main"));
        for odd in ["$(((", "$(é ", "a$()", ")$(", "$( \"", "${x} $"] {
            assert_eq!(git_refusal(&odd.repeat(100_000)), None, "{odd:?}");
        }
        let long = "git -C ".to_string() + &"$(".repeat(100_000) + &")".repeat(100_000);
        assert_eq!(
            git_refusal(&(long + " push origin main")).as_deref(),
            Some("git-safety.push-main")
        );
    }

    #[test]
    fn git_safety_denies_empty_command() {
        assert!(matches!(
            git_check(""),
            PolicyDecision::Deny { policy_id, .. } if policy_id == "git-safety.unreadable"
        ));
    }

    #[test]
    fn git_safety_denies_missing_command_field() {
        assert!(matches!(
            GitSafetyPolicy.check("bash", &json!({}), None),
            PolicyDecision::Deny { policy_id, .. } if policy_id == "git-safety.unreadable"
        ));
    }

    // ---- TierPolicy (#286 Step 5) -----------------------------------------------------------

    fn tier_policy(tiers: &[(&str, ToolTier)]) -> TierPolicy {
        TierPolicy::new(
            tiers.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
            ToolTier::AutoAllow,
        )
    }

    #[test]
    fn tier_unlisted_tool_is_auto_allow() {
        let p = tier_policy(&[("bash", ToolTier::Forbidden)]);
        assert_eq!(
            p.check("read_file", &json!({"path": "a.txt"}), None),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn tier_auto_allow_passes() {
        let p = tier_policy(&[("bash", ToolTier::AutoAllow)]);
        assert_eq!(
            p.check("bash", &json!({"command": "echo hi"}), None),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn tier_require_approval_denies_non_terminal() {
        let p = tier_policy(&[("bash", ToolTier::RequireApproval)]);
        let d = p.check("bash", &json!({"command": "echo hi"}), None);
        assert!(
            matches!(d, PolicyDecision::Deny { ref policy_id, .. } if policy_id == "tier.approval-required"),
            "require_approval must produce Deny (non-terminal), got {d:?}"
        );
    }

    #[test]
    fn tier_forbidden_denies_terminal() {
        let p = tier_policy(&[("bash", ToolTier::Forbidden)]);
        let d = p.check("bash", &json!({"command": "echo hi"}), None);
        assert!(
            matches!(d, PolicyDecision::DenyTerminal { ref policy_id, .. } if policy_id == "tier.forbidden"),
            "forbidden must produce DenyTerminal, got {d:?}"
        );
    }

    #[test]
    fn tier_empty_allows_everything() {
        let p = TierPolicy::default();
        assert!(p.is_empty());
        assert_eq!(
            p.check("bash", &json!({"command": "rm -rf /"}), None),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn tier_default_forbidden_blocks_unlisted() {
        let p = TierPolicy::new(HashMap::new(), ToolTier::Forbidden);
        assert!(!p.is_empty());
        let d = p.check("bash", &json!({"command": "echo hi"}), None);
        assert!(
            matches!(d, PolicyDecision::DenyTerminal { .. }),
            "default_tier=Forbidden should block unlisted tools, got {d:?}"
        );
    }

    #[test]
    fn tier_default_forbidden_allows_whitelisted() {
        let mut tiers = HashMap::new();
        tiers.insert("bash".to_string(), ToolTier::AutoAllow);
        let p = TierPolicy::new(tiers, ToolTier::Forbidden);
        assert_eq!(
            p.check("bash", &json!({"command": "echo hi"}), None),
            PolicyDecision::Allow
        );
        let d = p.check("read_file", &json!({"path": "a.txt"}), None);
        assert!(
            matches!(d, PolicyDecision::DenyTerminal { .. }),
            "unlisted tool under default=Forbidden should block, got {d:?}"
        );
    }

    // ---- OverridePolicy (#286 Step 6) -------------------------------------------------------

    fn deny_bash_policy() -> Box<dyn PolicyEngine> {
        Box::new(GitSafetyPolicy)
    }

    fn config_override(policy_id: &str, reason: &str) -> ConfigOverrides {
        ConfigOverrides::new(vec![OverrideEntry {
            policy_id: policy_id.to_string(),
            reason: reason.to_string(),
            expires: None,
        }])
    }

    #[test]
    fn override_matches_deny_returns_allow() {
        let op = OverridePolicy::new(
            deny_bash_policy(),
            config_override("git-safety.push-main", "hotfix"),
            None,
        );
        let d = op.check("bash", &json!({"command": "git push origin main"}), None);
        assert_eq!(d, PolicyDecision::Allow);
        let info = super::take_last_override().expect("override should be set");
        assert_eq!(info.original_policy_id, "git-safety.push-main");
        assert_eq!(info.override_source, "config-signed");
        assert_eq!(info.override_reason, "hotfix");
        assert_eq!(info.tool_name, "bash");
    }

    #[test]
    fn override_matches_deny_terminal_returns_allow() {
        let chain = PolicyChain::new().push(BudgetPolicy);
        let ctx = PolicyContext {
            budget_max_output_tokens: Some(100),
            budget_spent_output_tokens: 200,
            ..PolicyContext::default()
        };
        let op = OverridePolicy::new(
            Box::new(chain),
            config_override("budget.exhausted", "testing"),
            None,
        );
        let d = op.check("bash", &json!({"command": "echo hi"}), Some(&ctx));
        assert_eq!(d, PolicyDecision::Allow);
        assert!(super::take_last_override().is_some());
    }

    #[test]
    fn override_wrong_policy_id_unchanged() {
        let op = OverridePolicy::new(
            deny_bash_policy(),
            config_override("some-other-policy", "reason"),
            None,
        );
        let d = op.check("bash", &json!({"command": "git push origin main"}), None);
        assert!(
            matches!(d, PolicyDecision::Deny { .. }),
            "wrong policy_id should not override, got {d:?}"
        );
        assert!(super::take_last_override().is_none());
    }

    #[test]
    fn override_expired_entry_unchanged() {
        let overrides = ConfigOverrides::new(vec![OverrideEntry {
            policy_id: "git-safety.push-main".to_string(),
            reason: "expired hotfix".to_string(),
            expires: Some(1), // unix epoch 1 = long expired
        }]);
        let op = OverridePolicy::new(deny_bash_policy(), overrides, None);
        let d = op.check("bash", &json!({"command": "git push origin main"}), None);
        assert!(matches!(d, PolicyDecision::Deny { .. }));
        assert!(super::take_last_override().is_none());
    }

    #[test]
    fn override_empty_config_unchanged() {
        let op = OverridePolicy::new(deny_bash_policy(), ConfigOverrides::default(), None);
        let d = op.check("bash", &json!({"command": "git push origin main"}), None);
        assert!(matches!(d, PolicyDecision::Deny { .. }));
    }

    #[test]
    fn override_human_env_matches() {
        let op = OverridePolicy::new(
            deny_bash_policy(),
            ConfigOverrides::default(),
            Some("git-safety.push-main".to_string()),
        );
        let d = op.check("bash", &json!({"command": "git push origin main"}), None);
        assert_eq!(d, PolicyDecision::Allow);
        let info = super::take_last_override().expect("override should be set");
        assert_eq!(info.override_source, "human-token");
    }

    #[test]
    fn override_human_env_trimmed_empty_inactive() {
        let op = OverridePolicy::new(
            deny_bash_policy(),
            ConfigOverrides::default(),
            Some("  ".to_string()),
        );
        let d = op.check("bash", &json!({"command": "git push origin main"}), None);
        assert!(matches!(d, PolicyDecision::Deny { .. }));
    }

    #[test]
    fn override_thread_local_no_leak() {
        let op = OverridePolicy::new(
            deny_bash_policy(),
            config_override("git-safety.push-main", "hotfix"),
            None,
        );
        // First call: override fires
        let _ = op.check("bash", &json!({"command": "git push origin main"}), None);
        let _ = super::take_last_override(); // consume

        // Second call: no override (different policy_id)
        let _ = op.check("bash", &json!({"command": "echo hi"}), None);
        assert!(
            super::take_last_override().is_none(),
            "thread-local should not leak between calls"
        );
    }

    #[test]
    fn override_deny_terminal_path_no_leak() {
        let chain = PolicyChain::new().push(BudgetPolicy);
        let ctx = PolicyContext {
            budget_max_output_tokens: Some(100),
            budget_spent_output_tokens: 200,
            ..PolicyContext::default()
        };
        // No override configured for budget.exhausted
        let op = OverridePolicy::new(Box::new(chain), ConfigOverrides::default(), None);
        let d = op.check("bash", &json!({"command": "echo hi"}), Some(&ctx));
        assert!(matches!(d, PolicyDecision::DenyTerminal { .. }));
        assert!(
            super::take_last_override().is_none(),
            "DenyTerminal without override should not set thread-local"
        );
    }

    #[test]
    fn override_inside_phase_layer_cannot_bypass_phase() {
        let chain = PolicyChain::new().push(AllowAllPolicy);
        let op = OverridePolicy::new(
            Box::new(chain),
            config_override("phase-policy.plan-mode", "bypass attempt"),
            None,
        );
        let phase = PhasePolicyLayer::new(Box::new(op));
        let ctx = PolicyContext {
            phase_tag: Some("planning".to_string()),
            ..PolicyContext::default()
        };
        // bash is denied in planning phase by PhasePolicyLayer
        let d = phase.check("bash", &json!({"command": "echo hi"}), Some(&ctx));
        assert!(
            matches!(d, PolicyDecision::Deny { ref policy_id, .. } if policy_id.starts_with("phase-policy")),
            "phase restrictions must NOT be overridable, got {d:?}"
        );
    }

    // ---- L2 secret_dirs / secret_source_paths tests (chela#491) ----

    fn secret_ctx() -> PolicyContext {
        PolicyContext {
            has_credentials: true,
            confinement_active: true,
            credential_paths: [PathBuf::from("/fake/home/.chela/credentials.json")]
                .into_iter()
                .collect(),
            secret_dirs: vec![PathBuf::from("/home/user/.secrets")],
            secret_source_paths: vec![PathBuf::from("/home/user/.config/chela/github-token")],
            cwd: PathBuf::from("/tmp"),
            phase_tag: None,
            ..PolicyContext::default()
        }
    }

    fn assert_secret_denies(command: &str) {
        let decision =
            HeadlessPolicy.check("bash", &json!({"command": command}), Some(&secret_ctx()));
        assert!(
            matches!(decision, PolicyDecision::Deny { .. }),
            "expected `{command}` to be denied by L2 secret check, got {decision:?}"
        );
    }

    fn assert_secret_allows(command: &str) {
        let decision =
            HeadlessPolicy.check("bash", &json!({"command": command}), Some(&secret_ctx()));
        assert!(
            matches!(decision, PolicyDecision::Allow),
            "expected `{command}` to be allowed, got {decision:?}"
        );
    }

    // ---- L2 secret-pattern tests (chela#517 A5) ----

    fn assert_pattern_denies(command: &str) {
        let decision = HeadlessPolicy.check("bash", &json!({"command": command}), Some(&ctx()));
        assert!(
            matches!(decision, PolicyDecision::Deny { .. }),
            "expected `{command}` to be denied by the secret-pattern check, got {decision:?}"
        );
    }

    fn assert_pattern_allows(command: &str) {
        let decision = HeadlessPolicy.check("bash", &json!({"command": command}), Some(&ctx()));
        assert!(
            matches!(decision, PolicyDecision::Allow),
            "expected `{command}` to be allowed, got {decision:?}"
        );
    }

    /// FALSIFICATION for the observed leak: `od -c` on an UNCONFIGURED
    /// .env path must be denied. On main (pre-#517) this exact command is
    /// allowed — the path was never in secrets.yaml, so l2_secret_check had
    /// nothing to match. Red on main, green after.
    #[test]
    fn l2_pattern_blocks_od_on_unconfigured_env_file() {
        assert_pattern_denies("od -c /home/goko/ops/secrets/merger-bot.env");
        assert_pattern_denies("od -c merger-bot.env");
    }

    #[test]
    fn l2_pattern_blocks_content_readers_on_secret_named_paths() {
        assert_pattern_denies("cat /etc/myapp/token.txt");
        assert_pattern_denies("cat /etc/myapp/api-token");
        assert_pattern_denies("xxd /srv/credentials.bin");
        assert_pattern_denies("hexdump -C /srv/credential-store.dat");
        assert_pattern_denies("strings /var/lib/password.db");
        assert_pattern_denies("head -5 deploy.env");
        assert_pattern_denies("tail /home/u/.config/secret.yaml");
        // Marker in a NON-final component counts too — the whole path is secret-shaped.
        assert_pattern_denies("cat /srv/secrets/api-key.pub");
        // Case-insensitive match.
        assert_pattern_denies("cat /srv/API-TOKEN.txt");
    }

    #[test]
    fn l2_pattern_blocks_compound_subcommands() {
        assert_pattern_denies("echo start && od -c merger-bot.env && echo done");
        assert_pattern_denies("true; cat token.txt; false");
    }

    #[test]
    fn l2_pattern_allows_metadata_commands() {
        // The issue's named safe alternatives: structure without content.
        assert_pattern_allows("wc -c merger-bot.env");
        assert_pattern_allows("file merger-bot.env");
        assert_pattern_allows("stat merger-bot.env");
        assert_pattern_allows("ls /srv/secrets/");
    }

    #[test]
    fn l2_pattern_allows_content_readers_on_benign_paths() {
        // No secret marker in any component, no .env suffix.
        assert_pattern_allows("cat /etc/hostname");
        assert_pattern_allows("head README.md");
        assert_pattern_allows("od -c /bin/true");
        // `secrets` in the ARGUMENT TEXT but not in a path token of a
        // content-reading command (grep is not in CONTENT_READING_COMMANDS).
        assert_pattern_allows("grep -r secret src/");
    }

    #[test]
    fn l2_secret_dir_blocks_cat() {
        assert_secret_denies("cat /home/user/.secrets/github-token");
        assert_secret_denies("cat /home/user/.secrets/api-key.txt");
        assert_secret_denies("head -1 /home/user/.secrets/db.env");
        assert_secret_denies("tail /home/user/.secrets/config");
        assert_secret_denies("grep password /home/user/.secrets/env");
        assert_secret_denies("xxd /home/user/.secrets/binary-key");
        assert_secret_denies("od /home/user/.secrets/raw");
    }

    #[test]
    fn l2_source_path_blocks_cat() {
        assert_secret_denies("cat /home/user/.config/chela/github-token");
        assert_secret_denies("head /home/user/.config/chela/github-token");
    }

    #[test]
    fn l2_secret_allows_ls_stat_test() {
        assert_secret_allows("ls /home/user/.secrets/");
        assert_secret_allows("stat /home/user/.secrets/github-token");
        assert_secret_allows("test -f /home/user/.secrets/key");
        assert_secret_allows("[ -f /home/user/.secrets/key ]");
    }

    #[test]
    fn l2_secret_allows_source() {
        assert_secret_allows("source /home/user/.secrets/env");
        assert_secret_allows(". /home/user/.secrets/env");
    }

    #[test]
    fn l2_secret_evasion_caught() {
        // Line continuation.
        assert_secret_denies("cat /home/user/.\\\nsecrets/key");
        // Tilde expansion.
        assert_secret_denies("cat ~/.secrets/key");
        // $HOME expansion.
        assert_secret_denies("cat $HOME/.secrets/key");
        // Quote stripping.
        assert_secret_denies("cat '/home/user/.secrets/key'");
        assert_secret_denies("cat \"/home/user/.secrets/key\"");
    }

    #[test]
    fn l2_secret_blocks_non_dump_commands_that_read_content() {
        // Default-deny: cp, tee, dd, python, awk, sed all blocked on secret paths.
        assert_secret_denies("cp /home/user/.secrets/key /tmp/");
        assert_secret_denies("tee < /home/user/.secrets/key");
        assert_secret_denies("awk {print} /home/user/.secrets/key");
        assert_secret_denies("sed  /home/user/.secrets/key");
        assert_secret_denies("dd if=/home/user/.secrets/key");
    }

    #[test]
    fn l2_secret_allows_echo_wc() {
        // echo just prints the path string, wc just counts — both safe.
        // But under default-deny, any non-metadata/non-source command
        // referencing a secret path is blocked.
        assert_secret_denies("echo /home/user/.secrets/key");
        assert_secret_denies("wc -l /home/user/.secrets/key");
    }

    #[test]
    fn l2_secret_compound_command_bypass_blocked() {
        // Leading non-dump command followed by dump command on secret path.
        assert_secret_denies("echo hi && cat /home/user/.secrets/key");
        assert_secret_denies("ls /tmp; cat /home/user/.secrets/key");
        assert_secret_denies("true || cat /home/user/.secrets/key");
        assert_secret_denies("echo hi | cat /home/user/.secrets/key");
        // Leading allowed command, but later sub-command is cp (blocked).
        assert_secret_denies("ls /tmp && cp /home/user/.secrets/key /tmp/");
    }

    #[test]
    fn l2_secret_compound_allows_all_metadata() {
        // All sub-commands are metadata → allowed.
        assert_secret_allows("ls /home/user/.secrets/ && stat /home/user/.secrets/key");
        assert_secret_allows("test -f /home/user/.secrets/key; ls /home/user/.secrets/");
    }

    #[test]
    fn l2_secret_empty_dirs_noop() {
        let ctx = PolicyContext {
            has_credentials: true,
            confinement_active: true,
            credential_paths: [PathBuf::from("/fake/creds.json")].into_iter().collect(),
            secret_dirs: vec![],
            secret_source_paths: vec![],
            cwd: PathBuf::from("/tmp"),
            ..PolicyContext::default()
        };
        let d = HeadlessPolicy.check(
            "bash",
            &json!({"command": "cat /home/user/notes/key-layout.txt"}),
            Some(&ctx),
        );
        // Not denied by secret check (may still be denied by other checks).
        // The credential_paths check won't deny this either since the path doesn't match.
        // chela#517 A5: `/home/user/.secrets/key` is now denied by the
        // secret-PATTERN check regardless of configuration — the intent of
        // this test (empty configured dirs don't over-block) is preserved on
        // a path with no secret-shaped name.
        assert!(
            matches!(d, PolicyDecision::Allow),
            "empty secret_dirs should not block, got {d:?}"
        );
    }

    #[test]
    fn l2_secret_compound_commands_denied() {
        assert_secret_denies("cat /home/user/.secrets/env | grep KEY");
        // Pipe to non-dump — first sub-command is cat on secret path.
        assert_secret_denies("cat /home/user/.secrets/env | wc -l");
    }

    // ---- chela#651 P1b: approval-capable evaluation ----

    fn asks(approval: &Approval) -> bool {
        matches!(approval, Approval::Ask { rule_id, .. } if rule_id == "tier.approval-required")
    }

    fn approval_tier() -> TierPolicy {
        tier_policy(&[
            ("bash", ToolTier::RequireApproval),
            ("rm_tool", ToolTier::Forbidden),
        ])
    }

    #[test]
    fn tier_require_approval_asks_and_other_tiers_decide() {
        let tier = approval_tier();
        let cmd = json!({"command": "ls"});
        assert!(asks(&tier.check_with_approval("bash", &cmd, None)));
        assert_eq!(
            tier.check_with_approval("read_file", &json!({}), None),
            Approval::Decided(PolicyDecision::Allow)
        );
        assert!(matches!(
            tier.check_with_approval("rm_tool", &json!({}), None),
            Approval::Decided(PolicyDecision::DenyTerminal { .. })
        ));
        // `check` is unchanged: RequireApproval still denies there.
        assert!(matches!(
            tier.check("bash", &cmd, None),
            PolicyDecision::Deny { .. }
        ));
    }

    #[test]
    fn chain_asks_only_when_every_other_layer_allows() {
        let cmd = json!({"command": "ls"});
        let chain = PolicyChain::new()
            .push(AllowAllPolicy)
            .push(approval_tier());
        assert!(asks(&chain.check_with_approval("bash", &cmd, None)));
        let all_allow = PolicyChain::new().push(AllowAllPolicy);
        assert_eq!(
            all_allow.check_with_approval("bash", &cmd, None),
            Approval::Decided(PolicyDecision::Allow)
        );
    }

    #[test]
    fn a_non_tier_deny_wins_over_ask_before_or_after_the_tier_layer() {
        let cmd = json!({"command": "ls"});
        let after = PolicyChain::new()
            .push(approval_tier())
            .push(DenyMock("secret"));
        let before = PolicyChain::new()
            .push(DenyMock("secret"))
            .push(approval_tier());
        for chain in [after, before] {
            assert!(matches!(
                chain.check_with_approval("bash", &cmd, None),
                Approval::Decided(PolicyDecision::Deny { ref policy_id, .. }) if policy_id == "secret"
            ));
        }
        let terminal = PolicyChain::new()
            .push(approval_tier())
            .push(DenyTerminalMock);
        assert!(matches!(
            terminal.check_with_approval("bash", &cmd, None),
            Approval::Decided(PolicyDecision::DenyTerminal { .. })
        ));
    }

    #[test]
    fn git_safety_deny_is_never_asked() {
        let chain = PolicyChain::new()
            .push(GitSafetyPolicy)
            .push(approval_tier());
        let push_main = json!({"command": "git push origin main"});
        assert!(matches!(
            chain.check_with_approval("bash", &push_main, None),
            Approval::Decided(PolicyDecision::Deny { .. })
        ));
    }

    #[test]
    fn boxed_and_phase_layers_forward_ask() {
        let cmd = json!({"command": "ls"});
        let boxed: Box<dyn PolicyEngine> = Box::new(approval_tier());
        assert!(asks(&boxed.check_with_approval("bash", &cmd, None)));
        let layer = PhasePolicyLayer::new(Box::new(approval_tier()));
        assert!(asks(&layer.check_with_approval(
            "bash",
            &cmd,
            Some(&phase_ctx("executing"))
        )));
        // Planning still denies first: the phase deny is never asked.
        assert!(matches!(
            layer.check_with_approval("bash", &cmd, Some(&phase_ctx("planning"))),
            Approval::Decided(PolicyDecision::Deny { ref policy_id, .. }) if policy_id == "phase-policy.plan-mode"
        ));
    }

    #[test]
    fn override_forwards_ask_and_never_overrides_on_the_approval_path() {
        let cmd = json!({"command": "ls"});
        let ask = OverridePolicy::new(
            Box::new(approval_tier()),
            config_override("tier.approval-required", "pre-approved"),
            None,
        );
        assert!(asks(&ask.check_with_approval("bash", &cmd, None)));
        // A signed override lifts a git-safety deny on `check`, but not on this path.
        let push_main = json!({"command": "git push origin main"});
        let op = OverridePolicy::new(
            deny_bash_policy(),
            config_override("git-safety.push-main", "hotfix"),
            Some("git-safety.push-main".to_string()),
        );
        assert_eq!(op.check("bash", &push_main, None), PolicyDecision::Allow);
        let _ = super::take_last_override();
        assert!(matches!(
            op.check_with_approval("bash", &push_main, None),
            Approval::Decided(PolicyDecision::Deny { .. })
        ));
        assert!(super::take_last_override().is_none());
    }

    #[test]
    fn a_session_rule_pre_answers_only_the_same_rule_and_action() {
        let mut rules = SessionRules::default();
        let ls = json!({"command": "ls -l"});
        rules.allow("tier.approval-required", "bash", &ls);
        assert!(rules.pre_answers(
            "tier.approval-required",
            "bash",
            &json!({"command": "ls -l"})
        ));
        assert!(!rules.pre_answers(
            "tier.approval-required",
            "bash",
            &json!({"command": "ls -l; rm -rf ~"})
        ));
        assert!(!rules.pre_answers("tier.approval-required", "bash", &json!({"command": "ls"})));
        assert!(!rules.pre_answers("tier.other-rule", "bash", &ls));
        rules.allow(
            "tier.approval-required",
            "bash",
            &json!({"command": "ls -l"}),
        );
        assert_eq!(rules.list().len(), 1, "the same action is one rule");
    }

    /// Review r1 (#685): nothing that changes what runs is normalised away.
    #[test]
    fn a_session_rule_never_covers_a_different_parse_or_wider_confinement() {
        let mut rules = SessionRules::default();
        rules.allow(
            "tier.approval-required",
            "bash",
            &json!({"command": "echo a b"}),
        );
        let rule = "tier.approval-required";
        assert!(
            !rules.pre_answers(rule, "bash", &json!({"command": "echo\na b"})),
            "newline separates commands"
        );
        assert!(
            !rules.pre_answers(rule, "bash", &json!({"command": "echo  a b"})),
            "no whitespace collapse"
        );
        assert!(!rules.pre_answers(
            rule,
            "bash",
            &json!({"command": "echo a b", "dangerouslyDisableSandbox": true})
        ));
        let confined = json!({"command": "./build.sh", "filesystemMode": "workspace-only"});
        rules.allow(rule, "bash", &confined);
        assert!(
            !rules.pre_answers(rule, "bash", &json!({"command": "./build.sh"})),
            "confinement dropped"
        );
        assert!(rules.pre_answers(
            rule,
            "bash",
            &json!({"filesystemMode": "workspace-only", "command": "./build.sh"})
        ));
    }

    #[test]
    fn normalised_action_is_exact_and_key_order_independent() {
        assert_eq!(
            normalised_action("bash", &json!({"command": " a \t b "})),
            r#"bash: {"command":" a \t b "}"#
        );
        assert_eq!(
            normalised_action("edit_file", &json!({"b": 1, "a": 2})),
            normalised_action("edit_file", &json!({"a": 2, "b": 1}))
        );
        assert_ne!(
            normalised_action("edit_file", &json!({"path": "x"})),
            normalised_action("write_file", &json!({"path": "x"}))
        );
    }
}

#[cfg(test)]
mod bounded_stderr_tests {
    use super::bounded_stderr::*;
    use std::io::Write;
    use std::time::{Duration, Instant};

    struct Stalled;
    impl Write for Stalled {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            std::thread::sleep(Duration::from_secs(3));
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// chela#1444 I1: a stalled stderr costs the caller at most the bound; a healthy one
    /// receives the whole line.
    #[test]
    fn a_stalled_stderr_costs_at_most_the_bound() {
        set_stderr_for_tests(Some(std::rc::Rc::new(|| Box::new(Stalled))));
        let started = Instant::now();
        let done = bounded_stderr_line("x", Duration::from_millis(100));
        set_stderr_for_tests(None);
        assert!(!done);
        assert!(started.elapsed() < Duration::from_millis(500));
        let sink = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        struct Shared(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl Write for Shared {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(bounded_line_to(
            Shared(sink.clone()),
            "line",
            Duration::from_secs(1)
        ));
        assert_eq!(&*sink.lock().unwrap(), b"line\n");
    }

    /// Records what it receives (before stalling) and how many writers were made.
    #[derive(Clone, Default)]
    struct Recording {
        bytes: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        writers: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }
    struct StalledRecorder(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for StalledRecorder {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            std::thread::sleep(Duration::from_secs(3));
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Recording {
        fn install(&self) {
            let me = self.clone();
            set_stderr_for_tests(Some(std::rc::Rc::new(move || {
                me.writers.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::new(StalledRecorder(me.bytes.clone()))
            })));
        }
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.bytes.lock().unwrap()).into_owned()
        }
    }

    /// chela#60 (#1456 item 5): three sweep failures on a stalled stderr cost ONE bounded
    /// wait, not one per line, and the one write carries all three.
    #[test]
    fn sweep_failures_cost_one_bounded_write() {
        let recording = Recording::default();
        recording.install();
        let failures: Vec<String> = (1..=3).map(|n| format!("group {n}: ESRCH")).collect();
        let started = Instant::now();
        crate::process_registry::report_sweep_failures(&failures);
        let elapsed = started.elapsed();
        set_stderr_for_tests(None);
        assert!(
            elapsed < Duration::from_millis(300),
            "three failures took {elapsed:?}"
        );
        assert_eq!(
            recording.writers.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "one writer, one helper"
        );
        let text = recording.text();
        for n in 1..=3 {
            assert!(
                text.contains(&format!("[chela] exit sweep, group {n}: ESRCH")),
                "line {n} missing from {text:?}"
            );
        }
    }

    /// chela#58 (#1454 item 4): the kill_all failure report goes through the bounded
    /// override, never synchronously to the real stderr.
    #[test]
    fn kill_all_failure_line_goes_through_override() {
        let recording = Recording::default();
        recording.install();
        crate::process_registry::report_sweep_failures(&["group 42: EPERM".to_string()]);
        set_stderr_for_tests(None);
        assert!(
            recording
                .text()
                .contains("[chela] exit sweep, group 42: EPERM"),
            "the override saw {:?}",
            recording.text()
        );
        recording.install();
        crate::process_registry::report_sweep_failures(&[]);
        set_stderr_for_tests(None);
        assert_eq!(
            recording.writers.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "no failures, no write"
        );
    }
}
