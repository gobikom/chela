//! chela#59: one reap owner per subagent child.
//!
//! INVARIANT: a subagent leader pid is signalled and reaped by exactly one owner, a
//! [`ReapOwner`]. Every path goes through it (the wait loop, `terminate`, the panic guard and
//! both exit sweeps, which reach it through `chela_policy::process_registry::SweepTarget`).
//! Once the owner records `Reaped` or `ReapedElsewhere`, no path sends a signal to that pid
//! or `-pgid`: the pid may already belong to another process. While the state is `Live` the
//! leader is unreaped (running or a zombie), so it pins its pgid and `kill(-pgid)` is safe.
//! A group is therefore killed BEFORE its leader is reaped, never after.
//!
//! LOCK ORDER: registry, then owner. The sweeps call into the owner while holding (or after
//! releasing) the registry lock; the owner never takes the registry lock while it holds its
//! own (no `TrackedGroup` create or drop, no sweep, from inside a locked section). The
//! lock also pins the group during member scans and bounded freeze waits.

use std::cell::Cell;
use std::process::{Child, ExitStatus};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use chela_kernel::capability::{ReapReserve, SpawnedChild};
#[cfg(unix)]
use chela_kernel::interrupt::TERM_GRACE;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use chela_policy::process_registry::inspect_group;
use chela_policy::process_registry::SweepTarget;
#[cfg(unix)]
use chela_policy::process_registry::{
    group_state, seam, signal, signal_group, signal_group_with_budget, FastExitRequest, GroupState,
};

#[cfg(unix)]
use super::POLL;
use super::{orphans, reap_bounded, terminate_note, PollWait, REAP_GRACE};

/// What the owner knows about the leader. `Reaped` and `ReapedElsewhere` are final.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeaderState {
    Live,
    Reaped(ExitStatus),
    /// ECHILD: something outside the owner reaped it, so its pid and pgid may be reused.
    ReapedElsewhere,
}

/// The child as spawned: a launch's [`SpawnedChild`] also carries the task-budget reserve.
/// The owner releases that reserve only on a confirmed reap (see [`ReapOwner`]'s `Drop`),
/// never because the child was dropped (chela#145 item 8).
pub(crate) enum Held {
    Plain(Child),
    Spawned(Child, Option<ReapReserve>),
}

impl From<Child> for Held {
    fn from(child: Child) -> Self {
        Self::Plain(child)
    }
}

impl From<SpawnedChild> for Held {
    fn from(child: SpawnedChild) -> Self {
        let (child, reserve) = child.into_parts();
        Self::Spawned(child, Some(reserve))
    }
}

impl Held {
    fn child(&mut self) -> &mut Child {
        match self {
            Self::Plain(child) | Self::Spawned(child, _) => child,
        }
    }

    /// One non-blocking reap attempt. A launch's child is reaped through its reserve, so the
    /// kernel marks the reserve reaped itself (chela#353); no other path can.
    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        match self {
            Self::Spawned(child, Some(reserve)) => reserve.try_reap(child),
            Self::Plain(child) | Self::Spawned(child, None) => child.try_wait(),
        }
    }

    fn take_reserve(&mut self) -> Option<ReapReserve> {
        match self {
            Self::Plain(_) => None,
            Self::Spawned(_, reserve) => reserve.take().filter(ReapReserve::is_charged),
        }
    }
}

struct Inner {
    child: Held,
    state: LeaderState,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    group_killed_at: Option<Instant>,
}

pub(crate) struct ReapOwner {
    pid: u32,
    #[cfg_attr(not(unix), allow(dead_code))]
    pgid: i32,
    #[cfg(unix)]
    fast_exit: bool,
    /// chela#307: the leader's pidfd, opened while the leader is unreaped (its pid is pinned),
    /// so "reaped elsewhere" never mistakes a reused pid for it. `None` before Linux 5.3.
    #[cfg(target_os = "linux")]
    pidfd: Option<std::os::fd::OwnedFd>,
    /// The leader's `/proc` start time, read at spawn while it is unreaped: a group member
    /// that started earlier cannot belong to this group (chela#307).
    #[cfg(target_os = "linux")]
    leader_start: Option<u64>,
    /// The one orphan sweep, run right after the reap (chela#307): later callers get its result.
    swept: Mutex<Option<(usize, Option<String>)>>,
    inner: Mutex<Inner>,
}

// Test seam: a one-shot hook that runs on `terminate`'s own thread before the first grace poll.
#[cfg(test)]
thread_local! {
    static BEFORE_GRACE_POLL: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    /// Same, just before the post-loop `live()` match (chela#351): the leader exited, or was
    /// reaped elsewhere, after the last grace poll.
    static BEFORE_POST_LOOP: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Clears both test hooks when `terminate` exits by any path, so a hook set on a path that
/// never consumes it cannot leak into a later test on the same thread (chela#351).
#[cfg(test)]
struct HookReset;

#[cfg(test)]
impl Drop for HookReset {
    fn drop(&mut self) {
        let _ = BEFORE_GRACE_POLL.try_with(|h| h.borrow_mut().take());
        let _ = BEFORE_POST_LOOP.try_with(|h| h.borrow_mut().take());
    }
}

/// chela#145 item 8 (I2-budget): the task-budget reserve is freed ONLY when the leader was
/// reaped by us (`Reaped`, through the reserve's own `try_reap`, which
/// records the reap). Any other end, a `waitpid` error,
/// ECHILD (reaped elsewhere, no status) or an owner dropped while the leader is unreaped,
/// leaves the child possibly still spending, so the reserve is leaked: the carve stays charged
/// (fail closed) and ONE bounded line says so.
impl Drop for ReapOwner {
    fn drop(&mut self) {
        let inner = self.inner.get_mut().unwrap_or_else(PoisonError::into_inner);
        let Some(reserve) = inner.child.take_reserve() else {
            return;
        };
        let state = inner.state;
        if matches!(state, LeaderState::Reaped(_)) && reserve.release_if_reaped() {
            return;
        }
        // Not confirmed reaped; the dropped reserve leaks by design. `Reaped` with an unmarked
        // reserve cannot happen (both are set by the one `try_reap`); it is worded for what it
        // would be, not as ECHILD.
        let why = match state {
            LeaderState::Live => "still unreaped",
            LeaderState::ReapedElsewhere => "reaped elsewhere, no status",
            LeaderState::Reaped(_) => "reap not recorded against the reserve",
        };
        log_bounded(&format!(
            "[agents] child pid {} not confirmed reaped ({why}): its task-budget reserve stays charged",
            self.pid,
        ));
    }
}

/// Why the leader is gone: we reaped it, or something else did (ECHILD).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gone {
    Ours,
    Elsewhere,
}

/// A non-consuming look at the leader (`waitid` with `WNOWAIT`): a zombie stays in place and
/// keeps pinning its pgid.
#[cfg(unix)]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub(super) enum Peek {
    Running,
    Exited,
    Gone,
}

/// `waitid(WEXITED|WNOHANG|WNOWAIT)` on `(idtype, id)`; `Err` carries an errno other than
/// ECHILD (which is `Gone`).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn waitid_peek(idtype: libc::idtype_t, id: libc::id_t) -> Result<Peek, i32> {
    // SAFETY: an all-zero siginfo_t is a valid out-parameter; WNOHANG|WNOWAIT neither block
    // nor consume the child's status.
    let (rc, who) = unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        let rc = libc::waitid(
            idtype,
            id,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        );
        #[cfg(target_os = "linux")]
        let who = info.si_pid();
        #[cfg(not(target_os = "linux"))]
        let who = info.si_pid;
        (rc, who)
    };
    if rc == -1 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return if errno == libc::ECHILD {
            Ok(Peek::Gone)
        } else {
            Err(errno)
        };
    }
    Ok(if who == 0 {
        Peek::Running
    } else {
        Peek::Exited
    })
}

/// chela#307 (Low): `waitid` exists on Linux and macOS only; another unix target answers
/// "running" and the ECHILD from `try_wait` still catches a leader reaped elsewhere.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn peek(pid: u32) -> Peek {
    waitid_peek(libc::P_PID, pid as libc::id_t).unwrap_or(Peek::Running)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub(super) fn peek(_pid: u32) -> Peek {
    Peek::Running
}

impl Inner {
    /// One non-blocking reap attempt. `Ok(None)`: still running.
    fn reap_step(&mut self) -> std::io::Result<Option<ExitStatus>> {
        match self.state {
            LeaderState::Reaped(status) => return Ok(Some(status)),
            LeaderState::ReapedElsewhere => return Err(echild()),
            LeaderState::Live => {}
        }
        match self.child.try_wait() {
            Ok(Some(status)) => {
                self.state = LeaderState::Reaped(status);
                Ok(Some(status))
            }
            Ok(None) => Ok(None),
            Err(error) => {
                if is_echild(&error) {
                    self.state = LeaderState::ReapedElsewhere;
                }
                Err(error)
            }
        }
    }
}

fn echild() -> std::io::Error {
    #[cfg(unix)]
    {
        std::io::Error::from_raw_os_error(libc::ECHILD)
    }
    #[cfg(not(unix))]
    {
        std::io::Error::other("no child process")
    }
}

fn is_echild(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        error.raw_os_error() == Some(libc::ECHILD)
    }
    #[cfg(not(unix))]
    {
        let _ = error;
        false
    }
}

/// The owner as [`reap_bounded`] polls it: reaped (by anyone) counts as done.
struct OwnerPoll<'a>(&'a ReapOwner);

impl PollWait for OwnerPoll<'_> {
    fn poll_exit(&mut self) -> std::io::Result<bool> {
        match self.0.try_reap() {
            Ok(status) => Ok(status.is_some()),
            Err(error) if is_echild(&error) => Ok(true),
            Err(error) => Err(error),
        }
    }
}

/// The note for a leader reaped elsewhere (chela#296): its pgid may be reused, so no group
/// signal was sent. `swept` says what the pidfd sweep (chela#307) reached.
#[cfg(unix)]
fn reaped_elsewhere_note(swept: &orphans::Swept) -> String {
    let head = format!(
        "wait failed: {}; reaped elsewhere, group not signalled",
        echild()
    );
    match (&swept.limit, swept.killed) {
        (Some(limit), _) => format!("{head} (descendants may survive: {limit})"),
        (None, 0) => head,
        (None, killed) => format!("{head}; {killed} surviving group member(s) killed via pidfd"),
    }
}

impl ReapOwner {
    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn new(child: impl Into<Held>) -> Arc<Self> {
        Self::with_fast_exit(child, false)
    }

    pub(crate) fn with_fast_exit(child: impl Into<Held>, _fast_exit: bool) -> Arc<Self> {
        let mut child = child.into();
        let pid = child.child().id();
        Arc::new(Self {
            pid,
            pgid: pid as i32,
            #[cfg(unix)]
            fast_exit: _fast_exit,
            #[cfg(target_os = "linux")]
            pidfd: orphans::linux::pidfd_open(pid as i32).ok(),
            #[cfg(target_os = "linux")]
            leader_start: orphans::linux::read_stat(pid as i32).map(|stat| stat.start),
            swept: Mutex::new(None),
            inner: Mutex::new(Inner {
                child,
                state: LeaderState::Live,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                group_killed_at: None,
            }),
        })
    }

    /// What the registry keeps: a weak handle, so the owner's lifetime stays the caller's.
    pub(crate) fn sweep_handle(owner: &Arc<Self>) -> Weak<dyn SweepTarget> {
        let weak: Weak<Self> = Arc::downgrade(owner);
        weak
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// Whether the leader is known gone (reaped by us or elsewhere); never signals.
    pub(crate) fn is_gone(&self) -> bool {
        self.live().is_err()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> LeaderState {
        self.lock().state
    }

    /// The one gate before any signal: locks, records a leader reaped behind our back, and
    /// hands the guard out only while the leader is unreaped. `Err` carries the note for a
    /// leader that is gone: `None` when we reaped it, the reaped-elsewhere note otherwise.
    fn live(&self) -> Result<MutexGuard<'_, Inner>, Gone> {
        self.check_live(self.lock())
    }

    #[cfg(unix)]
    fn try_live(&self) -> Result<Option<MutexGuard<'_, Inner>>, Gone> {
        let inner = match self.inner.try_lock() {
            Ok(inner) => inner,
            Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
        };
        self.check_live(inner).map(Some)
    }

    fn check_live<'a>(&self, inner: MutexGuard<'a, Inner>) -> Result<MutexGuard<'a, Inner>, Gone> {
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut inner = inner;
        #[cfg(unix)]
        if inner.state == LeaderState::Live && matches!(self.peek_leader(), Peek::Gone) {
            inner.state = LeaderState::ReapedElsewhere;
        }
        match inner.state {
            LeaderState::Live => Ok(inner),
            LeaderState::Reaped(_) => Err(Gone::Ours),
            LeaderState::ReapedElsewhere => Err(Gone::Elsewhere),
        }
    }

    /// The leader as `waitid` sees it: through the pidfd where there is one, so a pid that
    /// was reused by another child of ours is not taken for the leader (chela#307); by pid
    /// on a kernel without `waitid(P_PIDFD)` (before 5.4).
    #[cfg(unix)]
    fn peek_leader(&self) -> Peek {
        #[cfg(target_os = "linux")]
        if let Some(fd) = &self.pidfd {
            use std::os::fd::AsRawFd;
            if let Ok(seen) = waitid_peek(libc::P_PIDFD, fd.as_raw_fd() as libc::id_t) {
                return seen;
            }
        }
        peek(self.pid)
    }

    /// chela#307 item 1: once the leader is gone, kills what its group still holds, ONCE (a
    /// later call returns the first result). Signals only pidfd-verified members (see
    /// [`orphans`]), never `-pgid`, and never waits for a pid it did not spawn. Nothing to do
    /// while the leader is unreaped: the group kill reaches the group then. Sleeps only here,
    /// with no owner or registry lock held.
    pub(super) fn sweep_orphans(&self, grace: Duration) -> orphans::Swept {
        #[cfg(unix)]
        if self.live().is_err() {
            let mut once = self.swept.lock().unwrap_or_else(PoisonError::into_inner);
            let (killed, limit) = once.get_or_insert_with(|| {
                #[cfg(target_os = "linux")]
                let start = self.leader_start;
                #[cfg(not(target_os = "linux"))]
                let start = None;
                let swept = orphans::sweep(self.pgid, start, grace);
                (swept.killed, swept.limit)
            });
            return orphans::Swept {
                killed: *killed,
                limit: limit.clone(),
            };
        }
        let _ = grace;
        orphans::Swept {
            killed: 0,
            limit: None,
        }
    }

    /// [`Self::sweep_orphans`] for a caller that has no use for what it reached.
    pub(crate) fn sweep_orphans_quietly(&self) {
        let _ = self.sweep_orphans(REAP_GRACE);
    }

    /// The note for a gone leader, after the orphan sweep: `None` when we reaped it.
    #[cfg(unix)]
    fn gone_note(&self, gone: Gone) -> Option<String> {
        let swept = self.sweep_orphans(REAP_GRACE);
        (gone == Gone::Elsewhere).then(|| reaped_elsewhere_note(&swept))
    }

    /// The wait loop's poll. `Err` with ECHILD once the leader was reaped elsewhere.
    pub(crate) fn try_reap(&self) -> std::io::Result<Option<ExitStatus>> {
        self.lock().reap_step()
    }

    /// Reaps within `grace`, sleeping with the lock released. `Ok(true)` also when the
    /// leader was already reaped by anyone.
    fn reap_within(&self, grace: Duration) -> std::io::Result<bool> {
        reap_bounded(&mut OwnerPoll(self), grace)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn reap_still_pinned(state: GroupState, elapsed: Duration) -> bool {
        state == GroupState::Live || elapsed < REAP_GRACE
    }

    /// Reap after the group is empty, keeping its number pinned until then.
    pub(crate) fn poll_reap(
        &self,
        before_reap: impl FnOnce(),
    ) -> std::io::Result<Option<ExitStatus>> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let mut inner = self.lock();
            if inner.state != LeaderState::Live {
                return inner.reap_step();
            }
            match self.peek_leader() {
                Peek::Running => return Ok(None),
                Peek::Gone => {
                    inner.state = LeaderState::ReapedElsewhere;
                    return Err(echild());
                }
                Peek::Exited => {}
            }
            let state = inspect_group(self.pgid);
            if state != GroupState::Gone {
                if inner.group_killed_at.is_none() {
                    match signal_group(self.pgid, libc::SIGKILL) {
                        Ok(()) | Err(libc::ESRCH | libc::EPERM) => {}
                        Err(errno) => return Err(std::io::Error::from_raw_os_error(errno)),
                    }
                    inner.group_killed_at = Some(Instant::now());
                }
                if Self::reap_still_pinned(state, inner.group_killed_at.unwrap().elapsed()) {
                    return Ok(None);
                }
            }
            drop(inner);
            before_reap();
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = before_reap;
        self.try_reap()
    }

    /// SIGKILL the leader (a refused spawn: the group was killed by the registration) and
    /// reap it within [`REAP_GRACE`]. `None` when that worked.
    pub(crate) fn kill_and_reap(&self) -> Option<String> {
        let mut errors = Vec::new();
        if let Ok(mut inner) = self.live() {
            if let Some(error) = inner.child.child().kill().err() {
                errors.push(format!("kill failed: {error}"));
            }
        }
        match self.reap_within(REAP_GRACE) {
            Ok(reaped) => terminate_note(reaped, errors),
            Err(error) => {
                errors.push(format!("wait failed: {error}"));
                terminate_note(false, errors)
            }
        }
    }

    /// Sends `sig` while the leader still pins the group; ESRCH if already reaped.
    #[cfg(unix)]
    fn signal_live(&self, sig: libc::c_int, stop_budget: &Cell<Duration>) -> Result<(), i32> {
        let Ok(inner) = self.live() else {
            return Err(libc::ESRCH);
        };
        self.signal_pinned(inner, sig, stop_budget)
    }

    #[cfg(unix)]
    fn signal_pinned(
        &self,
        mut inner: MutexGuard<'_, Inner>,
        sig: libc::c_int,
        stop_budget: &Cell<Duration>,
    ) -> Result<(), i32> {
        signal_group_with_budget(self.pgid, sig, stop_budget).inspect_err(|&errno| {
            if errno == libc::ESRCH {
                let _ = inner.reap_step();
            }
        })
    }

    #[cfg(unix)]
    fn allow_fast_exit(&self) {
        let deadline = Instant::now() + chela_policy::process_registry::FAST_EXIT_GRACE;
        let mut told = false;
        while Instant::now() < deadline {
            if !told {
                match self.request_fast_exit() {
                    FastExitRequest::NotEligible => break,
                    FastExitRequest::Busy => {}
                    FastExitRequest::Told => told = true,
                }
            } else {
                match self.try_live() {
                    Err(_) => break,
                    Ok(Some(_inner)) if !matches!(self.peek_leader(), Peek::Running) => break,
                    Ok(_) => {}
                }
            }
            std::thread::sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
        }
    }

    /// SIGTERM the group, wait up to [`TERM_GRACE`] for the leader to exit, then give a
    /// running Chela leader a short chance to clean up before SIGKILL and a bounded reap.
    /// A leader reaped elsewhere (ECHILD) gets no signal, since its pgid may be reused;
    /// descendants it left behind can survive (chela#296).
    ///
    /// The leader is reaped LAST, after the group SIGKILL: a zombie leader pins the pgid, so
    /// that kill can never reach a reused group, and no signal follows the reap.
    #[cfg(unix)]
    pub(crate) fn terminate(&self) -> Option<String> {
        #[cfg(test)]
        let _hooks = HookReset;
        let mut errors = Vec::new();
        let kill_error = |sig: libc::c_int| {
            let error = std::io::Error::last_os_error();
            (error.raw_os_error() != Some(libc::ESRCH))
                .then(|| format!("kill({sig}) failed: {error}"))
        };
        match self.live() {
            Err(gone) => return self.gone_note(gone),
            Ok(_inner) => {
                // A hook here runs with the owner lock held: it must not sweep inline.
                seam("reap-owner-locked");
                if !signal(self.pgid, libc::SIGTERM) {
                    errors.extend(kill_error(libc::SIGTERM));
                }
            }
        }
        let deadline = Instant::now() + TERM_GRACE;
        loop {
            #[cfg(test)]
            if let Some(hook) = BEFORE_GRACE_POLL.with(|h| h.borrow_mut().take()) {
                hook(); // no lock held
            }
            match self.live() {
                Err(Gone::Ours) => break,
                Err(Gone::Elsewhere) => return self.gone_note(Gone::Elsewhere),
                Ok(_) if matches!(self.peek_leader(), Peek::Exited) => break,
                Ok(_) => {}
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(POLL);
        }
        #[cfg(test)]
        if let Some(hook) = BEFORE_POST_LOOP.with(|h| h.borrow_mut().take()) {
            hook(); // no lock held
        }
        self.allow_fast_exit();
        match self.live() {
            Err(Gone::Elsewhere) => return self.gone_note(Gone::Elsewhere),
            Err(Gone::Ours) => {}
            // Live: the leader, running or zombie, still pins the pgid.
            Ok(_) => {
                if signal(self.pgid, 0) && !signal(self.pgid, libc::SIGKILL) {
                    errors.extend(kill_error(libc::SIGKILL));
                }
            }
        }
        let reaped = match self.reap_within(REAP_GRACE) {
            Ok(done) => done,
            Err(error) => {
                errors.push(format!("wait failed: {error}"));
                false
            }
        };
        if reaped {
            // No lock held here, so a hook may sweep.
            seam("reap-owner-reaped");
        }
        // The leader is reaped, so its group is no longer pinned: what it left behind is
        // reached through pidfds only (chela#307), after the note's own errors are known.
        let note = terminate_note(reaped, errors);
        if reaped {
            let _ = self.sweep_orphans(REAP_GRACE);
        }
        note
    }

    /// chela#1234/#59: the panic path. Kills the group and reaps the leader (bounded) unless
    /// the owner already knows the leader is gone. The diagnostic is written after the
    /// owner lock is released.
    #[cfg(unix)]
    fn panic_cleanup(&self) {
        self.allow_fast_exit();
        let logged = match self.live() {
            Err(_) => return,
            Ok(_inner) => (!signal(self.pgid, libc::SIGKILL))
                .then(std::io::Error::last_os_error)
                .filter(|error| error.raw_os_error() != Some(libc::ESRCH)),
        };
        if let Some(error) = logged {
            log_bounded(&format!("[agents] panic cleanup: kill failed: {error}"));
        }
        if let Err(error) = self.reap_within(Duration::from_secs(1)) {
            log_bounded(&format!("[agents] panic cleanup: waitpid failed: {error}"));
        }
    }

    /// chela#1178 T4: no group exists off unix (`run_parsed_if` refuses before the spawn), so
    /// the only thing to do is not leave the child running. The reap is still bounded.
    #[cfg(not(unix))]
    pub(crate) fn terminate(&self) -> Option<String> {
        self.kill_and_reap()
    }

    #[cfg(not(unix))]
    fn panic_cleanup(&self) {
        let _ = self.kill_and_reap();
    }
}

/// A diagnostic from a Drop: bounded, never panics.
fn log_bounded(line: &str) {
    chela_policy::bounded_stderr::bounded_stderr_line(
        line,
        chela_policy::bounded_stderr::FORCE_EXIT_STDERR_WAIT,
    );
}

impl SweepTarget for ReapOwner {
    #[cfg(unix)]
    fn request_fast_exit(&self) -> FastExitRequest {
        if !self.fast_exit {
            return FastExitRequest::NotEligible;
        }
        let _inner = match self.try_live() {
            Ok(Some(inner)) => inner,
            Ok(None) => return FastExitRequest::Busy,
            Err(_) => return FastExitRequest::NotEligible,
        };
        if !matches!(self.peek_leader(), Peek::Running) {
            return FastExitRequest::NotEligible;
        }
        // SAFETY: the owner still pins this PID. Only the Chela leader needs the signal.
        if unsafe { libc::kill(self.pgid, chela_policy::process_registry::FAST_EXIT_SIGNAL) } == 0 {
            FastExitRequest::Told
        } else {
            FastExitRequest::NotEligible
        }
    }
    fn sweep_term(&self, _stop_budget: &Cell<Duration>) -> Result<(), i32> {
        #[cfg(unix)]
        {
            self.signal_live(libc::SIGTERM, _stop_budget)
        }
        #[cfg(not(unix))]
        {
            Ok(())
        }
    }

    fn sweep_kill(&self, _stop_budget: &Cell<Duration>) -> Result<(), i32> {
        #[cfg(unix)]
        {
            self.signal_live(libc::SIGKILL, _stop_budget)
        }
        #[cfg(not(unix))]
        {
            Ok(())
        }
    }

    #[cfg(unix)]
    fn try_sweep_kill(&self, stop_budget: &Cell<Duration>) -> Option<Result<(), i32>> {
        match self.try_live() {
            Ok(Some(inner)) => Some(self.signal_pinned(inner, libc::SIGKILL, stop_budget)),
            Ok(None) => None,
            Err(_) => Some(Err(libc::ESRCH)),
        }
    }

    /// Whether the sweep is finished with this group. It never reaps a leader that left
    /// members behind: a leader that has exited but is still unreaped (a zombie pins the
    /// pgid) gets the group SIGKILL first. Reap only after the group is gone. A leader
    /// still running is not gone: the sweep escalates to `sweep_kill` after its grace.
    fn sweep_gone(&self, _stop_budget: &Cell<Duration>) -> bool {
        #[cfg(unix)]
        let status = {
            let mut inner = match self.try_live() {
                Ok(Some(inner)) => inner,
                Ok(None) => return false,
                Err(_) => return true,
            };
            if !matches!(self.peek_leader(), Peek::Exited) {
                return false;
            }
            // Keep the leader pinned until its last descendant dies.
            if group_state(self.pgid) != GroupState::Gone {
                let _ = signal_group_with_budget(self.pgid, libc::SIGKILL, _stop_budget);
                return false;
            }
            inner.reap_step()
        };
        #[cfg(not(unix))]
        let status = self.try_reap();
        match status {
            Ok(status) => status.is_some(),
            Err(error) => is_echild(&error),
        }
    }
}

/// chela#1440 (I3): kills the spawned child's group and reaps the leader (bounded) when
/// dropped during a panic, so an unwind between the spawn and the wait cannot orphan it. It
/// acts through the owner, which never signals a leader it has reaped (chela#1444 I2); the
/// guard is also disarmed on the normal path.
pub(crate) struct ReapGuard {
    owner: Arc<ReapOwner>,
    armed: bool,
}

impl ReapGuard {
    pub(crate) fn new(owner: &Arc<ReapOwner>) -> Self {
        Self {
            owner: Arc::clone(owner),
            armed: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ReapGuard {
    fn drop(&mut self) {
        if self.armed && std::thread::panicking() {
            self.owner.panic_cleanup();
        }
    }
}

#[cfg(test)]
#[cfg(unix)]
pub(crate) mod tests {
    use super::*;
    use chela_policy::process_registry::{
        is_tracked_for_tests, kill_group_for_tests, recorded_signals_for_tests, set_seam_for_tests,
        terminate_group_for_tests, TrackedGroup,
    };
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    /// Every test here installs and clears the process-global seam hook, so they take turns
    /// with the rest of the crate through the same lock.
    fn seam_lock() -> MutexGuard<'static, ()> {
        crate::SEAM_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    struct ClearSeam;

    impl Drop for ClearSeam {
        fn drop(&mut self) {
            set_seam_for_tests(None);
        }
    }

    /// A leader in its own group (`process_group(0)`), as the runner spawns it.
    fn leader(script: &str) -> Child {
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", script])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        cmd.process_group(0);
        cmd.spawn().expect("spawn leader")
    }

    // Keep the TERM-ignoring member alive on a pipe, not a timer. Closing the writer
    // lets it exit even if a regression reaps the leader without killing the group.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn exited_leader_with_live_member(
    ) -> (Arc<ReapOwner>, ReapGuard, std::process::ChildStdin) {
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exec 3<&0; trap '' TERM; (read -r line <&3) & exit 7"])
            .stdin(std::process::Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let writer = child.stdin.take().unwrap();
        let owner = ReapOwner::new(child);
        let guard = ReapGuard::new(&owner);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !matches!(owner.peek_leader(), Peek::Exited) {
            assert!(Instant::now() < deadline, "leader never exited");
            std::thread::sleep(POLL);
        }
        assert_eq!(group_state(owner.pid() as i32), GroupState::Live);
        (owner, guard, writer)
    }

    /// An owned, registered leader; the group is registered like `run_parsed_if` does it.
    fn owned(script: &str) -> (Arc<ReapOwner>, TrackedGroup, i32) {
        let owner = ReapOwner::new(leader(script));
        let group = TrackedGroup::with_owner(owner.pid(), ReapOwner::sweep_handle(&owner))
            .expect("register");
        let pgid = owner.pid() as i32;
        (owner, group, pgid)
    }

    /// A leader that has started its work: it touches `ready` first (a 0o755 temp dir).
    fn ready_script(dir: &Path, body: &str) -> String {
        format!("touch '{}'; {body}", dir.join("ready").display())
    }

    fn wait_for(path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !path.exists() {
            assert!(
                Instant::now() < deadline,
                "{} never appeared",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn temp_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    /// Runs `body` on its own thread and fails the test if it takes over 2 s (a deadlock).
    fn within_2s<T: Send + 'static>(body: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(body());
        });
        rx.recv_timeout(Duration::from_secs(2))
            .expect("deadlock: the call did not return within 2 s")
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn unknown_group_unpins_at_reap_grace() {
        let pinned = |elapsed| ReapOwner::reap_still_pinned(GroupState::Unknown, elapsed);
        assert!(pinned(REAP_GRACE - Duration::from_nanos(1)));
        assert!(
            !pinned(REAP_GRACE),
            "an unreadable group must not pin forever"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sweep_signal_on_zombie_group_reaps_without_a_failure() {
        for sig in [libc::SIGTERM, libc::SIGKILL] {
            let (owner, _group, pgid) = owned("exit 7");
            let deadline = Instant::now() + Duration::from_secs(5);
            while !matches!(peek(owner.pid()), Peek::Exited) {
                assert!(Instant::now() < deadline);
                std::thread::sleep(POLL);
            }
            assert_eq!(
                owner.signal_live(sig, &Cell::new(Duration::ZERO)),
                Err(libc::ESRCH)
            );
            assert!(
                matches!(owner.state(), LeaderState::Reaped(status) if status.code() == Some(7))
            );
            assert!(kill_group_for_tests(pgid).is_empty());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn exited_owned_leader_stays_pinned_until_killed_members_are_gone() {
        for sweep in [false, true] {
            let (owner, _group, pgid) = owned("trap '' TERM; sleep 30 & exit 7");
            let deadline = Instant::now() + Duration::from_secs(5);
            while !matches!(peek(owner.pid()), Peek::Exited) {
                assert!(Instant::now() < deadline);
                std::thread::sleep(POLL);
            }
            assert_eq!(group_state(pgid), GroupState::Live);
            let stop_budget = Cell::new(Duration::from_millis(50));
            let poll = || {
                if sweep {
                    owner.sweep_gone(&stop_budget)
                } else {
                    owner.poll_reap(|| {}).unwrap().is_some()
                }
            };
            let done = poll();
            let first = owner.state();
            let signals = recorded_signals_for_tests(pgid);
            // Clean up even if the first poll reaped too soon.
            if !signals.contains(&libc::SIGKILL) {
                signal(pgid, libc::SIGKILL);
            }
            while !poll() {
                assert!(Instant::now() < deadline);
                std::thread::sleep(POLL);
            }
            assert!(
                !done,
                "reaped on the same poll that sent SIGKILL (sweep={sweep})"
            );
            assert_eq!(first, LeaderState::Live);
            assert!(signals.contains(&libc::SIGKILL));
            assert_eq!(group_state(pgid), GroupState::Gone);
            assert!(
                matches!(owner.state(), LeaderState::Reaped(status) if status.code() == Some(7))
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn late_sweep_gone_uses_freeze_budget_for_exited_leader() {
        struct LatePoll(Arc<ReapOwner>);
        impl SweepTarget for LatePoll {
            fn sweep_term(&self, _: &Cell<Duration>) -> Result<(), i32> {
                // Delay the first liveness poll without spending any freeze budget.
                std::thread::sleep(Duration::from_millis(250));
                Ok(())
            }
            fn sweep_kill(&self, _: &Cell<Duration>) -> Result<(), i32> {
                panic!("liveness polling should kill the remaining member")
            }
            fn sweep_gone(&self, stop_budget: &Cell<Duration>) -> bool {
                let before = stop_budget.get();
                let gone = self.0.sweep_gone(stop_budget);
                if !gone {
                    assert!(stop_budget.get() < before, "no KILL freeze wait");
                }
                gone
            }
        }

        let (owner, _guard, _writer) = exited_leader_with_live_member();
        let target = Arc::new(LatePoll(Arc::clone(&owner)));
        let weak: Weak<LatePoll> = Arc::downgrade(&target);
        let _group = TrackedGroup::with_owner(owner.pid(), weak).unwrap();
        let pgid = owner.pid() as i32;
        let failures = terminate_group_for_tests(pgid, Duration::from_secs(2));
        assert!(failures.is_empty(), "{failures:?}");
        assert!(recorded_signals_for_tests(pgid).starts_with(&[libc::SIGSTOP, libc::SIGKILL]));
        assert!(matches!(owner.state(), LeaderState::Reaped(status) if status.code() == Some(7)));
    }

    /// R1: the exit sweep runs after `terminate` reaped the leader but before the
    /// `TrackedGroup` is dropped. The reaped pgid gets no signal.
    #[test]
    fn r1_sweep_after_reap_sends_nothing() {
        let (owner, group, pgid) = owned("sleep 30");
        assert!(owner.terminate().is_none(), "the leader ends on SIGTERM");
        assert!(matches!(owner.state(), LeaderState::Reaped(_)));
        assert!(is_tracked_for_tests(pgid), "control: still registered");
        assert!(
            !recorded_signals_for_tests(pgid).is_empty(),
            "control: terminate's own signals are recorded"
        );
        let before = recorded_signals_for_tests(pgid).len();
        assert!(kill_group_for_tests(pgid).is_empty());
        assert_eq!(recorded_signals_for_tests(pgid).len(), before);
        drop(group);
    }

    /// R2: the leader is reaped elsewhere (a raw `waitpid`), then a sweep: no signal.
    #[test]
    fn r2_sweep_after_echild_sends_nothing() {
        let (owner, group, pgid) = owned("exit 0");
        let mut status = 0;
        // SAFETY: reaps the leader this test spawned.
        assert_eq!(unsafe { libc::waitpid(pgid, &mut status, 0) }, pgid);
        assert!(is_tracked_for_tests(pgid), "control: still registered");
        assert!(kill_group_for_tests(pgid).is_empty());
        assert!(
            recorded_signals_for_tests(pgid).is_empty(),
            "a sweep signalled a pgid that was reaped elsewhere"
        );
        assert_eq!(owner.state(), LeaderState::ReapedElsewhere);
        drop(group);
    }

    /// R3: a panic with the leader alive kills the group once and reaps the leader.
    #[test]
    fn r3_panic_live_leader_killed_once() {
        let (owner, group, pgid) = owned("sleep 30");
        let guard = ReapGuard::new(&owner);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = guard;
            panic!("fixture panic during the wait");
        }));
        assert!(unwound.is_err());
        let kills = recorded_signals_for_tests(pgid)
            .into_iter()
            .filter(|sig| *sig == libc::SIGKILL)
            .count();
        assert_eq!(kills, 1, "the group is killed exactly once");
        assert!(matches!(owner.state(), LeaderState::Reaped(_)));
        drop(group);
    }

    #[test]
    fn fast_exit_request_does_not_wait_for_owner_lock() {
        let owner = ReapOwner::with_fast_exit(leader("exec sleep 30"), true);
        let _guard = ReapGuard::new(&owner);
        let (send, recv) = mpsc::channel();
        let reply = std::thread::scope(|scope| {
            let _held = owner.lock();
            let owner = &owner;
            scope.spawn(move || {
                let request = owner.request_fast_exit();
                let gone = owner.sweep_gone(&Cell::new(Duration::ZERO));
                let killed = owner.try_sweep_kill(&Cell::new(Duration::ZERO));
                send.send((request, gone, killed)).unwrap();
            });
            recv.recv_timeout(Duration::from_secs(5))
        });
        let killed = owner.try_sweep_kill(&Cell::new(Duration::ZERO));
        let sent = recorded_signals_for_tests(owner.pid() as i32);
        owner.panic_cleanup();
        assert_eq!(
            reply.expect("blocked on the owner lock"),
            (FastExitRequest::Busy, false, None)
        );
        assert_eq!(killed, Some(Ok(())));
        assert_eq!(sent.last(), Some(&libc::SIGKILL), "{sent:?}");
    }

    #[test]
    fn live_chela_leader_gets_fast_exit_on_terminate_and_panic() {
        for cleanup in [ReapOwner::terminate, |owner: &ReapOwner| {
            owner.panic_cleanup();
            None
        }] {
            let dir = temp_dir();
            let script = format!(
                "trap '' TERM; trap 'exit 42' USR2; {}",
                ready_script(
                    dir.path(),
                    "i=0; while [ \"$i\" -lt 400 ]; do sleep 0.05; i=$((i + 1)); done"
                )
            );
            let owner = ReapOwner::with_fast_exit(leader(&script), true);
            let _guard = ReapGuard::new(&owner);
            wait_for(&dir.path().join("ready"));
            assert_eq!(cleanup(&owner), None);
            let LeaderState::Reaped(status) = owner.state() else {
                panic!("leader not reaped");
            };
            assert_eq!(status.code(), Some(42));
        }
    }

    /// R4: a panic after the leader was reaped signals nothing.
    #[test]
    fn r4_panic_after_reap_sends_nothing() {
        let (owner, group, pgid) = owned("exit 0");
        let deadline = Instant::now() + Duration::from_secs(5);
        while owner.try_reap().expect("reap").is_none() {
            assert!(Instant::now() < deadline, "the leader never exited");
            std::thread::sleep(POLL);
        }
        let guard = ReapGuard::new(&owner);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = guard;
            panic!("fixture panic after the reap");
        }));
        assert!(unwound.is_err());
        assert!(recorded_signals_for_tests(pgid).is_empty());
        drop(group);
    }

    /// chela#328 (from #296/#349): the leader is reaped elsewhere DURING the SIGTERM grace.
    /// terminate stops, sends no SIGKILL (the pgid may be reused), names "reaped elsewhere",
    /// and the state is `ReapedElsewhere`, which is what makes the reserve leak (`Drop`). The
    /// hook runs on terminate's own thread, before the first grace poll.
    #[test]
    fn owner_terminate_stops_when_the_leader_is_reaped_during_the_grace() {
        let dir = temp_dir();
        // Leader and straggler ignore TERM, so only a SIGKILL could end the straggler.
        let ready = dir.path().join("ready");
        let (owner, _group, pgid) = owned(&format!(
            "trap '' TERM; sleep 30 & touch '{}'; sleep 0.3",
            ready.display()
        ));
        wait_for(&ready);
        BEFORE_GRACE_POLL.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                // SAFETY: blocking WNOWAIT probe, then a raw reap, of the leader this test spawned.
                unsafe {
                    let mut info: libc::siginfo_t = std::mem::zeroed();
                    let id = pgid as libc::id_t;
                    let flags = libc::WEXITED | libc::WNOWAIT;
                    assert_eq!(libc::waitid(libc::P_PID, id, &mut info, flags), 0);
                    assert_eq!(libc::waitpid(pgid, std::ptr::null_mut(), 0), pgid);
                }
            }));
        });
        let note = owner.terminate().unwrap_or_default();
        assert!(note.contains("reaped elsewhere"), "{note}");
        assert_eq!(owner.state(), LeaderState::ReapedElsewhere);
        let sent = recorded_signals_for_tests(pgid);
        assert!(sent.contains(&libc::SIGTERM), "control: TERM was sent");
        assert!(
            !sent.contains(&libc::SIGKILL),
            "SIGKILL after the reap elsewhere"
        );
        // SAFETY: probes the group this test spawned (macOS has no pidfd sweep to kill it).
        #[cfg(target_os = "macos")]
        assert_eq!(
            unsafe { libc::kill(-pgid, 0) },
            0,
            "a raw group kill reached the straggler"
        );
        // SAFETY: cleanup of the group this test spawned.
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
    }

    /// A leader that ignores TERM and leaves a TERM-ignoring straggler, so only a SIGKILL
    /// could end the straggler (chela#351).
    fn owned_with_straggler() -> (Arc<ReapOwner>, TrackedGroup, i32, tempfile::TempDir) {
        let dir = temp_dir();
        let ready = dir.path().join("ready");
        let (owner, group, pgid) = owned(&format!(
            "trap '' TERM; sleep 30 & touch '{}'; sleep 0.3",
            ready.display()
        ));
        wait_for(&ready);
        (owner, group, pgid, dir)
    }

    fn assert_term_only(pgid: i32) {
        let sent = recorded_signals_for_tests(pgid);
        assert!(sent.contains(&libc::SIGTERM), "control: TERM was sent");
        assert!(
            !sent.contains(&libc::SIGKILL),
            "SIGKILL after the leader was gone"
        );
        // SAFETY: cleanup of the group this test spawned.
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
    }

    /// chela#351: the leader is reaped elsewhere AFTER the last grace poll, before the
    /// post-loop `live()`. Same outcome as the in-loop arm: no SIGKILL (the pgid may be
    /// reused), the "reaped elsewhere" note, and `ReapedElsewhere` (which leaks the reserve).
    #[test]
    fn owner_terminate_stops_when_the_leader_is_reaped_after_the_last_poll() {
        let (owner, _group, pgid, _dir) = owned_with_straggler();
        BEFORE_POST_LOOP.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                // SAFETY: blocking WNOWAIT probe, then a raw reap, of the leader this test spawned.
                unsafe {
                    let mut info: libc::siginfo_t = std::mem::zeroed();
                    let id = pgid as libc::id_t;
                    let flags = libc::WEXITED | libc::WNOWAIT;
                    assert_eq!(libc::waitid(libc::P_PID, id, &mut info, flags), 0);
                    assert_eq!(libc::waitpid(pgid, std::ptr::null_mut(), 0), pgid);
                }
            }));
        });
        let note = owner.terminate().unwrap_or_default();
        assert!(note.contains("reaped elsewhere"), "{note}");
        assert_eq!(owner.state(), LeaderState::ReapedElsewhere);
        assert_term_only(pgid);
    }

    /// chela#351: the owner itself reaps the leader after the last grace poll (`Gone::Ours`):
    /// no SIGKILL, no error note, state `Reaped` (which frees the reserve).
    #[test]
    fn owner_terminate_sends_no_kill_when_the_leader_is_reaped_by_us_after_the_last_poll() {
        let (owner, _group, pgid, _dir) = owned_with_straggler();
        let reaper = Arc::clone(&owner);
        BEFORE_POST_LOOP.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                while reaper.try_reap().expect("reap").is_none() {
                    assert!(Instant::now() < deadline, "the leader never exited");
                    std::thread::sleep(POLL);
                }
            }));
        });
        let note = owner.terminate();
        assert!(matches!(owner.state(), LeaderState::Reaped(_)));
        assert!(note.is_none(), "{note:?}");
        assert_term_only(pgid);
    }

    /// chela#351: `terminate` clears both test hooks on every exit, consumed or not, so an
    /// unconsumed hook cannot leak into a later test on this thread. Here `terminate` returns
    /// at once (the leader is already gone), before either hook point.
    #[test]
    fn terminate_clears_unconsumed_test_hooks_on_early_return() {
        let (owner, _group, _pgid) = owned("exit 0");
        let deadline = Instant::now() + Duration::from_secs(5);
        while owner.try_reap().expect("reap").is_none() {
            assert!(Instant::now() < deadline, "the leader never exited");
            std::thread::sleep(POLL);
        }
        BEFORE_GRACE_POLL.with(|h| *h.borrow_mut() = Some(Box::new(|| panic!("leaked hook"))));
        BEFORE_POST_LOOP.with(|h| *h.borrow_mut() = Some(Box::new(|| panic!("leaked hook"))));
        assert!(owner.terminate().is_none());
        assert!(BEFORE_GRACE_POLL.with(|h| h.borrow().is_none()));
        assert!(BEFORE_POST_LOOP.with(|h| h.borrow().is_none()));
    }

    /// R5: the exit sweep lands exactly between `terminate`'s reap and its return (the
    /// unlocked `reap-owner-reaped` seam, so the order is fixed, no sleeps). Nothing is
    /// signalled after the `Reaped` transition, and nothing deadlocks.
    #[test]
    fn r5_terminate_and_sweep_race_is_ordered() {
        let _seam = seam_lock();
        let _clear = ClearSeam;
        let (owner, group, pgid) = owned("sleep 30");
        let mark = Arc::new(Mutex::new(None::<usize>));
        let thread = Arc::new(Mutex::new(None));
        let (m, t) = (Arc::clone(&mark), Arc::clone(&thread));
        set_seam_for_tests(Some(Box::new(move |point| {
            if point == "reap-owner-reaped"
                && *t.lock().unwrap() == Some(std::thread::current().id())
            {
                *m.lock().unwrap() = Some(recorded_signals_for_tests(pgid).len());
                assert!(kill_group_for_tests(pgid).is_empty());
            }
        })));
        let runner = Arc::clone(&owner);
        let note = within_2s(move || {
            *thread.lock().unwrap() = Some(std::thread::current().id());
            runner.terminate()
        });
        assert!(note.is_none(), "{note:?}");
        let reaped_at = mark.lock().unwrap().expect("the seam ran after the reap");
        assert!(matches!(owner.state(), LeaderState::Reaped(_)));
        assert_eq!(
            recorded_signals_for_tests(pgid).len(),
            reaped_at,
            "a signal was sent after the Reaped transition"
        );
        drop(group);
    }

    /// R5 (lock order): a sweep started while `terminate` holds the owner lock waits for it
    /// and then sees the final state; neither side deadlocks (registry then owner).
    #[test]
    fn r5_sweep_started_under_the_owner_lock_does_not_deadlock() {
        let _seam = seam_lock();
        let _clear = ClearSeam;
        let (owner, group, pgid) = owned("sleep 30");
        let thread = Arc::new(Mutex::new(None));
        let (done_tx, done_rx) = mpsc::channel();
        let done_tx = Mutex::new(done_tx);
        let t = Arc::clone(&thread);
        set_seam_for_tests(Some(Box::new(move |point| {
            if point == "reap-owner-locked"
                && *t.lock().unwrap() == Some(std::thread::current().id())
            {
                // The hook runs with the owner lock held: the sweep must be another thread.
                let tx = done_tx.lock().unwrap().clone();
                std::thread::spawn(move || {
                    let _ = tx.send(kill_group_for_tests(pgid));
                });
            }
        })));
        let runner = Arc::clone(&owner);
        let note = within_2s(move || {
            *thread.lock().unwrap() = Some(std::thread::current().id());
            runner.terminate()
        });
        assert!(note.is_none(), "{note:?}");
        // The sweep's failure lines are not asserted: a SIGKILL that lands while the leader
        // is still exiting can be answered EPERM, which main reports the same way.
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the sweep deadlocked against terminate");
        assert!(matches!(owner.state(), LeaderState::Reaped(_)));
        drop(group);
    }

    /// Counts the owner calls a sweep makes, then forwards them.
    struct Spy {
        inner: Arc<ReapOwner>,
        calls: AtomicUsize,
        kills: AtomicUsize,
    }

    impl SweepTarget for Spy {
        fn sweep_term(&self, stop_budget: &Cell<Duration>) -> Result<(), i32> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.sweep_term(stop_budget)
        }
        fn sweep_kill(&self, stop_budget: &Cell<Duration>) -> Result<(), i32> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.kills.fetch_add(1, Ordering::SeqCst);
            self.inner.sweep_kill(stop_budget)
        }
        fn sweep_gone(&self, stop_budget: &Cell<Duration>) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.sweep_gone(stop_budget)
        }
    }

    fn spied(script: &str) -> (Arc<ReapOwner>, Arc<Spy>, TrackedGroup, i32) {
        let owner = ReapOwner::new(leader(script));
        let spy = Arc::new(Spy {
            inner: Arc::clone(&owner),
            calls: AtomicUsize::new(0),
            kills: AtomicUsize::new(0),
        });
        let weak: Weak<Spy> = Arc::downgrade(&spy);
        let group = TrackedGroup::with_owner(owner.pid(), weak).expect("register");
        let pgid = owner.pid() as i32;
        (owner, spy, group, pgid)
    }

    /// R6: `terminate_all` reaches an owned group only through its owner: a leader that ends
    /// on SIGTERM is reaped by the sweep.
    #[test]
    fn r6_terminate_all_routes_through_owner() {
        let (owner, spy, group, pgid) = spied("sleep 30");
        let failures = terminate_group_for_tests(pgid, Duration::from_secs(2));
        assert!(failures.is_empty(), "{failures:?}");
        assert!(
            spy.calls.load(Ordering::SeqCst) > 0,
            "no owner call was made"
        );
        assert!(matches!(owner.state(), LeaderState::Reaped(_)));
        drop(group);
    }

    /// R6: a leader that ignores SIGTERM gets the owner's `sweep_kill` after the grace.
    #[test]
    fn r6_terminate_all_escalates_to_owner_sweep_kill() {
        let dir = temp_dir();
        let script = format!("trap '' TERM; {}", ready_script(dir.path(), "sleep 30"));
        let (owner, spy, group, pgid) = spied(&script);
        wait_for(&dir.path().join("ready"));
        let failures = terminate_group_for_tests(pgid, Duration::from_millis(300));
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(spy.kills.load(Ordering::SeqCst), 1, "sweep_kill not used");
        assert!(owner.reap_within(Duration::from_secs(2)).expect("reap"));
        drop(group);
    }

    /// R7: a group with no owner (bash, monitor, MCP) uses the shared group signal.
    #[test]
    fn r7_unowned_groups_use_the_shared_signal() {
        let mut child = leader("sleep 30");
        let pid = child.id();
        let group = TrackedGroup::new(pid).expect("register");
        let pgid = pid as i32;
        assert!(kill_group_for_tests(pgid).is_empty());
        assert_eq!(
            recorded_signals_for_tests(pgid),
            [libc::SIGSTOP, libc::SIGKILL]
        );
        let status = child.wait().expect("wait");
        assert!(!status.success());
        drop(group);
    }

    /// Round 1 (review A, I1): the leader exits on SIGTERM but a descendant in its group
    /// ignores it. The sweep must still escalate to SIGKILL for the group (the unreaped
    /// leader pins the pgid) and leave the leader reaped.
    #[test]
    fn r9_terminate_all_kills_term_ignoring_descendant_after_leader_exits() {
        let dir = temp_dir();
        let pidfile = dir.path().join("pid");
        let script = format!(
            "trap '' TERM; sleep 30 & echo $! > '{}'; trap 'exit 0' TERM; \
             touch '{}'; while :; do sleep 0.05; done",
            pidfile.display(),
            dir.path().join("ready").display()
        );
        let (owner, group, pgid) = owned(&script);
        wait_for(&dir.path().join("ready"));
        let descendant: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let failures = terminate_group_for_tests(pgid, Duration::from_millis(500));
        let survived = group_state(pgid) != GroupState::Gone;
        if survived {
            unsafe { libc::kill(descendant, libc::SIGKILL) };
        }
        assert!(!survived, "a TERM-ignoring descendant survived the sweep");
        assert!(recorded_signals_for_tests(pgid).contains(&libc::SIGKILL));
        assert!(failures.is_empty(), "{failures:?}");
        assert!(owner.reap_within(Duration::from_secs(2)).expect("reap"));
        assert!(matches!(owner.state(), LeaderState::Reaped(_)));
        drop(group);
    }

    /// Round 1 (review B, L2): `terminate_all` against an owner that already recorded
    /// `Reaped` or `ReapedElsewhere` sends no signal.
    #[test]
    fn r10_terminate_all_on_a_reaped_owner_sends_nothing() {
        let (owner, group, pgid) = owned("exit 0");
        assert!(owner.reap_within(Duration::from_secs(5)).expect("reap"));
        assert!(matches!(owner.state(), LeaderState::Reaped(_)));
        let stop_budget = Cell::new(Duration::ZERO);
        assert_eq!(owner.sweep_term(&stop_budget), Err(libc::ESRCH));
        assert_eq!(owner.sweep_kill(&stop_budget), Err(libc::ESRCH));
        assert!(terminate_group_for_tests(pgid, Duration::from_millis(200)).is_empty());
        assert!(
            recorded_signals_for_tests(pgid).is_empty(),
            "signalled after Reaped"
        );
        drop(group);
        let (owner, group, pgid) = owned("exit 0");
        let mut status = 0;
        // SAFETY: reaps the leader this test spawned.
        assert_eq!(unsafe { libc::waitpid(pgid, &mut status, 0) }, pgid);
        assert!(terminate_group_for_tests(pgid, Duration::from_millis(200)).is_empty());
        assert!(
            recorded_signals_for_tests(pgid).is_empty(),
            "signalled after ECHILD"
        );
        assert_eq!(owner.state(), LeaderState::ReapedElsewhere);
        drop(group);
    }

    /// chela#307 item 1 fixtures. Linux only: pidfds and `/proc` stat exist there alone.
    #[cfg(target_os = "linux")]
    mod linux {
        use super::*;
        use crate::subagent::orphans::linux::{pidfd_open, read_stat, sweep, Stat};

        /// Gone for our purposes: reaped by init, or a zombie waiting for it.
        fn dead(pid: i32) -> bool {
            read_stat(pid).is_none_or(|stat| stat.zombie)
        }

        fn wait_dead(pid: i32) -> bool {
            let deadline = Instant::now() + Duration::from_secs(3);
            while !dead(pid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            dead(pid)
        }

        fn pid_in(path: &Path) -> i32 {
            wait_for(path);
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Ok(text) = std::fs::read_to_string(path) {
                    if let Ok(pid) = text.trim().parse() {
                        return pid;
                    }
                }
                assert!(Instant::now() < deadline, "no pid in {}", path.display());
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        fn cleanup(pid: i32) {
            if !dead(pid) {
                // SAFETY: cleanup of this test's own sleeper when an assertion fails.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }

        /// SIGKILLs the whole group `child` leads, then reaps `child`: nothing it spawned stays.
        fn kill_group_and_reap(child: &mut Child) {
            // SAFETY: signals the group of this test's own leader.
            unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
            let _ = child.wait();
        }

        fn reap_elsewhere(pgid: i32) {
            let mut status = 0;
            // SAFETY: reaps the leader this test spawned; it exits on its own.
            assert_eq!(unsafe { libc::waitpid(pgid, &mut status, 0) }, pgid);
        }

        /// Our own zombie children in `pgid`: with no subreaper there is none after a run (the
        /// leader leads it and was reaped, the members went to init).
        fn our_zombies_in(pgid: i32) -> Vec<i32> {
            let mut found = Vec::new();
            for task in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
                let text =
                    std::fs::read_to_string(task.path().join("children")).unwrap_or_default();
                found.extend(
                    text.split_whitespace()
                        .filter_map(|p| p.parse::<i32>().ok())
                        .filter(|p| read_stat(*p).is_some_and(|s| s.zombie && s.pgid == pgid)),
                );
            }
            found
        }

        /// A leader that forks a `sleep 300` into its group and exits at once.
        fn leader_with_grandchild(dir: &Path) -> (Arc<ReapOwner>, TrackedGroup, i32, i32) {
            let script = format!("sleep 300 & echo $! > '{}/gc'; exit 0", dir.display());
            let (owner, group, pgid) = owned(&script);
            let grandchild = pid_in(&dir.join("gc"));
            (owner, group, pgid, grandchild)
        }

        /// S1: the leader is reaped elsewhere; its grandchild is killed, and the note does not
        /// say descendants may survive. No group signal is sent.
        #[test]
        fn s1_echild_descendant_is_killed() {
            let dir = temp_dir();
            let (owner, group, pgid, grandchild) = leader_with_grandchild(dir.path());
            reap_elsewhere(pgid);
            let note = owner.terminate().unwrap_or_default();
            let gone = wait_dead(grandchild);
            cleanup(grandchild);
            assert!(gone, "the descendant survived: {note}");
            assert!(!note.contains("may survive"), "{note}");
            assert!(note.contains("reaped elsewhere"), "{note}");
            assert!(
                recorded_signals_for_tests(pgid).is_empty(),
                "a group signal was sent after ECHILD"
            );
            drop(group);
        }

        /// S1 (normal exit, Q3): the owner reaps the leader itself; the member is killed by
        /// the one sweep, and a second call returns the same result.
        #[test]
        fn s1_normal_exit_kills_surviving_members() {
            let dir = temp_dir();
            let (owner, group, pgid, grandchild) = leader_with_grandchild(dir.path());
            let deadline = Instant::now() + Duration::from_secs(5);
            while owner.try_reap().expect("reap").is_none() {
                assert!(Instant::now() < deadline, "the leader never exited");
                std::thread::sleep(POLL);
            }
            let swept = owner.sweep_orphans(REAP_GRACE);
            let again = owner.sweep_orphans(REAP_GRACE);
            let gone = wait_dead(grandchild);
            cleanup(grandchild);
            assert!(gone, "the member outlived its leader");
            assert_eq!(swept.killed, 1);
            assert!(swept.limit.is_none(), "{:?}", swept.limit);
            assert_eq!(again.killed, 1, "the sweep runs once");
            assert!(
                recorded_signals_for_tests(pgid).is_empty(),
                "a group signal followed the reap"
            );
            drop(group);
        }

        /// S2: a two-level chain; both levels are killed.
        #[test]
        fn s2_nested_descendants_reaped() {
            let dir = temp_dir();
            let d = dir.path().display();
            let script = format!(
                "sh -c \"sleep 300 & echo \\$! > '{d}/leaf'; wait\" & echo $! > '{d}/mid'; \
                 while [ ! -s '{d}/leaf' ]; do sleep 0.02; done; exit 0"
            );
            let (owner, group, pgid) = owned(&script);
            let (mid, leaf) = (
                pid_in(&dir.path().join("mid")),
                pid_in(&dir.path().join("leaf")),
            );
            reap_elsewhere(pgid);
            let note = owner.terminate().unwrap_or_default();
            let (m, l) = (wait_dead(mid), wait_dead(leaf));
            cleanup(mid);
            cleanup(leaf);
            assert!(m, "the middle level survived: {note}");
            assert!(l, "the leaf survived: {note}");
            drop(group);
        }

        /// S3: our own direct child that leads its own group is never signalled.
        #[test]
        fn s3_foreign_direct_child_untouched() {
            let dir = temp_dir();
            let (owner, group, pgid, grandchild) = leader_with_grandchild(dir.path());
            let mut foreign = leader("exec sleep 300");
            let foreign_pid = foreign.id() as i32;
            reap_elsewhere(pgid);
            let note = owner.terminate().unwrap_or_default();
            let killed = wait_dead(grandchild);
            let untouched = foreign.try_wait().expect("poll").is_none();
            kill_group_and_reap(&mut foreign);
            cleanup(grandchild);
            assert!(killed, "control: the member must be killed: {note}");
            assert!(
                untouched,
                "a foreign direct child {foreign_pid} was signalled"
            );
            drop(group);
        }

        /// S4: the stat read after `pidfd_open` disagrees (a reused pid, simulated): no signal.
        #[test]
        fn s4_pidfd_verification_skips_mismatch() {
            let dir = temp_dir();
            let (owner, group, pgid, grandchild) = leader_with_grandchild(dir.path());
            let start = owner.leader_start;
            reap_elsewhere(pgid);
            let lying = move |pid: i32| {
                read_stat(pid).map(|stat| Stat {
                    pgid: pgid + 1,
                    ..stat
                })
            };
            let swept = sweep(pgid, start, Duration::from_millis(300), &pidfd_open, &lying);
            let skipped = !dead(grandchild);
            let control = sweep(pgid, start, Duration::from_secs(1), &pidfd_open, &read_stat);
            let gone = wait_dead(grandchild);
            cleanup(grandchild);
            assert!(skipped, "a mismatching stat was still signalled");
            assert_eq!(swept.killed, 0);
            assert_eq!(control.killed, 1, "control: the real stat matches");
            assert!(gone);
            drop((owner, group));
        }

        /// S5: a process that started before the leader cannot be a member (a reused pgid):
        /// skipped, then killed once the leader start is early enough (control).
        #[test]
        fn s5_member_older_than_leader_is_skipped() {
            let dir = temp_dir();
            let (owner, group, pgid, grandchild) = leader_with_grandchild(dir.path());
            let start = owner.leader_start.expect("leader start");
            reap_elsewhere(pgid);
            let late = sweep(
                pgid,
                Some(u64::MAX),
                Duration::from_millis(300),
                &pidfd_open,
                &read_stat,
            );
            let skipped = !dead(grandchild);
            let control = sweep(
                pgid,
                Some(start),
                Duration::from_secs(1),
                &pidfd_open,
                &read_stat,
            );
            let gone = wait_dead(grandchild);
            cleanup(grandchild);
            assert!(
                skipped && late.killed == 0,
                "an older process was signalled"
            );
            assert_eq!(control.killed, 1);
            assert!(gone);
            drop((owner, group));
        }

        /// S8: no subreaper. After a subagent run no zombie of ours lingers, and a direct child
        /// in another group keeps the `kill(-pgid, 0)` "group is empty" semantics the bash tool
        /// and the MCP sweep rely on.
        #[test]
        fn s8_no_zombie_of_ours_and_group_probe_semantics_hold() {
            let dir = temp_dir();
            // `exec`: the leader is the sleeper, so its group has exactly one member.
            let mut other = leader("exec sleep 300");
            let other_pgid = other.id() as i32;
            let (owner, group, pgid, grandchild) = leader_with_grandchild(dir.path());
            reap_elsewhere(pgid);
            let _ = owner.terminate();
            assert!(wait_dead(grandchild));
            cleanup(grandchild);
            // SAFETY: signal 0 probes the group of this test's own sleeper.
            let live_probe = unsafe { libc::kill(-other_pgid, 0) };
            kill_group_and_reap(&mut other);
            // SAFETY: as above; the group is empty once its only member is reaped.
            let probe = || unsafe { libc::kill(-other_pgid, 0) };
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut empty_probe = probe();
            let mut errno = std::io::Error::last_os_error().raw_os_error();
            while empty_probe != -1 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
                empty_probe = probe();
                errno = std::io::Error::last_os_error().raw_os_error();
            }
            assert_eq!(live_probe, 0);
            assert_eq!(empty_probe, -1, "a reaped group must probe as empty");
            assert_eq!(errno, Some(libc::ESRCH));
            let zombies = our_zombies_in(pgid);
            assert!(zombies.is_empty(), "zombies of ours: {zombies:?}");
            drop(group);
        }

        /// S6 (Linux part): an unusable `pidfd_open` or an unreadable leader start is a limit.
        #[test]
        fn s6_linux_limits_are_reported() {
            let denied = |_: i32| -> std::io::Result<std::os::fd::OwnedFd> {
                Err(std::io::Error::from_raw_os_error(libc::EPERM))
            };
            let pgid = unsafe { libc::getpgrp() };
            // A group that does not exist has no candidates: no open, no limit.
            let swept = sweep(
                pgid + 1_000_000,
                Some(0),
                Duration::from_millis(50),
                &denied,
                &read_stat,
            );
            assert!(
                swept.limit.is_none(),
                "no candidates, so no open and no limit"
            );
            // A real candidate: our own leader in a fresh group, with a member (`sleep`) that
            // started after it. The test process is no candidate: under nextest it leads its
            // own group, and a group's leader is never swept as a member.
            let dir = temp_dir();
            let script = format!("sleep 300 & echo $! > '{}/m'; wait", dir.path().display());
            let mut child = leader(&script);
            let child_pgid = child.id() as i32;
            let member = pid_in(&dir.path().join("m"));
            let own = read_stat(child_pgid).expect("leader stat");
            let swept = sweep(
                child_pgid,
                Some(own.start),
                Duration::from_millis(50),
                &denied,
                &read_stat,
            );
            let limit = swept.limit.clone();
            let swept = sweep(
                child_pgid,
                None,
                Duration::from_millis(50),
                &pidfd_open,
                &read_stat,
            );
            let start_limit = swept.limit.clone();
            kill_group_and_reap(&mut child);
            cleanup(member);
            let limit = limit.expect("a denied pidfd_open is reported");
            assert!(limit.contains("pidfd_open unavailable"), "{limit}");
            assert!(start_limit.expect("limit").contains("start time"));
        }
    }

    /// chela#307 hygiene premise: every direct child of this process either shares our process
    /// group or leads its own, so a zombie child that does neither is an adopted orphan. The
    /// premise holds only while no code joins a child to a foreign group.
    #[test]
    fn s5_no_child_is_joined_to_a_foreign_group() {
        fn scan(dir: &Path, hits: &mut Vec<String>) {
            let needle = concat!("process", "_group(");
            for entry in std::fs::read_dir(dir).expect("read_dir").flatten() {
                let path = entry.path();
                if path.is_dir() {
                    scan(&path, hits);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    let text = std::fs::read_to_string(&path).unwrap_or_default();
                    for (n, line) in text.lines().enumerate() {
                        let code = line.trim_start();
                        if code.starts_with("//") {
                            continue;
                        }
                        let joins = code.contains(concat!("set", "pgid("))
                            || code.contains(concat!("set", "pgrp("));
                        let foreign = code.match_indices(needle).any(|(i, _)| {
                            let before = code[..i].chars().last();
                            if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                                return false;
                            }
                            let args = code[i + needle.len()..].split(')').next().unwrap_or("");
                            let last = args.rsplit(',').next().unwrap_or("").trim();
                            // `group` is the launch request's field: every caller sets 0.
                            !matches!(last, "0" | "group")
                        });
                        if joins || foreign {
                            hits.push(format!("{}:{}: {code}", path.display(), n + 1));
                        }
                    }
                }
            }
        }
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut hits = Vec::new();
        for entry in std::fs::read_dir(&crates).expect("crates dir").flatten() {
            for sub in ["src", "tests"] {
                let dir = entry.path().join(sub);
                if dir.is_dir() {
                    scan(&dir, &mut hits);
                }
            }
        }
        assert!(hits.is_empty(), "a child joins a foreign group: {hits:#?}");
    }

    /// S6: a sweep that could not run says why: descendants may survive. Same wording on
    /// every unix.
    #[test]
    fn s6_sweep_limit_is_reported() {
        let swept = orphans::Swept {
            killed: 0,
            limit: Some("pidfd_open unavailable: Operation not permitted".into()),
        };
        let note = reaped_elsewhere_note(&swept);
        assert!(note.contains("descendants may survive"), "{note}");
        assert!(note.contains("pidfd_open unavailable"), "{note}");
    }

    /// S7: macOS has no subreaper: a leader reaped elsewhere still gets no group signal and
    /// the note states the limit.
    #[cfg(target_os = "macos")]
    #[test]
    fn s7_macos_echild_documents_limit() {
        let (owner, group, pgid) = owned("exit 0");
        let mut status = 0;
        // SAFETY: reaps the leader this test spawned.
        assert_eq!(unsafe { libc::waitpid(pgid, &mut status, 0) }, pgid);
        let note = owner.terminate().unwrap_or_default();
        assert!(note.contains("descendants may survive"), "{note}");
        assert!(note.contains("macOS: no subreaper"), "{note}");
        assert!(recorded_signals_for_tests(pgid).is_empty());
        drop(group);
    }
}
