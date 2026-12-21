//! chela#59: one reap owner per subagent child.
//!
//! INVARIANT: a subagent leader pid is signalled and reaped by exactly one owner, a
//! [`ReapOwner`]. Every path goes through it (the wait loop, `terminate`, the panic guard and
//! both exit sweeps, which reach it through `chela_policy::process_registry::SweepTarget`).
//! Once the owner records `Reaped` or `ReapedElsewhere`, no path sends a signal to that pid
//! or `-pgid`: the pid may already belong to another process. While the state is `Live` the
//! leader is unreaped (running or a zombie), so it pins its pgid and `kill(-pgid)` is safe.
//!
//! LOCK ORDER: registry, then owner. The sweeps call into the owner while holding (or after
//! releasing) the registry lock; the owner never takes the registry lock while it holds its
//! own (no `TrackedGroup` create or drop, no sweep, from inside a locked section). Every
//! locked section makes non-blocking syscalls only (`try_wait`, `waitid(WNOHANG)`, `kill`);
//! every sleep happens with the lock released.

use std::process::{Child, ExitStatus};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use chela_kernel::capability::SpawnedChild;
#[cfg(unix)]
use chela_kernel::interrupt::TERM_GRACE;
use chela_policy::process_registry::{seam, SweepTarget};

use super::{terminate_note, POLL, REAP_GRACE};

/// What the owner knows about the leader. `Reaped` and `ReapedElsewhere` are final.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeaderState {
    Live,
    Reaped(ExitStatus),
    /// ECHILD: something outside the owner reaped it, so its pid and pgid may be reused.
    ReapedElsewhere,
}

/// The child as spawned: a launch's [`SpawnedChild`] also carries the task-budget reserve,
/// which is released when the owner (the last holder) is dropped, as it was with the child.
pub(crate) enum Held {
    Plain(Child),
    Spawned(SpawnedChild),
}

impl From<Child> for Held {
    fn from(child: Child) -> Self {
        Self::Plain(child)
    }
}

impl From<SpawnedChild> for Held {
    fn from(child: SpawnedChild) -> Self {
        Self::Spawned(child)
    }
}

impl Held {
    fn child(&mut self) -> &mut Child {
        match self {
            Self::Plain(child) => child,
            Self::Spawned(child) => child,
        }
    }
}

struct Inner {
    child: Held,
    state: LeaderState,
}

pub(crate) struct ReapOwner {
    pid: u32,
    pgid: i32,
    inner: Mutex<Inner>,
}

/// A non-consuming look at the leader (`waitid` with `WNOWAIT`): a zombie stays in place and
/// keeps pinning its pgid.
#[cfg(unix)]
enum Peek {
    Running,
    Exited,
    Gone,
}

#[cfg(unix)]
fn peek(pid: u32) -> Peek {
    // SAFETY: an all-zero siginfo_t is a valid out-parameter; WNOHANG|WNOWAIT neither block
    // nor consume the child's status.
    let (rc, who) = unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        let rc = libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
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
        return if std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
            Peek::Gone
        } else {
            Peek::Running
        };
    }
    if who == 0 {
        Peek::Running
    } else {
        Peek::Exited
    }
}

impl Inner {
    /// One non-blocking reap attempt. `Ok(None)`: still running.
    fn reap_step(&mut self) -> std::io::Result<Option<ExitStatus>> {
        match self.state {
            LeaderState::Reaped(status) => return Ok(Some(status)),
            LeaderState::ReapedElsewhere => return Err(echild()),
            LeaderState::Live => {}
        }
        match self.child.child().try_wait() {
            Ok(Some(status)) => {
                self.state = LeaderState::Reaped(status);
                Ok(Some(status))
            }
            Ok(None) => Ok(None),
            Err(error) => {
                #[cfg(unix)]
                if error.raw_os_error() == Some(libc::ECHILD) {
                    self.state = LeaderState::ReapedElsewhere;
                }
                Err(error)
            }
        }
    }

    /// Before any signal: a leader reaped behind our back is recorded as such. Without this
    /// a `Live` state would be stale and the signal would go to a possibly reused pgid.
    fn refresh(&mut self, pid: u32) {
        #[cfg(unix)]
        if self.state == LeaderState::Live && matches!(peek(pid), Peek::Gone) {
            self.state = LeaderState::ReapedElsewhere;
        }
        #[cfg(not(unix))]
        let _ = pid;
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

impl ReapOwner {
    pub(crate) fn new(child: impl Into<Held>) -> Arc<Self> {
        let mut child = child.into();
        let pid = child.child().id();
        Arc::new(Self {
            pid,
            pgid: pid as i32,
            inner: Mutex::new(Inner {
                child,
                state: LeaderState::Live,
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

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn state(&self) -> LeaderState {
        self.lock().state
    }

    /// The wait loop's poll. `Err` with ECHILD once the leader was reaped elsewhere.
    pub(crate) fn try_reap(&self) -> std::io::Result<Option<ExitStatus>> {
        self.lock().reap_step()
    }

    /// Sends `sig` to the group unless the leader is reaped. `Ok` also when nothing was sent.
    #[cfg(unix)]
    fn signal_live(&self, sig: libc::c_int) -> Result<(), i32> {
        let mut inner = self.lock();
        inner.refresh(self.pid);
        if inner.state != LeaderState::Live {
            return Ok(());
        }
        if chela_policy::process_registry::signal(self.pgid, sig) {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
        }
    }

    /// SIGKILL the leader (a refused spawn: the group was killed by the registration) and
    /// reap it within [`REAP_GRACE`]. `None` when that worked.
    pub(crate) fn kill_and_reap(&self) -> Option<String> {
        let mut errors = Vec::new();
        {
            let mut inner = self.lock();
            inner.refresh(self.pid);
            if inner.state == LeaderState::Live {
                if let Some(error) = inner.child.child().kill().err() {
                    errors.push(format!("kill failed: {error}"));
                }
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

    /// Polls the reap until `grace`, sleeping with the lock released. `Ok(true)` also when
    /// the leader was already reaped by anyone.
    fn reap_within(&self, grace: Duration) -> std::io::Result<bool> {
        let deadline = Instant::now() + grace;
        loop {
            match self.try_reap() {
                Ok(Some(_)) => return Ok(true),
                Ok(None) => {}
                Err(error) if is_echild(&error) => return Ok(true),
                Err(error) => return Err(error),
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(POLL);
        }
    }

    /// SIGTERM the group, [`TERM_GRACE`] for the leader to exit, then SIGKILL the group if it
    /// is still alive, then a bounded reap. The note names a kill error or a leader still
    /// running. A leader reaped elsewhere (ECHILD) gets no signal at all, since its pgid may
    /// be reused, so descendants it left behind can survive (chela#296).
    ///
    /// The leader is reaped LAST, after the group SIGKILL: a zombie leader pins the pgid, so
    /// that kill can never reach a reused group, and no signal follows the reap.
    #[cfg(unix)]
    pub(crate) fn terminate(&self) -> Option<String> {
        let gone = |error: &std::io::Error| {
            format!(
                "wait failed: {error}; reaped elsewhere, group not signalled \
                 (descendants may survive)"
            )
        };
        let mut errors = Vec::new();
        {
            let mut inner = self.lock();
            // A hook here runs with the owner lock held: it must not sweep inline.
            seam("reap-owner-locked");
            inner.refresh(self.pid);
            match inner.state {
                LeaderState::Reaped(_) => return None,
                LeaderState::ReapedElsewhere => return Some(gone(&echild())),
                LeaderState::Live => {}
            }
            if !chela_policy::process_registry::signal(self.pgid, libc::SIGTERM) {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    errors.push(format!("kill({}) failed: {error}", libc::SIGTERM));
                }
            }
        }
        let deadline = Instant::now() + TERM_GRACE;
        loop {
            {
                let mut inner = self.lock();
                inner.refresh(self.pid);
                match inner.state {
                    LeaderState::Reaped(_) => break,
                    LeaderState::ReapedElsewhere => return Some(gone(&echild())),
                    LeaderState::Live => {
                        if matches!(peek(self.pid), Peek::Exited) {
                            break;
                        }
                    }
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(POLL);
        }
        {
            let mut inner = self.lock();
            inner.refresh(self.pid);
            match inner.state {
                LeaderState::ReapedElsewhere => return Some(gone(&echild())),
                LeaderState::Reaped(_) => {}
                LeaderState::Live => {
                    // Live: the leader, running or zombie, still pins the pgid.
                    if chela_policy::process_registry::signal(self.pgid, 0)
                        && !chela_policy::process_registry::signal(self.pgid, libc::SIGKILL)
                    {
                        let error = std::io::Error::last_os_error();
                        if error.raw_os_error() != Some(libc::ESRCH) {
                            errors.push(format!("kill({}) failed: {error}", libc::SIGKILL));
                        }
                    }
                }
            }
        }
        let reaped = match self.reap_within(REAP_GRACE) {
            Ok(done) => {
                if done && matches!(self.state(), LeaderState::Reaped(_)) {
                    // Between the lock sections: no lock held, so a hook may sweep here.
                    seam("reap-owner-reaped");
                }
                done
            }
            Err(error) => {
                errors.push(format!("wait failed: {error}"));
                false
            }
        };
        terminate_note(reaped, errors)
    }

    /// chela#1234/#59: the panic path. Kills the group and reaps the leader (bounded) unless
    /// the owner already knows the leader is gone.
    #[cfg(unix)]
    fn panic_cleanup(&self) {
        {
            let mut inner = self.lock();
            inner.refresh(self.pid);
            if inner.state != LeaderState::Live {
                return;
            }
            if !chela_policy::process_registry::signal(self.pgid, libc::SIGKILL) {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    log_bounded(&format!("[agents] panic cleanup: kill failed: {error}"));
                }
            }
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match self.try_reap() {
                Ok(Some(_)) => break,
                Ok(None) => {}
                Err(error) => {
                    if !is_echild(&error) {
                        log_bounded(&format!("[agents] panic cleanup: waitpid failed: {error}"));
                    }
                    break;
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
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

/// A diagnostic from a Drop during a panic: bounded, never panics.
#[cfg(unix)]
fn log_bounded(line: &str) {
    chela_policy::bounded_stderr::bounded_stderr_line(
        line,
        chela_policy::bounded_stderr::FORCE_EXIT_STDERR_WAIT,
    );
}

impl SweepTarget for ReapOwner {
    fn sweep_term(&self) -> Result<(), i32> {
        #[cfg(unix)]
        {
            self.signal_live(libc::SIGTERM)
        }
        #[cfg(not(unix))]
        {
            Ok(())
        }
    }

    fn sweep_kill(&self) -> Result<(), i32> {
        #[cfg(unix)]
        {
            self.signal_live(libc::SIGKILL)
        }
        #[cfg(not(unix))]
        {
            Ok(())
        }
    }

    fn sweep_gone(&self) -> bool {
        match self.try_reap() {
            Ok(Some(_)) => true,
            Ok(None) => false,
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
mod tests {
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
        fn sweep_term(&self) -> Result<(), i32> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.sweep_term()
        }
        fn sweep_kill(&self) -> Result<(), i32> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.kills.fetch_add(1, Ordering::SeqCst);
            self.inner.sweep_kill()
        }
        fn sweep_gone(&self) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.sweep_gone()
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

    /// R7: a group with no owner (bash, monitor, MCP) keeps the raw group signal.
    #[test]
    fn r7_unowned_groups_unchanged() {
        let mut child = leader("sleep 30");
        let pid = child.id();
        let group = TrackedGroup::new(pid).expect("register");
        let pgid = pid as i32;
        assert!(kill_group_for_tests(pgid).is_empty());
        assert_eq!(recorded_signals_for_tests(pgid), vec![libc::SIGKILL]);
        let status = child.wait().expect("wait");
        assert!(!status.success());
        drop(group);
    }
}
