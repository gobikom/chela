//! chela#999 PR-1: `--proactive` for the plain `--interactive` REPL. A
//! `chela-wake` thread nudges the input channel with a payload-free
//! `PlainInput::Wake` when the hub has a wake ready; the REPL consumes the
//! wake only after any waiting human line and after reading the STOP files
//! (Invariant PROACTIVE-BOUNDED), and (chela#999 PR-4) only while the session goal
//! is active (Invariant GOAL-GATED-WAKE). Without the flag nothing here runs.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
#[cfg(any(unix, test))]
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use chela_context::ledger::{
    canonical_cwd, Ledger, LedgerClock, LedgerError, LedgerErrorKind, SystemClock,
};
use chela_context::store::{GoalRow, MailProbe, StoreErrorKind};
use chela_context::SessionStore;
use chela_kernel::conversation::MailStatus;
use chela_kernel::interrupt::CancellationToken;
use chela_kernel::wake::{
    self, GoalState, LedgerTrigger, MailTrigger, Stop, TriggerAction, WakeCloser, WakeEvent,
    WakeHub, WakeSource, MIN_WAKE_GAP, WATCH_BACKOFF,
};
use chela_kernel::ConversationRuntime;
use chela_tools::budget::{Kind, ProactiveBudget, UnsavedNote};
use chela_tools::subagent::Background;
use chela_transport::Event;

const POLL: Duration = Duration::from_millis(250);
/// The short retry after the watch's writer met a transient lock (`BUSY`/`LOCKED`): a busy
/// database is contention, not a fault, so it never takes the 300 s fault backoff
/// (chela#43 P6-d fix round 2).
const WATCH_BUSY_RETRY: Duration = Duration::from_secs(1);

/// The session's proactive state, absent when a soft STOP was present at startup.
pub(crate) struct Proactive {
    pub(crate) hub: Arc<WakeHub>,
    /// One `Wake` nudge outstanding at a time.
    pub(crate) nudged: Arc<AtomicBool>,
    /// chela#999 PR-2: the session budget (wakes, starts, cost).
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) budget: Option<Arc<ProactiveBudget>>,
    /// chela#999 PR-4: the goal gate holds wakes; the wake thread sends no nudge (G19).
    pub(crate) goal_held: Arc<AtomicBool>,
    /// The STOP latch shared with the REPL's `/proactive resume`.
    halt: Arc<HaltLatch>,
    /// chela#43 P2-c2a: the mail wake poller; `None` without a session store.
    pub(crate) mail: Option<Arc<Mutex<MailPoll>>>,
}

/// chela#43 P2-c2a: what the wake thread needs to offer [`WakeSource::Mail`]: the kernel's
/// published [`MailStatus`], this session's probe and the level trigger.
pub(crate) struct MailPoll {
    status: Arc<Mutex<MailStatus>>,
    probe: MailProbe,
    trigger: MailTrigger,
}

impl MailPoll {
    pub(crate) fn new(status: Arc<Mutex<MailStatus>>, probe: MailProbe) -> Self {
        let trigger = MailTrigger::default();
        Self {
            status,
            probe,
            trigger,
        }
    }

    /// The poller for `runtime`'s session store; `None` without one (said once if it fails).
    pub(crate) fn of<C, T>(runtime: &ConversationRuntime<C, T>) -> Option<Self>
    where
        C: chela_kernel::ApiClient,
        T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
    {
        match runtime.session_store()?.mail_probe() {
            Ok(probe) => Some(Self::new(runtime.mail_status(), probe)),
            Err(e) => {
                elog!("chela: [proactive] mail wake off: {e}");
                None
            }
        }
    }

    /// One trigger poll; a probe error is the trigger's fault (logged per transition).
    fn poll(&mut self, now: Instant, hub: &WakeHub) {
        let status = self
            .status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let probe = &self.probe;
        self.trigger
            .poll(now, &status, hub, |ex| probe.eligible(ex));
    }
}

/// The hub idle Ctrl-C clears (the signal thread starts before the hub).
static INSTALLED: OnceLock<Arc<WakeHub>> = OnceLock::new();

pub(crate) fn installed_hub() -> Option<&'static WakeHub> {
    INSTALLED.get().map(Arc::as_ref)
}

/// The agent id as a STOP-file suffix, only when it is a safe file name.
pub(crate) fn session_name(agent_id: &str) -> Option<String> {
    let ok = (1..=64).contains(&agent_id.len())
        && agent_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && agent_id != "."
        && agent_id != "..";
    ok.then(|| agent_id.to_string())
}

/// Largest STOP file read; anything bigger is a problem, read as Soft.
const STOP_MAX: u64 = 64;

/// One STOP file: `Ok(None)` when absent, else the level and whether the
/// content was unrecognised (non-empty, neither `hard` nor `soft`). Only the
/// first line counts; `hard` is trimmed and ASCII case-insensitive. Never
/// follows a symlink, never blocks on a FIFO, never reads more than
/// `STOP_MAX + 1` bytes; the type and size come from the open handle (no
/// check-then-open gap).
fn read_stop(path: &Path) -> Result<Option<(Stop, bool)>, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let meta = file.metadata().map_err(|error| error.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    // Within the cap, a non-UTF-8 byte or a BOM never hides a `hard` first line (lossy
    // decode); a file over the cap is not read (T-H8), whatever it says.
    let mut bytes = Vec::new();
    file.take(STOP_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    let text = String::from_utf8_lossy(&bytes);
    let parsed = parse_stop(text.strip_prefix('\u{feff}').unwrap_or(&text));
    if meta.len() > STOP_MAX {
        return Err(format!("larger than {STOP_MAX} bytes"));
    }
    Ok(Some(parsed))
}

/// chela#1048: the level of STOP-file text, and whether it was unrecognised.
fn parse_stop(text: &str) -> (Stop, bool) {
    let first = text.lines().next().unwrap_or("").trim();
    if first.eq_ignore_ascii_case("hard") {
        (Stop::Hard, false)
    } else {
        let odd = !text.trim().is_empty() && !first.eq_ignore_ascii_case("soft");
        (Stop::Soft, odd)
    }
}

/// A hard STOP is in force; used in STOP read diagnostics.
static HELD_HARD: AtomicBool = AtomicBool::new(false);

/// The log line for a STOP read problem; never echoes file content.
fn problem_message(problem: &str, held_hard: bool) -> String {
    if held_hard {
        format!("{problem}; keeping the hard STOP")
    } else {
        // chela#1074: say that a `hard` in an unreadable file is not enforced.
        format!(
            "{problem}; read as soft (wakes held, agents keep running): \
             a `hard` in this file is NOT enforced"
        )
    }
}

/// chela#1074: the one-shot log line for a STOP read problem; a one-shot exits as STOPPED.
fn one_shot_problem_message(problem: &str) -> String {
    format!("{problem}; treated as STOP")
}

/// The log line for unrecognised STOP content; never echoes the content.
fn odd_message(path: &Path) -> String {
    format!(
        "{}: content is not `hard`; read as soft (wakes held, agents keep running)",
        path.display()
    )
}

/// Log a STOP read problem once per change, not once per poll (AC4); a clean
/// read (`None`) re-arms it.
fn log_once(problem: Option<String>) {
    static LAST: Mutex<Option<String>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    if *last == problem {
        return;
    }
    *last = problem.clone();
    drop(last);
    if let Some(message) = problem {
        elog!("chela: [proactive] {message}");
    }
}

/// Read `<home>/proactive/STOP`, then `STOP-<session>`. A first line of
/// `hard` (any case, trimmed) is Hard, any other content Soft, absent None. A
/// symlink, a non-regular file, a file over 64 bytes or any other read error
/// is Soft (fail closed for wakes; Soft never halts) and reported as
/// `unreadable`; the halt latch keeps an earlier Hard through it. Logged once
/// per change. A Hard wins over a Soft or an unreadable file.
#[cfg(test)]
fn stop_state(home: &Path, session: Option<&str>) -> (Stop, Option<PathBuf>, bool) {
    let read = read_stops(home, session);
    log_once(read.diagnostic);
    (read.level, read.path, read.unreadable)
}

struct StopRead {
    level: Stop,
    path: Option<PathBuf>,
    unreadable: bool,
    diagnostic: Option<String>,
}

fn read_stops(home: &Path, session: Option<&str>) -> StopRead {
    let dir = home.join("proactive");
    let mut paths = vec![dir.join("STOP")];
    if let Some(name) = session {
        paths.push(dir.join(format!("STOP-{name}")));
    }
    let (mut found, mut messages, mut unreadable) = ((Stop::None, None), Vec::new(), false);
    for path in paths {
        let stop = match read_stop(&path) {
            Ok(Some((stop, odd))) => {
                if odd {
                    messages.push(odd_message(&path));
                }
                stop
            }
            Ok(None) => continue,
            Err(error) => {
                unreadable = true;
                let held = HELD_HARD.load(Ordering::SeqCst);
                messages.push(problem_message(
                    &format!("cannot read {}: {error}", path.display()),
                    held,
                ));
                Stop::Soft
            }
        };
        if found.0 == Stop::None || (stop == Stop::Hard && found.0 == Stop::Soft) {
            found = (stop, Some(path));
        }
    }
    StopRead {
        level: found.0,
        path: found.1,
        unreadable,
        diagnostic: (!messages.is_empty()).then(|| messages.join("\nchela: [proactive] ")),
    }
}

/// One-shot treats either STOP level as actionable. Latch immediately, before
/// formatting diagnostics or touching the second path.
pub(crate) fn probe_one_shot_stop(home: &Path, session: Option<&str>, observe: &mut dyn FnMut()) {
    let dir = home.join("proactive");
    for path in std::iter::once(dir.join("STOP"))
        .chain(session.map(|name| dir.join(format!("STOP-{name}"))))
    {
        match read_stop(&path) {
            Ok(None) => continue,
            Ok(Some((_, odd))) => {
                observe();
                log_once(odd.then(|| odd_message(&path)));
            }
            Err(error) => {
                observe();
                log_once(Some(one_shot_problem_message(&format!(
                    "cannot read {}: {error}",
                    path.display()
                ))));
            }
        }
        return;
    }
    log_once(None);
}

/// A session started with `--proactive` and a STOP file present: not armed
/// (B9), but the kill switch is still enforced by [`spawn_halt_thread`].
pub(crate) struct Unarmed {
    halt: Arc<HaltLatch>,
}

pub(crate) enum Setup {
    #[cfg_attr(not(unix), allow(dead_code))]
    Armed(Proactive),
    Unarmed(Unarmed),
}

/// Start the wake thread for a startup hard STOP, but leave the hub unarmed until resume.
/// A startup soft STOP still leaves only the halt thread running.
pub(crate) fn setup(
    hub: Arc<WakeHub>,
    home: PathBuf,
    agent_id: &str,
    background: Option<Arc<Background>>,
    budget: Option<Arc<ProactiveBudget>>,
) -> Setup {
    let session = session_name(agent_id);
    let halt = Arc::new(HaltLatch::new(home, session, background));
    let read = halt.read();
    let start_hard = read.level == Stop::Hard;
    if let Some(path) = read.path.filter(|_| !start_hard) {
        elog!(
            "[proactive] STOP file present ({}): not armed",
            path.display()
        );
        return Setup::Unarmed(Unarmed { halt });
    }
    halt.arm_on_resume.store(start_hard, Ordering::SeqCst);
    if !start_hard {
        hub.arm();
        elog!(
            "[proactive] armed (min gap {}s). Stop: touch {}",
            MIN_WAKE_GAP.as_secs(),
            halt.home.join("proactive").join("STOP").display()
        );
    } else {
        elog!("[proactive] hard STOP at startup: wakes held until /proactive resume");
    }
    let _ = INSTALLED.set(Arc::clone(&hub));
    if let Some(budget) = &budget {
        elog!("[proactive] {}", budget.status());
    }
    Setup::Armed(Proactive {
        hub,
        nudged: Arc::new(AtomicBool::new(false)),
        budget,
        goal_held: Arc::new(AtomicBool::new(false)),
        halt,
        mail: None,
    })
}

#[cfg(unix)]
pub(crate) struct Started {
    pub(crate) proactive: Option<Proactive>,
    pub(crate) halt_control: Option<HaltControl>,
    pub(crate) _ledger_watch: Option<LedgerWatch>,
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn start<C, T>(
    wake_hub: Option<Arc<WakeHub>>,
    home: &Path,
    agent_id: &str,
    background: Option<Arc<Background>>,
    budget: Option<Arc<ProactiveBudget>>,
    runtime: &ConversationRuntime<C, T>,
    cwd: Option<&Path>,
    ledger_watch_mode: chela_kernel::config::LedgerWatchMode,
    wake_sender: Sender<PlainInput>,
    turn_running: &Arc<AtomicBool>,
    interrupt_token: &CancellationToken,
) -> Result<Started, (&'static str, String)>
where
    C: chela_kernel::ApiClient,
    T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
{
    // The hub and wake thread are installed for a startup hard STOP, but wakes stay disarmed.
    let setup = wake_hub.map(|hub| setup(hub, home.to_path_buf(), agent_id, background, budget));
    // chela#1041: `/proactive resume` lifts a latched hard STOP, armed or not.
    let halt_control = setup.as_ref().map(Setup::control);
    let (proactive, unarmed) = match setup {
        Some(Setup::Armed(p)) => (Some(p), None),
        Some(Setup::Unarmed(u)) => (None, Some(u)),
        None => (None, None),
    };
    let _ledger_watch = match &proactive {
        Some(p) => {
            // chela#43 P2-c2a: the wake thread also offers mail (its own probe).
            spawn_wake_thread(
                p,
                turn_running.clone(),
                wake_sender,
                interrupt_token.clone(),
                MailPoll::of(runtime),
            )
            .map_err(|error| ("wake_thread_spawn_failed", error))?;
            // chela#43 P6-d d2: the ledger watch runs only in an armed --proactive session
            // with the switch on (never hermetic) and a session store.
            let store = runtime.session_store();
            if crate::ledger_watch_active(ledger_watch_mode) {
                match (store, cwd) {
                    (Some(store), Some(dir)) => match spawn_ledger_watch(store, p, dir) {
                        Ok(guard) => Some(guard),
                        Err(error) => {
                            elog!("[proactive] ledger watch off: {error}");
                            None
                        }
                    },
                    (None, _) => {
                        elog!("[proactive] ledger watch off: no session store");
                        None
                    }
                    (_, None) => {
                        elog!("[proactive] ledger watch off: cwd unreadable");
                        None
                    }
                }
            } else {
                None
            }
        }
        // Unarmed sessions still nudge the loop to report a new hard hold.
        None => {
            if let Some(u) = unarmed {
                spawn_halt_thread(
                    u,
                    turn_running.clone(),
                    interrupt_token.clone(),
                    wake_sender,
                )
                .map_err(|error| ("halt_thread_spawn_failed", error))?;
            }
            None
        }
    };
    Ok(Started {
        proactive,
        halt_control,
        _ledger_watch,
    })
}

/// chela#1041: the hard STOP latch. Raised by any poll that reads `hard`; lowered ONLY by
/// [`HaltLatch::resume`] (the operator's `/proactive resume`). Removing or lowering the file,
/// or a read error, never lowers it (Invariant HARD-STOP-LATCH).
struct HaltLatch {
    home: PathBuf,
    session: Option<String>,
    background: Option<Arc<Background>>,
    state: Mutex<Hold>,
    arm_on_resume: AtomicBool,
}

#[derive(Default)]
struct Hold {
    // Odd numbers are held; even numbers are released.
    number: u64,
    reported: bool,
    path: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
enum Resume {
    Released,
    NotHeld,
    FileHard(PathBuf),
    Unreadable,
    NewHold,
}

impl HaltLatch {
    fn new(home: PathBuf, session: Option<String>, background: Option<Arc<Background>>) -> Self {
        Self {
            home,
            session,
            background,
            state: Mutex::new(Hold::default()),
            arm_on_resume: AtomicBool::new(false),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Hold> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn hard(&self) -> bool {
        self.lock().hard()
    }

    fn pending_report(&self) -> Option<u64> {
        let hold = self.lock();
        (hold.hard() && !hold.reported).then_some(hold.number)
    }

    fn set_halted(&self, hard: bool) {
        HELD_HARD.store(hard, Ordering::SeqCst);
        if let Some(bg) = &self.background {
            bg.set_halted(hard);
        }
    }

    /// Read and publish the hold together. Leave diagnostic I/O to the caller.
    fn observe(&self, hold: &mut Hold) -> StopRead {
        let read = read_stops(&self.home, self.session.as_deref());
        if read.level == Stop::Hard {
            if !hold.hard() {
                hold.number += 1;
                hold.reported = false;
            }
            hold.path.clone_from(&read.path);
        }
        self.set_halted(hold.hard());
        read
    }

    fn read(&self) -> StopRead {
        let mut hold = self.lock();
        let mut read = self.observe(&mut hold);
        if hold.hard() && read.level != Stop::Hard {
            read.level = Stop::Hard;
            read.path = None;
        }
        drop(hold);
        log_once(read.diagnostic.take());
        read
    }

    /// Only the polls cancel turns; these readers can report without taking the turn token.
    fn report_hard(&self, report: &mut dyn FnMut(&Event)) {
        let mut hold = self.lock();
        if !hold.hard() || hold.reported {
            return;
        }
        let path = hold
            .path
            .as_deref()
            .filter(|path| matches!(read_stop(path), Ok(Some((Stop::Hard, _))) | Err(_)));
        let event = stop_event(Stop::Hard, path);
        hold.reported = true;
        drop(hold);
        report(&event);
    }

    /// Both polls cancel at most one running turn per hold, before writing diagnostics.
    fn poll(
        &self,
        turn_running: &AtomicBool,
        token: &CancellationToken,
        seen: &mut StopSeen,
    ) -> (Stop, Stop) {
        let mut hold = self.lock();
        let read = self.observe(&mut hold);
        let hard = hold.hard();
        if hard && turn_running.load(Ordering::SeqCst) && seen.cancelled != hold.number {
            seen.cancelled = hold.number;
            token.cancel();
        }
        drop(hold);
        log_once(read.diagnostic);
        (read.level, if hard { Stop::Hard } else { read.level })
    }

    /// Resume may release only a reported hold, after a fresh read under the lock.
    fn resume(&self, report: &mut dyn FnMut(&Event)) -> Resume {
        self.read();
        self.report_hard(report);
        for _ in 0..2 {
            let mut hold = self.lock();
            let read = self.observe(&mut hold);
            let result = if read.level == Stop::Hard {
                Some(Resume::FileHard(read.path.unwrap_or_default()))
            } else if read.unreadable {
                Some(Resume::Unreadable)
            } else if !hold.hard() {
                Some(Resume::NotHeld)
            } else if hold.reported {
                hold.number += 1;
                hold.path = None;
                self.set_halted(false);
                Some(Resume::Released)
            } else {
                None
            };
            drop(hold);
            self.report_hard(report);
            log_once(read.diagnostic);
            if let Some(result) = result {
                return result;
            }
        }
        Resume::NewHold
    }
}

impl Hold {
    fn hard(&self) -> bool {
        self.number % 2 == 1
    }
}

/// The reply to `/proactive resume`.
fn resume_line(resume: &Resume) -> String {
    match resume {
        Resume::Released => "[proactive] hard STOP released by /proactive resume".to_string(),
        Resume::NotHeld => "[proactive] no hard STOP is in force".to_string(),
        Resume::FileHard(path) => format!(
            "[proactive] {} still says `hard`: remove or change it, then /proactive resume",
            path.display()
        ),
        Resume::Unreadable => "[proactive] a STOP file cannot be read: resume refused \
                               (fix the file, then /proactive resume)"
            .to_string(),
        Resume::NewHold => "[proactive] another hard STOP was held; retry /proactive resume".into(),
    }
}

/// What the REPL needs to run `/proactive resume`, armed or not.
pub(crate) struct HaltControl {
    halt: Arc<HaltLatch>,
}

impl HaltControl {
    /// A hard STOP holds: its file says so now, or it is latched without the file.
    pub(crate) fn held(&self) -> bool {
        self.halt.read().level == Stop::Hard
    }

    #[cfg(unix)]
    pub(crate) fn report_hard_after_recv(&self, report: &mut dyn FnMut(&Event)) {
        self.halt.read();
        self.report_hard(report);
    }

    #[cfg(unix)]
    pub(crate) fn report_hard(&self, report: &mut dyn FnMut(&Event)) {
        self.halt.report_hard(report);
    }

    #[cfg(test)]
    fn resume(&self) -> String {
        self.resume_reply(&mut |_| {}).1
    }

    fn resume_reply(&self, report: &mut dyn FnMut(&Event)) -> (&'static str, String) {
        let resume = self.halt.resume(report);
        if resume == Resume::Released {
            elog!("proactive: hard STOP released by /proactive resume");
        }
        let code = match resume {
            Resume::FileHard(_) | Resume::NewHold => "refused",
            Resume::Unreadable => "failed",
            _ => "ok",
        };
        (code, resume_line(&resume))
    }
}

impl Proactive {
    pub(crate) fn control(&self) -> HaltControl {
        HaltControl {
            halt: Arc::clone(&self.halt),
        }
    }

    #[cfg(test)]
    pub(crate) fn stop_state(&self) -> (Stop, Option<PathBuf>, bool) {
        let read = self.halt.read();
        (read.level, read.path, read.unreadable)
    }
}

impl Setup {
    pub(crate) fn control(&self) -> HaltControl {
        match self {
            Self::Armed(p) => p.control(),
            Self::Unarmed(u) => HaltControl {
                halt: Arc::clone(&u.halt),
            },
        }
    }
}

/// What the wake thread last saw of the STOP files.
struct StopSeen {
    level: Stop,
    /// Last hold that cancelled a running turn; zero means none.
    cancelled: u64,
    /// What the guarded tick last logged about a panic (#166 round 2).
    panics: PanicLog,
}

/// A repeat of the same panic payload is summarised at most this often.
const PANIC_REPEAT_EVERY: Duration = Duration::from_secs(60);

/// The last panic payload logged, how many identical repeats were held back since, and when
/// a line was last written: a loop that panics every tick must not log every tick.
#[derive(Default)]
struct PanicLog {
    last: Option<String>,
    held: u64,
    logged_at: Option<Instant>,
}

/// One poll of the wake thread. `Err` when the REPL is gone.
///
/// Clause 2: the STOP files are read on every poll, before any other gate,
/// so a STOP acts with no wake pending. HARD-STOP-LEVEL: the level is written
/// to `Background::set_halted` on every poll, whatever the REPL is doing, so
/// background children stop and no new call is accepted while `hard` holds.
/// Idle, each change of STOP level is one nudge (the REPL reports it).
/// Mid-turn, `hard` also cancels the session token, once per Hard period.
fn wake_tick(
    proactive: &Proactive,
    turn_running: &AtomicBool,
    sender: &Sender<PlainInput>,
    token: &CancellationToken,
    seen: &mut StopSeen,
    now: Instant,
) -> Result<(), ()> {
    let (stop, level) = proactive.halt.poll(turn_running, token, seen);
    // B2: a completion mid-turn goes through the existing notices path.
    if turn_running.load(Ordering::SeqCst) {
        return Ok(());
    }
    let changed = stop != std::mem::replace(&mut seen.level, stop)
        || proactive.halt.pending_report().is_some();
    if proactive
        .halt
        .background
        .as_ref()
        .is_some_and(|bg| bg.has_done())
    {
        let _ = proactive.hub.offer(WakeSource::BackgroundDone);
    }
    if let Some(mail) = &proactive.mail {
        let mut mail = mail.lock().unwrap_or_else(PoisonError::into_inner);
        mail.poll(now, &proactive.hub);
    }
    // chela#999 PR-4 (G19): a held goal gets no nudge; a STOP level change still does.
    if !changed && proactive.goal_held.load(Ordering::SeqCst) {
        return Ok(());
    }
    if !changed && (level != Stop::None || !proactive.hub.ready(now)) {
        return Ok(());
    }
    if !proactive.nudged.swap(true, Ordering::SeqCst) {
        sender.send(PlainInput::Wake).map_err(|_| ())?;
    }
    Ok(())
}

/// The text of a panic payload (`&str` or `String`), else a fixed fallback.
fn panic_text(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown panic")
}

/// One wake-thread tick under `catch_unwind` (A1): a panic is logged with its payload, every
/// time (#97 L1), and the loop goes on without mail (the newest code here); STOP enforcement
/// runs first on every tick, so it continues. `before` runs inside the guard (a test seam).
/// False when the REPL is gone and the thread should end.
#[allow(clippy::too_many_arguments)]
fn guarded_tick(
    proactive: &mut Proactive,
    turn_running: &AtomicBool,
    sender: &Sender<PlainInput>,
    token: &CancellationToken,
    seen: &mut StopSeen,
    now: Instant,
    before: impl FnOnce(),
    log: &mut dyn FnMut(String),
) -> bool {
    let tick = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        before();
        wake_tick(proactive, turn_running, sender, token, seen, now)
    }));
    match tick {
        Ok(Ok(())) => true,
        Ok(Err(())) => false,
        Err(payload) => {
            let off = if proactive.mail.take().is_some() {
                "; mail wake off"
            } else {
                ""
            };
            // One line: a payload with newlines would otherwise span several.
            let msg = panic_text(&*payload).replace(['\n', '\r'], " ");
            let panics = &mut seen.panics;
            let repeat = panics.last.as_deref() == Some(msg.as_str());
            if !repeat {
                log(format!(
                    "chela: [proactive] wake thread panicked: {msg}{off}"
                ));
                *panics = PanicLog {
                    last: Some(msg),
                    held: 0,
                    logged_at: Some(now),
                };
            } else {
                panics.held += 1;
                let due = panics
                    .logged_at
                    .is_none_or(|at| now.saturating_duration_since(at) >= PANIC_REPEAT_EVERY);
                if due {
                    log(format!(
                        "chela: [proactive] wake thread panicked again x{}: {msg}",
                        panics.held
                    ));
                    panics.held = 0;
                    panics.logged_at = Some(now);
                }
            }
            true
        }
    }
}

/// The `chela-wake` thread; it never reads stdin (#836 AC-8).
pub(crate) fn spawn_wake_thread(
    proactive: &Proactive,
    turn_running: Arc<AtomicBool>,
    sender: Sender<PlainInput>,
    token: CancellationToken,
    mail: Option<MailPoll>,
) -> Result<(), String> {
    let mut proactive = Proactive {
        hub: Arc::clone(&proactive.hub),
        nudged: Arc::clone(&proactive.nudged),
        budget: proactive.budget.clone(),
        goal_held: Arc::clone(&proactive.goal_held),
        halt: Arc::clone(&proactive.halt),
        mail: mail.map(|m| Arc::new(Mutex::new(m))),
    };
    std::thread::Builder::new()
        .name("chela-wake".to_string())
        .spawn(move || {
            let mut seen = StopSeen {
                level: Stop::None,
                cancelled: 0,
                panics: PanicLog::default(),
            };
            loop {
                let now = Instant::now();
                let go_on = guarded_tick(
                    &mut proactive,
                    &turn_running,
                    &sender,
                    &token,
                    &mut seen,
                    now,
                    || {},
                    &mut |line| elog!("{line}"),
                );
                if !go_on {
                    return;
                }
                std::thread::sleep(POLL);
            }
        })
        .map(|_| ())
        .map_err(|error| format!("spawn wake thread: {error}"))
}

/// chela#43 P6-d d2: the `chela-ledger-watch` thread and its stop handle. It runs mid-turn (not
/// inside `wake_tick`), sweeps expired leases of the session's canonical cwd across every queue
/// on the trigger's schedule and on WakeHub activity, offers [`WakeSource::Ledger`] when a sweep
/// moved rows, and stops and joins on drop (closing the subscriber wakes a blocked wait at once).
pub(crate) struct LedgerWatch {
    stop: Arc<AtomicBool>,
    closer: WakeCloser,
    handle: Option<JoinHandle<()>>,
    #[allow(dead_code)]
    hooks: Arc<WatchTestHooks>,
}

/// Watch counters so the tests wait on a poll, sweep or panic deterministically instead of
/// sleeping (chela#43 P6-d fix rounds 1 and 2).
#[allow(dead_code)]
#[derive(Default)]
pub(crate) struct WatchTestHooks {
    polls: std::sync::atomic::AtomicUsize,
    sweeps: std::sync::atomic::AtomicUsize,
    panics: std::sync::atomic::AtomicUsize,
    /// Test seam: when set, the probe closure panics (the panic-backoff test).
    panic_probe: AtomicBool,
    /// Test seam: when set, the clock read fails (the clock-error stderr line, chela#300).
    clock_error: AtomicBool,
    /// Test seam: when set, the sweep fails with a payload-bearing error (the sweep `Err` line).
    sweep_error: AtomicBool,
}

impl WatchTestHooks {
    /// `cfg!(test)`, not an attribute: `budget_exhausted_is_also_logged` reads the production
    /// text up to the first cfg-test attribute in this file.
    fn clock(&self, now_ms: Result<i64, LedgerError>) -> Result<i64, LedgerError> {
        if cfg!(test) && self.clock_error.load(Ordering::SeqCst) {
            return Err(LedgerError::Clock("F300LEAK injected clock"));
        }
        now_ms
    }

    fn sweep<T>(&self, outcome: Result<T, LedgerError>) -> Result<T, LedgerError> {
        if cfg!(test) && self.sweep_error.load(Ordering::SeqCst) {
            return Err(LedgerError::InvalidSpec("F300LEAK-injected".into()));
        }
        outcome
    }
}

/// A transient lock on the watch's writer (`BUSY`/`LOCKED`): retried after
/// [`WATCH_BUSY_RETRY`], never the 300 s fault backoff (chela#43 P6-d fix round 2).
fn ledger_busy(error: &LedgerError) -> bool {
    error.kind() == LedgerErrorKind::Store(StoreErrorKind::Locked)
}

/// chela#216: a ledger error as `kind: detail`, fixed text only (the digest's rendering,
/// conversation.rs `probe_ledger_digest`, chela#203): never a payload; an SQLite query error
/// keeps only its code (`Error code N: <fixed sqlite text>`), never its message.
fn ledger_error_text(error: &LedgerError) -> String {
    format!("{}: {}", error.kind().as_str(), error.safe_detail())
}

/// The watch's digest result with a fixed-text error (probe and clock-error arms, chela#216).
fn watch_digest_result(
    digest: Result<chela_context::ledger::LedgerDigest, LedgerError>,
) -> Result<chela_context::ledger::LedgerDigest, String> {
    digest.map_err(|e| ledger_error_text(&e))
}

/// The "queue(s) failed" stderr line: fixed text for the first error (chela#216).
fn queues_failed_line(failed: usize, first: Option<&LedgerError>) -> String {
    let first = first.map_or_else(|| "unknown".to_string(), ledger_error_text);
    format!("chela: [proactive] ledger watch: {failed} queue(s) failed: {first}")
}

/// The whole-sweep failure stderr line: fixed text (chela#216).
fn sweep_failed_line(error: &LedgerError) -> String {
    format!(
        "chela: [proactive] ledger watch sweep failed: {}",
        ledger_error_text(error)
    )
}

/// The watch gate: a STOP file (or the latched hard STOP), a disarmed hub (`/proactive off`) or
/// a paused hub closes it. While closed the thread neither probes, sweeps nor offers; it
/// rechecks at the wake poll rate so it resumes when the gate opens (chela#43 P6-d fix).
fn watch_gate_open(hub: &WakeHub, halt: &HaltLatch, now: Instant) -> bool {
    halt.read().level == Stop::None && hub.armed() && !hub.paused(now)
}

/// True when the thread must stop before the next queue: its stop flag is set or the gate
/// closed (chela#43 P6-d fix round 1).
fn watch_stopped(stop: &AtomicBool, hub: &WakeHub, halt: &HaltLatch) -> bool {
    stop.load(Ordering::SeqCst) || !watch_gate_open(hub, halt, Instant::now())
}

impl Drop for LedgerWatch {
    /// Sets stop, wakes the subscriber's wait immediately, then joins; a panic payload is logged.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.closer.close();
        if let Some(handle) = self.handle.take() {
            if let Err(payload) = handle.join() {
                let msg = panic_text(&*payload);
                elog!("chela: [proactive] ledger watch thread panicked: {msg}");
            }
        }
    }
}

/// chela#43 P6-d d2: spawn the `chela-ledger-watch` thread. It owns its read-write connection
/// ([`SessionStore::ledger_writer`]) and read-only probe ([`SessionStore::ledger_probe`]), takes
/// the canonical `cwd`, and writes with the actor `watch:<session id>`. A failing sweep logs its
/// failed-queue count and first error once per failing transition (and the recovery after),
/// never a raw queue name; a sweep that only fails backs off `WATCH_BACKOFF`. Only a sweep
/// that moved at least one row offers [`WakeSource::Ledger`]. A STOP file or a disarmed or
/// paused hub closes the gate (no probe, sweep or offer; a change made just before the close
/// is offered once it re-opens). A panic is logged once per transition, backs the trigger off
/// `WATCH_BACKOFF` and waits (never a hot loop). A transient lock (`BUSY`/`LOCKED`) retries
/// after [`WATCH_BUSY_RETRY`], not the fault backoff. (chela#43 P6-d d1/d2 + fix rounds 1, 2.)
pub(crate) fn spawn_ledger_watch(
    store: &SessionStore,
    proactive: &Proactive,
    cwd: &Path,
) -> Result<LedgerWatch, String> {
    let canon = canonical_cwd(cwd).map_err(|error| format!("ledger watch cwd: {error}"))?;
    let mut conn = store
        .ledger_writer()
        .map_err(|error| format!("ledger watch writer: {error}"))?;
    let probe = store
        .ledger_probe()
        .map_err(|error| format!("ledger watch probe: {error}"))?;
    let actor = format!("watch:{}", store.session_id());
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let mut subscriber = proactive.hub.subscribe();
    let closer = subscriber.closer();
    let thread_hub = Arc::clone(&proactive.hub);
    let halt = Arc::clone(&proactive.halt);
    let hooks = Arc::new(WatchTestHooks::default());
    let thread_hooks = Arc::clone(&hooks);
    let handle = std::thread::Builder::new()
        .name("chela-ledger-watch".to_string())
        .spawn(move || {
            let clock = SystemClock;
            let mut trigger = LedgerTrigger::default();
            let mut activity = false;
            let mut sweep_failing = false;
            let mut panic_failing = false;
            let mut pending_offer = false;
            while !thread_stop.load(Ordering::SeqCst) {
                // A1 shape: a panic is logged and the loop goes on.
                let tick = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let now = Instant::now();
                    if !watch_gate_open(&thread_hub, &halt, now) {
                        trigger = LedgerTrigger::default();
                        activity = false;
                        let _ = subscriber.wait(POLL);
                        return;
                    }
                    if std::mem::replace(&mut pending_offer, false) {
                        let _ = thread_hub.offer(WakeSource::Ledger); // #166: result ignored on purpose, behaviour unchanged
                    }
                    let action = match thread_hooks.clock(clock.now_ms()) {
                        Ok(now_ms) => trigger.poll_with_activity(now, now_ms, activity, || {
                            if thread_hooks.panic_probe.load(Ordering::SeqCst) {
                                panic!("injected probe panic");
                            }
                            watch_digest_result(probe.digest(&canon, &clock))
                        }),
                        Err(error) => trigger.poll_with_activity(now, 0, activity, || {
                            watch_digest_result(Err(error))
                        }),
                    };
                    thread_hooks.polls.fetch_add(1, Ordering::SeqCst);
                    activity = false;
                    match action {
                        TriggerAction::Wait(wait) => {
                            activity = subscriber.wait(wait);
                        }
                        TriggerAction::Sweep => {
                            if watch_stopped(&thread_stop, &thread_hub, &halt) {
                                return;
                            }
                            let outcome = Ledger::new(&mut conn, &clock).reclaim_expired_cwd_until(
                                canon.as_str(),
                                &actor,
                                || watch_stopped(&thread_stop, &thread_hub, &halt),
                            );
                            let outcome = thread_hooks.sweep(outcome);
                            let stopped = watch_stopped(&thread_stop, &thread_hub, &halt);
                            match outcome {
                                Ok(sweep) => {
                                    let moved: usize = sweep
                                        .queues
                                        .iter()
                                        .map(|(_, r)| r.requeued.len() + r.failed.len())
                                        .sum();
                                    if stopped {
                                        // Gate closed mid-sweep: remember the change so it
                                        // is offered once the gate re-opens.
                                        pending_offer |=
                                            moved > 0 && !thread_stop.load(Ordering::SeqCst);
                                    } else if moved == 0
                                        && sweep.failed_queues > 0
                                        && sweep.first_error.as_ref().is_some_and(ledger_busy)
                                    {
                                        // Transient lock: short retry, not the fault backoff.
                                        trigger.back_off(Instant::now(), WATCH_BUSY_RETRY);
                                    } else {
                                        if sweep.failed_queues > 0 {
                                            if !sweep_failing {
                                                elog!(
                                                    "{}",
                                                    queues_failed_line(
                                                        sweep.failed_queues,
                                                        sweep.first_error.as_ref()
                                                    )
                                                );
                                                sweep_failing = true;
                                            }
                                            if moved == 0 {
                                                trigger.back_off(Instant::now(), WATCH_BACKOFF);
                                            }
                                        } else if std::mem::replace(&mut sweep_failing, false) {
                                            elog!(
                                                "chela: [proactive] ledger watch sweep recovered"
                                            );
                                        }
                                        if moved > 0 {
                                            let _ = thread_hub.offer(WakeSource::Ledger);
                                            // #166: result ignored on purpose, behaviour unchanged
                                        }
                                    }
                                }
                                Err(error) => {
                                    if !stopped {
                                        if ledger_busy(&error) {
                                            trigger.back_off(Instant::now(), WATCH_BUSY_RETRY);
                                        } else {
                                            if !sweep_failing {
                                                elog!("{}", sweep_failed_line(&error));
                                                sweep_failing = true;
                                            }
                                            trigger.back_off(Instant::now(), WATCH_BACKOFF);
                                        }
                                    }
                                }
                            }
                            if stopped {
                                return;
                            }
                            thread_hooks.sweeps.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }));
                if tick.is_err() {
                    activity = false;
                    thread_hooks.panics.fetch_add(1, Ordering::SeqCst);
                    if !std::mem::replace(&mut panic_failing, true) {
                        elog!("chela: [proactive] ledger watch panicked; retrying after backoff");
                    }
                    // No hot loop: back the trigger off and wait (a dropped watch closes
                    // the subscriber and wakes this at once, so join stays bounded).
                    trigger.back_off(Instant::now(), WATCH_BACKOFF);
                    let _ = subscriber.wait(WATCH_BACKOFF);
                } else if std::mem::replace(&mut panic_failing, false) {
                    elog!("chela: [proactive] ledger watch recovered after a panic");
                }
            }
        })
        .map_err(|error| format!("spawn ledger watch thread: {error}"))?;
    Ok(LedgerWatch {
        stop,
        closer,
        handle: Some(handle),
        hooks,
    })
}

/// The halt-only thread enforces hard STOP and nudges once per unreported hold.
pub(crate) fn spawn_halt_thread(
    unarmed: Unarmed,
    turn_running: Arc<AtomicBool>,
    token: CancellationToken,
    sender: Sender<PlainInput>,
) -> Result<(), String> {
    std::thread::Builder::new()
        .name("chela-halt".to_string())
        .spawn(move || {
            let mut seen = StopSeen {
                level: Stop::None,
                cancelled: 0,
                panics: PanicLog::default(),
            };
            let mut nudged = None;
            loop {
                halt_tick(&unarmed, &turn_running, &token, &mut seen);
                if let Some(number) = unarmed.halt.pending_report() {
                    if nudged != Some(number) {
                        nudged = Some(number);
                        if sender.send(PlainInput::Wake).is_err() {
                            break;
                        }
                    }
                }
                std::thread::sleep(POLL);
            }
        })
        .map(|_| ())
        .map_err(|error| format!("spawn halt thread: {error}"))
}

fn halt_tick(
    unarmed: &Unarmed,
    turn_running: &AtomicBool,
    token: &CancellationToken,
    seen: &mut StopSeen,
) {
    unarmed.halt.poll(turn_running, token, seen);
}

#[cfg(unix)]
pub(crate) enum Wake {
    Input(PlainInput),
    Idle,
    Turn { text: String, source: String },
}

#[cfg(any(unix, test))]
pub(crate) enum WakeReport<'a> {
    Event(&'a Event),
    #[cfg(unix)]
    Stderr(&'a str),
    /// Unlike ordinary stderr lines, a budget diagnostic is best-effort on write failure.
    Diagnostic(&'a str),
}

/// Read and report STOP after each receive, even if that receive was not a wake nudge.
#[cfg(unix)]
pub(crate) fn stop_after_recv(
    p: &Proactive,
    reported: &mut (Stop, bool),
    report: &mut dyn FnMut(&Event),
) -> Stop {
    let StopRead {
        level: stop, path, ..
    } = p.halt.read();
    let changed = stop_changed((stop, path.is_some()), reported);
    p.halt.report_hard(report);
    if stop == Stop::Soft && changed {
        report(&stop_event(stop, path.as_deref()));
    }
    stop
}

/// Resolve a wake nudge using the effective STOP level sampled by the caller.
#[cfg(unix)]
pub(crate) fn next_wake<C, T>(
    p: &Proactive,
    input_waiting: impl FnOnce() -> Option<AfterWake>,
    stop: Stop,
    runtime: &ConversationRuntime<C, T>,
    held_reported: &mut Option<String>,
    report: &mut dyn FnMut(WakeReport<'_>),
) -> Wake
where
    C: chela_kernel::ApiClient,
    T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
{
    p.nudged.store(false, Ordering::SeqCst);
    let goal = goal_gate(
        runtime.session_store(),
        runtime.goal_state(),
        runtime.goal().is_some(),
    );
    match decide_wake(input_waiting, &p.hub, Instant::now(), stop, &goal) {
        AfterWake::Input(next) => Wake::Input(next),
        AfterWake::Stopped | AfterWake::Nothing => Wake::Idle,
        AfterWake::Held(reason) => {
            p.goal_held.store(true, Ordering::SeqCst);
            if held_changed(Some(&reason), held_reported) {
                report(WakeReport::Stderr(&format!(
                    "[proactive] wakes held: {reason}"
                )));
                report(WakeReport::Event(&Event::GoalHeld { reason }));
            }
            Wake::Idle
        }
        AfterWake::Turn(event) => {
            // chela#999 PR-2: charge the wake before its turn.
            if !wake_gate(p.budget.as_deref(), &p.hub, report) {
                return Wake::Idle;
            }
            report(WakeReport::Stderr(&announce(&event)));
            let source = wake::source_tag(&event);
            Wake::Turn {
                text: wake::render_with(&event, true),
                source,
            }
        }
    }
}

/// chela#1059 item 9b: the wake arm's one decision — charge, emit the note, and say
/// whether the turn may run. Extracted from the REPL loop so the refusing path is
/// testable; behaviour is unchanged.
#[cfg(any(unix, test))]
pub(crate) fn wake_gate(
    budget: Option<&ProactiveBudget>,
    hub: &WakeHub,
    report: &mut dyn FnMut(WakeReport<'_>),
) -> bool {
    let (go, note) =
        charge_wake_with_report(budget, hub, |line| report(WakeReport::Diagnostic(line)));
    if let Some(note) = note {
        report(WakeReport::Event(&note));
    }
    go
}

/// What the REPL does with a `Wake` nudge.
#[cfg(any(unix, test))]
pub(crate) enum AfterWake {
    /// A queued input runs first (B3, B30); the wake stays in the hub.
    Input(PlainInput),
    /// A STOP file blocks the wake.
    Stopped,
    /// chela#999 PR-4: the goal gate holds the wake (the reason); the hub keeps it.
    Held(String),
    Turn(WakeEvent),
    Nothing,
}

#[cfg(any(unix, test))]
pub(crate) fn waiting_input(rx: &Receiver<PlainInput>) -> Option<PlainInput> {
    match rx.try_recv() {
        Ok(PlainInput::Wake) | Err(TryRecvError::Empty) => None,
        Ok(input) => Some(input),
        Err(TryRecvError::Disconnected) => Some(PlainInput::Eof),
    }
}

#[cfg(test)]
fn next_after_wake(
    rx: &Receiver<PlainInput>,
    hub: &WakeHub,
    now: Instant,
    stop: Stop,
    goal: &Result<(), String>,
) -> AfterWake {
    decide_wake(
        || waiting_input(rx).map(AfterWake::Input),
        hub,
        now,
        stop,
        goal,
    )
}

/// A waiting human wins over STOP, the goal gate, and taking the wake.
#[cfg(any(unix, test))]
fn decide_wake(
    input_waiting: impl FnOnce() -> Option<AfterWake>,
    hub: &WakeHub,
    now: Instant,
    stop: Stop,
    goal: &Result<(), String>,
) -> AfterWake {
    // Input arriving after this check can only run after the wake; don't hold a queue lock.
    if let Some(waiting) = input_waiting() {
        return waiting;
    }
    if stop != Stop::None {
        return AfterWake::Stopped;
    }
    if let Err(reason) = goal {
        return AfterWake::Held(reason.clone());
    }
    hub.take(now, &stop)
        .map_or(AfterWake::Nothing, AfterWake::Turn)
}

/// chela#999 PR-4 (GOAL-GATED-WAKE): `Ok(())` only when a wake may run. The row is re-read
/// from the store (not the cached copy) and checked against memory: a stored non-active
/// status wins; a stored `active` yields memory's state, so a status write that failed still
/// holds; an active row with no parsable memory state is corrupt. `has_goal` matters only
/// without a store. Every `Err` (the reason) holds the wake.
pub(crate) fn goal_gate(
    store: Option<&SessionStore>,
    memory: Option<&GoalState>,
    has_goal: bool,
) -> Result<(), String> {
    let corrupt = || "goal status is corrupt".to_string();
    let stored = match store {
        Some(store) => {
            let row = store
                .load_goal()
                .map_err(|e| format!("goal not readable: {e}"))?
                .ok_or("no session goal")?;
            wake::parse_goal_state(&row.status).ok_or_else(corrupt)?
        }
        None if has_goal => memory.cloned().ok_or_else(corrupt)?,
        None => return Err("no session goal".to_string()),
    };
    let state = match (stored, memory) {
        (GoalState::Active, Some(m)) => m.clone(),
        (GoalState::Active, None) => return Err(corrupt()),
        (other, _) => other,
    };
    match state {
        GoalState::Active => Ok(()),
        other => Err(format!("goal is {}", other.as_stored())),
    }
}

/// The REPL reports a goal hold once per change of reason; `None` re-arms it.
pub(crate) fn held_changed(reason: Option<&str>, reported: &mut Option<String>) -> bool {
    let changed = reported.as_deref() != reason;
    *reported = reason.map(str::to_string);
    changed
}

/// Amendment R1-fix: an error off the gate path is logged once per change of text at its
/// call site, then degrades only the optional extra (base commit, diff note). chela#1095:
/// "its call site" is the `site` key, and a success at that site (`None`) re-arms it.
fn note_line(
    last: &mut BTreeMap<&'static str, String>,
    site: &'static str,
    problem: Option<String>,
) -> Option<String> {
    let Some(message) = problem else {
        last.remove(site);
        return None;
    };
    if last.get(site) == Some(&message) {
        return None;
    }
    let line = format!("chela: [proactive] {message}");
    last.insert(site, message);
    Some(line)
}

fn goal_note(site: &'static str, problem: Option<String>) {
    static NOTES: Mutex<BTreeMap<&'static str, String>> = Mutex::new(BTreeMap::new());
    let mut notes = NOTES.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(line) = note_line(&mut notes, site, problem) {
        elog!("{line}");
    }
}

/// chela#1095: the note for a `diff_lines_since` result at `goal_done`; `None` when it is clean.
fn diff_note(result: &Result<Option<(u64, usize)>, String>) -> Option<String> {
    match result {
        Ok(Some((_, 0))) => None,
        Ok(Some((_, skipped))) => {
            Some(format!("goal_done diff: {skipped} numstat line(s) skipped"))
        }
        Ok(None) => Some(
            "goal_done diff unknown: not a git repository here, or git is older than 2.40"
                .to_string(),
        ),
        Err(e) => Some(format!("goal_done diff unknown: {e}")),
    }
}

/// chela#1095: the log line for a wake turn that ended with the goal blocked, naming the
/// real reason (`no goal_status answer`, `wake turn failed`, `goal_status not saved`).
fn block_line(state: Option<&GoalState>) -> Option<String> {
    match state {
        Some(GoalState::Blocked(why)) => Some(format!(
            "chela: [proactive] wake turn blocked the goal: {why}"
        )),
        _ => None,
    }
}

/// HEAD of the session cwd for the goal base; a git failure is logged, then `None`.
pub(crate) fn head_for_goal(cwd: Option<&Path>) -> Option<String> {
    match chela_context::head_commit(cwd?) {
        Ok(head) => {
            goal_note("head", None);
            head
        }
        Err(e) => {
            goal_note("head", Some(format!("goal base commit unknown: {e}")));
            None
        }
    }
}

fn load_goal_row<C, T>(
    runtime: &ConversationRuntime<C, T>,
    site: &'static str,
    doing: &str,
) -> Option<GoalRow>
where
    C: chela_kernel::ApiClient,
    T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
{
    match runtime.session_store()?.load_goal() {
        Ok(row) => {
            goal_note(site, None);
            row
        }
        Err(e) => {
            goal_note(site, Some(format!("{doing}: goal not readable: {e}")));
            None
        }
    }
}

/// chela#999 PR-4 (Decision 6): store `head` as the base of an active goal that has none.
pub(crate) fn sync_goal_base<C, T>(runtime: &mut ConversationRuntime<C, T>, head: Option<&str>)
where
    C: chela_kernel::ApiClient,
    T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
{
    let Some(head) = head else { return };
    let unset = load_goal_row(runtime, "load-base", "goal base commit not saved")
        .is_some_and(|row| row.base_commit.is_none() && row.status == "active");
    if unset {
        match runtime.sync_goal_base(head) {
            Ok(_) => goal_note("base", None),
            Err(e) => goal_note("base", Some(format!("goal base commit not saved: {e}"))),
        }
    }
}

/// chela#999 PR-4: the goal step before a turn of a `--proactive` REPL. A wake turn opens
/// its self-check; any other turn is an operator line and reopens the goal (G11). Returns
/// whether the goal is `done` AFTER that, for [`after_turn`]'s once-only `goal_done`.
pub(crate) fn before_turn<C, T>(runtime: &mut ConversationRuntime<C, T>, wake: bool) -> bool
where
    C: chela_kernel::ApiClient,
    T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
{
    if wake {
        runtime.begin_wake_check();
    } else if let Err(e) = runtime.reopen_goal() {
        elog!("chela: [proactive] goal not reopened: {e}");
    }
    runtime.goal_state() == Some(&GoalState::Done)
}

/// chela#999 PR-4: the goal bookkeeping after every turn of a `--proactive` REPL — close
/// the wake self-check (G7; `failed`: the turn was interrupted or errored), record the base
/// commit, and the `goal_done` event when the goal reached `done` in this turn.
pub(crate) fn after_turn<C, T>(
    runtime: &mut ConversationRuntime<C, T>,
    head_before: Option<&str>,
    was_done: bool,
    failed: bool,
    cwd: Option<&Path>,
) -> Option<Event>
where
    C: chela_kernel::ApiClient,
    T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
{
    let ended = runtime.end_wake_check(failed);
    if matches!(ended, Ok(true) | Err(_)) {
        if let Some(line) = block_line(runtime.goal_state()) {
            elog!("{line}");
        }
    }
    if let Err(e) = ended {
        elog!("chela: [proactive] goal blocked in memory only: {e}");
    }
    sync_goal_base(runtime, head_before);
    if was_done || runtime.goal_state() != Some(&GoalState::Done) {
        return None;
    }
    let base = load_goal_row(runtime, "load-diff", "goal_done diff unknown")
        .and_then(|row| row.base_commit);
    let diff = match (base, cwd) {
        (Some(base), Some(cwd)) => {
            let result = chela_context::diff_lines_since(cwd, &base);
            goal_note("diff", diff_note(&result));
            result.ok().flatten().map(|(lines, _)| lines)
        }
        _ => {
            // no base or no cwd: nothing was attempted, so a note from an earlier goal re-arms
            goal_note("diff", None);
            None
        }
    };
    Some(Event::GoalDone { diff_lines: diff })
}

/// chela#999 PR-2: the budget closed. Prints the one line, stops further wakes (a
/// disarmed hub with no pending timers) and returns the event to emit. Running agents
/// are not cancelled.
/// chela#1059 L10: the event goes out through `emit_lossy`. A write failure other than a
/// broken pipe loses this stream line but marks delivery failed (the process then exits
/// Internal); the elog line below and the `proactive_state` row are the durable record.
pub(crate) fn on_budget_exhausted(reason: &str, hub: Option<&WakeHub>) -> Event {
    budget_exhausted(reason, hub, |line| elog!("{line}"))
}

fn budget_exhausted(reason: &str, hub: Option<&WakeHub>, report: impl FnOnce(&str)) -> Event {
    let reason = chela_transport::scrub::scrub_one_line(reason);
    report(&format!(
        "[proactive] budget exhausted ({reason}): no new wakes or agents this session"
    ));
    if let Some(hub) = hub {
        hub.disarm();
        hub.clear();
    }
    Event::BudgetExhausted { reason }
}

/// chela#999 PR-2: charge one wake before its turn. `.0` is true when the turn may run;
/// `.1` is the event to emit (a charge, or the first exhaustion). No budget: free.
/// chela#1074: a refusal whose close was already reported (at restore) emits nothing but still
/// disarms the hub.
#[cfg(any(unix, test))]
fn charge_wake_with_report(
    budget: Option<&ProactiveBudget>,
    hub: &WakeHub,
    report: impl FnOnce(&str),
) -> (bool, Option<Event>) {
    let Some(budget) = budget else {
        return (true, None);
    };
    match budget.charge(Kind::Wake) {
        Ok(spent) => (
            true,
            Some(Event::BudgetCharge {
                call_id: None,
                kind: "wake".to_string(),
                spent: spent.wakes,
                max: budget.limits().max_wakes,
            }),
        ),
        Err(refusal) if refusal.first => (
            false,
            Some(budget_exhausted(&refusal.reason, Some(hub), report)),
        ),
        // chela#1074: a close already reported (at restore) still stops further wakes.
        Err(_) => {
            hub.disarm();
            (false, None)
        }
    }
}

/// One unsaved condition as its stderr line and `budget_unsaved` event, both scrubbed. Only a
/// row still behind says a resume may undercount (chela#1386 F3, S1, S2).
fn unsaved_note(note: &UnsavedNote) -> (String, Event) {
    let reason = chela_transport::scrub::scrub_one_line(&note.reason);
    let tail = if note.pending {
        "spend not saved, a resume may undercount"
    } else {
        "spend written again since"
    };
    let line = format!("[proactive] {reason}: {tail}");
    let pending = note.pending;
    (line, Event::BudgetUnsaved { reason, pending })
}

/// The turn-end check: first a retry of a write that failed (chela#1338), then a
/// `budget_unsaved` event once per unsaved condition, and the event when the budget closed
/// since the last look (a cap passed by a cost report), once.
pub(crate) fn budget_closed_event(budget: Option<&ProactiveBudget>, hub: &WakeHub) -> Vec<Event> {
    let Some(budget) = budget else {
        return Vec::new();
    };
    budget.retry_unsaved();
    let mut events = Vec::new();
    for note in budget.note_unsaved() {
        let (line, event) = unsaved_note(&note);
        elog!("{line}");
        events.push(event);
    }
    events.extend(
        budget
            .note_exhausted()
            .map(|reason| on_budget_exhausted(&reason, Some(hub))),
    );
    events
}

/// Build the report without touching the turn token; only the worker cancels turns.
fn stop_event(stop: Stop, path: Option<&Path>) -> Event {
    Event::ProactiveStop {
        hard: stop == Stop::Hard,
        path: path.map(|p| p.display().to_string()).unwrap_or_default(),
    }
}

/// The REPL tracks the level and file presence to keep its STOP messages current.
/// Hard STOP events are tracked separately in the latch until resume.
pub(crate) fn stop_changed<T: PartialEq + Copy>(stop: T, reported: &mut T) -> bool {
    std::mem::replace(reported, stop) != stop
}

/// Idle Ctrl-C (B15): drop pending timers and wakes; the note to print.
pub(crate) fn cancel_pending(hub: Option<&WakeHub>) -> Option<String> {
    let cleared = hub?.clear();
    (cleared > 0).then(|| format!("chela: {cleared} pending wake(s) cancelled"))
}

/// The `[wake]` line printed before a wake turn.
pub(crate) fn announce(event: &WakeEvent) -> String {
    let parts: Vec<String> = event
        .sources
        .iter()
        .map(|source| match source {
            WakeSource::Timer { label } => format!("timer: {label}"),
            WakeSource::BackgroundDone => "background agent finished".to_string(),
            WakeSource::Mail => "mail pending".to_string(),
            WakeSource::Ledger => "ledger: expired leases were reclaimed".to_string(),
        })
        .collect();
    format!("[wake] {}", parts.join("; "))
}

/// `/proactive off|pause <dur>|status` (`resume` is [`repl_command`]'s).
#[cfg(test)]
fn command(arg: &str, hub: &WakeHub, now: Instant, budget: Option<&ProactiveBudget>) -> String {
    command_reply(arg, hub, now, budget).1
}

fn command_reply(
    arg: &str,
    hub: &WakeHub,
    now: Instant,
    budget: Option<&ProactiveBudget>,
) -> (&'static str, String) {
    let mut words = arg.split_whitespace();
    match (words.next(), words.next(), words.next()) {
        (Some("status"), None, None) => (
            "ok",
            match budget {
                Some(b) => format!("{}\n{}", hub.status(now), b.status()),
                None => hub.status(now),
            },
        ),
        (Some("off"), None, None) => {
            hub.disarm();
            ("ok", "[proactive] off for this session".to_string())
        }
        (Some("pause"), Some(dur), None) => match wake::parse_dur(dur) {
            Some(dur) => {
                hub.pause(now, dur);
                ("ok", format!("[proactive] paused for {}s", dur.as_secs()))
            }
            None => (
                "failed",
                "[proactive] pause takes 90, 90s, 5m or 1h (max 24h)".to_string(),
            ),
        },
        _ => (
            "failed",
            "usage: /proactive off | pause <dur> | status | resume".to_string(),
        ),
    }
}

/// The reply to a `/proactive <arg>` line, or `None` when it is not a command here (no
/// `--proactive`: the line goes to the model as before).
/// `resume` works armed or not (Q3); an unarmed session answers other words itself.
#[cfg(test)]
pub(crate) fn repl_command(
    arg: &str,
    armed: Option<&Proactive>,
    halt: Option<&HaltControl>,
    now: Instant,
) -> Option<String> {
    repl_command_reply(arg, armed, halt, now, &mut |_| {}).map(|(_, text)| text)
}

pub(crate) fn repl_command_reply(
    arg: &str,
    armed: Option<&Proactive>,
    halt: Option<&HaltControl>,
    now: Instant,
    report: &mut dyn FnMut(&Event),
) -> Option<(&'static str, String)> {
    let resume = arg.split_whitespace().eq(["resume"]);
    let status = arg.split_whitespace().eq(["status"]);
    let (code, mut text) = match (armed, halt) {
        (Some(p), Some(h)) if resume => {
            let reply = h.resume_reply(report);
            if !h.halt.hard()
                && reply.0 == "ok"
                && p.halt.arm_on_resume.swap(false, Ordering::SeqCst)
                && wake_allowed(p)
            {
                p.hub.arm();
            }
            return Some(reply);
        }
        (_, Some(h)) if resume => return Some(h.resume_reply(report)),
        (Some(p), _) => {
            if arg.split_whitespace().eq(["off"]) {
                p.halt.arm_on_resume.store(false, Ordering::SeqCst);
            }
            command_reply(arg, &p.hub, now, p.budget.as_deref())
        }
        (None, Some(_)) => (
            "unavailable",
            "[proactive] not armed (a STOP file was present at start)".to_string(),
        ),
        (None, None) => return None,
    };
    if let Some(h) = halt.filter(|_| status) {
        let StopRead {
            level: stop,
            path,
            unreadable,
            ..
        } = h.halt.read();
        if stop != Stop::None {
            let line = match (stop, path.as_deref(), unreadable) {
                (Stop::Hard, None, true) => {
                    "[proactive] hard STOP still in force (a STOP file cannot be read): wakes held; \
                     fix or remove the file first, then /proactive resume"
                        .to_string()
                }
                (Stop::Soft, path, true) => format!(
                    "[proactive] STOP file cannot be read ({}): wakes held; remove the file to end \
                     the STOP",
                    path.map(Path::to_string_lossy).unwrap_or_default()
                ),
                (stop, path, _) => stop_status_line(stop, path),
            };
            if let Some(p) = armed.filter(|p| p.halt.arm_on_resume.load(Ordering::SeqCst)) {
                text = line;
                if stop == Stop::Hard && path.is_some() && wake_allowed(p) {
                    text.push_str(" to start wakes");
                }
                if let Some(budget) = &p.budget {
                    text.push('\n');
                    text.push_str(&budget.status());
                }
            } else {
                text.push('\n');
                text.push_str(&line);
            }
        }
    }
    Some((code, text))
}

fn wake_allowed(p: &Proactive) -> bool {
    p.budget
        .as_ref()
        .is_none_or(|b| b.would_refuse(Kind::Wake).is_none())
}

#[cfg(unix)]
pub(crate) fn framed_command_reply(
    arg: &str,
    armed: Option<&Proactive>,
    halt: Option<&HaltControl>,
    now: Instant,
    report: &mut dyn FnMut(&Event),
) -> Option<(&'static str, String)> {
    let arg = if arg.trim().is_empty() { "status" } else { arg };
    repl_command_reply(arg, armed, halt, now, report)
}

fn stop_status_line(stop: Stop, path: Option<&Path>) -> String {
    let path = path.map(Path::to_string_lossy).unwrap_or_default();
    latched_line(stop == Stop::Hard, &path)
}

/// The REPL's line for a reported STOP level; `path` is empty when only the latch holds.
pub(crate) fn latched_line(hard: bool, path: &str) -> String {
    if hard && path.is_empty() {
        return "[proactive] hard STOP still in force (no STOP file says hard now): wakes held; \
                /proactive resume releases it"
            .to_string();
    }
    format!(
        "[proactive] STOP file present ({path}): wakes held{}",
        if hard {
            "; cancelling running agents; remove or change the file first, then /proactive resume"
        } else {
            "; remove the file to end the STOP"
        }
    )
}

/// What the REPL reads next: one input unit, EOF, a read error, or a wake nudge. Lives here, not
/// in the unix-only `plain_input`, so the wake plumbing compiles on every OS (#1224 R1).
/// Maps onto the REPL loop's old `read_line` outcomes. A `Line` is one
/// effective input unit: a raw kernel line or an assembled paste body
/// (embedded newlines possible, no trailing newline).
pub(crate) enum PlainInput {
    Line(String),
    Eof,
    #[cfg_attr(not(unix), allow(dead_code))]
    Err(std::io::Error),
    /// chela#999 PR-1: a payload-free nudge from the `chela-wake` thread;
    /// the REPL reads the hub itself (only with `--proactive`).
    Wake,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_context::store::StoreError;
    use std::sync::mpsc;

    fn charge_wake(budget: Option<&ProactiveBudget>, hub: &WakeHub) -> (bool, Option<Event>) {
        charge_wake_with_report(budget, hub, |line| elog!("{line}"))
    }

    fn proactive(home: &Path, background: Option<Arc<Background>>) -> Proactive {
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        hub.arm();
        Proactive {
            hub,
            halt: Arc::new(HaltLatch::new(home.into(), Some("a".into()), background)),
            nudged: Arc::new(AtomicBool::new(false)),
            budget: None,
            goal_held: Arc::new(AtomicBool::new(false)),
            mail: None,
        }
    }

    const ACTIVE: Result<(), String> = Ok(());

    /// chela#43 P6-d d2: a temp cwd + session store whose ledger has one leased task `id`
    /// in queue "q" (lease expires at the system clock plus `ttl_ms`).
    fn watch_store(ttl_ms: i64) -> (tempfile::TempDir, SessionStore, PathBuf, i64) {
        let dir = tempfile::tempdir().expect("tmp");
        let cwd = dir.path().join("work");
        std::fs::create_dir_all(&cwd).expect("cwd");
        let cwd_s = chela_context::ledger::canonical_cwd(&cwd)
            .unwrap()
            .as_str()
            .to_string();
        let path = dir.path().join("sessions.db");
        let store = SessionStore::open_or_create(&path, "m", &cwd_s).expect("store");
        let mut conn = store.ledger_writer().unwrap();
        let clock = SystemClock;
        let t = chela_context::ledger::NewTask {
            cwd: cwd_s.clone(),
            queue: "q".to_string(),
            dedupe_key: None,
            batch_id: None,
            spec_json: "{}".into(),
            max_attempts: 3,
        };
        let id = Ledger::new(&mut conn, &clock)
            .submit(&t, "test")
            .unwrap()
            .id;
        Ledger::new(&mut conn, &clock)
            .lease_next(&cwd_s, "q", "w1", ttl_ms)
            .unwrap()
            .unwrap();
        (dir, store, cwd, id)
    }

    fn task_status(store: &SessionStore, id: i64) -> String {
        let conn = store.ledger_writer().unwrap();
        conn.query_row("SELECT status FROM ledger_tasks WHERE id=?1", [id], |r| {
            r.get::<_, String>(0)
        })
        .unwrap()
    }

    /// A `Proactive` owned by a watch test: `home` (no STOP file unless the test writes one),
    /// `session: None`, an unlatched halt and its own hub (the test keeps a clone).
    fn watch_proactive(home: &Path, hub: Arc<WakeHub>) -> Proactive {
        Proactive {
            hub,
            halt: Arc::new(HaltLatch::new(home.into(), None, None)),
            nudged: Arc::new(AtomicBool::new(false)),
            budget: None,
            goal_held: Arc::new(AtomicBool::new(false)),
            mail: None,
        }
    }

    /// A new task in `queue`, leased for `ttl_ms` on the system clock.
    fn ledger_add_lease(store: &SessionStore, cwd: &Path, queue: &str, ttl_ms: i64) -> i64 {
        let cwd_s = chela_context::ledger::canonical_cwd(cwd)
            .unwrap()
            .as_str()
            .to_string();
        let mut conn = store.ledger_writer().unwrap();
        let clock = SystemClock;
        let t = chela_context::ledger::NewTask {
            cwd: cwd_s.clone(),
            queue: queue.to_string(),
            dedupe_key: None,
            batch_id: None,
            spec_json: "{}".into(),
            max_attempts: 3,
        };
        let id = Ledger::new(&mut conn, &clock)
            .submit(&t, "test")
            .unwrap()
            .id;
        Ledger::new(&mut conn, &clock)
            .lease_next(&cwd_s, queue, "w1", ttl_ms)
            .unwrap()
            .unwrap();
        id
    }

    fn wait_until(what: &str, limit: Duration, mut ok: impl FnMut() -> bool) {
        let started = Instant::now();
        while !ok() {
            assert!(started.elapsed() < limit, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn idle_seen() -> StopSeen {
        StopSeen {
            level: Stop::None,
            cancelled: 0,
            panics: PanicLog::default(),
        }
    }

    fn write_stop(home: &Path, name: &str, text: &str) -> PathBuf {
        let dir = home.join("proactive");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join(name);
        std::fs::write(&path, text).expect("write");
        path
    }

    /// T-WAKE (B8): the wake charge runs before the turn; the limit refuses without a turn,
    /// reports once, and disarms the hub.
    #[test]
    fn t_wake_charge_then_refuse_once_and_disarm() {
        let hub = WakeHub::new(MIN_WAKE_GAP);
        hub.arm();
        let budget = ProactiveBudget::new(chela_tools::budget::Limits {
            max_wakes: 2,
            ..Default::default()
        });
        let (go, ev) = charge_wake(Some(&budget), &hub);
        assert!(
            go && matches!(
                ev,
                Some(Event::BudgetCharge {
                    spent: 1,
                    max: 2,
                    ..
                })
            )
        );
        assert!(charge_wake(Some(&budget), &hub).0);
        let (go, ev) = charge_wake(Some(&budget), &hub);
        assert!(!go);
        assert!(matches!(ev, Some(Event::BudgetExhausted { .. })));
        assert!(hub.status(Instant::now()).starts_with("[proactive] off"));
        let (go, ev) = charge_wake(Some(&budget), &hub);
        assert!(!go && ev.is_none(), "the exhaustion is reported once");
        assert!(budget_closed_event(Some(&budget), &hub).is_empty());
        assert!(charge_wake(None, &hub).0);
    }

    /// chela#1074: a budget closed and already reported at restore (no `first` refusal is
    /// left) still disarms the hub that `setup` armed afterwards, on the first wake it refuses.
    #[test]
    fn a_wake_refused_after_a_restore_close_disarms_the_hub() {
        let hub = WakeHub::new(MIN_WAKE_GAP);
        let budget = ProactiveBudget::new(chela_tools::budget::Limits::default());
        budget.close("stored proactive state unreadable");
        assert_eq!(
            budget.note_exhausted().as_deref(),
            Some("stored proactive state unreadable")
        );
        hub.arm();
        let (go, ev) = charge_wake(Some(&budget), &hub);
        assert_eq!((go, ev.is_none(), hub.armed()), (false, true, false));
    }

    /// chela#1059 L10: the once-only budget audit line is also on stderr, not only on the
    /// (lossy) stream.
    #[test]
    fn budget_exhausted_is_also_logged() {
        let src = include_str!("proactive.rs");
        let prod = src.split_once("\n#[cfg(test)]\nmod tests {").unwrap().0;
        let start = prod.find("pub(crate) fn on_budget_exhausted(").expect("fn");
        let body = &prod[start..start + prod[start..].find("\n}\n").expect("fn end")];
        assert_eq!(body.matches(r#"|line| elog!("{line}")"#).count(), 1);
        let start = prod.find("\nfn budget_exhausted(").expect("fn");
        let body = &prod[start + 1..start + prod[start..].find("\n}\n").expect("fn end")];
        assert_eq!(
            body.matches(
                r#""[proactive] budget exhausted ({reason}): no new wakes or agents this session""#
            )
            .count(),
            1
        );
    }

    /// A cost-closed budget is found at the turn end once.
    #[test]
    fn turn_end_check_reports_a_cost_close_once() {
        let hub = WakeHub::new(MIN_WAKE_GAP);
        let budget = ProactiveBudget::new(chela_tools::budget::Limits {
            max_usd: Some(0.1),
            ..Default::default()
        });
        assert!(budget_closed_event(Some(&budget), &hub).is_empty());
        budget.add_cost(Some(0.5), Some(10));
        assert!(matches!(
            budget_closed_event(Some(&budget), &hub).as_slice(),
            [Event::BudgetExhausted { .. }]
        ));
        assert!(budget_closed_event(Some(&budget), &hub).is_empty());
    }

    /// A budget on a real session store, and that store's path.
    fn stored_budget(dir: &Path) -> (PathBuf, chela_context::SessionStore, ProactiveBudget) {
        let path = dir.join("sessions.db");
        let store = chela_context::SessionStore::open_or_create(&path, "m", "/tmp/chela-unsaved")
            .expect("store");
        let budget = ProactiveBudget::new(chela_tools::budget::Limits::default());
        budget.attach_ledger(store.proactive_ledger().expect("ledger"), false);
        (path, store, budget)
    }

    fn budget_sql(path: &Path, sql: &str) {
        rusqlite::Connection::open(path)
            .expect("open")
            .execute_batch(sql)
            .expect("sql");
    }

    /// chela#1338 item 3 (I-2): an unsaved spend is one `budget_unsaved` event, scrubbed and
    /// one line, next to the stderr note; the close is reported once as before.
    #[test]
    fn unsaved_spend_is_one_scrubbed_budget_unsaved_event() {
        let home = tempfile::tempdir().expect("tmp");
        let hub = WakeHub::new(MIN_WAKE_GAP);
        let (path, _store, budget) = stored_budget(home.path());
        let key = format!("sk-{}", "J".repeat(36));
        budget_sql(
            &path,
            &format!(
                "CREATE TRIGGER deny_u BEFORE UPDATE ON proactive_state \
                 BEGIN SELECT RAISE(ABORT,'denied\n{key}'); END;"
            ),
        );
        budget.add_cost(Some(0.1), Some(5));
        let events = budget_closed_event(Some(&budget), &hub);
        let unsaved: Vec<&String> = events
            .iter()
            .filter_map(|e| match e {
                Event::BudgetUnsaved {
                    reason,
                    pending: true,
                } => Some(reason),
                _ => None,
            })
            .collect();
        assert_eq!(unsaved.len(), 1, "{events:?}");
        assert!(
            unsaved[0].starts_with("proactive state write failed: denied")
                && !unsaved[0].contains('\n')
                && !unsaved[0].contains(&key)
                && unsaved[0].contains("[REDACTED:api-key]"),
            "{unsaved:?}"
        );
        assert!(
            events.iter().any(|e| matches!(
                e,
                Event::BudgetExhausted { reason }
                    if !reason.contains(&key) && !reason.contains('\n')
            )),
            "the close is reported once, scrubbed too: {events:?}"
        );
        assert!(budget_closed_event(Some(&budget), &hub).is_empty(), "once");
    }

    /// chela#1386 S1, S2: the stderr line uses the scrubbed reason, and only a row still
    /// behind says a resume may undercount.
    #[test]
    fn unsaved_note_line_is_scrubbed_and_says_undercount_only_while_pending() {
        let key = format!("sk-{}", "Q".repeat(36));
        let reason = format!("proactive state write failed: denied\n{key}");
        for pending in [true, false] {
            let (line, event) = unsaved_note(&UnsavedNote {
                reason: reason.clone(),
                pending,
            });
            assert!(
                !line.contains(&key) && !line.contains('\n') && line.contains("[REDACTED:api-key]"),
                "{line}"
            );
            assert_eq!(line.contains("a resume may undercount"), pending, "{line}");
            assert!(
                matches!(&event, Event::BudgetUnsaved { reason: r, pending: p }
                    if *p == pending && line.contains(r.as_str())),
                "{event:?}"
            );
        }
    }

    /// chela#1338 item 2 (I-1): the turn end retries a failed write, so the close reaches the
    /// row once writes work again; the unsaved condition is still reported once.
    #[test]
    fn turn_end_retries_a_failed_write() {
        let home = tempfile::tempdir().expect("tmp");
        let hub = WakeHub::new(MIN_WAKE_GAP);
        let (path, store, budget) = stored_budget(home.path());
        budget_sql(
            &path,
            "CREATE TRIGGER deny_u BEFORE UPDATE ON proactive_state \
             BEGIN SELECT RAISE(ABORT,'denied'); END;",
        );
        budget.close("operator stop");
        let row = || {
            store
                .proactive_ledger()
                .expect("ledger")
                .load()
                .expect("load")
                .expect("row")
        };
        assert_eq!(row().closed, None, "the close write failed");
        budget_sql(&path, "DROP TRIGGER deny_u;");
        let events = budget_closed_event(Some(&budget), &hub);
        assert_eq!(row().closed.as_deref(), Some("operator stop"), "retried");
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, Event::BudgetUnsaved { pending: false, .. }))
                .count(),
            1,
            "reported once, as written again since: {events:?}"
        );
        assert!(
            !budget.status().contains("spend not saved"),
            "{}",
            budget.status()
        );
    }

    /// chela#1079 gap (b): a lost session owner at the budget level reaches the stream as a
    /// `budget_unsaved` event naming it, and the budget is closed.
    #[test]
    fn a_lost_owner_is_reported_as_budget_unsaved() {
        let home = tempfile::tempdir().expect("tmp");
        let hub = WakeHub::new(MIN_WAKE_GAP);
        let (path, store, budget) = stored_budget(home.path());
        budget_sql(
            &path,
            &format!(
                "UPDATE sessions SET owner_token='stolen' WHERE id='{}';",
                store.session_id()
            ),
        );
        let (go, _) = charge_wake(Some(&budget), &hub);
        assert!(!go, "a lost owner refuses the wake");
        let events = budget_closed_event(Some(&budget), &hub);
        assert!(
            events.iter().any(|e| matches!(
                e,
                Event::BudgetUnsaved { reason, pending: true } if reason.contains("session ownership was taken")
            )),
            "{events:?}"
        );
        assert!(budget.exhausted().is_some());
        assert!(
            budget.status().contains("spend not saved"),
            "{}",
            budget.status()
        );
    }

    /// The `budget_unsaved` events of one turn end, as JSON (reason and pending flag).
    fn unsaved_events(budget: &ProactiveBudget, hub: &WakeHub) -> Vec<serde_json::Value> {
        budget_closed_event(Some(budget), hub)
            .iter()
            .filter(|e| matches!(e, Event::BudgetUnsaved { .. }))
            .map(|e| serde_json::to_value(e).expect("json"))
            .collect()
    }

    fn row_of(store: &chela_context::SessionStore) -> chela_context::store::StoredProactive {
        store
            .proactive_ledger()
            .expect("ledger")
            .load()
            .expect("load")
            .expect("row")
    }

    /// chela#1386 F2: the owner is lost while a failed write waits for its retry. The loss is
    /// reported once (event, status), and nothing is written or retried after it.
    #[test]
    fn an_owner_lost_during_a_pending_retry_is_reported_once() {
        let home = tempfile::tempdir().expect("tmp");
        let hub = WakeHub::new(MIN_WAKE_GAP);
        let (path, store, budget) = stored_budget(home.path());
        budget_sql(
            &path,
            "CREATE TRIGGER deny_u BEFORE UPDATE ON proactive_state \
             BEGIN SELECT RAISE(ABORT,'initial transient denial'); END;",
        );
        budget.add_cost(Some(0.1), Some(32));
        let first = unsaved_events(&budget, &hub);
        assert_eq!(first.len(), 1, "{first:?}");
        assert!(first[0]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("initial transient denial")));
        budget_sql(
            &path,
            &format!(
                "DROP TRIGGER deny_u; UPDATE sessions SET owner_token='qa-stolen' WHERE id='{}';",
                store.session_id()
            ),
        );
        let lost = unsaved_events(&budget, &hub);
        assert_eq!(lost.len(), 1, "the lost owner is reported: {lost:?}");
        assert!(
            lost[0]["reason"]
                .as_str()
                .is_some_and(|r| r.contains("session ownership was taken")),
            "{lost:?}"
        );
        assert_eq!(lost[0]["pending"], serde_json::Value::Bool(true));
        assert!(
            budget.status().contains(
                "spend not saved (proactive state write failed: session ownership was taken"
            ),
            "{}",
            budget.status()
        );
        assert!(unsaved_events(&budget, &hub).is_empty(), "reported once");
        budget.add_cost(Some(0.1), Some(1));
        assert!(unsaved_events(&budget, &hub).is_empty(), "never retried");
        let row = row_of(&store);
        assert_eq!((row.tokens, row.closed), (0, None), "nothing written");
        assert!(budget.exhausted().is_some());
    }

    /// chela#1386 F3: one turn, three cost reports. The first write fails, the second catches
    /// the row up (the unsaved condition ends), the third fails again: two conditions, two
    /// events; the first says it was written since, the second that it is still pending.
    #[test]
    fn a_caught_up_row_ends_the_unsaved_condition() {
        let home = tempfile::tempdir().expect("tmp");
        let hub = WakeHub::new(MIN_WAKE_GAP);
        let (path, store, budget) = stored_budget(home.path());
        budget_sql(
            &path,
            "CREATE TRIGGER deny_open BEFORE UPDATE ON proactive_state WHEN NEW.closed IS NULL \
             BEGIN SELECT RAISE(ABORT,'first denial'); END;",
        );
        budget.add_cost(Some(0.1), Some(10));
        budget.add_cost(Some(0.1), Some(22));
        let row = row_of(&store);
        assert_eq!(row.tokens, 32);
        assert!(row.closed.is_some(), "the second write caught the row up");
        assert!(
            !budget.status().contains("spend not saved"),
            "{}",
            budget.status()
        );
        budget_sql(
            &path,
            "CREATE TRIGGER deny_all BEFORE UPDATE ON proactive_state \
             BEGIN SELECT RAISE(ABORT,'second denial'); END;",
        );
        budget.add_cost(Some(0.1), Some(5));
        assert!(
            budget
                .status()
                .ends_with("spend not saved (proactive state write failed: second denial)"),
            "{}",
            budget.status()
        );
        let events = unsaved_events(&budget, &hub);
        let got: Vec<(bool, bool, &serde_json::Value)> = events
            .iter()
            .map(|e| {
                let r = e["reason"].as_str().unwrap_or_default();
                (
                    r.contains("first denial"),
                    r.contains("second denial"),
                    &e["pending"],
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (true, false, &serde_json::Value::Bool(false)),
                (false, true, &serde_json::Value::Bool(true)),
            ],
            "{events:?}"
        );
        assert!(unsaved_events(&budget, &hub).is_empty(), "once each");
        assert_eq!(row_of(&store).tokens, 32);
    }

    /// T28 (B28): empty is Soft, `hard\n` is Hard, removed is None.
    #[test]
    fn stop_file_content_and_removal() {
        let home = tempfile::tempdir().expect("tmp");
        assert_eq!(stop_state(home.path(), None), (Stop::None, None, false));
        let path = write_stop(home.path(), "STOP", "");
        assert_eq!(
            stop_state(home.path(), None),
            (Stop::Soft, Some(path.clone()), false)
        );
        std::fs::write(&path, "hard\n").expect("write");
        assert_eq!(stop_state(home.path(), None).0, Stop::Hard);
        std::fs::remove_file(&path).expect("rm");
        assert_eq!(stop_state(home.path(), None).0, Stop::None);
        // Unreadable (a directory): fail closed.
        std::fs::create_dir_all(&path).expect("dir");
        assert_eq!(stop_state(home.path(), None).0, Stop::Soft);
    }

    /// T-H8 (B8): a symlink is not followed and a file over 64 bytes is not
    /// read; both are Soft, which never halts. 64 bytes is still read.
    #[cfg(unix)]
    #[test]
    fn stop_read_is_bounded_and_never_follows_a_symlink() {
        let home = tempfile::tempdir().expect("tmp");
        let target = home.path().join("elsewhere");
        std::fs::write(&target, "hard\n").expect("write");
        let dir = home.path().join("proactive");
        std::fs::create_dir_all(&dir).expect("dir");
        std::os::unix::fs::symlink(&target, dir.join("STOP")).expect("symlink");
        assert_eq!(stop_state(home.path(), None).0, Stop::Soft, "symlink");
        std::fs::remove_file(dir.join("STOP")).expect("rm");
        let big = format!("hard{}", " ".repeat(61));
        assert_eq!(big.len(), 65);
        let path = write_stop(home.path(), "STOP", &big);
        assert_eq!(stop_state(home.path(), None).0, Stop::Soft, "65 bytes");
        std::fs::write(&path, format!("hard{}", " ".repeat(60))).expect("write");
        assert_eq!(stop_state(home.path(), None).0, Stop::Hard, "64 bytes");
        let bg = Arc::new(Background::with_limits(1, 4));
        let p = proactive(home.path(), Some(Arc::clone(&bg)));
        std::fs::write(&path, &big).expect("write");
        let (tx, _rx) = mpsc::channel();
        let token = CancellationToken::new();
        wake_tick(
            &p,
            &AtomicBool::new(false),
            &tx,
            &token,
            &mut idle_seen(),
            Instant::now(),
        )
        .expect("tick");
        assert!(!bg.halted(), "an unreadable STOP never halts");
    }

    /// T29 (B29): `STOP-a` stops session `a` only; `STOP` stops both; a
    /// global Hard wins; a bad session name is not used.
    #[test]
    fn session_and_global_stop_files() {
        let home = tempfile::tempdir().expect("tmp");
        write_stop(home.path(), "STOP-a", "");
        assert_eq!(stop_state(home.path(), Some("a")).0, Stop::Soft);
        assert_eq!(stop_state(home.path(), Some("b")).0, Stop::None);
        assert_eq!(stop_state(home.path(), None).0, Stop::None);
        write_stop(home.path(), "STOP", "hard");
        assert_eq!(stop_state(home.path(), Some("a")).0, Stop::Hard);
        assert_eq!(stop_state(home.path(), Some("b")).0, Stop::Hard);
        for bad in ["", "..", "a/b", "a b", &"x".repeat(65)] {
            assert_eq!(session_name(bad), None, "{bad}");
        }
        assert_eq!(
            session_name("vera-glm.1_x").as_deref(),
            Some("vera-glm.1_x")
        );
    }

    /// T9 (B9): a STOP file at start leaves the session unarmed.
    #[test]
    fn stop_at_start_does_not_arm() {
        let home = tempfile::tempdir().expect("tmp");
        write_stop(home.path(), "STOP", "");
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        assert!(matches!(
            setup(Arc::clone(&hub), home.path().to_path_buf(), "a", None, None),
            Setup::Unarmed(_)
        ));
        assert!(!hub.armed());
        let err = hub.set_timer(Instant::now(), 60, "x").expect_err("unarmed");
        assert!(err.contains("not armed"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn startup_hard_stop_arms_only_after_resume_and_not_after_off() {
        for off in [false, true] {
            let home = tempfile::tempdir().unwrap();
            let path = write_stop(home.path(), "STOP", "hard");
            let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
            let setup = setup(hub.clone(), home.path().into(), "test", None, None);
            let control = setup.control();
            let Setup::Armed(p) = &setup else {
                panic!("missing wake thread")
            };
            let command = |arg| {
                repl_command_reply(arg, Some(p), Some(&control), Instant::now(), &mut |_| {})
                    .unwrap()
            };
            let status = command("status").1;
            assert!(
                status.contains("wakes held") && status.contains("/proactive resume"),
                "{status}"
            );
            assert!(!status.contains("[proactive] off"), "{status}");
            assert!(!hub.armed());
            assert_eq!(command("resume").0, "refused");
            if off {
                assert_eq!(command("off").0, "ok");
                assert!(command("status").1.starts_with("[proactive] off"));
            }
            std::fs::remove_file(&path).unwrap();
            assert!(control.held());
            assert!(!hub.armed());
            if !off {
                assert!(command("status").1.contains("hard STOP still in force"));
            }
            assert_eq!(command("resume").0, "ok");
            assert!(!control.held());
            assert_eq!(hub.armed(), !off);
            if !off {
                hub.set_timer(Instant::now(), 60, "test").unwrap();
                assert_eq!(command("off").0, "ok");
                write_stop(home.path(), "STOP", "hard");
                assert!(control.held());
                std::fs::remove_file(&path).unwrap();
                assert_eq!(command("resume").0, "ok");
                assert!(!hub.armed());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn startup_hard_stop_with_no_wakes_does_not_arm_on_resume() {
        for max_wakes in [0, 1] {
            let home = tempfile::tempdir().unwrap();
            let path = write_stop(home.path(), "STOP", "hard");
            let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
            let limits = chela_tools::budget::Limits {
                max_wakes,
                ..Default::default()
            };
            let budget = Arc::new(ProactiveBudget::new(limits.clone()));
            if max_wakes == 1 {
                let store =
                    SessionStore::open_or_create(&home.path().join("sessions.db"), "m", "/test")
                        .unwrap();
                let previous = ProactiveBudget::new(limits);
                previous.attach_ledger(store.proactive_ledger().unwrap(), false);
                previous.charge(Kind::Wake).unwrap();
                budget.attach_ledger(store.proactive_ledger().unwrap(), false);
                assert!(budget.would_refuse(Kind::Wake).is_some());
                assert!(budget.exhausted().is_none());
            }
            let setup = setup(hub.clone(), home.path().into(), "test", None, Some(budget));
            let control = setup.control();
            let Setup::Armed(p) = &setup else {
                panic!("missing wake thread")
            };
            let command = |arg| repl_command(arg, Some(p), Some(&control), Instant::now()).unwrap();
            let status = command("status");
            std::fs::remove_file(path).unwrap();
            assert!(command("resume").contains("released"));
            assert!(
                !status.contains("to start wakes") && !hub.armed(),
                "{status}; armed={}",
                hub.armed()
            );
        }
    }

    #[test]
    fn resume_reports_a_hold_raised_between_reads() {
        let home = tempfile::tempdir().unwrap();
        let (p, bg) = halting(home.path());
        let control = p.control();
        let path = write_stop(home.path(), "STOP", "hard");
        let mut reports = 0;
        let result = control.resume_reply(&mut |event| {
            assert!(bg.halted());
            assert!(matches!(event, Event::ProactiveStop { hard: true, .. }));
            reports += 1;
            if reports == 1 {
                std::fs::remove_file(&path).unwrap();
                assert!(control.resume().contains("released"));
                write_stop(home.path(), "STOP", "hard");
                let (tx, _rx) = mpsc::channel();
                wake_tick(
                    &p,
                    &AtomicBool::new(false),
                    &tx,
                    &CancellationToken::new(),
                    &mut idle_seen(),
                    Instant::now(),
                )
                .unwrap();
                std::fs::remove_file(&path).unwrap();
            }
        });
        assert_eq!(reports, 2);
        assert_eq!(result.0, "ok");
        assert!(!control.held());
    }

    #[test]
    fn resume_reports_an_unreported_hold_before_release() {
        let home = tempfile::tempdir().unwrap();
        let (p, bg) = halting(home.path());
        let path = write_stop(home.path(), "STOP", "hard");
        let (tx, _rx) = mpsc::channel();
        wake_tick(
            &p,
            &AtomicBool::new(false),
            &tx,
            &CancellationToken::new(),
            &mut idle_seen(),
            Instant::now(),
        )
        .unwrap();
        let halt = p.control();
        assert!(halt.held());
        std::fs::remove_file(path).unwrap();
        let mut reports = Vec::new();
        let mut report = |event: &Event| {
            assert!(bg.halted(), "report before releasing the background halt");
            assert!(
                p.halt.state.try_lock().is_ok(),
                "a slow write blocks no STOP"
            );
            reports.push(serde_json::to_value(event).unwrap());
        };
        assert_eq!(halt.resume_reply(&mut report).0, "ok");
        assert!(!halt.held());
        assert!(!bg.halted());
        assert_eq!(halt.resume_reply(&mut report).0, "ok");
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0]["type"], "killed_by_switch");
        assert_eq!(reports[0]["hard"], true);
    }

    #[cfg(unix)]
    #[test]
    fn plain_status_shows_a_hard_hold_even_when_off_or_unarmed() {
        for soft_start in [false, true] {
            let home = tempfile::tempdir().unwrap();
            if soft_start {
                write_stop(home.path(), "STOP", "soft");
            }
            let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
            let setup = setup(hub, home.path().into(), "test", None, None);
            let halt = setup.control();
            let armed = match &setup {
                Setup::Armed(p) => Some(p),
                Setup::Unarmed(_) => None,
            };
            let command = |arg| repl_command(arg, armed, Some(&halt), Instant::now()).unwrap();
            let path = write_stop(home.path(), "STOP", "hard");
            assert!(halt.held());
            std::fs::remove_file(&path).unwrap();
            let status = command("status");
            assert!(status.contains("hard STOP still in force"), "{status}");
            command("off");
            std::fs::create_dir(&path).unwrap();
            let status = command("status");
            assert!(status.contains("hard STOP still in force"), "{status}");
        }
    }

    /// Soft and unreadable STOP files end when removed; they must not name a resume
    /// that does nothing. A held hard STOP names resume, and says the file goes first.
    #[cfg(unix)]
    #[test]
    fn status_names_what_helps_for_soft_unreadable_and_hard_stop() {
        for unreadable in [false, true] {
            let home = tempfile::tempdir().unwrap();
            if unreadable {
                std::fs::create_dir_all(home.path().join("proactive/STOP")).unwrap();
            } else {
                write_stop(home.path(), "STOP", "soft");
            }
            let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
            let setup = setup(hub, home.path().into(), "test", None, None);
            let halt = setup.control();
            let armed = match &setup {
                Setup::Armed(p) => Some(p),
                Setup::Unarmed(_) => None,
            };
            let command =
                |arg| repl_command_reply(arg, armed, Some(&halt), Instant::now(), &mut |_| {});
            let (_, status) = command("status").unwrap();
            assert!(!status.contains("/proactive resume"), "{status}");
            assert!(status.contains("remove the file"), "{status}");
        }
        let home = tempfile::tempdir().unwrap();
        let path = write_stop(home.path(), "STOP", "hard");
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        let setup = setup(hub, home.path().into(), "test", None, None);
        let halt = setup.control();
        let Setup::Armed(p) = &setup else {
            panic!("armed")
        };
        let command =
            |arg| repl_command_reply(arg, Some(p), Some(&halt), Instant::now(), &mut |_| {});
        let (_, status) = command("status").unwrap();
        assert!(status.contains(&path.display().to_string()), "{status}");
        assert!(status.contains("remove"), "{status}");
        assert!(status.contains("/proactive resume"), "{status}");
        assert!(
            status.find("remove").unwrap() < status.find("/proactive resume").unwrap(),
            "{status}"
        );
        std::fs::remove_file(&path).unwrap();
        let (_, status) = command("status").unwrap();
        assert!(status.contains("/proactive resume releases it"), "{status}");
    }

    /// chela#715: with the latch held and a STOP file unreadable, status names the
    /// refusal's own first step instead of claiming resume releases the hold.
    #[cfg(unix)]
    #[test]
    fn status_with_a_latched_unreadable_stop_names_the_fix() {
        for soft_start in [false, true] {
            let home = tempfile::tempdir().unwrap();
            if soft_start {
                write_stop(home.path(), "STOP", "soft");
            }
            let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
            let setup = setup(hub, home.path().into(), "test", None, None);
            let halt = setup.control();
            let armed = match &setup {
                Setup::Armed(p) => Some(p),
                Setup::Unarmed(_) => None,
            };
            let command = |arg| {
                repl_command_reply(arg, armed, Some(&halt), Instant::now(), &mut |_| {}).unwrap()
            };
            let path = write_stop(home.path(), "STOP", "hard");
            assert!(halt.held());
            std::fs::remove_file(&path).unwrap();
            std::fs::create_dir(&path).unwrap();
            let (_, status) = command("status");
            assert!(status.contains("hard STOP still in force"), "{status}");
            assert!(
                status.contains("fix or remove the file first, then /proactive resume"),
                "{status}"
            );
            assert!(!status.contains("resume releases it"), "{status}");
            let (_, refused) = command("resume");
            assert!(
                refused.contains("fix the file, then /proactive resume"),
                "{refused}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn one_hard_stop_event_even_after_file_removal() {
        let home = tempfile::tempdir().unwrap();
        let p = proactive(home.path(), None);
        let mut reported = (Stop::None, false);
        let mut events = 0;
        let mut sample = |expected| {
            assert_eq!(
                stop_after_recv(&p, &mut reported, &mut |event| {
                    if matches!(event, Event::ProactiveStop { hard: true, .. }) {
                        assert!(
                            p.halt.state.try_lock().is_ok(),
                            "a slow write blocks no STOP"
                        );
                        events += 1;
                    }
                }),
                Stop::Hard
            );
            assert_eq!(events, expected);
        };
        let path = write_stop(home.path(), "STOP", "hard");
        sample(1);
        std::fs::remove_file(&path).unwrap();
        sample(1);
        assert!(p.control().resume().contains("released"));
        write_stop(home.path(), "STOP", "hard");
        sample(2);
    }

    #[test]
    fn hard_stop_event_names_the_file() {
        let path = PathBuf::from("/h/proactive/STOP");
        let soft = stop_event(Stop::Soft, Some(&path));
        assert!(matches!(soft, Event::ProactiveStop { hard: false, .. }));
        let hard = stop_event(Stop::Hard, Some(&path));
        let json = serde_json::to_value(&hard).expect("json");
        assert_eq!(json["type"], "killed_by_switch");
        assert_eq!(json["path"], "/h/proactive/STOP");
    }

    /// T15 (B15): idle Ctrl-C clears pending timers, reports the count,
    /// and nothing wakes after it.
    #[test]
    fn idle_ctrl_c_cancels_pending_wakes() {
        let hub = WakeHub::new(MIN_WAKE_GAP);
        hub.arm();
        let now = Instant::now();
        hub.set_timer(now, 10, "a").expect("timer");
        hub.set_timer(now, 20, "b").expect("timer");
        assert_eq!(
            cancel_pending(Some(&hub)).as_deref(),
            Some("chela: 2 pending wake(s) cancelled")
        );
        assert!(!hub.ready(now + Duration::from_secs(60)));
        assert_eq!(cancel_pending(Some(&hub)), None);
        assert_eq!(cancel_pending(None), None);
    }

    /// T2 (B2): mid-turn the thread sends nothing in 3 polls; idle, one
    /// nudge only while it is outstanding.
    #[test]
    fn no_nudge_mid_turn_and_one_outstanding() {
        let home = tempfile::tempdir().expect("tmp");
        let p = proactive(home.path(), None);
        let _ = p.hub.offer(WakeSource::BackgroundDone);
        let (tx, rx) = mpsc::channel();
        let running = AtomicBool::new(true);
        let mut seen = idle_seen();
        let token = CancellationToken::new();
        let now = Instant::now();
        for _ in 0..3 {
            wake_tick(&p, &running, &tx, &token, &mut seen, now).expect("tick");
        }
        assert!(rx.try_recv().is_err(), "no wake mid-turn");
        running.store(false, Ordering::SeqCst);
        for _ in 0..3 {
            wake_tick(&p, &running, &tx, &token, &mut seen, now).expect("tick");
        }
        assert!(matches!(rx.try_recv(), Ok(PlainInput::Wake)));
        assert!(rx.try_recv().is_err(), "one nudge outstanding");
        drop(rx);
        p.nudged.store(false, Ordering::SeqCst);
        assert!(
            wake_tick(&p, &running, &tx, &token, &mut seen, now).is_err(),
            "REPL gone"
        );
    }

    /// chela#43 P2-c2a: the wake thread offers `Mail` only while idle with eligible mail
    /// (the probe reads this session's pending row), and nudges the REPL once.
    #[test]
    fn wake_tick_offers_mail_when_idle_and_eligible() {
        let home = tempfile::tempdir().expect("tmp");
        let path = home.path().join("s.db");
        let store = SessionStore::open_or_create(&path, "m", "/w").expect("store");
        let sql = "INSERT INTO mail_messages (addressed_session_id, sender, cwd, body, \
                   created_ms) VALUES (?1, 'kid', '/w', 'hi', 1)";
        let mut db = chela_context::mailbox::MailStore::open_writer(&path).expect("db");
        db.conn().execute(sql, [store.session_id()]).expect("put");
        let status = MailStatus {
            idle: true,
            ..MailStatus::default()
        };
        let status = Arc::new(Mutex::new(status));
        let poll = MailPoll::new(Arc::clone(&status), store.mail_probe().expect("probe"));
        let mut p = proactive(home.path(), None);
        p.mail = Some(Arc::new(Mutex::new(poll)));
        let (tx, rx) = mpsc::channel();
        let (running, token, now) = (
            AtomicBool::new(true),
            CancellationToken::new(),
            Instant::now(),
        );
        let mut seen = idle_seen();
        wake_tick(&p, &running, &tx, &token, &mut seen, now).expect("tick");
        status.lock().expect("status").idle = false;
        running.store(false, Ordering::SeqCst);
        wake_tick(&p, &running, &tx, &token, &mut seen, now).expect("tick");
        assert!(rx.try_recv().is_err(), "no mail wake while a turn runs");
        status.lock().expect("status").idle = true;
        wake_tick(&p, &running, &tx, &token, &mut seen, now).expect("tick");
        assert!(matches!(rx.try_recv(), Ok(PlainInput::Wake)));
        let event = p.hub.take(now, &Stop::None).expect("wake");
        assert_eq!(event.sources, [WakeSource::Mail]);
    }

    /// #97 L1 + M1: a panic in the wake tick is caught and its payload logged (also when mail
    /// is already off: see the repeated test), mail goes off, and the loop goes on (STOP still enforced).
    #[test]
    fn wake_tick_panic_is_caught_and_payload_logged_each_time() {
        let home = tempfile::tempdir().expect("tmp");
        let path = home.path().join("s.db");
        let store = SessionStore::open_or_create(&path, "m", "/w").expect("store");
        let status = Arc::new(Mutex::new(MailStatus::default()));
        let poll = MailPoll::new(status, store.mail_probe().expect("probe"));
        let mut p = proactive(home.path(), None);
        p.mail = Some(Arc::new(Mutex::new(poll)));
        let (tx, _rx) = mpsc::channel();
        let (running, token, now) = (
            AtomicBool::new(false),
            CancellationToken::new(),
            Instant::now(),
        );
        let mut seen = idle_seen();
        let mut lines = Vec::new();
        for _ in 0..2 {
            let go_on = guarded_tick(
                &mut p,
                &running,
                &tx,
                &token,
                &mut seen,
                now,
                || panic!("boom {}", 7),
                &mut |l| lines.push(l),
            );
            assert!(go_on, "a panic does not end the thread");
        }
        assert!(p.mail.is_none(), "mail wake is off");
        assert_eq!(
            lines,
            ["chela: [proactive] wake thread panicked: boom 7; mail wake off"],
            "the identical repeat is held back (round 2)"
        );
        // No panic: the tick runs normally.
        let quiet = |_: String| panic!("no log without a panic");
        let mut quiet = quiet;
        assert!(guarded_tick(
            &mut p,
            &running,
            &tx,
            &token,
            &mut seen,
            now,
            || {},
            &mut quiet
        ));
    }

    /// #166 round 2 (M-1): a panic that repeats every tick logs once; identical repeats are
    /// summarised at most once per `PANIC_REPEAT_EVERY`; a new payload logs at once; a
    /// payload is one line.
    #[test]
    fn repeated_wake_tick_panic_logs_once_then_bounded_summaries() {
        let home = tempfile::tempdir().expect("tmp");
        let mut p = proactive(home.path(), None);
        let (tx, _rx) = mpsc::channel();
        let (running, token, t0) = (
            AtomicBool::new(false),
            CancellationToken::new(),
            Instant::now(),
        );
        let mut seen = idle_seen();
        let mut lines = Vec::new();
        let mut tick = |at: Duration, msg: &'static str, lines: &mut Vec<String>| {
            let go_on = guarded_tick(
                &mut p,
                &running,
                &tx,
                &token,
                &mut seen,
                t0 + at,
                || panic!("{msg}"),
                &mut |l| lines.push(l),
            );
            assert!(go_on);
        };
        // 600 ticks of 250 ms = 150 s of the same panic.
        for k in 0..600 {
            tick(Duration::from_millis(250 * k), "boom", &mut lines);
        }
        assert_eq!(lines.len(), 3, "first + one summary per 60 s: {lines:?}");
        assert!(lines[0].ends_with("panicked: boom"), "{lines:?}");
        assert!(lines[1].contains("again x"), "{lines:?}");
        tick(Duration::from_secs(151), "other", &mut lines);
        assert_eq!(lines.len(), 4);
        assert!(lines[3].ends_with("panicked: other"), "{lines:?}");
        tick(Duration::from_secs(152), "two\nlines", &mut lines);
        assert!(lines[4].ends_with("panicked: two lines"), "{lines:?}");
        assert!(lines.iter().all(|l| !l.contains('\n')));
    }

    /// T8 (B8) thread part: with a STOP file one nudge per STOP period.
    #[test]
    fn stop_period_nudges_once() {
        let home = tempfile::tempdir().expect("tmp");
        let p = proactive(home.path(), None);
        let _ = p.hub.offer(WakeSource::BackgroundDone);
        let stop = write_stop(home.path(), "STOP", "");
        let (tx, rx) = mpsc::channel();
        let idle = AtomicBool::new(false);
        let mut seen = idle_seen();
        let token = CancellationToken::new();
        let now = Instant::now();
        for _ in 0..3 {
            wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
            p.nudged.store(false, Ordering::SeqCst);
        }
        assert_eq!(rx.try_iter().count(), 1, "once per STOP period");
        std::fs::remove_file(stop).expect("rm");
        wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        assert_eq!(rx.try_iter().count(), 1, "removal resumes");
    }

    /// T8 (B8): a `hard` STOP acts with no wake pending, and a Soft→Hard
    /// edit is nudged again, so the REPL reports it.
    #[test]
    fn hard_stop_with_empty_hub_and_soft_to_hard() {
        let home = tempfile::tempdir().expect("tmp");
        let p = proactive(home.path(), None);
        let (tx, rx) = mpsc::channel();
        let idle = AtomicBool::new(false);
        let mut seen = idle_seen();
        let token = CancellationToken::new();
        let now = Instant::now();
        assert!(!p.hub.ready(now), "nothing pending");
        write_stop(home.path(), "STOP", "");
        for _ in 0..2 {
            wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
            p.nudged.store(false, Ordering::SeqCst);
        }
        assert_eq!(rx.try_iter().count(), 1, "Soft is one nudge");
        write_stop(home.path(), "STOP", "hard\n");
        wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        assert!(
            matches!(rx.try_recv(), Ok(PlainInput::Wake)),
            "Soft→Hard nudged"
        );
        let (stop, _, _) = stop_state(home.path(), Some("a"));
        assert!(matches!(
            next_after_wake(&rx, &p.hub, now, stop, &ACTIVE),
            AfterWake::Stopped
        ));
        assert!(!token.is_cancelled(), "no running turn to cancel");
    }

    /// T8 (B8): mid-turn a `hard` STOP cancels the token at once, once per
    /// Hard period, and sends no nudge (B2).
    #[test]
    fn hard_stop_mid_turn_cancels_once() {
        let home = tempfile::tempdir().expect("tmp");
        let p = proactive(home.path(), None);
        let (tx, rx) = mpsc::channel();
        let running = AtomicBool::new(true);
        let mut seen = idle_seen();
        let token = CancellationToken::new();
        let now = Instant::now();
        let stop = write_stop(home.path(), "STOP", "hard");
        wake_tick(&p, &running, &tx, &token, &mut seen, now).expect("tick");
        assert!(token.is_cancelled(), "hard cancels the running turn");
        token.reset();
        wake_tick(&p, &running, &tx, &token, &mut seen, now).expect("tick");
        assert!(!token.is_cancelled(), "once per Hard period");
        assert!(rx.try_recv().is_err(), "no nudge mid-turn");
        std::fs::remove_file(stop).expect("rm");
        // chela#1041: only `/proactive resume` ends the Hard period.
        assert_eq!(
            p.control().resume(),
            "[proactive] hard STOP released by /proactive resume"
        );
        write_stop(home.path(), "STOP", "hard");
        wake_tick(&p, &running, &tx, &token, &mut seen, now).expect("tick");
        assert!(
            token.is_cancelled(),
            "a new Hard period cancels even without an intervening poll"
        );
    }

    fn halting(home: &Path) -> (Proactive, Arc<Background>) {
        let bg = Arc::new(Background::with_limits(1, 4));
        (proactive(home, Some(Arc::clone(&bg))), bg)
    }

    /// T-H2 (B2): idle with a human line queued, `hard` halts background
    /// agents on the next poll; the REPL is not on the path.
    #[test]
    fn hard_stop_halts_with_a_line_queued() {
        let home = tempfile::tempdir().expect("tmp");
        let (p, bg) = halting(home.path());
        let (tx, rx) = mpsc::channel();
        tx.send(PlainInput::Line("hello".to_string()))
            .expect("send");
        let token = CancellationToken::new();
        write_stop(home.path(), "STOP", "hard");
        let idle = AtomicBool::new(false);
        wake_tick(&p, &idle, &tx, &token, &mut idle_seen(), Instant::now()).expect("tick");
        assert!(bg.halted(), "halted with input queued");
        assert!(
            matches!(rx.try_recv(), Ok(PlainInput::Line(_))),
            "line kept first"
        );
    }

    /// T-H3 + T-H4 (B3, B4): mid-turn `hard` halts and cancels the turn once;
    /// a token reset (a new turn) does not lift the halt.
    #[test]
    fn hard_stop_mid_turn_halts_and_survives_a_token_reset() {
        let home = tempfile::tempdir().expect("tmp");
        let (p, bg) = halting(home.path());
        let (tx, _rx) = mpsc::channel();
        let running = AtomicBool::new(true);
        let mut seen = idle_seen();
        let token = CancellationToken::new();
        let now = Instant::now();
        write_stop(home.path(), "STOP", "hard");
        wake_tick(&p, &running, &tx, &token, &mut seen, now).expect("tick");
        assert!(bg.halted() && token.is_cancelled(), "T-H3");
        token.reset();
        wake_tick(&p, &running, &tx, &token, &mut seen, now).expect("tick");
        assert!(
            !token.is_cancelled(),
            "the turn is cancelled once per period"
        );
        assert!(bg.halted(), "T-H4: halted after the reset");
        // T-H4: something else clears the halt; the next poll restores it.
        bg.set_halted(false);
        wake_tick(&p, &running, &tx, &token, &mut seen, now).expect("tick");
        assert!(bg.halted(), "T-H4: the level holds after a reset");
    }

    /// chela#1041 (B1, B2): neither `soft` nor removal lifts a hard STOP; only
    /// `/proactive resume` does.
    #[test]
    fn hard_stop_survives_removal_and_soft_rewrite() {
        let home = tempfile::tempdir().expect("tmp");
        let (p, bg) = halting(home.path());
        let (tx, _rx) = mpsc::channel();
        let (idle, token, now) = (
            AtomicBool::new(false),
            CancellationToken::new(),
            Instant::now(),
        );
        let mut seen = idle_seen();
        let path = write_stop(home.path(), "STOP", "hard");
        wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        assert!(bg.halted());
        std::fs::write(&path, "soft").expect("write");
        for _ in 0..3 {
            wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
            assert!(bg.halted(), "a soft rewrite never lifts a hard STOP");
        }
        std::fs::remove_file(&path).expect("rm");
        for _ in 0..3 {
            wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
            assert!(bg.halted(), "removal never lifts a hard STOP");
        }
        assert_eq!(
            p.control().resume(),
            "[proactive] hard STOP released by /proactive resume"
        );
        assert!(!bg.halted());
        wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        assert!(!bg.halted(), "the release holds on the next poll");
    }

    /// B5: resume is refused while a STOP file still says `hard`.
    #[test]
    fn resume_refused_while_file_is_hard() {
        let home = tempfile::tempdir().expect("tmp");
        let (p, bg) = halting(home.path());
        let (tx, _rx) = mpsc::channel();
        let path = write_stop(home.path(), "STOP-a", "hard");
        let (idle, token) = (AtomicBool::new(false), CancellationToken::new());
        wake_tick(&p, &idle, &tx, &token, &mut idle_seen(), Instant::now()).expect("tick");
        assert_eq!(
            p.control().resume(),
            format!(
                "[proactive] {} still says `hard`: remove or change it, then /proactive resume",
                path.display()
            )
        );
        assert!(bg.halted());
        assert!(p.halt.hard());
    }

    /// B6: resume is refused while a STOP file cannot be read.
    #[test]
    fn resume_refused_while_unreadable() {
        let home = tempfile::tempdir().expect("tmp");
        let (p, bg) = halting(home.path());
        let (tx, _rx) = mpsc::channel();
        let path = write_stop(home.path(), "STOP", "hard");
        let (idle, token) = (AtomicBool::new(false), CancellationToken::new());
        wake_tick(&p, &idle, &tx, &token, &mut idle_seen(), Instant::now()).expect("tick");
        std::fs::remove_file(&path).expect("rm");
        std::fs::create_dir_all(&path).expect("dir");
        assert_eq!(
            p.control().resume(),
            "[proactive] a STOP file cannot be read: resume refused (fix the file, then /proactive resume)"
        );
        assert!(bg.halted());
        assert!(p.halt.hard());
    }

    /// Q1: an unreadable STOP file (a directory) with no latch held is refused too, and
    /// nothing is raised or released.
    #[test]
    fn resume_refused_while_unreadable_without_a_latch() {
        let home = tempfile::tempdir().expect("tmp");
        let (p, bg) = halting(home.path());
        std::fs::create_dir_all(home.path().join("proactive/STOP")).expect("dir");
        assert_eq!(
            p.control().resume(),
            "[proactive] a STOP file cannot be read: resume refused (fix the file, then /proactive resume)"
        );
        assert!(!p.halt.hard());
        assert!(!bg.halted());
    }

    /// B7: resume with no hard STOP in force changes nothing.
    #[test]
    fn resume_without_hard_is_a_no_op() {
        let home = tempfile::tempdir().expect("tmp");
        let (p, bg) = halting(home.path());
        assert_eq!(p.control().resume(), "[proactive] no hard STOP is in force");
        assert!(!bg.halted());
    }

    /// chela#1041 (tester repro): the REPL reads `hard` between two polls and the file is
    /// gone before the next poll; the latch must already hold, and only resume releases it.
    #[test]
    fn repl_read_hard_latches_without_a_poll() {
        let home = tempfile::tempdir().expect("tmp");
        let (p, bg) = halting(home.path());
        let path = write_stop(home.path(), "STOP", "hard");
        assert_eq!(p.stop_state(), (Stop::Hard, Some(path.clone()), false));
        std::fs::remove_file(&path).expect("rm");
        assert_eq!(p.stop_state(), (Stop::Hard, None, false));
        assert!(p.halt.hard());
        assert!(
            bg.halted(),
            "the REPL read halts background agents without a poll"
        );
        assert_eq!(
            p.control().resume(),
            "[proactive] hard STOP released by /proactive resume"
        );
        assert_eq!(p.stop_state(), (Stop::None, None, false));
        assert!(!bg.halted());
    }

    /// Every STOP reader raises the latch through the same transition.
    #[test]
    fn every_stop_read_goes_through_observe() {
        let prod = include_str!("proactive.rs")
            .split_once("\n#[cfg(test)]\nmod tests {")
            .unwrap()
            .0;
        let (before, latch) = prod.split_once("impl HaltLatch {").unwrap();
        let (latch, after) = latch.split_once("impl Hold {").unwrap();
        assert_eq!(
            latch.matches(".observe(").count(),
            3,
            "read, poll and resume"
        );
        for outside in [before, after] {
            assert!(!outside.contains(".observe("));
            assert!(!outside.contains("HELD_HARD.store("));
            assert!(!outside.contains(".set_halted("));
            assert!(!outside.contains("hold.number +="));
        }
        for (reader, call) in [
            ("setup", "halt.read()"),
            ("wake_tick", "proactive.halt.poll("),
            ("halt_tick", "unarmed.halt.poll("),
            ("watch_gate_open", "halt.read()"),
            ("held", "self.halt.read()"),
            ("report_hard_after_recv", "self.halt.read()"),
            ("stop_after_recv", "p.halt.read()"),
            ("resume_reply", "self.halt.resume("),
            ("repl_command_reply", "h.halt.read()"),
        ] {
            let body = prod
                .split_once(&format!("fn {reader}("))
                .or_else(|| prod.split_once(&format!("fn {reader}<")))
                .unwrap()
                .1
                .split("\n}")
                .next()
                .unwrap();
            assert!(body.contains(call), "{reader} must use {call}");
        }
    }

    /// A file that says `hard` before any poll saw it: resume is refused and the latch rises.
    #[test]
    fn resume_refuses_an_unpolled_hard_file() {
        let home = tempfile::tempdir().expect("tmp");
        let (p, bg) = halting(home.path());
        let path = write_stop(home.path(), "STOP", "hard");
        assert_eq!(
            p.control().resume(),
            format!(
                "[proactive] {} still says `hard`: remove or change it, then /proactive resume",
                path.display()
            )
        );
        assert!(p.halt.hard());
        assert!(bg.halted());
    }

    /// B8: resume after the file is removed releases the halt.
    #[test]
    fn resume_releases_after_removal() {
        for replacement in [None, Some("soft")] {
            let home = tempfile::tempdir().unwrap();
            let latch = HaltLatch::new(home.path().into(), None, None);
            let path = write_stop(home.path(), "STOP", "hard");
            assert_eq!(latch.read().level, Stop::Hard);
            if let Some(soft) = replacement {
                std::fs::write(path, soft).unwrap();
            } else {
                std::fs::remove_file(path).unwrap();
            }
            assert_eq!(latch.resume(&mut |_| {}), Resume::Released);
            assert!(!latch.hard());
            assert_eq!(latch.resume(&mut |_| {}), Resume::NotHeld);
        }
    }

    /// B9: a latched hard STOP with its file gone still holds wakes.
    #[test]
    fn latched_hard_holds_wakes() {
        let home = tempfile::tempdir().expect("tmp");
        let (p, _bg) = halting(home.path());
        let _ = p.hub.offer(WakeSource::BackgroundDone);
        let (tx, rx) = mpsc::channel();
        let (idle, token, now) = (
            AtomicBool::new(false),
            CancellationToken::new(),
            Instant::now(),
        );
        let mut seen = idle_seen();
        let path = write_stop(home.path(), "STOP", "hard");
        wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        std::fs::remove_file(&path).expect("rm");
        for _ in 0..3 {
            wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        }
        assert_eq!(p.stop_state(), (Stop::Hard, None, false));
        assert!(matches!(
            next_after_wake(&rx, &p.hub, now, p.stop_state().0, &ACTIVE),
            AfterWake::Stopped
        ));
        assert!(p.hub.ready(now), "the wake stays pending");
        // Once reported, the held STOP does not keep nudging the REPL.
        p.halt.report_hard(&mut |_| {});
        while rx.try_recv().is_ok() {}
        p.nudged.store(false, Ordering::SeqCst);
        wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        assert!(
            rx.try_recv().is_err(),
            "a latched hard STOP sends no wake nudge"
        );
    }

    /// `/proactive` routing: resume armed or not, "not armed" for other words in an unarmed
    /// session, nothing at all without `--proactive`.
    #[test]
    fn repl_command_routes() {
        let home = tempfile::tempdir().expect("tmp");
        let (p, _bg) = halting(home.path());
        let control = p.control();
        let now = Instant::now();
        assert_eq!(
            repl_command("resume", None, Some(&control), now),
            Some("[proactive] no hard STOP is in force".to_string())
        );
        assert_eq!(
            repl_command("resume", Some(&p), Some(&control), now),
            Some("[proactive] no hard STOP is in force".to_string())
        );
        assert_eq!(
            repl_command("status", None, Some(&control), now),
            Some("[proactive] not armed (a STOP file was present at start)".to_string())
        );
        assert_eq!(repl_command("x", None, None, now), None);
        assert_eq!(repl_command("resume", None, None, now), None);
        assert_eq!(
            repl_command("x", Some(&p), Some(&control), now),
            Some("usage: /proactive off | pause <dur> | status | resume".to_string())
        );
    }

    /// The REPL's STOP lines: a file present, or a latched hard STOP with no file.
    #[test]
    fn latched_line_texts() {
        assert_eq!(
            latched_line(true, ""),
            "[proactive] hard STOP still in force (no STOP file says hard now): wakes held; /proactive resume releases it"
        );
        assert_eq!(
            latched_line(true, "/h/STOP"),
            "[proactive] STOP file present (/h/STOP): wakes held; cancelling running agents; remove or change the file first, then /proactive resume"
        );
        assert_eq!(
            latched_line(false, "/h/STOP"),
            "[proactive] STOP file present (/h/STOP): wakes held; remove the file to end the STOP"
        );
    }

    /// Removing the file changes the stderr message, not the hard STOP event.
    #[test]
    fn latched_transition_is_reported_once() {
        let mut reported = (Stop::None, false);
        assert!(stop_changed((Stop::Hard, true), &mut reported));
        assert!(stop_changed((Stop::Hard, false), &mut reported));
        assert!(!stop_changed((Stop::Hard, false), &mut reported));
    }

    /// The REPL reports each STOP level change once; a second Hard period
    /// reports again.
    #[test]
    fn stop_is_reported_once_per_change() {
        let mut reported = Stop::None;
        assert!(stop_changed(Stop::Hard, &mut reported));
        assert!(!stop_changed(Stop::Hard, &mut reported));
        assert!(stop_changed(Stop::None, &mut reported));
        assert!(stop_changed(Stop::Hard, &mut reported));
    }

    /// T3 + T30 (B3, B30): a waiting line (a multi-line paste too) runs
    /// before the wake, which stays pending; T8 REPL part: a STOP blocks.
    #[test]
    fn waiting_line_runs_before_the_wake() {
        let hub = WakeHub::new(MIN_WAKE_GAP);
        hub.arm();
        let _ = hub.offer(WakeSource::BackgroundDone);
        let (tx, rx) = mpsc::channel();
        let paste = "line one\nline two\n/steer not a command".to_string();
        tx.send(PlainInput::Line(paste.clone())).expect("send");
        let now = Instant::now();
        match next_after_wake(&rx, &hub, now, Stop::None, &ACTIVE) {
            AfterWake::Input(PlainInput::Line(text)) => assert_eq!(text, paste, "whole"),
            _ => panic!("the line must come first"),
        }
        assert!(hub.ready(now), "the wake is still pending");
        assert!(matches!(
            next_after_wake(&rx, &hub, now, Stop::Soft, &ACTIVE),
            AfterWake::Stopped
        ));
        assert!(matches!(
            next_after_wake(&rx, &hub, now, Stop::Hard, &ACTIVE),
            AfterWake::Stopped
        ));
        let AfterWake::Turn(event) = next_after_wake(&rx, &hub, now, Stop::None, &ACTIVE) else {
            panic!("a turn")
        };
        assert_eq!(announce(&event), "[wake] background agent finished");
        assert!(matches!(
            next_after_wake(&rx, &hub, now, Stop::None, &ACTIVE),
            AfterWake::Nothing
        ));
        drop(tx);
        assert!(matches!(
            next_after_wake(&rx, &hub, now, Stop::None, &ACTIVE),
            AfterWake::Input(PlainInput::Eof)
        ));
    }

    #[test]
    fn proactive_command() {
        let hub = WakeHub::new(MIN_WAKE_GAP);
        hub.arm();
        let now = Instant::now();
        assert!(
            command("status", &hub, now, None).starts_with("[proactive] armed · 0 timers pending")
        );
        assert_eq!(
            command("pause 10m", &hub, now, None),
            "[proactive] paused for 600s"
        );
        assert!(command("pause soon", &hub, now, None).contains("pause takes"));
        assert!(command("", &hub, now, None).starts_with("usage:"));
        assert!(command("on", &hub, now, None).starts_with("usage:"));
        assert_eq!(
            command("off", &hub, now, None),
            "[proactive] off for this session"
        );
        assert!(!hub.armed());
    }

    /// chela#1048 K10: first line, trimmed, any case.
    #[test]
    fn read_stop_hard_survives_binary_comment_or_bom() {
        let home = tempfile::tempdir().expect("tmp");
        let path = write_stop(home.path(), "STOP", "");
        for body in [
            [b"hard\n".as_slice(), &[b'x'; 20]].concat(),
            [b"hard\n".as_slice(), &[0xff, 0xfe, 0x00]].concat(),
            [b"\xef\xbb\xbfhard".as_slice()].concat(),
        ] {
            std::fs::write(&path, &body).expect("write");
            assert_eq!(read_stop(&path), Ok(Some((Stop::Hard, false))));
        }
        std::fs::write(&path, [b'x'; 200]).expect("write");
        assert!(
            read_stop(&path).is_err(),
            "oversize non-hard stays unreadable"
        );
    }

    #[test]
    fn read_stop_first_line_hard() {
        for text in ["hard\n# reason", "HARD", "  Hard \r\n", "hard"] {
            assert_eq!(parse_stop(text), (Stop::Hard, false), "{text:?}");
        }
    }

    /// K11: other non-empty content is Soft and flagged; the log never echoes it.
    #[test]
    fn read_stop_odd_content_soft_logged_once() {
        for text in ["hard # reason", "harder", "stop", "1", "\nhard"] {
            assert_eq!(parse_stop(text), (Stop::Soft, true), "{text:?}");
        }
        let message = odd_message(Path::new("/h/proactive/STOP"));
        assert!(message.contains("content is not `hard`; read as soft"));
        assert!(!message.contains("harder"), "content is not echoed");
        let home = tempfile::tempdir().expect("tmp");
        write_stop(home.path(), "STOP", "hard # reason");
        assert_eq!(stop_state(home.path(), None).0, Stop::Soft);
    }

    /// K12: empty, whitespace and `soft` are Soft with no log line.
    #[test]
    fn read_stop_empty_or_soft_silent() {
        for text in ["", "  \n", "soft", "SOFT", "soft\n# why"] {
            assert_eq!(parse_stop(text), (Stop::Soft, false), "{text:?}");
        }
    }

    /// AC3: the log says what happens, never "treating it as STOP".
    #[test]
    fn problem_message_says_the_outcome() {
        assert_eq!(
            problem_message("cannot read x: e", false),
            "cannot read x: e; read as soft (wakes held, agents keep running): a `hard` in this file is NOT enforced"
        );
        assert_eq!(
            problem_message("cannot read x: e", true),
            "cannot read x: e; keeping the hard STOP"
        );
    }

    /// chela#1074: a one-shot treats an unreadable STOP as STOP, and says so.
    #[test]
    fn one_shot_problem_message_says_stop() {
        assert_eq!(
            one_shot_problem_message("cannot read x: e"),
            "cannot read x: e; treated as STOP"
        );
    }

    /// K13: a readable Hard wins over an unreadable file in either order.
    #[test]
    fn stop_state_hard_wins_over_unreadable() {
        let home = tempfile::tempdir().expect("tmp");
        let global = write_stop(home.path(), "STOP", "");
        std::fs::remove_file(&global).expect("rm");
        std::fs::create_dir_all(&global).expect("dir");
        write_stop(home.path(), "STOP-a", "hard");
        let (stop, _, unreadable) = stop_state(home.path(), Some("a"));
        assert_eq!((stop, unreadable), (Stop::Hard, true));
        let home = tempfile::tempdir().expect("tmp");
        write_stop(home.path(), "STOP", "hard");
        std::fs::create_dir_all(home.path().join("proactive/STOP-a")).expect("dir");
        assert_eq!(stop_state(home.path(), Some("a")).0, Stop::Hard);
    }

    /// chela#609: `held` reads the files itself, so an approval cannot slip in before a poll.
    #[test]
    fn held_reads_the_stop_file_before_any_poll() {
        let home = tempfile::tempdir().expect("home");
        let (p, _background) = halting(home.path());
        let control = p.control();
        let stop = home.path().join("proactive/STOP");
        std::fs::create_dir_all(stop.parent().unwrap()).expect("dir");
        assert!(!control.held());
        std::fs::write(&stop, "soft\n").expect("soft");
        assert!(!control.held());
        std::fs::write(&stop, "hard\n").expect("hard");
        assert!(control.held(), "no wake tick has run");
        std::fs::remove_file(&stop).expect("remove");
        assert!(control.held(), "latched");
        control.resume();
        assert!(!control.held());
    }

    /// K4, K5: a read error (polled as Soft) keeps Hard, however many polls it lasts.
    #[test]
    fn halt_latch_error_keeps_hard() {
        let home = tempfile::tempdir().unwrap();
        let latch = HaltLatch::new(home.path().into(), None, None);
        let path = write_stop(home.path(), "STOP", "hard");
        assert_eq!(latch.read().level, Stop::Hard);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(path).unwrap();
        for _ in 0..10 {
            let read = latch.read();
            assert!(read.unreadable);
            assert_eq!(read.level, Stop::Hard);
        }
    }

    /// chela#1041: no poll ever lowers the latch, whatever it reads.
    #[test]
    fn halt_latch_never_releases_on_its_own() {
        let home = tempfile::tempdir().unwrap();
        let latch = HaltLatch::new(home.path().into(), None, None);
        let path = write_stop(home.path(), "STOP", "hard");
        assert_eq!(latch.read().level, Stop::Hard);
        for _ in 0..10 {
            std::fs::write(&path, "soft").unwrap();
            assert_eq!(latch.read().level, Stop::Hard);
            std::fs::remove_file(&path).unwrap();
            assert_eq!(latch.read().level, Stop::Hard);
        }
    }

    /// K9: a read error (polled as Soft) with no earlier Hard does not raise the latch.
    #[test]
    fn halt_latch_error_without_hard_is_soft() {
        let home = tempfile::tempdir().unwrap();
        let latch = HaltLatch::new(home.path().into(), None, None);
        std::fs::create_dir_all(home.path().join("proactive/STOP")).unwrap();
        let read = latch.read();
        assert!(read.unreadable);
        assert_eq!(read.level, Stop::Soft);
        assert!(!latch.hard());
    }

    /// A STOP path replaced by a directory while Hard never unhalts.
    #[test]
    fn wake_tick_never_unhalts_on_error() {
        let home = tempfile::tempdir().expect("tmp");
        let path = write_stop(home.path(), "STOP-a", "hard");
        let bg = Arc::new(Background::with_limits(1, 4));
        let p = proactive(home.path(), Some(Arc::clone(&bg)));
        let (tx, _rx) = mpsc::channel();
        let token = CancellationToken::new();
        let mut seen = idle_seen();
        let idle = AtomicBool::new(false);
        let now = Instant::now();
        wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        assert!(bg.halted());
        std::fs::remove_file(&path).expect("rm");
        std::fs::create_dir_all(&path).expect("dir");
        for _ in 0..5 {
            wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
            assert!(bg.halted(), "an error never releases a hard STOP");
        }
    }

    /// K1: the start level is applied before `setup` returns; the hub stays unarmed.
    #[test]
    fn setup_applies_level_before_return() {
        let home = tempfile::tempdir().expect("tmp");
        write_stop(home.path(), "STOP", "hard");
        let bg = Arc::new(Background::with_limits(1, 4));
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        let out = setup(
            Arc::clone(&hub),
            home.path().to_path_buf(),
            "a",
            Some(Arc::clone(&bg)),
            None,
        );
        assert!(matches!(out, Setup::Armed(_)));
        assert!(bg.halted());
        assert!(!hub.armed());
    }

    /// K2: an unarmed session enforces a Hard written later and cancels the mid-turn
    /// token once per period.
    #[test]
    fn unarmed_session_enforces_hard() {
        let home = tempfile::tempdir().expect("tmp");
        let bg = Arc::new(Background::with_limits(1, 4));
        let unarmed = Unarmed {
            halt: Arc::new(HaltLatch::new(
                home.path().into(),
                Some("a".into()),
                Some(bg.clone()),
            )),
        };
        let token = CancellationToken::new();
        let running = AtomicBool::new(true);
        let mut seen = idle_seen();
        halt_tick(&unarmed, &running, &token, &mut seen);
        assert!(!bg.halted() && !token.is_cancelled());
        write_stop(home.path(), "STOP-a", "hard");
        halt_tick(&unarmed, &running, &token, &mut seen);
        assert!(bg.halted() && token.is_cancelled());
        assert_ne!(seen.cancelled, 0);
    }

    /// A hard STOP added to a startup-soft session survives file removal.
    /// Resume releases the hard STOP but does not arm the hub.
    #[test]
    fn unarmed_session_hard_survives_removal() {
        let home = tempfile::tempdir().expect("tmp");
        let path = write_stop(home.path(), "STOP", "soft");
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        let bg = Arc::new(Background::with_limits(1, 4));
        let setup = setup(
            Arc::clone(&hub),
            home.path().to_path_buf(),
            "a",
            Some(Arc::clone(&bg)),
            None,
        );
        let control = setup.control();
        let Setup::Unarmed(unarmed) = setup else {
            panic!("expected unarmed");
        };
        std::fs::write(&path, "hard").unwrap();
        assert!(control.held());
        std::fs::remove_file(&path).expect("rm");
        let (token, running) = (CancellationToken::new(), AtomicBool::new(false));
        let mut seen = idle_seen();
        for _ in 0..3 {
            halt_tick(&unarmed, &running, &token, &mut seen);
            assert!(bg.halted(), "removal never lifts a hard STOP");
        }
        assert_eq!(
            control.resume(),
            "[proactive] hard STOP released by /proactive resume"
        );
        halt_tick(&unarmed, &running, &token, &mut seen);
        assert!(!bg.halted() && seen.cancelled == 0);
        assert!(!hub.armed());
    }

    /// K17: without `--proactive` no setup runs and nothing halts.
    #[test]
    fn no_proactive_no_halt_thread() {
        assert!(!Background::default().halted());
    }

    fn goal_store(dir: &Path, status: Option<&str>) -> SessionStore {
        let mut store =
            SessionStore::open_or_create(&dir.join("sessions.db"), "m", "/tmp/chela-pr4-gate")
                .expect("store");
        if let Some(status) = status {
            store.set_goal("ship", "operator").expect("goal");
            store.set_goal_status(status).expect("status");
        }
        store
    }

    fn pending_hub() -> (WakeHub, Instant) {
        let hub = WakeHub::new(MIN_WAKE_GAP);
        hub.arm();
        let _ = hub.offer(WakeSource::BackgroundDone);
        (hub, Instant::now())
    }

    #[cfg(unix)]
    #[test]
    fn stop_after_recv_reports_changes() {
        let home = tempfile::tempdir().expect("tmp");
        let p = proactive(home.path(), None);
        // Returning to None changes the recorded state but must not report a STOP.
        let mut reported = (Stop::Soft, true);
        for (stop, text) in [(Stop::None, ""), (Stop::Soft, "soft"), (Stop::Hard, "hard")] {
            let hard = stop == Stop::Hard;
            let expected = if stop == Stop::None {
                vec![]
            } else {
                let path = write_stop(home.path(), "STOP-a", text);
                vec![format!("stop: {hard} {}", path.display())]
            };
            for expected in [expected, vec![]] {
                let mut reports = Vec::new();
                let actual = stop_after_recv(&p, &mut reported, &mut |event| match event {
                    Event::ProactiveStop { hard, path } => {
                        reports.push(format!("stop: {hard} {path}"))
                    }
                    _ => panic!("{stop:?}: unexpected report"),
                });
                assert_eq!(actual, stop);
                assert_eq!(reports, expected, "{stop:?}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn next_wake_table() {
        let cases = [
            ("human line waiting", Stop::Soft, None, 0, None),
            ("soft STOP", Stop::Soft, None, 0, None),
            ("goal absent", Stop::None, None, 0, Some("no session goal")),
            (
                "goal paused",
                Stop::None,
                Some("blocked: paused"),
                0,
                Some("goal is blocked: paused"),
            ),
            (
                "goal done",
                Stop::None,
                Some("done"),
                0,
                Some("goal is done"),
            ),
            ("budget used up", Stop::None, Some("active"), 0, None),
            ("wake ready", Stop::None, Some("active"), 2, None),
        ];
        for (name, stop, status, max_wakes, hold) in cases {
            let dir = tempfile::tempdir().expect("tmp");
            let runtime = ConversationRuntime::new(
                chela_context::Session::new(),
                NoApi,
                chela_kernel::StaticToolExecutor::new(),
                chela_kernel::PermissionPolicy::allow_all(),
                vec!["system".to_string()],
            )
            .with_session_store(goal_store(dir.path(), status));
            let (hub, now) = pending_hub();
            let mut p = proactive(dir.path(), None);
            p.hub = Arc::new(hub);
            p.nudged.store(true, Ordering::SeqCst);
            p.budget = Some(Arc::new(ProactiveBudget::new(
                chela_tools::budget::Limits {
                    max_wakes,
                    ..Default::default()
                },
            )));
            let (tx, rx) = mpsc::channel();
            if name == "human line waiting" {
                tx.send(PlainInput::Line("human".into())).unwrap();
            }
            let mut held_reported = None;
            let mut reports = Vec::new();
            let result = next_wake(
                &p,
                || waiting_input(&rx).map(AfterWake::Input),
                stop,
                &runtime,
                &mut held_reported,
                &mut |report| {
                    reports.push(match report {
                        WakeReport::Stderr(line) => format!("stderr: {line}"),
                        WakeReport::Diagnostic(line) => format!("diagnostic: {line}"),
                        WakeReport::Event(Event::GoalHeld { reason }) => format!("held: {reason}"),
                        WakeReport::Event(Event::BudgetExhausted { reason }) => {
                            format!("exhausted: {reason}")
                        }
                        WakeReport::Event(Event::BudgetCharge {
                            kind, spent, max, ..
                        }) => {
                            format!("charge: {kind} {spent}/{max}")
                        }
                        WakeReport::Event(_) => panic!("{name}: unexpected event"),
                    });
                },
            );
            match (name, result) {
                ("human line waiting", Wake::Input(PlainInput::Line(text))) => {
                    assert_eq!(text, "human")
                }
                ("wake ready", Wake::Turn { text, source }) => {
                    assert_eq!(source, "background_done");
                    assert_eq!(
                        text,
                        format!(
                            "[chela wake] 1 event(s): background agent finished\n{}",
                            wake::SELF_CHECK
                        )
                    );
                }
                ("human line waiting" | "wake ready", _) => {
                    panic!("{name}: expected input or turn, respectively")
                }
                (_, Wake::Idle) => {}
                _ => panic!("{name}: expected idle"),
            }
            let expected: Vec<String> = match (name, hold) {
                (_, Some(reason)) => vec![format!("stderr: [proactive] wakes held: {reason}"), format!("held: {reason}")],
                ("budget used up", _) => vec![
                    "diagnostic: [proactive] budget exhausted (max_wakes 0 reached): no new wakes or agents this session".into(),
                    "exhausted: max_wakes 0 reached".into(),
                ],
                ("wake ready", _) => vec!["charge: wake 1/2".into(), "stderr: [wake] background agent finished".into()],
                _ => vec![],
            };
            assert_eq!(reports, expected, "{name}: reports in order");
            assert_eq!(held_reported.as_deref(), hold, "{name}: hold reason");
            assert_eq!(
                p.goal_held.load(Ordering::SeqCst),
                hold.is_some(),
                "{name}: hold flag"
            );
            assert!(!p.nudged.load(Ordering::SeqCst), "{name}: nudge cleared");
            assert_eq!(p.hub.armed(), name != "budget used up", "{name}: hub armed");
            assert_eq!(
                p.hub.ready(now),
                !matches!(name, "budget used up" | "wake ready"),
                "{name}: pending wake"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn next_wake_reports_held_once_per_reason() {
        let dir = tempfile::tempdir().expect("tmp");
        let runtime = ConversationRuntime::new(
            chela_context::Session::new(),
            NoApi,
            chela_kernel::StaticToolExecutor::new(),
            chela_kernel::PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        )
        .with_session_store(goal_store(dir.path(), Some("blocked: paused")));
        let (hub, now) = pending_hub();
        let mut p = proactive(dir.path(), None);
        p.hub = Arc::new(hub);
        let (_tx, rx) = mpsc::channel();
        let mut held_reported = None;
        for (reason, changed) in [
            ("goal is blocked: paused", true),
            ("goal is blocked: paused", false),
            ("goal is done", true),
        ] {
            if reason == "goal is done" {
                // Change the stored reason without replacing the runtime or its report state.
                rusqlite::Connection::open(dir.path().join("sessions.db"))
                    .expect("db")
                    .execute("UPDATE goals SET status = 'done'", [])
                    .expect("status");
            }
            let mut reports = Vec::new();
            let result = next_wake(
                &p,
                || waiting_input(&rx).map(AfterWake::Input),
                Stop::None,
                &runtime,
                &mut held_reported,
                &mut |report| {
                    reports.push(match report {
                        WakeReport::Stderr(line) => format!("stderr: {line}"),
                        WakeReport::Event(Event::GoalHeld { reason }) => format!("held: {reason}"),
                        _ => panic!("{reason}: unexpected report"),
                    });
                },
            );
            let expected = if changed {
                vec![
                    format!("stderr: [proactive] wakes held: {reason}"),
                    format!("held: {reason}"),
                ]
            } else {
                vec![]
            };
            assert!(matches!(result, Wake::Idle), "{reason}: expected idle");
            assert_eq!(reports, expected, "{reason}: reports in order");
            assert!(p.hub.ready(now), "{reason}: pending wake");
        }
    }

    /// T10 (G1, AC1): an active goal lets the wake run.
    #[test]
    fn goal_gate_active_takes_wake() {
        let dir = tempfile::tempdir().expect("tmp");
        let store = goal_store(dir.path(), Some("active"));
        let gate = goal_gate(Some(&store), Some(&GoalState::Active), true);
        assert_eq!(gate, ACTIVE);
        let (hub, now) = pending_hub();
        let (_tx, rx) = mpsc::channel::<PlainInput>();
        assert!(matches!(
            next_after_wake(&rx, &hub, now, Stop::None, &gate),
            AfterWake::Turn(_)
        ));
    }

    /// T10 (G3/G4/G8/G9, B10/B11): done, blocked, no goal and corrupt rows hold the wake;
    /// the hub keeps it.
    #[test]
    fn goal_gate_done_blocked_missing_and_corrupt_hold_and_keep_wake() {
        let long = "x".repeat(300);
        let cases: [(Option<&str>, &str); 8] = [
            (Some("done"), "goal is done"),
            (Some("blocked: ci red"), "goal is blocked: ci red"),
            (None, "no session goal"),
            (Some("Done"), "goal status is corrupt"),
            (Some(""), "goal status is corrupt"),
            (Some("blocked:"), "goal status is corrupt"),
            (Some("blocked: "), "goal status is corrupt"),
            (Some(long.as_str()), "goal status is corrupt"),
        ];
        for (status, reason) in cases {
            let dir = tempfile::tempdir().expect("tmp");
            let store = goal_store(dir.path(), status);
            let memory = status.and_then(wake::parse_goal_state);
            let gate = goal_gate(Some(&store), memory.as_ref(), status.is_some());
            let (hub, now) = pending_hub();
            let (_tx, rx) = mpsc::channel::<PlainInput>();
            match next_after_wake(&rx, &hub, now, Stop::None, &gate) {
                AfterWake::Held(why) => assert_eq!(why, reason, "{status:?}"),
                _ => panic!("{status:?} must hold"),
            }
            assert!(hub.ready(now), "{status:?}: the wake is still pending");
        }
    }

    /// T10 (G10): a store that cannot be read holds; so does memory that disagrees with an
    /// active row (a status write that failed), and a goal-less memory-only session.
    #[test]
    fn goal_gate_store_error_holds() {
        let dir = tempfile::tempdir().expect("tmp");
        let store = goal_store(dir.path(), Some("active"));
        let blocked = GoalState::Blocked("no goal_status answer".to_string());
        let held = Err("goal is blocked: no goal_status answer".to_string());
        // a status write that failed: the row says active, memory holds
        assert_eq!(goal_gate(Some(&store), Some(&blocked), true), held);
        assert_eq!(
            goal_gate(Some(&store), Some(&GoalState::Done), true),
            Err("goal is done".to_string())
        );
        assert_eq!(
            goal_gate(Some(&store), None, true),
            Err("goal status is corrupt".to_string()),
            "active row, unparsable memory"
        );
        // a stored non-active status wins over an active memory copy
        let done_dir = tempfile::tempdir().expect("tmp");
        let done_store = goal_store(done_dir.path(), Some("done"));
        assert_eq!(
            goal_gate(Some(&done_store), Some(&GoalState::Active), true),
            Err("goal is done".to_string())
        );
        assert_eq!(goal_gate(None, Some(&GoalState::Active), true), ACTIVE);
        assert_eq!(goal_gate(None, Some(&blocked), true), held);
        assert!(goal_gate(None, None, true).is_err(), "corrupt in memory");
        assert!(goal_gate(None, None, false).is_err(), "no goal");
        rusqlite::Connection::open(dir.path().join("sessions.db"))
            .expect("db")
            .execute("DROP TABLE goals", [])
            .expect("drop");
        let gate = goal_gate(Some(&store), Some(&GoalState::Active), true);
        assert!(
            gate.as_ref()
                .is_err_and(|e| e.starts_with("goal not readable")),
            "{gate:?}"
        );
    }

    /// G15: STOP wins over a done goal; the held gate never charges the budget (the
    /// charge is after `Turn`, so a held wake reaches no `charge_wake`).
    #[test]
    fn goal_gate_stop_wins() {
        let (hub, now) = pending_hub();
        let (_tx, rx) = mpsc::channel::<PlainInput>();
        let done = Err("goal is done".to_string());
        assert!(matches!(
            next_after_wake(&rx, &hub, now, Stop::Soft, &done),
            AfterWake::Stopped
        ));
        assert!(matches!(
            next_after_wake(&rx, &hub, now, Stop::None, &done),
            AfterWake::Held(_)
        ));
    }

    /// Gate order STOP → goal → budget: a held wake spends no budget.
    #[test]
    fn goal_held_wake_charges_no_budget() {
        let dir = tempfile::tempdir().expect("tmp");
        let limits = chela_tools::budget::Limits {
            max_wakes: 1,
            ..chela_tools::budget::Limits::default()
        };
        let budget = ProactiveBudget::new(limits);
        let (hub, now) = pending_hub();
        let (_tx, rx) = mpsc::channel::<PlainInput>();
        let store = goal_store(dir.path(), Some("done"));
        let gate = goal_gate(Some(&store), Some(&GoalState::Done), true);
        for _ in 0..3 {
            if let AfterWake::Turn(_) = next_after_wake(&rx, &hub, now, Stop::None, &gate) {
                let _ = charge_wake(Some(&budget), &hub);
            }
        }
        let (go, _) = charge_wake(Some(&budget), &hub);
        assert!(go, "the one wake of the budget is still unspent");
    }

    /// G19 (AC5): while held the wake thread sends no nudge; a STOP level change does.
    #[test]
    fn wake_tick_no_nudge_while_held_and_stop_change_still_nudges() {
        let home = tempfile::tempdir().expect("tmp");
        let p = proactive(home.path(), None);
        let _ = p.hub.offer(WakeSource::BackgroundDone);
        p.goal_held.store(true, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        let idle = AtomicBool::new(false);
        let token = CancellationToken::new();
        let mut seen = idle_seen();
        let now = Instant::now();
        for _ in 0..4 {
            wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        }
        assert!(rx.try_recv().is_err(), "no 4 Hz spin while held");
        write_stop(home.path(), "STOP", "soft");
        wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        assert!(matches!(rx.try_recv(), Ok(PlainInput::Wake)), "STOP change");
        p.nudged.store(false, Ordering::SeqCst);
        std::fs::remove_file(home.path().join("proactive").join("STOP")).expect("rm");
        // the Soft -> None change nudges once; reset and settle at no STOP, still held
        wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        assert!(matches!(rx.try_recv(), Ok(PlainInput::Wake)), "STOP lifted");
        p.nudged.store(false, Ordering::SeqCst);
        wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        assert!(rx.try_recv().is_err(), "held, no STOP change: no nudge");
        // released with no STOP change: the pending wake is nudged now
        p.goal_held.store(false, Ordering::SeqCst);
        wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        assert!(matches!(rx.try_recv(), Ok(PlainInput::Wake)), "released");
    }

    /// AC5: a hold is reported once per change of reason; an active gate re-arms it.
    #[test]
    fn held_note_once_per_change() {
        let mut reported = None;
        assert!(held_changed(Some("goal is done"), &mut reported));
        assert!(!held_changed(Some("goal is done"), &mut reported));
        assert!(held_changed(Some("no session goal"), &mut reported));
        assert!(held_changed(None, &mut reported));
        assert!(held_changed(Some("no session goal"), &mut reported));
    }

    struct NoApi;
    impl chela_kernel::ApiClient for NoApi {
        fn stream(
            &mut self,
            _request: chela_kernel::ApiRequest,
        ) -> Result<chela_kernel::StreamOutcome, chela_kernel::RuntimeError> {
            unreachable!("after_turn tests run no model turn")
        }
    }

    type Rt = ConversationRuntime<NoApi, chela_kernel::StaticToolExecutor>;

    fn goal_runtime(dir: &Path) -> Rt {
        let store = goal_store(dir, None);
        let mut rt = ConversationRuntime::new(
            chela_context::Session::new(),
            NoApi,
            chela_kernel::StaticToolExecutor::new(),
            chela_kernel::PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        )
        .with_session_store(store);
        rt.enable_goal_check();
        rt.set_goal("ship", "operator").expect("goal");
        rt
    }

    /// A temp repo with one commit, or `None` when git < 2.40 (the helpers return `Ok(None)`).
    fn git_repo(dir: &Path) -> Option<PathBuf> {
        if !chela_context::attr_source_supported() {
            eprintln!("skipped: git < 2.40");
            return None;
        }
        let repo = dir.join("repo");
        std::fs::create_dir(&repo).expect("repo dir");
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .args([
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(["-c", "user.email=t@example.com", "-c", "user.name=t"])
                .args(args)
                .current_dir(&repo)
                .status()
                .expect("git runs")
                .success();
            assert!(ok, "git {args:?}");
        };
        git(&["init", "--quiet"]);
        std::fs::write(repo.join("a.txt"), "1\n2\n").expect("seed");
        git(&["add", "a.txt"]);
        git(&["commit", "--quiet", "-m", "init"]);
        Some(repo)
    }

    fn done(rt: &mut Rt) {
        let (out, err) = rt.handle_goal_tool("goal_status", r#"{"status":"done"}"#);
        assert!(!err, "{out}");
    }

    /// AC6 (amendment R1-fix): `goal_done` carries the diff since the base, exactly once.
    #[test]
    fn after_turn_emits_goal_done_once() {
        let dir = tempfile::tempdir().expect("tmp");
        let Some(repo) = git_repo(dir.path()) else {
            return;
        };
        let mut rt = goal_runtime(dir.path());
        let head = head_for_goal(Some(&repo));
        assert!(head.is_some());
        sync_goal_base(&mut rt, head.as_deref()); // as `/goal <text>` does
        let was_done = before_turn(&mut rt, false);
        std::fs::write(repo.join("a.txt"), "1\nx\ny\n").expect("edit");
        done(&mut rt);
        assert_eq!(
            after_turn(&mut rt, head.as_deref(), was_done, false, Some(&repo)),
            Some(Event::GoalDone {
                diff_lines: Some(3)
            })
        );
        // a later wake turn while done: no second goal_done, no block over it
        let was_done = before_turn(&mut rt, true);
        assert!(was_done);
        assert_eq!(
            after_turn(&mut rt, None, was_done, false, Some(&repo)),
            None
        );
        assert_eq!(rt.goal_state(), Some(&GoalState::Done));
    }

    /// AC6 (code-reviewer R1): a human line reopens a done goal and the model reaches done
    /// again in the same turn — `goal_done` is emitted for that turn.
    #[test]
    fn reopen_then_done_in_one_human_turn_emits_goal_done() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut rt = goal_runtime(dir.path());
        done(&mut rt);
        let was_done = before_turn(&mut rt, false);
        assert!(!was_done, "the human line reopened it first");
        assert_eq!(rt.goal_state(), Some(&GoalState::Active));
        done(&mut rt);
        assert_eq!(
            after_turn(&mut rt, None, was_done, false, None),
            Some(Event::GoalDone { diff_lines: None })
        );
    }

    /// G17: no repository — no base, `diff_lines: null`, not an error.
    #[test]
    fn after_turn_without_a_repo_reports_null_diff() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut rt = goal_runtime(dir.path());
        assert_eq!(head_for_goal(Some(Path::new("/"))), None);
        assert_eq!(head_for_goal(None), None, "cwd unreadable");
        let was_done = before_turn(&mut rt, false);
        done(&mut rt);
        assert_eq!(
            after_turn(&mut rt, None, was_done, false, Some(Path::new("/"))),
            Some(Event::GoalDone { diff_lines: None })
        );
    }

    /// G18: the base commit is gone from the repo — `diff_lines: null`, logged, no error.
    #[test]
    fn after_turn_with_a_gone_base_reports_null_diff() {
        let dir = tempfile::tempdir().expect("tmp");
        let Some(repo) = git_repo(dir.path()) else {
            return;
        };
        let mut rt = goal_runtime(dir.path());
        sync_goal_base(&mut rt, Some(&"0".repeat(40)));
        let row = rt
            .session_store()
            .expect("store")
            .load_goal()
            .expect("read");
        assert_eq!(row.and_then(|r| r.base_commit), Some("0".repeat(40)));
        let was_done = before_turn(&mut rt, false);
        done(&mut rt);
        assert_eq!(
            after_turn(&mut rt, None, was_done, false, Some(&repo)),
            Some(Event::GoalDone { diff_lines: None })
        );
    }

    /// chela#1095 (AC-1095-1): a note re-arms after a success at its own site; sites are
    /// independent.
    #[test]
    fn note_line_rearms_after_success_per_site() {
        let mut map = BTreeMap::new();
        let x = || Some("x".to_string());
        let got = [
            note_line(&mut map, "head", x()),
            note_line(&mut map, "head", x()),
            note_line(&mut map, "head", None),
            note_line(&mut map, "head", x()),
            note_line(&mut map, "base", x()),
        ];
        let line = || Some("chela: [proactive] x".to_string());
        assert_eq!(got, [line(), None, None, line(), line()]);
    }

    /// chela#1095 (AC-1095-3): the exact text of every `goal_done` diff note.
    #[test]
    fn diff_note_texts() {
        assert_eq!(diff_note(&Ok(Some((5, 0)))), None);
        assert_eq!(
            diff_note(&Ok(Some((5, 2)))),
            Some("goal_done diff: 2 numstat line(s) skipped".to_string())
        );
        assert_eq!(
            diff_note(&Ok(None)),
            Some(
                "goal_done diff unknown: not a git repository here, or git is older than 2.40"
                    .to_string()
            )
        );
        assert_eq!(
            diff_note(&Err("boom".to_string())),
            Some("goal_done diff unknown: boom".to_string())
        );
    }

    /// chela#1095 (AC-1095-4): a `goal_status` answer that cannot be written blocks the goal
    /// under its own label, not as "no goal_status answer".
    #[test]
    fn goal_status_write_failure_blocks_with_its_own_label() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut rt = goal_runtime(dir.path());
        rusqlite::Connection::open(dir.path().join("sessions.db"))
            .expect("db")
            .execute_batch(
                "CREATE TRIGGER f BEFORE UPDATE ON goals
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )
            .expect("trigger");
        assert!(!before_turn(&mut rt, true));
        let (msg, err) = rt.handle_goal_tool("goal_status", r#"{"status":"done"}"#);
        assert!(err && msg.contains("injected"), "{msg}");
        assert_eq!(after_turn(&mut rt, None, false, false, None), None);
        assert_eq!(
            rt.goal_state(),
            Some(&GoalState::Blocked("goal_status not saved".to_string()))
        );
        assert_eq!(
            goal_gate(rt.session_store(), rt.goal_state(), true),
            Err("goal is blocked: goal_status not saved".to_string())
        );
        assert_eq!(
            block_line(rt.goal_state()),
            Some(
                "chela: [proactive] wake turn blocked the goal: goal_status not saved".to_string()
            )
        );
    }

    fn fail_goal_writes(dir: &Path) {
        rusqlite::Connection::open(dir.join("sessions.db"))
            .expect("db")
            .execute_batch(
                "CREATE TRIGGER f BEFORE UPDATE ON goals
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )
            .expect("trigger");
    }

    #[test]
    fn block_line_names_only_blocked_goals() {
        assert_eq!(block_line(None), None);
        assert_eq!(block_line(Some(&GoalState::Active)), None);
        assert_eq!(block_line(Some(&GoalState::Done)), None);
        assert_eq!(
            block_line(Some(&GoalState::Blocked("x".to_string()))),
            Some("chela: [proactive] wake turn blocked the goal: x".to_string())
        );
    }

    /// The unsaved-answer label wins over "the turn also failed".
    #[test]
    fn goal_status_write_failure_label_wins_over_a_failed_turn() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut rt = goal_runtime(dir.path());
        fail_goal_writes(dir.path());
        assert!(!before_turn(&mut rt, true));
        let (_, err) = rt.handle_goal_tool("goal_status", r#"{"status":"done"}"#);
        assert!(err);
        assert_eq!(after_turn(&mut rt, None, false, true, None), None);
        assert_eq!(
            rt.goal_state(),
            Some(&GoalState::Blocked("goal_status not saved".to_string()))
        );
    }

    /// A failed write in one wake turn does not mislabel a later turn that gave no answer.
    #[test]
    fn goal_write_failure_flag_resets_with_the_next_wake_turn() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut rt = goal_runtime(dir.path());
        fail_goal_writes(dir.path());
        assert!(!before_turn(&mut rt, true));
        let (_, err) = rt.handle_goal_tool("goal_status", r#"{"status":"done"}"#);
        assert!(err);
        rusqlite::Connection::open(dir.path().join("sessions.db"))
            .expect("db")
            .execute_batch("DROP TRIGGER f")
            .expect("drop");
        assert!(!before_turn(&mut rt, true), "a fresh check opens");
        assert_eq!(after_turn(&mut rt, None, false, false, None), None);
        assert_eq!(
            rt.goal_state(),
            Some(&GoalState::Blocked("no goal_status answer".to_string()))
        );
    }

    /// A successful `continue` earlier in the turn must not hide a later `done` that was not saved.
    #[test]
    fn a_continue_answer_does_not_mask_an_unsaved_done() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut rt = goal_runtime(dir.path());
        assert!(!before_turn(&mut rt, true));
        let (msg, err) = rt.handle_goal_tool("goal_status", r#"{"status":"continue"}"#);
        assert!(!err, "{msg}");
        fail_goal_writes(dir.path());
        let (msg, err) = rt.handle_goal_tool("goal_status", r#"{"status":"done"}"#);
        assert!(err && msg.contains("injected"), "{msg}");
        assert_eq!(after_turn(&mut rt, None, false, false, None), None);
        assert_eq!(
            rt.goal_state(),
            Some(&GoalState::Blocked("goal_status not saved".to_string()))
        );
        assert_eq!(
            goal_gate(rt.session_store(), rt.goal_state(), true),
            Err("goal is blocked: goal_status not saved".to_string())
        );
    }

    /// A `continue` alone still ends the check cleanly: the goal stays active.
    #[test]
    fn a_continue_answer_alone_leaves_the_goal_active() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut rt = goal_runtime(dir.path());
        assert!(!before_turn(&mut rt, true));
        let (_, err) = rt.handle_goal_tool("goal_status", r#"{"status":"continue"}"#);
        assert!(!err);
        assert_eq!(after_turn(&mut rt, None, false, false, None), None);
        assert_eq!(rt.goal_state(), Some(&GoalState::Active));
    }

    /// G7 (amendment R1-fix): a wake turn opens the check; a failed wake turn blocks as failed.
    #[test]
    fn before_and_after_a_failed_wake_turn_block_it() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut rt = goal_runtime(dir.path());
        assert!(!before_turn(&mut rt, true));
        assert_eq!(after_turn(&mut rt, None, false, true, None), None);
        assert_eq!(
            rt.goal_state(),
            Some(&GoalState::Blocked("wake turn failed".to_string()))
        );
        assert_eq!(
            goal_gate(rt.session_store(), rt.goal_state(), true),
            Err("goal is blocked: wake turn failed".to_string())
        );
        // G11: the operator's next line reopens it
        assert!(!before_turn(&mut rt, false));
        assert_eq!(goal_gate(rt.session_store(), rt.goal_state(), true), ACTIVE);
    }

    // ---- chela#43 P6-d d2: the ledger watch thread ----

    /// T14: dropping `LedgerWatch` stops and joins within a timeout (the subscriber closer
    /// wakes a blocked wait at once), and no sweep runs after stop.
    #[test]
    fn t14_ledger_watch_drop_joins_within_timeout_and_stops_sweeping() {
        let (dir, store, cwd, id) = watch_store(1);
        std::thread::sleep(Duration::from_millis(10));
        let cwd_s = chela_context::ledger::canonical_cwd(&cwd)
            .unwrap()
            .as_str()
            .to_string();
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        hub.arm();
        let p = watch_proactive(dir.path(), Arc::clone(&hub));
        let watch = spawn_ledger_watch(&store, &p, &cwd).expect("watch");
        // Wait for the first sweep; the thread's next check is then one WATCH_MIN away.
        let mut swept = false;
        for _ in 0..200 {
            if task_status(&store, id) == "queued" {
                swept = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(swept, "the first sweep ran");
        let started = Instant::now();
        drop(watch);
        let joined = started.elapsed();
        assert!(
            joined < Duration::from_secs(1),
            "Drop joins within a bounded wake, not the 5 s floor or 60 s / 300 s wait: {joined:?}"
        );
        // A lease that expires after stop is never swept: a still-running thread would
        // sweep it after its 5 s floor.
        let mut conn = store.ledger_writer().unwrap();
        let clock = SystemClock;
        let t = chela_context::ledger::NewTask {
            cwd: cwd_s.clone(),
            queue: "q2".to_string(),
            dedupe_key: None,
            batch_id: None,
            spec_json: "{}".into(),
            max_attempts: 3,
        };
        let id2 = Ledger::new(&mut conn, &clock)
            .submit(&t, "test")
            .unwrap()
            .id;
        Ledger::new(&mut conn, &clock)
            .lease_next(&cwd_s, "q2", "w1", 1)
            .unwrap()
            .unwrap();
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(task_status(&store, id2), "leased");
        std::thread::sleep(Duration::from_secs(6));
        assert_eq!(task_status(&store, id2), "leased", "no sweep after stop");
    }

    /// T15: a sweep that moved rows offers `WakeSource::Ledger` once; a no-op sweep offers
    /// nothing (mutation "offer always" reds the no-op half).
    #[test]
    fn t15_ledger_watch_offers_on_change_only() {
        let (dir, store, cwd, id) = watch_store(1);
        std::thread::sleep(Duration::from_millis(10));
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        hub.arm();
        let p = watch_proactive(dir.path(), Arc::clone(&hub));
        let watch = spawn_ledger_watch(&store, &p, &cwd).expect("watch");
        let mut event = None;
        for _ in 0..200 {
            if let Some(e) = hub.take(Instant::now(), &Stop::None) {
                event = Some(e);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let event = event.expect("a Ledger wake was offered");
        assert_eq!(event.sources, [WakeSource::Ledger]);
        assert_eq!(task_status(&store, id), "queued");
        assert!(
            hub.take(Instant::now() + Duration::from_secs(31), &Stop::None)
                .is_none(),
            "offered once"
        );
        drop(watch);

        let dir = tempfile::tempdir().expect("tmp");
        let cwd = dir.path().join("work");
        std::fs::create_dir_all(&cwd).expect("cwd");
        let cwd_s = chela_context::ledger::canonical_cwd(&cwd)
            .unwrap()
            .as_str()
            .to_string();
        let path = dir.path().join("sessions.db");
        let store = SessionStore::open_or_create(&path, "m", &cwd_s).expect("store");
        {
            let mut conn = store.ledger_writer().unwrap();
            let clock = SystemClock;
            for n in 0..17 {
                let t = chela_context::ledger::NewTask {
                    cwd: cwd_s.clone(),
                    queue: format!("q{n:02}"),
                    dedupe_key: None,
                    batch_id: None,
                    spec_json: "{}".into(),
                    max_attempts: 3,
                };
                Ledger::new(&mut conn, &clock).submit(&t, "test").unwrap();
            }
        }
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        hub.arm();
        let p = watch_proactive(dir.path(), Arc::clone(&hub));
        let watch = spawn_ledger_watch(&store, &p, &cwd).expect("watch");
        // 17 queues truncate the digest, so the trigger really sweeps; nothing is expired,
        // so the sweep moves nothing and must not offer a wake. Wait on the sweep counter,
        // not a sleep, so the "offer always" mutation cannot pass before the first sweep.
        wait_until("the no-op sweep", Duration::from_secs(3), || {
            watch.hooks.sweeps.load(Ordering::SeqCst) > 0
        });
        assert!(
            hub.take(Instant::now(), &Stop::None).is_none(),
            "a no-op sweep offers nothing"
        );
        drop(watch);
    }

    /// End-to-end (chela#43 P6-d d2): a proactive hub with the watch running reclaims an
    /// expired lease in a temp store within 2 s and offers `WakeSource::Ledger`.
    #[test]
    fn e2e_proactive_ledger_watch_reclaims_expired_lease_within_2s_and_offers_ledger() {
        let (dir, store, cwd, id) = watch_store(50);
        std::thread::sleep(Duration::from_millis(80));
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        hub.arm();
        let p = watch_proactive(dir.path(), Arc::clone(&hub));
        let started = Instant::now();
        let watch = spawn_ledger_watch(&store, &p, &cwd).expect("watch");
        let mut event = None;
        while started.elapsed() < Duration::from_secs(2) {
            if task_status(&store, id) == "queued" {
                if let Some(e) = hub.take(Instant::now(), &Stop::None) {
                    event = Some(e);
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "reclaimed within 2 s: {:?}",
            started.elapsed()
        );
        assert_eq!(task_status(&store, id), "queued");
        let event = event.expect("a Ledger wake was offered");
        assert!(event.sources.contains(&WakeSource::Ledger), "{event:?}");
        drop(watch);
    }

    /// T19 (fix round 1, M1): Drop joins within 1 s while another connection holds the write
    /// lock and the sweep has several queues: the writer's busy timeout is short and the sweep
    /// checks stop between queues (removing either reds this).
    #[test]
    fn t19_ledger_watch_drop_bounded_under_write_lock() {
        let (dir, store, cwd, id) = watch_store(1);
        let mut ids = vec![id];
        for n in 0..7 {
            ids.push(ledger_add_lease(&store, &cwd, &format!("q2-{n}"), 1));
        }
        std::thread::sleep(Duration::from_millis(10));
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        hub.arm();
        let p = watch_proactive(dir.path(), Arc::clone(&hub));
        let locker = store.ledger_writer().unwrap();
        locker.execute_batch("BEGIN IMMEDIATE").unwrap();
        let watch = spawn_ledger_watch(&store, &p, &cwd).expect("watch");
        // Let the thread probe (readers run in WAL) and enter the contended sweep.
        std::thread::sleep(Duration::from_millis(200));
        let started = Instant::now();
        drop(watch);
        let joined = started.elapsed();
        assert!(
            joined < Duration::from_secs(1),
            "Drop joins within 1 s under a held write lock: {joined:?}"
        );
        locker.execute_batch("ROLLBACK").unwrap();
        for id in ids {
            assert_eq!(
                task_status(&store, id),
                "leased",
                "nothing committed under the lock"
            );
        }
    }

    /// T20 (fix round 1, M3): the watch writes nothing while a STOP file is active, the hub
    /// is disarmed or it is paused, and resumes once the gate opens.
    #[test]
    fn t20_ledger_watch_gates_on_stop_off_and_pause_and_resumes() {
        let (dir, store, cwd, id) = watch_store(1);
        let home = dir.path();
        let stop_dir = home.join("proactive");
        std::fs::create_dir_all(&stop_dir).unwrap();
        let stop_path = stop_dir.join("STOP");
        std::fs::write(&stop_path, "soft").unwrap();
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        hub.arm();
        let p = watch_proactive(home, Arc::clone(&hub));
        let watch = spawn_ledger_watch(&store, &p, &cwd).expect("watch");
        std::thread::sleep(Duration::from_millis(600));
        assert_eq!(
            task_status(&store, id),
            "leased",
            "no write while STOP is active"
        );
        assert!(
            hub.take(Instant::now(), &Stop::None).is_none(),
            "no wake under STOP"
        );
        std::fs::remove_file(&stop_path).unwrap();
        wait_until("reclaim after STOP removed", Duration::from_secs(2), || {
            task_status(&store, id) == "queued"
        });
        wait_until("wake after STOP removed", Duration::from_secs(2), || {
            hub.take(Instant::now(), &Stop::None).is_some()
        });

        // `/proactive off` (disarmed hub): no writes, then resume after arm.
        hub.disarm();
        std::thread::sleep(Duration::from_millis(300));
        let id2 = ledger_add_lease(&store, &cwd, "q2", 1);
        std::thread::sleep(Duration::from_millis(10));
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(
            task_status(&store, id2),
            "leased",
            "no write while disarmed"
        );
        hub.arm();
        wait_until("reclaim after re-arm", Duration::from_secs(2), || {
            task_status(&store, id2) == "queued"
        });

        // A paused hub: no writes until the pause expires, then resume.
        hub.pause(Instant::now(), Duration::from_secs(1));
        let id3 = ledger_add_lease(&store, &cwd, "q3", 1);
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(task_status(&store, id3), "leased", "no write while paused");
        wait_until("reclaim after pause", Duration::from_secs(3), || {
            task_status(&store, id3) == "queued"
        });
        drop(watch);
    }

    /// T21 (fix round 1, M4): hub activity reaches the trigger from the watch thread: with an
    /// empty ledger the first probe schedules a 60 s wait, and an offer after an expired lease
    /// lands forces the re-check at the 5 s floor, so the row is reclaimed within WATCH_MIN+1 s.
    /// Mutating `activity = subscriber.wait(wait)` to drop the result makes this red.
    #[test]
    fn t21_ledger_watch_hub_activity_reaches_the_trigger() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path().join("work");
        std::fs::create_dir_all(&cwd).unwrap();
        let cwd_s = chela_context::ledger::canonical_cwd(&cwd)
            .unwrap()
            .as_str()
            .to_string();
        let store =
            SessionStore::open_or_create(&dir.path().join("sessions.db"), "m", &cwd_s).unwrap();
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        hub.arm();
        let p = watch_proactive(dir.path(), Arc::clone(&hub));
        let watch = spawn_ledger_watch(&store, &p, &cwd).expect("watch");
        wait_until(
            "the first empty-ledger probe",
            Duration::from_secs(2),
            || watch.hooks.polls.load(Ordering::SeqCst) > 0,
        );
        let id = ledger_add_lease(&store, &cwd, "q", 1);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(task_status(&store, id), "leased");
        let started = Instant::now();
        let _ = hub.offer(WakeSource::Mail);
        let limit = chela_kernel::wake::WATCH_MIN + Duration::from_secs(3);
        while task_status(&store, id) != "queued" {
            assert!(
                started.elapsed() < limit,
                "hub activity reached the trigger: {:?}",
                started.elapsed()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(watch);
    }

    /// T22 (fix rounds 1–2, M2): a sweep that produces only a non-busy failure backs off
    /// WATCH_BACKOFF instead of retrying at the 5 s floor: a trigger refuses the update, the
    /// sweep fails, the trigger is then dropped, and the row still stays leased past the floor
    /// with only the one sweep recorded. Drop still joins at once.
    #[test]
    fn t22_ledger_watch_backs_off_after_a_failed_only_sweep() {
        let (dir, store, cwd, id) = watch_store(1);
        std::thread::sleep(Duration::from_millis(10));
        {
            let conn = store.ledger_writer().unwrap();
            conn.execute_batch(
                "CREATE TRIGGER deny_sweep BEFORE UPDATE ON ledger_tasks \n                 BEGIN SELECT RAISE(ABORT,'denied'); END;",
            )
            .unwrap();
        }
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        hub.arm();
        let p = watch_proactive(dir.path(), Arc::clone(&hub));
        let watch = spawn_ledger_watch(&store, &p, &cwd).expect("watch");
        wait_until("the failed sweep", Duration::from_secs(2), || {
            watch.hooks.sweeps.load(Ordering::SeqCst) > 0
        });
        {
            let conn = store.ledger_writer().unwrap();
            conn.execute_batch("DROP TRIGGER deny_sweep;").unwrap();
        }
        std::thread::sleep(Duration::from_secs(6));
        assert_eq!(
            task_status(&store, id),
            "leased",
            "a failed-only sweep backs off 300 s, not the 5 s floor"
        );
        assert_eq!(
            watch.hooks.sweeps.load(Ordering::SeqCst),
            1,
            "only the one failed sweep ran in 6 s"
        );
        let started = Instant::now();
        drop(watch);
        assert!(started.elapsed() < Duration::from_secs(1), "join bounded");
    }

    /// T23 (fix round 2, L1): a transient SQLITE_BUSY on the writer is contention, not a
    /// fault: the sweep retries after the short WATCH_BUSY_RETRY, so a row is reclaimed soon
    /// after the lock clears instead of waiting the 300 s fault backoff.
    #[test]
    fn t23_ledger_watch_retries_a_busy_writer_shortly() {
        let (dir, store, cwd, id) = watch_store(1);
        std::thread::sleep(Duration::from_millis(10));
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        hub.arm();
        let p = watch_proactive(dir.path(), Arc::clone(&hub));
        let locker = store.ledger_writer().unwrap();
        locker.execute_batch("BEGIN IMMEDIATE").unwrap();
        let watch = spawn_ledger_watch(&store, &p, &cwd).expect("watch");
        wait_until("the busy sweep", Duration::from_secs(2), || {
            watch.hooks.sweeps.load(Ordering::SeqCst) > 0
        });
        locker.execute_batch("ROLLBACK").unwrap();
        wait_until(
            "reclaim after the lock clears",
            Duration::from_secs(3),
            || task_status(&store, id) == "queued",
        );
        drop(watch);
    }

    /// T24 (fix round 2, M1): a probe panic does not spin the thread: the panic arm logs once,
    /// backs the trigger off and waits, so over a 500 ms window at most a couple of panics run
    /// (without the backoff the thread panics tens of thousands of times), and Drop still joins
    /// at once.
    #[test]
    fn t24_ledger_watch_panic_backs_off_instead_of_spinning() {
        let (dir, store, cwd, _id) = watch_store(1);
        std::thread::sleep(Duration::from_millis(10));
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        // Gate closed first, so the probe panic is armed before the first probe runs.
        let p = watch_proactive(dir.path(), Arc::clone(&hub));
        let watch = spawn_ledger_watch(&store, &p, &cwd).expect("watch");
        std::thread::sleep(Duration::from_millis(50));
        watch.hooks.panic_probe.store(true, Ordering::SeqCst);
        hub.arm();
        wait_until("the injected panic", Duration::from_secs(2), || {
            watch.hooks.panics.load(Ordering::SeqCst) > 0
        });
        let before = watch.hooks.panics.load(Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(500));
        let after = watch.hooks.panics.load(Ordering::SeqCst);
        assert!(
            after - before <= 2,
            "a panic backs off instead of spinning: {before} -> {after} in 500 ms"
        );
        let started = Instant::now();
        drop(watch);
        assert!(started.elapsed() < Duration::from_secs(1), "join bounded");
    }

    /// chela#216.3: an SQLite query error renders only its fixed kind and code, never the
    /// SQLite message (which can carry database or worker text).
    #[test]
    fn f216_sqlite_query_error_renders_only_kind_and_code() {
        use rusqlite::ffi;
        let msg = "near \"sk-ant-api03-F216LEAK\": syntax error";
        let error = LedgerError::Store(StoreError::Sql(rusqlite::Error::SqliteFailure(
            ffi::Error::new(ffi::SQLITE_ERROR),
            Some(msg.into()),
        )));
        assert!(
            error.to_string().contains("F216LEAK"),
            "control: Display carries the message"
        );
        assert_eq!(
            super::ledger_error_text(&error),
            "other: Error code 1: SQL error or missing database"
        );
        // A non-SQLite rusqlite error: the fixed fallback.
        let other = LedgerError::Store(StoreError::Sql(rusqlite::Error::QueryReturnedNoRows));
        assert_eq!(
            super::ledger_error_text(&other),
            "sql: ledger digest could not be read"
        );
    }

    /// chela#216.1: a failing probe prints its fixed `kind: detail` line, never the stored
    /// payload (the status column holds a marker the digest rejects as unreadable).
    #[cfg(unix)]
    #[test]
    fn f216_ledger_watch_probe_failure_prints_fixed_text() {
        let (dir, store, cwd, _id) = watch_store(60_000);
        {
            let conn = store.ledger_writer().unwrap();
            conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                .unwrap();
            conn.execute(
                "UPDATE ledger_tasks SET status=?1",
                ["F216LEAK-ghp_0123456789abcdef"],
            )
            .unwrap();
        }
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        hub.arm();
        let p = watch_proactive(dir.path(), Arc::clone(&hub));
        let text = crate::tests::capture_fd2(|| {
            let watch = spawn_ledger_watch(&store, &p, &cwd).expect("watch");
            wait_until("the failing probe", Duration::from_secs(2), || {
                watch.hooks.polls.load(Ordering::SeqCst) > 0
            });
            std::thread::sleep(Duration::from_millis(100));
            drop(watch);
        });
        assert!(
            text.contains(
                "[chela] ledger watch probe failing: unreadable_field: ledger task data is unreadable"
            ),
            "{text}"
        );
        assert!(!text.contains("F216LEAK"), "{text}");
    }

    /// chela#216.1: a failing sweep prints only the error kind and SQLite code, never the
    /// message a trigger raised. Caveat: fd 2 is process-wide, so the positive "Error code
    /// 1811" check can be met by another test's line; the absence-of-marker check is the
    /// binding one.
    #[cfg(unix)]
    #[test]
    fn f216_ledger_watch_sweep_failure_prints_only_kind_and_code() {
        let (dir, store, cwd, _id) = watch_store(1);
        std::thread::sleep(Duration::from_millis(10));
        {
            let conn = store.ledger_writer().unwrap();
            conn.execute_batch(
                "CREATE TRIGGER deny_sweep BEFORE UPDATE ON ledger_tasks \n                 BEGIN SELECT RAISE(ABORT,'F216LEAK sk-ant-api03-0123456789'); END;",
            )
            .unwrap();
        }
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        hub.arm();
        let p = watch_proactive(dir.path(), Arc::clone(&hub));
        let text = crate::tests::capture_fd2(|| {
            let watch = spawn_ledger_watch(&store, &p, &cwd).expect("watch");
            wait_until("the failed sweep", Duration::from_secs(2), || {
                watch.hooks.sweeps.load(Ordering::SeqCst) > 0
            });
            std::thread::sleep(Duration::from_millis(100));
            drop(watch);
        });
        assert!(!text.contains("F216LEAK"), "{text}");
        assert!(
            text.lines().any(|l| l.contains("ledger watch")
                && l.contains("Error code 1811: A RAISE function within a trigger fired")),
            "{text}"
        );
    }

    /// chela#300: the clock-error arm prints its fixed `kind: detail` line end to end (the
    /// formatter is unit-tested, the call site is not): the hub is disarmed at spawn, the fault
    /// is injected, then the gate opens. Caveat: fd 2 is process-wide, so the positive check can
    /// be met by another test's line; the absence of the marker is the binding one.
    #[cfg(unix)]
    #[test]
    fn f300_ledger_watch_clock_error_prints_fixed_text() {
        let (dir, store, cwd, _id) = watch_store(60_000);
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        let p = watch_proactive(dir.path(), Arc::clone(&hub));
        let text = crate::tests::capture_fd2(|| {
            let watch = spawn_ledger_watch(&store, &p, &cwd).expect("watch");
            std::thread::sleep(Duration::from_millis(50));
            watch.hooks.clock_error.store(true, Ordering::SeqCst);
            hub.arm();
            wait_until("the clock-error poll", Duration::from_secs(2), || {
                watch.hooks.polls.load(Ordering::SeqCst) > 0
            });
            std::thread::sleep(Duration::from_millis(100));
            drop(watch);
        });
        assert!(
            text.contains(
                "[chela] ledger watch probe failing: clock: ledger digest could not be read"
            ),
            "{text}"
        );
        assert!(!text.contains("F300LEAK"), "{text}");
    }

    /// chela#300: the whole-sweep `Err` arm (no fixture reaches it: a broken schema fails the
    /// probe first) prints its fixed line end to end. Same caveat as the clock test.
    #[cfg(unix)]
    #[test]
    fn f300_ledger_watch_sweep_err_prints_fixed_text() {
        let (dir, store, cwd, _id) = watch_store(1);
        std::thread::sleep(Duration::from_millis(10));
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        let p = watch_proactive(dir.path(), Arc::clone(&hub));
        let text = crate::tests::capture_fd2(|| {
            let watch = spawn_ledger_watch(&store, &p, &cwd).expect("watch");
            std::thread::sleep(Duration::from_millis(50));
            watch.hooks.sweep_error.store(true, Ordering::SeqCst);
            hub.arm();
            wait_until("the failed sweep", Duration::from_secs(2), || {
                watch.hooks.sweeps.load(Ordering::SeqCst) > 0
            });
            std::thread::sleep(Duration::from_millis(100));
            drop(watch);
        });
        assert!(
            text.contains(
                "chela: [proactive] ledger watch sweep failed: ledger: ledger digest could not be read"
            ),
            "{text}"
        );
        assert!(!text.contains("F300LEAK"), "{text}");
    }

    /// chela#216.1: the clock-error arm, the probe arm, the failed-queue line and the sweep
    /// `Err` line carry only fixed text, never a credential-shaped payload.
    #[test]
    fn f216_watch_stderr_formatters_omit_payload() {
        let leak = || LedgerError::InvalidSpec("F216LEAK sk-ant-api03-0123456789".into());
        assert!(leak().to_string().contains("F216LEAK"), "control");
        let probe = watch_digest_result(Err(leak())).unwrap_err();
        assert_eq!(probe, "ledger: ledger digest could not be read");
        let queues = queues_failed_line(2, Some(&leak()));
        assert_eq!(
            queues,
            "chela: [proactive] ledger watch: 2 queue(s) failed: ledger: ledger digest could not be read"
        );
        assert_eq!(
            queues_failed_line(1, None),
            "chela: [proactive] ledger watch: 1 queue(s) failed: unknown"
        );
        let sweep = sweep_failed_line(&leak());
        assert_eq!(
            sweep,
            "chela: [proactive] ledger watch sweep failed: ledger: ledger digest could not be read"
        );
        for text in [&probe, &queues, &sweep] {
            assert!(!text.contains("F216LEAK"), "{text}");
        }
    }
}
