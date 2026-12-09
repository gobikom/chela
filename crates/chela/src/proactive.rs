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
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use chela_context::store::GoalRow;
use chela_context::SessionStore;
use chela_kernel::interrupt::CancellationToken;
use chela_kernel::wake::{self, GoalState, Stop, WakeEvent, WakeHub, WakeSource, MIN_WAKE_GAP};
use chela_kernel::ConversationRuntime;
use chela_tools::budget::{Kind, ProactiveBudget};
use chela_tools::subagent::Background;
use chela_transport::Event;

const POLL: Duration = Duration::from_millis(250);

/// The session's proactive state, present only with `--proactive` and no
/// STOP file at start.
pub(crate) struct Proactive {
    pub(crate) hub: Arc<WakeHub>,
    pub(crate) background: Option<Arc<Background>>,
    pub(crate) home: PathBuf,
    pub(crate) session: Option<String>,
    /// One `Wake` nudge outstanding at a time.
    pub(crate) nudged: Arc<AtomicBool>,
    /// chela#999 PR-2: the session budget (wakes, starts, cost).
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) budget: Option<Arc<ProactiveBudget>>,
    /// chela#999 PR-4: the goal gate holds wakes; the wake thread sends no nudge (G19).
    pub(crate) goal_held: Arc<AtomicBool>,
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

/// A `hard` STOP is in force on the polling thread (written by [`enforce`]); lets
/// the shared read log say what a read problem does to it.
static HELD_HARD: AtomicBool = AtomicBool::new(false);

/// The log line for a STOP read problem; never echoes file content.
fn problem_message(problem: &str, held_hard: bool) -> String {
    if held_hard {
        format!("{problem}; keeping the hard STOP")
    } else {
        format!("{problem}; holding wakes (soft STOP)")
    }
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
    if *last != problem {
        if let Some(message) = &problem {
            elog!("chela: [proactive] {message}");
        }
        *last = problem;
    }
}

/// Read `<home>/proactive/STOP`, then `STOP-<session>`. A first line of
/// `hard` (any case, trimmed) is Hard, any other content Soft, absent None. A
/// symlink, a non-regular file, a file over 64 bytes or any other read error
/// is Soft (fail closed for wakes; Soft never halts) and reported as
/// `unreadable`; the halt latch keeps an earlier Hard through it. Logged once
/// per change. A Hard wins over a Soft or an unreadable file.
pub(crate) fn stop_state(home: &Path, session: Option<&str>) -> (Stop, Option<PathBuf>, bool) {
    stop_state_observed(home, session, |_| {})
}

pub(crate) fn stop_state_observed(
    home: &Path,
    session: Option<&str>,
    observe: impl FnOnce(Stop),
) -> (Stop, Option<PathBuf>, bool) {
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
    observe(found.0);
    log_once((!messages.is_empty()).then(|| messages.join("\nchela: [proactive] ")));
    (found.0, found.1, unreadable)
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
                log_once(Some(problem_message(
                    &format!("cannot read {}: {error}", path.display()),
                    false,
                )));
            }
        }
        return;
    }
    log_once(None);
}

/// A session started with `--proactive` and a STOP file present: not armed
/// (B9), but the kill switch is still enforced by [`spawn_halt_thread`].
pub(crate) struct Unarmed {
    pub(crate) background: Option<Arc<Background>>,
    pub(crate) home: PathBuf,
    pub(crate) session: Option<String>,
    start_hard: bool,
}

pub(crate) enum Setup {
    #[cfg_attr(not(unix), allow(dead_code))]
    Armed(Proactive),
    Unarmed(Unarmed),
}

/// Start-up: no STOP file → the hub is armed (and installed for idle
/// Ctrl-C); a STOP file → the hub stays unarmed, a normal REPL (B9), and the
/// start level is applied to `Background::set_halted` before returning.
pub(crate) fn setup(
    hub: Arc<WakeHub>,
    home: PathBuf,
    agent_id: &str,
    background: Option<Arc<Background>>,
    budget: Option<Arc<ProactiveBudget>>,
) -> Setup {
    let session = session_name(agent_id);
    let (level, path, _) = stop_state(&home, session.as_deref());
    let start_hard = level == Stop::Hard;
    if let Some(bg) = background.as_ref() {
        bg.set_halted(start_hard);
    }
    HELD_HARD.store(start_hard, Ordering::SeqCst);
    if let Some(path) = path {
        elog!(
            "[proactive] STOP file present ({}): not armed",
            path.display()
        );
        return Setup::Unarmed(Unarmed {
            background,
            home,
            session,
            start_hard,
        });
    }
    hub.arm();
    let _ = INSTALLED.set(Arc::clone(&hub));
    elog!(
        "[proactive] armed (min gap {}s). Stop: touch {}",
        MIN_WAKE_GAP.as_secs(),
        home.join("proactive").join("STOP").display()
    );
    if let Some(budget) = &budget {
        elog!("[proactive] {}", budget.status());
    }
    Setup::Armed(Proactive {
        hub,
        background,
        home,
        session,
        nudged: Arc::new(AtomicBool::new(false)),
        budget,
        goal_held: Arc::new(AtomicBool::new(false)),
    })
}

/// chela#1048: the effective halt level. Raising to Hard is immediate; a read
/// error never lowers it; lowering takes two consecutive clean non-Hard polls
/// (a truncate-then-write of `echo hard > STOP` reads empty for one poll).
struct HaltLatch {
    hard: bool,
    clean_low: u8,
}

impl HaltLatch {
    fn new(hard: bool) -> Self {
        Self { hard, clean_low: 0 }
    }

    /// One poll; returns the latched level.
    fn step(&mut self, read: Stop, unreadable: bool) -> bool {
        if read == Stop::Hard {
            self.hard = true;
            self.clean_low = 0;
        } else if self.hard {
            if unreadable {
                self.clean_low = 0;
            } else {
                self.clean_low += 1;
                if self.clean_low >= 2 {
                    self.hard = false;
                    self.clean_low = 0;
                }
            }
        }
        self.hard
    }
}

/// What the wake thread last saw of the STOP files.
struct StopSeen {
    level: Stop,
    /// Mid-turn, `hard` already cancelled the token in this Hard period
    /// (limits that `token.cancel()` to once per period; written nowhere else).
    cancelled: bool,
    latch: HaltLatch,
}

/// chela#1048: the halt step shared by the wake thread and the halt-only
/// thread of an unarmed session: latch the level, write it to
/// `Background::set_halted` and, mid-turn, cancel the token once per Hard
/// period. Returns the latched level.
fn enforce(
    read: Stop,
    unreadable: bool,
    background: Option<&Background>,
    turn_running: bool,
    token: &CancellationToken,
    seen: &mut StopSeen,
) -> bool {
    let hard = seen.latch.step(read, unreadable);
    if HELD_HARD.swap(hard, Ordering::SeqCst) != hard {
        // one line per engage/release, armed or not (no file content)
        elog!(
            "proactive: hard STOP {}",
            if hard {
                "engaged; background agents stopped"
            } else {
                "released"
            }
        );
    }
    if let Some(bg) = background {
        bg.set_halted(hard);
    }
    if !hard {
        seen.cancelled = false;
    } else if turn_running && !std::mem::replace(&mut seen.cancelled, true) {
        token.cancel();
    }
    hard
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
    let (stop, _, unreadable) = stop_state(&proactive.home, proactive.session.as_deref());
    let running = turn_running.load(Ordering::SeqCst);
    enforce(
        stop,
        unreadable,
        proactive.background.as_deref(),
        running,
        token,
        seen,
    );
    // B2: a completion mid-turn goes through the existing notices path.
    if running {
        return Ok(());
    }
    let changed = stop != std::mem::replace(&mut seen.level, stop);
    if proactive
        .background
        .as_ref()
        .is_some_and(|bg| bg.has_done())
    {
        proactive.hub.offer(WakeSource::BackgroundDone);
    }
    // chela#999 PR-4 (G19): a held goal gets no nudge; a STOP level change still does.
    if !changed && proactive.goal_held.load(Ordering::SeqCst) {
        return Ok(());
    }
    if !changed && (stop != Stop::None || !proactive.hub.ready(now)) {
        return Ok(());
    }
    if !proactive.nudged.swap(true, Ordering::SeqCst) {
        sender.send(PlainInput::Wake).map_err(|_| ())?;
    }
    Ok(())
}

/// The `chela-wake` thread; it never reads stdin (#836 AC-8).
pub(crate) fn spawn_wake_thread(
    proactive: &Proactive,
    turn_running: Arc<AtomicBool>,
    sender: Sender<PlainInput>,
    token: CancellationToken,
) -> Result<(), String> {
    let proactive = Proactive {
        hub: Arc::clone(&proactive.hub),
        background: proactive.background.clone(),
        home: proactive.home.clone(),
        session: proactive.session.clone(),
        nudged: Arc::clone(&proactive.nudged),
        budget: proactive.budget.clone(),
        goal_held: Arc::clone(&proactive.goal_held),
    };
    std::thread::Builder::new()
        .name("chela-wake".to_string())
        .spawn(move || {
            let mut seen = StopSeen {
                level: Stop::None,
                cancelled: false,
                latch: HaltLatch::new(false),
            };
            loop {
                if wake_tick(
                    &proactive,
                    &turn_running,
                    &sender,
                    &token,
                    &mut seen,
                    Instant::now(),
                )
                .is_err()
                {
                    return;
                }
                std::thread::sleep(POLL);
            }
        })
        .map(|_| ())
        .map_err(|error| format!("spawn wake thread: {error}"))
}

/// chela#1048: the `chela-halt` thread of a session left unarmed by a STOP
/// file. It enforces the halt only (never reads stdin, never nudges); the hub
/// stays unarmed for the whole session.
pub(crate) fn spawn_halt_thread(
    unarmed: Unarmed,
    turn_running: Arc<AtomicBool>,
    token: CancellationToken,
) -> Result<(), String> {
    std::thread::Builder::new()
        .name("chela-halt".to_string())
        .spawn(move || {
            let mut seen = StopSeen {
                level: Stop::None,
                cancelled: false,
                latch: HaltLatch::new(unarmed.start_hard),
            };
            loop {
                halt_tick(&unarmed, &turn_running, &token, &mut seen);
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
    let (stop, _, unreadable) = stop_state(&unarmed.home, unarmed.session.as_deref());
    enforce(
        stop,
        unreadable,
        unarmed.background.as_deref(),
        turn_running.load(Ordering::SeqCst),
        token,
        seen,
    );
}

/// What the REPL does with a `Wake` nudge.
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

/// The REPL's `Wake` arm decision, after it cleared the nudge flag. Order: a waiting human
/// line → STOP → goal gate (chela#999 PR-4) → hub; the caller charges the budget only after
/// `Turn`, so a held wake is free.
pub(crate) fn next_after_wake(
    rx: &Receiver<PlainInput>,
    hub: &WakeHub,
    now: Instant,
    stop: Stop,
    goal: &Result<(), String>,
) -> AfterWake {
    match rx.try_recv() {
        Ok(PlainInput::Wake) | Err(TryRecvError::Empty) => {}
        Ok(input) => return AfterWake::Input(input),
        Err(TryRecvError::Disconnected) => return AfterWake::Input(PlainInput::Eof),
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
pub(crate) fn on_budget_exhausted(reason: &str, hub: Option<&WakeHub>) -> Event {
    elog!("[proactive] budget exhausted ({reason}): no new wakes or agents this session");
    if let Some(hub) = hub {
        hub.disarm();
        hub.clear();
    }
    Event::BudgetExhausted {
        reason: reason.to_string(),
    }
}

/// chela#999 PR-2: charge one wake before its turn. `.0` is true when the turn may run;
/// `.1` is the event to emit (a charge, or the first exhaustion). No budget: free.
pub(crate) fn charge_wake(
    budget: Option<&ProactiveBudget>,
    hub: &WakeHub,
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
        Err(refusal) => (
            false,
            refusal
                .first
                .then(|| on_budget_exhausted(&refusal.reason, Some(hub))),
        ),
    }
}

/// The turn-end check: the event when the budget closed since the last look (a cap
/// passed by a cost report), once.
pub(crate) fn budget_closed_event(
    budget: Option<&ProactiveBudget>,
    hub: &WakeHub,
) -> Option<Event> {
    let budget = budget?;
    if let Some(reason) = budget.note_unsaved() {
        elog!("[proactive] {reason}: spend not saved, a resume may undercount");
    }
    budget
        .note_exhausted()
        .then(|| on_budget_exhausted(&budget.exhausted().unwrap_or_default(), Some(hub)))
}

/// A STOP file held a wake: `hard` also cancels the session token, which
/// running background agents watch (B8). The REPL emits the returned event.
pub(crate) fn stop_event(stop: Stop, path: Option<&Path>, token: &CancellationToken) -> Event {
    let hard = stop == Stop::Hard;
    if hard {
        token.cancel();
    }
    Event::ProactiveStop {
        hard,
        path: path.map(|p| p.display().to_string()).unwrap_or_default(),
    }
}

/// The REPL reports a STOP level once per change: true when `stop` differs
/// from the level last reported (a second Hard period reports again).
pub(crate) fn stop_changed(stop: Stop, reported: &mut Stop) -> bool {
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
        })
        .collect();
    format!("[wake] {}", parts.join("; "))
}

/// `/proactive off|pause <dur>|status`.
pub(crate) fn command(
    arg: &str,
    hub: &WakeHub,
    now: Instant,
    budget: Option<&ProactiveBudget>,
) -> String {
    let mut words = arg.split_whitespace();
    match (words.next(), words.next(), words.next()) {
        (Some("status"), None, None) => match budget {
            Some(b) => format!("{}\n{}", hub.status(now), b.status()),
            None => hub.status(now),
        },
        (Some("off"), None, None) => {
            hub.disarm();
            "[proactive] off for this session".to_string()
        }
        (Some("pause"), Some(dur), None) => match wake::parse_dur(dur) {
            Some(dur) => {
                hub.pause(now, dur);
                format!("[proactive] paused for {}s", dur.as_secs())
            }
            None => "[proactive] pause takes 90, 90s, 5m or 1h (max 24h)".to_string(),
        },
        _ => "usage: /proactive off | pause <dur> | status".to_string(),
    }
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
    use std::sync::mpsc;

    fn proactive(home: &Path, background: Option<Arc<Background>>) -> Proactive {
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        hub.arm();
        Proactive {
            hub,
            background,
            home: home.to_path_buf(),
            session: Some("a".to_string()),
            nudged: Arc::new(AtomicBool::new(false)),
            budget: None,
            goal_held: Arc::new(AtomicBool::new(false)),
        }
    }

    const ACTIVE: Result<(), String> = Ok(());

    fn idle_seen() -> StopSeen {
        StopSeen {
            level: Stop::None,
            cancelled: false,
            latch: HaltLatch::new(false),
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
        assert!(budget_closed_event(Some(&budget), &hub).is_none());
        assert!(charge_wake(None, &hub).0);
    }

    /// A cost-closed budget is found at the turn end once.
    #[test]
    fn turn_end_check_reports_a_cost_close_once() {
        let hub = WakeHub::new(MIN_WAKE_GAP);
        let budget = ProactiveBudget::new(chela_tools::budget::Limits {
            max_usd: Some(0.1),
            ..Default::default()
        });
        assert!(budget_closed_event(Some(&budget), &hub).is_none());
        budget.add_cost(Some(0.5), Some(10));
        assert!(matches!(
            budget_closed_event(Some(&budget), &hub),
            Some(Event::BudgetExhausted { .. })
        ));
        assert!(budget_closed_event(Some(&budget), &hub).is_none());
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

    /// T8 (B8) REPL part: Hard cancels the token and names the file; Soft
    /// does not cancel.
    #[test]
    fn hard_stop_cancels_and_reports_killed_by_switch() {
        let token = CancellationToken::new();
        let path = PathBuf::from("/h/proactive/STOP");
        let soft = stop_event(Stop::Soft, Some(&path), &token);
        assert!(!token.is_cancelled());
        assert!(matches!(soft, Event::ProactiveStop { hard: false, .. }));
        let hard = stop_event(Stop::Hard, Some(&path), &token);
        assert!(token.is_cancelled());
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
        p.hub.offer(WakeSource::BackgroundDone);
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

    /// T8 (B8) thread part: with a STOP file one nudge per STOP period.
    #[test]
    fn stop_period_nudges_once() {
        let home = tempfile::tempdir().expect("tmp");
        let p = proactive(home.path(), None);
        p.hub.offer(WakeSource::BackgroundDone);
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
    /// edit is nudged again, so the REPL reports it and cancels.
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
        let (stop, path, _) = stop_state(home.path(), Some("a"));
        assert!(matches!(
            next_after_wake(&rx, &p.hub, now, stop, &ACTIVE),
            AfterWake::Stopped
        ));
        let _ = stop_event(stop, path.as_deref(), &token);
        assert!(token.is_cancelled(), "the REPL cancels on Hard");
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
        // chela#1048: the level is released after two clean polls.
        wake_tick(&p, &running, &tx, &token, &mut seen, now).expect("tick");
        wake_tick(&p, &running, &tx, &token, &mut seen, now).expect("tick");
        write_stop(home.path(), "STOP", "hard");
        wake_tick(&p, &running, &tx, &token, &mut seen, now).expect("tick");
        assert!(token.is_cancelled(), "a new Hard period cancels again");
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

    /// T-H5 (B5): `hard` → soft, then removed, lifts the halt.
    #[test]
    fn hard_stop_lifts_when_the_level_drops() {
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
        std::fs::write(&path, "").expect("write");
        wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        assert!(bg.halted(), "one clean poll keeps the hard stop (#1048)");
        wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        assert!(!bg.halted(), "two clean soft polls release");
        std::fs::remove_file(&path).expect("rm");
        wake_tick(&p, &idle, &tx, &token, &mut seen, now).expect("tick");
        assert!(!bg.halted(), "removed");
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
        hub.offer(WakeSource::BackgroundDone);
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
            "cannot read x: e; holding wakes (soft STOP)"
        );
        assert_eq!(
            problem_message("cannot read x: e", true),
            "cannot read x: e; keeping the hard STOP"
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

    /// K4, K5: a read error keeps Hard, however many polls it lasts.
    #[test]
    fn halt_latch_error_keeps_hard() {
        let mut latch = HaltLatch::new(false);
        assert!(latch.step(Stop::Hard, false));
        for _ in 0..10 {
            assert!(latch.step(Stop::Soft, true));
        }
    }

    /// K6: one clean empty poll (truncate-then-write) keeps Hard.
    #[test]
    fn halt_latch_one_clean_low_keeps_hard() {
        let mut latch = HaltLatch::new(false);
        assert!(latch.step(Stop::Hard, false));
        assert!(latch.step(Stop::Soft, false));
        assert!(latch.step(Stop::Hard, false));
        assert!(latch.step(Stop::None, false));
        assert!(latch.step(Stop::Hard, false));
    }

    /// K7: two clean non-Hard polls release.
    #[test]
    fn halt_latch_two_clean_low_releases() {
        let mut latch = HaltLatch::new(false);
        assert!(latch.step(Stop::Hard, false));
        assert!(latch.step(Stop::Soft, false));
        assert!(!latch.step(Stop::None, false));
        assert!(latch.step(Stop::Hard, false), "raising is immediate");
    }

    /// K8: an error resets the clean count.
    #[test]
    fn halt_latch_error_resets_count() {
        let mut latch = HaltLatch::new(false);
        assert!(latch.step(Stop::Hard, false));
        assert!(latch.step(Stop::Soft, false));
        assert!(latch.step(Stop::Soft, true));
        assert!(latch.step(Stop::Soft, false));
        assert!(!latch.step(Stop::Soft, false));
    }

    /// K9: an error with no earlier Hard is Soft.
    #[test]
    fn halt_latch_error_without_hard_is_soft() {
        let mut latch = HaltLatch::new(false);
        assert!(!latch.step(Stop::Soft, true));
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
        assert!(matches!(out, Setup::Unarmed(_)));
        assert!(bg.halted());
        assert!(!hub.armed());
    }

    /// K2: an unarmed session enforces a Hard written later, cancels the
    /// mid-turn token once per period and releases after two clean polls.
    #[test]
    fn unarmed_session_enforces_hard() {
        let home = tempfile::tempdir().expect("tmp");
        let bg = Arc::new(Background::with_limits(1, 4));
        let unarmed = Unarmed {
            background: Some(Arc::clone(&bg)),
            home: home.path().to_path_buf(),
            session: Some("a".to_string()),
            start_hard: false,
        };
        let token = CancellationToken::new();
        let running = AtomicBool::new(true);
        let mut seen = idle_seen();
        halt_tick(&unarmed, &running, &token, &mut seen);
        assert!(!bg.halted() && !token.is_cancelled());
        let path = write_stop(home.path(), "STOP-a", "hard");
        halt_tick(&unarmed, &running, &token, &mut seen);
        assert!(bg.halted() && token.is_cancelled());
        assert!(seen.cancelled);
        // K3: removing the file releases after two clean polls.
        std::fs::remove_file(&path).expect("rm");
        halt_tick(&unarmed, &running, &token, &mut seen);
        assert!(bg.halted());
        halt_tick(&unarmed, &running, &token, &mut seen);
        assert!(!bg.halted() && !seen.cancelled);
    }

    /// K3: the hub stays unarmed when the STOP file is removed.
    #[test]
    fn unarmed_release_keeps_hub_unarmed() {
        let home = tempfile::tempdir().expect("tmp");
        let path = write_stop(home.path(), "STOP", "hard");
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        let bg = Arc::new(Background::with_limits(1, 4));
        let Setup::Unarmed(unarmed) = setup(
            Arc::clone(&hub),
            home.path().to_path_buf(),
            "a",
            Some(Arc::clone(&bg)),
            None,
        ) else {
            panic!("expected unarmed");
        };
        std::fs::remove_file(&path).expect("rm");
        let (token, running) = (CancellationToken::new(), AtomicBool::new(false));
        let mut seen = StopSeen {
            level: Stop::None,
            cancelled: false,
            latch: HaltLatch::new(unarmed.start_hard),
        };
        for _ in 0..2 {
            halt_tick(&unarmed, &running, &token, &mut seen);
        }
        assert!(!bg.halted());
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
        hub.offer(WakeSource::BackgroundDone);
        (hub, Instant::now())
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
        p.hub.offer(WakeSource::BackgroundDone);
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
}
