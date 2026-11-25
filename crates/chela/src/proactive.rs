//! chela#999 PR-1: `--proactive` for the plain `--interactive` REPL. A
//! `chela-wake` thread nudges the input channel with a payload-free
//! `PlainInput::Wake` when the hub has a wake ready; the REPL consumes the
//! wake only after any waiting human line and after reading the STOP files
//! (Invariant PROACTIVE-BOUNDED). Without the flag nothing here runs.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use chela_kernel::interrupt::CancellationToken;
use chela_kernel::wake::{self, Stop, WakeEvent, WakeHub, WakeSource, MIN_WAKE_GAP};
use chela_tools::budget::{Kind, ProactiveBudget};
use chela_tools::subagent::Background;
use chela_transport::Event;

use crate::interactive_signals::elog;
use crate::plain_input::PlainInput;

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
    pub(crate) budget: Option<Arc<ProactiveBudget>>,
}

/// The hub idle Ctrl-C clears (the signal thread starts before the hub).
static INSTALLED: OnceLock<Arc<WakeHub>> = OnceLock::new();

pub(crate) fn installed_hub() -> Option<&'static WakeHub> {
    INSTALLED.get().map(Arc::as_ref)
}

/// The agent id as a STOP-file suffix, only when it is a safe file name.
fn session_name(agent_id: &str) -> Option<String> {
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

/// One STOP file: `Ok(None)` when absent. Never follows a symlink, never
/// blocks on a FIFO, never reads more than `STOP_MAX + 1` bytes; the type
/// and size come from the open handle (no check-then-open gap).
fn read_stop(path: &Path) -> Result<Option<Stop>, String> {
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
    if meta.len() > STOP_MAX {
        return Err(format!("larger than {STOP_MAX} bytes"));
    }
    let mut text = String::new();
    file.take(STOP_MAX + 1)
        .read_to_string(&mut text)
        .map_err(|error| error.to_string())?;
    Ok(Some(if text.trim() == "hard" {
        Stop::Hard
    } else {
        Stop::Soft
    }))
}

/// Log a STOP read problem once per change, not once per poll (AC4); a clean
/// read (`None`) re-arms it.
fn log_once(problem: Option<String>) {
    static LAST: Mutex<Option<String>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    if *last != problem {
        if let Some(message) = &problem {
            elog!("chela: [proactive] {message}; treating it as STOP");
        }
        *last = problem;
    }
}

/// Read `<home>/proactive/STOP`, then `STOP-<session>`. `hard` (trimmed)
/// is Hard, any other content Soft, absent None. A symlink, a non-regular
/// file, a file over 64 bytes or any other read error is Soft (fail closed
/// for wakes; Soft never halts), logged once per change. A global Hard wins
/// over a session Soft.
pub(crate) fn stop_state(home: &Path, session: Option<&str>) -> (Stop, Option<PathBuf>) {
    let dir = home.join("proactive");
    let mut paths = vec![dir.join("STOP")];
    if let Some(name) = session {
        paths.push(dir.join(format!("STOP-{name}")));
    }
    let (mut found, mut problem) = ((Stop::None, None), None);
    for path in paths {
        let stop = match read_stop(&path) {
            Ok(Some(stop)) => stop,
            Ok(None) => continue,
            Err(error) => {
                problem.get_or_insert(format!("cannot read {}: {error}", path.display()));
                Stop::Soft
            }
        };
        if found.0 == Stop::None || (stop == Stop::Hard && found.0 == Stop::Soft) {
            found = (stop, Some(path));
        }
    }
    log_once(problem);
    found
}

/// Start-up: no STOP file → the hub is armed (and installed for idle
/// Ctrl-C); a STOP file → `None`, the hub stays unarmed, a normal REPL (B9).
pub(crate) fn setup(
    hub: Arc<WakeHub>,
    home: PathBuf,
    agent_id: &str,
    background: Option<Arc<Background>>,
    budget: Option<Arc<ProactiveBudget>>,
) -> Option<Proactive> {
    let session = session_name(agent_id);
    if let (_, Some(path)) = stop_state(&home, session.as_deref()) {
        elog!(
            "[proactive] STOP file present ({}): not armed",
            path.display()
        );
        return None;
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
    Some(Proactive {
        hub,
        background,
        home,
        session,
        nudged: Arc::new(AtomicBool::new(false)),
        budget,
    })
}

/// What the wake thread last saw of the STOP files.
struct StopSeen {
    level: Stop,
    /// Mid-turn, `hard` already cancelled the token in this Hard period
    /// (limits that `token.cancel()` to once per period; written nowhere else).
    cancelled: bool,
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
    let stop = stop_state(&proactive.home, proactive.session.as_deref()).0;
    if let Some(bg) = proactive.background.as_ref() {
        bg.set_halted(stop == Stop::Hard);
    }
    if stop != Stop::Hard {
        seen.cancelled = false;
    }
    // B2: a completion mid-turn goes through the existing notices path.
    if turn_running.load(Ordering::SeqCst) {
        if stop == Stop::Hard && !std::mem::replace(&mut seen.cancelled, true) {
            token.cancel();
        }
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
    };
    std::thread::Builder::new()
        .name("chela-wake".to_string())
        .spawn(move || {
            let mut seen = StopSeen {
                level: Stop::None,
                cancelled: false,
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

/// What the REPL does with a `Wake` nudge.
pub(crate) enum AfterWake {
    /// A queued input runs first (B3, B30); the wake stays in the hub.
    Input(PlainInput),
    /// A STOP file blocks the wake.
    Stopped,
    Turn(WakeEvent),
    Nothing,
}

/// The REPL's `Wake` arm decision, after it cleared the nudge flag.
pub(crate) fn next_after_wake(
    rx: &Receiver<PlainInput>,
    hub: &WakeHub,
    now: Instant,
    stop: Stop,
) -> AfterWake {
    match rx.try_recv() {
        Ok(PlainInput::Wake) | Err(TryRecvError::Empty) => {}
        Ok(input) => return AfterWake::Input(input),
        Err(TryRecvError::Disconnected) => return AfterWake::Input(PlainInput::Eof),
    }
    if stop != Stop::None {
        return AfterWake::Stopped;
    }
    hub.take(now, &stop)
        .map_or(AfterWake::Nothing, AfterWake::Turn)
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
        }
    }

    fn idle_seen() -> StopSeen {
        StopSeen {
            level: Stop::None,
            cancelled: false,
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
        assert_eq!(stop_state(home.path(), None), (Stop::None, None));
        let path = write_stop(home.path(), "STOP", "");
        assert_eq!(
            stop_state(home.path(), None),
            (Stop::Soft, Some(path.clone()))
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
        assert!(setup(Arc::clone(&hub), home.path().to_path_buf(), "a", None, None).is_none());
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
        let (stop, path) = stop_state(home.path(), Some("a"));
        assert!(matches!(
            next_after_wake(&rx, &p.hub, now, stop),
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
        assert!(!bg.halted(), "soft does not halt");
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
        match next_after_wake(&rx, &hub, now, Stop::None) {
            AfterWake::Input(PlainInput::Line(text)) => assert_eq!(text, paste, "whole"),
            _ => panic!("the line must come first"),
        }
        assert!(hub.ready(now), "the wake is still pending");
        assert!(matches!(
            next_after_wake(&rx, &hub, now, Stop::Soft),
            AfterWake::Stopped
        ));
        assert!(matches!(
            next_after_wake(&rx, &hub, now, Stop::Hard),
            AfterWake::Stopped
        ));
        let AfterWake::Turn(event) = next_after_wake(&rx, &hub, now, Stop::None) else {
            panic!("a turn")
        };
        assert_eq!(announce(&event), "[wake] background agent finished");
        assert!(matches!(
            next_after_wake(&rx, &hub, now, Stop::None),
            AfterWake::Nothing
        ));
        drop(tx);
        assert!(matches!(
            next_after_wake(&rx, &hub, now, Stop::None),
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
}
