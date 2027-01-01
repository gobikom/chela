//! chela#999 PR-1: the wake hub behind `--proactive`. A wake is a typed
//! reason to start a turn without a human line: a `Timer` the model set
//! with the bounded `wake_after` tool, or a background agent that finished
//! while the REPL was idle. The hub coalesces wakes, enforces a minimum gap
//! between wake turns, and is consulted only at the moment a wake is
//! consumed, after the STOP-file check (Invariant PROACTIVE-BOUNDED).
//! Every time-dependent method takes `now`, so tests need no sleep.

use std::collections::HashSet;
use std::io::Write;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use chela_context::ledger::LedgerDigest;

use crate::conversation::MailStatus;

/// The minimum time between two wake turns.
pub const MIN_WAKE_GAP: Duration = Duration::from_secs(30);
/// `wake_after` bounds: seconds and the number of pending timers.
pub const TIMER_MIN_SECS: u64 = 10;
pub const TIMER_MAX_SECS: u64 = 3600;
pub const MAX_TIMERS: usize = 8;
/// Pending sources kept before new ones are dropped (and counted).
const MAX_PENDING: usize = 16;
/// The longest kept timer label, in characters.
const LABEL_MAX: usize = 80;

/// Why a wake turn starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WakeSource {
    Timer {
        label: String,
    },
    BackgroundDone,
    /// chela#43 P2-c2a: eligible mail is waiting ([`MailTrigger`]).
    Mail,
    /// chela#43 P6-d: the ledger watch sweep reclaimed expired leases ([`LedgerTrigger`]).
    Ledger,
}

/// The coalesced wakes one turn consumes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WakeEvent {
    pub sources: Vec<WakeSource>,
    pub dropped: usize,
}

/// The kill-switch state read from the STOP files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    None,
    Soft,
    Hard,
}

/// chela#999 PR-4: the durable goal status (`goals.status`): `active`, `done` or
/// `blocked: <why>`. Anything else is corrupt and holds wakes (fail closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GoalState {
    Active,
    Done,
    Blocked(String),
}

/// The longest kept `blocked` reason, in characters.
pub const WHY_MAX: usize = 200;

/// The line a wake turn's message ends with (chela#999 PR-4).
pub const SELF_CHECK: &str = "Goal self-check: call the goal_status tool once in this turn with \
     status continue, done, or blocked (give why).";

impl GoalState {
    /// The `goals.status` text; [`parse_goal_state`] reads it back.
    #[must_use]
    pub fn as_stored(&self) -> String {
        match self {
            Self::Active => "active".to_string(),
            Self::Done => "done".to_string(),
            Self::Blocked(why) => format!("blocked: {why}"),
        }
    }
}

/// Exact `active`, exact `done`, or `blocked: <why>` with a clean why; else `None`.
#[must_use]
pub fn parse_goal_state(text: &str) -> Option<GoalState> {
    match text {
        "active" => Some(GoalState::Active),
        "done" => Some(GoalState::Done),
        _ => {
            let why = text.strip_prefix("blocked: ")?;
            (clean_why(why).as_deref() == Some(why)).then(|| GoalState::Blocked(why.to_string()))
        }
    }
}

/// One line: control, bidi, zero-width, soft-hyphen, annotation, tag and line/paragraph
/// separator characters become spaces, trimmed, cut to [`WHY_MAX`]; `None` if empty.
#[must_use]
pub fn clean_why(why: &str) -> Option<String> {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}')
            // chela#1095: also the Arabic letter mark, soft hyphen, Mongolian vowel separator,
            // interlinear annotation marks and the tag block.
            || matches!(c, '\u{061C}' | '\u{00AD}' | '\u{180E}' | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E007F}')
    };
    let line: String = why
        .chars()
        .map(|c| if hidden(c) { ' ' } else { c })
        .collect();
    let cut: String = line.trim().chars().take(WHY_MAX).collect();
    let cut = cut.trim_end();
    (!cut.is_empty()).then(|| cut.to_string())
}

/// chela#43 P6-d: one subscriber's accepted-offer count, close flag and the condition variable
/// `wait` blocks on; the hub keeps only a `Weak`, so a dropped subscriber is not kept alive.
struct SubInner {
    count: u64,
    closed: bool,
}

type SubState = (Mutex<SubInner>, Condvar);

/// The longest single `wait_timeout` slice, so `wait(Duration::MAX)` never overflows the
/// deadline computation (chela#43 P6-d d2 carry-in).
const SUB_WAIT_SLICE: Duration = Duration::from_secs(3_600);

/// chela#43 P6-d: a waitable subscription to [`WakeHub`] offers, for the ledger watch thread.
/// It never sees or changes the hub's `pending`, `take`, `last_wake` or `dropped`.
pub struct WakeSubscriber {
    state: Arc<SubState>,
    seen: u64,
}

/// chela#43 P6-d d2 carry-in: a cloneable handle that closes a subscriber, waking a blocked
/// [`WakeSubscriber::wait`] immediately (bounded stop+join, never the 300 s backoff), e.g. from
/// `LedgerWatch`'s `Drop`.
#[derive(Clone)]
pub struct WakeCloser {
    state: Arc<SubState>,
}

impl WakeCloser {
    /// Close the subscription; a blocked or later `wait` returns `false` at once. Idempotent.
    pub fn close(&self) {
        let (lock, signal) = &*self.state;
        let mut inner = lock.lock().unwrap_or_else(PoisonError::into_inner);
        inner.closed = true;
        signal.notify_all();
    }
}

impl WakeSubscriber {
    /// True when at least one offer was accepted since the last call (or since `subscribe`),
    /// else blocks up to `timeout` for one; false on timeout or once closed. A huge timeout
    /// (including `Duration::MAX`) is waited in bounded slices, never overflowing.
    pub fn wait(&mut self, timeout: Duration) -> bool {
        let (lock, signal) = &*self.state;
        let mut inner = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.closed {
            return false;
        }
        if inner.count != self.seen {
            self.seen = inner.count;
            return true;
        }
        let deadline = Instant::now().checked_add(timeout);
        loop {
            let slice = match deadline {
                Some(at) => at
                    .saturating_duration_since(Instant::now())
                    .min(SUB_WAIT_SLICE),
                None => SUB_WAIT_SLICE,
            };
            if slice.is_zero() {
                return false;
            }
            let (guard, _) = signal
                .wait_timeout(inner, slice)
                .unwrap_or_else(PoisonError::into_inner);
            inner = guard;
            if inner.closed {
                return false;
            }
            if inner.count != self.seen {
                self.seen = inner.count;
                return true;
            }
            if deadline.is_some_and(|at| Instant::now() >= at) {
                return false;
            }
        }
    }

    /// Close this subscription immediately (wakes a blocked `wait`).
    pub fn close(&mut self) {
        self.closer().close();
    }

    /// A handle that can close this subscription from another thread (the watch `Drop`).
    #[must_use]
    pub fn closer(&self) -> WakeCloser {
        WakeCloser {
            state: Arc::clone(&self.state),
        }
    }
}

/// Tells every live subscriber of an accepted offer, once the hub's lock is released.
fn bump_subscribers(subs: Vec<Arc<SubState>>) {
    for sub in subs {
        let mut inner = sub.0.lock().unwrap_or_else(PoisonError::into_inner);
        inner.count += 1;
        sub.1.notify_all();
    }
}

#[derive(Default)]
struct HubState {
    armed: bool,
    paused_until: Option<Instant>,
    timers: Vec<(Instant, String)>,
    pending: Vec<WakeSource>,
    dropped: usize,
    last_wake: Option<Instant>,
    subscribers: Vec<Weak<SubState>>,
}

/// The shared wake hub (REPL, wake thread, `wake_after` tool).
pub struct WakeHub {
    state: Mutex<HubState>,
    min_gap: Duration,
}

impl WakeHub {
    /// A disarmed hub; `arm` turns it on.
    #[must_use]
    pub fn new(min_gap: Duration) -> Self {
        Self {
            state: Mutex::new(HubState::default()),
            min_gap,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HubState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// chela#43 P6-d: a subscriber told about every accepted offer (a coalesced one too) and
    /// about `arm`/`disarm`/`pause` gate changes. The hub keeps only a weak reference, so
    /// dropping the subscriber removes it.
    #[must_use]
    pub fn subscribe(&self) -> WakeSubscriber {
        let state: Arc<SubState> = Arc::new((
            Mutex::new(SubInner {
                count: 0,
                closed: false,
            }),
            Condvar::new(),
        ));
        let mut hub = self.lock();
        hub.subscribers.retain(|sub| sub.strong_count() > 0);
        hub.subscribers.push(Arc::downgrade(&state));
        WakeSubscriber { state, seen: 0 }
    }

    /// Armed turns the hub on (subscribers see the gate change, never a wake).
    pub fn arm(&self) {
        let subs = {
            let mut state = self.lock();
            state.armed = true;
            live_subscribers(&mut state)
        };
        bump_subscribers(subs);
    }

    /// `/proactive off`: no further wakes this session; pending ones go.
    pub fn disarm(&self) -> usize {
        let (n, subs) = {
            let mut state = self.lock();
            state.armed = false;
            let n = clear_locked(&mut state);
            (n, live_subscribers(&mut state))
        };
        bump_subscribers(subs);
        n
    }

    pub fn pause(&self, now: Instant, dur: Duration) {
        let subs = {
            let mut state = self.lock();
            state.paused_until = now.checked_add(dur);
            live_subscribers(&mut state)
        };
        bump_subscribers(subs);
    }

    #[must_use]
    pub fn armed(&self) -> bool {
        self.lock().armed
    }

    /// True while a `pause` set on this hub still holds at `now`.
    #[must_use]
    pub fn paused(&self, now: Instant) -> bool {
        self.lock().paused_until.is_some_and(|until| now < until)
    }

    /// The `wake_after` tool. `Ok(pending timer count)`.
    pub fn set_timer(&self, now: Instant, secs: u64, label: &str) -> Result<usize, String> {
        let mut state = self.lock();
        if !state.armed {
            return Err("proactive mode is not armed in this session".to_string());
        }
        if !(TIMER_MIN_SECS..=TIMER_MAX_SECS).contains(&secs) {
            return Err(format!(
                "seconds must be between {TIMER_MIN_SECS} and {TIMER_MAX_SECS}, got {secs}"
            ));
        }
        if state.timers.len() >= MAX_TIMERS {
            return Err(format!("at most {MAX_TIMERS} wake timers may be pending"));
        }
        let due = now + Duration::from_secs(secs);
        state.timers.push((due, clean_label(label)));
        Ok(state.timers.len())
    }

    /// Add a wake reason. A second `BackgroundDone`, `Mail` or `Ledger` is not added twice;
    /// past `MAX_PENDING` the new source is dropped and counted. An accepted offer bumps each
    /// live subscriber. False when the hub dropped the source (pending full), so a caller that
    /// tracks "I offered" does not believe a wake is queued that is not.
    #[must_use]
    pub fn offer(&self, source: WakeSource) -> bool {
        let (accepted, subs) = {
            let mut state = self.lock();
            offer_locked(&mut state, source)
        };
        bump_subscribers(subs);
        accepted
    }

    /// Due timers move to pending; true when a wake may be taken now.
    pub fn ready(&self, now: Instant) -> bool {
        let (ready, subs) = {
            let mut state = self.lock();
            ready_locked(&mut state, now, self.min_gap)
        };
        bump_subscribers(subs);
        ready
    }

    /// Consume the pending wake. A STOP file keeps everything (removing the
    /// file resumes); otherwise, when `ready`, drain and stamp `last_wake`.
    #[must_use]
    pub fn take(&self, now: Instant, stop: &Stop) -> Option<WakeEvent> {
        if *stop != Stop::None {
            return None;
        }
        let (event, subs) = {
            let mut state = self.lock();
            let (ready, subs) = ready_locked(&mut state, now, self.min_gap);
            if !ready {
                (None, subs)
            } else {
                state.last_wake = Some(now);
                (
                    Some(WakeEvent {
                        sources: std::mem::take(&mut state.pending),
                        dropped: std::mem::take(&mut state.dropped),
                    }),
                    subs,
                )
            }
        };
        bump_subscribers(subs);
        event
    }

    /// Remove timers and pending sources (idle Ctrl-C). Returns how many.
    pub fn clear(&self) -> usize {
        clear_locked(&mut self.lock())
    }

    /// `/proactive status`.
    #[must_use]
    pub fn status(&self, now: Instant) -> String {
        let state = self.lock();
        let mode = if !state.armed {
            "off".to_string()
        } else {
            match state.paused_until {
                Some(until) if until > now => {
                    format!("paused {}s", until.duration_since(now).as_secs())
                }
                _ => "armed".to_string(),
            }
        };
        let last = state.last_wake.map_or_else(
            || "never".to_string(),
            |at| format!("{}s ago", now.saturating_duration_since(at).as_secs()),
        );
        format!(
            "[proactive] {mode} · {} timers pending · last wake {last} · {} dropped",
            state.timers.len(),
            state.dropped
        )
    }
}

/// Adds `source` when accepted (also a coalesced duplicate); returns whether it was accepted
/// and the live subscribers to bump after the hub's lock is released.
fn offer_locked(state: &mut HubState, source: WakeSource) -> (bool, Vec<Arc<SubState>>) {
    let once = matches!(
        source,
        WakeSource::BackgroundDone | WakeSource::Mail | WakeSource::Ledger
    );
    if once && state.pending.contains(&source) {
        return (true, live_subscribers(state));
    }
    if state.pending.len() >= MAX_PENDING {
        state.dropped += 1;
        return (false, Vec::new());
    }
    state.pending.push(source);
    (true, live_subscribers(state))
}

/// Drops dead subscriber entries and clones the live ones.
fn live_subscribers(state: &mut HubState) -> Vec<Arc<SubState>> {
    state.subscribers.retain(|sub| sub.strong_count() > 0);
    state.subscribers.iter().filter_map(Weak::upgrade).collect()
}

fn ready_locked(
    state: &mut HubState,
    now: Instant,
    min_gap: Duration,
) -> (bool, Vec<Arc<SubState>>) {
    let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut state.timers)
        .into_iter()
        .partition(|(at, _)| *at <= now);
    state.timers = later;
    let mut subs = Vec::new();
    for (_, label) in due {
        subs.extend(offer_locked(state, WakeSource::Timer { label }).1);
    }
    let paused = state.paused_until.is_some_and(|until| now < until);
    let gap_ok = state
        .last_wake
        .is_none_or(|at| now.saturating_duration_since(at) >= min_gap);
    (
        state.armed && !paused && !state.pending.is_empty() && gap_ok,
        subs,
    )
}

fn clear_locked(state: &mut HubState) -> usize {
    let count = state.timers.len() + state.pending.len();
    state.timers.clear();
    state.pending.clear();
    state.dropped = 0;
    count
}

/// Cut to `LABEL_MAX` characters, control characters removed.
#[must_use]
pub fn clean_label(label: &str) -> String {
    label
        .chars()
        .filter(|c| !c.is_control())
        .take(LABEL_MAX)
        .collect()
}

/// Prefix of the synthetic user prompt for a wake turn.
pub const WAKE_PROMPT_HEAD: &str = "[chela wake] ";

/// ONE user message naming every source of the wake.
#[must_use]
pub fn render(event: &WakeEvent) -> String {
    let parts: Vec<String> = event
        .sources
        .iter()
        .map(|source| match source {
            WakeSource::Timer { label } => format!("timer \"{label}\""),
            WakeSource::BackgroundDone => "background agent finished".to_string(),
            WakeSource::Mail => "mail pending".to_string(),
            WakeSource::Ledger => "ledger: expired leases were reclaimed".to_string(),
        })
        .collect();
    let mut text = format!(
        "{WAKE_PROMPT_HEAD}{} event(s): {}",
        parts.len(),
        parts.join("; ")
    );
    if event.dropped > 0 {
        text.push_str(&format!(" ({} more dropped)", event.dropped));
    }
    text
}

/// [`render`], plus the [`SELF_CHECK`] line when `self_check` (chela#999 PR-4).
#[must_use]
pub fn render_with(event: &WakeEvent, self_check: bool) -> String {
    let text = render(event);
    if self_check {
        format!("{text}\n{SELF_CHECK}")
    } else {
        text
    }
}

/// The `wake_source` value on `TaskStart`: `timer`, `background_done`, `mail`, `ledger`, or
/// those present joined with `+` in that order.
#[must_use]
pub fn source_tag(event: &WakeEvent) -> String {
    let has = |f: fn(&WakeSource) -> bool| event.sources.iter().any(f);
    let tags = [
        (has(|s| matches!(s, WakeSource::Timer { .. })), "timer"),
        (has(|s| *s == WakeSource::BackgroundDone), "background_done"),
        (has(|s| *s == WakeSource::Mail), "mail"),
        (has(|s| *s == WakeSource::Ledger), "ledger"),
    ];
    let on: Vec<&str> = tags.iter().filter(|t| t.0).map(|t| t.1).collect();
    if on.is_empty() {
        "timer".to_string()
    } else {
        on.join("+")
    }
}

/// The mail probe runs at most this often, and it is the shortest gap between two offers.
pub const MAIL_CHECK: Duration = Duration::from_secs(5);
/// The longest mail backoff.
pub const MAIL_BACKOFF_MAX: Duration = Duration::from_secs(300);

/// chela#43 P2-c2a: the mail level trigger (parent plan R2 F2-A). **Invariant I5-wake:** an
/// idle session with eligible pending mail is offered [`WakeSource::Mail`] within one backoff
/// period, and again while the backlog stays eligible (a level, never a watermark). After a
/// turn that acks nothing the interval doubles from 5 s to 300 s; any ack resets it. A
/// disabled session gets no offer. A fault (the kernel's [`MailStatus::fault`], or a probe
/// that fails here) pins the interval at 300 s but still offers when mail is eligible, so the
/// wake turn can clear it (A1); its clearing resets the backoff. No state offers more often
/// than every 5 s. A failing probe is logged once per transition and probed every 300 s.
#[derive(Debug)]
pub struct MailTrigger {
    backoff: Duration,
    next_offer: Option<Instant>,
    next_check: Option<Instant>,
    seen_turns: Option<u64>,
    seen_acks: Option<u64>,
    offered: bool,
    probe_failing: bool,
    was_faulted: bool,
}

impl Default for MailTrigger {
    fn default() -> Self {
        Self {
            backoff: MAIL_CHECK,
            next_offer: None,
            next_check: None,
            seen_turns: None,
            seen_acks: None,
            offered: false,
            probe_failing: false,
            was_faulted: false,
        }
    }
}

impl MailTrigger {
    /// One poll. `eligible` is asked only when the session is idle and an offer is due; it
    /// gets the published exclusion. True when `Mail` was offered to `hub`.
    pub fn poll<E: std::fmt::Display>(
        &mut self,
        now: Instant,
        status: &MailStatus,
        hub: &WakeHub,
        eligible: impl FnOnce(&HashSet<i64>) -> Result<bool, E>,
    ) -> bool {
        let ended = self.seen_turns.replace(status.turns_ended);
        let acked = self.seen_acks.replace(status.acks_total);
        if acked.is_some_and(|a| a != status.acks_total) {
            self.backoff = MAIL_CHECK;
            self.next_offer = Some(now + MAIL_CHECK);
            self.offered = false;
        } else if ended.is_some_and(|t| t != status.turns_ended)
            && std::mem::take(&mut self.offered)
        {
            self.next_offer = Some(now + self.backoff);
            self.backoff = (self.backoff * 2).min(MAIL_BACKOFF_MAX);
        }
        let faulted = status.fault.any() || self.probe_failing;
        if faulted {
            self.backoff = MAIL_BACKOFF_MAX;
            if !self.was_faulted {
                // #97 L2: a new fault also pushes an already-armed offer out to 300 s.
                let floor = now + MAIL_BACKOFF_MAX;
                self.next_offer = self.next_offer.map(|at| at.max(floor));
            }
        } else if std::mem::take(&mut self.was_faulted) {
            self.backoff = MAIL_CHECK;
            self.next_offer = self.next_offer.map(|at| at.min(now + MAIL_CHECK));
        }
        self.was_faulted = faulted;
        let due = |at: Option<Instant>| at.is_none_or(|at| now >= at);
        if status.disabled || !status.idle || !due(self.next_offer) || !due(self.next_check) {
            return false;
        }
        self.next_check = Some(now + MAIL_CHECK);
        match eligible(&status.excluded.iter().copied().collect()) {
            Err(error) => {
                if !std::mem::replace(&mut self.probe_failing, true) {
                    let _ = writeln!(
                        chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                        "[chela] mail probe failing: {error}"
                    );
                }
                self.next_check = Some(now + MAIL_BACKOFF_MAX);
                return false;
            }
            Ok(eligible) => {
                if std::mem::take(&mut self.probe_failing) {
                    let _ = writeln!(
                        chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                        "[chela] mail probe recovered"
                    );
                }
                if !eligible {
                    return false;
                }
            }
        }
        if !hub.offer(WakeSource::Mail) {
            // #97 L3: the hub dropped it (pending full): nothing is queued, so retry soon.
            self.next_offer = Some(now + MAIL_CHECK);
            return false;
        }
        self.offered = true;
        self.next_offer = Some(now + self.backoff);
        true
    }
}

/// chela#43 P6-d: the ledger watch trigger's bounds: at most 60 s between checks, at least
/// 5 s between checks (and so between sweeps).
pub const WATCH_MIN: Duration = Duration::from_secs(5);
pub const WATCH_MAX: Duration = Duration::from_secs(60);
/// The wait after a failed digest probe.
pub const WATCH_BACKOFF: Duration = Duration::from_secs(300);

const WATCH_MIN_MS: i64 = 5_000;
const WATCH_MAX_MS: i64 = 60_000;

/// What one [`LedgerTrigger::poll`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerAction {
    /// Reclaim expired leases now.
    Sweep,
    /// Check again after this long.
    Wait(Duration),
}

/// chela#43 P6-d: the ledger watch's pure trigger (Decision 2). It touches no hub and does no
/// IO itself: `poll` asks its probe for the read-only digest only when its next check is due,
/// answers [`TriggerAction::Sweep`] when any queue has an unreclaimed expired lease or the
/// digest is truncated, and otherwise waits until the earliest lease expiry of any queue,
/// clamped to [`WATCH_MIN`]..=[`WATCH_MAX`]. A probe error is logged once per transition and
/// backs off [`WATCH_BACKOFF`].
#[derive(Debug, Default)]
pub struct LedgerTrigger {
    next_check: Option<Instant>,
    /// Earliest instant the next probe may run after the last probe (the 5 s floor).
    floor: Option<Instant>,
    /// Set by a failed probe or a sweep that produced only failures; hub activity never
    /// shortens it (chela#43 P6-d fix round 1).
    backoff_until: Option<Instant>,
    probe_failing: bool,
}

impl LedgerTrigger {
    /// One poll at `now` (`now_ms` is the same instant in the ledger clock's ms). `probe` is
    /// called only when a check is due.
    pub fn poll<E: std::fmt::Display>(
        &mut self,
        now: Instant,
        now_ms: i64,
        probe: impl FnOnce() -> Result<LedgerDigest, E>,
    ) -> TriggerAction {
        self.poll_with_activity(now, now_ms, false, probe)
    }

    /// Back off the next check (the sweep-failure backoff; a successful probe clears it).
    /// Hub activity never shortens a backoff.
    pub fn back_off(&mut self, now: Instant, delay: Duration) {
        let until = now + delay;
        self.backoff_until = Some(until);
        self.next_check = Some(until);
    }

    /// [`poll`](Self::poll) with the hub-activity signal (chela#43 P6-d d2 carry-in): `true`
    /// forces an early re-check instead of waiting for the scheduled 60 s delay, never sooner
    /// than [`WATCH_MIN`] after the previous probe or than an active backoff (probe failure or
    /// a sweep that produced only failures); the probe still runs only when allowed.
    pub fn poll_with_activity<E: std::fmt::Display>(
        &mut self,
        now: Instant,
        now_ms: i64,
        hub_activity: bool,
        probe: impl FnOnce() -> Result<LedgerDigest, E>,
    ) -> TriggerAction {
        if hub_activity {
            let earliest = match (self.floor, self.backoff_until) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            if let Some(earliest) = earliest {
                if now < earliest {
                    // Pull the scheduled check up to the allowed instant, never before it.
                    self.next_check = Some(self.next_check.map_or(earliest, |at| at.min(earliest)));
                    return TriggerAction::Wait(earliest - now);
                }
            }
        } else if let Some(at) = self.next_check {
            if now < at {
                return TriggerAction::Wait(at - now);
            }
        }
        self.floor = Some(now + WATCH_MIN);
        match probe() {
            Err(error) => {
                if !std::mem::replace(&mut self.probe_failing, true) {
                    let _ = writeln!(
                        chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                        "[chela] ledger watch probe failing: {error}"
                    );
                }
                self.back_off(now, WATCH_BACKOFF);
                TriggerAction::Wait(WATCH_BACKOFF)
            }
            Ok(digest) => {
                if std::mem::take(&mut self.probe_failing) {
                    let _ = writeln!(
                        chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                        "[chela] ledger watch probe recovered"
                    );
                }
                self.backoff_until = None;
                let sweep = digest.truncated()
                    || digest.queues().iter().any(|q| q.expired_unreclaimed() > 0);
                let wait = next_wait(&digest, now_ms);
                self.next_check = Some(now + wait);
                if sweep {
                    TriggerAction::Sweep
                } else {
                    TriggerAction::Wait(wait)
                }
            }
        }
    }
}

/// The delay until the earliest lease expiry of any queue, clamped to `WATCH_MIN`..=`WATCH_MAX`;
/// `WATCH_MAX` when no queue has a lease expiry.
fn next_wait(digest: &LedgerDigest, now_ms: i64) -> Duration {
    let wait_ms = digest
        .queues()
        .iter()
        .filter_map(|q| q.earliest_lease_expiry_ms())
        .min()
        .map_or(WATCH_MAX_MS, |expiry_ms| {
            expiry_ms
                .saturating_sub(now_ms)
                .clamp(WATCH_MIN_MS, WATCH_MAX_MS)
        });
    Duration::from_millis(wait_ms.unsigned_abs())
}

/// `90`, `90s`, `5m`, `1h`; at most 24h.
#[must_use]
pub fn parse_dur(text: &str) -> Option<Duration> {
    let text = text.trim();
    let (digits, unit) = match text.char_indices().last()? {
        (i, 's') => (&text[..i], 1),
        (i, 'm') => (&text[..i], 60),
        (i, 'h') => (&text[..i], 3600),
        _ => (text, 1),
    };
    let secs = digits.parse::<u64>().ok()?.checked_mul(unit)?;
    (secs > 0 && secs <= 24 * 3600).then(|| Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_context::ledger::{self, DigestOpts, Ledger, LedgerClock, LedgerError, NewTask};

    /// chela#999 PR-4 (G9): only the three stored shapes parse; each round-trips.
    #[test]
    fn goal_state_parse_roundtrip() {
        for state in [
            GoalState::Active,
            GoalState::Done,
            GoalState::Blocked("ci is red".to_string()),
            GoalState::Blocked("x".repeat(WHY_MAX)),
        ] {
            assert_eq!(parse_goal_state(&state.as_stored()), Some(state));
        }
        let long = format!("blocked: {}", "x".repeat(WHY_MAX + 1));
        for bad in [
            "Done",
            "",
            "blocked:",
            "blocked: ",
            "blocked:  x",
            "blocked: a\nb",
            "active ",
            "x".repeat(300).as_str(),
            long.as_str(),
        ] {
            assert_eq!(parse_goal_state(bad), None, "{bad:?}");
        }
    }

    /// chela#1095 (AC-1095-6): format and tag characters are hidden, so a stored `blocked:` why
    /// cannot carry them; neighbours of the ranges are kept.
    #[test]
    fn clean_why_hides_format_and_tag_characters() {
        for c in [
            '\u{061C}',
            '\u{00AD}',
            '\u{180E}',
            '\u{FFF9}',
            '\u{FFFA}',
            '\u{FFFB}',
            '\u{E0000}',
            '\u{E0041}',
            '\u{E007F}',
        ] {
            assert_eq!(
                clean_why(&format!("a{c}b")),
                Some("a b".to_string()),
                "{c:?}"
            );
        }
        for c in ['\u{E0080}', '\u{FFF8}'] {
            assert_eq!(
                clean_why(&format!("a{c}b")),
                Some(format!("a{c}b")),
                "{c:?}"
            );
        }
        assert_eq!(parse_goal_state("blocked: a\u{ad}b"), None);
    }

    /// chela#999 PR-4 (G5): one line, trimmed, at most 200 characters, never empty.
    #[test]
    fn goal_state_clean_why() {
        assert_eq!(clean_why(" a\nb\t c "), Some("a b  c".to_string()));
        assert_eq!(clean_why(""), None);
        assert_eq!(clean_why(" \n\t "), None);
        // security R1: bidi overrides, isolates and zero-width characters cannot reorder or
        // hide the operator's hold line
        assert_eq!(
            clean_why("ci\u{202E}der\u{2066}x\u{200B}y\u{FEFF}\u{2028}z"),
            Some("ci der x y  z".to_string())
        );
        let long = clean_why(&"y".repeat(5000)).expect("cut");
        assert_eq!(long.chars().count(), WHY_MAX);
        let cleaned = clean_why(&format!("{}\nz", "w ".repeat(150))).expect("cut");
        assert_eq!(
            parse_goal_state(&format!("blocked: {cleaned}")),
            Some(GoalState::Blocked(cleaned))
        );
    }

    /// chela#999 PR-4 (AC7): only a wake turn's message carries the self-check line.
    #[test]
    fn render_with_self_check_line() {
        let event = WakeEvent {
            sources: vec![WakeSource::BackgroundDone],
            dropped: 0,
        };
        assert_eq!(render_with(&event, false), render(&event));
        assert_eq!(
            render_with(&event, true),
            format!("{}\n{SELF_CHECK}", render(&event))
        );
        assert!(!render(&event).contains("goal_status"));
    }

    fn armed() -> (WakeHub, Instant) {
        let hub = WakeHub::new(MIN_WAKE_GAP);
        hub.arm();
        (hub, Instant::now())
    }

    /// T1 (B1): two events in one poll become ONE take and ONE message.
    #[test]
    fn two_events_coalesce_into_one_wake() {
        let (hub, t0) = armed();
        hub.set_timer(t0, 10, "check build").expect("timer");
        let _ = hub.offer(WakeSource::BackgroundDone);
        let at = t0 + Duration::from_secs(10);
        let event = hub.take(at, &Stop::None).expect("one wake");
        assert_eq!(event.sources.len(), 2);
        assert_eq!(
            render(&event),
            "[chela wake] 2 event(s): background agent finished; timer \"check build\""
        );
        assert_eq!(source_tag(&event), "timer+background_done");
        assert!(hub.take(at, &Stop::None).is_none(), "drained");
    }

    /// T4 (B4): a storm inside one gap gives one event; drops are reported.
    #[test]
    fn storm_inside_gap_is_one_event_with_dropped_count() {
        let (hub, t0) = armed();
        for i in 0..100 {
            if i % 2 == 0 {
                let _ = hub.offer(WakeSource::BackgroundDone);
            } else {
                let _ = hub.offer(WakeSource::Timer {
                    label: format!("t{i}"),
                });
            }
        }
        let mut events = Vec::new();
        for s in [0, 10, 29] {
            if let Some(e) = hub.take(t0 + Duration::from_secs(s), &Stop::None) {
                events.push(e);
            }
        }
        assert_eq!(events.len(), 1, "one wake per gap");
        assert_eq!(events[0].sources.len(), 16);
        assert!(events[0].dropped > 0);
        assert!(render(&events[0]).ends_with(&format!("({} more dropped)", events[0].dropped)));
        assert_eq!(
            events[0]
                .sources
                .iter()
                .filter(|s| **s == WakeSource::BackgroundDone)
                .count(),
            1
        );
    }

    #[test]
    fn min_gap_holds_back_a_second_wake() {
        let (hub, t0) = armed();
        let _ = hub.offer(WakeSource::BackgroundDone);
        assert!(hub.take(t0, &Stop::None).is_some());
        let _ = hub.offer(WakeSource::BackgroundDone);
        assert!(!hub.ready(t0 + Duration::from_secs(29)));
        assert!(hub
            .take(t0 + Duration::from_secs(30), &Stop::None)
            .is_some());
    }

    /// T8/T28 hub part (B8, B28): STOP keeps the timer; removal resumes.
    #[test]
    fn stop_keeps_wakes_and_removal_resumes() {
        let (hub, t0) = armed();
        hub.set_timer(t0, 10, "x").expect("timer");
        let due = t0 + Duration::from_secs(10);
        assert!(hub.take(due, &Stop::Soft).is_none());
        assert!(hub.take(due, &Stop::Hard).is_none());
        let event = hub.take(due, &Stop::None).expect("kept timer fires");
        assert_eq!(source_tag(&event), "timer");
    }

    /// T9 hub part (B9): an unarmed hub refuses timers and never wakes.
    #[test]
    fn unarmed_hub_refuses_timers() {
        let hub = WakeHub::new(MIN_WAKE_GAP);
        let t0 = Instant::now();
        assert!(hub
            .set_timer(t0, 60, "x")
            .unwrap_err()
            .contains("not armed"));
        let _ = hub.offer(WakeSource::BackgroundDone);
        assert!(hub.take(t0, &Stop::None).is_none());
    }

    #[test]
    fn timer_bounds_and_label_cleaning() {
        let (hub, t0) = armed();
        assert!(hub.set_timer(t0, 9, "x").is_err());
        assert!(hub.set_timer(t0, 3601, "x").is_err());
        assert_eq!(hub.set_timer(t0, 10, "a\u{7}b\nc"), Ok(1));
        for n in 2..=MAX_TIMERS {
            assert_eq!(hub.set_timer(t0, 3600, "y"), Ok(n));
        }
        assert!(hub
            .set_timer(t0, 60, "z")
            .unwrap_err()
            .contains("at most 8"));
        let event = hub
            .take(t0 + Duration::from_secs(10), &Stop::None)
            .expect("due");
        assert_eq!(
            event.sources,
            vec![WakeSource::Timer {
                label: "abc".into()
            }]
        );
        assert_eq!(clean_label(&"é".repeat(200)).chars().count(), LABEL_MAX);
    }

    /// T15 hub part (B15): clear removes timers and pending; no wake after.
    #[test]
    fn clear_and_disarm_and_pause() {
        let (hub, t0) = armed();
        hub.set_timer(t0, 10, "x").expect("timer");
        let _ = hub.offer(WakeSource::BackgroundDone);
        assert_eq!(hub.clear(), 2);
        assert!(hub
            .take(t0 + Duration::from_secs(60), &Stop::None)
            .is_none());
        let _ = hub.offer(WakeSource::BackgroundDone);
        hub.pause(t0, Duration::from_secs(600));
        assert!(!hub.ready(t0 + Duration::from_secs(599)));
        assert!(hub.status(t0).contains("paused 600s"));
        assert!(hub.ready(t0 + Duration::from_secs(600)));
        assert_eq!(hub.disarm(), 1);
        assert!(!hub.armed());
        assert!(hub.status(t0).starts_with("[proactive] off"));
    }

    #[test]
    fn parse_dur_forms() {
        assert_eq!(parse_dur("90"), Some(Duration::from_secs(90)));
        assert_eq!(parse_dur("90s"), Some(Duration::from_secs(90)));
        assert_eq!(parse_dur("5m"), Some(Duration::from_secs(300)));
        assert_eq!(parse_dur("1h"), Some(Duration::from_secs(3600)));
        assert_eq!(parse_dur("24h"), Some(Duration::from_secs(86400)));
        for bad in ["", "25h", "0", "m", "-5m", "5x", "1.5h"] {
            assert_eq!(parse_dur(bad), None, "{bad}");
        }
    }

    /// The trigger alone on a fake clock (250 ms ticks): a turn runs after every offer and
    /// ends acking `acks(k)` for the k-th offer. Returns the offer times in seconds.
    fn drive(status: &mut MailStatus, secs: u64, acks: impl Fn(usize) -> u32) -> Vec<f64> {
        let (hub, t0) = armed();
        let mut trig = MailTrigger::default();
        let mut at = Vec::new();
        for tick in 0..secs * 4 {
            let now = t0 + Duration::from_millis(250 * tick);
            if trig.poll(now, status, &hub, yes) {
                at.push((250 * tick) as f64 / 1000.0);
                status.turns_ended += 1;
                status.acks_this_turn = acks(at.len());
                status.acks_total += u64::from(status.acks_this_turn);
                assert!(!trig.poll(now, status, &hub, yes), "the turn end is seen");
            }
        }
        at
    }

    fn yes(_: &HashSet<i64>) -> Result<bool, std::convert::Infallible> {
        Ok(true)
    }

    fn idle() -> MailStatus {
        MailStatus {
            idle: true,
            ..MailStatus::default()
        }
    }

    /// I5-wake: wake turns that ack nothing double the interval from 5 s up to 300 s; an ack
    /// resets it to 5 s.
    #[test]
    fn backoff_doubles_to_300_and_resets_on_ack() {
        let at = drive(&mut idle(), 1_200, |_| 0);
        let gaps: Vec<f64> = at.windows(2).map(|w| w[1] - w[0]).collect();
        assert_eq!(
            gaps[..8],
            [5.0, 10.0, 20.0, 40.0, 80.0, 160.0, 300.0, 300.0]
        );
        let at = drive(&mut idle(), 200, |k| u32::from(k == 4));
        let gaps: Vec<f64> = at.windows(2).map(|w| w[1] - w[0]).collect();
        assert_eq!(gaps[..6], [5.0, 10.0, 20.0, 5.0, 5.0, 10.0]);
    }

    /// B27 (persistent DB error): every wake turn fails to ack; over 30 simulated minutes the
    /// trigger offers at most 12 times and probes at most every 5 s.
    #[test]
    fn persistent_db_error_at_most_12_offers_in_30_min() {
        let at = drive(&mut idle(), 1_800, |_| 0);
        assert!(at.len() <= 12, "{at:?}");
        let (hub, t0) = armed();
        let (mut trig, mut probes, st) = (MailTrigger::default(), 0, idle());
        for tick in 0..1_800 * 4 {
            let now = t0 + Duration::from_millis(250 * tick);
            trig.poll(now, &st, &hub, |_| {
                probes += 1;
                Ok::<_, std::convert::Infallible>(false)
            });
        }
        assert_eq!(probes, 1_800 / 5);
    }

    /// A1: the reset follows `acks_total`, so an archive turn that zeroes `acks_this_turn`
    /// before the poll cannot hide an ack (two turn ends, the second with no acks).
    #[test]
    fn ack_hidden_by_archive_turn_still_resets() {
        let (hub, t0) = armed();
        let (mut trig, mut st, mut at) = (MailTrigger::default(), idle(), Vec::new());
        for s in 0..200 {
            if trig.poll(t0 + Duration::from_secs(s), &st, &hub, yes) {
                at.push(s);
                st.turns_ended += 2;
                st.acks_total += u64::from(at.len() == 4);
            }
        }
        assert_eq!(at[..5], [0, 6, 17, 38, 44]);
    }

    /// A disabled session or a running turn gets no offer (the probe is not even asked).
    #[test]
    fn disabled_stops_offers() {
        let (hub, t0) = armed();
        let mut trig = MailTrigger::default();
        let disabled = MailStatus {
            disabled: true,
            ..idle()
        };
        for (k, st) in [disabled, MailStatus::default()].iter().enumerate() {
            for s in 0..600 {
                let now = t0 + Duration::from_secs(600 * k as u64 + s);
                let never =
                    |_: &HashSet<i64>| -> Result<bool, std::convert::Infallible> { unreachable!() };
                assert!(!trig.poll(now, st, &hub, never));
            }
        }
        assert!(trig.poll(t0 + Duration::from_secs(1_200), &idle(), &hub, yes));
    }

    /// Offer times (whole seconds) over `secs` while `status_at(s)` holds; every offer's turn
    /// ends at once acking nothing; `probe(s)` answers the probe.
    fn offers(
        secs: u64,
        status_at: impl Fn(u64) -> MailStatus,
        probe: impl Fn(u64) -> Result<bool, String>,
    ) -> (MailTrigger, Vec<u64>) {
        let (hub, t0) = armed();
        let (mut trig, mut at, mut ended) = (MailTrigger::default(), Vec::new(), 0);
        for s in 0..secs {
            let now = t0 + Duration::from_secs(s);
            let st = |ended| MailStatus {
                turns_ended: ended,
                ..status_at(s)
            };
            if trig.poll(now, &st(ended), &hub, |_| probe(s)) {
                at.push(s);
                ended += 1;
                assert!(!trig.poll(now, &st(ended), &hub, |_| probe(s)));
            }
        }
        (trig, at)
    }

    /// A1 (I5-wake): a fault pins the interval at 300 s but still offers eligible mail, so the
    /// wake turn can clear it; its clearing resets the backoff to 5 s. Mutation r1 reds this.
    #[test]
    fn fault_offers_every_300_and_recovery_resets() {
        let faulted = |s| MailStatus {
            fault: crate::conversation::MailFaults {
                pull: s < 700,
                clock: s < 400,
            },
            ..idle()
        };
        let (_, at) = offers(721, faulted, |_| Ok(true));
        assert_eq!(at, [0, 300, 600, 705, 710, 720]);
    }

    /// A1: a probe error is a poller fault: logged once per transition (the error text is
    /// formatted once), probed every 300 s, and when it reads again it offers and the backoff
    /// resets. Mutation r2 (an error as "not eligible", no fault) reds this.
    #[test]
    fn probe_error_sets_fault_and_logs_once() {
        let logged = std::cell::Cell::new(0);
        struct Boom<'a>(&'a std::cell::Cell<u32>);
        impl std::fmt::Display for Boom<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.set(self.0.get() + 1);
                f.write_str("boom")
            }
        }
        let (hub, t0) = armed();
        let (mut trig, mut probes) = (MailTrigger::default(), 0);
        for s in 0..900 {
            let now = t0 + Duration::from_secs(s);
            assert!(!trig.poll(now, &idle(), &hub, |_| {
                probes += 1;
                Err::<bool, _>(Boom(&logged))
            }));
        }
        assert_eq!((probes, logged.get(), trig.probe_failing), (3, 1, true));
        let (_, at) = offers(
            1_000,
            |_| idle(),
            |s| if s < 900 { Err("x".into()) } else { Ok(true) },
        );
        assert_eq!(at[..3], [900, 905, 910]);
    }

    /// #97 L2: a fault that begins while an offer is armed (5 s out) pushes it to 300 s.
    #[test]
    fn new_fault_pushes_armed_offer_to_300() {
        let faulted = |s| MailStatus {
            fault: crate::conversation::MailFaults {
                pull: s >= 2,
                clock: false,
            },
            ..idle()
        };
        let (_, at) = offers(700, faulted, |_| Ok(true));
        assert_eq!(at, [0, 302, 602]);
    }

    /// #97 L3: when the hub drops the offer (pending full) the trigger does not mark it
    /// offered, and retries within 5 s once the hub has room.
    #[test]
    fn dropped_offer_is_not_marked_offered() {
        let (hub, t0) = armed();
        for k in 0..MAX_PENDING {
            let _ = hub.offer(WakeSource::Timer {
                label: k.to_string(),
            });
        }
        let mut trig = MailTrigger::default();
        assert!(!trig.poll(t0, &idle(), &hub, yes));
        assert!(!trig.offered, "the hub dropped it");
        assert_eq!(hub.take(t0, &Stop::None).map(|e| e.dropped), Some(1));
        assert!(!trig.poll(t0 + Duration::from_secs(4), &idle(), &hub, yes));
        assert!(trig.poll(t0 + Duration::from_secs(5), &idle(), &hub, yes));
        assert!(trig.offered);
    }

    /// `Mail` coalesces like `BackgroundDone` and has its own render and tag.
    #[test]
    fn mail_source_coalesces_renders_and_tags() {
        let (hub, t0) = armed();
        let _ = hub.offer(WakeSource::Mail);
        let _ = hub.offer(WakeSource::Mail);
        let _ = hub.offer(WakeSource::BackgroundDone);
        let event = hub.take(t0, &Stop::None).expect("wake");
        assert_eq!(event.sources.len(), 2);
        assert_eq!(source_tag(&event), "background_done+mail");
        assert_eq!(
            render(&event),
            "[chela wake] 2 event(s): mail pending; background agent finished"
        );
    }

    // ---- chela#43 P6-d d1: subscriber fan-out, the Ledger source, the pure LedgerTrigger ----

    /// T8: a subscriber's wait returns true after an accepted offer, including a coalesced
    /// one, and false when nothing happened; it also wakes on a timer offer from `ready`.
    #[test]
    fn t8_subscriber_wakes_on_offer_and_coalesced_offer() {
        let (hub, t0) = armed();
        let mut sub = hub.subscribe();
        assert!(!sub.wait(Duration::ZERO), "nothing offered yet");
        let _ = hub.offer(WakeSource::Mail);
        assert!(sub.wait(Duration::ZERO), "an offer wakes the subscriber");
        assert!(!sub.wait(Duration::ZERO), "an activity is reported once");
        let _ = hub.offer(WakeSource::Mail);
        assert!(sub.wait(Duration::ZERO), "a coalesced offer still bumps");
        assert_eq!(
            hub.take(t0, &Stop::None).expect("pending").sources,
            [WakeSource::Mail]
        );

        // A due timer offered by `ready` bumps as well (fresh hub, no gap stamped yet).
        let (hub, t0) = armed();
        let mut sub = hub.subscribe();
        hub.set_timer(t0, 10, "due").expect("timer");
        assert!(!hub.ready(t0), "not due yet");
        assert!(!sub.wait(Duration::ZERO), "no activity while not due");
        assert!(hub.ready(t0 + Duration::from_secs(10)), "timer due");
        assert!(
            sub.wait(Duration::ZERO),
            "a due timer offered by ready bumps"
        );

        // A blocked wait is released by another thread's offer.
        let hub = Arc::new(WakeHub::new(MIN_WAKE_GAP));
        let mut sub = hub.subscribe();
        let producer = Arc::clone(&hub);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            let _ = producer.offer(WakeSource::Mail);
        });
        assert!(sub.wait(Duration::from_secs(5)), "waits for the offer");
        handle.join().unwrap();
    }

    /// T9: subscribers never affect `take`, `ready`, pending, dropped or the minimum gap.
    #[test]
    fn t9_subscribers_never_change_take_pending_or_gap() {
        type Trace = (Vec<Option<WakeEvent>>, Vec<bool>, Vec<String>, Vec<bool>);
        let run = |with_subs: usize| -> Trace {
            let (hub, t0) = armed();
            let mut subs: Vec<WakeSubscriber> = (0..with_subs).map(|_| hub.subscribe()).collect();
            let mut events = Vec::new();
            let mut readies = Vec::new();
            let mut statuses = Vec::new();
            let mut bumps = Vec::new();
            let _ = hub.offer(WakeSource::BackgroundDone);
            let _ = hub.offer(WakeSource::BackgroundDone);
            let _ = hub.offer(WakeSource::Mail);
            hub.set_timer(t0, 10, "a").unwrap();
            hub.set_timer(t0, 20, "b").unwrap();
            for secs in [0u64, 5, 10, 29, 30, 44, 45, 60] {
                let at = t0 + Duration::from_secs(secs);
                readies.push(hub.ready(at));
                events.push(hub.take(at, &Stop::None));
                statuses.push(hub.status(at));
                if !subs.is_empty() {
                    bumps.push(subs.iter_mut().any(|s| s.wait(Duration::ZERO)));
                }
            }
            for i in 0..40 {
                let _ = hub.offer(WakeSource::Timer {
                    label: format!("t{i}"),
                });
                let _ = hub.offer(WakeSource::Mail);
            }
            statuses.push(hub.status(t0 + Duration::from_secs(61)));
            (events, readies, statuses, bumps)
        };
        let (events_a, readies_a, statuses_a, bumps_a) = run(0);
        let (events_b, readies_b, statuses_b, bumps_b) = run(8);
        assert!(bumps_a.is_empty());
        assert!(
            bumps_b.iter().any(|b| *b),
            "subscribers saw offers: {bumps_b:?}"
        );
        assert_eq!(events_b, events_a, "take is unchanged by subscribers");
        assert_eq!(readies_b, readies_a, "ready is unchanged by subscribers");
        assert_eq!(
            statuses_b, statuses_a,
            "pending/dropped/timers are unchanged"
        );
    }

    /// T10: dropping a subscriber removes it from the hub and keeps no strong reference alive.
    #[test]
    fn t10_dropped_subscriber_is_pruned_and_not_kept_alive() {
        let hub = WakeHub::new(MIN_WAKE_GAP);
        let sub = hub.subscribe();
        let weak = Arc::downgrade(&sub.state);
        assert_eq!(hub.lock().subscribers.len(), 1);
        drop(sub);
        assert!(
            weak.upgrade().is_none(),
            "the hub keeps no strong reference"
        );
        let other = hub.subscribe();
        assert_eq!(hub.lock().subscribers.len(), 1, "dead subscriber pruned");
        drop(other);
        let _ = hub.offer(WakeSource::Mail);
        assert!(
            hub.lock().subscribers.is_empty(),
            "no dead entry survives an offer"
        );
    }

    /// T11: `Ledger` coalesces like `Mail`, has its own render line and source tag.
    #[test]
    fn t11_ledger_source_coalesces_renders_and_tags() {
        let (hub, t0) = armed();
        let _ = hub.offer(WakeSource::Ledger);
        let _ = hub.offer(WakeSource::Ledger);
        let _ = hub.offer(WakeSource::Mail);
        let _ = hub.offer(WakeSource::BackgroundDone);
        let event = hub.take(t0, &Stop::None).expect("wake");
        assert_eq!(
            event.sources,
            [
                WakeSource::Ledger,
                WakeSource::Mail,
                WakeSource::BackgroundDone
            ]
        );
        assert_eq!(source_tag(&event), "background_done+mail+ledger");
        assert_eq!(
            render(&event),
            "[chela wake] 3 event(s): ledger: expired leases were reclaimed; mail pending; background agent finished"
        );
    }

    struct FixedClock(i64);

    impl LedgerClock for FixedClock {
        fn now_ms(&self) -> Result<i64, LedgerError> {
            Ok(self.0)
        }
    }

    /// A temp ledger database for digest probes, canonical cwd is the temp dir itself.
    struct LedgerDb {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
        cwd: String,
    }

    impl LedgerDb {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let cwd = std::fs::canonicalize(dir.path())
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let path = dir.path().join("sessions.db");
            let db = rusqlite::Connection::open(&path).unwrap();
            chela_context::store::ensure_schema(&db).unwrap();
            Self {
                _dir: dir,
                path,
                cwd,
            }
        }

        fn conn(&self) -> rusqlite::Connection {
            rusqlite::Connection::open(&self.path).unwrap()
        }

        /// One task in `queue`, leased at `at_ms` for `ttl_ms` (expires at at_ms + ttl_ms).
        fn lease(&self, queue: &str, at_ms: i64, ttl_ms: i64) {
            let mut db = self.conn();
            let clock = FixedClock(at_ms);
            let mut ledger = Ledger::new(&mut db, &clock);
            let t = NewTask {
                cwd: self.cwd.clone(),
                queue: queue.to_string(),
                dedupe_key: None,
                batch_id: None,
                spec_json: "{}".into(),
                max_attempts: 3,
            };
            ledger.submit(&t, "test").unwrap();
            ledger
                .lease_next(&self.cwd, queue, "w", ttl_ms)
                .unwrap()
                .unwrap();
        }

        fn digest(&self, now_ms: i64, max_queues: usize) -> LedgerDigest {
            let db = self.conn();
            let canon = ledger::canonical_cwd(std::path::Path::new(&self.cwd)).unwrap();
            let mut opts = DigestOpts::new(now_ms);
            opts.max_queues = max_queues;
            ledger::digest(&db, &canon, &opts).unwrap()
        }
    }

    /// T12: the next check is min(earliest expiry, 60 s) with a 5 s floor; the probe is not
    /// called before it is due; a probe error backs off 300 s and logs once per transition.
    #[test]
    fn t12_ledger_trigger_schedule_and_backoff() {
        use TriggerAction::{Sweep, Wait};
        let t0 = Instant::now();
        let dir = LedgerDb::new();
        dir.lease("q", 1_000, 20_000); // expires at 21_000 ms
        let mut trig = LedgerTrigger::default();
        let mut calls = 0u32;
        let a = trig.poll(t0, 1_000, || {
            calls += 1;
            Ok::<_, String>(dir.digest(1_000, 16))
        });
        assert_eq!(a, Wait(Duration::from_secs(20)));
        assert_eq!(calls, 1);
        let a = trig.poll(t0 + Duration::from_secs(19), 20_000, || {
            calls += 1;
            Ok::<_, String>(dir.digest(20_000, 16))
        });
        assert_eq!(a, Wait(Duration::from_secs(1)), "not due: time remaining");
        assert_eq!(calls, 1, "not due: not probed");
        let a = trig.poll(t0 + Duration::from_secs(20), 21_000, || {
            calls += 1;
            Ok::<_, String>(dir.digest(21_000, 16))
        });
        assert_eq!(a, Sweep, "expired at the exact expiry");
        assert_eq!(calls, 2);
        let a = trig.poll(t0 + Duration::from_secs(21), 21_000, || {
            calls += 1;
            Ok::<_, String>(dir.digest(21_000, 16))
        });
        assert_eq!(
            a,
            Wait(Duration::from_secs(4)),
            "at least 5 s between sweeps"
        );

        let soon = LedgerDb::new();
        soon.lease("q", 1_000, 1_000); // expires at 2_000 ms, 1 s away
        let mut soon_trig = LedgerTrigger::default();
        assert_eq!(
            soon_trig.poll(t0, 1_000, || Ok::<_, String>(soon.digest(1_000, 16))),
            Wait(Duration::from_secs(5)),
            "an expiry under 5 s away is floored to 5 s"
        );
        let far = LedgerDb::new();
        far.lease("q", 1_000, 120_000); // expires at 121_000 ms
        let mut far_trig = LedgerTrigger::default();
        assert_eq!(
            far_trig.poll(t0, 1_000, || Ok::<_, String>(far.digest(1_000, 16))),
            Wait(Duration::from_secs(60)),
            "a far expiry is capped at 60 s"
        );
        let empty = LedgerDb::new();
        let mut empty_trig = LedgerTrigger::default();
        assert_eq!(
            empty_trig.poll(t0, 1_000, || Ok::<_, String>(empty.digest(1_000, 16))),
            Wait(Duration::from_secs(60)),
            "nothing to wait for is the 60 s cap"
        );

        struct Boom<'a>(&'a std::cell::Cell<u32>);
        impl std::fmt::Display for Boom<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.set(self.0.get() + 1);
                f.write_str("boom")
            }
        }
        let logged = std::cell::Cell::new(0);
        let mut err_trig = LedgerTrigger::default();
        let mut err_calls = 0u32;
        let a = err_trig.poll(t0, 1_000, || {
            err_calls += 1;
            Err::<LedgerDigest, _>(Boom(&logged))
        });
        assert_eq!(a, Wait(Duration::from_secs(300)));
        assert_eq!((err_calls, logged.get()), (1, 1), "first failure logs once");
        let a = err_trig.poll(t0 + Duration::from_secs(299), 1_000, || {
            err_calls += 1;
            Err::<LedgerDigest, _>(Boom(&logged))
        });
        assert_eq!(a, Wait(Duration::from_secs(1)));
        assert_eq!(
            (err_calls, logged.get()),
            (1, 1),
            "not due: no probe or log"
        );
        let a = err_trig.poll(t0 + Duration::from_secs(300), 1_000, || {
            err_calls += 1;
            Err::<LedgerDigest, _>(Boom(&logged))
        });
        assert_eq!(a, Wait(Duration::from_secs(300)));
        assert_eq!(
            (err_calls, logged.get()),
            (2, 1),
            "same failure: no second log"
        );
        let a = err_trig.poll(t0 + Duration::from_secs(600), 1_000, || {
            err_calls += 1;
            Ok::<_, Boom<'_>>(empty.digest(1_000, 16))
        });
        assert_eq!(a, Wait(Duration::from_secs(60)), "recovery resets the wait");
        let a = err_trig.poll(t0 + Duration::from_secs(660), 1_000, || {
            err_calls += 1;
            Err::<LedgerDigest, _>(Boom(&logged))
        });
        assert_eq!(a, Wait(Duration::from_secs(300)));
        assert_eq!(
            (err_calls, logged.get()),
            (4, 2),
            "logs once per failing transition"
        );
    }

    /// T17 (d2 carry-in): a closer wakes a blocked subscriber immediately (bounded stop, never
    /// the full wait), `wait(Duration::MAX)` never overflows, and a closed subscriber stays
    /// closed; a huge wait still reports an offer.
    #[test]
    fn t17_subscriber_close_wakes_blocked_wait_and_max_timeout_is_safe() {
        let (hub, _) = armed();
        let mut sub = hub.subscribe();
        let mut max_sub = hub.subscribe();
        let closer = max_sub.closer();
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let start = Instant::now();
            let got = max_sub.wait(Duration::MAX);
            let _ = tx.send((got, start.elapsed()));
        });
        std::thread::sleep(Duration::from_millis(30));
        closer.close();
        let (got, elapsed) = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the closer woke the blocked wait");
        assert!(!got, "a closed wait returns false");
        assert!(
            elapsed < Duration::from_secs(1),
            "bounded stop: {elapsed:?}"
        );
        waiter.join().unwrap();
        assert!(
            !sub.wait(Duration::from_secs(5)),
            "closing one subscriber leaves others alone, and ones never offered wait"
        );
        sub.close();
        assert!(
            !sub.wait(Duration::ZERO),
            "a closed subscriber stays closed"
        );

        let (hub2, _) = armed();
        let mut offered = hub2.subscribe();
        let (tx2, rx2) = std::sync::mpsc::channel();
        let waiter2 = std::thread::spawn(move || {
            let got = offered.wait(Duration::MAX);
            let _ = tx2.send(got);
        });
        std::thread::sleep(Duration::from_millis(20));
        let _ = hub2.offer(WakeSource::Mail);
        assert!(
            rx2.recv_timeout(Duration::from_secs(2))
                .expect("an offer wakes a huge wait"),
            "wait(Duration::MAX) reports the offer"
        );
        waiter2.join().unwrap();
    }

    /// T18 (d2 carry-in): hub activity forces an early re-check instead of the scheduled 60 s
    /// wait, still respecting the 5 s floor between probes; the next scheduled check probes at
    /// the floor without another activity signal.
    #[test]
    fn t18_ledger_trigger_hub_activity_forces_early_recheck() {
        use TriggerAction::Wait;
        let t0 = Instant::now();
        let empty = LedgerDb::new();
        let dir = LedgerDb::new();
        dir.lease("q", 1_000, 10_000); // expires at 11_000 ms
        let mut trig = LedgerTrigger::default();
        let mut calls = 0u32;
        let a = trig.poll(t0, 1_000, || {
            calls += 1;
            Ok::<_, String>(empty.digest(1_000, 16))
        });
        assert_eq!(a, Wait(Duration::from_secs(60)));
        assert_eq!(calls, 1);
        // A new lease arrives; hub activity pulls the next check to the floor, not 60 s out.
        let a = trig.poll_with_activity(t0 + Duration::from_secs(1), 1_000, true, || {
            calls += 1;
            Ok::<_, String>(dir.digest(1_000, 16))
        });
        assert_eq!(a, Wait(Duration::from_secs(4)), "pulled to the floor");
        assert_eq!(calls, 1, "the floor holds: no probe yet");
        let a = trig.poll(t0 + Duration::from_secs(5), 5_000, || {
            calls += 1;
            Ok::<_, String>(dir.digest(5_000, 16))
        });
        assert_eq!(
            a,
            Wait(Duration::from_secs(6)),
            "expiry at 11 000 ms is 6 s away"
        );
        assert_eq!(calls, 2);
        // Once the floor has passed, activity forces a probe before the scheduled check.
        let a = trig.poll_with_activity(t0 + Duration::from_secs(10), 10_000, true, || {
            calls += 1;
            Ok::<_, String>(dir.digest(10_000, 16))
        });
        assert_eq!(
            a,
            Wait(Duration::from_secs(5)),
            "1 s left is floored to 5 s"
        );
        assert_eq!(calls, 3, "activity forced the probe");
    }

    /// T19 (fix round 1, R1 finding 1 + L2 + M2): hub activity never shortens a probe-error
    /// backoff at +1 s or +6 s, the probe runs again only once it expires, and a sweep's
    /// `back_off` is respected the same way.
    #[test]
    fn t19_ledger_trigger_activity_never_overrides_a_backoff() {
        use TriggerAction::Wait;
        let t0 = Instant::now();
        let empty = LedgerDb::new();
        let mut trig = LedgerTrigger::default();
        let mut calls = 0u32;
        let a = trig.poll(t0, 1_000, || {
            calls += 1;
            Err::<LedgerDigest, _>("down")
        });
        assert_eq!(a, Wait(Duration::from_secs(300)));
        assert_eq!(calls, 1);
        let a = trig.poll_with_activity(t0 + Duration::from_secs(1), 1_000, true, || {
            calls += 1;
            Ok::<_, &str>(empty.digest(1_000, 16))
        });
        assert_eq!(
            a,
            Wait(Duration::from_secs(299)),
            "activity at +1 s waits the backoff"
        );
        assert_eq!(calls, 1, "no probe inside the backoff");
        let a = trig.poll_with_activity(t0 + Duration::from_secs(6), 1_000, true, || {
            calls += 1;
            Ok::<_, &str>(empty.digest(1_000, 16))
        });
        assert_eq!(
            a,
            Wait(Duration::from_secs(294)),
            "activity at +6 s still waits"
        );
        assert_eq!(calls, 1);
        let a = trig.poll_with_activity(t0 + Duration::from_secs(300), 1_000, true, || {
            calls += 1;
            Ok::<_, &str>(empty.digest(1_000, 16))
        });
        assert_eq!(
            a,
            Wait(Duration::from_secs(60)),
            "the backoff expired and the probe ran"
        );
        assert_eq!(calls, 2);

        let mut sweep_trig = LedgerTrigger::default();
        let a = sweep_trig.poll(t0, 1_000, || {
            calls += 1;
            Ok::<_, &str>(empty.digest(1_000, 16))
        });
        assert_eq!(a, Wait(Duration::from_secs(60)));
        sweep_trig.back_off(t0 + Duration::from_secs(1), WATCH_BACKOFF);
        let before = calls;
        let a = sweep_trig.poll_with_activity(t0 + Duration::from_secs(6), 6_000, true, || {
            calls += 1;
            Ok::<_, &str>(empty.digest(6_000, 16))
        });
        assert_eq!(
            a,
            Wait(Duration::from_secs(295)),
            "activity cannot shorten the sweep backoff"
        );
        assert_eq!(calls, before, "no probe during the sweep backoff");
        let a = sweep_trig.poll_with_activity(t0 + Duration::from_secs(301), 301_000, true, || {
            calls += 1;
            Ok::<_, &str>(empty.digest(301_000, 16))
        });
        assert_eq!(
            a,
            Wait(Duration::from_secs(60)),
            "the sweep backoff expired"
        );
        assert_eq!(calls, before + 1);
    }

    /// T13: the trigger sweeps iff any queue has an unreclaimed expired lease or the digest
    /// is truncated; otherwise it only waits.
    #[test]
    fn t13_ledger_trigger_sweeps_on_expired_or_truncated() {
        use TriggerAction::{Sweep, Wait};
        let t0 = Instant::now();
        let expired = LedgerDb::new();
        expired.lease("q", 1_000, 1_000); // expires at 2_000 ms
        let mut trig = LedgerTrigger::default();
        assert_eq!(
            trig.poll(t0, 2_000, || Ok::<_, String>(expired.digest(2_000, 16))),
            Sweep,
            "an unreclaimed expired lease sweeps"
        );
        let live = LedgerDb::new();
        live.lease("q", 1_000, 1_000);
        let mut later = LedgerTrigger::default();
        assert_eq!(
            later.poll(t0, 1_999, || Ok::<_, String>(live.digest(1_999, 16))),
            Wait(Duration::from_secs(5)),
            "not expired and not truncated: wait only"
        );
        let trunc = LedgerDb::new();
        trunc.lease("a", 1_000, 60_000);
        trunc.lease("b", 1_000, 60_000);
        let digest = trunc.digest(1_000, 1);
        assert!(digest.truncated(), "fixture is truncated");
        assert!(digest.queues().iter().all(|q| q.expired_unreclaimed() == 0));
        let mut t = LedgerTrigger::default();
        assert_eq!(
            t.poll(t0, 1_000, || Ok::<_, String>(digest)),
            Sweep,
            "truncation alone sweeps"
        );
    }
}
