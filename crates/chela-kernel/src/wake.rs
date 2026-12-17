//! chela#999 PR-1: the wake hub behind `--proactive`. A wake is a typed
//! reason to start a turn without a human line: a `Timer` the model set
//! with the bounded `wake_after` tool, or a background agent that finished
//! while the REPL was idle. The hub coalesces wakes, enforces a minimum gap
//! between wake turns, and is consulted only at the moment a wake is
//! consumed, after the STOP-file check (Invariant PROACTIVE-BOUNDED).
//! Every time-dependent method takes `now`, so tests need no sleep.

use std::collections::HashSet;
use std::io::Write;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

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

#[derive(Default)]
struct HubState {
    armed: bool,
    paused_until: Option<Instant>,
    timers: Vec<(Instant, String)>,
    pending: Vec<WakeSource>,
    dropped: usize,
    last_wake: Option<Instant>,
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

    pub fn arm(&self) {
        self.lock().armed = true;
    }

    /// `/proactive off`: no further wakes this session; pending ones go.
    pub fn disarm(&self) -> usize {
        let mut state = self.lock();
        state.armed = false;
        clear_locked(&mut state)
    }

    pub fn pause(&self, now: Instant, dur: Duration) {
        self.lock().paused_until = now.checked_add(dur);
    }

    #[must_use]
    pub fn armed(&self) -> bool {
        self.lock().armed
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

    /// Add a wake reason. A second `BackgroundDone` or `Mail` is not added twice;
    /// past `MAX_PENDING` the new source is dropped and counted.
    pub fn offer(&self, source: WakeSource) {
        offer_locked(&mut self.lock(), source);
    }

    /// Due timers move to pending; true when a wake may be taken now.
    pub fn ready(&self, now: Instant) -> bool {
        let mut state = self.lock();
        ready_locked(&mut state, now, self.min_gap)
    }

    /// Consume the pending wake. A STOP file keeps everything (removing the
    /// file resumes); otherwise, when `ready`, drain and stamp `last_wake`.
    #[must_use]
    pub fn take(&self, now: Instant, stop: &Stop) -> Option<WakeEvent> {
        if *stop != Stop::None {
            return None;
        }
        let mut state = self.lock();
        if !ready_locked(&mut state, now, self.min_gap) {
            return None;
        }
        state.last_wake = Some(now);
        Some(WakeEvent {
            sources: std::mem::take(&mut state.pending),
            dropped: std::mem::take(&mut state.dropped),
        })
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

fn offer_locked(state: &mut HubState, source: WakeSource) {
    let once = matches!(source, WakeSource::BackgroundDone | WakeSource::Mail);
    if once && state.pending.contains(&source) {
        return;
    }
    if state.pending.len() >= MAX_PENDING {
        state.dropped += 1;
        return;
    }
    state.pending.push(source);
}

fn ready_locked(state: &mut HubState, now: Instant, min_gap: Duration) -> bool {
    let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut state.timers)
        .into_iter()
        .partition(|(at, _)| *at <= now);
    state.timers = later;
    for (_, label) in due {
        offer_locked(state, WakeSource::Timer { label });
    }
    let paused = state.paused_until.is_some_and(|until| now < until);
    let gap_ok = state
        .last_wake
        .is_none_or(|at| now.saturating_duration_since(at) >= min_gap);
    state.armed && !paused && !state.pending.is_empty() && gap_ok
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
        })
        .collect();
    let mut text = format!(
        "[chela wake] {} event(s): {}",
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

/// The `wake_source` value on `TaskStart`: `timer`, `background_done`, `mail`, or those
/// present joined with `+` in that order.
#[must_use]
pub fn source_tag(event: &WakeEvent) -> String {
    let has = |f: fn(&WakeSource) -> bool| event.sources.iter().any(f);
    let tags = [
        (has(|s| matches!(s, WakeSource::Timer { .. })), "timer"),
        (has(|s| *s == WakeSource::BackgroundDone), "background_done"),
        (has(|s| *s == WakeSource::Mail), "mail"),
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
                    let _ = writeln!(std::io::stderr(), "[chela] mail probe failing: {error}");
                }
                self.next_check = Some(now + MAIL_BACKOFF_MAX);
                return false;
            }
            Ok(eligible) => {
                if std::mem::take(&mut self.probe_failing) {
                    let _ = writeln!(std::io::stderr(), "[chela] mail probe recovered");
                }
                if !eligible {
                    return false;
                }
            }
        }
        hub.offer(WakeSource::Mail);
        self.offered = true;
        self.next_offer = Some(now + self.backoff);
        true
    }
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
        hub.offer(WakeSource::BackgroundDone);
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
                hub.offer(WakeSource::BackgroundDone);
            } else {
                hub.offer(WakeSource::Timer {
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
        hub.offer(WakeSource::BackgroundDone);
        assert!(hub.take(t0, &Stop::None).is_some());
        hub.offer(WakeSource::BackgroundDone);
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
        hub.offer(WakeSource::BackgroundDone);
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
        hub.offer(WakeSource::BackgroundDone);
        assert_eq!(hub.clear(), 2);
        assert!(hub
            .take(t0 + Duration::from_secs(60), &Stop::None)
            .is_none());
        hub.offer(WakeSource::BackgroundDone);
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

    /// `Mail` coalesces like `BackgroundDone` and has its own render and tag.
    #[test]
    fn mail_source_coalesces_renders_and_tags() {
        let (hub, t0) = armed();
        hub.offer(WakeSource::Mail);
        hub.offer(WakeSource::Mail);
        hub.offer(WakeSource::BackgroundDone);
        let event = hub.take(t0, &Stop::None).expect("wake");
        assert_eq!(event.sources.len(), 2);
        assert_eq!(source_tag(&event), "background_done+mail");
        assert_eq!(
            render(&event),
            "[chela wake] 2 event(s): mail pending; background agent finished"
        );
    }
}
