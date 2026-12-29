//! chela#999 sync (main chela#1010 meets feat/spawn's attendance retry, queue and fan-out).
//!
//! Invariant: once process shutdown has begun, no child process starts on ANY path: a
//! direct start, a queued background start, an attendance-aware retry, or a fan-out slot.
//! Each such call ends with exactly one End note (when it began a Start) and a ToolError
//! carrying `shutdown_refusal()`. There is no reservation leak, no budget charge for a call
//! that arrives after shutdown, and no second spawn decision: the gate's one decision stands.
//!
//! Its own test binary: the shutdown flag is process-wide, so the tests here take turns and
//! clear it again (`reset_shutdown_for_tests`, the chela#1126 hook).

// The fake subagent is a `/bin/sh` script: unix only (chela#1178 T4).
#![cfg(unix)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use chela_kernel::capability::{Capabilities, Ceiling, PolicyLevel};
use chela_tools::agent_defs::{chela_tool_name, AgentRegistry};
use chela_tools::budget::{Limits, ProactiveBudget};
use chela_tools::subagent::{Background, NoteSink, SubagentContext, SubagentNote};

static SERIAL: Mutex<()> = Mutex::new(());

/// Holds the turn and clears the shutdown flag again, panic included.
struct Turn(#[allow(dead_code)] MutexGuard<'static, ()>);

impl Turn {
    fn take() -> Self {
        let guard = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        chela_policy::process_registry::reset_shutdown_for_tests();
        Self(guard)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        chela_policy::process_registry::reset_shutdown_for_tests();
    }
}

const REFUSAL: &str = "chela is shutting down, no new process group may start";
const CALL: &str = r#"{"subagent_type":"rev","description":"d","prompt":"p"}"#;
const BG_CALL: &str =
    r#"{"subagent_type":"rev","description":"d","prompt":"p","run_in_background":true}"#;

/// The parent's ceiling: `read_file` only, no trusted root, the fake chela approved.
fn ceiling(bin: PathBuf) -> Ceiling {
    let caps = Capabilities {
        tools: ["read_file".to_string()].into(),
        policy: PolicyLevel::AllowAll,
        policy_explicit: false,
        profile: None,
        trusted_paths: vec![],
        task_state_root: None,
        ping_reply_root: None,
        sandbox: None,
        gh_flags: vec![],
        tmux_flags: vec![],
        approval_tools: Default::default(),
        attended: false,
        subscription_auth: false,
        session_id: None,
    };
    let ceiling = Ceiling::new(caps, chela_tool_name);
    ceiling.with_programs(&[bin]).expect("absolute")
}

struct Fixture {
    dir: PathBuf,
    notes: Arc<Mutex<Vec<SubagentNote>>>,
}

impl Fixture {
    /// `script` is what the fake child does if it ever starts; every start leaves a line in
    /// `runs`, so "no child started" is `runs` missing or empty.
    fn new(tag: &str, script: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("chela-999-sd-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("proj/.claude/agents")).expect("dirs");
        std::fs::write(
            dir.join("proj/.claude/agents/rev.md"),
            "---\nname: rev\ndescription: d\n---\nYou review.",
        )
        .expect("definition");
        let bin = dir.join("fake-chela");
        exec_support::write_executable(
            &bin,
            format!(
                "#!/bin/sh\necho started >> \"{}/runs\"\n{script}\n",
                dir.display()
            ),
        );
        Self {
            dir,
            notes: Arc::default(),
        }
    }

    fn ctx(
        &self,
        background: Background,
        budget: Option<Arc<ProactiveBudget>>,
        extra: impl Fn(&SubagentNote) + Send + Sync + 'static,
    ) -> Arc<SubagentContext> {
        Arc::new(self.ctx_with(Arc::new(background), budget, extra))
    }

    /// Like `ctx`, but over a `Background` the caller keeps a handle to.
    fn ctx_with(
        &self,
        background: Arc<Background>,
        budget: Option<Arc<ProactiveBudget>>,
        extra: impl Fn(&SubagentNote) + Send + Sync + 'static,
    ) -> SubagentContext {
        let seen = Arc::clone(&self.notes);
        let sink: NoteSink = Arc::new(move |note| {
            extra(&note);
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(note);
            Ok(())
        });
        SubagentContext {
            chela_bin: self.dir.join("fake-chela"),
            parent_model: "claude-sonnet-5".to_string(),
            parent_agent_id: "parent".to_string(),
            ceiling: ceiling(self.dir.join("fake-chela")),
            registry: AgentRegistry::discover(&self.dir.join("proj"), None),
            stall: Duration::from_secs(20),
            caller_timeout_floor: chela_tools::subagent::caller_timeout_floor(None),
            logs_dir: Some(self.dir.join("logs")),
            cancel: None,
            on_note: Some(sink),
            background,
            budget,
            attendance: None,
        }
    }

    fn starts(&self) -> usize {
        std::fs::read_to_string(self.dir.join("runs")).map_or(0, |t| t.lines().count())
    }

    fn count(&self, pick: impl Fn(&SubagentNote) -> bool) -> usize {
        let notes = self.notes.lock().unwrap_or_else(PoisonError::into_inner);
        notes.iter().filter(|n| pick(n)).count()
    }

    fn ends(&self) -> usize {
        self.count(|n| {
            matches!(
                n,
                SubagentNote::End {
                    status: "error",
                    ..
                }
            )
        })
    }

    fn starts_noted(&self) -> usize {
        self.count(|n| matches!(n, SubagentNote::Start { .. }))
    }

    fn decisions(&self, id: &str) -> usize {
        self.count(|n| matches!(n, SubagentNote::Decision { attempt_id, .. } if attempt_id == id))
    }

    fn charges(&self) -> Vec<String> {
        let notes = self.notes.lock().unwrap_or_else(PoisonError::into_inner);
        notes
            .iter()
            .filter_map(|n| match n {
                SubagentNote::BudgetCharge { call_id, .. } => Some(call_id.clone()),
                _ => None,
            })
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn drain(ctx: &SubagentContext) -> Vec<String> {
    let end = Instant::now() + Duration::from_secs(15);
    let mut out = ctx.background.take();
    while ctx.background.outstanding() {
        assert!(
            Instant::now() < end,
            "background work never settled: {out:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
        out.extend(ctx.background.take());
    }
    out.extend(ctx.background.take());
    out
}

/// Installs a seam hook (chela#1212) that logs every point and runs `kill_all` at the first
/// `at`; cleared again on drop, panic included. Declare it after the `Turn`, so it drops first.
struct SeamGuard(Arc<Mutex<Vec<&'static str>>>);

impl SeamGuard {
    fn kill_at(at: &'static str) -> Self {
        let log: Arc<Mutex<Vec<&'static str>>> = Arc::default();
        let seen = Arc::clone(&log);
        chela_policy::process_registry::set_seam_for_tests(Some(Box::new(move |point| {
            let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
            let first = !seen.contains(&point);
            seen.push(point);
            drop(seen);
            if point == at && first {
                chela_providers::process_group::kill_all();
            }
        })));
        Self(log)
    }

    fn log(&self) -> Vec<&'static str> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for SeamGuard {
    fn drop(&mut self) {
        chela_policy::process_registry::set_seam_for_tests(None);
    }
}

/// The error a refused start carries: the same text on the retry path and the tracking path.
fn refusal_text(f: &Fixture) -> String {
    format!(
        "cannot start {}: refused: {REFUSAL}",
        f.dir.join("fake-chela").display()
    )
}

/// T-SYNC-1: shutdown begins after the gate decided and before the launch → no spawn, one
/// End("error"), the error carries the refusal, and the gate's one decision stands.
#[test]
fn t_sync_shutdown_refuses_direct_start() {
    let _turn = Turn::take();
    let f = Fixture::new("direct", "exit 0");
    let ctx = f.ctx(Background::default(), None, |note| {
        if matches!(note, SubagentNote::Decision { .. }) {
            chela_providers::process_group::kill_all();
        }
    });
    let error = ctx
        .run_blocking("toolu_1", CALL)
        .expect_err("refused")
        .to_string();
    assert!(error.contains(REFUSAL), "{error}");
    assert_eq!(f.starts(), 0, "a child started");
    assert_eq!(f.ends(), 1, "exactly one End(error)");
    assert_eq!(f.starts_noted(), 1);
    assert_eq!(f.decisions("toolu_1"), 1, "the gate's one decision stands");
}

/// T-SYNC-2: shutdown begins inside the spawn retry, after the pre-spawn check and before
/// the retry's cancel closure runs → the retry stops, no spawn, the reservation is released,
/// and the failure names the refusal. This covers the shutdown clause of the retry's cancel
/// closure (the attendance clause is not part of the invariant).
///
/// Deterministic (chela#1212): the seam hook runs `kill_all` at the first spawn attempt, so
/// there is no timing window. With the shutdown clause deleted from the cancel closure the
/// spawn proceeds and the log gains `subagent-spawned`: that is the mutation this catches.
#[test]
fn t_sync_shutdown_stops_attendance_retry() {
    let _turn = Turn::take();
    let f = Fixture::new("retry", "exit 0");
    let seam = SeamGuard::kill_at("subagent-spawn-attempt");
    let ctx = f.ctx(Background::default(), None, |_| {});
    let started = ctx.dispatch("toolu_1", BG_CALL).expect("accepted");
    assert!(started.contains("running"), "{started}");
    let notices = drain(&ctx);
    assert_eq!(
        seam.log(),
        ["subagent-before-gate", "subagent-spawn-attempt"]
    );
    assert_eq!(
        notices,
        [format!(
            "Background agent toolu_1 (rev) finished: error\n{}",
            refusal_text(&f)
        )]
    );
    assert_eq!(f.starts(), 0, "the retry spawned");
    assert_eq!(f.ends(), 1);
    assert!(!ctx.background.outstanding(), "a reservation leaked");
}

/// T-SYNC-6: shutdown begins after the spawn and before `TrackedGroup::new` → the
/// registration refuses and kills the group, the call fails with the shutdown text (the same
/// text as `shutdown_error()`), and there is exactly one End.
#[test]
fn t_sync_shutdown_refuses_tracking_race() {
    let _turn = Turn::take();
    let f = Fixture::new("track", "sleep 30");
    let seam = SeamGuard::kill_at("subagent-spawned");
    let ctx = f.ctx(Background::default(), None, |_| {});
    let error = ctx
        .run_blocking("toolu_1", CALL)
        .expect_err("refused")
        .to_string();
    assert_eq!(error, refusal_text(&f));
    assert_eq!(
        seam.log(),
        [
            "subagent-before-gate",
            "subagent-spawn-attempt",
            "subagent-spawned"
        ]
    );
    assert_eq!(f.ends(), 1, "exactly one End(error)");
    assert_eq!(f.starts_noted(), 1);
    assert_eq!(f.decisions("toolu_1"), 1);
}

#[test]
fn exit_sweep_waits_for_subagent_registration() {
    use chela_policy::process_registry::{set_seam_for_tests, shutting_down, sweep_for_exit};
    let _turn = Turn::take();
    let f = Fixture::new("gate", "exec sleep 30");
    let (spawned, wait_spawned) = std::sync::mpsc::channel();
    let (resume, paused) = std::sync::mpsc::channel();
    set_seam_for_tests(Some(Box::new(move |point| {
        if point == "subagent-spawned" {
            spawned.send(()).unwrap();
            let _ = paused.recv_timeout(Duration::from_secs(10));
        }
    })));
    let _seam = SeamGuard(Arc::default());
    let ctx = f.ctx(Background::default(), None, |_| {});
    let child = std::thread::spawn(move || ctx.run_blocking("toolu_1", CALL));
    wait_spawned.recv_timeout(Duration::from_secs(5)).unwrap();
    let (done, swept) = std::sync::mpsc::channel();
    let sweep = std::thread::spawn(move || {
        let (failures, _gate) = sweep_for_exit(Duration::ZERO);
        done.send(failures).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while !shutting_down() {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    let before_registration = swept.recv_timeout(Duration::from_millis(100));
    resume.send(()).unwrap();
    let result = child.join().unwrap();
    sweep.join().unwrap();
    assert!(matches!(
        before_registration,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    assert!(swept
        .recv_timeout(Duration::from_secs(1))
        .unwrap()
        .is_empty());
    assert_eq!(result.unwrap_err().to_string(), refusal_text(&f));
}

/// T-SYNC-3: a queued background call reaches the slot wait after shutdown → refused, the
/// slot is released, no start, and no budget charge for it.
#[test]
fn t_sync_shutdown_refuses_queued_start() {
    let _turn = Turn::take();
    let f = Fixture::new(
        "queued",
        r#"while [ $# -gt 0 ]; do [ "$1" = --result ] && R="$2"; shift; done
        printf '%s\n' '{"status":"error","exit_reason":"interrupted"}' > "$R"
        touch "$0.ready"
        sleep 30"#,
    );
    let budget = Arc::new(ProactiveBudget::new(Limits::default()));
    let ctx = f.ctx(Background::with_limits(1, 1), Some(budget), |_| {});
    ctx.dispatch("toolu_a", BG_CALL).expect("first starts");
    let end = Instant::now() + Duration::from_secs(10);
    // Publish the controlled exit reason before killing the fake child. Without it,
    // the worker correctly reports a terminal unknown-credit stop instead of a notice.
    while !f.dir.join("fake-chela.ready").exists() {
        assert!(Instant::now() < end, "the first child never became ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    let queued = ctx.dispatch("toolu_b", BG_CALL).expect("second queues");
    assert!(queued.contains("queued"), "{queued}");
    // kill_all kills the first child's group, which frees its slot for the queued call.
    chela_providers::process_group::kill_all();
    let notices = drain(&ctx);
    assert_eq!(notices.len(), 2, "{notices:?}");
    let queued_notice = notices
        .iter()
        .find(|n| n.contains("toolu_b"))
        .expect("notice");
    assert!(queued_notice.contains(REFUSAL), "{queued_notice}");
    // Only the slot wait's own check adds this prefix; the gate refuses with the same text.
    assert!(
        queued_notice.contains("cancelled while queued"),
        "{queued_notice}"
    );
    assert_eq!(f.starts(), 1, "the queued call started");
    assert_eq!(f.charges(), ["toolu_a"], "the refused call was charged");
    assert!(!ctx.background.outstanding(), "a slot leaked");
}

/// chela#1281 L2 (sibling of T-SYNC-3): a background child killed by shutdown before it wrote
/// any result is a terminal credit-unknown stop (fail closed), not a notice, and its slot is
/// released once the stop is taken.
#[test]
fn t_sync_shutdown_kill_without_result_is_a_credit_unknown_stop() {
    let _turn = Turn::take();
    let f = Fixture::new("noresult", "touch \"$0.ready\"\nsleep 30");
    let bg = Arc::new(Background::with_limits(1, 1));
    let ctx = Arc::new(f.ctx_with(Arc::clone(&bg), None, |_| {}));
    ctx.dispatch("toolu_a", BG_CALL).expect("starts");
    let end = Instant::now() + Duration::from_secs(10);
    while !f.dir.join("fake-chela.ready").exists() {
        assert!(Instant::now() < end, "the child never became ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    chela_providers::process_group::kill_all();
    // `wait` returns after one timed wait, so loop on it; re-killing is idempotent.
    let settle_by = Instant::now() + Duration::from_secs(15);
    while !bg.wait(Duration::from_millis(100)) {
        assert!(Instant::now() < settle_by, "the killed child never settled");
        chela_providers::process_group::kill_all();
    }
    assert!(
        bg.take().is_empty(),
        "a kill with no result is a stop, not a notice"
    );
    let mut exec = chela_tools::ChelaToolExecutor::new().with_subagents(f.ctx_with(
        Arc::clone(&bg),
        None,
        |_| {},
    ));
    let stop =
        chela_kernel::ToolExecutor::take_credit_stop(&mut exec).expect("credit stop recorded");
    assert_eq!(stop.kind(), "child_credit_status_unknown");
    assert!(
        chela_kernel::ToolExecutor::take_credit_stop(&mut exec).is_none(),
        "taken once"
    );
    assert!(!bg.outstanding(), "a slot leaked");
    assert_eq!(f.starts(), 1);
    assert_eq!(f.ends(), 1, "exactly one End(error)");
}

/// T-SYNC-4: fan-out of 3, shutdown begins after the gates and before the starts → none
/// starts, each member is reported once in the combined notice, one End each.
#[test]
fn t_sync_shutdown_refuses_fanout_slot() {
    let _turn = Turn::take();
    let f = Fixture::new("fanout", "exit 0");
    let ctx = f.ctx(Background::default(), None, |note| {
        // The last member's decision is the last gate: the start loop follows it.
        if matches!(note, SubagentNote::Decision { attempt_id, .. } if attempt_id == "toolu_f#2") {
            chela_providers::process_group::kill_all();
        }
    });
    let input = r#"{"subagent_type":"rev","description":"d","prompt":"p","run_in_background":true,"items":["a","b","c"]}"#;
    let reply = ctx.dispatch("toolu_f", input).expect("accepted");
    assert!(reply.contains("toolu_f#2"), "{reply}");
    let notices = drain(&ctx);
    assert_eq!(notices.len(), 1, "one combined notice: {notices:?}");
    assert_eq!(
        notices[0].matches(REFUSAL).count(),
        3,
        "each member reported once: {}",
        notices[0]
    );
    assert_eq!(f.starts(), 0, "a member started");
    assert_eq!(f.ends(), 3);
    for i in 0..3 {
        assert_eq!(f.decisions(&format!("toolu_f#{i}")), 1);
    }
    assert!(!ctx.background.outstanding());
}

/// T-SYNC-5: shutdown has already begun when the call arrives → refused at the gate with
/// nothing spent: one decision, no budget charge, no Start, no End, no child, nothing held.
/// Deleting both of the gate's shutdown checks (the one at its top and the one before the
/// charge) makes the charge appear (the late refusal in `run_parsed` comes after it), which
/// is the mutation this test must catch. It does not isolate either check: the inner one
/// alone would still refuse before the charge, and the top check's distinct effect (no
/// proposal stored after shutdown) is not probed here. T-SYNC-1..4 begin shutdown after the
/// gate and carry no budget, so none of them can see it.
#[test]
fn t_sync_shutdown_before_the_call_spends_nothing() {
    let _turn = Turn::take();
    let f = Fixture::new("before", "exit 0");
    let budget = Arc::new(ProactiveBudget::new(Limits::default()));
    let ctx = f.ctx(Background::default(), Some(budget), |_| {});
    chela_providers::process_group::kill_all();
    let error = ctx
        .run_blocking("toolu_1", CALL)
        .expect_err("refused")
        .to_string();
    assert!(error.contains(REFUSAL), "{error}");
    match ctx.dispatch("toolu_2", BG_CALL) {
        Err(e) => assert!(e.to_string().contains(REFUSAL), "{e}"),
        Ok(_) => {
            let notices = drain(&ctx);
            assert!(notices.iter().any(|n| n.contains(REFUSAL)), "{notices:?}");
        }
    }
    assert!(f.charges().is_empty(), "a refused call was charged");
    assert_eq!(f.decisions("toolu_1"), 1);
    assert_eq!(f.decisions("toolu_2"), 1);
    assert_eq!(f.starts(), 0, "a child started");
    assert_eq!(f.starts_noted(), 0);
    assert_eq!(
        f.ends(),
        0,
        "a refused call began no Start, so it has no End"
    );
    assert!(!ctx.background.outstanding(), "a slot leaked");
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
