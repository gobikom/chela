//! chela#651 P1a: the framed-input session — `--input-format stream-json`,
//! the authoritative spool (`--session-dir`), the self-daemonising
//! `--detach` bootstrap, `--attach` replay, and the sigwait signal thread.
//!
//! Reached ONLY through `--input-format stream-json` (+ `--session-dir` /
//! `--detach`) or `--attach`. Plain-line `--interactive` never enters this
//! module.

use std::io::{BufRead, Read, Write};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chela_kernel::approval::{
    ApprovalAnswer, ApprovalGate, ApprovalRequest, DenyCause, PlanAnswer, PlanNote, PlanStep,
    StepStatus,
};
use chela_kernel::interrupt::CancellationToken;
use chela_kernel::steering::SteeringInbox;
use chela_kernel::{ApiClient as _, RuntimeError, TurnEnd, TurnSummary, UserShellOutcome};
use chela_transport::session_spool::approvals::{action_hash, Approvals, Decision};
use chela_transport::session_spool::input::{
    read_auth_init, wait_readable, Frame, FrameKind, FrameVerifier, RejectReason, SessionKey,
};
use chela_transport::session_spool::plans::{self, Cause, Plans, Resolution};
use chela_transport::session_spool::reader::{
    human_frame_permitted, not_delivered, spawn_reader, BgAnswer, Demux, InputSource,
    InterruptSink, ReaderContext, ReaderEventSink, ReaderMessage, SteerInbox, CHAT_COMMAND_NAMES,
    COMMAND_NAMES,
};
use chela_transport::session_spool::session::{
    create_private_file, open_session_file, pid_alive, validate_private_session_dir,
    validate_session_dir, AttachLock, BoundedLine, LineSplitter, SessionSpool, SessionStatus,
    EVENTS_SPOOL, INPUT_SPOOL, KERNEL_LOG, PID_FILE,
};
use chela_transport::session_spool::INPUT_SPOOL_MAX_BYTES;
use chela_transport::{
    AckStatus, BgStateKind, EndReason, Event, ExitCode, GoalStateKind, InputDisposition, InputKind,
    StreamEmitter,
};

use crate::conversation_commands::{compact_reply, goal_code, Retry};
use crate::orchestrate_repl::say_coded;
use crate::{build_runtime_with_emitter, plain_input::PlainInput, proactive, proposals};
use crate::{AttachOptions, CommonOptions, OutputFormat};
use chela_kernel::wake::Stop;

/// chela#651 P1a (L2 I2): every diagnostic in session mode is best-effort.
/// When detached, stderr is `kernel.log` on the session's own disk; on a full
/// disk a panicking `eprintln!` would turn a fail-closed exit 10 into 101.
macro_rules! elog {
    ($($arg:tt)*) => {{
        let _ = writeln!(
    chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()), $($arg)*);
    }};
}

/// Exit 10, the fail-closed terminal path: a spool write error, the reader or
/// signal thread dying, input-spool overflow, a failed bootstrap.
const FAIL_CLOSED: ExitCode = ExitCode::Internal;
/// One framed session per process; the forced exit needs the same count without waiting.
pub(crate) static TASKS_COMPLETED: AtomicU32 = AtomicU32::new(0);
/// The `auth_init` handshake and the detach readiness wait (plan: 10 s each).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The session directory expires after this long with no work frame.
const IDLE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
/// How often the supervisor re-checks its terminal conditions.
const TICK: Duration = Duration::from_millis(250);
/// chela#726: how long a timed-out gate waits for an answer the reader has
/// already accepted (it is writing the ack). Only a stalled ack write takes this
/// long; the gate then denies instead of hanging with it.
const RACED_ANSWER_GRACE: Duration = Duration::from_secs(10);

/// The reader's ack/event sink: the session emitter.
struct EmitterSink {
    emitter: StreamEmitter,
    redactor: chela_context::redactor::SecretRedactor,
}

impl ReaderEventSink for EmitterSink {
    fn input_ack(&self, id: &str, status: AckStatus, reason: Option<RejectReason>) {
        self.emitter.emit_lossy(&Event::InputAck {
            input_id: id.to_string(),
            status,
            reason,
        });
    }
    fn attach_changed(&self, epoch: u64, nonce_c: &str) {
        self.emitter.emit_lossy(&Event::AttachChanged {
            epoch,
            nonce_c: nonce_c.to_string(),
        });
        // chela#34: a client that attaches or reconnects gets the latest plan again.
        self.emitter.replay_plan();
    }
    fn input_received(&self, n: u64, disposition: InputDisposition, waiting: usize) {
        self.emitter.emit_lossy(&Event::InputReceived {
            input_seq: n,
            disposition,
            waiting,
        });
    }
    fn bg_answer(&self, input_id: &str, answer: Option<&BgAnswer>) {
        let (state, items, queued, omitted) = match answer {
            Some(answer) => (
                BgStateKind::Ok,
                Some(answer.items.clone()),
                Some(answer.queued),
                Some(answer.omitted),
            ),
            None => (BgStateKind::Unavailable, None, None, None),
        };
        self.emitter.emit_lossy(&Event::BgState {
            input_id: input_id.to_string(),
            state,
            items,
            queued,
            omitted,
        });
        let reply = answer.map_or(chela_transport::text::BG_UNAVAILABLE_LIST, |answer| {
            answer.reply.as_str()
        });
        say_coded(&self.redactor, Some(&self.emitter), "bg", None, reply);
    }
    fn bg_stopped(&self, input_id: &str, target: &str, outcome: chela_transport::BgStopOutcome) {
        self.emitter.emit_lossy(&Event::BgStopped {
            input_id: input_id.to_string(),
            target: target.to_string(),
            outcome,
        });
        let reply = match outcome {
            chela_transport::BgStopOutcome::Stopping => "Stopping the monitor.",
            chela_transport::BgStopOutcome::AlreadyFinished => "The monitor has already finished.",
            chela_transport::BgStopOutcome::NotFound => "No such monitor is running.",
            chela_transport::BgStopOutcome::Unavailable => {
                "The monitor cannot be stopped right now."
            }
        };
        say_coded(&self.redactor, Some(&self.emitter), "bg_stop", None, reply);
    }
}

/// The kernel's inbox behind the reader's `SteerInbox`.
struct KernelInbox(Arc<SteeringInbox>);

impl SteerInbox for KernelInbox {
    fn open(&self) {
        self.0.open();
    }
    fn offer(&self, text: &str, slot: usize) -> bool {
        self.0.offer_framed(text.to_string(), slot)
    }
    fn close(&self) -> Vec<usize> {
        self.0.close_framed()
    }
}

/// The kernel token behind the reader's `InterruptSink`.
struct TokenInterrupt {
    token: CancellationToken,
    emitter: StreamEmitter,
}

impl InterruptSink for TokenInterrupt {
    /// chela#651 P1a-int: cancel, and if the running tool cannot be
    /// pre-empted, say so at once (`interrupt_pending {tool}`); the turn then
    /// ends `interrupted` when that tool returns.
    fn interrupt_now(&self) {
        crate::interactive_signals::cancel_turn_and_hooks(&self.token);
        if let Some(tool) = self.token.pending_tool() {
            self.emitter.emit_lossy(&Event::InterruptPending { tool });
        }
    }
}

/// chela#651 P1b: the human channel as the kernel's [`ApprovalGate`]. It registers a
/// request BEFORE announcing it (no answer can race the registration), then waits in
/// `POLL_INTERVAL` slices for the answer, an interrupt, or the bounded timeout —
/// withdrawing the request on the last two, so a late answer is `unknown_request`.
struct SessionGate {
    approvals: Arc<Approvals>,
    plans: Arc<Plans>,
    emitter: StreamEmitter,
    token: CancellationToken,
    timeout: Duration,
    verifier: Option<Arc<Mutex<FrameVerifier>>>,
    /// Framed stdout is the delivery channel (no session dir): a failed stdout write
    /// means no human will ever see a request.
    stdout_delivery: bool,
    /// chela#1075: masks the operator-visible copy of an approval (known secrets and
    /// credential shapes); the raw action and its hash are not touched.
    redactor: chela_context::redactor::SecretRedactor,
}

impl SessionGate {
    /// No answer can be delivered any more: the spool failed (fail-closed session),
    /// or the request could not reach a framed-stdout client.
    fn session_over(&self) -> bool {
        self.emitter.spool_failed() || (self.stdout_delivery && self.emitter.delivery_failed())
    }

    /// The masked copy of `text` and how many parts it hides; `None` when nothing was masked.
    fn display_copy(&self, text: &str) -> (Option<String>, u32) {
        let shown =
            chela_transport::scrub::whole_text(|| self.redactor.redact_for_display_json(text));
        if shown == text {
            return (None, 0);
        }
        let parts = shown
            .matches("[REDACTED:")
            .count()
            .saturating_sub(text.matches("[REDACTED:").count());
        (Some(shown), u32::try_from(parts).unwrap_or(u32::MAX).max(1))
    }

    /// Session-dir mode before any attach: no human exists to answer.
    fn no_attach(&self) -> bool {
        self.verifier.as_ref().is_some_and(|verifier| {
            let verifier = verifier
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            verifier.epoch() == 0
        })
    }

    /// Wait in `POLL_INTERVAL` slices for an answer, an interrupt, "no human" or
    /// the timeout. Invariant (review r1 #691): it returns as soon as no answer
    /// can be delivered; each caller resolves a raced answer its own way.
    fn wait<T>(&self, answers: &std::sync::mpsc::Receiver<T>) -> Result<T, DenyCause> {
        use std::sync::mpsc::RecvTimeoutError::{Disconnected, Timeout};
        let started = Instant::now();
        loop {
            match answers.recv_timeout(chela_kernel::interrupt::POLL_INTERVAL) {
                Ok(answer) => return Ok(answer),
                // The reader is gone and closed the registry: nobody can answer.
                Err(Disconnected) => return Err(DenyCause::NoHuman),
                Err(Timeout) if self.token.is_cancelled() => return Err(DenyCause::Interrupted),
                Err(Timeout) if self.session_over() => return Err(DenyCause::NoHuman),
                Err(Timeout) if started.elapsed() < self.timeout => {}
                Err(Timeout) => {
                    let secs = self.timeout.as_secs();
                    return Err(DenyCause::Timeout { secs });
                }
            }
        }
    }
}

/// chela#1192: the `approval_cancelled` reason for a withdrawn request.
fn cancel_reason(cause: &DenyCause) -> &'static str {
    match cause {
        DenyCause::Interrupted => "interrupted",
        DenyCause::Timeout { .. } => "timeout",
        // `wait` never returns User or Uninspectable; listed so a new cause must be named here.
        DenyCause::NoHuman | DenyCause::User | DenyCause::Uninspectable => "no_human",
    }
}

/// What the kernel acts on for one human decision.
fn answer_for(decision: Decision, mut input: serde_json::Value) -> ApprovalAnswer {
    match decision {
        Decision::Allow => ApprovalAnswer::Allow,
        Decision::AllowSession => ApprovalAnswer::AllowSession,
        Decision::Deny => ApprovalAnswer::Deny(DenyCause::User),
        Decision::Edit(command) => {
            input["command"] = serde_json::Value::String(command);
            ApprovalAnswer::Edit(input.to_string())
        }
    }
}

impl ApprovalGate for SessionGate {
    fn ask(&mut self, request: &ApprovalRequest) -> ApprovalAnswer {
        if self.no_attach() {
            return ApprovalAnswer::Deny(DenyCause::NoHuman);
        }
        let input: serde_json::Value =
            serde_json::from_str(&request.input).unwrap_or(serde_json::Value::Null);
        let hash = action_hash(&request.tool, &input);
        let editable = input
            .get("command")
            .is_some_and(serde_json::Value::is_string);
        // chela#1248: a masked action cannot be inspected in full: refuse before registering.
        if self.display_copy(&request.action).0.is_some() {
            return ApprovalAnswer::Deny(DenyCause::Uninspectable);
        }

        let answers = self.approvals.register(&request.id, &hash, editable);
        let (reason_display, reason_hidden) = self.display_copy(&request.reason);
        // chela#1075: `action` and `reason` stay exact, so the approver sees the text
        // `action_hash` covers; `reason_display` is the masked copy for secret-averse sinks.
        self.emitter.emit_lossy(&Event::ApprovalRequest {
            id: request.id.clone(),
            tool: request.tool.clone(),
            action: request.action.clone(),
            action_hash: hash,
            tier: "require_approval".to_string(),
            rule: request.rule.clone(),
            reason: request.reason.clone(),
            action_display: None,
            reason_display,
            hidden_parts: (reason_hidden > 0).then_some(reason_hidden),
            session_scope: "exact_action".to_string(),
        });
        let decision = match self.wait(&answers) {
            Ok(decision) => decision,
            Err(cause) => {
                // An answer accepted between the last poll and this withdraw has left
                // the registry; the reader delivers it right after its ack (chela#726),
                // so wait for it. On a timeout, honour it rather than report one.
                // An undelivered answer disconnects the channel at once; a reader
                // stuck writing its ack is bounded by RACED_ANSWER_GRACE.
                if self.approvals.withdraw(&request.id) {
                    // chela#1192: only after a won withdraw, so a raced answer is never "cancelled".
                    self.emitter.emit_lossy(&Event::ApprovalCancelled {
                        id: request.id.clone(),
                        reason: cancel_reason(&cause).to_string(),
                    });
                    return ApprovalAnswer::Deny(cause);
                }
                let DenyCause::Timeout { .. } = cause else {
                    return ApprovalAnswer::Deny(cause);
                };
                match answers.recv_timeout(RACED_ANSWER_GRACE) {
                    Ok(decision) => decision,
                    Err(error) => {
                        elog!(
                            "chela: approval {}: answer accepted but not delivered ({error:?}); denying",
                            request.id
                        );
                        return ApprovalAnswer::Deny(cause);
                    }
                }
            }
        };
        // The ack for this decision may have failed to write (spool or stdout
        // failure): never run an allowed tool in a session that can no longer
        // record what it does.
        if self.session_over() {
            return ApprovalAnswer::Deny(DenyCause::NoHuman);
        }
        answer_for(decision, input)
    }

    /// chela#651 P1d: refused before registration when no human can answer (no
    /// attach yet, the session is over, the registry is closed or a proposal is
    /// pending); else the recorded resolution, from the wake or from `expire`.
    fn propose_plan(&mut self, steps: &[PlanStep]) -> PlanAnswer {
        if self.no_attach() || self.session_over() {
            return PlanAnswer::Deny(DenyCause::NoHuman);
        }
        let steps: Vec<plans::PlanStep> = steps
            .iter()
            .map(|step| plans::PlanStep {
                id: step.id.clone(),
                title: step.title.clone(),
            })
            .collect();
        let Some(proposed) = self.plans.propose(&steps) else {
            return PlanAnswer::Deny(DenyCause::NoHuman);
        };
        let resolution = self.wait(&proposed.wake).unwrap_or_else(|cause| {
            #[cfg(test)]
            tests::approval_gate::before_expire();
            let cause = match cause {
                DenyCause::Timeout { .. } => Cause::Timeout,
                DenyCause::Interrupted => Cause::Interrupted,
                DenyCause::User | DenyCause::NoHuman | DenyCause::Uninspectable => Cause::NoHuman,
            };
            self.plans.expire(&proposed.plan_id, cause)
        });
        let plan_id = proposed.plan_id;
        // A session that failed closed may have lost this plan_resolved: never
        // tell the model to execute a plan the client may not have seen (#733).
        if self.session_over() {
            return PlanAnswer::Deny(DenyCause::NoHuman);
        }
        match resolution {
            Resolution::Approved { approved, skipped } => PlanAnswer::Approved {
                plan_id,
                approved,
                skipped,
            },
            Resolution::Declined => PlanAnswer::Declined { plan_id },
            Resolution::Timeout => PlanAnswer::Deny(DenyCause::Timeout {
                secs: self.timeout.as_secs(),
            }),
            Resolution::Interrupted => PlanAnswer::Deny(DenyCause::Interrupted),
            Resolution::NoHuman => PlanAnswer::Deny(DenyCause::NoHuman),
        }
    }

    /// chela#651 P1d-2: T5/T6 through the plan registry (its single writer).
    fn plan_step(&mut self, step_id: &str, status: StepStatus) -> Result<(), String> {
        let update = match status {
            StepStatus::Started => plans::StepUpdate::Started,
            StepStatus::Done => plans::StepUpdate::Done,
            StepStatus::Failed => plans::StepUpdate::Failed,
        };
        self.plans.step(step_id, update)
    }

    fn take_plan_notes(&mut self) -> Vec<PlanNote> {
        kernel_notes(self.plans.take_notes())
    }
}

fn kernel_notes(notes: Vec<plans::Note>) -> Vec<PlanNote> {
    let note = |n: plans::Note| PlanNote {
        plan_id: n.plan_id,
        step_id: n.step_id,
        retry: n.retry,
    };
    notes.into_iter().map(note).collect()
}

/// The bounded approval wait: `CHELA_APPROVAL_TIMEOUT_SECS` when it is a positive
/// integer, else 600 s (an invalid value is reported, never silently used).
fn approval_timeout(raw: Option<&str>) -> Duration {
    match raw.map(|value| value.trim().parse::<u64>()) {
        Some(Ok(secs)) if secs > 0 => Duration::from_secs(secs),
        None => Duration::from_secs(600),
        Some(_) => {
            elog!("chela: CHELA_APPROVAL_TIMEOUT_SECS must be a positive integer; using 600");
            Duration::from_secs(600)
        }
    }
}

/// chela#651 P1b K-hardening for `--approval-channel`: called before any thread or
/// child exists and before K is read. Each refusal names its reason; the caller turns
/// it into a usage error.
///
/// Linux: makes the process non-dumpable (`/proc/<pid>/mem` and core dumps closed to
/// same-uid readers), after [`approval_channel_available`].
///
/// # Errors
/// The reason the approval channel cannot be offered on this host.
#[cfg(target_os = "linux")]
pub(crate) fn harden_for_approval_channel() -> Result<(), String> {
    approval_channel_available()?;
    // SAFETY: prctl(PR_SET_DUMPABLE) takes plain integer arguments and touches no memory.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(refused_call("prctl(PR_SET_DUMPABLE, 0)"));
    }
    Ok(())
}

/// Whether this process may offer `--approval-channel`: read-only checks, so
/// `chela doctor --json` can report it. Linux: `kernel.yama.ptrace_scope` is at least 1,
/// so no descendant (MCP server, provider, tool) can ptrace the kernel and read K.
#[cfg(target_os = "linux")]
pub(crate) fn approval_channel_available() -> Result<(), String> {
    approval_channel_ptrace_scope(
        std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
            .ok()
            .as_deref(),
    )
}

/// chela#609: macOS. The barrier against a same-user process is hardened runtime,
/// checked by [`approval_channel_available`]. `PT_DENY_ATTACH` (refuses `ptrace`, not a
/// task-port read) and a zero core limit are extra layers. Children inherit the core
/// limit and cannot raise it: they write no core dumps, which is the macOS default.
#[cfg(target_os = "macos")]
pub(crate) fn harden_for_approval_channel() -> Result<(), String> {
    approval_channel_available()?;
    // SAFETY: PT_DENY_ATTACH reads neither the address nor the data argument.
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } != 0 {
        return Err(refused_call("ptrace(PT_DENY_ATTACH)"));
    }
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `none` is a valid rlimit that outlives the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } != 0 {
        return Err(refused_call("setrlimit(RLIMIT_CORE, 0)"));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn refused_call(call: &str) -> String {
    let error = std::io::Error::last_os_error();
    format!("--approval-channel refused: {call} failed: {error}")
}

/// Asks the kernel about this process's own code signature.
#[cfg(target_os = "macos")]
pub(crate) fn approval_channel_available() -> Result<(), String> {
    // Operation numbers from xnu `bsd/sys/codesign.h` (not in the public SDK):
    // https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h
    const CS_OPS_STATUS: libc::c_uint = 0;
    const CS_OPS_ENTITLEMENTS_BLOB: libc::c_uint = 7;
    extern "C" {
        fn csops(
            pid: libc::pid_t,
            ops: libc::c_uint,
            useraddr: *mut libc::c_void,
            usersize: libc::size_t,
        ) -> libc::c_int;
    }
    let read = |ops, buffer: &mut [u8]| {
        // SAFETY: the kernel writes at most `buffer.len()` bytes into `buffer`.
        unsafe {
            csops(
                libc::getpid(),
                ops,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            ) == 0
        }
    };
    let mut flags = [0u8; 4];
    let flags = read(CS_OPS_STATUS, &mut flags).then(|| u32::from_ne_bytes(flags));
    // No entitlements reads back as an empty 8-byte blob header; any blob is longer, so
    // the call fails with ERANGE.
    let mut blob = [0u8; 8];
    let no_entitlements = read(CS_OPS_ENTITLEMENTS_BLOB, &mut blob) && blob == [0u8; 8];
    // xnu `bsd/sys/csr.h`: the System Integrity Protection relaxations in effect.
    // https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/csr.h
    extern "C" {
        fn csr_get_active_config(config: *mut u32) -> libc::c_int;
    }
    let mut sip = 0;
    // SAFETY: the call writes one u32 to `sip`.
    let sip = (unsafe { csr_get_active_config(&mut sip) } == 0).then_some(sip);
    approval_channel_code_signing(sip, flags, no_entitlements)
}

/// The decision half of the macOS check, over what `csr_get_active_config` and `csops`
/// returned (`None` = could not be read), so every case is testable on any host.
///
/// Only a SIP configuration of zero is accepted. `CSR_ALLOW_TASK_FOR_PID` (1 << 2) lets
/// a same-user process take the task port; the kernel-debugger, unrestricted-DTrace,
/// untrusted-kext, NVRAM (AMFI boot arguments), Apple-internal, executable-policy and
/// unauthenticated-root bits each open another way around the signature. No bit is
/// needed for normal use, so every one, known or not, refuses. Any entitlement refuses:
/// `tools/sign-macos.sh` adds none, and several (`get-task-allow`,
/// `allow-dyld-environment-variables`, `disable-library-validation`, `cs.debugger`)
/// weaken hardened runtime.
// Off macOS only its tests call it.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn approval_channel_code_signing(
    sip: Option<u32>,
    flags: Option<u32>,
    no_entitlements: bool,
) -> Result<(), String> {
    // Flag values from Apple's `kern/cs_blobs.h` (Kernel.framework headers).
    const CS_VALID: u32 = 0x0000_0001;
    const CS_GET_TASK_ALLOW: u32 = 0x0000_0004;
    const CS_RUNTIME: u32 = 0x0001_0000;
    const CS_DEBUGGED: u32 = 0x1000_0000;
    const SIGN: &str = "sign it with `codesign -f -s - -o runtime <path to chela>` \
         (tools/sign-macos.sh in the source tree) and start again";
    if sip != Some(0) {
        let state = sip.map_or("could not be read".to_string(), |bits| {
            format!("is relaxed (configuration {bits:#x})")
        });
        return Err(format!(
            "--approval-channel refused: System Integrity Protection {state}; enable it fully \
             (`csrutil enable` in macOS Recovery) and start again."
        ));
    }
    let why = match flags {
        None => "the code-signing status of this process could not be read",
        Some(f) if f & CS_DEBUGGED != 0 => "this process has been debugged",
        Some(f) if f & CS_VALID == 0 => "the code signature of this chela is not valid",
        Some(f) if f & CS_RUNTIME == 0 => "this chela is not signed with hardened runtime",
        Some(f) if f & CS_GET_TASK_ALLOW != 0 => "this chela is signed with get-task-allow",
        Some(_) if !no_entitlements => "this chela is signed with entitlements",
        Some(_) => return Ok(()),
    };
    Err(format!("--approval-channel refused: {why}; {SIGN}."))
}

/// chela#1008: no other OS has a hardening for K, so the channel is refused (fail
/// closed), never offered unhardened.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn approval_channel_available() -> Result<(), String> {
    Err(
        "--approval-channel refused: it requires Linux (kernel.yama.ptrace_scope >= 1) or \
         macOS (a chela signed with hardened runtime); this OS is neither"
            .to_string(),
    )
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub(crate) fn harden_for_approval_channel() -> Result<(), String> {
    approval_channel_available()
}

/// The ptrace-scope half of the Linux check, over the file's raw text
/// (`None` = unreadable) so the boundary cases are testable on any host.
// Off Linux only its tests call it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn approval_channel_ptrace_scope(raw: Option<&str>) -> Result<(), String> {
    match raw.map(str::trim).map(str::parse::<u8>) {
        Some(Ok(scope)) if scope >= 1 => Ok(()),
        Some(Ok(scope)) => Err(format!(
            "--approval-channel refused: kernel.yama.ptrace_scope is {scope}; it must be at \
             least 1 so a spawned tool cannot ptrace the kernel"
        )),
        Some(Err(_)) | None => Err(
            "--approval-channel refused: kernel.yama.ptrace_scope is unreadable or not a \
             number (is Yama enabled?); it must be at least 1"
                .to_string(),
        ),
    }
}

#[cfg(test)]
use crate::interactive_signals::{collect_signals, TerminalGuard};
use crate::interactive_signals::{prepare_process_signals, SignalThread};

/// Entry from `run_interactive` when `--input-format stream-json` is set.
pub fn run_framed_interactive(options: CommonOptions) -> ExitCode {
    if let Err(error) = prepare_process_signals() {
        elog!("chela: {error}");
        return FAIL_CLOSED;
    }
    // $CHELA_HOME is resolved once and must resolve: a session dir inside it
    // is rejected, and an unresolvable home must not silently skip the rule.
    let home = match &options.session_dir {
        None => None,
        Some(dir) => match chela_kernel::default_home() {
            Ok(home) => {
                if let Err(error) = validate_session_dir(dir, Some(&home)) {
                    elog!("chela: --session-dir rejected: {error}");
                    return FAIL_CLOSED;
                }
                Some(home)
            }
            Err(error) => {
                elog!("chela: cannot resolve $CHELA_HOME for --session-dir: {error}");
                return FAIL_CLOSED;
            }
        },
    };
    let key = match read_auth_init(0, HANDSHAKE_TIMEOUT) {
        Ok(key) => key,
        Err(error) => {
            elog!("chela: auth_init handshake failed: {error}");
            return FAIL_CLOSED;
        }
    };
    let token = CancellationToken::new();
    match (&options.session_dir, options.detach) {
        (Some(dir), true) => {
            let dir = dir.clone();
            detach_bootstrap(options, key, &dir, home.as_deref(), token)
        }
        _ => match SignalThread::spawn(token.clone()) {
            Ok(signals) => run_framed_loop(options, key, &signals, token, home.as_deref(), false),
            Err(error) => {
                elog!("chela: {error}");
                FAIL_CLOSED
            }
        },
    }
}

/// The self-daemonising bootstrap (plan "Process ownership"). Runs with no
/// other thread in the process: the signal collector is spawned only in the
/// child, after the fork.
/// 1. a CLOEXEC readiness pipe;
/// 2. fork. The child: setsid; creates the session dir and every session
///    file (single creator); stdin → /dev/null, stdout/stderr → kernel.log
///    (0600, create_new); closes every other fd but the readiness end;
///    starts the signal thread; writes pid + `status: starting`; writes `ok`;
///    runs the session.
/// 3. the parent waits ≤ 10 s (poll): `ok` → prints `{"type":"detached",
///    "pid":N}` and exits 0; `err:<reason>`, EOF or timeout → kills the
///    child, writes `status: failed` best-effort, exits 10.
fn detach_bootstrap(
    options: CommonOptions,
    key: SessionKey,
    dir: &Path,
    home: Option<&Path>,
    token: CancellationToken,
) -> ExitCode {
    let fds = match cloexec_pipe() {
        Ok(fds) => fds,
        Err(error) => {
            elog!("chela: readiness pipe failed: {error}");
            return FAIL_CLOSED;
        }
    };
    // SAFETY: both fds were just created and are owned here.
    let (read_end, mut write_end) = unsafe {
        (
            std::fs::File::from_raw_fd(fds[0]),
            std::fs::File::from_raw_fd(fds[1]),
        )
    };
    // chela#1120: drained once, before both processes hold a copy of the queue.
    chela_providers::codex_auth::flush_pending_warnings_to_stderr();
    // SAFETY: no other thread exists (see the function doc).
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        elog!("chela: fork failed: {}", std::io::Error::last_os_error());
        return FAIL_CLOSED;
    }
    if pid > 0 {
        drop(write_end);
        let outcome = await_readiness(read_end);
        if outcome == "ok" {
            chela_transport::fprintln!("{{\"type\":\"detached\",\"pid\":{pid}}}");
            return ExitCode::Clean;
        }
        elog!(
            "chela: detach failed — {}",
            outcome.strip_prefix("err:").unwrap_or(&outcome)
        );
        // SAFETY: signals and reaps only our own child.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        write_status_best_effort(dir, SessionStatus::Failed);
        return FAIL_CLOSED;
    }
    drop(read_end);
    // Every child failure before `ok` reports its cause on the readiness pipe.
    fn fail(pipe: &mut std::fs::File, reason: String) -> ! {
        // chela#1120: before the `err:` line, which makes the parent SIGKILL this child.
        chela_providers::codex_auth::flush_pending_warnings_to_stderr();
        let _ = writeln!(pipe, "err:{reason}");
        std::process::exit(FAIL_CLOSED.code());
    }
    // SAFETY: plain syscall in the child.
    if unsafe { libc::setsid() } == -1 {
        fail(
            &mut write_end,
            format!("setsid:{}", std::io::Error::last_os_error()),
        );
    }
    if let Err(error) = SessionSpool::open(dir, home) {
        fail(&mut write_end, format!("session_dir:{error}"));
    }
    let devnull = match std::fs::File::open("/dev/null") {
        Ok(file) => file,
        Err(error) => fail(&mut write_end, format!("devnull:{error}")),
    };
    let log = match create_private_file(&dir.join(KERNEL_LOG)) {
        Ok(file) => file,
        Err(error) => fail(&mut write_end, format!("kernel_log:{error}")),
    };
    for (from, to) in [
        (devnull.as_raw_fd(), 0),
        (log.as_raw_fd(), 1),
        (log.as_raw_fd(), 2),
    ] {
        // SAFETY: both fds are open; dup2 replaces the stdio slot.
        if unsafe { libc::dup2(from, to) } == -1 {
            fail(
                &mut write_end,
                format!("dup2:{}", std::io::Error::last_os_error()),
            );
        }
    }
    drop(devnull);
    drop(log);
    // fd allowlist after this point: 0/1/2 and the readiness write end.
    if let Err(error) = close_fds_except(write_end.as_raw_fd()) {
        fail(&mut write_end, format!("close_fds:{error}"));
    }
    let signals = match SignalThread::spawn(token.clone()) {
        Ok(signals) => signals,
        Err(error) => fail(&mut write_end, format!("signal_thread:{error}")),
    };
    if let Err(error) = write_pid_and_status(dir, SessionStatus::Starting) {
        fail(&mut write_end, format!("pid:{error}"));
    }
    if writeln!(write_end, "ok").is_err() {
        chela_providers::codex_auth::flush_pending_warnings_to_stderr(); // chela#1120
        std::process::exit(FAIL_CLOSED.code());
    }
    drop(write_end);
    write_status_best_effort(dir, SessionStatus::Running);
    let code = run_framed_loop(options, key, &signals, token, home, true);
    chela_providers::codex_auth::flush_pending_warnings_to_stderr();
    std::process::exit(code.code());
}

/// A pipe whose both ends are close-on-exec.
#[cfg(target_os = "linux")]
fn cloexec_pipe() -> std::io::Result<[i32; 2]> {
    let mut fds = [0i32; 2];
    // SAFETY: pipe2 writes two fds into a valid array.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fds)
}

/// chela#1008: no `pipe2` on macOS. pipe + FD_CLOEXEC is not atomic, which is
/// safe here only because the caller runs with no other thread (nothing can
/// fork between the two calls).
#[cfg(not(target_os = "linux"))]
fn cloexec_pipe() -> std::io::Result<[i32; 2]> {
    let mut fds = [0i32; 2];
    // SAFETY: pipe writes two fds into a valid array.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    for fd in fds {
        // SAFETY: `fd` was just created by pipe and is open.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            let error = std::io::Error::last_os_error();
            // SAFETY: both fds are ours and not yet wrapped.
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            return Err(error);
        }
    }
    Ok(fds)
}

/// Read the child's readiness line within [`HANDSHAKE_TIMEOUT`]: `"ok"`, or
/// an `err:<reason>` (including `err:timeout`, `err:child_died` on EOF, and
/// the read errno).
fn await_readiness(mut pipe: std::fs::File) -> String {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut text = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match wait_readable(pipe.as_raw_fd(), remaining) {
            Ok(false) => return "err:timeout".to_string(),
            Ok(true) => {}
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return format!("err:readiness_poll:{error}"),
        }
        let mut chunk = [0u8; 128];
        match pipe.read(&mut chunk) {
            Ok(0) => return "err:child_died".to_string(),
            Ok(n) => text.extend_from_slice(&chunk[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return format!("err:readiness_read:{error}"),
        }
        if let Some(end) = text.iter().position(|b| *b == b'\n') {
            return String::from_utf8_lossy(&text[..end]).into_owned();
        }
        if text.len() > 512 {
            return "err:readiness_garbage".to_string();
        }
    }
}

/// Close every fd above stderr except `keep`. The /proc listing is
/// SNAPSHOTTED before any close: `read_dir` holds an fd on /proc/self/fd, and
/// closing it mid-iteration panics the iterator's Drop on `closedir(EBADF)`.
#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_wraps)] // the macOS twin can fail
fn close_fds_except(keep: i32) -> std::io::Result<()> {
    let fds: Vec<i32> = std::fs::read_dir("/proc/self/fd")
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
                .filter(|fd| *fd > 2 && *fd != keep)
                .collect()
        })
        .unwrap_or_default();
    for fd in fds {
        // SAFETY: closing an inherited fd we do not otherwise own.
        unsafe { libc::close(fd) };
    }
    Ok(())
}

/// chela#1008: no `/proc` on macOS — close what the kernel's own fd table lists
/// ([`open_fds`]). A listing failure refuses (the caller fails the detach), so the
/// allowlist is never reported as held when it was not.
#[cfg(target_os = "macos")]
fn close_fds_except(keep: i32) -> std::io::Result<()> {
    for fd in open_fds()?.into_iter().filter(|fd| *fd > 2 && *fd != keep) {
        // SAFETY: closing an inherited fd we do not otherwise own.
        unsafe { libc::close(fd) };
    }
    Ok(())
}

/// No way to list open fds here: refuse rather than report an allowlist not held.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn close_fds_except(_keep: i32) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "cannot list open fds on this OS",
    ))
}

/// chela#1008: every fd this process holds, from `proc_pidinfo(PROC_PIDLISTFDS)`.
/// `getdtablesize()` is only the soft fd limit: an fd opened before the limit was
/// lowered sits above it, so a sweep bounded by it can leave inherited fds open.
#[cfg(target_os = "macos")]
pub(crate) fn open_fds() -> std::io::Result<Vec<i32>> {
    const SIZE: usize = std::mem::size_of::<libc::proc_fdinfo>();
    open_fds_with(|buf| {
        let (ptr, bytes) = match buf {
            Some(buf) => (buf.as_mut_ptr().cast(), buf.len() * SIZE),
            None => (std::ptr::null_mut(), 0), // a null buffer asks for the size needed
        };
        let bytes = libc::c_int::try_from(bytes).map_err(std::io::Error::other)?;
        // SAFETY: proc_pidinfo writes at most `bytes` into `ptr`.
        let n = unsafe { libc::proc_pidinfo(libc::getpid(), libc::PROC_PIDLISTFDS, 0, ptr, bytes) };
        usize::try_from(n)
            .ok()
            .filter(|n| *n > 0)
            .map(|n| n / SIZE)
            .ok_or_else(std::io::Error::last_os_error)
    })
}

/// [`open_fds`] over an injectable listing call (`None` asks how many entries are
/// needed; `Some(buf)` fills `buf` and returns the count written).
#[cfg(target_os = "macos")]
fn open_fds_with(
    mut list: impl FnMut(Option<&mut [libc::proc_fdinfo]>) -> std::io::Result<usize>,
) -> std::io::Result<Vec<i32>> {
    let needed = list(None)?;
    // Headroom, then ONE retry with a larger buffer (chela#1010): the table can grow
    // between the sizing call and the listing. A listing that still fills its buffer
    // may be cut short, so it is refused — the callers treat that as fatal.
    for slots in [needed + 16, needed * 4 + 64] {
        // SAFETY: proc_fdinfo is plain integers; all-zero is a valid value.
        let mut buf = vec![unsafe { std::mem::zeroed::<libc::proc_fdinfo>() }; slots];
        let count = list(Some(&mut buf))?;
        if count < buf.len() {
            return Ok(buf[..count].iter().map(|info| info.proc_fd).collect());
        }
    }
    Err(std::io::Error::other("fd listing may be truncated"))
}

fn write_pid_and_status(dir: &Path, status: SessionStatus) -> std::io::Result<()> {
    SessionSpool::write_atomic(dir, PID_FILE, &std::process::id().to_string())?;
    SessionSpool::write_status(dir, status)
}

/// `status` writes on the way out are best-effort by design: the process
/// (pid + last spool line), not this file, is the failure signal (plan).
fn write_status_best_effort(dir: &Path, status: SessionStatus) {
    if let Err(error) = SessionSpool::write_status(dir, status) {
        elog!("chela: could not write status {}: {error}", status.as_str());
    }
}

/// The framed REPL loop shared by the detach child (`existing`: the dir was
/// created pre-`ok`) and the in-process framed modes.
fn run_framed_loop(
    mut options: CommonOptions,
    key: SessionKey,
    signals: &SignalThread,
    token: CancellationToken,
    home: Option<&Path>,
    existing: bool,
) -> ExitCode {
    // Framed clients consume events, never prose: the text renderer stays off.
    options.output_format = OutputFormat::StreamJson;
    let (agent_id, _) = chela_kernel::agent_config();
    let session_dir = options.session_dir.clone();
    let human_channel = options.approval_channel;
    let input_events = channel_opt_in(
        human_channel,
        std::env::var("CHELA_INPUT_EVENTS").as_deref().ok(),
    );
    let terminal_chat = channel_opt_in(
        human_channel,
        std::env::var("CHELA_TERMINAL_CHAT").as_deref().ok(),
    );
    let allow_set_model = options.allow_set_model;
    let allow_chat_commands = options.allow_chat_commands;
    let orchestrate_restricted = crate::orchestrate_restricted(&options);
    let emitter = match &session_dir {
        None => StreamEmitter::stdout(&agent_id),
        Some(dir) => {
            let built = if existing {
                StreamEmitter::session_spool_existing(dir, home, &agent_id)
            } else {
                StreamEmitter::session_spool(dir, home, &agent_id)
                    .and_then(|e| write_pid_and_status(dir, SessionStatus::Running).map(|()| e))
            };
            match built {
                Ok(emitter) => emitter,
                Err(error) => {
                    elog!("chela: session dir rejected: {error}");
                    return FAIL_CLOSED;
                }
            }
        }
    };
    let started = Instant::now();
    // chela#678 Invariant: seq 0 of every framed session (spool or stdout) is
    // process_start. The runtime build can emit non-fatal events (policy_waived,
    // mcp_init_failed) and, on failure, the fatal cause; they are held and
    // written right AFTER process_start — ordering, never renumbering.
    emitter.hold_until_process_start();
    let requested_model = options.model.clone().unwrap_or_default();
    // One emitter for every event: kernel turn events, acks, process_end. The
    // bundle stays bound for the whole session (it owns the MCP runtime).
    let mut bundle = match build_runtime_with_emitter(options, Some(emitter.clone()), None, true) {
        Ok(bundle) => bundle,
        Err(code) => {
            // The runtime never came up, so only what was asked for is known.
            // This ends the hold: the held cause follows at seq 1.
            emitter.emit_lossy(&process_start(ProcessStartInfo {
                provider: Some(chela_providers::provider_name_for_model(&requested_model).into()),
                model: requested_model,
                input_events,
                ..Default::default()
            }));
            if session_dir.is_none() {
                crate::interactive_signals::install_session_terminal(
                    emitter.clone(),
                    started,
                    Default::default(),
                );
            }
            // The build's fail() only QUEUED its error during the hold, so it
            // could not see a delivery failure; the writes happened just now.
            // Delivery and the spool outrank the startup code, as on every
            // other terminal path, and process_end says so.
            let reason = Some(EndReason::StartupFailed);
            let code = end_session(
                &emitter,
                &session_dir,
                0,
                started,
                code,
                reason,
                (None, Some(0.0)),
            );
            if let Some(dir) = &session_dir {
                write_status_best_effort(dir, SessionStatus::Failed);
            }
            return code;
        }
    };
    let _exit_guard = crate::interactive_signals::ExitGuard;
    // chela#651 P1c (N2 = B): read_file's branch (i) admits against the repo as
    // the session was CREATED: after the runtime build (so `--cwd` is applied)
    // and before process_start (so before any agent tool); a resume reads it back.
    // read_file needs the human channel, so the pin is taken only with it.
    // chela#1433: the session root was pinned by the runtime build, right after `--cwd`.
    if human_channel {
        let pin = session_dir
            .as_ref()
            .map(|d| d.join(chela_tools::READ_PIN_FILE));
        // Both callers created the session (dir) in this process just now; a
        // future resume path passes false and reads the pin back only.
        if !chela_tools::install_read_pin(chela_tools::pin_session(pin.as_deref(), true, &|m| {
            key.seal("chela-read-pin", m)
        })) {
            elog!("chela: a read_file pin was already installed; this session keeps it");
        }
    }
    let sandbox_default = bundle.start_facts.sandbox_default;
    let status_policy = bundle.start_facts.policy;
    let goal_check = human_channel && bundle.wake_hub.is_some();
    let unattended = bundle.unattended.as_ref().filter(|_| human_channel);
    if human_channel {
        bundle.start_facts.commands = COMMAND_NAMES
            .into_iter()
            .filter(|name| match *name {
                "proactive" => goal_check,
                "proposals" => unattended.is_some(),
                "bg_stop" => !input_events,
                _ => true,
            })
            .collect();
    } else if allow_chat_commands {
        bundle.start_facts.commands = CHAT_COMMAND_NAMES
            .into_iter()
            .filter(|name| *name != "bg_stop" || !input_events)
            .collect();
    }
    bundle.start_facts.steer =
        human_frame_permitted(human_channel, allow_chat_commands, FrameKind::Steer, None);
    bundle.start_facts.steer_outcomes = bundle.start_facts.steer;
    // Emitted through the BUNDLE's emitter — the one the runtime observer
    // holds — so a spool whose first line is this process_start proves the
    // kernel's turn events share the session spool (ci/test-session-dir.sh).
    // It also ends the chela#678 hold: events the build emitted follow it.
    let client = bundle.runtime.api_client_ref();
    let model = client.active_model().unwrap_or(&bundle.model_for_pricing);
    bundle.emitter.emit_lossy(&process_start(ProcessStartInfo {
        provider: Some(chela_providers::provider_name_for_model(model).into()),
        model: model.to_owned(),
        cwd: bundle.start_cwd.to_string_lossy().into_owned(),
        skill_count: bundle.skill_count,
        skills: std::mem::take(&mut bundle.skills),
        instructions: std::mem::take(&mut bundle.instructions),
        mcp_server_count: bundle.mcp_server_count,
        mcp_servers: std::mem::take(&mut bundle.mcp_servers),
        mcp_servers_unlisted: bundle.mcp_servers_unlisted,
        facts: std::mem::take(&mut bundle.start_facts),
        input_events,
    }));
    if session_dir.is_none() {
        crate::interactive_signals::install_session_terminal(
            emitter.clone(),
            started,
            bundle.usage_ledger.clone(),
        );
    }
    // chela#758: the observer fills it per response; each turn_end and process_end drains it.
    let usage_ledger = bundle.usage_ledger.clone();
    let mut last_failed = Retry::default();
    let mut auth_unresolved = false;
    let runtime = &mut bundle.runtime;
    let restored = crate::restored_unknown(&runtime.spend());
    let mut orchestrate_runs =
        crate::orchestrate_repl::Runs::new(orchestrate_restricted, sandbox_default, human_channel);
    let show_batches = |notices: Vec<String>| {
        for notice in notices {
            let redactor = &bundle.secret_redactor;
            crate::orchestrate_repl::say(redactor, Some(&emitter), "orchestrate", &notice);
        }
    };
    runtime.with_interrupt_token(token.clone());
    // chela#651 P1a-int: the same token, process-wide, so the bash tool and the
    // provider clients can pre-empt their in-flight work (interrupt.rs table).
    // One session per process, so this cannot already be set; if it ever were,
    // interrupts would still end the turn at the P1a poll points, unpre-empted.
    if !chela_kernel::interrupt::install_session_token(&token) {
        elog!("chela: interrupt pre-emption unavailable (another token is installed)");
    }

    let verifier = Arc::new(Mutex::new(FrameVerifier::new(key)));
    let steering = Arc::new(SteeringInbox::default());
    runtime.with_steering_inbox(steering.clone());
    let demux = Arc::new(Demux::with_steering(Arc::new(KernelInbox(steering))));
    runtime.set_steer_applied({
        let demux = demux.clone();
        let emitter = emitter.clone();
        move |slots| {
            demux.steer_applied(slots, |input_ids| {
                emitter.emit_lossy(&Event::SteerApplied { input_ids });
            });
        }
    });
    runtime.set_input_ending({
        let demux = Arc::clone(&demux);
        move || demux.stdin_closed()
    });
    let approvals = Arc::new(Approvals::default());
    let plans = Arc::new(Plans::new(emitter.plan_event_sink(Box::new(|line| {
        let _ = writeln!(
            chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
            "{line}"
        );
    }))));
    let sink = Arc::new(EmitterSink {
        emitter: emitter.clone(),
        redactor: bundle.secret_redactor.clone(),
    });
    // A spool write failure stops ACTING, not only writing: the running turn
    // is cancelled and input is halted at once (lock-free, see the hook doc).
    {
        let (token, demux) = (token.clone(), demux.clone());
        emitter.set_spool_failure_hook(Box::new(move || {
            token.cancel();
            demux.halt();
        }));
    }
    let source = match &session_dir {
        Some(dir) => InputSource::Spool(dir.clone()),
        None => InputSource::Stdin,
    };
    let (wake_sender, wake_rx) = std::sync::mpsc::channel::<PlainInput>();
    let proactive::Started {
        proactive,
        halt_control,
        _ledger_watch,
    } = match proactive::start(
        bundle.wake_hub.take().filter(|_| goal_check),
        bundle.config.home(),
        &bundle.agent_id,
        bundle.background.clone().filter(|_| goal_check),
        bundle.budget.clone(),
        runtime,
        Some(&bundle.start_cwd),
        bundle.ledger_watch,
        wake_sender,
        &demux.turn_flag(),
        &token,
    ) {
        Ok(started) => started,
        Err((code, message)) => {
            emitter.emit_lossy(&Event::Error {
                code: code.into(),
                fatal: true,
                message,
                class: None,
            });
            return end_session(
                &emitter,
                &session_dir,
                0,
                started,
                FAIL_CLOSED,
                Some(EndReason::StartupFailed),
                (None, Some(0.0)),
            );
        }
    };
    if goal_check {
        runtime.enable_goal_check();
    }
    let mut held_reported = None;
    let mut stop_reported = (Stop::None, false);
    let mut report_stop = |event: &Event| emitter.emit_lossy(event);
    let reader = spawn_reader(
        source,
        ReaderContext {
            verifier: verifier.clone(),
            sink: sink.clone(),
            interrupt: Arc::new(TokenInterrupt {
                token: token.clone(),
                emitter: emitter.clone(),
            }),
            demux: demux.clone(),
            human_channel,
            on_human_input: unattended
                .cloned()
                .map(|u| -> Box<dyn Fn() + Send> { Box::new(move || u.on_line(false)) }),
            input_events,
            allow_set_model,
            allow_chat_commands,
            // chela#782: a client that asked for work-queue receipts (chela-tui) keeps
            // `bg` on the old queued path (`input_received`, `input_taken`, then
            // `command_reply`): a mid-turn `user` take would be a turn boundary to it.
            background: if input_events {
                None
            } else {
                Some(bundle.background_query.clone())
            },
            approvals: approvals.clone(),
            plans: plans.clone(),
        },
    );
    if human_channel {
        if let Some(u) = unattended {
            runtime.approval_channel().set_attendance(u.attendance());
        }
        runtime.approval_channel().install(Box::new(SessionGate {
            approvals,
            plans: plans.clone(),
            emitter: emitter.clone(),
            token: token.clone(),
            timeout: approval_timeout(std::env::var("CHELA_APPROVAL_TIMEOUT_SECS").ok().as_deref()),
            // Session-dir mode: a human exists only once an attach opened an epoch.
            verifier: session_dir.as_ref().map(|_| verifier.clone()),
            stdout_delivery: session_dir.is_none(),
            redactor: bundle.secret_redactor.clone(),
        }));
    }

    let mut last_work = Instant::now();
    let (mut code, mut reason) = match &reader {
        Err(error) => {
            elog!("chela: input reader failed to start: {error}");
            (FAIL_CLOSED, Some(EndReason::ReaderDead))
        }
        Ok(reader) => 'session: loop {
            if let Some(end) = terminal_condition(&emitter, signals, &session_dir, last_work) {
                break end;
            }
            match reader.recv_timeout(TICK) {
                Ok(ReaderMessage::WorkQueued) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                }
                Ok(ReaderMessage::End) => break (ExitCode::Clean, None),
                Ok(ReaderMessage::InputRejected { count, bytes }) => {
                    emitter.emit_lossy(&Event::InputRejected {
                        count,
                        bytes,
                        since_seq: emitter.last_seq(),
                    });
                }
                Ok(ReaderMessage::AttachRejected { count }) => {
                    let epoch = verifier
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .epoch();
                    emitter.emit_lossy(&Event::AttachRejected {
                        reason: RejectReason::StaleHello,
                        epoch,
                        count,
                    });
                }
                Ok(ReaderMessage::ReaderDead { error }) => {
                    elog!("chela: input reader stopped: {error}");
                    break (FAIL_CLOSED, Some(EndReason::ReaderDead));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    break (FAIL_CLOSED, Some(EndReason::ReaderDead));
                }
            }
            if proactive.is_none() {
                wake_rx.try_iter().for_each(drop);
                if let Some(halt) = &halt_control {
                    halt.report_hard_after_recv(&mut report_stop);
                }
            }
            // Leftover steers run first, then queued frames in arrival order.
            let mut handled_frame = false;
            loop {
                if handled_frame {
                    refresh_goal_hold(proactive.as_ref(), runtime, &mut held_reported);
                }
                let Some(mut frame) = demux.pop(input_events) else {
                    break;
                };
                handled_frame = true;
                // Keep the old interrupt timing when proactive mode is off.
                if !(if goal_check {
                    turn_may_start(&demux, &emitter, signals, &session_dir, last_work)
                } else {
                    begin_turn(&token, &demux, &emitter, signals, &session_dir, last_work)
                }) {
                    let reject = || not_delivered(&*sink, [&frame]);
                    if input_events {
                        demux.with_waiting(|_| reject());
                    } else {
                        reject();
                    }
                    continue 'session;
                }
                report_input_taken(&emitter, &demux, &frame, input_events);
                show_batches(orchestrate_runs.poll());
                // chela#609: `/retry` runs as a prompt, with every check a prompt goes through.
                let retry = frame.kind == FrameKind::Command && frame.payload["name"] == "retry";
                let mut nothing_to_retry = None;
                let mut retry_state = None;
                if retry {
                    match last_failed.prompt() {
                        Ok((payload, state)) => {
                            retry_state = state;
                            (frame.kind, frame.payload) = (FrameKind::Prompt, payload);
                        }
                        Err(message) => nothing_to_retry = Some(message),
                    }
                }
                let field = |name: &str| {
                    frame
                        .payload
                        .get(name)
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                };
                let command = (frame.kind == FrameKind::Command).then(|| field("name"));
                if goal_check
                    && command_runs_turn(command, field("args"), unattended.is_some())
                    && !begin_turn(&token, &demux, &emitter, signals, &session_dir, last_work)
                {
                    not_delivered(&*sink, [&frame]);
                    continue 'session;
                }
                // chela#651 P1c: user requests run here, between turns, never as a turn.
                if !matches!(frame.kind, FrameKind::Prompt | FrameKind::Steer) {
                    let proposals_reply =
                        unattended
                            .filter(|_| command == Some("proposals"))
                            .map(|u| {
                                proposals::command_reply(
                                    field("args"),
                                    u,
                                    |id, tool, input| {
                                        let halt = halt_control.as_ref();
                                        proposals::Unattended::replay(
                                            runtime, id, tool, input, halt,
                                        )
                                    },
                                    |text| bundle.secret_redactor.redact(text),
                                )
                            });
                    let compact = (frame.kind == FrameKind::Command && field("name") == "compact")
                        .then(|| {
                            proactive::HaltControl::cancel_if_held(halt_control.as_ref(), &token);
                            let text = Some(field("args").trim()).filter(|a| !a.is_empty());
                            runtime.compact_manual(text.map(str::to_string))
                        });
                    demux.set_turn_running(false);
                    if let Some(halt) = &halt_control {
                        halt.report_hard(&mut report_stop);
                    }
                    let id = frame.id().unwrap_or("");
                    if frame.kind == FrameKind::UserShell {
                        let event = user_shell(runtime, id, field("command"));
                        emitter.emit_lossy(&event);
                    } else if frame.kind == FrameKind::ReadFile {
                        let max = frame
                            .payload
                            .get("max_bytes")
                            .and_then(serde_json::Value::as_u64);
                        let (path, read) =
                            (field("path"), runtime.read_user_file(field("path"), max));
                        emitter.emit_lossy(&read_file_result(id, path, read));
                    } else if frame.kind == FrameKind::SetModel {
                        // chela#51: applied here, between turns, in arrival order with
                        // prompts; the history is never touched.
                        let resolved = crate::resolve_set_model(
                            runtime,
                            &mut bundle.model_for_pricing,
                            &bundle.config,
                            &bundle.allowed_tools,
                            bundle.use_subscription_auth,
                            &bundle.secret_redactor,
                            bundle.registry.as_ref(),
                            field("model"),
                        );
                        if let crate::SetModelOutcome::BuildFailed(detail) = &resolved.outcome {
                            elog!(
                                "{}",
                                set_model_failure_line(detail, &bundle.secret_redactor)
                            );
                        }
                        let (audit, result) =
                            model_switch_result(id, resolved, &bundle.secret_redactor);
                        if let Some(audit) = audit {
                            emitter.emit_lossy(&audit);
                        }
                        emitter.emit_lossy(&result);
                    } else if frame.kind == FrameKind::Command {
                        let (name, args) = (field("name"), field("args").trim());
                        let reply = |code: &str, text: &str| {
                            let redactor = &bundle.secret_redactor;
                            say_coded(redactor, Some(&emitter), name, Some(code), text);
                        };
                        if let Some(message) = nothing_to_retry {
                            emitter.emit_lossy(&crate::retry_failed(message));
                        } else if let Some(report) = compact {
                            match report {
                                Ok(report) => {
                                    let (code, text) = compact_reply(&report);
                                    reply(code, &text);
                                }
                                Err(error) => {
                                    let error = error.to_string();
                                    crate::report_interactive_billing_error(
                                        &emitter, None, &error, None,
                                    );
                                    reply("failed", "");
                                }
                            }
                        } else if name == "proposals" {
                            match proposals_reply {
                                Some((code, text)) => reply(code, &text),
                                None => reply("unavailable", "/proposals needs --unattended"),
                            }
                        } else if name == "proactive" {
                            match proactive::framed_command_reply(
                                args,
                                proactive.as_ref(),
                                halt_control.as_ref(),
                                Instant::now(),
                                &mut report_stop,
                            ) {
                                Some((code, text)) => reply(code, &text),
                                None => reply("unavailable", "/proactive needs --proactive"),
                            }
                        } else if crate::conversation_commands::is_file_command(name) {
                            crate::conversation_commands::run_file_command(
                                name,
                                args,
                                runtime,
                                &bundle.secret_redactor,
                                &emitter,
                                true,
                            );
                        } else if name == "goal" {
                            let arg = Some(args).filter(|a| !a.is_empty());
                            let text =
                                crate::handle_goal_command(arg, runtime, &bundle.secret_redactor);
                            if goal_check {
                                let head = proactive::head_for_goal(Some(&bundle.start_cwd));
                                proactive::sync_goal_base(runtime, head.as_deref());
                            }
                            let (state, state_text, saved) = match runtime.goal() {
                                Some(goal) => (
                                    GoalStateKind::Set,
                                    Some(bundle.secret_redactor.display_safe(goal)),
                                    Some(runtime.goal_saved()),
                                ),
                                None => (GoalStateKind::None, None, None),
                            };
                            emitter.emit_lossy(&Event::GoalState {
                                input_id: id.to_string(),
                                state,
                                text: state_text,
                                saved,
                            });
                            reply(goal_code(&text, runtime), &text);
                        } else if name == "model" {
                            crate::handle_model_command(
                                (!args.is_empty()).then(|| args.to_string()),
                                runtime,
                                &mut bundle.model_for_pricing,
                                &None,
                                &emitter,
                                &bundle.config,
                                &bundle.allowed_tools,
                                bundle.use_subscription_auth,
                                &bundle.secret_redactor,
                                bundle.registry.as_ref(),
                            );
                        } else {
                            crate::ChatCommands {
                                runs: &mut orchestrate_runs,
                                redactor: &bundle.secret_redactor,
                                emitter: &emitter,
                                renderer: None,
                                ledger: &usage_ledger,
                                restored: &restored,
                                model: &bundle.model_for_pricing,
                                subscription: bundle.is_agent_model,
                                policy: status_policy,
                                context_gauge: &bundle.context_gauge,
                                skills: &bundle.skill_summaries,
                                mcp_servers: bundle.mcp_server_count,
                                background: &bundle.background_view,
                            }
                            .run(format!("/{name} {args}").trim(), false);
                        }
                    } else if frame.kind == FrameKind::ExternalEdit {
                        // P1c 3b: the user edited it in their own editor; no
                        // identity is recorded (only Edit/Write records one).
                        runtime.mark_reads_stale();
                        runtime.user_shell_ledger().external_edit(field("path"));
                    } else if !runtime.user_shell_ledger().share(field("shell_id")) {
                        emitter.emit_lossy(&Event::Error {
                            code: "share_unknown".to_string(),
                            fatal: false,
                            message: format!(
                                "share: no shareable user_shell `{}`",
                                field("shell_id")
                            ),
                            class: None,
                        });
                    }
                    last_work = Instant::now();
                    if let Some(end) =
                        terminal_condition(&emitter, signals, &session_dir, last_work)
                    {
                        break 'session end;
                    }
                    continue;
                }
                // chela#65 item 6: a prompt that names a skill resolves it BEFORE the
                // attachments and before any event, so a refusal leaves nothing behind
                // (the frame was already acked accepted; no turn, the next prompt works).
                let mut skill_turn = None;
                if let Some(name) = frame
                    .payload
                    .get("skill")
                    .and_then(serde_json::Value::as_str)
                {
                    let refusal = match bundle.skill_files.get(name) {
                        None => Some(("unknown_skill", format!("unknown skill `{name}`"))),
                        Some(path) => match std::fs::read_to_string(path) {
                            Ok(text) => {
                                skill_turn = Some((
                                    name.to_string(),
                                    crate::build_skill_turn(
                                        name,
                                        field("text").trim(),
                                        bundle.is_agent_model,
                                        &text,
                                    ),
                                ));
                                None
                            }
                            Err(e) => Some((
                                "skill_unreadable",
                                format!("could not read skill `{name}`: {:?}", e.kind()),
                            )),
                        },
                    };
                    if let Some((code, message)) = refusal {
                        if !retry {
                            last_failed.refuse_prompt();
                        }
                        demux.set_turn_running(false);
                        emitter.emit_lossy(&Event::Error {
                            code: code.to_string(),
                            fatal: false,
                            message,
                            class: None,
                        });
                        last_work = Instant::now();
                        if let Some(end) =
                            terminal_condition(&emitter, signals, &session_dir, last_work)
                        {
                            break 'session end;
                        }
                        continue;
                    }
                }
                // chela#1330: attachments are read here, at the turn boundary, through
                // the confined reader; one refusal refuses the whole prompt before
                // any provider call (the frame was already acked accepted).
                let mut attachment_block = chela_kernel::AttachmentBlock::default();
                if let Some(items) = frame
                    .payload
                    .get("attachments")
                    .and_then(serde_json::Value::as_array)
                {
                    let paths: Vec<String> = items
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect();
                    match runtime.prompt_attachments(&paths) {
                        Ok(block) => attachment_block = block,
                        Err(refusal) => {
                            if !retry {
                                last_failed.refuse_prompt();
                            }
                            demux.set_turn_running(false);
                            emitter.emit_lossy(&Event::Error {
                                code: "attachment_refused".to_string(),
                                fatal: false,
                                message: format!(
                                    "attachment {}/{} refused: {}",
                                    refusal.index, refusal.total, refusal.policy_id
                                ),
                                class: None,
                            });
                            last_work = Instant::now();
                            if let Some(end) =
                                terminal_condition(&emitter, signals, &session_dir, last_work)
                            {
                                break 'session end;
                            }
                            continue;
                        }
                    }
                }
                let files = frame.files();
                let mut pictures = Vec::new();
                if !files.is_empty() {
                    // Retry reopens the file and verifies the digest in the signed
                    // frame, rather than trusting a path or a cached copy.
                    let model = runtime
                        .api_client_ref()
                        .active_model()
                        .unwrap_or(&bundle.model_for_pricing);
                    let supports_pictures = crate::model_supports_pictures(model);
                    match runtime.tool_executor_mut().prompt_files(
                        files
                            .iter()
                            .map(|f| (f.path.as_str(), f.sha256.as_str(), f.name.as_str())),
                        attachment_block.raw_bytes,
                        supports_pictures,
                    ) {
                        Ok((text, images)) => {
                            attachment_block.text.push_str(&text);
                            pictures = images;
                        }
                        Err(refusal) => {
                            if !retry {
                                last_failed.refuse_prompt();
                            }
                            demux.set_turn_running(false);
                            emitter.emit_lossy(&Event::Error {
                                code: "prompt_file_refused".to_string(),
                                fatal: false,
                                message: format!(
                                    "file {}/{} refused: {}",
                                    refusal.index, refusal.total, refusal.policy_id
                                ),
                                class: None,
                            });
                            last_work = Instant::now();
                            if let Some(end) =
                                terminal_condition(&emitter, signals, &session_dir, last_work)
                            {
                                break 'session end;
                            }
                            continue;
                        }
                    }
                }
                if goal_check
                    && !begin_turn(&token, &demux, &emitter, signals, &session_dir, last_work)
                {
                    not_delivered(&*sink, [&frame]);
                    continue 'session;
                }
                for denial in &attachment_block.denied {
                    emitter.emit_lossy(&Event::Error {
                        code: "attachment_denied".to_string(),
                        fatal: false,
                        message: format!(
                            "attachment {}/{} ({}) not attached: denied by the read policy ({})",
                            denial.index, denial.total, denial.label, denial.policy_id
                        ),
                        class: None,
                    });
                }
                runtime.set_attachment_block(attachment_block.text);
                runtime.set_prompt_pictures(pictures);
                proactive::HaltControl::cancel_if_held(halt_control.as_ref(), &token);
                let (input, skill) = match skill_turn {
                    Some((name, (user_msg, skill_context))) => {
                        runtime.set_original_skill_input(field("text"), &name);
                        emitter.emit_lossy(&Event::SkillLoaded { name });
                        (user_msg, Some(skill_context))
                    }
                    None => (field("text").to_owned(), None),
                };
                // chela#417: held, and written by the emitter right before this prompt's
                // first `turn_start`, so a prompt the kernel never opens a turn for
                // (duplicate, goal-load refusal, early failure) emits no `task_start`.
                emitter.defer_task_start(task_start_event(
                    runtime.current_task_number(),
                    field("text"),
                    bundle.log_prompts,
                    &bundle.model_for_pricing,
                    &bundle.secret_redactor,
                ));
                let goal = goal_check.then(|| TurnGoal::begin(runtime, &bundle.start_cwd, false));
                demux.open_steering();
                let retried_goal = retry_state.as_ref().map(|state| state.goal.clone());
                if retry {
                    runtime.retry_with(retry_state, true);
                }
                // The reader fenced the ID.
                if field("type") == "steer"
                    || (!terminal_chat && field("type") == "prompt" && frame.id().is_some())
                {
                    runtime.set_framed_prompt(field("text"));
                }
                let result = match skill {
                    Some(skill_context) => runtime.run_turn_with_skill(&input, &skill_context),
                    None => runtime.run_turn(input),
                };
                chela_tools::turn_files::end_turn();
                close_turn(&emitter, &demux, &*sink, &token, &result);
                if let Some(halt) = &halt_control {
                    halt.report_hard(&mut report_stop);
                }
                ack_skipped_steer(&*sink, &frame, &result);
                last_work = Instant::now();
                if let Some(goal) = goal {
                    goal.finish(runtime, &bundle.start_cwd, &emitter, &result);
                }
                if terminal_chat {
                    auth_unresolved = unresolved_auth_after_turn(auth_unresolved, &result);
                }
                last_failed.turn_ended(
                    Some(&frame.payload),
                    &result,
                    runtime,
                    retried_goal.as_deref(),
                );
                TASKS_COMPLETED.fetch_add(
                    finish_turn(
                        &emitter,
                        &result,
                        usage_ledger.end_turn(),
                        &bundle.secret_redactor,
                    ),
                    Ordering::Relaxed,
                );
                report_budget_close(proactive.as_ref(), &emitter);
                if let Some(end) = terminal_condition(&emitter, signals, &session_dir, last_work) {
                    break 'session end;
                }
            }
            if demux.stdin_closed() {
                continue;
            }
            let Some(p) = &proactive else { continue };
            if let proactive::Wake::Turn { text, source } = next_framed_wake(
                p,
                &wake_rx,
                runtime,
                &emitter,
                &mut stop_reported,
                &mut held_reported,
                &demux,
                || turn_may_start(&demux, &emitter, signals, &session_dir, last_work),
            ) {
                let mut event = task_start_event(
                    runtime.current_task_number(),
                    &text,
                    bundle.log_prompts,
                    &bundle.model_for_pricing,
                    &bundle.secret_redactor,
                );
                if let Event::TaskStart { wake_source, .. } = &mut event {
                    *wake_source = Some(source);
                }
                if let Some(result) = run_wake_turn(
                    runtime,
                    text,
                    event,
                    &bundle.start_cwd,
                    &*sink,
                    &token,
                    halt_control.as_ref(),
                    &demux,
                    &emitter,
                    signals,
                    &session_dir,
                    last_work,
                ) {
                    last_work = Instant::now();
                    last_failed.turn_ended(None, &result, runtime, None);
                    if terminal_chat {
                        auth_unresolved = unresolved_auth_after_turn(auth_unresolved, &result);
                    }
                    TASKS_COMPLETED.fetch_add(
                        finish_turn(
                            &emitter,
                            &result,
                            usage_ledger.end_turn(),
                            &bundle.secret_redactor,
                        ),
                        Ordering::Relaxed,
                    );
                    if let Some(halt) = &halt_control {
                        halt.report_hard(&mut report_stop);
                    }
                    report_budget_close(Some(p), &emitter);
                    refresh_goal_hold(Some(p), runtime, &mut held_reported);
                }
            }
        },
    };

    if let Some(halt) = &halt_control {
        halt.report_hard(&mut report_stop);
    }
    // chela#339: the loop is over; a stalled-stderr watchdog must not cut the teardown short.
    crate::interactive_signals::mark_orderly_shutdown();
    // Halt and drain FIRST, then join the reader (it sees the halt at its
    // next poll), so no ack can land after process_end.
    let undelivered = demux.close_and_drain();
    // chela#651 P1d: end the current plan before process_end, so no plan
    // event can follow it (the reader's exit calls it too; idempotent).
    plans.close();
    drop(reader);
    // Rule 4: notes no turn will read are discarded at teardown, and counted.
    let discarded = plans.discard_notes();
    if discarded > 0 {
        elog!("chela: {discarded} plan note(s) discarded at teardown");
    }
    not_delivered(&*sink, &undelivered);
    show_batches(orchestrate_runs.exit_notice());
    // chela#705: as the plain loop does, before the exit sweep ends what still runs.
    runtime.save_ready_notices();
    if demux.stdin_closed() && reason == Some(EndReason::ReaderDead) {
        _exit_guard.finish(bundle.background.as_deref());
    }
    // Catch SIGINT during orderly teardown without overriding a fail-closed outcome.
    if code != FAIL_CLOSED && matches!(signals.outcome(), Some((ExitCode::Interrupted, _))) {
        (code, reason) = (ExitCode::Interrupted, Some(EndReason::Signal));
    }
    let code = end_session(
        &emitter,
        &session_dir,
        TASKS_COMPLETED.load(Ordering::Relaxed),
        started,
        framed_exit_code(code, reason, auth_unresolved),
        reason,
        usage_ledger.process(),
    );
    if let Some(dir) = &session_dir {
        let status = if code == ExitCode::Clean {
            SessionStatus::Ended
        } else {
            SessionStatus::Failed
        };
        write_status_best_effort(dir, status);
    }
    code
}

/// chela#651 P1c (K4): the `read_file_result` for frame `id`.
fn read_file_result(
    id: &str,
    path: &str,
    read: Result<chela_kernel::UserFileRead, chela_kernel::UserReadRefusal>,
) -> Event {
    let (content, size, refused, reason) = match read {
        Ok(read) => (Some(read.content), Some(read.size), None, None),
        Err(refusal) => (None, None, Some(refusal.policy_id), Some(refusal.reason)),
    };
    Event::ReadFileResult {
        id: id.to_string(),
        path: path.to_string(),
        content,
        size,
        refused,
        reason,
    }
}

/// chela#51: the stderr line for a failed switch: the build's detail with every known
/// secret redacted (the resolver already removed the requested model name).
fn set_model_failure_line(
    detail: &str,
    redactor: &chela_context::redactor::SecretRedactor,
) -> String {
    format!("chela: set_model failed: {}", redactor.redact(detail))
}

/// chela#51: the `model_switch_result` for frame `id`, plus the audit `model_switch`
/// event that precedes it on a success. A failure result names no model and has no
/// free text: the code and the target's provider label only.
/// chela#541 item 7: the model names are redacted and made one control-free line.
fn model_switch_result(
    id: &str,
    resolved: crate::SetModelResolved,
    redactor: &chela_context::redactor::SecretRedactor,
) -> (Option<Event>, Event) {
    use crate::SetModelOutcome as Outcome;
    let name = |model: String| redactor.one_line_safe(&model);
    let provider = resolved.provider.map(str::to_string);
    let result =
        |code: &str, from: Option<String>, to: Option<String>, pictures| Event::ModelSwitchResult {
            id: id.to_string(),
            code: code.to_string(),
            from,
            to,
            provider: provider.clone(),
            provider_changed: None,
            in_chain: None,
            auth: None,
            pictures,
        };
    match resolved.outcome {
        Outcome::Switched {
            from,
            to,
            in_chain,
            provider_changed,
            auth,
        } => {
            let pictures = Some(crate::model_supports_pictures(&to));
            let (from, to) = (name(from), name(to));
            let audit = Event::ModelSwitch {
                from: from.clone(),
                to: to.clone(),
            };
            let mut event = result("switched", Some(from), Some(to), pictures);
            if let Event::ModelSwitchResult {
                provider_changed: changed,
                in_chain: chain,
                auth: auth_field,
                ..
            } = &mut event
            {
                *changed = Some(provider_changed);
                *chain = Some(in_chain);
                *auth_field = Some(auth.to_string());
            }
            (Some(audit), event)
        }
        Outcome::AlreadyActive { model } => {
            let pictures = Some(crate::model_supports_pictures(&model));
            let model = name(model);
            (
                None,
                result("already_active", Some(model.clone()), Some(model), pictures),
            )
        }
        Outcome::Invalid => (None, result("invalid_model", None, None, None)),
        Outcome::RestartRequired => (None, result("restart_required", None, None, None)),
        Outcome::SignInRequired => (None, result("sign_in_required", None, None, None)),
        Outcome::BuildFailed(_) => (None, result("build_failed", None, None, None)),
    }
}

/// chela#651 P1c (K3): run a `user_shell` command and shape its result event;
/// a run is kept in `ledger` so the user can `share` it.
fn user_shell<C, T>(
    runtime: &mut chela_kernel::ConversationRuntime<C, T>,
    id: &str,
    command: &str,
) -> Event
where
    C: chela_kernel::ApiClient,
    T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
{
    let (exit_code, output, truncated, blocked) = match runtime.run_user_shell(command) {
        UserShellOutcome::Ran(run) => {
            runtime.user_shell_ledger().record(id, command, &run);
            (run.exit_code, run.output, run.truncated, None)
        }
        UserShellOutcome::Blocked { policy_id, reason } => (None, reason, false, Some(policy_id)),
        UserShellOutcome::Failed(error) => (None, error, false, None),
    };
    Event::UserShellResult {
        id: id.to_string(),
        exit_code,
        output,
        truncated,
        blocked,
    }
}

#[derive(Default)]
struct ProcessStartInfo {
    model: String,
    provider: Option<String>,
    /// The cwd the runtime build read once (chela#162 151.3). Empty only when the build failed
    /// before reading it: then only what was asked for is known, and "" says "not known".
    cwd: String,
    skill_count: usize,
    mcp_server_count: usize,
    mcp_servers: Vec<String>,
    mcp_servers_unlisted: usize,
    skills: Vec<chela_transport::SkillEntry>,
    instructions: Vec<chela_transport::InstructionLayer>,
    facts: chela_transport::StartFacts,
    input_events: bool,
}

fn channel_opt_in(human_channel: bool, marker: Option<&str>) -> bool {
    human_channel && marker == Some("1")
}

fn report_input_taken(emitter: &StreamEmitter, demux: &Demux, frame: &Frame, input_events: bool) {
    use chela_transport::InputSource::{Steer, User};
    let (source, kind) = match frame.kind {
        FrameKind::Steer => (Steer, InputKind::Turn),
        _ if !input_events => return,
        FrameKind::Prompt => (User, InputKind::Turn),
        // Like the plain REPL, /retry is a command even when it runs a turn.
        FrameKind::Command | FrameKind::SetModel => (User, InputKind::Command),
        _ => (User, InputKind::Skip),
    };
    demux.with_waiting(|waiting| {
        emitter.emit_lossy(&Event::InputTaken {
            input_seq: frame.n(),
            source,
            kind,
            waiting,
        })
    });
}

/// The framed session's exit status before delivery failures are checked.
fn framed_exit_code(code: ExitCode, reason: Option<EndReason>, auth_unresolved: bool) -> ExitCode {
    // A signal keeps the framed session's historical exit status even after an auth error.
    crate::auth_exit_code(code, auth_unresolved && reason != Some(EndReason::Signal))
}

fn unresolved_auth_after_turn(
    unresolved: bool,
    result: &Result<TurnSummary, RuntimeError>,
) -> bool {
    match result {
        Ok(_) => false,
        Err(error) => {
            unresolved
                || (!error.is_transient()
                    && crate::exit_outcome_for_turn_error(error).0 == ExitCode::ProviderAuth)
        }
    }
}

fn process_start(info: ProcessStartInfo) -> Event {
    Event::ProcessStart {
        pictures: crate::model_supports_pictures(&info.model),
        model: info.model,
        provider: info.provider,
        cwd: info.cwd,
        version: chela_policy::BUILD_VERSION.to_string(),
        interactive: true,
        skill_count: info.skill_count,
        mcp_server_count: info.mcp_server_count,
        mcp_servers: info.mcp_servers,
        mcp_servers_unlisted: info.mcp_servers_unlisted,
        skills: info.skills,
        instructions: info.instructions,
        parent_call_id: None,
        input_events: info.input_events,
        facts: info.facts,
    }
}

fn process_end(
    tasks: u32,
    started: Instant,
    code: ExitCode,
    reason: Option<EndReason>,
    (usage, total_cost_usd): ProcessSpend,
) -> Event {
    Event::ProcessEnd {
        tasks_completed: tasks,
        total_cost_usd,
        duration_secs: started.elapsed().as_secs_f64(),
        exit_code: code.code(),
        reason,
        usage,
    }
}

/// The process's usage sums and the sum of its calls' costs, `None` when unknown (chela#869).
type ProcessSpend = crate::TurnSpend;

/// Start a queued turn: re-arm the token, mark the turn running, then do the
/// sticky re-check. Returns false — with the turn NOT marked running — when a
/// session-ending condition was published, even if its cancel was just erased
/// by this re-arm (see [`TerminalGuard`] for the publish-then-cancel rule).
fn begin_turn(
    token: &CancellationToken,
    demux: &Demux,
    emitter: &StreamEmitter,
    signals: &SignalThread,
    session_dir: &Option<PathBuf>,
    last_work: Instant,
) -> bool {
    token.reset();
    demux.set_turn_running(true);
    if turn_may_start(demux, emitter, signals, session_dir, last_work) {
        return true;
    }
    demux.set_turn_running(false);
    false
}

fn command_runs_turn(command: Option<&str>, args: &str, unattended: bool) -> bool {
    command == Some("compact")
        || (unattended
            && command == Some("proposals")
            && args.split_whitespace().next() == Some("approve"))
}

fn report_budget_close(p: Option<&proactive::Proactive>, emitter: &StreamEmitter) {
    if let Some(p) = p {
        for event in proactive::budget_closed_event(p.budget.as_deref(), &p.hub) {
            emitter.emit_lossy(&event);
        }
    }
}

fn refresh_goal_hold<
    C: chela_kernel::ApiClient,
    T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
>(
    p: Option<&proactive::Proactive>,
    runtime: &chela_kernel::ConversationRuntime<C, T>,
    held_reported: &mut Option<String>,
) {
    if let Some(p) = p {
        if proactive::goal_gate(
            runtime.session_store(),
            runtime.goal_state(),
            runtime.goal().is_some(),
        )
        .is_ok()
        {
            p.goal_held.store(false, Ordering::SeqCst);
            *held_reported = None;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn next_framed_wake<
    C: chela_kernel::ApiClient,
    T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
>(
    proactive: &proactive::Proactive,
    nudges: &std::sync::mpsc::Receiver<PlainInput>,
    runtime: &chela_kernel::ConversationRuntime<C, T>,
    emitter: &StreamEmitter,
    stop_reported: &mut (Stop, bool),
    held_reported: &mut Option<String>,
    demux: &Demux,
    may_start: impl FnOnce() -> bool,
) -> proactive::Wake {
    let nudged = nudges.try_iter().count() != 0;
    let mut report = |report: proactive::WakeReport<'_>| {
        if let proactive::WakeReport::Event(event) = report {
            emitter.emit_lossy(event);
        }
    };
    let stop = proactive::stop_after_recv(proactive, stop_reported, &mut |event| {
        emitter.emit_lossy(event)
    });
    if !nudged {
        return proactive::Wake::Idle;
    }
    if !demux.is_idle() || !may_start() {
        proactive.nudged.store(false, Ordering::SeqCst);
        return proactive::Wake::Idle;
    }
    proactive::next_wake(
        proactive,
        || (!demux.is_idle()).then_some(proactive::AfterWake::Nothing),
        stop,
        runtime,
        held_reported,
        &mut report,
    )
}

struct TurnGoal {
    head: Option<String>,
    was_done: bool,
}

impl TurnGoal {
    fn begin<
        C: chela_kernel::ApiClient,
        T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
    >(
        runtime: &mut chela_kernel::ConversationRuntime<C, T>,
        cwd: &Path,
        wake: bool,
    ) -> Self {
        Self {
            head: proactive::head_for_goal(Some(cwd)),
            was_done: proactive::before_turn(runtime, wake),
        }
    }

    fn finish<
        C: chela_kernel::ApiClient,
        T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
    >(
        self,
        runtime: &mut chela_kernel::ConversationRuntime<C, T>,
        cwd: &Path,
        emitter: &StreamEmitter,
        result: &Result<TurnSummary, RuntimeError>,
    ) {
        let failed = !matches!(result, Ok(summary) if summary.ended != TurnEnd::Interrupted);
        if let Some(event) = proactive::after_turn(
            runtime,
            self.head.as_deref(),
            self.was_done,
            failed,
            Some(cwd),
        ) {
            emitter.emit_lossy(&event);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_wake_turn<
    C: chela_kernel::ApiClient,
    T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
>(
    runtime: &mut chela_kernel::ConversationRuntime<C, T>,
    text: String,
    task_start: Event,
    cwd: &Path,
    sink: &dyn ReaderEventSink,
    token: &CancellationToken,
    halt: Option<&proactive::HaltControl>,
    demux: &Demux,
    emitter: &StreamEmitter,
    signals: &SignalThread,
    session_dir: &Option<PathBuf>,
    last_work: Instant,
) -> Option<Result<TurnSummary, RuntimeError>> {
    if !begin_turn(token, demux, emitter, signals, session_dir, last_work) {
        return None;
    }
    proactive::HaltControl::cancel_if_held(halt, token);
    let goal = TurnGoal::begin(runtime, cwd, true);
    emitter.defer_task_start(task_start);
    demux.open_steering();
    // Wake text is model input only: no command dispatch.
    let result = runtime.run_turn(text);
    chela_tools::turn_files::end_turn();
    close_turn(emitter, demux, sink, token, &result);
    goal.finish(runtime, cwd, emitter, &result);
    Some(result)
}

fn close_turn(
    emitter: &StreamEmitter,
    demux: &Demux,
    sink: &dyn ReaderEventSink,
    token: &CancellationToken,
    result: &Result<TurnSummary, RuntimeError>,
) {
    emitter.discard_deferred_task_start();
    let dropped = demux.end_turn(sink, || discard_steers(token, result));
    not_delivered(sink, &dropped);
    // Explain writes that could not record file identity.
    for note in chela_tools::take_session_notes() {
        emitter.emit_lossy(&Event::SessionNote {
            kind: note.kind.to_string(),
            path: note.path.display().to_string(),
            errno: note.errno,
        });
    }
}

/// chela#417: the `task_start` for one framed prompt, as `-p` and the plain REPL emit it.
/// No `task_end` and no
/// `archive_completed_task` follow in this mode: archiving writes an archive record to the
/// session file and clears the task state and budget, which a framed session has never done
/// per prompt, so the task number is per session (the kernel's current task number).
fn task_start_event(
    task_number: u32,
    prompt: &str,
    log_prompts: bool,
    model: &str,
    redactor: &chela_context::redactor::SecretRedactor,
) -> Event {
    let (prompt, prompt_truncated) = crate::truncate_prompt(prompt, log_prompts, redactor);
    Event::TaskStart {
        task_number,
        prompt,
        prompt_truncated,
        model: Some(model.to_string()),
        wake_source: None,
    }
}

fn discard_steers(token: &CancellationToken, result: &Result<TurnSummary, RuntimeError>) -> bool {
    // A stop can arrive after the kernel's last check.
    token.is_cancelled()
        || matches!(result, Ok(turn) if matches!(turn.ended, TurnEnd::Interrupted | TurnEnd::ContextExhausted))
        || matches!(result, Err(error) if !error.is_transient() || error.is_context_overflow())
}

fn ack_skipped_steer(
    sink: &dyn ReaderEventSink,
    frame: &Frame,
    result: &Result<TurnSummary, RuntimeError>,
) {
    if frame.kind == FrameKind::Steer
        && matches!(result, Ok(turn) if turn.ended == TurnEnd::DuplicateSkipped)
    {
        not_delivered(sink, [frame]);
    }
}

/// Report a finished turn. `emit_lossy` records a stdout delivery failure,
/// which `terminal_condition` (checked right after) and `final_exit_code`
/// act on — so an undelivered `turn_end` ends the session with exit 10. Returns the count of turns run.
fn finish_turn(
    emitter: &StreamEmitter,
    result: &Result<chela_kernel::TurnSummary, chela_kernel::RuntimeError>,
    (usage, cost_usd): crate::TurnSpend,
    redactor: &chela_context::redactor::SecretRedactor,
) -> u32 {
    match result {
        Ok(summary) => emitter.emit_lossy(&Event::TurnEnd {
            stop_reason: crate::stop_reason_for(summary).to_string(),
            cost_usd,
            context_exhausted: summary.context_exhausted,
            usage,
        }),
        // The TurnEnd closes the lifecycle pair the kernel's turn_start
        // opened (chela#280), exactly as the plain REPL does on a turn error.
        Err(error) => {
            emitter.emit_lossy(&Event::Error {
                code: "turn_error".to_string(),
                fatal: false,
                message: redactor.redact_for_display_json(&error.to_string()),
                class: Some(crate::turn_error_class(error)),
            });
            emitter.emit_lossy(&Event::TurnEnd {
                stop_reason: "error".to_string(),
                cost_usd,
                context_exhausted: false,
                usage,
            });
        }
    }
    u32::from(!matches!(result, Ok(turn) if turn.ended == TurnEnd::DuplicateSkipped))
}

/// The sticky re-check after the supervisor re-arms the token: a queued turn
/// starts only if no session-ending condition was published.
fn turn_may_start(
    demux: &Demux,
    emitter: &StreamEmitter,
    signals: &SignalThread,
    session_dir: &Option<PathBuf>,
    last_work: Instant,
) -> bool {
    !demux.is_halted() && terminal_condition(emitter, signals, session_dir, last_work).is_none()
}

/// The session has failed closed: its spool, or (no session dir) its stdout delivery.
fn failed_closed(emitter: &StreamEmitter, session_dir: &Option<PathBuf>) -> bool {
    emitter.spool_failed() || (session_dir.is_none() && emitter.delivery_failed())
}

/// The longest wait for a forced exit that already told how the session ended.
const FORCED_EXIT_WAIT: Duration = Duration::from_secs(10);

/// chela#651 P1d: emit `process_end` with the code the process exits with, so a
/// session that failed closed (an event lost at close included) says so on the
/// wire; a `process_end` that is itself lost still fails the exit status.
fn end_session(
    emitter: &StreamEmitter,
    session_dir: &Option<PathBuf>,
    tasks: u32,
    started: Instant,
    code: ExitCode,
    reason: Option<EndReason>,
    spend: ProcessSpend,
) -> ExitCode {
    let code = if failed_closed(emitter, session_dir) {
        FAIL_CLOSED
    } else {
        code
    };
    emitter.emit_lossy(&process_end(tasks, started, code, reason, spend));
    // A forced exit that wrote its own end first also ends the process, after its sweep.
    // Leave that to it: returning here could exit with a code the event did not name.
    let waited = Instant::now();
    while emitter
        .process_end_code()
        .is_some_and(|told| told != code.code())
        && waited.elapsed() < FORCED_EXIT_WAIT
    {
        std::thread::sleep(Duration::from_millis(25));
    }
    final_exit_code(emitter, session_dir, code, reason)
}

/// The session's exit code after `process_end` was written: a failed spool,
/// or undelivered events in framed stdout mode (non-EPIPE), overrides
/// everything — the session never reports success. The `event delivery
/// failed` line names the ending cause only when delivery WAS the cause;
/// any other ending keeps its own cause in the message.
fn final_exit_code(
    emitter: &StreamEmitter,
    session_dir: &Option<PathBuf>,
    code: ExitCode,
    reason: Option<EndReason>,
) -> ExitCode {
    if !failed_closed(emitter, session_dir) {
        return code;
    }
    if session_dir.is_none() {
        if reason == Some(EndReason::DeliveryFailed) {
            elog!("chela: event delivery failed — session is fail-closed");
        } else {
            elog!("chela: session ended ({reason:?}); event delivery also failed");
        }
    }
    FAIL_CLOSED
}

/// Every terminal condition, checked at the top of each supervisor iteration,
/// after each turn, and in the sticky re-check — never only on idle ticks.
fn terminal_condition(
    emitter: &StreamEmitter,
    signals: &SignalThread,
    session_dir: &Option<PathBuf>,
    last_work: Instant,
) -> Option<(ExitCode, Option<EndReason>)> {
    if emitter.spool_failed() {
        return Some((FAIL_CLOSED, None));
    }
    if session_dir.is_none() && emitter.delivery_failed() {
        return Some((FAIL_CLOSED, Some(EndReason::DeliveryFailed)));
    }
    if let Some((code, reason)) = signals.outcome() {
        return Some((code, Some(reason)));
    }
    if session_dir.as_deref().is_some_and(input_spool_overflowed) {
        return Some((FAIL_CLOSED, Some(EndReason::InputSpoolOverflow)));
    }
    if session_dir.is_some() && last_work.elapsed() >= IDLE_TIMEOUT {
        return Some((ExitCode::Clean, Some(EndReason::IdleTimeout)));
    }
    None
}

/// True when the input spool crossed the 64 MiB fail-closed cap (plan 5a).
fn input_spool_overflowed(dir: &Path) -> bool {
    std::fs::metadata(dir.join(INPUT_SPOOL)).is_ok_and(|m| m.len() > INPUT_SPOOL_MAX_BYTES)
}

/// `chela --attach <dir> [--from-seq N] [--steal]`: validate the dir as a
/// private chela session, take the single-writer lock, replay then follow
/// `events.ndjson`, and append stdin lines to `input.ndjson`. Never writes
/// to `events.ndjson`. Ends when stdin closes (the kernel keeps running), or
/// when the kernel is gone: cleanly if its last event is `process_end`,
/// otherwise reporting the failure.
pub fn run_attach(options: AttachOptions) -> ExitCode {
    let dir = &options.dir;
    let home = chela_kernel::default_home().ok();
    if let Err(error) = validate_private_session_dir(dir, home.as_deref()) {
        elog!("chela: cannot attach to {}: {error}", dir.display());
        return ExitCode::TaskFailed;
    }
    let lock = if options.steal {
        AttachLock::acquire_stealing(dir, Duration::from_secs(5))
    } else {
        AttachLock::acquire(dir)
    };
    let _lock = match lock {
        Ok(lock) => lock,
        Err(error) => {
            elog!("chela: {error}");
            return ExitCode::TaskFailed;
        }
    };
    match replay_and_follow(dir, options.from_seq) {
        Ok(()) => ExitCode::Clean,
        Err(error) => {
            elog!("chela: {error}");
            ExitCode::TaskFailed
        }
    }
}

fn read_pid(dir: &Path) -> Result<u32, String> {
    let text = std::fs::read_to_string(dir.join(PID_FILE))
        .map_err(|error| format!("session has no readable pid file ({error})"))?;
    text.trim()
        .parse()
        .map_err(|_| format!("session pid file is not a pid: {:?}", text.trim()))
}

/// Replay every complete event line (`seq > from_seq`, or all), then follow
/// new complete lines every 100 ms. Lines are written only when they parse as
/// a JSON object with a `seq` (the spool is serde output, so control bytes are
/// escaped; anything else is skipped, never forwarded to the terminal).
fn replay_and_follow(dir: &Path, from_seq: Option<u64>) -> Result<(), String> {
    replay_and_follow_if(
        chela_policy::process_registry::process_tree_supervision_supported(),
        dir,
        from_seq,
    )
}

/// chela#1211: off unix `pid_alive` is false for every pid, which the loop below would
/// read as "the session has ended". The follow entry refuses first instead; `supported`
/// is a parameter so a test can drive the refusal on Linux.
fn replay_and_follow_if(supported: bool, dir: &Path, from_seq: Option<u64>) -> Result<(), String> {
    if !supported {
        return Err(
            "following a session is unsupported on this OS (no process liveness check)".to_string(),
        );
    }
    let pid = read_pid(dir)?;
    let mut events = open_session_file(dir, EVENTS_SPOOL, false).map_err(|e| e.to_string())?;
    let input_dir = dir.to_path_buf();
    let stdin_thread = std::thread::spawn(move || -> Result<(), String> {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let line = line.map_err(|error| format!("stdin read failed: {error}"))?;
            chela_transport::session_spool::session::append_input_line(&input_dir, &line)
                .map_err(|error| format!("input spool append failed: {error}"))?;
        }
        Ok(())
    });
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut splitter = LineSplitter::default();
    let mut lines = Vec::new();
    // The last event, when it is process_end: (exit_code, reason). `None` when
    // the last complete event is anything else.
    let mut last_end: Option<(i64, Option<String>)> = None;
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let mut read_any = false;
        loop {
            let n = events
                .read(&mut chunk)
                .map_err(|error| format!("event spool read failed: {error}"))?;
            if n == 0 {
                break;
            }
            read_any = true;
            splitter.feed(&chunk[..n], usize::MAX, &mut lines);
        }
        for line in lines.drain(..) {
            let BoundedLine::Line(line) = line else {
                continue;
            };
            // A full parse is the point: only a valid JSON event reaches the
            // terminal (serde escapes control bytes), never raw spool bytes.
            // chela#512: the spool is a final output; its fields are read gated (the line
            // itself is passed through as written).
            let parsed = chela_transport::scrub::ChildLine::parse(line.as_bytes(), "child-output")
                .map(chela_transport::scrub::ChildLine::into_value);
            let Some((seq, kind)) = parsed.as_ref().and_then(|v| {
                Some((
                    v.get("seq")?.as_u64()?,
                    v.get("type")?.as_str()?.to_string(),
                ))
            }) else {
                elog!("chela: skipping a non-event line in {EVENTS_SPOOL}");
                continue;
            };
            last_end = (kind == "process_end").then(|| {
                let event = parsed.as_ref();
                (
                    // A process_end without exit_code is not trusted as clean.
                    event
                        .and_then(|v| v.get("exit_code")?.as_i64())
                        .unwrap_or(-1),
                    event.and_then(|v| Some(v.get("reason")?.as_str()?.to_string())),
                )
            });
            if from_seq.is_none_or(|n| seq > n) {
                writeln!(out, "{line}").map_err(|error| format!("stdout write failed: {error}"))?;
            }
        }
        out.flush()
            .map_err(|error| format!("stdout write failed: {error}"))?;
        if stdin_thread.is_finished() {
            return stdin_thread
                .join()
                .map_err(|_| "stdin thread panicked".to_string())?;
        }
        if !read_any && !pid_alive(pid) {
            return match last_end {
                Some((0, reason)) => {
                    let how = reason.map(|r| format!(" ({r})")).unwrap_or_default();
                    elog!("chela: the session has ended{how}");
                    Ok(())
                }
                Some((code, reason)) => Err(session_failure(code, reason.as_deref())),
                None => Err(format!(
                    "session failed (spool write error or crash) — pid {pid} is dead with no process_end"
                )),
            };
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The attach-side report for a session whose `process_end` carries a
/// non-zero `exit_code`: the kernel failed closed and said why (plan P1a: the
/// attach maps the reason, e.g. input-spool overflow, not a generic error).
fn session_failure(exit_code: i64, reason: Option<&str>) -> String {
    let cause = match reason {
        Some("input_spool_overflow") => "input spool exceeded 64 MiB, session closed",
        Some("reader_dead") => "the session's input reader stopped",
        Some("signal_thread_dead") => "the session's signal handling failed",
        Some("startup_failed") => "the session failed to start",
        Some("delivery_failed") => "the session could not deliver its events",
        Some(other) => other,
        None => "the session failed (spool write error or crash)",
    };
    format!("session failed — {cause} (exit {exit_code})")
}

#[cfg(test)]
mod tests {
    #[test]
    fn framed_exit_guard_drops_before_runtime_bundle() {
        let source = include_str!("session_mode.rs");
        let body = source.split_once("\nfn run_framed_loop(").unwrap().1;
        let body = body.split_once("\n}\n").unwrap().0;
        let bundle = body
            .lines()
            .position(|line| line.starts_with("    let mut bundle = "));
        let guard = body.lines().position(|line| {
            line == "    let _exit_guard = crate::interactive_signals::ExitGuard;"
        });
        assert!(
            matches!((bundle, guard), (Some(bundle), Some(guard)) if bundle < guard),
            "the guard must be bound in the function scope after the runtime bundle"
        );
    }

    /// chela#34: an accepted attach re-emits the latest plan snapshot, same revision, flagged
    /// `replay`, right after `attach_changed`; with no plan yet only `attach_changed` goes out.
    #[test]
    fn attach_replays_the_latest_plan() {
        use chela_transport::plan_snapshot::StepStatus;
        use chela_transport::session_spool::reader::ReaderEventSink;
        #[derive(Clone, Default)]
        struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let capture = Capture::default();
        let emitter = StreamEmitter::new(Box::new(capture.clone()), "t");
        let events = || -> Vec<serde_json::Value> {
            String::from_utf8(capture.0.lock().unwrap().clone())
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        };
        let sink = super::EmitterSink {
            emitter: emitter.clone(),
            redactor: chela_context::redactor::SecretRedactor::new(&Default::default()),
        };
        sink.attach_changed(1, "n1");
        assert_eq!(events().len(), 1);
        emitter.emit_lossy(&chela_transport::Event::TaskStart {
            task_number: 1,
            prompt: None,
            prompt_truncated: false,
            model: None,
            wake_source: None,
        });
        emitter.plan_snapshot(vec![("a".into(), StepStatus::InProgress)]);
        sink.attach_changed(2, "n2");
        let all = events();
        let types: Vec<&str> = all.iter().map(|e| e["type"].as_str().unwrap()).collect();
        assert_eq!(
            types,
            [
                "attach_changed",
                "task_start",
                "plan",
                "attach_changed",
                "plan"
            ]
        );
        assert_eq!(all[4]["revision"], all[2]["revision"]);
        assert_eq!(all[4]["replay"], true);
        assert!(all[2].get("replay").is_none());
        assert_eq!(all[4]["steps"], all[2]["steps"]);
    }

    /// chela#782: a direct `bg` answer emits `bg_state` before its `command_reply`, and a
    /// panicking source becomes one `unavailable` event with the existing prose.
    #[test]
    fn emitter_sink_puts_bg_state_before_the_reply() {
        use chela_transport::session_spool::reader::{BgAnswer, ReaderEventSink};
        #[derive(Clone, Default)]
        struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let capture = Capture::default();
        let emitter = StreamEmitter::new(Box::new(capture.clone()), "t");
        let events = || -> Vec<serde_json::Value> {
            String::from_utf8(capture.0.lock().unwrap().clone())
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        };
        let sink = super::EmitterSink {
            emitter,
            redactor: chela_context::redactor::SecretRedactor::new(&Default::default()),
        };
        let answer = BgAnswer {
            items: vec![chela_transport::BgStateItem {
                kind: chela_transport::BgStateItemKind::Monitor,
                source: Some(chela_transport::BgStateSource::Session),
                id: "0000000a".into(),
                label: "watch".into(),
                age_secs: 4,
                idle_secs: None,
                target: Some("monitor:session:0000000a:1767225600000".into()),
            }],
            queued: 2,
            omitted: 1,
            reply: "Background (1)".into(),
        };
        sink.bg_answer("b1", Some(&answer));
        let all = events();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0]["type"], "bg_state");
        assert_eq!(all[0]["input_id"], "b1");
        assert_eq!(all[0]["state"], "ok");
        assert_eq!(all[0]["queued"], 2);
        assert_eq!(all[0]["omitted"], 1);
        assert_eq!(all[0]["items"][0]["source"], "session");
        assert_eq!(all[1]["type"], "command_reply");
        assert_eq!(all[1]["command"], "bg");
        assert_eq!(all[1]["lines"][0], "Background (1)");
        sink.bg_answer("b2", None);
        let all = events();
        assert_eq!(all.len(), 4);
        assert_eq!(all[2]["type"], "bg_state");
        assert_eq!(all[2]["input_id"], "b2");
        assert_eq!(all[2]["state"], "unavailable");
        assert!(all[2].get("items").is_none(), "{}", all[2]);
        assert!(all[2].get("queued").is_none(), "{}", all[2]);
        assert!(all[2].get("omitted").is_none(), "{}", all[2]);
        assert_eq!(all[3]["type"], "command_reply");
        assert_eq!(all[3]["lines"][0], "Background: state unavailable");

        sink.bg_stopped(
            "s1",
            "monitor:session:0000000a:1767225600000",
            chela_transport::BgStopOutcome::Stopping,
        );
        let all = events();
        assert_eq!(all.len(), 6);
        assert_eq!(all[4]["type"], "bg_stopped");
        assert_eq!(all[4]["input_id"], "s1");
        assert_eq!(all[4]["target"], "monitor:session:0000000a:1767225600000");
        assert_eq!(all[4]["outcome"], "stopping");
        assert_eq!(all[5]["type"], "command_reply");
        assert_eq!(all[5]["command"], "bg_stop");
        assert_eq!(all[5]["lines"].as_array().map(Vec::len), Some(1));
    }

    /// chela#417: the `task_start` a framed prompt emits gives the plan its task number
    /// (before this, `task` stayed `null` in session mode), and the event carries the model.
    #[test]
    fn framed_task_start_gives_the_plan_a_task_number() {
        use chela_transport::plan_snapshot::StepStatus;
        #[derive(Clone, Default)]
        struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let capture = Capture::default();
        let emitter = StreamEmitter::new(Box::new(capture.clone()), "t");
        emitter.emit_lossy(&super::task_start_event(
            3,
            "hello",
            false,
            "m-1",
            &chela_context::redactor::SecretRedactor::new(&Default::default()),
        ));
        emitter.plan_snapshot(vec![("a".into(), StepStatus::InProgress)]);
        let out = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = out
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(events[0]["type"], "task_start");
        assert_eq!(events[0]["task_number"], 3);
        assert_eq!(events[0]["model"], "m-1");
        assert!(events[0].get("prompt").is_none(), "prompt is opt-in");
        assert_eq!(events[1]["type"], "plan");
        assert_eq!(events[1]["task"], 3);
    }

    /// chela#51 M2: a secret in a build failure's detail never reaches the stderr line.
    #[test]
    fn set_model_failure_line_redacts_known_secrets() {
        let secrets = std::collections::HashMap::from([(
            "UPSTREAM_TOKEN".to_string(),
            "sk-detail-canary-value-51".to_string(),
        )]);
        let redactor = chela_context::redactor::SecretRedactor::new(&secrets);
        let line = super::set_model_failure_line(
            "init candidate <model>: bad header sk-detail-canary-value-51",
            &redactor,
        );
        assert!(line.starts_with("chela: set_model failed: "), "{line}");
        assert!(!line.contains("sk-detail-canary-value-51"), "{line}");
    }

    /// chela#541 item 7: the `model_switch` audit event and its result carry the model
    /// names redacted and as one control-free line (a typed key, a raw DEL, U+202E, a line
    /// break), on a switch and when the name is already active.
    #[test]
    fn model_switch_names_are_redacted_and_one_line() {
        let value = "Zq9vLm3Xr7Wp2Ks8Tn4";
        let redactor = chela_context::redactor::SecretRedactor::new(
            &std::collections::HashMap::from([("MY_KEY".to_string(), value.to_string())]),
        );
        let token = format!("ghp_{}", "A1b2C3d4E5".repeat(4));
        let typed = format!("m-{value}\u{7f}\u{202e}x\n{token}");
        let check = |event: &Event| {
            let json = serde_json::to_string(event).unwrap();
            let value_json: serde_json::Value = serde_json::from_str(&json).unwrap();
            for key in ["from", "to"] {
                let name = value_json[key].as_str().unwrap_or("");
                assert!(!name.contains(value) && !name.contains(&token), "{json}");
                assert!(
                    !name.chars().any(|c| c.is_control() || c == '\u{202e}'),
                    "{json}"
                );
            }
        };
        let switched = crate::SetModelResolved {
            outcome: crate::SetModelOutcome::Switched {
                from: "old".to_string(),
                to: typed.clone(),
                in_chain: false,
                provider_changed: false,
                auth: "unknown",
            },
            provider: None,
        };
        let (audit, result) = super::model_switch_result("1", switched, &redactor);
        let audit = audit.expect("audit event");
        check(&audit);
        check(&result);
        let Event::ModelSwitch { to, .. } = &audit else {
            panic!("{audit:?}");
        };
        assert!(to.contains("[REDACTED:MY_KEY]"), "{to}");
        let active = crate::SetModelResolved {
            outcome: crate::SetModelOutcome::AlreadyActive { model: typed },
            provider: None,
        };
        let (none, result) = super::model_switch_result("2", active, &redactor);
        assert!(none.is_none());
        check(&result);
    }

    use super::*;

    #[test]
    fn model_switch_result_reports_target_pictures_on_success() {
        use crate::SetModelOutcome as Outcome;
        let report = |outcome| {
            let (_, event) = model_switch_result(
                "1",
                crate::SetModelResolved {
                    outcome,
                    provider: Some("codex"),
                },
                &chela_context::redactor::SecretRedactor::default(),
            );
            serde_json::to_value(event).unwrap()
        };
        for (to, expected) in [
            ("chatgpt-codex/gpt-5.5", true),
            ("chatgpt-codex/gpt-5.5-preview", false),
        ] {
            let event = report(Outcome::Switched {
                from: "claude-sonnet-5".into(),
                to: to.into(),
                in_chain: true,
                provider_changed: true,
                auth: "ok",
            });
            assert_eq!(event["pictures"], expected);
            let already_active = report(Outcome::AlreadyActive { model: to.into() });
            assert_eq!(already_active["pictures"], expected);
        }
        assert!(report(Outcome::SignInRequired).get("pictures").is_none());
    }

    #[test]
    fn process_start_reports_model_pictures() {
        for (model, expected) in [("chatgpt-codex/gpt-5.5", true), ("glm-5.3", false)] {
            let event = process_start(ProcessStartInfo {
                model: model.into(),
                ..Default::default()
            });
            assert_eq!(serde_json::to_value(event).unwrap()["pictures"], expected);
        }
    }

    /// chela#162 151.3: `process_start` reports the cwd the runtime build read once, not a
    /// fresh read of the process cwd with a "" fallback; production has no other cwd read.
    #[test]
    fn process_start_reports_the_build_cwd() {
        let info = ProcessStartInfo {
            cwd: "/started/here".into(),
            ..Default::default()
        };
        let Event::ProcessStart { cwd, .. } = process_start(info) else {
            panic!("process_start");
        };
        assert_eq!(cwd, "/started/here");
        const SRC: &str = include_str!("session_mode.rs");
        let prod = &SRC[..SRC.find("\n#[cfg(test)]\nmod tests {").expect("tests")];
        assert!(!prod.contains("current_dir()"), "a second cwd read");
        assert!(prod.contains("cwd: bundle.start_cwd.to_string_lossy().into_owned(),"));
    }

    /// chela#1120 (Q13 A): the parent drains the warning queue before `fork`, and every
    /// daemon-child exit before `ok` flushes it before `std::process::exit`.
    #[test]
    fn daemon_child_exits_flush_warnings() {
        const SRC: &str = include_str!("session_mode.rs");
        const FLUSH: &str = "flush_pending_warnings_to_stderr()";
        const EXIT: &str = "std::process::exit(";
        let prod = &SRC[..SRC
            .find("\n#[cfg(test)]\nmod tests {")
            .expect("tests module")];
        let start = prod.find("fn detach_bootstrap(").expect("detach_bootstrap");
        let body = &prod[start..start + prod[start..].find("\n}\n").expect("end")];
        assert_eq!(
            body.matches(FLUSH).count(),
            4,
            "pre-fork, fail, ok-write, end"
        );
        let fork = body.find("libc::fork()").expect("fork");
        assert!(body[..fork].contains(FLUSH), "drained before fork");
        let fail = &body[body.find("fn fail(").expect("fail")..];
        let fail = &fail[..fail.find("\n    }\n").expect("fail end")];
        // Before the `err:` line too: the parent SIGKILLs the child as soon as it reads it.
        assert!(fail.find(FLUSH).expect("fail flushes") < fail.find("writeln!").expect("err line"));
        assert!(fail.find(FLUSH).expect("fail flushes") < fail.find(EXIT).expect("fail exits"));
        let ok = &body[body
            .find(r#"writeln!(write_end, "ok").is_err()"#)
            .expect("ok write")..];
        assert!(ok.find(FLUSH).expect("ok-write flushes") < ok.find(EXIT).expect("exits"));
    }

    /// chela#1211: an unsupported OS refuses before the pid file is read, so a dead-pid
    /// `false` can never be reported as an ended session; the positive control reaches
    /// the pid-file read and fails there.
    #[test]
    fn follow_refuses_off_unix_before_reading_the_session() {
        let dir = std::env::temp_dir().join("chela-follow-gate-no-such-dir");
        let refused = replay_and_follow_if(false, &dir, None).expect_err("refused");
        assert!(refused.contains("unsupported on this OS"), "{refused}");
        let reached = replay_and_follow_if(true, &dir, None).expect_err("no pid file");
        assert!(reached.contains("no readable pid file"), "{reached}");
    }

    /// chela#1008: on an OS with no hardening the channel is refused with a reason.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn approval_channel_refused_on_other_systems() {
        let error = super::approval_channel_available().expect_err("must refuse");
        assert!(error.starts_with("--approval-channel refused:"), "{error}");
        assert!(error.contains("this OS is neither"), "{error}");
    }

    /// chela#609: only a valid hardened-runtime signature with no entitlements, on a
    /// process never debugged, is accepted. Every other state refuses and says why.
    #[test]
    fn approval_channel_code_signing_boundaries() {
        const GOOD: u32 = 0x0001_0001; // CS_RUNTIME | CS_VALID
        let check = super::approval_channel_code_signing;
        assert_eq!(check(Some(0), Some(GOOD), true), Ok(()));
        assert_eq!(
            check(Some(0), Some(GOOD | 0x2000_0002), true),
            Ok(()),
            "signed, ad hoc"
        );
        for (flags, no_entitlements, why) in [
            (None, true, "could not be read"),
            (Some(0), true, "not valid"),
            (Some(0x0001_0000), true, "not valid"),
            (Some(0x0002_0003), true, "not signed with hardened runtime"),
            (Some(GOOD | 0x4), true, "get-task-allow"),
            (Some(GOOD | 0x1000_0000), true, "has been debugged"),
            (Some(GOOD), false, "signed with entitlements"),
        ] {
            let error = check(Some(0), flags, no_entitlements).expect_err(why);
            assert!(error.starts_with("--approval-channel refused:"), "{error}");
            assert!(error.contains(why), "{flags:?}: {error}");
            assert!(error.contains("codesign -f -s - -o runtime"), "{error}");
        }
    }

    /// chela#609: System Integrity Protection must be read and fully on, whatever the
    /// signature says.
    #[test]
    fn approval_channel_needs_full_system_integrity_protection() {
        let check = |sip| super::approval_channel_code_signing(sip, Some(0x0001_0001), true);
        assert_eq!(check(Some(0)), Ok(()));
        let error = check(None).expect_err("unreadable");
        assert!(error.contains("could not be read"), "{error}");
        // Each defined bit (task_for_pid is 1 << 2), a future one, and all of them.
        for bits in (0..=12).map(|n| 1 << n).chain([1 << 31, u32::MAX]) {
            let error = check(Some(bits)).expect_err("relaxed");
            assert!(
                error.starts_with("--approval-channel refused: System Integrity Protection"),
                "{bits:#x}: {error}"
            );
        }
    }

    /// chela#609: a plain `cargo` build (linker-signed, no hardened runtime) is refused.
    /// Runs the real `csops` call on the test binary itself.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_plain_build_is_refused_on_macos() {
        let error = super::approval_channel_available().expect_err("must refuse");
        assert!(error.contains("hardened runtime"), "{error}");
    }

    /// chela#1008: the macOS fd list names an fd while it is open and drops it once
    /// closed, a high-numbered one included.
    #[cfg(target_os = "macos")]
    #[test]
    fn open_fds_lists_exactly_the_open_descriptors() {
        use std::os::fd::AsRawFd;
        let file = std::fs::File::open("/dev/null").expect("open");
        // SAFETY: F_DUPFD takes the lowest FREE slot ≥ 200, so it clobbers nothing.
        let high = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, 200) };
        assert!(high >= 200, "{}", std::io::Error::last_os_error());
        let listed = open_fds().expect("list");
        assert!(
            listed.contains(&file.as_raw_fd()) && listed.contains(&high),
            "{listed:?}"
        );
        // SAFETY: the dup made above.
        unsafe { libc::close(high) };
        assert!(!open_fds().expect("list").contains(&high));
    }

    /// chela#1010 (T-S2): the fd listing is complete or it is an error. A failed
    /// listing, and a listing that fills the buffer on the first try AND on the one
    /// retry with a larger buffer, are both refused; a short listing is accepted.
    #[cfg(target_os = "macos")]
    #[test]
    fn fd_listing_that_fails_or_may_be_truncated_is_an_error() {
        fn info(fd: i32) -> libc::proc_fdinfo {
            libc::proc_fdinfo {
                proc_fd: fd,
                proc_fdtype: 1,
            }
        }
        // Failed sizing call.
        let failed = open_fds_with(|_| Err(std::io::Error::other("ESRCH")));
        assert_eq!(failed.unwrap_err().to_string(), "ESRCH");
        // Sizing succeeds, the listing itself fails.
        let failed = open_fds_with(|buf| match buf {
            None => Ok(4),
            Some(_) => Err(std::io::Error::other("EPERM")),
        });
        assert_eq!(failed.unwrap_err().to_string(), "EPERM");
        // Every buffer comes back exactly full: retried once, then refused.
        let mut sizes = Vec::new();
        let truncated = open_fds_with(|buf| match buf {
            None => Ok(4),
            Some(buf) => {
                sizes.push(buf.len());
                buf.iter_mut()
                    .enumerate()
                    .for_each(|(i, slot)| *slot = info(i as i32));
                Ok(buf.len())
            }
        });
        assert!(
            truncated
                .unwrap_err()
                .to_string()
                .contains("may be truncated"),
            "an exactly-full listing must be refused"
        );
        assert_eq!(sizes.len(), 2, "one retry, no more: {sizes:?}");
        assert!(
            sizes[1] > sizes[0],
            "the retry uses a larger buffer: {sizes:?}"
        );
        // Full once (the table grew between the two calls), complete on the retry.
        let mut calls = 0;
        let grown = open_fds_with(|buf| match buf {
            None => Ok(4),
            Some(buf) => {
                calls += 1;
                let n = if calls == 1 { buf.len() } else { 30 };
                buf.iter_mut()
                    .take(n)
                    .enumerate()
                    .for_each(|(i, slot)| *slot = info(i as i32));
                Ok(n)
            }
        });
        assert_eq!(
            grown.expect("complete on the retry"),
            (0..30).collect::<Vec<i32>>()
        );
        // A normal, short listing.
        let listed = open_fds_with(|buf| match buf {
            None => Ok(3),
            Some(buf) => {
                [0, 1, 7]
                    .iter()
                    .zip(buf.iter_mut())
                    .for_each(|(fd, slot)| *slot = info(*fd));
                Ok(3)
            }
        });
        assert_eq!(listed.expect("complete"), vec![0, 1, 7]);
    }

    /// chela#651 P1b: the approval channel needs Yama ptrace_scope ≥ 1; anything else,
    /// including an unreadable or non-numeric value, refuses with the reason.
    #[test]
    fn approval_channel_ptrace_scope_boundaries() {
        for ok in ["1", "1\n", " 2", "3\n"] {
            assert_eq!(approval_channel_ptrace_scope(Some(ok)), Ok(()), "{ok:?}");
        }
        let zero = approval_channel_ptrace_scope(Some("0\n")).expect_err("0 refused");
        assert!(zero.contains("ptrace_scope is 0"), "{zero}");
        for bad in [None, Some(""), Some("yes"), Some("-1")] {
            let error = approval_channel_ptrace_scope(bad).expect_err("refused");
            assert!(
                error.contains("unreadable or not a number"),
                "{bad:?}: {error}"
            );
        }
    }

    #[test]
    fn session_failure_maps_each_fail_closed_reason() {
        assert_eq!(
            session_failure(10, Some("input_spool_overflow")),
            "session failed — input spool exceeded 64 MiB, session closed (exit 10)"
        );
        assert!(session_failure(10, Some("reader_dead")).contains("input reader stopped"));
        assert!(session_failure(3, Some("startup_failed")).contains("(exit 3)"));
        assert!(session_failure(10, None).contains("spool write error or crash"));
    }

    fn quiet_signals() -> SignalThread {
        SignalThread {
            exited: Arc::new(AtomicBool::new(false)),
            collected: Arc::new(std::sync::atomic::AtomicI32::new(0)),
        }
    }

    #[test]
    fn idle_timeout_only_ends_session_directories() {
        let emitter = StreamEmitter::new(Box::new(std::io::sink()), "t");
        let signals = quiet_signals();
        let dir = Some(PathBuf::from("."));
        let now = Instant::now();
        assert_eq!(terminal_condition(&emitter, &signals, &dir, now), None);
        let expired = now - Duration::from_secs(24 * 60 * 60);
        assert_eq!(terminal_condition(&emitter, &signals, &None, expired), None);
        assert_eq!(
            terminal_condition(&emitter, &signals, &dir, expired),
            Some((ExitCode::Clean, Some(EndReason::IdleTimeout)))
        );
    }

    #[test]
    fn framed_work_input_events_require_both_opt_ins() {
        use chela_transport::session_spool::input::FrameHeader;
        for (channel, marker, enabled) in [
            (true, Some("1"), true),
            (true, None, false),
            (true, Some("0"), false),
            (false, Some("1"), false),
        ] {
            let capture = approval_gate::Shared::default();
            let emitter = StreamEmitter::new(Box::new(capture.clone()), "t");
            let input_events = channel_opt_in(channel, marker);
            emitter.emit_lossy(&process_start(ProcessStartInfo {
                input_events,
                ..Default::default()
            }));
            let demux = Demux::default();
            for (n, kind) in (1..).zip([
                FrameKind::Prompt,
                FrameKind::Command,
                FrameKind::ExternalEdit,
                FrameKind::Steer,
            ]) {
                report_input_taken(
                    &emitter,
                    &demux,
                    &Frame {
                        kind,
                        header: FrameHeader::Work {
                            id: format!("f{n}"),
                            epoch: 0,
                            n,
                        },
                        payload: serde_json::Map::new(),
                    },
                    input_events,
                );
            }
            let events = capture.events();
            assert_eq!(
                events[0].get("input_events"),
                enabled.then_some(&serde_json::Value::Bool(true))
            );
            let takes: Vec<_> = events[1..]
                .iter()
                .map(|e| {
                    assert_eq!(e["type"], "input_taken");
                    assert_eq!(e["waiting"], 0);
                    (
                        e["input_seq"].as_u64().unwrap(),
                        e["source"].as_str().unwrap(),
                        e["kind"].as_str().unwrap(),
                    )
                })
                .collect();
            let expected = [
                (1, "user", "turn"),
                (2, "user", "command"),
                (3, "user", "skip"),
                (4, "steer", "turn"),
            ];
            assert_eq!(
                takes,
                if enabled {
                    &expected[..]
                } else {
                    &expected[3..]
                }
            );
        }
    }

    /// The forced exit told 143; the orderly end must not end the process with 0 before it.
    #[test]
    fn an_orderly_end_leaves_the_exit_to_a_forced_exit_that_told_its_code() {
        let capture = approval_gate::Shared::default();
        let emitter = StreamEmitter::new(Box::new(capture.clone()), "t");
        let forced = Event::ProcessEnd {
            tasks_completed: 0,
            total_cost_usd: None,
            duration_secs: 0.0,
            exit_code: 143,
            reason: Some(EndReason::Signal),
            usage: None,
        };
        assert!(emitter.emit_signal_terminal(&forced, Duration::from_secs(30)));
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let code = end_session(
                &emitter,
                &None,
                0,
                Instant::now(),
                ExitCode::Clean,
                None,
                (None, None),
            );
            let _ = done.send(code);
        });
        assert!(ended.recv_timeout(Duration::from_millis(500)).is_err());
        assert_eq!(capture.events().len(), 1, "one process_end");
    }

    #[test]
    fn unresolved_framed_auth_only_changes_a_clean_exit() {
        let auth = Err(RuntimeError::auth("expired"));
        let other = Err(RuntimeError::transient("later"));
        let ok = Ok(TurnSummary {
            ended: TurnEnd::AssistantStopped,
            assistant_messages: vec![],
            tool_results: vec![],
            iterations: 0,
            usage: Default::default(),
            context_exhausted: false,
        });
        let unresolved = unresolved_auth_after_turn(false, &auth);
        assert!(unresolved);
        assert!(unresolved_auth_after_turn(unresolved, &other));
        assert!(!unresolved_auth_after_turn(false, &other));
        let recovered = unresolved_auth_after_turn(unresolved, &ok);
        for (code, pending, reason, expected) in [
            (ExitCode::Clean, unresolved, None, ExitCode::ProviderAuth),
            (ExitCode::Clean, recovered, None, ExitCode::Clean),
            (FAIL_CLOSED, unresolved, None, FAIL_CLOSED),
            (
                ExitCode::Clean,
                unresolved,
                Some(EndReason::Signal),
                ExitCode::Clean,
            ),
        ] {
            let capture = approval_gate::Shared::default();
            let emitter = StreamEmitter::new(Box::new(capture.clone()), "t");
            let status = end_session(
                &emitter,
                &None,
                0,
                Instant::now(),
                framed_exit_code(code, reason, pending),
                reason,
                (None, None),
            );
            assert_eq!(status, expected);
            let events = capture.events();
            assert_eq!(events[0]["exit_code"], expected.code());
            if reason == Some(EndReason::Signal) {
                assert_eq!(events[0]["reason"], "signal");
            }
        }
    }

    /// The ordering rule of the sticky-cancel family: when the cancel runs,
    /// the terminal flag is ALREADY visible — so a supervisor reset that
    /// erases the cancel is always followed by a re-check that sees the flag.
    #[test]
    fn terminal_guard_publishes_the_flag_before_cancelling() {
        let flag = Arc::new(AtomicBool::new(false));
        let seen_at_cancel = Arc::new(AtomicBool::new(false));
        let (observed, record) = (flag.clone(), seen_at_cancel.clone());
        drop(TerminalGuard {
            flag: flag.clone(),
            cancel: move || record.store(observed.load(Ordering::SeqCst), Ordering::SeqCst),
        });
        assert!(
            seen_at_cancel.load(Ordering::SeqCst),
            "flag set before cancel"
        );
    }

    /// After the re-arm, a queued turn must not start once any session-ending
    /// condition is published: a halt (end / spool latch) or a signal.
    #[test]
    fn turn_may_start_refuses_after_a_halt_or_a_signal() {
        let emitter = StreamEmitter::new(Box::new(std::io::sink()), "t");
        let demux = Demux::default();
        let signals = quiet_signals();
        assert!(turn_may_start(
            &demux,
            &emitter,
            &signals,
            &None,
            Instant::now()
        ));
        signals.exited.store(true, Ordering::SeqCst);
        signals.collected.store(libc::SIGTERM, Ordering::SeqCst);
        assert!(!turn_may_start(
            &demux,
            &emitter,
            &signals,
            &None,
            Instant::now()
        ));
        let signals = quiet_signals();
        demux.halt();
        assert!(!turn_may_start(
            &demux,
            &emitter,
            &signals,
            &None,
            Instant::now()
        ));
    }

    /// chela#651 P1a-int: an interrupt during a tool it cannot pre-empt emits
    /// `interrupt_pending {tool}` at once; during a pre-emptible one (bash) or
    /// between tools it emits nothing — the turn_end reports the outcome.
    #[test]
    fn interrupt_reports_pending_only_for_a_tool_it_cannot_preempt() {
        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = Capture::default();
        let token = CancellationToken::new();
        let interrupt = TokenInterrupt {
            token: token.clone(),
            emitter: StreamEmitter::new(Box::new(sink.clone()), "t"),
        };
        let events = || -> Vec<serde_json::Value> {
            String::from_utf8(sink.0.lock().unwrap().clone())
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).expect("json"))
                .collect()
        };
        {
            let _bash = token.enter_tool("bash");
            interrupt.interrupt_now();
        }
        interrupt.interrupt_now(); // no tool running
        assert!(events().is_empty(), "nothing pending: {:?}", events());
        {
            let _mcp = token.enter_tool("mcp__docs__search");
            interrupt.interrupt_now();
        }
        let events = events();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["type"], "interrupt_pending");
        assert_eq!(events[0]["tool"], "mcp__docs__search");
        assert!(token.is_cancelled());
    }

    /// chela#651 P1a-int: the first terminal signal ends the session (it
    /// publishes, then cancels); the thread keeps collecting, and a SECOND one
    /// exits at once with 128 + signal instead of waiting for a turn the first
    /// could not stop.
    #[test]
    fn a_second_terminal_signal_force_exits_without_waiting_for_the_turn() {
        let exited = Arc::new(AtomicBool::new(false));
        let token = CancellationToken::new();
        let guard = TerminalGuard {
            flag: exited.clone(),
            cancel: {
                let token = token.clone();
                move || token.cancel()
            },
        };
        let seen = std::sync::atomic::AtomicI32::new(0);
        let mut signals = vec![Ok(libc::SIGTERM), Ok(libc::SIGINT)].into_iter();
        let forced = std::cell::Cell::new(None);
        collect_signals(
            guard,
            &seen,
            || {
                if let Some(next) = signals.next() {
                    if next == Ok(libc::SIGINT) {
                        // The first signal was already acted on, before the second arrives.
                        assert!(exited.load(Ordering::SeqCst) && token.is_cancelled());
                    }
                    return next;
                }
                panic!("the loop must end on the second signal");
            },
            |code| forced.set(Some(code)),
        );
        assert!(seen.load(Ordering::SeqCst) != 0);
        assert_eq!(forced.get(), Some(128 + libc::SIGINT));

        // One signal only: the session ends normally and nothing is forced.
        let (exited, seen) = (
            Arc::new(AtomicBool::new(false)),
            std::sync::atomic::AtomicI32::new(0),
        );
        let guard = TerminalGuard {
            flag: exited.clone(),
            cancel: || {},
        };
        let mut signals = vec![Ok(libc::SIGTERM), Err(libc::EINVAL)].into_iter();
        let forced = std::cell::Cell::new(None);
        collect_signals(
            guard,
            &seen,
            || signals.next().unwrap(),
            |c| forced.set(Some(c)),
        );
        assert!(exited.load(Ordering::SeqCst) && seen.load(Ordering::SeqCst) == libc::SIGTERM);
        assert_eq!(forced.get(), None);
    }

    #[test]
    fn framed_steer_disposition() {
        use chela_transport::session_spool::input::FrameHeader;
        let token = CancellationToken::new();
        let hard = Err(RuntimeError::new("hard failure"));
        let transient = Err(RuntimeError::transient("later"));
        assert!(discard_steers(&token, &hard));
        assert!(!discard_steers(&token, &transient));
        let ok = |ended| {
            Ok(chela_kernel::TurnSummary {
                ended,
                assistant_messages: vec![],
                tool_results: vec![],
                iterations: 0,
                usage: Default::default(),
                context_exhausted: false,
            })
        };
        assert!(discard_steers(&token, &ok(TurnEnd::ContextExhausted)));
        let overflow = RuntimeError::transient("502: context length exceeded");
        assert!(discard_steers(&token, &Err(overflow)));
        token.cancel();
        assert!(discard_steers(&token, &ok(TurnEnd::AssistantStopped)));
        let capture = approval_gate::Shared::default();
        let sink = EmitterSink {
            emitter: StreamEmitter::new(Box::new(capture.clone()), "t"),
            redactor: chela_context::redactor::SecretRedactor::new(&Default::default()),
        };
        let frame = Frame {
            kind: FrameKind::Steer,
            header: FrameHeader::Hello { epoch_seen: 0 },
            payload: serde_json::from_str(r#"{"steer_ids":["a","b"]}"#).unwrap(),
        };
        let skipped = ok(TurnEnd::DuplicateSkipped);
        ack_skipped_steer(&sink, &frame, &skipped);
        let events = capture.events();
        assert_eq!(events.len(), 2);
        for (event, id) in events.iter().zip(["a", "b"]) {
            assert_eq!(event["input_id"], id);
            assert_eq!(event["status"], "rejected");
            assert_eq!(event["reason"], "not_delivered");
        }
        let secrets = empty_secrets();
        assert_eq!(
            finish_turn(&sink.emitter, &skipped, (None, None), &secrets),
            0
        );
        assert_eq!(
            finish_turn(
                &sink.emitter,
                &ok(TurnEnd::AssistantStopped),
                (None, None),
                &secrets
            ),
            1
        );
    }

    /// A failed turn closes its lifecycle pair: `error{turn_error}` THEN
    /// `turn_end{stop_reason: "error"}` — a framed client waiting for the
    /// turn's `turn_end` is never left hanging (chela#280, L2 round B).
    #[test]
    fn failed_turn_emits_error_then_turn_end() {
        let events = framed_turn_failure(chela_kernel::RuntimeError::new("boom"));
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["type"], "error");
        assert_eq!(events[0]["code"], "turn_error");
        // chela#1299: the framed (chela-app) error names the failure kind.
        assert_eq!(events[0]["kind"], "turn_failed");
        assert_eq!(events[0]["retryable"], false);
        assert_eq!(events[1]["type"], "turn_end");
        assert_eq!(events[1]["stop_reason"], "error");
    }

    fn empty_secrets() -> chela_context::redactor::SecretRedactor {
        chela_context::redactor::SecretRedactor::new(&Default::default())
    }

    /// What `finish_turn` writes for a failed turn, one JSON value per line.
    fn framed_turn_failure(error: chela_kernel::RuntimeError) -> Vec<serde_json::Value> {
        framed_turn_failure_with(error, &empty_secrets())
    }

    fn framed_turn_failure_with(
        error: chela_kernel::RuntimeError,
        redactor: &chela_context::redactor::SecretRedactor,
    ) -> Vec<serde_json::Value> {
        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = Capture::default();
        let emitter = StreamEmitter::new(Box::new(sink.clone()), "t");
        finish_turn(&emitter, &Err(error), (None, None), redactor);
        assert!(!emitter.delivery_failed());
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        out.lines()
            .map(|l| serde_json::from_str(l).expect("json line"))
            .collect()
    }

    /// chela#1299: a transient provider failure is marked retryable on the framed path.
    #[test]
    fn transient_framed_turn_error_is_retryable() {
        let events = framed_turn_failure(chela_kernel::RuntimeError::transient("blip"));
        assert_eq!(
            (events[0]["kind"].clone(), events[0]["retryable"].clone()),
            (serde_json::json!("turn_failed"), serde_json::json!(true))
        );
    }

    /// chela#1299: an auth failure on the framed path names `provider_auth`, not retryable.
    #[test]
    fn auth_framed_turn_error_names_provider_auth() {
        let events = framed_turn_failure(chela_kernel::RuntimeError::auth("401"));
        assert_eq!(
            (events[0]["kind"].clone(), events[0]["retryable"].clone()),
            (serde_json::json!("provider_auth"), serde_json::json!(false))
        );
    }

    /// chela#1295: the framed (chela-app) turn error passes the emitter's scrub end to end.
    #[test]
    fn framed_turn_error_message_is_scrubbed() {
        let events = framed_turn_failure(chela_kernel::RuntimeError::new(
            "401 sk-ant-api03-AbCdEfGhIjKlMnOpQrStUv\u{202e}",
        ));
        assert_eq!(events[0]["message"], "401 [REDACTED:api-key]");
    }

    /// The three JSON-escape families on the framed turn error event.
    #[test]
    fn a_framed_turn_error_masks_json_escaped_cases() {
        const SECRET: &str = "QaSyntheticBlueCedar7174";
        let redactor = chela_context::redactor::SecretRedactor::new(
            &[("MY_KEY".to_string(), SECRET.to_string())].into(),
        );
        let esc: String = SECRET
            .encode_utf16()
            .map(|u| format!("\\u{u:04x}"))
            .collect();
        for body in [
            r"sk\u002dant-api03-Zq7vK9mP2xTabcdQQhJ8wRtY5nBc".to_string(),
            r"sk-ant-api03-Zq7vK9mP2\u200bxTabcdQQhJ8wRtY5nBc".to_string(),
            esc,
        ] {
            let error = chela_kernel::RuntimeError::new(format!(
                r#"codex returned 400 Bad Request: {{"error":{{"message":"bad {body} here"}}}}"#
            ));
            let events = framed_turn_failure_with(error, &redactor);
            let message = events[0]["message"].as_str().expect("message");
            for part in ["Zq7vK9mP2xT", "xTabcdQQ", "\\u0051\\u0061"] {
                assert!(!message.contains(part), "leaked {part}: {message}");
            }
            assert!(message.contains("[REDACTED:"), "{message}");
        }
    }

    /// The post-turn path in framed stdout mode: a `turn_end` that cannot be
    /// delivered (ENOSPC, not EPIPE) ends the session (terminal_condition)
    /// and forces exit 10 (final_exit_code) — never exit 0.
    #[test]
    fn undelivered_turn_end_fails_the_framed_stdout_session_closed() {
        struct Full;
        impl std::io::Write for Full {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from_raw_os_error(libc::ENOSPC))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        // finish_turn is EXACTLY what the turn loop calls after run_turn: a
        // regression back to a result-ignoring emit leaves delivery_failed
        // unset and this test fails.
        let emitter = StreamEmitter::new(Box::new(Full), "t");
        finish_turn(
            &emitter,
            &Err(chela_kernel::RuntimeError::new("provider failed")),
            (None, None),
            &empty_secrets(),
        );
        let signals = quiet_signals();
        assert_eq!(
            terminal_condition(&emitter, &signals, &None, Instant::now()),
            Some((FAIL_CLOSED, Some(EndReason::DeliveryFailed)))
        );
        assert_eq!(
            final_exit_code(
                &emitter,
                &None,
                ExitCode::Clean,
                Some(EndReason::DeliveryFailed)
            ),
            FAIL_CLOSED
        );
        // Another ending cause with a failed stdout still exits 10.
        assert_eq!(
            final_exit_code(
                &emitter,
                &None,
                ExitCode::Clean,
                Some(EndReason::ReaderDead)
            ),
            FAIL_CLOSED
        );
        // A broken pipe is the consumer leaving, not a delivery failure.
        struct Gone;
        impl std::io::Write for Gone {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let gone = StreamEmitter::new(Box::new(Gone), "t");
        finish_turn(
            &gone,
            &Err(chela_kernel::RuntimeError::new("x")),
            (None, None),
            &empty_secrets(),
        );
        assert_eq!(
            final_exit_code(&gone, &None, ExitCode::Clean, None),
            ExitCode::Clean
        );
    }

    struct WakeScript(Arc<Mutex<Vec<chela_kernel::ApiRequest>>>);

    impl chela_kernel::ApiClient for WakeScript {
        fn stream(
            &mut self,
            request: chela_kernel::ApiRequest,
        ) -> Result<chela_kernel::StreamOutcome, RuntimeError> {
            self.0.lock().unwrap().push(request);
            Err(RuntimeError::credits_exhausted("test", "script"))
        }
    }

    fn wake_runtime(
        requests: Arc<Mutex<Vec<chela_kernel::ApiRequest>>>,
    ) -> chela_kernel::ConversationRuntime<WakeScript, chela_kernel::StaticToolExecutor> {
        let mut runtime = chela_kernel::ConversationRuntime::new(
            chela_context::Session::new(),
            WakeScript(requests),
            chela_kernel::StaticToolExecutor::new(),
            chela_kernel::PermissionPolicy::allow_all(),
            vec![],
        );
        runtime.enable_goal_check();
        runtime.set_goal("ship", "operator").unwrap();
        runtime
    }

    #[test]
    fn framed_only_cancellable_proposal_commands_mark_a_turn_running() {
        for args in ["", "list", "show 1", "reject 1", "approve 1"] {
            assert_eq!(
                command_runs_turn(Some("proposals"), args, true),
                args == "approve 1",
                "{args}"
            );
        }
        assert!(command_runs_turn(Some("compact"), "", false));
        assert!(!command_runs_turn(Some("status"), "", true));
    }

    #[test]
    fn framed_goal_hold_rearms_only_after_the_goal_is_active() {
        use chela_kernel::wake::{WakeHub, WakeSource};
        let dir = tempfile::tempdir().unwrap();
        let hub = Arc::new(WakeHub::new(Duration::ZERO));
        let proactive::Setup::Armed(p) =
            proactive::setup(hub.clone(), dir.path().into(), "test", None, None)
        else {
            panic!("armed")
        };
        let mut runtime = wake_runtime(Arc::default());
        runtime.clear_goal().unwrap();
        assert!(hub.offer(WakeSource::BackgroundDone));
        let (tx, rx) = std::sync::mpsc::channel();
        let capture = TestCapture::default();
        let emitter = StreamEmitter::new(Box::new(capture.clone()), "test");
        let mut held = None;
        for (status, count) in [("hold", 1), ("status", 1), ("active then hold", 2)] {
            if status == "active then hold" {
                runtime.set_goal("ship", "operator").unwrap();
                refresh_goal_hold(Some(&p), &runtime, &mut held);
                assert!(!p.goal_held.load(Ordering::SeqCst));
                runtime.clear_goal().unwrap();
            }
            // The frame boundary also runs for /status, which does not change the goal.
            refresh_goal_hold(Some(&p), &runtime, &mut held);
            if status == "status" {
                assert!(p.goal_held.load(Ordering::SeqCst));
            }
            tx.send(PlainInput::Wake).unwrap();
            assert!(matches!(
                next_framed_wake(
                    &p,
                    &rx,
                    &runtime,
                    &emitter,
                    &mut (Stop::None, false),
                    &mut held,
                    &Demux::default(),
                    || true
                ),
                proactive::Wake::Idle
            ));
            assert_eq!(capture.count("goal_wake_held"), count, "{status}");
        }
    }

    #[derive(Clone, Default)]
    struct TestCapture(Arc<Mutex<Vec<u8>>>);
    impl Write for TestCapture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl TestCapture {
        fn count(&self, kind: &str) -> usize {
            String::from_utf8_lossy(&self.0.lock().unwrap())
                .matches(&format!(r#""type":"{kind}""#))
                .count()
        }
    }

    #[test]
    fn framed_resume_does_not_arm_a_startup_hard_stop_with_a_closed_budget() {
        let dir = tempfile::tempdir().unwrap();
        let stop = dir.path().join("proactive/STOP");
        std::fs::create_dir(stop.parent().unwrap()).unwrap();
        std::fs::write(&stop, "hard").unwrap();
        let hub = Arc::new(chela_kernel::wake::WakeHub::new(Duration::ZERO));
        let budget = Arc::new(chela_tools::budget::ProactiveBudget::new(Default::default()));
        budget.close("test budget exhausted");
        let setup = proactive::setup(hub.clone(), dir.path().into(), "test", None, Some(budget));
        let halt = setup.control();
        let proactive::Setup::Armed(p) = setup else {
            panic!("startup hard STOP must keep the wake thread available");
        };
        let status = proactive::framed_command_reply(
            "status",
            Some(&p),
            Some(&halt),
            Instant::now(),
            &mut |_| {},
        )
        .unwrap();
        assert!(!status.1.contains("to start wakes"), "{status:?}");
        std::fs::remove_file(stop).unwrap();
        let reply = proactive::framed_command_reply(
            "resume",
            Some(&p),
            Some(&halt),
            Instant::now(),
            &mut |_| {},
        );
        assert_eq!(reply.unwrap().0, "ok");
        assert!(!halt.held());
        assert!(!hub.armed());
    }

    #[test]
    fn framed_budget_close_reports_once_and_never_for_an_unarmed_session() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Arc::new(chela_kernel::wake::WakeHub::new(Duration::ZERO));
        let budget = Arc::new(chela_tools::budget::ProactiveBudget::new(Default::default()));
        let proactive::Setup::Armed(p) = proactive::setup(
            hub.clone(),
            dir.path().into(),
            "test",
            None,
            Some(budget.clone()),
        ) else {
            panic!("armed")
        };
        let capture = TestCapture::default();
        let emitter = StreamEmitter::new(Box::new(capture.clone()), "test");
        budget.close("test turn spent its budget");
        report_budget_close(None, &emitter);
        assert_eq!(capture.count("budget_exhausted"), 0);
        report_budget_close(Some(&p), &emitter);
        report_budget_close(Some(&p), &emitter);
        assert_eq!(capture.count("budget_exhausted"), 1);
        assert!(!hub.armed());
    }

    #[test]
    fn framed_wake_gate_reports_once_and_keeps_held_work() {
        use chela_kernel::wake::{WakeHub, WakeSource};
        for (status, stop, max, want) in [
            (Some("active"), true, 1, "killed_by_switch"),
            (None, false, 1, "goal_wake_held"),
            (Some("blocked: paused"), false, 1, "goal_wake_held"),
            (Some("done"), false, 1, "goal_wake_held"),
            (Some("active"), false, 0, "budget_exhausted"),
            (Some("active"), false, 1, "turn"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let hub = Arc::new(WakeHub::new(Duration::ZERO));
            let budget = Arc::new(chela_tools::budget::ProactiveBudget::new(
                chela_tools::budget::Limits {
                    max_wakes: max,
                    ..Default::default()
                },
            ));
            let proactive::Setup::Armed(p) =
                proactive::setup(hub.clone(), dir.path().into(), "test", None, Some(budget))
            else {
                panic!("armed")
            };
            let requests = Arc::new(Mutex::new(Vec::new()));
            let mut runtime = wake_runtime(requests.clone());
            let mut store = chela_context::SessionStore::open_or_create(
                &dir.path().join("s.db"),
                "m",
                dir.path().to_str().unwrap(),
            )
            .unwrap();
            store.set_goal("ship", "operator").unwrap();
            if let Some(status) = status {
                store.set_goal_status(status).unwrap();
            }
            runtime = runtime.with_session_store(store);
            assert!(hub.offer(WakeSource::BackgroundDone));
            if stop {
                std::fs::create_dir(dir.path().join("proactive")).unwrap();
                std::fs::write(dir.path().join("proactive/STOP"), "").unwrap();
            } else if status.is_none() {
                let redactor = chela_context::redactor::SecretRedactor::new(&Default::default());
                crate::handle_goal_command(Some("clear"), &mut runtime, &redactor);
            }
            let capture = TestCapture::default();
            let emitter = StreamEmitter::new(Box::new(capture.clone()), "test");
            let (tx, rx) = std::sync::mpsc::channel();
            let (mut stop_reported, mut held) = ((Stop::None, false), None);
            for tick in 0..2 {
                tx.send(PlainInput::Wake).unwrap();
                let wake = next_framed_wake(
                    &p,
                    &rx,
                    &runtime,
                    &emitter,
                    &mut stop_reported,
                    &mut held,
                    &Demux::default(),
                    || true,
                );
                assert_eq!(
                    matches!(wake, proactive::Wake::Turn { .. }),
                    want == "turn" && tick == 0,
                    "{status:?} {want}"
                );
            }
            let logged = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
            if want != "turn" {
                assert_eq!(
                    logged.matches(&format!(r#""type":"{want}""#)).count(),
                    1,
                    "{status:?} {logged}"
                );
            }
            assert_eq!(
                hub.ready(Instant::now()),
                !matches!(want, "turn" | "budget_exhausted")
            );
            assert!(requests.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn framed_wake_checks_terminal_state_before_taking_or_charging() {
        use chela_kernel::wake::{WakeHub, WakeSource};
        for stop in [false, true] {
            for late in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let hub = Arc::new(WakeHub::new(Duration::ZERO));
                let budget =
                    Arc::new(chela_tools::budget::ProactiveBudget::new(Default::default()));
                let proactive::Setup::Armed(p) = proactive::setup(
                    hub.clone(),
                    dir.path().into(),
                    "test",
                    None,
                    Some(budget.clone()),
                ) else {
                    panic!("armed")
                };
                let demux = Arc::new(Demux::default());
                let capture = TestCapture::default();
                let emitter = StreamEmitter::new(Box::new(capture.clone()), "test");
                let (tx, rx) = std::sync::mpsc::channel();
                assert!(hub.offer(WakeSource::BackgroundDone));
                tx.send(PlainInput::Wake).unwrap();
                if stop {
                    std::fs::create_dir(dir.path().join("proactive")).unwrap();
                    std::fs::write(dir.path().join("proactive/STOP"), "soft\n").unwrap();
                }
                let wake = next_framed_wake(
                    &p,
                    &rx,
                    &wake_runtime(Arc::default()),
                    &emitter,
                    &mut (Stop::None, false),
                    &mut None,
                    &demux,
                    || {
                        assert_eq!(
                            capture.count("killed_by_switch"),
                            usize::from(stop),
                            "STOP must be reported first"
                        );
                        if late {
                            demux.halt();
                        }
                        late
                    },
                );
                assert!(matches!(wake, proactive::Wake::Idle));
                assert_eq!(budget.spent().wakes, 0);
                assert!(hub.ready(Instant::now()));
            }
        }
    }

    #[test]
    fn framed_stop_report_does_not_hold_the_input_queue() {
        struct CheckQueue(Arc<Demux>);
        impl Write for CheckQueue {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let demux = self.0.clone();
                let (tx, rx) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    demux.close_and_drain();
                    let _ = tx.send(());
                });
                rx.recv_timeout(Duration::from_secs(2))
                    .expect("end can take the queue while STOP is being written");
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let hub = Arc::new(chela_kernel::wake::WakeHub::new(Duration::ZERO));
        let proactive::Setup::Armed(p) =
            proactive::setup(hub, dir.path().into(), "test", None, None)
        else {
            panic!("armed")
        };
        std::fs::create_dir(dir.path().join("proactive")).unwrap();
        std::fs::write(dir.path().join("proactive/STOP"), "soft\n").unwrap();
        let demux = Arc::new(Demux::default());
        let emitter = StreamEmitter::new(Box::new(CheckQueue(demux.clone())), "test");
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(PlainInput::Wake).unwrap();
        let _ = next_framed_wake(
            &p,
            &rx,
            &wake_runtime(Arc::default()),
            &emitter,
            &mut (Stop::None, false),
            &mut None,
            &demux,
            || panic!("no work after end"),
        );
        assert!(demux.is_halted());
    }

    #[test]
    fn framed_stop_threads_cancel_using_the_demux_flag_and_hold_the_latch() {
        use chela_kernel::wake::{WakeHub, WakeSource};
        for unarmed in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let stop_dir = dir.path().join("proactive");
            std::fs::create_dir(&stop_dir).unwrap();
            let stop_file = stop_dir.join("STOP");
            if unarmed {
                std::fs::write(&stop_file, "").unwrap();
            }
            let runtime = wake_runtime(Arc::default());
            let hub = Arc::new(WakeHub::new(Duration::ZERO));
            let background = Arc::new(chela_tools::subagent::Background::default());
            let demux = Demux::default();
            let token = CancellationToken::new();
            let (tx, rx) = std::sync::mpsc::channel();
            let started = proactive::start(
                Some(hub.clone()),
                dir.path(),
                "test",
                Some(background.clone()),
                None,
                &runtime,
                None,
                Default::default(),
                tx,
                &demux.turn_flag(),
                &token,
            )
            .unwrap();
            let command = |args| {
                proactive::repl_command(
                    args,
                    started.proactive.as_ref(),
                    started.halt_control.as_ref(),
                    Instant::now(),
                )
                .unwrap()
            };
            assert_eq!(command("status").contains("not armed"), unarmed);
            assert_eq!(hub.armed(), !unarmed);
            let emitter = StreamEmitter::new(Box::new(std::io::sink()), "test");
            assert!(begin_turn(
                &token,
                &demux,
                &emitter,
                &quiet_signals(),
                &None,
                Instant::now()
            ));
            std::fs::write(&stop_file, "hard\n").unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            while !token.is_cancelled() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(
                token.is_cancelled(),
                "hard STOP must cancel a running turn (unarmed={unarmed})"
            );
            assert!(background.halted());
            assert!(demux
                .end_turn(
                    &EmitterSink {
                        emitter,
                        redactor: chela_context::redactor::SecretRedactor::new(&Default::default()),
                    },
                    || true
                )
                .is_none());
            std::fs::remove_file(&stop_file).unwrap();
            if let Some(p) = &started.proactive {
                assert!(hub.offer(WakeSource::BackgroundDone));
                assert_eq!(p.stop_state().0, Stop::Hard);
            }
            assert!(command("resume").contains("hard STOP released"));
            assert!(
                !hub.armed() || !unarmed,
                "resume cannot arm a startup-stopped hub"
            );
            assert!(!background.halted());
            drop(rx);
        }
    }

    #[test]
    fn framed_wake_refuses_terminal_race_and_routes_slash_text_only_to_the_model() {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let dir = tempfile::tempdir().unwrap();
        let emitter = StreamEmitter::new(Box::new(std::io::sink()), "test");
        let sink = EmitterSink {
            emitter: emitter.clone(),
            redactor: chela_context::redactor::SecretRedactor::new(&Default::default()),
        };
        let token = CancellationToken::new();
        let mut runtime = wake_runtime(requests.clone());
        runtime.with_interrupt_token(token.clone());
        let mut run = |demux: &Demux, signals: &SignalThread, text: &str| {
            let event = Event::TaskStart {
                task_number: 1,
                prompt: None,
                prompt_truncated: false,
                model: None,
                wake_source: Some("timer".into()),
            };
            run_wake_turn(
                &mut runtime,
                text.into(),
                event,
                dir.path(),
                &sink,
                &token,
                None,
                demux,
                &emitter,
                signals,
                &None,
                Instant::now(),
            )
        };
        let ended = Demux::default();
        ended.halt();
        assert!(run(&ended, &quiet_signals(), "/proactive off").is_none());
        let signals = quiet_signals();
        signals.collected.store(libc::SIGTERM, Ordering::SeqCst);
        signals.exited.store(true, Ordering::SeqCst);
        assert!(run(&Demux::default(), &signals, "/proactive off").is_none());
        assert!(requests.lock().unwrap().is_empty());
        for text in ["/proactive off", "/proposals approve 1"] {
            let result = run(&Demux::default(), &quiet_signals(), text).unwrap();
            assert!(matches!(result, Err(e) if e.is_credits_exhausted()));
            let requests = requests.lock().unwrap();
            assert!(requests.last().unwrap().messages.iter().flat_map(|msg| &msg.blocks).any(|block| matches!(block, chela_context::session::ContentBlock::Text { text: seen } if seen == text)));
        }
        assert_eq!(
            runtime.goal_state(),
            Some(&chela_kernel::wake::GoalState::Blocked(
                "wake turn failed".into()
            ))
        );
    }

    /// begin_turn is EXACTLY what the turn loop calls for each queued frame:
    /// a terminal signal published before the re-arm is NOT erased by it —
    /// the turn is refused and not marked running — and with nothing
    /// published the turn starts on a re-armed token.
    #[test]
    fn begin_turn_rearms_but_never_erases_a_published_terminal_cancel() {
        let emitter = StreamEmitter::new(Box::new(std::io::sink()), "t");
        let demux = Demux::default();
        let token = CancellationToken::new();
        let signals = quiet_signals();
        token.cancel(); // a stale interrupt from the previous turn
        assert!(begin_turn(
            &token,
            &demux,
            &emitter,
            &signals,
            &None,
            Instant::now()
        ));
        assert!(!token.is_cancelled(), "a stale interrupt is re-armed away");
        demux.set_turn_running(false);
        // The signal thread published then cancelled; the re-arm erases the cancel.
        signals.collected.store(libc::SIGTERM, Ordering::SeqCst);
        signals.exited.store(true, Ordering::SeqCst);
        token.cancel();
        assert!(!begin_turn(
            &token,
            &demux,
            &emitter,
            &signals,
            &None,
            Instant::now()
        ));
        let signals = quiet_signals();
        demux.halt();
        assert!(!begin_turn(
            &token,
            &demux,
            &emitter,
            &signals,
            &None,
            Instant::now()
        ));
    }

    #[test]
    fn input_spool_overflow_trips_only_past_the_cap() {
        let dir = std::env::temp_dir().join(format!("chela-overflow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let file = std::fs::File::create(dir.join(INPUT_SPOOL)).unwrap();
        file.set_len(INPUT_SPOOL_MAX_BYTES).unwrap(); // sparse: no real disk use
        assert!(!input_spool_overflowed(&dir));
        file.set_len(INPUT_SPOOL_MAX_BYTES + 1).unwrap();
        assert!(input_spool_overflowed(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#651 P1b: the session's approval gate.
    pub(super) mod approval_gate {
        use super::*;

        thread_local! {
            static BEFORE_EXPIRE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
                std::cell::RefCell::new(None);
        }

        /// The seam that orders a decision between the gate's cause and `expire` (B21).
        pub(in crate::session_mode) fn before_expire() {
            if let Some(hook) = BEFORE_EXPIRE.with(|hook| hook.borrow_mut().take()) {
                hook();
            }
        }

        fn plan_steps() -> Vec<PlanStep> {
            ["s1", "s2"]
                .map(|id| PlanStep {
                    id: id.into(),
                    title: format!("do {id}"),
                })
                .to_vec()
        }

        /// B21 (C half) / M-P19: decide -> expire. The gate stopped for an
        /// interrupt, but the decision recorded first is the plan answer.
        #[test]
        fn a_decision_that_won_the_lock_is_the_plan_answer() {
            let (mut gate, sink) = gate(Duration::from_secs(600), None);
            gate.token.cancel();
            let plans = gate.plans.clone();
            let events = sink.clone();
            BEFORE_EXPIRE.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    let proposed = events
                        .events()
                        .into_iter()
                        .find(|e| e["type"] == "plan_proposed");
                    let proposed = proposed.expect("plan_proposed before the wait");
                    let frame = serde_json::json!({
                        "plan_id": proposed["plan_id"], "plan_hash": proposed["plan_hash"],
                        "decisions": {"s1": "approve", "s2": "skip"}
                    });
                    let frame = frame.as_object().expect("object").clone();
                    assert_eq!(plans.decide(&frame), Ok(()));
                }));
            });
            let answer = gate.propose_plan(&plan_steps());
            let PlanAnswer::Approved {
                approved, skipped, ..
            } = answer
            else {
                panic!("a decision that won the lock was reported as {answer:?}");
            };
            assert_eq!(
                (approved, skipped),
                (vec!["s1".to_string()], vec!["s2".to_string()])
            );
            let resolved: Vec<_> = sink
                .events()
                .into_iter()
                .filter(|e| e["type"] == "plan_resolved")
                .collect();
            assert_eq!(resolved.len(), 1);
            assert_eq!(resolved[0]["outcome"], "approved");
        }

        /// B21 (C half): expire -> decide. The interrupt stands and a late
        /// decision is `unknown_request`; B14: no attach refuses before registering.
        #[test]
        fn an_expired_proposal_ignores_a_late_decision() {
            let (mut gate, sink) = gate(Duration::from_secs(600), None);
            gate.token.cancel();
            assert_eq!(
                gate.propose_plan(&plan_steps()),
                PlanAnswer::Deny(DenyCause::Interrupted)
            );
            let proposed = sink
                .events()
                .into_iter()
                .find(|e| e["type"] == "plan_proposed")
                .expect("proposed");
            let frame = serde_json::json!({
                "plan_id": proposed["plan_id"], "plan_hash": proposed["plan_hash"], "decision": "cancel"
            });
            let frame = frame.as_object().expect("object").clone();
            assert_eq!(gate.plans.decide(&frame), Err(RejectReason::UnknownRequest));
            let verifier = Arc::new(Mutex::new(FrameVerifier::new(
                SessionKey::generate().expect("key"),
            )));
            let (mut gate, sink) = gate_with_verifier(verifier);
            assert_eq!(
                gate.propose_plan(&plan_steps()),
                PlanAnswer::Deny(DenyCause::NoHuman)
            );
            assert!(
                sink.events().is_empty(),
                "refused before registration: no plan event"
            );
        }

        /// #733 [C]: a session that failed closed after the decision was recorded
        /// never tells the model to execute the plan.
        #[test]
        fn a_failed_closed_session_never_reports_an_approved_plan() {
            let (mut gate, sink) = gate(Duration::from_secs(600), None);
            gate.stdout_delivery = true;
            gate.token.cancel();
            let (plans, events, emitter) = (gate.plans.clone(), sink.clone(), gate.emitter.clone());
            BEFORE_EXPIRE.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    let proposed = events
                        .events()
                        .into_iter()
                        .find(|e| e["type"] == "plan_proposed");
                    let proposed = proposed.expect("plan_proposed before the wait");
                    let frame = serde_json::json!({
                        "plan_id": proposed["plan_id"], "plan_hash": proposed["plan_hash"],
                        "decisions": {"s1": "approve", "s2": "approve"}
                    });
                    assert_eq!(plans.decide(frame.as_object().expect("object")), Ok(()));
                    emitter.fail_closed_lost_event();
                }));
            });
            assert_eq!(
                gate.propose_plan(&plan_steps()),
                PlanAnswer::Deny(DenyCause::NoHuman)
            );
        }

        /// The wire exit code equals the exit status (mutant: process_end keeps
        /// the logical code after an event was lost).
        #[test]
        fn process_end_reports_the_exit_status() {
            for lost in [false, true] {
                let sink = Shared::default();
                let emitter = StreamEmitter::new(Box::new(sink.clone()), "t");
                if lost {
                    emitter.fail_closed_lost_event();
                }
                let code = end_session(
                    &emitter,
                    &None,
                    0,
                    Instant::now(),
                    ExitCode::Clean,
                    None,
                    (None, Some(0.0)),
                );
                let expected = if lost { FAIL_CLOSED } else { ExitCode::Clean };
                assert_eq!(code, expected);
                let end = sink
                    .events()
                    .into_iter()
                    .find(|e| e["type"] == "process_end");
                let end = end.expect("process_end");
                assert_eq!(
                    end["exit_code"],
                    serde_json::json!(expected.code()),
                    "{end}"
                );
            }
            // With a session dir only the spool decides; a stdout write failure does not.
            let emitter = StreamEmitter::new(Box::new(Shared::default()), "t");
            emitter.fail_closed_lost_event();
            let dir = Some(PathBuf::from("/nonexistent-session-dir"));
            let code = end_session(
                &emitter,
                &dir,
                0,
                Instant::now(),
                ExitCode::Clean,
                None,
                (None, Some(0.0)),
            );
            assert_eq!(code, ExitCode::Clean);
        }

        fn gate_with_verifier(verifier: Arc<Mutex<FrameVerifier>>) -> (SessionGate, Shared) {
            gate(Duration::from_secs(600), Some(verifier))
        }

        #[derive(Clone, Default)]
        pub(super) struct Shared(Arc<Mutex<Vec<u8>>>);
        impl Write for Shared {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl Shared {
            pub(super) fn events(&self) -> Vec<serde_json::Value> {
                String::from_utf8(self.0.lock().unwrap().clone())
                    .unwrap()
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect()
            }
        }

        fn gate(
            timeout: Duration,
            verifier: Option<Arc<Mutex<FrameVerifier>>>,
        ) -> (SessionGate, Shared) {
            let sink = Shared::default();
            let emitter = StreamEmitter::new(Box::new(sink.clone()), "t");
            let gate = SessionGate {
                approvals: Arc::new(Approvals::default()),
                plans: Arc::new(Plans::new(emitter.plan_event_sink(Box::new(|_| {})))),
                emitter,
                token: CancellationToken::new(),
                timeout,
                verifier,
                stdout_delivery: false,
                redactor: chela_context::redactor::SecretRedactor::new(&Default::default()),
            };
            (gate, sink)
        }

        fn request(command: &str) -> ApprovalRequest {
            ApprovalRequest::new(
                "t1.0".to_string(),
                "bash",
                &serde_json::json!({ "command": command }),
                "tier.approval-required",
                "needs approval",
            )
        }

        /// Answer request `t1.0` from another thread once it is announced.
        fn answer_later(
            approvals: Arc<Approvals>,
            sink: Shared,
            decision: &'static str,
            edit: Option<&'static str>,
        ) -> std::thread::JoinHandle<()> {
            std::thread::spawn(move || loop {
                let announced = sink
                    .events()
                    .into_iter()
                    .find(|e| e["type"] == "approval_request");
                if let Some(event) = announced {
                    let mut payload = serde_json::Map::new();
                    payload.insert("request_id".into(), event["id"].clone());
                    payload.insert("action_hash".into(), event["action_hash"].clone());
                    payload.insert("decision".into(), decision.into());
                    if let Some(command) = edit {
                        payload.insert("edited_command".into(), command.into());
                    }
                    approvals.answer(&payload).expect("accepted");
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            })
        }

        /// chela#1248: an action whose display copy is masked is refused at the gate before
        /// any request is registered or announced: no event, no pending request, a fixed
        /// deny reason that holds no raw text. Replaces the #1075 B21 masked-display tests.
        #[test]
        fn a_masked_action_is_denied_before_any_request_exists() {
            let fake = format!("ghp_{}", "F".repeat(36));
            let header = "Zq8".repeat(8);
            for command in [
                format!("curl -H \"Authorization: Bearer {fake}\" https://example.invalid"),
                format!("curl -H Authorization:{header} https://h.invalid; rm -rf ~"),
            ] {
                let (mut gate, sink) = gate(Duration::from_secs(30), None);
                let answer = gate.ask(&request(&command));
                assert_eq!(answer, ApprovalAnswer::Deny(DenyCause::Uninspectable));
                assert!(sink.events().is_empty(), "no request announced");
                assert!(!gate.approvals.withdraw("t1.0"), "nothing registered");
                let reason = DenyCause::Uninspectable.reason("bash");
                assert!(
                    !reason.contains(&fake) && !reason.contains(&header),
                    "{reason}"
                );
            }
        }

        #[test]
        fn a_split_credential_denies_an_action_and_withholds_a_reason() {
            let split = format!("ghp_{}[1;31m{}", "K7".repeat(4), "q9".repeat(14));
            let (mut gate, sink) = gate(Duration::ZERO, None);
            let mut req = request(&format!("echo {split}"));
            assert_eq!(
                gate.redactor.redact_for_display_json(&req.action),
                req.action
            );
            assert_eq!(
                gate.ask(&req),
                ApprovalAnswer::Deny(DenyCause::Uninspectable)
            );
            assert!(sink.events().is_empty());
            assert!(!gate.approvals.withdraw(&req.id));

            req = request("ls");
            req.reason = format!("reason includes {split}");
            let _ = gate.ask(&req);
            let event = &sink.events()[0];
            assert_eq!(event["type"], "approval_request");
            assert_eq!(event["reason_display"], "[REDACTED:unaligned]");
            assert_eq!(event["hidden_parts"], 1);
        }

        /// A clean command carries no display fields; a secret in the reason alone is masked.
        #[test]
        fn clean_requests_carry_no_display_fields_and_a_reason_only_mask_still_asks() {
            let (mut first, sink) = gate(Duration::from_secs(30), None);
            let helper = answer_later(first.approvals.clone(), sink.clone(), "allow", None);
            assert_eq!(first.ask(&request("ls")), ApprovalAnswer::Allow);
            helper.join().unwrap();
            let event = &sink.events()[0];
            for key in ["action_display", "reason_display", "hidden_parts"] {
                assert!(event.get(key).is_none(), "{key}: {event}");
            }
            let fake = format!("ghp_{}", "G".repeat(36));
            let (mut second, sink) = gate(Duration::from_secs(30), None);
            let helper = answer_later(second.approvals.clone(), sink.clone(), "allow", None);
            let req = ApprovalRequest::new(
                "t1.0".to_string(),
                "bash",
                &serde_json::json!({ "command": "ls" }),
                "tier.approval-required",
                &format!("token {fake} seen"),
            );
            assert_eq!(second.ask(&req), ApprovalAnswer::Allow);
            helper.join().unwrap();
            let event = &sink.events()[0];
            let shown = event["reason_display"].as_str().expect("reason display");
            assert!(!shown.contains(&fake), "{shown}");
            assert!(event.get("action_display").is_none(), "{event}");
            assert_eq!(event["hidden_parts"], 1);
        }

        #[test]
        fn an_answer_is_awaited_after_the_request_is_announced() {
            let (mut gate, sink) = gate(Duration::from_secs(30), None);
            let helper = answer_later(gate.approvals.clone(), sink.clone(), "allow", None);
            assert_eq!(gate.ask(&request("ls")), ApprovalAnswer::Allow);
            helper.join().unwrap();
            let event = &sink.events()[0];
            assert_eq!(event["type"], "approval_request");
            assert_eq!(event["action"], r#"bash: {"command":"ls"}"#);
            assert_eq!(event["tier"], "require_approval");
            assert_eq!(event["rule"], "tier.approval-required");
            assert_eq!(event["session_scope"], "exact_action");
            assert_eq!(event["action_hash"].as_str().map(str::len), Some(64));
        }

        #[test]
        fn an_edit_replaces_only_the_command() {
            let (mut gate, sink) = gate(Duration::from_secs(30), None);
            let helper = answer_later(gate.approvals.clone(), sink, "edit", Some("ls -l"));
            let answer = gate.ask(&request("ls"));
            helper.join().unwrap();
            assert_eq!(
                answer,
                ApprovalAnswer::Edit(serde_json::json!({"command": "ls -l"}).to_string())
            );
        }

        #[test]
        fn a_timeout_withdraws_the_request_so_a_late_answer_is_unknown() {
            let (mut gate, sink) = gate(Duration::from_millis(150), None);
            assert_eq!(
                gate.ask(&request("ls")),
                ApprovalAnswer::Deny(DenyCause::Timeout { secs: 0 })
            );
            assert_eq!(
                gate.approvals.pending(),
                0,
                "a timed-out request is withdrawn"
            );
            let events = sink.events();
            assert_eq!(events.len(), 2, "{events:?}");
            assert_eq!(events[1]["type"], "approval_cancelled");
            assert_eq!(events[1]["id"], "t1.0");
            assert_eq!(events[1]["reason"], "timeout");
            let event = &events[0];
            let mut late = serde_json::Map::new();
            late.insert("request_id".into(), event["id"].clone());
            late.insert("action_hash".into(), event["action_hash"].clone());
            late.insert("decision".into(), "allow".into());
            assert_eq!(
                gate.approvals.answer(&late),
                Err(chela_transport::session_spool::input::RejectReason::UnknownRequest)
            );
        }

        /// chela#726: the reader takes an answer out of the registry, writes its ack,
        /// and only then delivers it. A gate that times out in that window must wait
        /// for the acked decision, not report a timeout over an accepted answer.
        #[test]
        fn a_timeout_waits_for_an_answer_accepted_but_not_yet_delivered() {
            // 1 s, not less: a loaded host must still accept before the timeout.
            let (mut gate, sink) = gate(Duration::from_secs(1), None);
            let seen = sink.clone();
            let approvals = gate.approvals.clone();
            let helper = std::thread::spawn(move || loop {
                let announced = sink
                    .events()
                    .into_iter()
                    .find(|e| e["type"] == "approval_request");
                if let Some(event) = announced {
                    let mut payload = serde_json::Map::new();
                    payload.insert("request_id".into(), event["id"].clone());
                    payload.insert("action_hash".into(), event["action_hash"].clone());
                    payload.insert("decision".into(), "allow".into());
                    let accepted = approvals.accept(&payload).expect("accepted");
                    // Well past the timeout and a poll slice: the gate has given up
                    // waiting and found the request already gone.
                    std::thread::sleep(Duration::from_millis(1600));
                    accepted.deliver();
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            });
            assert_eq!(gate.ask(&request("ls")), ApprovalAnswer::Allow);
            helper.join().unwrap();
            // chela#1192: the accepted answer won the race, so nothing is announced as cancelled.
            let types: Vec<_> = seen.events().iter().map(|e| e["type"].clone()).collect();
            assert_eq!(types, ["approval_request"]);
        }

        /// chela#726: an accepted answer dropped undelivered (the reader panicked
        /// between accept and deliver) disconnects the raced gate, which denies at
        /// once instead of waiting.
        #[test]
        fn a_timeout_with_an_accepted_answer_dropped_undelivered_denies() {
            let (mut gate, sink) = gate(Duration::from_secs(1), None);
            let approvals = gate.approvals.clone();
            let helper = std::thread::spawn(move || loop {
                let announced = sink
                    .events()
                    .into_iter()
                    .find(|e| e["type"] == "approval_request");
                if let Some(event) = announced {
                    let mut payload = serde_json::Map::new();
                    payload.insert("request_id".into(), event["id"].clone());
                    payload.insert("action_hash".into(), event["action_hash"].clone());
                    payload.insert("decision".into(), "allow".into());
                    let accepted = approvals.accept(&payload).expect("accepted");
                    std::thread::sleep(Duration::from_millis(1600));
                    drop(accepted);
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            });
            let started = std::time::Instant::now();
            assert_eq!(
                gate.ask(&request("ls")),
                ApprovalAnswer::Deny(DenyCause::Timeout { secs: 1 })
            );
            assert!(
                started.elapsed() < RACED_ANSWER_GRACE,
                "a dropped answer must not cost the full grace"
            );
            helper.join().unwrap();
        }

        #[test]
        fn an_interrupt_ends_the_wait() {
            let (mut gate, sink) = gate(Duration::from_secs(30), None);
            gate.token.cancel();
            assert_eq!(
                gate.ask(&request("ls")),
                ApprovalAnswer::Deny(DenyCause::Interrupted)
            );
            assert_eq!(
                gate.approvals.pending(),
                0,
                "an interrupted request is withdrawn"
            );
            let events = sink.events();
            let types: Vec<_> = events.iter().map(|e| e["type"].clone()).collect();
            assert_eq!(types, ["approval_request", "approval_cancelled"]);
            assert_eq!(events[1]["id"], "t1.0");
            assert_eq!(events[1]["reason"], "interrupted");
        }

        /// chela#1192 (Q4 B): every withdraw cause has its wire reason.
        #[test]
        fn cancel_reasons_name_every_withdraw_cause() {
            assert_eq!(cancel_reason(&DenyCause::Interrupted), "interrupted");
            assert_eq!(cancel_reason(&DenyCause::Timeout { secs: 1 }), "timeout");
            assert_eq!(cancel_reason(&DenyCause::NoHuman), "no_human");
        }

        #[test]
        fn a_session_dir_nobody_attached_to_has_no_human_and_announces_nothing() {
            let key = chela_transport::session_spool::input::SessionKey::generate().unwrap();
            let verifier = Arc::new(Mutex::new(FrameVerifier::new(key)));
            let (mut gate, sink) = gate(Duration::from_secs(30), Some(verifier));
            assert_eq!(
                gate.ask(&request("ls")),
                ApprovalAnswer::Deny(DenyCause::NoHuman)
            );
            assert!(sink.events().is_empty());
        }

        /// Review r1 #691: when the reader dies (stdin EOF, spool error, panic) it
        /// closes the registry, and a waiting gate returns at once instead of
        /// blocking the session for the full timeout.
        #[test]
        fn a_dead_reader_releases_a_waiting_gate_at_once() {
            let (mut gate, sink) = gate(Duration::from_secs(600), None);
            let seen = sink.clone();
            let approvals = gate.approvals.clone();
            let closer = std::thread::spawn(move || loop {
                if sink
                    .events()
                    .iter()
                    .any(|e| e["type"] == "approval_request")
                {
                    approvals.close();
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            });
            let started = Instant::now();
            assert_eq!(
                gate.ask(&request("ls")),
                ApprovalAnswer::Deny(DenyCause::NoHuman)
            );
            closer.join().unwrap();
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "{:?}",
                started.elapsed()
            );
            assert_eq!(gate.approvals.pending(), 0);
            // chela#1192: the closed registry already dropped it; no `approval_cancelled`.
            let types: Vec<_> = seen.events().iter().map(|e| e["type"].clone()).collect();
            assert_eq!(types, ["approval_request"]);
        }

        /// Review r1 #691: a request that cannot reach a framed-stdout client ends
        /// the wait (nobody will ever see it) and is withdrawn.
        #[test]
        fn an_undeliverable_request_on_framed_stdout_ends_the_wait() {
            struct Full;
            impl Write for Full {
                fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                    Err(std::io::Error::from_raw_os_error(28))
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            let emitter = StreamEmitter::new(Box::new(Full), "t");
            let mut gate = SessionGate {
                approvals: Arc::new(Approvals::default()),
                plans: Arc::new(Plans::new(emitter.plan_event_sink(Box::new(|_| {})))),
                emitter,
                token: CancellationToken::new(),
                timeout: Duration::from_secs(600),
                verifier: None,
                stdout_delivery: true,
                redactor: chela_context::redactor::SecretRedactor::new(&Default::default()),
            };
            let started = Instant::now();
            assert_eq!(
                gate.ask(&request("ls")),
                ApprovalAnswer::Deny(DenyCause::NoHuman)
            );
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "{:?}",
                started.elapsed()
            );
            assert_eq!(gate.approvals.pending(), 0, "withdrawn");
        }

        #[test]
        fn the_timeout_is_600_s_unless_a_positive_integer_is_set() {
            assert_eq!(approval_timeout(None), Duration::from_secs(600));
            assert_eq!(approval_timeout(Some("30")), Duration::from_secs(30));
            for bad in ["0", "-1", "soon", ""] {
                assert_eq!(
                    approval_timeout(Some(bad)),
                    Duration::from_secs(600),
                    "{bad}"
                );
            }
        }
    }
}
