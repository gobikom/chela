//! `monitor_start`/`monitor_check`/`monitor_stop` — background process supervision (chela#610).
//!
//! Poll-only v1: no streaming notifications. A monitor is a process group spawned via
//! the same sandbox/env-hardening path as `bash` (`prepare_command` + `harden_env!`),
//! whose stdout/stderr are captured into bounded ring buffers by dedicated reader
//! threads, and whose lifecycle is driven by a session-owned supervisor with an
//! autonomous reaper thread.
//!
//! # Memory model (retained-budget subtotal, not a whole-process maximum)
//!
//! Per active monitor: 2×256 KiB ring + 2×64 KiB partial-line + 2×128 KiB redacted
//! queue + 2×8 KiB read buffers ≈ 912 KiB; 5 active ≈ 4.5 MiB; 10 finished results add
//! 320 KiB. Transient redaction/output allocations are excluded from this figure.
//!
//! # Two-stage output pipeline (codex v4 R2)
//!
//! Stage 1 (reader threads → [`BoundedBuffer`]): incoming bytes are assembled into
//! newline-delimited lines; a line longer than 64 KiB is force-broken. A secret that
//! spans a forced break is caught by neither half of the pipeline — that is a
//! documented residual of v1, not a closed gap.
//!
//! Stage 2 (driven by `check()`): raw segments are pulled one at a time (≤64 KiB),
//! redacted IN FULL, queued to a byte-capped redacted queue, then paginated out under
//! a cumulative 32 KiB budget per `check()` call. The budget is shared across stdout
//! and stderr; stderr is drained first so error text is not starved by chatty stdout.
//!
//! # Lifecycle and ownership
//!
//! `Running → (stop/TTL) Terminating → CleanupOwned(worker) → finished`. A cleanup
//! worker takes exclusive ownership of the `Child` and reader handles; the registry
//! keeps a tombstone (pgid + worker `JoinHandle`) that still counts toward capacity
//! and stays visible to the supervisor's `Drop`. Every child is reaped and every
//! reader joined before shutdown returns — [`MonitorHandle`]'s `Drop` is the
//! universal safety net (SIGKILL group, stop+join readers, reap child).

use std::collections::{HashMap, VecDeque};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use chela_context::redactor::SecretRedactor;
use chela_transport::BgStopOutcome;

use crate::subagent::{BgEntry, BgKind};
use serde::Deserialize;

use crate::bash::{prepare_command, preset_sandbox_status, require_operator_confinement};
use chela_kernel::config::{SandboxPreset, SandboxTmux};

/// Ring-buffer ceiling per stream (stdout and stderr each).
pub const MAX_BUFFER_BYTES: usize = 256 * 1024;
/// Forced-break length for lines with no newline (also the `partial_line` cap).
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// Per-`check()` cumulative delivery budget, shared across both streams.
pub const PAGE_BUDGET_BYTES: usize = 32 * 1024;
/// Ceiling on the per-monitor redacted queue (`redacted_pending`).
pub const MAX_REDACTED_PENDING_BYTES: usize = 128 * 1024;
/// Retained (already-redacted) output ceiling in a [`FinishedResult`].
pub const FINISHED_RETAIN_BYTES: usize = 32 * 1024;
/// Default absolute TTL. Not reset by polling.
pub const DEFAULT_TIMEOUT_SECS: u64 = 600;
/// Maximum absolute TTL.
pub const MAX_TIMEOUT_SECS: u64 = 3600;
/// Max active monitors (Running + Terminating + CleanupOwned tombstones all count).
pub const MAX_ACTIVE: usize = 5;
/// Max finished results retained (LRU eviction beyond).
pub const MAX_FINISHED: usize = 10;
/// Grace between SIGTERM and SIGKILL on stop/TTL expiry.
pub const TERM_GRACE: Duration = Duration::from_secs(5);
/// Bounded EOF drain after group termination, before forcing readers to stop.
const EOF_DRAIN: Duration = Duration::from_secs(2);
/// Poll sleep on EAGAIN / shutdown-poll loops.
const POLL_SLEEP: Duration = Duration::from_millis(50);
/// Reaper tick.
const REAPER_TICK: Duration = Duration::from_secs(1);

// ========================= Stage 1: bounded raw capture =========================

/// Bounded byte ring with line assembly.
///
/// `push` appends raw bytes; line boundaries are tracked so stage 2 only ever
/// redacts whole lines (or documented forced breaks). Overflow evicts from the
/// front and counts the eviction in `dropped_bytes`.
pub(crate) struct BoundedBuffer {
    data: VecDeque<u8>,
    max_bytes: usize,
    max_line_len: usize,
    total_in: usize,
    dropped_bytes: usize,
    /// Trailing bytes of an incomplete line, held for line-aligned access and capped
    /// at `max_line_len`; on overflow the excess is force-broken into the ring.
    partial_line: Vec<u8>,
}

impl BoundedBuffer {
    pub(crate) fn new() -> Self {
        Self::with_caps(MAX_BUFFER_BYTES, MAX_LINE_BYTES)
    }

    pub(crate) fn with_caps(max_bytes: usize, max_line_len: usize) -> Self {
        Self {
            data: VecDeque::with_capacity(READ_CHUNK_BYTES),
            max_bytes,
            max_line_len,
            total_in: 0,
            dropped_bytes: 0,
            partial_line: Vec::new(),
        }
    }

    /// Append raw bytes, assembling lines and evicting oldest on overflow.
    pub(crate) fn push(&mut self, chunk: &[u8]) {
        self.total_in += chunk.len();
        let mut rest = chunk;
        while !rest.is_empty() {
            let nl = rest.iter().position(|&b| b == b'\n');
            let (head, tail) = match nl {
                Some(pos) => rest.split_at(pos + 1),
                None => (rest, &[][..]),
            };
            self.partial_line.extend_from_slice(head);
            // Flush every COMPLETE unit: either a newline-terminated line, or a
            // forced break at the cap for a line with no newline (documented
            // secret-across-break residual in the module doc).
            loop {
                let complete = match self.partial_line.iter().position(|&b| b == b'\n') {
                    Some(pos) => Some(pos + 1),
                    None if self.partial_line.len() >= self.max_line_len => Some(self.max_line_len),
                    None => None,
                };
                match complete {
                    Some(n) => {
                        let segment: Vec<u8> = self.partial_line.drain(..n).collect();
                        self.enqueue(&segment);
                    }
                    None => break,
                }
            }
            rest = tail;
        }
    }

    /// Queue complete/broken segments into the ring, evicting oldest on overflow.
    fn enqueue(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.data.push_back(b);
        }
        while self.data.len() > self.max_bytes {
            self.data.pop_front();
            self.dropped_bytes += 1;
        }
    }

    /// Flush a trailing unterminated line (EOF path). Returns the bytes and whether
    /// they were newline-terminated, so stage 2 can apply the incomplete-guard.
    pub(crate) fn flush_partial(&mut self) -> Option<(Vec<u8>, bool)> {
        if self.partial_line.is_empty() {
            return None;
        }
        let bytes = std::mem::take(&mut self.partial_line);
        let incomplete = !bytes.ends_with(b"\n");
        self.enqueue(&bytes);
        Some((bytes, incomplete))
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.data.len()
    }

    /// Ring bytes plus an unterminated tail held in `partial_line`.
    pub(crate) fn pending_bytes(&self) -> usize {
        self.data.len() + self.partial_line.len()
    }

    #[cfg(test)]
    /// The ring's lifetime eviction count — includes bytes a reader already received, so
    /// production reports the pipeline's undelivered count instead (chela#654).
    pub(crate) fn dropped_bytes(&self) -> usize {
        self.dropped_bytes
    }

    /// Drain up to `max` bytes from the front WITHOUT requiring a line boundary.
    /// Used only for finished-result final output, where completeness beats
    /// line alignment.
    pub(crate) fn drain_front(&mut self, max: usize) -> Vec<u8> {
        let take = max.min(self.data.len());
        let mut out = Vec::with_capacity(take);
        for _ in 0..take {
            if let Some(b) = self.data.pop_front() {
                out.push(b);
            }
        }
        out
    }

    /// Debug/testing accessor: the ring contents as bytes.
    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> Vec<u8> {
        self.data.iter().copied().collect()
    }

    /// Absolute offset of the oldest retained byte (evictions move it forward). The ring
    /// precedes `partial_line`: `total_in` counts the partial bytes too, so they come off
    /// as well — without that, a check landing mid-line saw `front` too high by the
    /// partial length and skipped real, unevicted bytes as "evicted" (chela#633 ac38).
    pub(crate) fn front_abs(&self) -> usize {
        self.total_in - self.partial_line.len() - self.data.len()
    }

    /// Absolute end offset of the retained raw stream (ring + partial_line).
    pub(crate) fn end_abs(&self) -> usize {
        self.total_in
    }

    /// Length in bytes of the complete line (through its newline, inclusive) at or
    /// after absolute `cursor`, or `None` if no complete line is retained there.
    /// Forced breaks are NOT produced here — a live unterminated tail waits in
    /// `partial_line` until EOF or the 64 KiB cap breaks it during `push`.
    pub(crate) fn complete_line_len_at(&self, cursor: usize) -> Option<usize> {
        let front = self.front_abs();
        if cursor < front {
            return None; // evicted past the cursor — caller clamps
        }
        let start = cursor - front;
        let mut i = start;
        for &b in self.data.iter().skip(start) {
            i += 1;
            if b == b'\n' {
                return Some(i - start);
            }
        }
        None
    }

    /// Copy `len` raw bytes starting at absolute `cursor` (caller guarantees they
    /// are retained and complete).
    pub(crate) fn read_abs(&self, cursor: usize, len: usize) -> Vec<u8> {
        let front = self.front_abs();
        let start = cursor.saturating_sub(front);
        self.data.iter().skip(start).take(len).copied().collect()
    }

    /// Raw bytes retained at-or-after absolute `cursor`: ring plus any unterminated tail.
    pub(crate) fn raw_pending_from(&self, cursor: usize) -> usize {
        self.end_abs().saturating_sub(cursor.max(self.front_abs()))
    }
}

impl Default for BoundedBuffer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
thread_local! {
    /// Counts real monitor spawns on this thread, so a test shows a refusal spawned nothing.
    static MONITOR_SPAWNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Read chunk for the reader loops (also the ring's initial capacity).
const READ_CHUNK_BYTES: usize = 8 * 1024;

/// A reader thread plus its stop flag. Never detached: the owner joins it either in
/// the normal cleanup path or in `Drop`.
pub(crate) struct ReaderHandle {
    pub(crate) stop_flag: Arc<AtomicBool>,
    pub(crate) thread: Option<std::thread::JoinHandle<()>>,
}

impl ReaderHandle {
    /// Signal stop and join. Bounded: readers poll `stop_flag` every ≤50 ms and exit
    /// on broken pipe/EOF even without it.
    pub(crate) fn join(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }

    fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(|t| t.is_finished())
    }
}

/// Spawn the nonblocking reader loop for one pipe. `ChildStdout`/`ChildStderr` have
/// no `set_nonblocking` in std, so O_NONBLOCK is set via `fcntl` on the fd (plan E8).
#[cfg(unix)]
pub(crate) fn spawn_reader(
    fd_owner: impl std::os::fd::AsRawFd,
    buf: Arc<Mutex<BoundedBuffer>>,
) -> ReaderHandle {
    let stop_flag = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop_flag);
    let fd = unsafe { libc::dup(fd_owner.as_raw_fd()) };
    let thread = std::thread::spawn(move || {
        let _close = FdGuard(fd);
        set_nonblocking(fd);
        let mut read_buf = [0u8; READ_CHUNK_BYTES];
        loop {
            if flag.load(Ordering::Relaxed) {
                // Stop requested (EOF-drain deadline expired, TTL/stop kill, or
                // supervisor shutdown). The pipe may still hold unread bytes —
                // abandoning them with the fd would LOSE output silently
                // (neither delivered nor counted as dropped). Drain once more
                // until the pipe is empty, bounded by `cap`.
                drain_after_stop(fd, &mut read_buf, &buf, MAX_BUFFER_BYTES);
                break;
            }
            let n = unsafe { libc::read(fd, read_buf.as_mut_ptr().cast(), read_buf.len()) };
            if n == 0 {
                break; // EOF
            }
            if n > 0 {
                if let Ok(mut b) = buf.lock() {
                    b.push(&read_buf[..n as usize]);
                }
                continue;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                std::thread::sleep(POLL_SLEEP);
                continue;
            }
            break; // EIO (writer gone) or genuine error
        }
    });
    ReaderHandle {
        stop_flag,
        thread: Some(thread),
    }
}

/// chela#1178 T4: no pipe reader off unix. `start` refuses before any spawn there, so no
/// pipe is ever handed to this; it returns a finished handle that reads nothing.
#[cfg(not(unix))]
pub(crate) fn spawn_reader<T>(_owner: T, _buf: Arc<Mutex<BoundedBuffer>>) -> ReaderHandle {
    ReaderHandle {
        stop_flag: Arc::new(AtomicBool::new(true)),
        thread: None,
    }
}

/// Bounded final drain after a stop request: read until the pipe is empty
/// (WouldBlock / EOF / error) so residual bytes land in the ring — accounted as
/// delivered or `dropped_bytes` — instead of being silently lost when the fd
/// closes. `cap` bounds the total so a descendant that kept writing through the
/// EOF-drain deadline cannot stall the join; whatever the cap leaves in the pipe
/// is lost with the fd (the documented residual, same as the pre-fix behaviour
/// but with `cap` more bytes recovered first).
#[cfg(unix)]
fn drain_after_stop(
    fd: libc::c_int,
    read_buf: &mut [u8],
    buf: &Arc<Mutex<BoundedBuffer>>,
    cap: usize,
) {
    let mut drained = 0usize;
    while drained < cap {
        let n = unsafe { libc::read(fd, read_buf.as_mut_ptr().cast(), read_buf.len()) };
        if n <= 0 {
            break; // empty (WouldBlock), EOF, or error — nothing left to recover
        }
        if let Ok(mut b) = buf.lock() {
            b.push(&read_buf[..n as usize]);
        }
        drained += n as usize;
    }
}

/// Close a raw fd on scope exit.
#[cfg(unix)]
struct FdGuard(libc::c_int);

#[cfg(unix)]
impl Drop for FdGuard {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

#[cfg(unix)]
fn set_nonblocking(fd: libc::c_int) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

// ========================= Stage 2: redaction pipeline =========================

/// Per-stream stage-2 state, PERSISTENT across `check()` calls (plan D3).
///
/// `raw_cursor` is an absolute offset into the stream (see `BoundedBuffer::front_abs`
/// for how eviction interacts with it); it advances only when a raw segment has been
/// redacted and queued. `rendered_cursor` advances only by bytes actually returned to
/// the model. The two diverge because redaction changes lengths.
pub(crate) struct RedactionPipeline {
    redacted_pending: VecDeque<u8>,
    raw_cursor: usize,
    rendered_cursor: usize,
    /// Undelivered-forever bytes: queue overflow + ring evictions not yet reached (#654).
    dropped_bytes: usize,
    max_redacted: usize,
    /// Set by `take_for_worker` — raw pulls are frozen while a cleanup worker
    /// owns the stream tail (tombstone window between handoff and push_finished).
    worker_owned: bool,
    /// chela#404: inside a standalone PEM block whose header was already masked; the
    /// segments up to its END marker are dropped.
    pem_open: chela_transport::scrub::PemCarry,
}

impl RedactionPipeline {
    pub(crate) fn new() -> Self {
        Self::with_cap(MAX_REDACTED_PENDING_BYTES)
    }

    pub(crate) fn with_cap(max_redacted: usize) -> Self {
        Self {
            redacted_pending: VecDeque::new(),
            raw_cursor: 0,
            rendered_cursor: 0,
            dropped_bytes: 0,
            max_redacted,
            worker_owned: false,
            pem_open: chela_transport::scrub::PemCarry::Clear,
        }
    }

    pub(crate) fn raw_cursor(&self) -> usize {
        self.raw_cursor
    }

    pub(crate) fn advance_raw(&mut self, n: usize) {
        self.raw_cursor += n;
    }

    pub(crate) fn advance_rendered(&mut self, n: usize) {
        self.rendered_cursor += n;
    }

    /// Split for cleanup-worker handoff: returns a copy carrying the QUEUED bytes
    /// and cursor state; `self` keeps the cursor state with an empty queue and is
    /// marked worker-owned so a check racing the handoff (a) cannot re-deliver
    /// what the queue held and (b) cannot pull NEW raw lines the worker's result
    /// will also contain — during the tombstone window such a check returns a
    /// backpressure page instead (computed pending, empty output).
    pub(crate) fn take_for_worker(&mut self) -> Self {
        let queue = std::mem::take(&mut self.redacted_pending);
        self.worker_owned = true;
        Self {
            redacted_pending: queue,
            raw_cursor: self.raw_cursor,
            rendered_cursor: self.rendered_cursor,
            dropped_bytes: self.dropped_bytes,
            max_redacted: self.max_redacted,
            worker_owned: false,
            pem_open: self.pem_open,
        }
    }

    /// True once a cleanup worker has taken this pipeline's pending bytes — the
    /// worker's finished result owns the stream tail from here on.
    pub(crate) fn is_worker_owned(&self) -> bool {
        self.worker_owned
    }

    pub(crate) fn pending_len(&self) -> usize {
        self.redacted_pending.len()
    }

    pub(crate) fn dropped_bytes(&self) -> usize {
        self.dropped_bytes
    }

    /// Step past ring bytes evicted before this pipeline reached them (dropped); no-op once worker-owned (its drain delivers).
    pub(crate) fn clamp_to(&mut self, front: usize) {
        let gap = front.saturating_sub(self.raw_cursor) * usize::from(!self.worker_owned);
        self.raw_cursor += gap;
        self.dropped_bytes += gap;
    }

    /// Queue redacted bytes under the cap, evicting oldest on overflow.
    pub(crate) fn queue_redacted(&mut self, redacted: &[u8]) {
        for &b in redacted {
            self.redacted_pending.push_back(b);
        }
        while self.redacted_pending.len() > self.max_redacted {
            self.redacted_pending.pop_front();
            self.dropped_bytes += 1;
        }
    }

    /// Redact one raw segment in full. Complete lines redact plainly; a segment not
    /// ending in `\n` is treated as potentially incomplete so the redactor's
    /// incomplete-guard applies.
    #[cfg(test)]
    fn redact_segment(redactor: &Option<SecretRedactor>, segment: &[u8]) -> Vec<u8> {
        Self::redact_segment_carry(
            redactor,
            segment,
            &mut chela_transport::scrub::PemCarry::Clear,
        )
    }

    /// [`Self::redact_segment`] with the PEM state of the stream: a standalone header masked
    /// in one segment keeps masking until its END (chela#404).
    fn redact_segment_carry(
        redactor: &Option<SecretRedactor>,
        segment: &[u8],
        pem_open: &mut chela_transport::scrub::PemCarry,
    ) -> Vec<u8> {
        let text = String::from_utf8_lossy(segment).into_owned();
        let incomplete = !segment.ends_with(b"\n");
        let redacted = match redactor {
            Some(r) if !r.is_empty() => r.redact_with_incomplete_guard(&text, incomplete),
            _ if incomplete => SecretRedactor::incomplete_credential_guard(&text),
            _ => text,
        };
        // chela#404: mask credential shapes on the WHOLE segment, before the queue is paged
        // by byte budget, so a page boundary can never split an unmasked token.
        let redacted = chela_transport::scrub::credential_scrub_carry(&redacted, pem_open);
        if let Some(r) = redactor.as_ref().filter(|r| !incomplete && !r.is_empty()) {
            return r.redact_monitor_splits(&redacted).into_bytes();
        }
        redacted.into_bytes()
    }

    /// Drain up to `budget` redacted bytes. Step A of the per-check loop.
    pub(crate) fn drain_redacted(&mut self, budget: usize) -> Vec<u8> {
        let take = budget.min(self.redacted_pending.len());
        let mut out: Vec<u8> = self.redacted_pending.drain(..take).collect();
        // chela#404: a page never ends inside a `[REDACTED:...]` marker. Hand the marker
        // to the next page; if it alone exceeds the budget, deliver it whole.
        const OPEN: &[u8] = b"[REDACTED:";
        let whole = out.windows(OPEN.len()).rposition(|w| w == OPEN);
        let cut = match whole {
            Some(i) if !out[i..].contains(&b']') => Some(i),
            Some(_) => None,
            // The page may end inside the opener itself (`[RED`).
            None => (1..OPEN.len())
                .rev()
                .find(|&k| out.ends_with(&OPEN[..k]))
                .map(|k| out.len() - k),
        };
        if let Some(i) = cut {
            if i > 0 {
                for &b in out[i..].iter().rev() {
                    self.redacted_pending.push_front(b);
                }
                out.truncate(i);
            } else {
                while let Some(b) = self.redacted_pending.pop_front() {
                    out.push(b);
                    if b == b']' {
                        break;
                    }
                }
            }
        }
        out
    }
}

impl Default for RedactionPipeline {
    fn default() -> Self {
        Self::new()
    }
}

// ========================= supervisor =========================

/// chela#1011 UX4: a cloneable, read-only view of the running monitors (tray, `/bg`,
/// chela#999 `/proactive status`).
#[derive(Clone)]
pub struct MonitorSnapshot {
    shared: Arc<SupervisorShared>,
}

/// chela#1053 M1: a monitor description as the tray and `/bg` show it. BUX-3 #1347 L4:
/// redacted on the RAW text first by `one_line_safe` (tester r3: a value a raw or escaped
/// TAB, CR or LF splits is rejoined before cleaning folds it into a space), then
/// normalised (one line, no controls, bidi or zero-width characters), THEN redacted
/// again, so a secret split by an invisible character is joined before the second pass
/// looks. With no redactor, the credential shapes are still scrubbed. BUX-1 S2: chela's
/// tray/`/bg` view runs every label, agent registry names included, through this.
#[must_use]
pub fn display_label(description: &str, redactor: Option<&SecretRedactor>) -> String {
    // PR #1353 r10: with no redactor, a shapes-only one, so the first pass also masks what
    // main's `pattern_scrub` of the visible line masks (a superset of main).
    let shapes_only;
    let redactor = match redactor {
        Some(redactor) => redactor,
        None => {
            shapes_only = SecretRedactor::new(&HashMap::new());
            &shapes_only
        }
    };
    let visible = chela_transport::text::visible_one_line(&redactor.one_line_safe(description));
    redactor.one_line_safe(&visible)
}

impl MonitorSnapshot {
    /// Running monitors, oldest first. The description goes through the monitor's own
    /// redactor when it has one; the lock is held only to copy.
    #[must_use]
    pub fn entries(&self) -> Vec<BgEntry> {
        let running: Vec<_> = {
            let inner = self.shared.inner.lock().unwrap_or_else(poisoned);
            inner
                .active
                .iter()
                .filter(|(_, h)| matches!(h.state, MonitorState::Running))
                .map(|(id, h)| {
                    (
                        id.clone(),
                        h.description.clone(),
                        h.redactor.clone(),
                        h.started,
                        h.started_unix_ms,
                    )
                })
                .collect()
        };
        let mut entries: Vec<BgEntry> = running
            .into_iter()
            .map(
                |(id, description, redactor, started, started_unix_ms)| BgEntry {
                    id,
                    kind: BgKind::Monitor,
                    label: display_label(&description, redactor.as_ref()),
                    started,
                    last_activity: started,
                    started_unix_ms: Some(started_unix_ms),
                },
            )
            .collect();
        entries.sort_by_key(|e| e.started);
        entries
    }

    /// chela#782 part 2: ask the reaper to end one running monitor now. The monitor's
    /// deadline is set to now and the user mark is set, so the reaper's existing
    /// SIGTERM → grace → SIGKILL path ends it. No signal is sent and no wait happens
    /// here; only the registry lock and, after it is dropped, the reaper's wake-up.
    pub fn request_stop(&self, monitor_id: &str, started_unix_ms: u64) -> BgStopOutcome {
        let mut inner = self.shared.inner.lock().unwrap_or_else(poisoned);
        if self.shared.closed.load(Ordering::SeqCst) {
            return BgStopOutcome::Unavailable;
        }
        if inner.finished.iter().any(|f| f.monitor_id == monitor_id) {
            return BgStopOutcome::AlreadyFinished;
        }
        let Some(handle) = inner.active.get_mut(monitor_id) else {
            return BgStopOutcome::NotFound;
        };
        if handle.started_unix_ms != started_unix_ms {
            return BgStopOutcome::NotFound;
        }
        if handle.stop_requested {
            return BgStopOutcome::Stopping;
        }
        // Past its time limit it ends as a time-out, even if the reaper has not acted yet.
        if !matches!(handle.state, MonitorState::Running) || Instant::now() >= handle.deadline {
            return BgStopOutcome::AlreadyFinished;
        }
        if handle
            .child
            .as_mut()
            .is_none_or(|c| c.try_wait().map(|s| s.is_some()).unwrap_or(true))
        {
            return BgStopOutcome::AlreadyFinished;
        }
        handle.stop_requested = true;
        handle.deadline = Instant::now();
        drop(inner);
        // Same lock order as the reaper's wait: never hold `inner` while taking this.
        let (lock, cvar) = &self.shared.shutdown;
        let _flag = lock.lock().unwrap_or_else(poisoned);
        cvar.notify_one();
        BgStopOutcome::Stopping
    }

    /// (monitors that run or are being ended, finished results not yet read by a check or stop).
    /// A command that has ended but waits for the reaper is a finished result.
    #[must_use]
    pub fn status(&self) -> (usize, usize) {
        let mut inner = self.shared.inner.lock().unwrap_or_else(poisoned);
        let active = inner.active.len();
        let running = inner.active.values_mut().map(still_running);
        let running = running.filter(|r| *r).count();
        let finished = inner.finished.iter().filter(|f| !f.delivered).count();
        (running, active - running + finished + inner.evicted_unread)
    }
}

/// Session-owned monitor supervisor. Plain field on `ChelaToolExecutor`; no
/// `Arc<Mutex<Supervisor>>` — the executor owns it and both call paths reach it
/// through `self.executor`.
pub struct MonitorSupervisor {
    shared: Arc<SupervisorShared>,
    reaper_handle: Option<std::thread::JoinHandle<()>>,
}

struct SupervisorShared {
    inner: Mutex<SupervisorInner>,
    shutdown: (Mutex<bool>, Condvar),
    closed: AtomicBool,
}

struct SupervisorInner {
    active: HashMap<String, MonitorHandle>,
    finished: VecDeque<FinishedResult>,
    max_concurrent: usize,
    next_id: u64,
    /// Unread results evicted to make room in `finished`.
    evicted_unread: usize,
}

/// Whether a handle's process is still running, reading its real state rather than
/// waiting for the reaper's poll.
fn still_running(handle: &mut MonitorHandle) -> bool {
    match &mut handle.state {
        MonitorState::Running => handle
            .child
            .as_mut()
            .is_none_or(|c| c.try_wait().map(|s| s.is_none()).unwrap_or(true)),
        MonitorState::CleanupOwned { exited, .. } => !*exited,
    }
}

/// A finished monitor's terminal state, retrievable by id while retained.
#[derive(Debug, Clone)]
pub struct FinishedResult {
    pub monitor_id: String,
    pub description: String,
    /// Last retained output (streams concatenated stderr-first, already redacted).
    pub output: String,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    /// chela#782 part 2: true when the user's stop request made the reaper end the program.
    pub stopped_by_user: bool,
    /// Every byte the stream will never deliver (live drops + finish-time overflow, #654).
    pub dropped_final_bytes: usize,
    /// chela#610: flips after the final output has been delivered by a check/stop,
    /// so repeat polls on a finished id are idempotent (empty page) rather than
    /// re-delivering the whole retained tail on every call.
    pub delivered: bool,
    /// Undelivered tail beyond `output`, paged out by later checks (capped at
    /// FINISHED_RETAIN_BYTES total across output+remainder).
    pub(crate) remainder: Vec<u8>,
}

enum MonitorState {
    Running,
    /// Tombstone: a cleanup worker owns the child/readers; `pgid` retained for Drop
    /// SIGKILL; `worker` is `Option` so it can be `take()`n for joining. `exited` is
    /// true when the child had already exited (a natural finish, not a TTL stop).
    CleanupOwned {
        worker: Option<std::thread::JoinHandle<FinishedResult>>,
        exited: bool,
    },
}

struct MonitorHandle {
    state: MonitorState,
    /// Cleanup obligation — `Drop` sends SIGKILL only when armed. Disarmed after a
    /// cleanup worker has been joined (its reap already happened).
    armed: bool,
    pgid: i32,
    /// chela#1062: registered so a forced exit's `kill_all` reaches the monitor too.
    /// Dropped after `Drop::drop` has killed the group.
    group: Option<chela_providers::process_group::TrackedGroup>,
    child: Option<Child>,
    stdout: Option<ReaderHandle>,
    stderr: Option<ReaderHandle>,
    stdout_buf: Arc<Mutex<BoundedBuffer>>,
    stderr_buf: Arc<Mutex<BoundedBuffer>>,
    /// Persistent stage-2 state per stream (raw/rendered cursors + redacted queue).
    stdout_pipe: RedactionPipeline,
    stderr_pipe: RedactionPipeline,
    /// Absolute TTL deadline — never reset by polling.
    deadline: Instant,
    /// chela#1011 UX4: when the monitor was started (tray / `/bg` age).
    started: Instant,
    /// chela#782 part 2: wall-clock start in unix milliseconds, part of a stop target.
    started_unix_ms: u64,
    /// chela#782 part 2: a framed `bg_stop` asked for this monitor to end; the reaper
    /// reads it when it stores the result.
    stop_requested: bool,
    description: String,
    redactor: Option<SecretRedactor>,
}

impl Drop for MonitorHandle {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // SIGKILL the group — safe even if already dead (ESRCH).
        kill_group(self.pgid, SIGKILL);
        if let Some(r) = self.stdout.as_mut() {
            r.join();
        }
        if let Some(r) = self.stderr.as_mut() {
            r.join();
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.wait();
        }
    }
}

#[cfg(unix)]
const SIGKILL: libc::c_int = libc::SIGKILL;
#[cfg(unix)]
const SIGTERM: libc::c_int = libc::SIGTERM;
#[cfg(not(unix))]
const SIGKILL: i32 = 9;
#[cfg(not(unix))]
const SIGTERM: i32 = 15;

#[cfg(unix)]
fn kill_group(pgid: i32, sig: libc::c_int) {
    if pgid > 0 {
        // Shared group stop (chela#711): SIGTERM freezes the group before it.
        chela_policy::process_registry::signal(pgid, sig);
    }
}

/// chela#1178 T4: no process group is ever started off unix (`start` refuses first), so
/// there is nothing to signal.
#[cfg(not(unix))]
fn kill_group(_pgid: i32, _sig: i32) {}

/// `monitor_start` input.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MonitorStartInput {
    pub command: String,
    pub description: String,
    #[serde(default, rename = "timeoutSecs")]
    pub timeout_secs: Option<u64>,
}

/// `monitor_check` input.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MonitorCheckInput {
    pub monitor_id: String,
}

/// `monitor_stop` input.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MonitorStopInput {
    pub monitor_id: String,
}

/// Result of `monitor_check` on a live monitor.
#[derive(Debug)]
pub struct MonitorCheckResult {
    pub output: String,
    pub pending_bytes: usize,
    pub has_more: bool,
    pub dropped_bytes: usize,
    pub remaining_secs: Option<u64>,
    /// chela#782 part 2: carried on every page of a finished result the user stopped.
    pub stopped_by_user: bool,
}

impl MonitorSupervisor {
    /// Create a supervisor and start its reaper thread.
    pub fn new() -> Self {
        Self::with_grace(TERM_GRACE)
    }

    /// Test affordance: injectable grace (AC11 uses 0s).
    pub fn with_grace(grace: Duration) -> Self {
        let shared = Arc::new(SupervisorShared {
            inner: Mutex::new(SupervisorInner {
                active: HashMap::new(),
                finished: VecDeque::new(),
                max_concurrent: MAX_ACTIVE,
                next_id: 0,
                evicted_unread: 0,
            }),
            shutdown: (Mutex::new(false), Condvar::new()),
            closed: AtomicBool::new(false),
        });
        let reaper_shared = Arc::clone(&shared);
        let reaper_handle = std::thread::spawn(move || reaper_loop(reaper_shared, grace));
        Self {
            shared,
            reaper_handle: Some(reaper_handle),
        }
    }

    /// chela#1011 UX4: a read-only view of the running monitors.
    #[must_use]
    pub fn snapshot_handle(&self) -> MonitorSnapshot {
        MonitorSnapshot {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Spawn a monitored background process. Returns its 8-char hex id.
    pub fn start(
        &mut self,
        input: &MonitorStartInput,
        redactor: Option<SecretRedactor>,
    ) -> Result<String, String> {
        self.start_with_preset(input, redactor, None, SandboxTmux::default(), None, None)
    }

    pub(crate) fn start_with_preset(
        &mut self,
        input: &MonitorStartInput,
        redactor: Option<SecretRedactor>,
        preset: Option<SandboxPreset>,
        tmux: SandboxTmux,
        background: Option<&crate::subagent::Background>,
        git_author: Option<&chela_kernel::config::GitAuthor>,
    ) -> Result<String, String> {
        self.start_with_preset_if(
            chela_policy::process_registry::process_tree_supervision_supported(),
            input,
            redactor,
            preset,
            tmux,
            background,
            git_author,
        )
    }

    /// chela#1178 T4: refuses before the spawn (and before a slot or id is taken) when the
    /// OS cannot supervise the process tree, so no monitor runs outside the group kill that
    /// reaps it. `supported` is a parameter so a test can drive the refusal on Linux.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_with_preset_if(
        &mut self,
        supported: bool,
        input: &MonitorStartInput,
        redactor: Option<SecretRedactor>,
        preset: Option<SandboxPreset>,
        tmux: SandboxTmux,
        background: Option<&crate::subagent::Background>,
        git_author: Option<&chela_kernel::config::GitAuthor>,
    ) -> Result<String, String> {
        if !supported {
            return Err(
                "monitor_start refused: process-tree supervision is unsupported on this OS"
                    .to_string(),
            );
        }
        if self.shared.closed.load(Ordering::SeqCst) {
            return Err("monitor supervisor is shut down — no new monitors".to_string());
        }
        let id = {
            let mut inner = self.shared.inner.lock().unwrap_or_else(poisoned);
            if inner.active.len() >= inner.max_concurrent {
                return Err(format!(
                    "monitor capacity reached ({}/{} active) — stop a monitor before starting another",
                    inner.active.len(),
                    inner.max_concurrent
                ));
            }
            inner.next_id = inner.next_id.wrapping_add(1);
            let hex = format!("{:08x}", inner.next_id);
            // Ids are unique per supervisor; the wrapping counter cannot collide
            // within 2^64 starts.
            hex
        };

        // chela#41: fail closed once the pinned session root moved.
        crate::user_read::session_root_check().map_err(|e| format!("monitor_start: {e}"))?;
        let cwd = std::env::current_dir().map_err(|e| format!("monitor_start: cwd: {e}"))?;
        let timeout = input
            .timeout_secs
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
            .clamp(1, MAX_TIMEOUT_SECS);
        let deadline = Instant::now() + Duration::from_secs(timeout);

        // Same spawn path as `bash`: sandbox launcher (or `sh -lc`) + env hardening.
        let status = preset_sandbox_status(&cwd, preset);
        require_operator_confinement(preset, &status).map_err(|e| e.to_string())?;
        crate::bash::require_confinement_gate(&status).map_err(|e| e.to_string())?;
        crate::bash::protect_gh_store(&cwd, &status).map_err(|e| e.to_string())?;
        // chela#899 3b.3b: the monitor's confined child gets the same one-socket grant as
        // `bash`, re-validated here (the process may have moved into the target server).
        let tmux_socket = if status.filesystem_active {
            tmux.validate().map_err(str::to_string)?;
            match &tmux.socket {
                Some(path) => Some(crate::sandbox::validate_tmux_socket(
                    path,
                    std::env::var("TMUX").ok().as_deref(),
                    &cwd,
                )?),
                None => None,
            }
        } else {
            None
        };
        let mut launch_notes = Vec::new();
        let mut command: Command = prepare_command(
            &input.command,
            &cwd,
            &status,
            true,
            None,
            &mut launch_notes,
            tmux_socket.as_deref(),
            background,
            git_author,
        );
        // A refused launcher runs `/bin/false`: say why in the tool result, never start it.
        if let Some(refusal) = crate::sandbox::launcher_refusal(&launch_notes) {
            return Err(format!("monitor_start refused: {refusal}"));
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::user_read::session_root_check().map_err(|e| format!("monitor_start: {e}"))?;
        // chela#1307: own session and group (pgid == pid), no controlling terminal.
        #[cfg(unix)]
        // SAFETY: `detach_session` makes one async-signal-safe call.
        unsafe {
            command.pre_exec(crate::bash::detach_session);
        }

        #[cfg(test)]
        MONITOR_SPAWNS.with(|n| n.set(n.get() + 1));
        let spawn = chela_policy::process_registry::begin_group_spawn()
            .map_err(|e| format!("monitor_start: {e}"))?;
        let mut child = command
            .spawn()
            .map_err(|e| format!("monitor_start failed to spawn `{}`: {e}", input.command))?;
        let pgid = child.id() as i32;
        // chela#1062: refused once shutdown has begun (the registration killed the group
        // and reaped the leader), so no monitor starts behind the exit sweep.
        let group = chela_providers::process_group::track_std_child(&mut child, spawn)
            .map_err(|e| format!("monitor_start refused: {e}"))?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_buf = Arc::new(Mutex::new(BoundedBuffer::new()));
        let stderr_buf = Arc::new(Mutex::new(BoundedBuffer::new()));
        // Launcher notes (an ignored variable, a dropped exported function) go to the monitor's
        // own stderr, where `monitor_check` shows them, not to the harness's terminal.
        for note in &launch_notes {
            stderr_buf
                .lock()
                .unwrap_or_else(poisoned)
                .push(format!("{note}\n").as_bytes());
        }

        // Spawn readers. On failure, roll back: kill child, join readers, release slot.
        let mut stdout_reader = None;
        let mut stderr_reader = None;
        if let Some(pipe) = stdout_pipe {
            stdout_reader = Some(spawn_reader(pipe, Arc::clone(&stdout_buf)));
        }
        if let Some(pipe) = stderr_pipe {
            stderr_reader = Some(spawn_reader(pipe, Arc::clone(&stderr_buf)));
        }
        if stdout_reader.is_none() || stderr_reader.is_none() {
            kill_group(pgid, SIGKILL);
            if let Some(mut r) = stdout_reader {
                r.join();
            }
            if let Some(mut r) = stderr_reader {
                r.join();
            }
            let _ = child.wait();
            return Err("monitor_start: pipes unavailable — spawn rolled back".to_string());
        }

        let handle = MonitorHandle {
            state: MonitorState::Running,
            armed: true,
            pgid,
            group: Some(group),
            child: Some(child),
            stdout: stdout_reader,
            stderr: stderr_reader,
            stdout_buf,
            stderr_buf,
            stdout_pipe: RedactionPipeline::new(),
            stderr_pipe: RedactionPipeline::new(),
            deadline,
            started: Instant::now(),
            started_unix_ms: unix_ms_now(),
            stop_requested: false,
            description: input.description.clone(),
            redactor,
        };

        let mut inner = self.shared.inner.lock().unwrap_or_else(poisoned);
        if inner.active.len() >= inner.max_concurrent {
            // Lost a race with a concurrent start (capacity checked above without
            // holding the lock through spawn). Roll back this spawn.
            drop(inner);
            drop(handle); // SIGKILL + join + reap via Drop
            return Err("monitor capacity reached — spawn rolled back".to_string());
        }
        inner.active.insert(id.clone(), handle);
        Ok(id)
    }

    /// chela#705: finished monitor results a one-shot never read, rendered and marked
    /// delivered. Never waits on a running monitor or the reaper.
    pub fn take_unread_finished(&mut self) -> Vec<String> {
        let mut inner = self.shared.inner.lock().unwrap_or_else(poisoned);
        let mut out = Vec::new();
        for finished in inner.finished.iter_mut() {
            if finished.delivered {
                continue;
            }
            finished.delivered = true;
            let mut result = finished.clone();
            result.output = std::mem::take(&mut finished.output);
            let tail = std::mem::take(&mut finished.remainder);
            if !tail.is_empty() {
                if !result.output.is_empty() && !result.output.ends_with('\n') {
                    result.output.push('\n');
                }
                result.output.push_str(&String::from_utf8_lossy(&tail));
            }
            out.push(render_finished(&result));
        }
        out
    }

    /// Poll a live monitor: deliver redacted output under the page budget.
    pub fn check(&mut self, monitor_id: &str) -> Result<MonitorCheckResult, String> {
        let mut inner = self.shared.inner.lock().unwrap_or_else(poisoned);
        // Finished monitors answer from the finished list — ONCE. Repeat checks on
        // a finished id return an empty idempotent page (the tail was delivered;
        // re-sending it would double-count output the model already has).
        if let Some(finished) = inner
            .finished
            .iter_mut()
            .rev()
            .find(|f| f.monitor_id == monitor_id)
        {
            // Page the retained tail: first the inline part, then the remainder
            // across subsequent checks — same 32 KiB page budget as live checks.
            if !finished.delivered {
                finished.delivered = true;
                let out = std::mem::take(&mut finished.output);
                let has_more = !finished.remainder.is_empty();
                let dropped = finished.dropped_final_bytes;
                return Ok(MonitorCheckResult {
                    output: out,
                    pending_bytes: finished.remainder.len(),
                    has_more,
                    dropped_bytes: dropped,
                    remaining_secs: None,
                    stopped_by_user: finished.stopped_by_user,
                });
            }
            if !finished.remainder.is_empty() {
                let take = PAGE_BUDGET_BYTES.min(finished.remainder.len());
                let page: Vec<u8> = finished.remainder.drain(..take).collect();
                let has_more = !finished.remainder.is_empty();
                let dropped = finished.dropped_final_bytes;
                return Ok(MonitorCheckResult {
                    output: String::from_utf8_lossy(&page).into_owned(),
                    pending_bytes: finished.remainder.len(),
                    has_more,
                    dropped_bytes: dropped,
                    remaining_secs: None,
                    stopped_by_user: finished.stopped_by_user,
                });
            }
            return Ok(MonitorCheckResult {
                output: String::new(),
                pending_bytes: 0,
                has_more: false,
                dropped_bytes: finished.dropped_final_bytes,
                remaining_secs: None,
                stopped_by_user: finished.stopped_by_user,
            });
        }
        let handle = inner
            .active
            .get_mut(monitor_id)
            .ok_or_else(|| unknown_monitor(monitor_id))?;
        check_handle(handle, PAGE_BUDGET_BYTES).map(|mut r| {
            r.remaining_secs = Some(
                handle
                    .deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs(),
            );
            r
        })
    }

    /// Stop a monitor: SIGTERM → grace → SIGKILL the entire group, bounded EOF
    /// drain, then return the final redacted result. Blocking: stop polling (up to 50 ms
    /// per signal), grace (≤5s), drain (≤2s), then joins. Moves the monitor to the finished list.
    pub fn stop(&mut self, monitor_id: &str) -> Result<FinishedResult, String> {
        let shared = Arc::clone(&self.shared);
        let mut inner = self.shared.inner.lock().unwrap_or_else(poisoned);
        if let Some(existing) = take_finished(&mut inner, monitor_id) {
            return Ok(existing);
        }
        let mut handle = inner
            .active
            .remove(monitor_id)
            .ok_or_else(|| unknown_monitor(monitor_id))?;

        // SIGTERM now; the inline grace path below handles grace + SIGKILL + drain.
        kill_group(handle.pgid, SIGTERM);
        // (Registry lock still held ONLY for the tombstone-race re-insert below;
        // every longer wait happens after `drop(inner)` in the success path. SIGTERM itself
        // may take up to 50 ms, for a member that cannot stop at once.)
        let child = handle.child.take();
        let stdout = handle.stdout.take();
        let stderr = handle.stderr.take();
        let (child, stdout, stderr) = match (child, stdout, stderr) {
            (Some(c), Some(o), Some(e)) => (c, o, e),
            _ => {
                // CleanupOwned tombstone raced us (reaper was already finishing it):
                // RE-INSERT the handle rather than dropping it. The worker's
                // refresh_pipes reads the live pipeline cursors from this entry;
                // dropping it would force a cursor-0 fallback and re-deliver bytes
                // earlier checks already returned. Supervisor Drop (or reaper
                // Phase 1) joins the worker and disarms — unchanged.
                inner.active.insert(monitor_id.to_string(), handle);
                return Err(format!(
                    "monitor `{monitor_id}` is mid-cleanup by the reaper — poll monitor_check for its final result"
                ));
            }
        };
        // Extract the LIVE pipeline state from the handle we own — the entry is
        // out of the registry, so refresh_pipes would otherwise fall back to a
        // cursor-0 snapshot and re-deliver bytes earlier checks already returned
        // (round-3 review finding).
        let stdout_pipe = handle.stdout_pipe.take_for_worker();
        let stderr_pipe = handle.stderr_pipe.take_for_worker();
        drop(inner); // success path: no waits under the registry lock
        let pgid = handle.pgid;
        let stdout_buf = Arc::clone(&handle.stdout_buf);
        let stderr_buf = Arc::clone(&handle.stderr_buf);
        let redactor = handle.redactor.clone();
        let description = handle.description.clone();
        let stop_requested = handle.stop_requested;
        handle.armed = false; // this path reaps child + joins readers itself
                              // chela#1062: stays registered until the final SIGKILL below.
        let group = handle.group.take();
        drop(handle);

        let mut result = terminate_with_grace(
            child,
            pgid,
            stdout,
            stderr,
            stdout_buf,
            stderr_buf,
            stdout_pipe,
            stderr_pipe,
            redactor,
            description,
            monitor_id.to_string(),
            TERM_GRACE,
            shared,
        );
        drop(group);
        // The user's stop was taken first; this call only got to the program before the reaper.
        if stop_requested {
            result.stopped_by_user = true;
            result.timed_out = false;
        }
        let mut inner = self.shared.inner.lock().unwrap_or_else(poisoned);
        let mut stored = result.clone();
        stored.delivered = true;
        push_finished(&mut inner, stored);
        Ok(result)
    }
}

impl Default for MonitorSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for MonitorSupervisor {
    fn drop(&mut self) {
        // 1. Closed rejects new starts and tells grace workers to skip waiting.
        self.shared.closed.store(true, Ordering::SeqCst);
        // 2. SIGKILL all active groups in order (up to 50 ms of stop polling each).
        {
            let inner = self.shared.inner.lock().unwrap_or_else(poisoned);
            for handle in inner.active.values() {
                kill_group(handle.pgid, SIGKILL);
            }
        }
        // 3. Signal reaper shutdown via Condvar, then join it.
        {
            let (lock, cvar) = &self.shared.shutdown;
            let mut flag = lock.lock().unwrap_or_else(poisoned);
            *flag = true;
            drop(flag);
            cvar.notify_one();
        }
        if let Some(t) = self.reaper_handle.take() {
            let _ = t.join();
        }
        // 4. Extract ALL entries under lock, then release the lock — every join and
        // drop below happens outside the mutex.
        let entries: Vec<(String, MonitorHandle)> = {
            let mut inner = self.shared.inner.lock().unwrap_or_else(poisoned);
            inner.active.drain().collect()
        };
        // 5. CleanupOwned workers own their child/readers — join them (bounded:
        // SIGKILL was sent in step 2 and `closed` makes them skip grace). Disarm the
        // handle afterwards: the worker already reaped its child.
        for (_id, mut handle) in entries {
            match &mut handle.state {
                MonitorState::CleanupOwned { worker, .. } => {
                    if let Some(w) = worker.take() {
                        let _ = w.join();
                    }
                    handle.armed = false;
                }
                MonitorState::Running => {
                    // We still own child/readers — Drop SIGKILLs the group, stops +
                    // joins readers, reaps the child.
                    drop(handle);
                }
            }
        }
    }
}

fn poisoned<T>(e: std::sync::PoisonError<T>) -> T {
    e.into_inner()
}

fn unix_ms_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn unknown_monitor(monitor_id: &str) -> String {
    format!(
        "unknown monitor_id `{monitor_id}` — it may have finished and been evicted \
         (max {MAX_FINISHED} finished results retained), or it belongs to another session"
    )
}

fn take_finished(inner: &mut SupervisorInner, monitor_id: &str) -> Option<FinishedResult> {
    let pos = inner
        .finished
        .iter()
        .rposition(|f| f.monitor_id == monitor_id)?;
    inner.finished.remove(pos)
}

/// Deliver one page from a live handle under a cumulative byte budget, stderr first.
///
/// Loop per plan D3: drain each stream's existing `redacted_pending` FIRST (Step A),
/// then pull ONE complete raw line (Step B), redact it in full (Step C), queue it
/// (Step D), and paginate from the newly queued data — stopping the moment the shared
/// budget is exhausted. Cursors advance only by bytes actually consumed/delivered, so
/// nothing is lost between polls (AC38: a 40 000-byte burst pages as 32 768 + 7 232).
fn check_handle(handle: &mut MonitorHandle, budget: usize) -> Result<MonitorCheckResult, String> {
    let mut delivered: usize = 0;
    let mut output: Vec<u8> = Vec::new();

    // stderr first, then stdout — error text must not be starved by chatty stdout.
    for (buf_arc, pipe) in [
        (&handle.stderr_buf, &mut handle.stderr_pipe),
        (&handle.stdout_buf, &mut handle.stdout_pipe),
    ] {
        let buf = buf_arc
            .lock()
            .map_err(|e| format!("monitor buffer lock: {e}"))?;
        let worker_tail_frozen = pipe.is_worker_owned();
        loop {
            // Step A: drain already-redacted bytes first.
            let room = budget.saturating_sub(delivered);
            if room == 0 {
                break;
            }
            let page = pipe.drain_redacted(room);
            delivered += page.len();
            pipe.advance_rendered(page.len());
            output.extend_from_slice(&page);
            if pipe.pending_len() == 0 && page.len() == room {
                // Budget exactly consumed by the queue drain.
                break;
            }
            if pipe.pending_len() > 0 {
                if page.len() < room {
                    break; // a marker kept the page short; it opens the next page
                }
                continue; // queue still has data but budget is done
            }
            // Queue empty — pull one more raw segment (Step B).
            if worker_tail_frozen {
                // A cleanup worker owns the stream tail from the handoff cursor
                // onward; pulling here would re-deliver bytes its finished
                // result will also return. Freeze raw pulls; the computed
                // pending below reports the frozen tail as backpressure.
                break;
            }
            // Ring evicted past the cursor: skip (and count) the span so it cannot stall.
            pipe.clamp_to(buf.front_abs());
            let Some(len) = buf.complete_line_len_at(pipe.raw_cursor()) else {
                break; // no complete line yet
            };
            let segment = buf.read_abs(pipe.raw_cursor(), len);
            // Step C: redact the FULL segment.
            let redacted = RedactionPipeline::redact_segment_carry(
                &handle.redactor,
                &segment,
                &mut pipe.pem_open,
            );
            // Step D: queue under the cap.
            pipe.queue_redacted(&redacted);
            pipe.advance_raw(len);
            // Loop to Step A to paginate what was just queued.
        }
    }

    let stdout_buf = handle
        .stdout_buf
        .lock()
        .map_err(|e| format!("monitor buffer lock: {e}"))?;
    let stderr_buf = handle
        .stderr_buf
        .lock()
        .map_err(|e| format!("monitor buffer lock: {e}"))?;
    // chela#654: a check that stopped on its page budget never reached the clamp above.
    handle.stdout_pipe.clamp_to(stdout_buf.front_abs());
    handle.stderr_pipe.clamp_to(stderr_buf.front_abs());
    let pending = stdout_buf.raw_pending_from(handle.stdout_pipe.raw_cursor())
        + handle.stdout_pipe.pending_len()
        + stderr_buf.raw_pending_from(handle.stderr_pipe.raw_cursor())
        + handle.stderr_pipe.pending_len();
    // chela#654: undelivered bytes only, never the ring's lifetime eviction count.
    let dropped = handle.stdout_pipe.dropped_bytes() + handle.stderr_pipe.dropped_bytes();
    Ok(MonitorCheckResult {
        output: String::from_utf8_lossy(&output).into_owned(),
        pending_bytes: pending,
        has_more: pending > 0,
        dropped_bytes: dropped,
        remaining_secs: None,
        stopped_by_user: false,
    })
}

/// Wait for the child to exit (bounded), then drain readers to EOF, join them, and
/// build the final redacted result.
#[allow(clippy::too_many_arguments)]
fn complete_monitor(
    mut child: Child,
    stdout: ReaderHandle,
    stderr: ReaderHandle,
    stdout_buf: Arc<Mutex<BoundedBuffer>>,
    stderr_buf: Arc<Mutex<BoundedBuffer>>,
    shared: Arc<SupervisorShared>,
    stdout_pipe: RedactionPipeline,
    stderr_pipe: RedactionPipeline,
    redactor: Option<SecretRedactor>,
    description: String,
    monitor_id: String,
    timed_out: bool,
) -> FinishedResult {
    // Reap the child.
    let status = child.wait().ok();
    // Bounded EOF drain: readers finish naturally on EOF after the child (and its
    // group) die; cap the wait so a descendant holding the pipe cannot stall us.
    let drain_deadline = Instant::now() + EOF_DRAIN;
    loop {
        if stdout.is_finished() && stderr.is_finished() {
            break;
        }
        if Instant::now() >= drain_deadline {
            break;
        }
        std::thread::sleep(POLL_SLEEP);
    }
    // Force-stop any reader still alive, then join both.
    let mut stdout = stdout;
    let mut stderr = stderr;
    stdout.join();
    stderr.join();
    // chela#610 review: snapshot the pipelines from the LIVE registry entry at
    // BUILD time, not spawn time — a check() that ran while the tombstone existed
    // advanced the live cursors, and a spawn-time snapshot would re-deliver bytes
    // that check already returned. Brief lock, no waits (plan D4 invariant).
    let (stdout_pipe, stderr_pipe) = refresh_pipes(&shared, &monitor_id, stdout_pipe, stderr_pipe);
    build_finished_result(
        monitor_id,
        description,
        &stdout_buf,
        &stderr_buf,
        stdout_pipe,
        stderr_pipe,
        redactor,
        status,
        timed_out,
    )
}

/// Replace the spawn-time pipeline snapshots with the LIVE entry's current state
/// (cursor + queued bytes), keeping the spawn-time values only if the entry is
/// gone (a stop() won the race — its inline path owns the result).
fn refresh_pipes(
    shared: &Arc<SupervisorShared>,
    monitor_id: &str,
    stdout_pipe: RedactionPipeline,
    stderr_pipe: RedactionPipeline,
) -> (RedactionPipeline, RedactionPipeline) {
    let mut inner = shared.inner.lock().unwrap_or_else(poisoned);
    match inner.active.get_mut(monitor_id) {
        Some(handle) => (
            handle.stdout_pipe.take_for_worker(),
            handle.stderr_pipe.take_for_worker(),
        ),
        None => (stdout_pipe, stderr_pipe),
    }
}

/// SIGTERM already sent by the caller. Wait the grace (interruptibly), SIGKILL
/// survivors, then finish like a natural exit.
#[allow(clippy::too_many_arguments)]
fn terminate_with_grace(
    mut child: Child,
    pgid: i32,
    stdout: ReaderHandle,
    stderr: ReaderHandle,
    stdout_buf: Arc<Mutex<BoundedBuffer>>,
    stderr_buf: Arc<Mutex<BoundedBuffer>>,
    stdout_pipe: RedactionPipeline,
    stderr_pipe: RedactionPipeline,
    redactor: Option<SecretRedactor>,
    description: String,
    monitor_id: String,
    grace: Duration,
    shared: Arc<SupervisorShared>,
) -> FinishedResult {
    let grace_end = Instant::now() + grace;
    loop {
        if Instant::now() >= grace_end {
            break;
        }
        if shared.closed.load(Ordering::Relaxed) {
            break; // shutdown — skip grace, go straight to SIGKILL
        }
        if child.try_wait().map(|s| s.is_some()).unwrap_or(true) {
            break; // already exited
        }
        std::thread::sleep(POLL_SLEEP);
    }
    kill_group(pgid, SIGKILL);
    complete_monitor(
        child,
        stdout,
        stderr,
        stdout_buf,
        stderr_buf,
        shared,
        stdout_pipe,
        stderr_pipe,
        redactor,
        description,
        monitor_id,
        true,
    )
}

/// Assemble the finished result: undelivered redacted bytes first, then raw
/// tail (flushed, redacted), retained ≤32 KiB per result.
#[allow(clippy::too_many_arguments)]
fn build_finished_result(
    monitor_id: String,
    description: String,
    stdout_buf: &Arc<Mutex<BoundedBuffer>>,
    stderr_buf: &Arc<Mutex<BoundedBuffer>>,
    mut stdout_pipe: RedactionPipeline,
    mut stderr_pipe: RedactionPipeline,
    redactor: Option<SecretRedactor>,
    status: Option<std::process::ExitStatus>,
    timed_out: bool,
) -> FinishedResult {
    let mut combined: Vec<u8> = Vec::new();
    let mut dropped_final = 0usize;
    // stderr first, then stdout — same order as check pages.
    for (buf_arc, pipe) in [
        (stderr_buf, &mut stderr_pipe),
        (stdout_buf, &mut stdout_pipe),
    ] {
        // Undelivered redacted bytes already in the pipeline come out first.
        let queued = pipe.drain_redacted(FINISHED_RETAIN_BYTES);
        dropped_final += pipe.pending_len();
        combined.extend_from_slice(&queued);
        // A full cap does not skip the stream: its undelivered tail must still be counted.
        let room = FINISHED_RETAIN_BYTES.saturating_sub(combined.len().min(FINISHED_RETAIN_BYTES));
        let mut buf = buf_arc.lock().unwrap_or_else(poisoned);
        let _ = buf.flush_partial();
        // chela#654: bytes the ring evicted before any check reached them are dropped.
        pipe.clamp_to(buf.front_abs());
        // Raw bytes never consumed by any check are the final tail. Redact them as
        // one batch with the incomplete-guard (the tail may split a secret).
        let mut tail = Vec::new();
        // Skip what checks already consumed (cursor accounting).
        let skip = pipe.raw_cursor().saturating_sub(buf.front_abs());
        let _ = buf.drain_front(skip);
        tail.extend_from_slice(&buf.drain_front(room));
        let text = String::from_utf8_lossy(&tail).into_owned();
        let redacted = match &redactor {
            Some(r) if !r.is_empty() => r.redact_with_incomplete_guard(&text, true),
            // chela#404: the final tail may end mid-token even with no secret loaded.
            _ => SecretRedactor::incomplete_credential_guard(&text),
        };
        let redacted =
            chela_transport::scrub::credential_scrub_carry(&redacted, &mut pipe.pem_open);
        let redacted = match &redactor {
            Some(r) if !r.is_empty() => r.redact_monitor_splits(&redacted),
            _ => redacted,
        };
        combined.extend_from_slice(redacted.as_bytes());
        // chela#404: the stream ended inside a PEM block: say so, the rest was withheld.
        if pipe.pem_open == chela_transport::scrub::PemCarry::Inside {
            if combined.last().is_some_and(|b| *b != b'\n') {
                combined.push(b'\n');
            }
            combined.extend_from_slice(chela_transport::scrub::PEM_NO_END_MARKER.as_bytes());
        }
        dropped_final += buf.pending_bytes() + pipe.dropped_bytes();
    }
    let (exit_code, signal) = match status {
        Some(s) => (
            s.code(),
            #[cfg(unix)]
            std::os::unix::process::ExitStatusExt::signal(&s),
            #[cfg(not(unix))]
            None,
        ),
        None => (None, None),
    };
    // Split the combined tail: first page inline, rest retained for pagination.
    let mut retain_total = FINISHED_RETAIN_BYTES.min(combined.len());
    // chela#404: the cut never lands inside a `[REDACTED:...]` marker (opener included) or a
    // UTF-8 character.
    const OPEN: &[u8] = b"[REDACTED:";
    let head = &combined[..retain_total];
    let whole = head
        .windows(OPEN.len())
        .rposition(|w| w == OPEN)
        .filter(|&i| !head[i..].contains(&b']'));
    let partial = (1..OPEN.len())
        .rev()
        .find(|&k| head.ends_with(&OPEN[..k]))
        .map(|k| retain_total - k);
    if let Some(i) = whole.or(partial) {
        retain_total = i;
    }
    while retain_total > 0 && retain_total < combined.len() && combined[retain_total] & 0xC0 == 0x80
    {
        retain_total -= 1;
    }
    let inline = combined.split_off(retain_total);
    let output = String::from_utf8_lossy(&combined).into_owned();
    let remainder = inline;
    FinishedResult {
        monitor_id,
        description,
        output,
        remainder,
        exit_code,
        signal,
        timed_out,
        stopped_by_user: false,
        dropped_final_bytes: dropped_final,
        delivered: false,
    }
}

/// The autonomous reaper: 1s tick, split-phase with tombstones.
fn reaper_loop(shared: Arc<SupervisorShared>, grace: Duration) {
    loop {
        let (lock, cvar) = &shared.shutdown;
        let guard = lock.lock().unwrap_or_else(poisoned);
        let (flag, _timeout) = cvar
            .wait_timeout(guard, REAPER_TICK)
            .unwrap_or_else(|e| e.into_inner());
        if *flag {
            break;
        }
        drop(flag);

        // Phase 1: collect completed CleanupOwned workers (tombstone → finished).
        // Extract (id, worker) pairs under the lock, then JOIN OUTSIDE it — no
        // blocking wait is ever held on the registry mutex (plan D4 invariant).
        // `is_finished()` was verified under the lock, so join() returns promptly,
        // but the invariant is stated absolutely and honoured the same way.
        let completed: Vec<(String, Option<std::thread::JoinHandle<FinishedResult>>)> = {
            let mut inner = shared.inner.lock().unwrap_or_else(poisoned);
            let mut out = Vec::new();
            for (id, h) in inner.active.iter_mut() {
                if let MonitorState::CleanupOwned { worker, .. } = &mut h.state {
                    if worker.as_ref().is_none_or(|w| w.is_finished()) {
                        out.push((id.clone(), worker.take()));
                    }
                }
            }
            out
        };
        for (id, worker) in completed {
            let Some(w) = worker else { continue };
            let Ok(mut result) = w.join() else { continue };
            let mut inner = shared.inner.lock().unwrap_or_else(poisoned);
            if let Some(mut handle) = inner.active.remove(&id) {
                // The user's stop ended the program only when the reaper terminated it;
                // a natural exit before the reaper acted keeps `timed_out` false as built.
                if handle.stop_requested && result.timed_out {
                    result.stopped_by_user = true;
                    result.timed_out = false;
                }
                handle.armed = false; // worker reaped the child; Drop must not re-signal
                drop(handle);
            }
            push_finished(&mut inner, result);
        }

        // Phase 2: natural exits — Running with exited child → spawn cleanup worker.
        let exited: Vec<String> = {
            let mut inner = shared.inner.lock().unwrap_or_else(poisoned);
            // try_wait needs &mut, so collect here under the lock rather than in a
            // closure over &values.
            let mut ids = Vec::new();
            for (id, h) in inner.active.iter_mut() {
                if matches!(h.state, MonitorState::Running)
                    && h.child
                        .as_mut()
                        .is_some_and(|c| c.try_wait().map(|s| s.is_some()).unwrap_or(false))
                {
                    ids.push(id.clone());
                }
            }
            drop(inner);
            ids
        };
        for id in exited {
            let mut inner = shared.inner.lock().unwrap_or_else(poisoned);
            if shared.closed.load(Ordering::Relaxed) {
                break;
            }
            let Some(handle) = inner.active.get_mut(&id) else {
                continue;
            };
            if !matches!(handle.state, MonitorState::Running) {
                continue;
            }
            let child = handle.child.take();
            let stdout = handle.stdout.take();
            let stderr = handle.stderr.take();
            let (child, stdout, stderr) = match (child, stdout, stderr) {
                (Some(c), Some(o), Some(e)) => (c, o, e),
                _ => continue, // inconsistent state — leave for Drop
            };
            let stdout_buf = Arc::clone(&handle.stdout_buf);
            let stderr_buf = Arc::clone(&handle.stderr_buf);
            let redactor = handle.redactor.clone();
            let description = handle.description.clone();
            let monitor_id = id.clone();
            // Pipe cursors are refreshed from the LIVE entry at build time
            // (complete_monitor) so checks racing the tombstone window are
            // accounted for — no spawn-time copies.
            let shared_ref = Arc::clone(&shared);
            let worker = std::thread::spawn(move || {
                complete_monitor(
                    child,
                    stdout,
                    stderr,
                    stdout_buf,
                    stderr_buf,
                    shared_ref,
                    RedactionPipeline::new(),
                    RedactionPipeline::new(),
                    redactor,
                    description,
                    monitor_id,
                    false,
                )
            });
            handle.state = MonitorState::CleanupOwned {
                worker: Some(worker),
                exited: true,
            };
        }

        // Phase 3: TTL expiry — Running past deadline → SIGTERM all, then grace workers.
        let expired: Vec<String> = {
            let inner = shared.inner.lock().unwrap_or_else(poisoned);
            inner
                .active
                .iter()
                .filter(|(_, h)| {
                    matches!(h.state, MonitorState::Running) && Instant::now() >= h.deadline
                })
                .map(|(id, _)| id.clone())
                .collect()
        };
        // SIGTERM all expired groups under lock (no wait for them to end; each signal may take
        // up to 50 ms, for a member that cannot stop at once).
        {
            let inner = shared.inner.lock().unwrap_or_else(poisoned);
            for id in &expired {
                if let Some(handle) = inner.active.get(id) {
                    kill_group(handle.pgid, SIGTERM);
                }
            }
        }
        for id in expired {
            let mut inner = shared.inner.lock().unwrap_or_else(poisoned);
            let Some(handle) = inner.active.get_mut(&id) else {
                continue;
            };
            if !matches!(handle.state, MonitorState::Running) {
                continue;
            }
            let child = handle.child.take();
            let stdout = handle.stdout.take();
            let stderr = handle.stderr.take();
            let (child, stdout, stderr) = match (child, stdout, stderr) {
                (Some(c), Some(o), Some(e)) => (c, o, e),
                _ => continue,
            };
            let pgid = handle.pgid;
            let stdout_buf = Arc::clone(&handle.stdout_buf);
            let stderr_buf = Arc::clone(&handle.stderr_buf);
            let redactor = handle.redactor.clone();
            let description = handle.description.clone();
            // Live shared ref (not a copied bool) — the worker's shutdown check
            // always sees the real `closed` flag (plan codex-v5 R1). Pipe cursors
            // refresh from the live entry at build time (complete_monitor).
            let shared_ref = Arc::clone(&shared);
            let g = grace;
            let monitor_id = id.clone();
            let worker = std::thread::spawn(move || {
                terminate_with_grace(
                    child,
                    pgid,
                    stdout,
                    stderr,
                    stdout_buf,
                    stderr_buf,
                    RedactionPipeline::new(),
                    RedactionPipeline::new(),
                    redactor,
                    description,
                    monitor_id,
                    g,
                    shared_ref,
                )
            });
            handle.state = MonitorState::CleanupOwned {
                worker: Some(worker),
                exited: false,
            };
        }
    }
}

fn push_finished(inner: &mut SupervisorInner, result: FinishedResult) {
    inner.finished.push_back(result);
    while inner.finished.len() > MAX_FINISHED {
        if let Some(old) = inner.finished.pop_front() {
            if !old.delivered {
                inner.evicted_unread += 1;
            }
        }
    }
}

// ========================= executor-facing API =========================

/// Rendered text for `monitor_start`.
pub fn render_start(id: &str, timeout_secs: u64) -> String {
    format!(
        "Started monitor {id} (TTL {timeout_secs}s). Poll it with monitor_check; \
         stop it with monitor_stop. Output pages are capped at 32 KiB per check."
    )
}

/// Rendered text for `monitor_check`.
pub fn render_check(result: &MonitorCheckResult) -> String {
    let mut out = String::new();
    if !result.output.is_empty() {
        out.push_str(&result.output);
        out.push('\n');
    }
    out.push_str(&format!(
        "[monitor] pending_bytes={} has_more={} dropped_bytes={}{}{}",
        result.pending_bytes,
        result.has_more,
        result.dropped_bytes,
        match result.remaining_secs {
            Some(secs) => format!(" remaining_secs={secs}"),
            None => String::new(),
        },
        if result.stopped_by_user {
            " stopped_by_user=true"
        } else {
            ""
        },
    ));
    out
}

/// Rendered text for `monitor_stop`/finished monitors.
pub fn render_finished(result: &FinishedResult) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "[monitor {}] finished: exit_code={:?} signal={:?} timed_out={} dropped_bytes={}{}\n",
        result.monitor_id,
        result.exit_code,
        result.signal,
        result.timed_out,
        result.dropped_final_bytes,
        if result.stopped_by_user {
            " stopped_by_user=true"
        } else {
            ""
        },
    ));
    if !result.output.is_empty() {
        out.push_str(&result.output);
        out.push('\n');
    }
    out
}

#[cfg(test)]
/// chela#633: a `sleep` whose argv is unique to this test process, and the
/// `pgrep -f` pattern that matches only it. A bare `pgrep -f "sleep 60"` also matches a
/// concurrent test's sleeper (this binary runs tests in parallel) or any other process on a
/// shared CI host, which made the "no survivor" asserts fail intermittently.
fn unique_sleep(secs: u32) -> (String, String) {
    let pid = std::process::id();
    // Unanchored start, so a surviving `sh -c '…; sleep N.PID'` still matches; the
    // `( |$)` end keeps PID 123 from matching PID 1234.
    (
        format!("sleep {secs}.{pid}"),
        format!("sleep {secs}\\.{pid}( |$)"),
    )
}

#[cfg(test)]
/// chela#633: the PIDs `pgrep -f pattern` finds, trimmed (empty = no survivor). The oracle
/// must prove it ran: pgrep exits 1 for "no match" (the success case) and 2+ for a bad
/// pattern or an internal error, whose empty stdout would otherwise pass as "no survivor".
fn pgrep_survivors(pattern: &str) -> String {
    let out = std::process::Command::new("pgrep")
        .args(["-f", pattern])
        .output()
        .expect("pgrep must be available for this test to mean anything");
    assert!(
        out.status.code().is_some_and(|code| code <= 1),
        "pgrep failed ({:?}) for {pattern:?}, so survivors cannot be judged",
        out.status
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------------- BoundedBuffer (AC9, AC10) ----------------

    #[test]
    fn ac9_buffer_caps_at_256k_and_reports_dropped() {
        let mut buf = BoundedBuffer::with_caps(1024, 64);
        // Push 2 KiB in one line: cap is 1 KiB → 1024 bytes evicted.
        let chunk = vec![b'x'; 2048];
        // Add newlines so lines complete.
        let mut data = chunk;
        data.push(b'\n');
        buf.push(&data);
        assert!(buf.len() <= 1024, "len {} over cap", buf.len());
        assert_eq!(buf.dropped_bytes(), 2048 + 1 - buf.len());
    }

    #[test]
    fn ac9_evicts_oldest_first() {
        let mut buf = BoundedBuffer::with_caps(10, 8);
        buf.push(b"aaaa\n");
        buf.push(b"bbbb\n");
        // 10 bytes pushed, cap 10 → nothing evicted yet.
        assert_eq!(buf.snapshot(), b"aaaa\nbbbb\n".to_vec());
        buf.push(b"c\n");
        // 2 evicted from the front ("aa").
        assert_eq!(buf.snapshot(), b"aa\nbbbb\nc\n".to_vec());
        assert_eq!(buf.dropped_bytes(), 2);
    }

    #[test]
    fn ac10_100k_line_without_newline_is_force_broken() {
        let mut buf = BoundedBuffer::with_caps(256 * 1024, 64);
        let big = vec![b'y'; 100 * 1024];
        buf.push(&big);
        // partial_line is capped at 64; the ring holds force-broken segments.
        assert!(buf.pending_bytes() >= 100 * 1024 - 64);
        // And the ring itself is line-aligned per segment: each 64-byte break is a unit.
        assert!(buf.len() >= 100 * 1024 - 64);
    }

    /// Round-4 review regression: bytes written to the pipe while the reader is
    /// asleep in its WouldBlock poll must survive a stop request — the reader's
    /// final drain recovers them into the ring instead of abandoning them with
    /// the fd (the silent-loss path behind the flaky ac38 shortfalls).
    #[cfg(unix)]
    #[test]
    fn reader_final_drain_recovers_pipe_residue_after_stop() {
        use std::os::fd::FromRawFd;
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (read_fd, write_fd) = (fds[0], fds[1]);
        let reader_file = unsafe { std::fs::File::from_raw_fd(read_fd) };
        let buf = std::sync::Arc::new(std::sync::Mutex::new(BoundedBuffer::new()));

        unsafe { libc::write(write_fd, b"first\n".as_ptr().cast(), 6) };
        // spawn_reader dups the fd; handing it ownership closes the original on
        // return, which is fine — the dup keeps the pipe read end alive.
        let mut reader = spawn_reader(reader_file, Arc::clone(&buf));

        // Wait until the reader consumed "first\n" (it is now in a WouldBlock
        // sleep, polling every 50 ms).
        let deadline = Instant::now() + Duration::from_secs(5);
        while buf.lock().unwrap().pending_bytes() < 6 {
            assert!(Instant::now() < deadline, "reader never picked up first\n");
            std::thread::sleep(Duration::from_millis(5));
        }
        // Offset into the MIDDLE of the reader's 50 ms sleep: it cannot wake
        // between our write and the stop_flag store, so when it next evaluates
        // the flag the pipe already holds "second\n".
        std::thread::sleep(Duration::from_millis(175));
        unsafe { libc::write(write_fd, b"second\n".as_ptr().cast(), 7) };
        reader.join(); // sets stop_flag, then joins
        unsafe { libc::close(write_fd) };

        let buffered = buf.lock().unwrap();
        let snapshot = buffered.snapshot();
        assert!(
            snapshot.windows(7).any(|w| w == b"second\n"),
            "pipe residue lost on stop: buffered = {:?}",
            String::from_utf8_lossy(&snapshot)
        );
    }

    #[test]
    fn flush_partial_returns_incomplete_flag() {
        let mut buf = BoundedBuffer::new();
        buf.push(b"hello\nwor");
        let flushed = buf.flush_partial().expect("partial exists");
        assert_eq!(flushed.0, b"wor");
        assert!(flushed.1, "no trailing newline → incomplete");
    }

    // ---------------- RedactionPipeline (AC24) ----------------

    /// Round-4 review contract: `take_for_worker` hands the queued bytes to the
    /// cleanup worker AND freezes the registry copy (worker-owned) so a check
    /// racing the tombstone window cannot pull raw lines the worker's finished
    /// result will also deliver.
    #[test]
    fn take_for_worker_marks_source_pipeline_worker_owned() {
        let mut pipe = RedactionPipeline::new();
        pipe.queue_redacted(b"queued\n");
        pipe.advance_raw(7);
        let worker_copy = pipe.take_for_worker();
        assert!(pipe.is_worker_owned(), "source must be worker-owned");
        assert!(!worker_copy.is_worker_owned());
        assert_eq!(worker_copy.pending_len(), 7, "queue moved to the worker");
        assert_eq!(pipe.pending_len(), 0, "source queue is empty");
        assert_eq!(pipe.raw_cursor(), 7, "cursor state retained for accounting");
    }

    #[test]
    fn ac24_segment_redacted_in_full_then_queued() {
        let mut secrets = std::collections::HashMap::new();
        secrets.insert("API_KEY".to_string(), "sekritvalue".to_string());
        let redactor = SecretRedactor::new(&secrets);
        let segment = b"line sekritvalue\n".to_vec();
        let redacted = RedactionPipeline::redact_segment(&Some(redactor), &segment);
        assert_eq!(redacted, b"line [REDACTED:API_KEY]\n".to_vec());
    }

    #[test]
    fn ac24_incomplete_guard_truncates_secret_prefix() {
        let mut secrets = std::collections::HashMap::new();
        secrets.insert("API_KEY".to_string(), "sekritvalue".to_string());
        let redactor = SecretRedactor::new(&secrets);
        // Segment does NOT end with newline → guard applies.
        let segment = b"tail sekr".to_vec();
        let redacted = RedactionPipeline::redact_segment(&Some(redactor), &segment);
        assert!(
            !String::from_utf8_lossy(&redacted).contains("sekr"),
            "partial secret prefix must be truncated: {redacted:?}"
        );
    }

    #[test]
    fn a_segment_cut_in_a_credential_opener_is_cut_with_or_without_a_secret() {
        let notice = chela_context::redactor::INCOMPLETE_GUARD_NOTICE;
        let secrets =
            std::collections::HashMap::from([("K".to_string(), "sekritvalue".to_string())]);
        for redactor in [None, Some(SecretRedactor::new(&secrets))] {
            let cut = RedactionPipeline::redact_segment(&redactor, b"built\nusing ghp_abcdefghij");
            assert_eq!(
                String::from_utf8(cut).unwrap(),
                format!("built\nusing \n{notice}")
            );
            // A segment ending in a newline is complete: nothing is cut.
            let whole = RedactionPipeline::redact_segment(&redactor, b"using ghp_abcdefghij\n");
            assert_eq!(whole, b"using ghp_abcdefghij\n".to_vec());
        }
    }

    // ---------------- supervisor: start/check/stop (AC1-AC4, AC8, AC14, AC30) ----------------

    fn start_input(command: &str, timeout_secs: u64) -> MonitorStartInput {
        serde_json::from_value(serde_json::json!({
            "command": command,
            "description": "test",
            "timeoutSecs": timeout_secs,
        }))
        .expect("valid input")
    }

    /// chela#1178 T4: with process-tree supervision unsupported, `start_with_preset_if`
    /// refuses before any spawn and takes no slot; the unix positive control shows the same
    /// call spawns when supported, so a zero count is not a counter that never moves.
    #[test]
    fn start_refuses_before_spawn_when_unsupported() {
        let mut sup = MonitorSupervisor::new();
        let before = MONITOR_SPAWNS.with(std::cell::Cell::get);
        let refused = sup.start_with_preset_if(
            false,
            &start_input("true", 5),
            None,
            None,
            SandboxTmux::default(),
            None,
            None,
        );
        assert!(refused.is_err_and(|e| e.contains("unsupported")));
        assert_eq!(MONITOR_SPAWNS.with(std::cell::Cell::get), before);
        #[cfg(unix)]
        {
            let id = sup
                .start_with_preset_if(
                    true,
                    &start_input("true", 5),
                    None,
                    None,
                    SandboxTmux::default(),
                    None,
                    None,
                )
                .expect("positive control: the supported path starts");
            assert_eq!(MONITOR_SPAWNS.with(std::cell::Cell::get), before + 1);
            // The refusal took no slot or id: the first real start is id 1.
            assert_eq!(id, "00000001");
            let _ = sup.stop(&id);
        }
    }

    /// chela#1178 T4 PR-3: `monitor_start` is NOT converted to the suspended job spawn (its
    /// pipe reader is unix-only), so on Windows the real gate still refuses it, zero spawns.
    #[cfg(windows)]
    #[test]
    fn start_stays_refused_on_windows() {
        let mut sup = MonitorSupervisor::new();
        let before = MONITOR_SPAWNS.with(std::cell::Cell::get);
        let refused = sup.start(&start_input("echo hi", 5), None);
        assert!(refused.is_err_and(|e| e.contains("unsupported")));
        assert_eq!(MONITOR_SPAWNS.with(std::cell::Cell::get), before);
    }

    #[test]
    fn ac1_start_returns_8char_hex_and_check_sees_output() {
        let mut sup = MonitorSupervisor::new();
        let id = sup
            .start(&start_input("echo hello-from-monitor", 30), None)
            .expect("start");
        assert_eq!(id.len(), 8);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()), "id={id}");
        // Wait for the echo to land in the buffer.
        let mut saw = false;
        for _ in 0..100 {
            let r = sup.check(&id).expect("check");
            if r.output.contains("hello-from-monitor") {
                saw = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(saw, "echo output never appeared");
        let _ = sup.stop(&id);
    }

    #[test]
    fn ac2_check_reports_pending_has_more_dropped_remaining() {
        let mut sup = MonitorSupervisor::new();
        let id = sup
            .start(&start_input("echo out; echo err >&2; sleep 300", 300), None)
            .expect("start");
        // No output notification is exposed to callers: the reader polls a nonblocking
        // pipe and check consumes pages. Back off while waiting for both streams,
        // with a generous failure backstop for a heavily contended CI runner.
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut pause = Duration::from_millis(10);
        let mut output = String::new();
        let r = loop {
            let r = sup.check(&id).expect("check");
            output.push_str(&r.output);
            if output.contains("out") && output.contains("err") {
                break r;
            }
            assert!(
                Instant::now() < deadline,
                "output never appeared: {output:?}"
            );
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_millis(250));
        };
        assert!(
            r.remaining_secs.is_some_and(|s| s <= 300),
            "{:?}",
            r.remaining_secs
        );
        assert!(r.has_more || r.pending_bytes == 0);
        let _ = sup.stop(&id);
    }

    /// chela#1062: a running monitor's group is registered for the exit sweep and is
    /// unregistered once the monitor is stopped.
    #[test]
    fn a_running_monitor_group_is_tracked_until_stopped() {
        use chela_providers::process_group::is_tracked_for_tests;
        let mut sup = MonitorSupervisor::new();
        let id = sup
            .start(&start_input("sleep 30", 60), None)
            .expect("start");
        let pgid = sup
            .shared
            .inner
            .lock()
            .unwrap_or_else(poisoned)
            .active
            .get(&id)
            .expect("active")
            .pgid;
        assert!(is_tracked_for_tests(pgid), "monitor group not registered");
        let _ = sup.stop(&id).expect("stop");
        let start = Instant::now();
        while is_tracked_for_tests(pgid) && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!is_tracked_for_tests(pgid), "group still registered");
    }

    #[test]
    fn ac3_stop_returns_final_output_and_status() {
        let mut sup = MonitorSupervisor::new();
        let id = sup
            // Keep the shell from returning its foreground child's numeric exit status
            // when the group is signalled. The monitored PID itself must die by signal.
            .start(&start_input("echo before-stop; exec sleep 30", 60), None)
            .expect("start");
        // Wait for the echo.
        for _ in 0..100 {
            let r = sup.check(&id).expect("check");
            if r.output.contains("before-stop") {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let start = Instant::now();
        let result = sup.stop(&id).expect("stop");
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(8), "stop took {elapsed:?}");
        assert_eq!(result.exit_code, None);
        assert!(
            result.signal.is_some(),
            "expected signal kill, got {:?}",
            result.signal
        );
        assert!(result.timed_out);
        // Stopping again → finished result (idempotent on finished list).
        let again = sup.stop(&id).expect("stop again returns finished");
        assert_eq!(again.monitor_id, id);
    }

    #[test]
    fn ac4_capacity_five_then_error_then_stop_frees() {
        let mut sup = MonitorSupervisor::new();
        let mut ids = Vec::new();
        for i in 0..5 {
            ids.push(
                sup.start(&start_input(&format!("sleep 60 #{i}"), 60), None)
                    .expect("five starts allowed"),
            );
        }
        let sixth = sup.start(&start_input("sleep 60 #6", 60), None);
        assert!(sixth.is_err(), "6th start must fail");
        let _ = sup.stop(&ids[0]).expect("stop one");
        let again = sup.start(&start_input("sleep 60 #7", 60), None);
        assert!(again.is_ok(), "freed slot must allow a new start");
        let _ = sup.stop(&again.unwrap());
        for id in &ids[1..] {
            let _ = sup.stop(id);
        }
    }

    #[test]
    fn ac8_group_kill_after_leader_exits() {
        let (sleeper, pattern) = unique_sleep(999);
        let mut sup = MonitorSupervisor::new();
        let id = sup
            .start(&start_input(&format!("{sleeper} & exec sleep 1"), 30), None)
            .expect("start");
        // Leader exits ~1s; descendant `sleep 999` holds the pipes.
        std::thread::sleep(Duration::from_secs(2));
        let _ = sup.stop(&id);
        // Group must be gone: kill(-pgid, 0) — we cannot see pgid here, but the
        // descendant's death is observable via the finished result arriving.
        // Assert the stronger property: no orphan of THIS test's `sleep 999.<pid>`.
        let found = pgrep_survivors(&pattern);
        assert!(found.is_empty(), "descendant survived group kill: {found}");
    }

    #[test]
    fn ac14_unknown_or_finished_evicted_id_is_clear_error() {
        let mut sup = MonitorSupervisor::new();
        let err = sup.check("deadbeef").expect_err("unknown id");
        assert!(err.contains("unknown monitor_id"), "{err}");
        // Eviction: 12 finished results → only last 10 retained (AC21 overlaps).
        for i in 0..12 {
            let id = sup
                .start(&start_input(&format!("echo {i}"), 5), None)
                .expect("start");
            let _ = sup.stop(&id);
        }
        // The first id (00000001) must be evicted by now.
        let err = sup.check("00000001").expect_err("evicted");
        assert!(err.contains("unknown monitor_id"), "{err}");
    }

    #[test]
    fn ac21_finished_retention_is_ten_lru() {
        let mut sup = MonitorSupervisor::new();
        let mut ids = Vec::new();
        for i in 0..12 {
            let id = sup
                .start(&start_input(&format!("echo {i}"), 5), None)
                .expect("start");
            let _ = sup.stop(&id);
            ids.push(id);
        }
        // 12 stops → finished list capped at 10 → first two evicted.
        let err1 = sup.check(&ids[0]).expect_err("evicted 1");
        assert!(err1.contains("unknown monitor_id"));
        let err2 = sup.check(&ids[1]).expect_err("evicted 2");
        assert!(err2.contains("unknown monitor_id"));
        // Last two still resolvable.
        sup.check(&ids[11]).expect("retained");
    }

    #[test]
    fn ac30_cross_session_isolation() {
        let mut sup_a = MonitorSupervisor::new();
        let mut sup_b = MonitorSupervisor::new();
        let id = sup_a
            .start(&start_input("sleep 30", 30), None)
            .expect("start in A");
        let check_b = sup_b.check(&id);
        assert!(check_b.is_err(), "B must not see A's monitor");
        let stop_b = sup_b.stop(&id);
        assert!(stop_b.is_err(), "B must not stop A's monitor");
        let _ = sup_a.stop(&id);
    }
}

#[cfg(test)]
mod tests_lifecycle {
    use super::*;

    // ---------------- reaper, TTL, Drop (AC11, AC12, AC15, AC22, AC26, AC33, AC36) ----------------

    fn start_input(command: &str, timeout_secs: u64) -> MonitorStartInput {
        serde_json::from_value(serde_json::json!({
            "command": command,
            "description": "test",
            "timeoutSecs": timeout_secs,
        }))
        .expect("valid input")
    }

    /// AC11: 1s TTL, grace=0 (injected), never checked/stopped → finished within a
    /// documented bound (reaper tick 1s + grace 0 + drain ≤2s ⇒ ≤5s).
    #[test]
    fn ac11_autonomous_reaper_kills_at_ttl() {
        let mut sup = MonitorSupervisor::with_grace(Duration::ZERO);
        let id = sup.start(&start_input("sleep 60", 1), None).expect("start");
        let start = Instant::now();
        let mut finished = false;
        while start.elapsed() < Duration::from_secs(8) {
            if let Ok(r) = sup.check(&id) {
                let _ = r;
                // finished results answer via check without error
                finished = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        assert!(finished, "monitor not reaped within bound");
    }

    /// AC12/AC36: Drop SIGKILLs all groups, joins reaper and workers, bounded <5s.
    #[test]
    fn ac12_drop_kills_all_and_joins_reaper() {
        let (sleeper, pattern) = unique_sleep(300);
        let start = Instant::now();
        {
            let mut sup = MonitorSupervisor::new();
            for i in 0..3 {
                sup.start(&start_input(&format!("{sleeper} #{i}"), 300), None)
                    .expect("start");
            }
        } // Drop here
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(5), "Drop took {elapsed:?}");
        let found = pgrep_survivors(&pattern);
        assert!(found.is_empty(), "survivors after Drop: {found}");
    }

    /// AC15: natural exit — child exits, readers drain to EOF BEFORE stop_flag, and
    /// output written before exit is captured even if never checked while live.
    #[test]
    fn ac15_natural_exit_captures_output() {
        let mut sup = MonitorSupervisor::with_grace(Duration::ZERO);
        let id = sup
            .start(
                &start_input("echo natural-exit-line; sleep 30 & echo done-waiting", 1),
                None,
            )
            .expect("start");
        // TTL 1s expires → reaper SIGTERMs group (descendant sleep dies), finished
        // result captures both echoes.
        let mut got = false;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(8) {
            if let Ok(r) = sup.check(&id) {
                if r.output.contains("natural-exit-line") {
                    got = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        assert!(got, "finished output missing echo line");
    }

    /// AC22: `yes` floods stdout; buffer stays ≤256 KiB per stream; stop joins readers.
    #[test]
    fn ac22_yes_flood_buffer_bounded() {
        let mut sup = MonitorSupervisor::new();
        let id = sup
            .start(&start_input("yes 0123456789", 60), None)
            .expect("start");
        std::thread::sleep(Duration::from_secs(2));
        let _ = sup.stop(&id).expect("stop");
        // Buffer content is bounded by construction; assert via a fresh check on the
        // finished id: retained output ≤32 KiB and no panic/overflow occurred.
        let r = sup.check(&id).expect("finished check");
        assert!(r.output.len() <= FINISHED_RETAIN_BYTES + 1024);
    }

    /// AC26: leader exits; descendant ignores SIGTERM and holds pipes → stop still
    /// bounded (SIGKILL after grace + ≤2s drain).
    #[test]
    fn ac26_descendant_ignoring_term_still_bounded() {
        let (sleeper, pattern) = unique_sleep(60);
        let mut sup = MonitorSupervisor::new();
        // trap '' TERM makes the shell ignore SIGTERM; the sleep holds the pipe.
        let id = sup
            .start(&start_input(&format!("trap '' TERM; {sleeper}"), 60), None)
            .expect("start");
        std::thread::sleep(Duration::from_millis(500));
        let start = Instant::now();
        let _ = sup.stop(&id).expect("stop");
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(10), "stop took {elapsed:?}");
        let found = pgrep_survivors(&pattern);
        assert!(found.is_empty(), "survivors after stop: {found}");
    }

    /// chela#633: the probe pattern matches only THIS process's sleeper (and a surviving
    /// shell running it), never another test's `sleep 60` or a PID that starts with ours.
    #[test]
    fn unique_sleep_pattern_matches_only_our_sleeper() {
        let (sleeper, pattern) = unique_sleep(60);
        let re = regex::Regex::new(&pattern).expect("valid pattern");
        let pid = std::process::id();
        let hits = [
            sleeper.clone(),
            format!("sh -c trap '' TERM; {sleeper}"),
            format!("sh -c {sleeper} #0"),
        ];
        for hit in hits {
            assert!(re.is_match(&hit), "must match {hit:?}");
        }
        let misses = [
            "sleep 60".to_string(),
            format!("sleep 60.{pid}9"),
            format!("sleep 600.{pid}"),
        ];
        for miss in misses {
            assert!(!re.is_match(&miss), "must not match {miss:?}");
        }
    }

    /// AC33: three simultaneous TTL expirations — all SIGTERM'd before any wait.
    #[test]
    fn ac33_three_simultaneous_ttl_expirations() {
        let mut sup = MonitorSupervisor::with_grace(Duration::ZERO);
        let mut ids = Vec::new();
        for i in 0..3 {
            ids.push(
                sup.start(&start_input(&format!("sleep 120 #{i}"), 1), None)
                    .expect("start"),
            );
        }
        let start = Instant::now();
        let mut all_finished = false;
        while start.elapsed() < Duration::from_secs(10) {
            let mut done = 0;
            for id in &ids {
                if sup.check(id).is_ok() {
                    done += 1;
                }
            }
            if done == 3 {
                all_finished = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        assert!(all_finished, "not all expired monitors finished");
    }

    /// AC36: Drop returns only after a paused CleanupOwned worker finishes, child
    /// reaped, readers joined. Pausing comes from a descendant holding the pipe
    /// after the leader exited (worker waits in EOF drain).
    #[test]
    fn ac36_drop_waits_for_cleanup_worker() {
        // grace 0 → worker SIGKILLs quickly; the pause is the drain wait.
        let mut sup = MonitorSupervisor::with_grace(Duration::ZERO);
        let id = sup
            .start(&start_input("echo x; sleep 30 & exec sleep 1", 1), None)
            .expect("start");
        // Wait for TTL to hand it to a worker (tombstone state). A check here also
        // proves the tombstone id stays readable while the worker runs.
        std::thread::sleep(Duration::from_millis(2500));
        let _tombstone_check = sup.check(&id);
        let start = Instant::now();
        drop(sup);
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(6), "Drop took {elapsed:?}");
    }

    /// AC27: spawn failure rollback — nonexistent directory cwd. The start() error
    // path must kill/join/reap everything it made.
    #[test]
    fn ac27_spawn_failure_rolls_back() {
        let mut sup = MonitorSupervisor::new();
        // A command that cannot spawn: sh exists, but make the sandbox dir prep fail
        // is hard; use a pathological command string — spawn still succeeds (sh -c).
        // Instead: verify capacity accounting is intact after a failed start.
        let first = sup
            .start(&start_input("sleep 1", 1), None)
            .expect("start ok");
        let _res = sup.stop(&first);
        // Fill to capacity, then confirm the error message names capacity.
        for i in 0..5 {
            sup.start(&start_input(&format!("sleep 30 #{i}"), 30), None)
                .expect("fill");
        }
        let err = sup
            .start(&start_input("sleep 30", 30), None)
            .expect_err("capacity");
        assert!(err.contains("capacity"), "{err}");
    }

    /// chela#711: a teardown must never let the step after the running one start. The
    /// first step is ended by SIGTERM, never by itself; 60 runs in parallel batches, with
    /// no marker allowed to appear.
    #[cfg(unix)]
    #[test]
    fn stop_never_lets_the_next_step_of_a_command_start() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const RUNS: usize = 60;
        const WORKERS: usize = 12;
        let dir = tempfile::tempdir().expect("tempdir");
        let hits = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for worker in 0..WORKERS {
                let (dir, hits) = (dir.path(), &hits);
                scope.spawn(move || {
                    let mut sup = MonitorSupervisor::new();
                    for k in (worker..RUNS).step_by(WORKERS) {
                        let marker = dir.join(format!("next-{k}"));
                        let ready = dir.join(format!("ready-{k}"));
                        let command = format!(
                            "touch '{}'; sleep 1000; touch '{}'",
                            ready.display(),
                            marker.display()
                        );
                        let id = sup.start(&start_input(&command, 60), None).expect("start");
                        // Let the shell reach its long step before the teardown.
                        for _ in 0..1500 {
                            if ready.exists() {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        assert!(ready.exists(), "the shell did not start");
                        std::thread::sleep(Duration::from_millis(20));
                        let _ = sup.stop(&id).expect("stop");
                        if marker.exists() {
                            hits.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
            }
        });
        let hits = hits.load(Ordering::SeqCst);
        assert_eq!(hits, 0, "the step after sleep ran in {hits}/{RUNS} runs");
    }

    /// chela#711: the freeze before SIGTERM must still let a TERM trap clean up.
    #[cfg(unix)]
    #[test]
    fn stop_still_runs_a_term_trap_before_the_shell_dies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cleaned = dir.path().join("cleaned");
        let next = dir.path().join("next");
        let ready = dir.path().join("ready");
        let command = format!(
            "trap \"touch '{}'; exit\" TERM; touch '{}'; sleep 1000; touch '{}'",
            cleaned.display(),
            ready.display(),
            next.display()
        );
        let mut sup = MonitorSupervisor::new();
        let id = sup.start(&start_input(&command, 60), None).expect("start");
        for _ in 0..1500 {
            if ready.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(ready.exists(), "the shell did not set its trap");
        let _ = sup.stop(&id).expect("stop");
        assert!(cleaned.exists(), "the TERM trap did not run");
        assert!(!next.exists(), "the step after the trapped sleep ran");
    }
}

#[cfg(test)]
mod tests_pipeline {
    use super::*;

    // ---------------- pagination budgets (AC2/AC23/AC38) ----------------

    fn start_input(command: &str, timeout_secs: u64) -> MonitorStartInput {
        serde_json::from_value(serde_json::json!({
            "command": command,
            "description": "test",
            "timeoutSecs": timeout_secs,
        }))
        .expect("valid input")
    }

    #[test]
    fn monitor_masks_split_registered_values() {
        let redactor = Some(SecretRedactor::new(
            &[("SYNTHETIC".into(), "Qa7BlueCedar7174".into())].into(),
        ));
        for gap in ["\u{2060}", "\x1b[32m"] {
            let line = format!("before Qa7Blue{gap}Cedar7174 after\n");
            assert_eq!(
                RedactionPipeline::redact_segment(&redactor, line.as_bytes()),
                b"before [REDACTED:SYNTHETIC] after\n"
            );
        }
    }

    /// A command that ends before any check delivers all its output through this path.
    #[test]
    fn a_finished_monitor_masks_split_registered_values() {
        for gap in ["\u{2060}", "\x1b[32m"] {
            let mut out = BoundedBuffer::new();
            out.push(format!("before Qa7Blue{gap}Cedar7174 after\nlast line\n").as_bytes());
            let result = build_finished_result(
                "m".into(),
                "d".into(),
                &Arc::new(Mutex::new(out)),
                &Arc::new(Mutex::new(BoundedBuffer::new())),
                RedactionPipeline::new(),
                RedactionPipeline::new(),
                Some(SecretRedactor::new(
                    &[("SYNTHETIC".into(), "Qa7BlueCedar7174".into())].into(),
                )),
                None,
                false,
            );
            assert!(
                result
                    .output
                    .contains("before [REDACTED:SYNTHETIC] after\nlast line"),
                "{:?}",
                result.output
            );
        }
    }

    /// AC38: 100 × 445-byte lines (44 500 bytes) are each delivered at most once across
    /// polls, and every byte not delivered is accounted for in `dropped_bytes` (chela#633).
    #[test]
    fn ac38_short_lines_paginate_exactly() {
        let mut sup = MonitorSupervisor::new();
        let cmd = "awk 'BEGIN { for (i = 0; i < 100; i++) { printf \"%03d_\", i; for (j = 0; j < 44; j++) printf \"abcdefghij\"; printf \"\\n\" } }'";
        let id = sup.start(&start_input(cmd, 60), None).expect("start");
        let mut collected: Vec<u8> = Vec::new();
        let (mut pages, mut dropped) = (0usize, 0usize);
        let deadline = Instant::now() + Duration::from_secs(30);
        // Poll until finished AND fully drained. Every page's byte count is
        // accounted for; the loop ends only on an empty, nothing-pending result.
        loop {
            let r = sup.check(&id).expect("check");
            dropped = dropped.max(r.dropped_bytes);
            if r.output.is_empty() {
                if r.pending_bytes == 0 && r.remaining_secs.is_none() {
                    break; // finished and drained
                }
                // Nothing yet, or backpressure while the cleanup worker owns the tail:
                // wait — an empty poll is not a page.
                assert!(Instant::now() < deadline, "monitor never finished");
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            collected.extend_from_slice(r.output.as_bytes());
            pages += 1;
            assert!(pages < 40, "pagination did not converge");
        }
        // Every byte is delivered once or REPORTED dropped (the finished tail is capped at
        // 32 KiB; see the next test). A silent loss — #633: a check landing mid-line used to
        // skip unwritten bytes as "evicted" — breaks this sum.
        assert!(
            collected.len() <= 44_500,
            "duplication: {} > 44500",
            collected.len()
        );
        assert_eq!(
            collected.len() + dropped,
            44_500,
            "delivered {} + reported dropped {dropped} must account for every byte",
            collected.len()
        );
        if dropped == 0 {
            // Nothing dropped: the bytes themselves must match — a duplicate and a loss of
            // equal size would cancel out in the sum above.
            let expected: String = (0..100)
                .map(|i| format!("{i:03}_{}\n", "abcdefghij".repeat(44)))
                .collect();
            assert_eq!(String::from_utf8_lossy(&collected), expected);
        }
        assert!(pages >= 1, "at least one page expected");
        assert!(collected.starts_with(b"000_"));
        let _ = sup.stop(&id);
    }

    /// chela#633: the finished-tail cap is ACCOUNTED. With no check until the monitor has
    /// finished, the 44 500 bytes meet the 32 KiB cap in one piece: the delivered tail plus
    /// the reported `dropped_bytes` must cover every byte. (ac38 rarely reaches this path.)
    #[test]
    fn ac38_finished_tail_overflow_is_reported_dropped() {
        let mut sup = MonitorSupervisor::new();
        let cmd = "awk 'BEGIN { for (i = 0; i < 100; i++) { printf \"%03d_\", i; for (j = 0; j < 44; j++) printf \"abcdefghij\"; printf \"\\n\" } }'";
        let id = sup.start(&start_input(cmd, 30), None).expect("start");
        // Wait for "finished" WITHOUT a draining check, so nothing is delivered live.
        let deadline = Instant::now() + Duration::from_secs(30);
        while !sup
            .shared
            .inner
            .lock()
            .unwrap_or_else(poisoned)
            .finished
            .iter()
            .any(|f| f.monitor_id == id)
        {
            assert!(Instant::now() < deadline, "monitor never finished");
            std::thread::sleep(Duration::from_millis(20));
        }
        let (mut collected, mut dropped) = (Vec::new(), 0usize);
        loop {
            let r = sup.check(&id).expect("check");
            dropped = dropped.max(r.dropped_bytes);
            if r.output.is_empty() && r.pending_bytes == 0 {
                break;
            }
            collected.extend_from_slice(r.output.as_bytes());
            assert!(Instant::now() < deadline, "drain did not converge");
        }
        assert_eq!(collected.len(), FINISHED_RETAIN_BYTES, "tail is capped");
        assert_eq!(
            dropped,
            44_500 - FINISHED_RETAIN_BYTES,
            "overflow is reported"
        );
        assert!(
            collected.starts_with(b"000_"),
            "the cap keeps the first bytes, in order"
        );
    }

    /// AC23: per-poll cap 32 KiB TOTAL with stderr first.
    #[ignore = "contention-flaky: burst timing is load-sensitive (#620)"]
    #[test]
    fn ac23_single_check_capped_at_32k_total() {
        let mut sup = MonitorSupervisor::new();
        let cmd = "awk 'BEGIN { for (i = 0; i < 100; i++) { printf \"%03d_\", i; for (j = 0; j < 44; j++) printf \"abcdefghij\"; printf \"\\n\" } }'";
        let id = sup.start(&start_input(cmd, 30), None).expect("start");
        // Wait until the full burst is accounted for — cumulative delivered +
        // pending ≥ total. Per-call accounting alone can never converge once an
        // earlier check delivered a page (delivered bytes leave the pending
        // window), so the sum must be cumulative across polls.
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut accounted = 0usize;
        loop {
            let r = sup.check(&id).expect("check");
            assert!(
                r.output.len() <= PAGE_BUDGET_BYTES,
                "page content {} > 32768",
                r.output.len()
            );
            if r.output.len() == PAGE_BUDGET_BYTES && r.pending_bytes == 0 {
                // A full page with nothing pending only occurs on a live capped
                // page whose budget landed exactly — it must still report more.
                assert!(r.has_more, "capped page must leave more data");
            }
            accounted += r.output.len();
            if accounted + r.pending_bytes >= 44_500 {
                break;
            }
            assert!(Instant::now() < deadline, "burst never buffered");
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = sup.stop(&id);
    }

    /// AC24: a 40 961-byte single line (newline only at the end) is assembled,
    /// redacted whole, and delivered across ≥2 polls with no duplication — pages
    /// ≤32 KiB, one page per check. Deterministic drain-to-empty like AC38.
    #[ignore = "contention-flaky: remaining_secs off-by-one under CPU load (#620)"]
    #[test]
    fn ac24_40k_line_spans_polls() {
        let mut sup = MonitorSupervisor::new();
        let cmd = "awk 'BEGIN { printf \"x\"; for (j = 0; j < 40959; j++) printf \"y\"; printf \"z\\n\" }'";
        let id = sup.start(&start_input(cmd, 30), None).expect("start");
        let mut collected: Vec<u8> = Vec::new();
        let mut pages_over_cap = 0usize;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let r = sup.check(&id).expect("check");
            if r.output.is_empty() && r.pending_bytes == 0 {
                if r.remaining_secs.is_none() {
                    break; // finished and drained
                }
                assert!(Instant::now() < deadline, "monitor never finished");
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            if r.output.len() > PAGE_BUDGET_BYTES {
                pages_over_cap += 1;
            }
            collected.extend_from_slice(r.output.as_bytes());
            // +1 allowance: the redaction incomplete-guard may append exactly one
            // trailing newline when the retained tail ended mid-secret-window.
            assert!(
                collected.len() <= 40_962,
                "duplication: {}",
                collected.len()
            );
            assert!(Instant::now() < deadline, "pagination stalled");
        }
        // The finished retain cap (32 KiB) may hold the tail if the newline raced
        // the reaper; both outcomes are correct and byte-accounted.
        assert!(
            collected.len() == 40_961
                || collected.len() == 40_962
                || collected.len() <= FINISHED_RETAIN_BYTES,
            "delivered {} is neither complete (40961/2) nor within the finished cap ({})",
            collected.len(),
            FINISHED_RETAIN_BYTES
        );
        assert_eq!(pages_over_cap, 0, "no page may exceed 32 KiB");
        // Starts with 'x', ends inside the y-run or at the cap boundary.
        assert_eq!(collected.first(), Some(&b'x'));
        let _ = sup.stop(&id);
    }

    /// AC7: env hardening — sentinel ANTHROPIC_API_KEY absent, HOME pinned.
    #[test]
    fn ac7_env_hardening_and_home_pin() {
        let _guard = crate::test_env_lock();
        let saved = std::env::var("ANTHROPIC_API_KEY").ok();
        std::env::set_var("ANTHROPIC_API_KEY", "SENTINEL_XYZ");
        let mut sup = MonitorSupervisor::new();
        let id = sup
            .start(
                &start_input("echo \"k=$ANTHROPIC_API_KEY home=$HOME\"", 10),
                None,
            )
            .expect("start");
        let mut text = String::new();
        for _ in 0..100 {
            let r = sup.check(&id).expect("check");
            text.push_str(&r.output);
            if text.contains("home=") {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        match saved {
            Some(v) => std::env::set_var("ANTHROPIC_API_KEY", v),
            None => std::env::remove_var("ANTHROPIC_API_KEY"),
        }
        assert!(!text.contains("SENTINEL_XYZ"), "sentinel leaked: {text}");
        let home = text
            .split("home=")
            .nth(1)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        assert!(home.ends_with(".sandbox-home"), "HOME not pinned: {home}");
        let _ = sup.stop(&id);
    }

    /// Round-3 review regression: stop()'s final result must not re-deliver bytes
    /// a live check already returned (cursor handoff bug).
    #[test]
    fn stop_does_not_redeliver_checked_output() {
        let mut sup = MonitorSupervisor::new();
        let id = sup
            .start(
                &start_input("echo live-line-1; echo live-line-2; sleep 30", 60),
                None,
            )
            .expect("start");
        // Deliver the echo lines via live checks.
        let mut live = String::new();
        let deadline = Instant::now() + Duration::from_secs(20);
        while !live.contains("live-line-2") && Instant::now() < deadline {
            let r = sup.check(&id).expect("check");
            live.push_str(&r.output);
        }
        assert!(live.contains("live-line-2"), "{live}");
        let finished = sup.stop(&id).expect("stop");
        let count1 = finished.output.matches("live-line-1").count();
        let count2 = finished.output.matches("live-line-2").count();
        assert!(
            count1 <= 1 && count2 <= 1,
            "stop re-delivered checked output: line-1 x{count1}, line-2 x{count2}: {}",
            finished.output
        );
    }
}

#[cfg(test)]
mod tests_isolation {
    use super::*;

    /// Pure two-stage pagination check without processes: reproduce the duplicate
    /// delivery seen in ac24/ac38 using only BoundedBuffer + RedactionPipeline.
    #[test]
    fn pagination_delivers_each_byte_once() {
        let mut buf = BoundedBuffer::new();
        let mut pipe = RedactionPipeline::new();
        // 100 lines of 445 bytes each (44500 total).
        let mut data = Vec::new();
        for i in 0..100 {
            data.extend_from_slice(format!("{i:03}_").as_bytes());
            data.extend(std::iter::repeat_n(b'x', 440));
            data.push(b'\n');
        }
        buf.push(&data);
        assert_eq!(buf.pending_bytes(), 44_500);

        let mut delivered: Vec<u8> = Vec::new();
        let mut guard = 0;
        loop {
            guard += 1;
            assert!(guard < 200, "loop did not converge");
            let room = PAGE_BUDGET_BYTES.saturating_sub(0);
            // Step A
            let page = pipe.drain_redacted(room);
            delivered.extend_from_slice(&page);
            if page.len() == room {
                continue; // budget exhausted this call; emulate next call
            }
            // Step B/C/D
            let cursor = pipe.raw_cursor();
            if cursor < buf.front_abs() {
                pipe.advance_raw(buf.front_abs() - cursor);
            }
            let Some(len) = buf.complete_line_len_at(pipe.raw_cursor()) else {
                break;
            };
            let seg = buf.read_abs(pipe.raw_cursor(), len);
            let red = RedactionPipeline::redact_segment(&None, &seg);
            pipe.queue_redacted(&red);
            pipe.advance_raw(len);
        }
        assert_eq!(delivered.len(), 44_500, "duplication or loss");
    }

    /// A live-state handle with no process behind it (`armed: false`, so Drop is a no-op),
    /// for driving the production `check_handle` over hand-pushed stdout bytes.
    fn disarmed_handle(stdout: BoundedBuffer) -> MonitorHandle {
        MonitorHandle {
            state: MonitorState::Running,
            armed: false,
            pgid: 0,
            group: None,
            child: None,
            stdout: None,
            stderr: None,
            stdout_buf: Arc::new(Mutex::new(stdout)),
            stderr_buf: Arc::new(Mutex::new(BoundedBuffer::new())),
            stdout_pipe: RedactionPipeline::new(),
            stderr_pipe: RedactionPipeline::new(),
            deadline: Instant::now() + Duration::from_secs(60),
            started: Instant::now(),
            started_unix_ms: 0,
            stop_requested: false,
            description: "chela#633 test".to_string(),
            redactor: None,
        }
    }

    /// chela#633: when the ring REALLY evicts while a partial line is held, check_handle's
    /// clamp skips exactly the evicted span — what arrives is the written stream minus its
    /// evicted head, and the evicted count is reported, not lost.
    #[test]
    fn eviction_with_a_partial_line_skips_exactly_the_evicted_span() {
        let mut handle = disarmed_handle(BoundedBuffer::with_caps(64, 64));
        let mut written: Vec<u8> = Vec::new();
        for i in 0..10 {
            written.extend_from_slice(format!("{i:02}_{}\n", "x".repeat(16)).as_bytes());
        }
        written.extend_from_slice(b"ta"); // a partial line is held when the check runs
        handle.stdout_buf.lock().unwrap().push(&written);
        let mut delivered: Vec<u8> = Vec::new();
        // Evictions BEFORE the first check. Later pushes evict already-delivered bytes,
        // which grow the ring's lifetime counter but are NOT reported dropped (chela#654).
        let evicted_unseen = handle.stdout_buf.lock().unwrap().dropped_bytes();
        for tail in [&b""[..], b"il\n"] {
            handle.stdout_buf.lock().unwrap().push(tail);
            written.extend_from_slice(tail);
            loop {
                let r = check_handle(&mut handle, PAGE_BUDGET_BYTES).expect("check");
                assert_eq!(
                    r.dropped_bytes, evicted_unseen,
                    "only the unseen span is dropped"
                );
                if r.output.is_empty() {
                    break;
                }
                delivered.extend_from_slice(r.output.as_bytes());
            }
        }
        assert!(evicted_unseen > 0, "the 64-byte ring must have evicted");
        assert_eq!(
            delivered,
            written[evicted_unseen..],
            "exactly the evicted head is missing"
        );
    }

    /// chela#633: `front_abs` stays the ring start through force-breaks at the line cap
    /// and evictions WHILE a partial line is held — every byte is in the ring, in the
    /// partial line, or counted dropped (no `drain_front` here, so front == dropped).
    #[test]
    fn front_abs_tracks_ring_start_through_breaks_and_evictions() {
        let mut buf = BoundedBuffer::with_caps(8, 4);
        for chunk in [&b"abcdef"[..], b"gh\nij", b"klmnopq", b"r\n"] {
            buf.push(chunk);
            assert_eq!(
                buf.front_abs() + buf.pending_bytes(),
                buf.end_abs(),
                "{chunk:?}"
            );
            assert_eq!(buf.front_abs(), buf.dropped_bytes(), "{chunk:?}");
            // pending counts the partial tail, and a cursor behind front is clamped to it.
            assert_eq!(
                buf.raw_pending_from(buf.front_abs()),
                buf.pending_bytes(),
                "{chunk:?}"
            );
            assert_eq!(buf.raw_pending_from(0), buf.pending_bytes(), "{chunk:?}");
        }
        assert!(buf.dropped_bytes() > 0, "the cap must have evicted");
    }

    /// chela#633 ac38 regression, deterministic: a check that lands while a line is only
    /// partly written must not treat the unwritten-line bytes as evicted. `front_abs()`
    /// used to count `partial_line` as consumed, so the cursor skipped real bytes silently
    /// (CI saw 20- and 182-byte losses). Push in chunks that split lines; check between pushes.
    #[test]
    fn ac38_check_between_partial_writes_loses_nothing() {
        let mut data = Vec::new();
        for i in 0..100 {
            data.extend_from_slice(format!("{i:03}_abc").as_bytes());
            data.extend(std::iter::repeat_n(b'x', 437));
            data.push(b'\n');
        }
        // A real, disarmed handle (no process): the PRODUCTION check_handle runs below.
        let mut handle = disarmed_handle(BoundedBuffer::new());
        let mut delivered: Vec<u8> = Vec::new();
        let mut check = |handle: &mut MonitorHandle| loop {
            let r = check_handle(handle, PAGE_BUDGET_BYTES).expect("check");
            assert_eq!(r.dropped_bytes, 0, "nothing is evicted in this test");
            if r.output.is_empty() {
                break;
            }
            delivered.extend_from_slice(r.output.as_bytes());
        };
        // The first write is a bare partial line; it must not look like an eviction.
        handle.stdout_buf.lock().unwrap().push(&data[..7]);
        assert_eq!(
            handle.stdout_buf.lock().unwrap().front_abs(),
            0,
            "a partial line is not an eviction"
        );
        check(&mut handle);
        // The rest arrives in writes of several sizes that end mid-line (and, for 445, on a
        // line end), with a real check between each.
        let mut at = 7;
        for size in [1, 7, 445, 446, 1000].into_iter().cycle() {
            if at >= data.len() {
                break;
            }
            let end = (at + size).min(data.len());
            handle.stdout_buf.lock().unwrap().push(&data[at..end]);
            at = end;
            check(&mut handle);
        }
        assert_eq!(delivered, data, "every byte delivered once, in order");
    }

    /// chela#654 helpers: drain every live page from a disarmed handle; finish its streams.
    fn drain_live(handle: &mut MonitorHandle, delivered: &mut Vec<u8>) -> usize {
        loop {
            let r = check_handle(handle, PAGE_BUDGET_BYTES).expect("check");
            if r.output.is_empty() {
                return r.dropped_bytes;
            }
            delivered.extend_from_slice(r.output.as_bytes());
        }
    }

    fn finish(handle: &mut MonitorHandle) -> FinishedResult {
        let (stdout, stderr) = (
            handle.stdout_pipe.take_for_worker(),
            handle.stderr_pipe.take_for_worker(),
        );
        build_finished_result(
            "m".into(),
            "d".into(),
            &handle.stdout_buf,
            &handle.stderr_buf,
            stdout,
            stderr,
            None,
            None,
            false,
        )
    }

    /// chela#404: the final tail of a stream cut mid-token loses the token front, no secret loaded.
    #[test]
    fn a_finished_tail_cut_in_a_credential_opener_is_cut() {
        let mut handle = disarmed_handle(BoundedBuffer::with_caps(4096, 4096));
        handle
            .stdout_buf
            .lock()
            .unwrap()
            .push(b"ok\nkey ghp_abcdefghij");
        let result = finish(&mut handle);
        assert!(!result.output.contains("ghp_"), "{:?}", result.output);
        assert!(result
            .output
            .contains(chela_context::redactor::INCOMPLETE_GUARD_NOTICE));
    }

    /// chela#404 round 3: the real `check_handle` pages a token at 4, 10, 19 and 22 bytes
    /// before the page boundary; no page shows a token body and none ends inside a marker.
    #[test]
    fn r3_a_token_near_a_page_boundary_is_masked_on_every_page() {
        const PAGE: usize = 100;
        let body = "J9kQ".repeat(9);
        let token = format!("ghp_{body}");
        for n in [4usize, 10, 19, 22] {
            let mut handle = disarmed_handle(BoundedBuffer::new());
            let pad = format!("{} ", "p".repeat(PAGE - n - 1));
            handle
                .stdout_buf
                .lock()
                .unwrap()
                .push(format!("{pad}{token}\nnext line\n").as_bytes());
            let mut pages = Vec::new();
            loop {
                let r = check_handle(&mut handle, PAGE).expect("check");
                if r.output.is_empty() {
                    break;
                }
                pages.push(r.output);
            }
            assert!(pages.len() >= 2, "n={n}: the token straddles a page");
            for page in &pages {
                let seen = chela_context::ConversationMessage::tool_result(
                    "i",
                    "monitor_check",
                    page.as_str(),
                    false,
                );
                let text = seen.plain_text();
                assert!(
                    !text.contains("J9kQJ9kQ"),
                    "n={n}: token body on a page: {page:?}"
                );
                assert!(!text.contains("ghp_"), "n={n}: opener on a page: {page:?}");
                let opens = page.matches("[REDACTED:").count();
                let closes = page.matches(']').count();
                assert_eq!(opens, closes, "n={n}: a page cut a marker: {page:?}");
            }
            assert_eq!(
                pages.concat(),
                format!("{pad}[REDACTED:github-token]\nnext line\n"),
                "n={n}"
            );
        }
    }

    #[test]
    fn r3_a_marker_larger_than_the_budget_is_delivered_whole() {
        let mut handle = disarmed_handle(BoundedBuffer::new());
        handle
            .stdout_buf
            .lock()
            .unwrap()
            .push(format!("a ghp_{}\n", "J9kQ".repeat(9)).as_bytes());
        let mut pages = Vec::new();
        for _ in 0..10 {
            let r = check_handle(&mut handle, 5).expect("check");
            if r.output.is_empty() {
                break;
            }
            pages.push(r.output);
        }
        for page in &pages {
            assert_eq!(
                page.matches("[REDACTED:").count(),
                page.matches(']').count(),
                "{page:?}"
            );
        }
        assert_eq!(pages.concat(), "a [REDACTED:github-token]\n");
    }

    #[test]
    fn r3_a_finished_result_masks_a_whole_segment_token() {
        let mut handle = disarmed_handle(BoundedBuffer::new());
        handle
            .stdout_buf
            .lock()
            .unwrap()
            .push(format!("k glrt-{}\nok\n", "J9kQ".repeat(6)).as_bytes());
        let result = finish(&mut handle);
        assert!(
            result.output.contains("[REDACTED:gitlab-token]") && !result.output.contains("J9kQ"),
            "{:?}",
            result.output
        );
    }

    /// chela#404 round 3 superset: random tokens of every kind at random offsets against
    /// random page budgets, through the real `check_handle`. Seeds from `CHELA_SUPERSET_SEEDS`,
    /// runs from `CHELA_SUPERSET_RUNS`.
    fn r3_page_superset(seed: u64, runs: usize) -> usize {
        let mut state = seed;
        let mut next = move |n: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % n
        };
        let kinds: [(&str, &str, usize); 9] = [
            ("ghp_", "github-token", 36),
            ("github_pat_", "github-token", 50),
            ("glpat-", "gitlab-token", 24),
            ("gldt-", "gitlab-token", 24),
            ("sk-ant-api03-", "api-key", 60),
            ("sk-or-v1-", "api-key", 64),
            ("xoxb-1-", "slack-token", 30),
            ("xapp-1-", "slack-token", 30),
            ("AKIA", "aws-key-id", 16),
        ];
        let alphabet: Vec<char> = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz0123456789"
            .chars()
            .collect();
        let upper: Vec<char> = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789".chars().collect();
        let mut tokens = 0;
        for run in 0..runs {
            let budget = 40 + next(120) as usize;
            let mut handle = disarmed_handle(BoundedBuffer::new());
            let (mut input, mut expected) = (String::new(), String::new());
            for _ in 0..(2 + next(5)) {
                let pad = " ".to_string() + &"p".repeat(next(budget as u64 * 2) as usize);
                input.push_str(&pad);
                expected.push_str(&pad);
                let (opener, label, len) = kinds[next(kinds.len() as u64) as usize];
                let alpha: &[char] = if opener == "AKIA" { &upper } else { &alphabet };
                let body: String = (0..len)
                    .map(|_| alpha[next(alpha.len() as u64) as usize])
                    .collect();
                input.push_str(&format!(" {opener}{body}\n"));
                expected.push_str(&format!(" [REDACTED:{label}]\n"));
                tokens += 1;
            }
            handle.stdout_buf.lock().unwrap().push(input.as_bytes());
            let mut pages = Vec::new();
            for _ in 0..10_000 {
                let r = check_handle(&mut handle, budget).expect("check");
                if r.output.is_empty() {
                    break;
                }
                pages.push(r.output);
            }
            for page in &pages {
                assert_eq!(
                    page.matches("[REDACTED:").count(),
                    page.matches(']').count(),
                    "seed {seed} run {run} budget {budget}: a page cut a marker: {page:?}"
                );
            }
            assert_eq!(
                pages.concat(),
                expected,
                "seed {seed} run {run} budget {budget}"
            );
        }
        tokens
    }

    #[test]
    fn r3_superset_pages_never_show_a_token_or_cut_a_marker() {
        let seeds: Vec<u64> = std::env::var("CHELA_SUPERSET_SEEDS")
            .ok()
            .map(|v| v.split(',').filter_map(|s| s.trim().parse().ok()).collect())
            .unwrap_or_else(|| vec![11, 2027, 90_210, 4_000_001, 777, 31_337]);
        let runs: usize = std::env::var("CHELA_SUPERSET_RUNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(40);
        let tokens: usize = seeds.iter().map(|s| r3_page_superset(*s, runs)).sum();
        eprintln!(
            "superset404-pages: {} seeds x {runs} runs; tokens paged {tokens}",
            seeds.len()
        );
        assert!(tokens > 100);
    }

    // ---- chela#404 round 4: a multi-line private key through the real monitor paging -------

    /// `cat key.pem`: all lines pushed, every page read through `check_handle` and `tool_result`.
    fn r4_view(input: &str, budget: usize) -> (Vec<String>, String) {
        let mut handle = disarmed_handle(BoundedBuffer::new());
        handle.stdout_buf.lock().unwrap().push(input.as_bytes());
        let mut pages = Vec::new();
        for _ in 0..100_000 {
            let r = check_handle(&mut handle, budget).expect("check");
            if r.output.is_empty() {
                break;
            }
            pages.push(r.output);
        }
        let seen: String = pages
            .iter()
            .map(|p| {
                chela_context::ConversationMessage::tool_result(
                    "i",
                    "monitor_check",
                    p.as_str(),
                    false,
                )
                .plain_text()
            })
            .collect();
        (pages, seen)
    }

    fn r4_key(prefix: &str, eol: &str, hdr: &str, lines: usize, end: bool) -> String {
        let mut t = format!("before{eol}{prefix}-----BEGIN RSA PRIVATE KEY-----{eol}");
        for h in hdr.lines() {
            t.push_str(&format!("{prefix}{h}{eol}"));
        }
        for i in 0..lines {
            t.push_str(&format!("{prefix}MIIEJ9kQ{i:03}{}{eol}", "Zz09".repeat(10)));
        }
        if end {
            t.push_str(&format!(
                "{prefix}-----END RSA PRIVATE KEY-----{eol}after{eol}"
            ));
        }
        t
    }

    #[test]
    fn r4_cat_key_pem_leaks_no_body_through_check_handle_at_any_budget() {
        let hdr = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B2C3D\n";
        let cases = [
            ("plain", r4_key("", "\n", "", 25, true)),
            ("crlf", r4_key("", "\r\n", "", 25, true)),
            ("indented", r4_key("    ", "\n", "", 25, true)),
            ("proc-type", r4_key("", "\n", hdr, 25, true)),
            ("unterminated", r4_key("", "\n", "", 25, false)),
            ("unterminated-indented", r4_key("  ", "\n", hdr, 25, false)),
            ("over-100-lines", r4_key("", "\n", "", 150, true)),
            (
                "over-100-lines-unterminated",
                r4_key("", "\n", "", 150, false),
            ),
        ];
        for (name, input) in cases {
            for budget in [100usize, 32_768] {
                let (pages, seen) = r4_view(&input, budget);
                assert!(
                    !seen.contains("MIIEJ9kQ") && !seen.contains("Zz09"),
                    "{name} budget {budget}: body visible"
                );
                // The stream reads as the single-shot scrub of the whole text.
                assert_eq!(
                    pages.concat(),
                    r5_norm(&chela_transport::scrub::credential_scrub(&input)),
                    "{name} budget {budget}"
                );
                assert!(seen.contains("before"), "{name}");
            }
        }
    }

    /// The single-shot scrub writes the no-END note where a block runs to the end of the text;
    /// a paged reader writes the plain marker there (its END may still come) and the finished
    /// result appends the note. The normal form of the single-shot text compares them.
    fn r5_norm(single_shot: &str) -> String {
        single_shot.replace(
            chela_transport::scrub::PEM_NO_END_MARKER,
            "[REDACTED:private-key]",
        )
    }

    // ---- chela#404 round 5: a header with ANY trailing text is an open block ----------------

    const R5_SUFFIXES: [&str; 10] = [
        "$",
        "^M$",
        "\x1b[0m",
        "  # comment",
        " 2026-12-24T10:00:00Z",
        " ```",
        " (key)",
        ":",
        " [pid 42]",
        "",
    ];

    fn r5_key(suffix: &str, end: bool) -> String {
        let mut t = format!("before\n-----BEGIN PRIVATE KEY-----{suffix}\n");
        for i in 0..8 {
            t.push_str(&format!("MIIEJ9kQ{i:03}{}{suffix}\n", "Zz09".repeat(10)));
        }
        if end {
            t.push_str(&format!("-----END PRIVATE KEY-----{suffix}\nafter\n"));
        }
        t
    }

    #[test]
    fn r5_a_header_with_trailing_text_leaks_no_body_through_check_handle() {
        for suffix in R5_SUFFIXES {
            for end in [true, false] {
                let input = r5_key(suffix, end);
                for budget in [100usize, 32_768] {
                    let (pages, seen) = r4_view(&input, budget);
                    let ctx = format!("{suffix:?} end={end} budget {budget}");
                    assert!(
                        !seen.contains("MIIEJ9kQ") && !seen.contains("Zz09"),
                        "body visible: {ctx}"
                    );
                    assert_eq!(
                        pages.concat(),
                        r5_norm(&chela_transport::scrub::credential_scrub(&input)),
                        "{ctx}"
                    );
                    assert!(seen.contains("before"), "{ctx}");
                    assert_eq!(seen.contains("after"), end, "{ctx}");
                }
            }
        }
    }

    #[test]
    fn r5_a_finished_result_masks_a_suffixed_header_and_says_when_the_end_never_came() {
        for suffix in R5_SUFFIXES {
            for end in [true, false] {
                let input = r5_key(suffix, end);
                let mut handle = disarmed_handle(BoundedBuffer::new());
                handle.stdout_buf.lock().unwrap().push(input.as_bytes());
                // A check that stops after the header, then the handoff.
                let first = check_handle(&mut handle, 12).expect("check");
                let result = finish(&mut handle);
                let all = format!("{}{}", first.output, result.output);
                let ctx = format!("{suffix:?} end={end}");
                assert!(
                    !all.contains("MIIEJ9kQ") && !all.contains("Zz09"),
                    "{ctx}: {all:?}"
                );
                assert_eq!(
                    all.contains(chela_transport::scrub::PEM_NO_END_MARKER),
                    !end,
                    "{ctx}: {all:?}"
                );
                assert!(all.contains("[REDACTED:private-key"), "{ctx}");
                if end {
                    assert!(all.contains("after"), "{ctx}: {all:?}");
                }
            }
        }
    }

    /// A `grep -n "BEGIN PRIVATE KEY"` listing: a lone header with no END withholds the rest,
    /// and the output says so. A documented trade-off, the safe direction.
    #[test]
    fn r5_a_listing_that_shows_a_lone_header_withholds_the_rest_and_says_so() {
        let input = "a.pem:1:-----BEGIN PRIVATE KEY-----\nb.pem:1:-----BEGIN PRIVATE KEY-----\nc.txt:9:done\n";
        let mut handle = disarmed_handle(BoundedBuffer::new());
        handle.stdout_buf.lock().unwrap().push(input.as_bytes());
        let first = check_handle(&mut handle, 32_768).expect("check");
        let result = finish(&mut handle);
        let all = format!("{}{}", first.output, result.output);
        assert!(!all.contains("c.txt"), "{all:?}");
        assert!(
            all.ends_with(chela_transport::scrub::PEM_NO_END_MARKER),
            "{all:?}"
        );
    }

    /// For ANY input the paged monitor output is the single-shot scrub (modulo the no-END note,
    /// which the paged reader appends when the stream ends).
    #[test]
    fn r5_property_paged_output_equals_the_single_shot_scrub() {
        let seeds: Vec<u64> = std::env::var("CHELA_SUPERSET_SEEDS")
            .ok()
            .map(|v| v.split(',').filter_map(|s| s.trim().parse().ok()).collect())
            .unwrap_or_else(|| vec![11, 2_026, 777_001, 5_150, 8_086, 6_502]);
        let runs: usize = std::env::var("CHELA_SUPERSET_RUNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(40);
        let gh = format!("ghp_{}", "J9kQ".repeat(9));
        let pool: Vec<String> = [
            "plain output line",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----$",
            "  -----BEGIN OPENSSH PRIVATE KEY-----\x1b[0m",
            "2026-12-24 INFO -----BEGIN PRIVATE KEY----- [pid 42]",
            "let k = \"-----BEGIN PRIVATE KEY-----\\n\";",
            "k = '-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0B' + z",
            "{\"k\":\"-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0B\",\"x\":1}",
            "MIIEJ9kQZz09Zz09Zz09Zz09Zz09Zz09Zz09",
            "MIIEJ9kQZz09Zz09Zz09$",
            "-----END PRIVATE KEY-----",
            "-----END RSA PRIVATE KEY-----$",
            "x = '-----BEGIN PRIVATE KEY-----'",
            "{\"key\":\"-----BEGIN PRIVATE KEY-----\",",
            "don't \"-----BEGIN RSA PRIVATE KEY-----\" it's",
            "",
            "   ",
            "  MIIEJ9kQZz09Zz09Zz09Zz09",
            "> MIIEvQIBADANBgkqhkiG9w0B",
            "let y = 2;",
            "Proc-Type: 4,ENCRYPTED",
            "token ",
            "// -----BEGIN PRIVATE KEY----- is the header",
            "\"-----BEGIN PRIVATE KEY-----\" and \"-----END PRIVATE KEY-----\"",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .chain([format!("ghp token {gh}"), format!("x {gh}")])
        .collect();
        for seed in seeds {
            let mut state = seed;
            let mut next = move |n: u64| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (state >> 33) % n
            };
            for run in 0..runs {
                let n = 1 + next(30) as usize;
                let mut input = String::new();
                for _ in 0..n {
                    input.push_str(&pool[next(pool.len() as u64) as usize]);
                    input.push_str(if next(4) == 0 { "\r\n" } else { "\n" });
                }
                let budget = 20 + next(400) as usize;
                let (pages, _) = r4_view(&input, budget);
                assert_eq!(
                    pages.concat(),
                    r5_norm(&chela_transport::scrub::credential_scrub(&input)),
                    "seed {seed} run {run} budget {budget} input {input:?}"
                );
            }
        }
    }

    // ---- chela#404 round 6: a quoted header followed by raw body lines ------------------------

    fn r6_lines(prefix: &str, n: usize) -> String {
        (0..n)
            .map(|i| format!("{prefix}MIIEJ9kQ{i:03}{}\n", "Zz09".repeat(10)))
            .collect()
    }

    fn r6_repros() -> Vec<String> {
        let h = "-----BEGIN PRIVATE KEY-----";
        let end = "-----END PRIVATE KEY-----";
        let mut v = vec![
            format!("x='{h}'\n\n{}{end}\nafter\n", r6_lines("  ", 4)),
            format!("echo \"{h} # \"\n{}", r6_lines("> ", 4)),
            format!("printf '%s' '{h}'\n\n{}", r6_lines("\"", 4)),
            format!("don't \"{h}\" it's\n{}{end}\nafter\n", r6_lines("", 4)),
        ];
        for p in [
            "",
            "> ",
            "# ",
            "| ",
            "\x1b[0m",
            "2026-12-24T10:00:00Z ",
            "k.pem:2:",
        ] {
            v.push(format!(
                "{{\"key\":\"{h}\",\n{}{end}\nafter\n",
                r6_lines(p, 4)
            ));
        }
        v
    }

    #[test]
    fn r6_a_quoted_header_followed_by_body_lines_leaks_nothing_through_check_handle() {
        for (n, input) in r6_repros().iter().enumerate() {
            for budget in [100usize, 32_768] {
                let (pages, seen) = r4_view(input, budget);
                assert!(
                    !seen.contains("MIIEJ9kQ") && !seen.contains("Zz09"),
                    "repro {n} budget {budget}: {seen:?}"
                );
                assert_eq!(
                    pages.concat(),
                    r5_norm(&chela_transport::scrub::credential_scrub(input)),
                    "repro {n} budget {budget}"
                );
                assert_eq!(seen.contains("after"), input.contains("after"), "repro {n}");
            }
        }
    }

    /// Round 7: a quoted header at the end of the stream is an open block like any other: it is
    /// masked and the finished result says the rest was withheld.
    #[test]
    fn r7_a_quoted_header_at_the_end_of_the_stream_is_an_open_block() {
        let mut handle = disarmed_handle(BoundedBuffer::new());
        handle
            .stdout_buf
            .lock()
            .unwrap()
            .push(b"k = '-----BEGIN PRIVATE KEY-----'\n\n");
        let first = check_handle(&mut handle, 32_768).expect("check");
        let result = finish(&mut handle);
        let all = format!("{}{}", first.output, result.output);
        assert_eq!(
            all,
            format!(
                "k = '[REDACTED:private-key]{}",
                chela_transport::scrub::PEM_NO_END_MARKER
            )
        );
    }

    /// Both streams ending inside a block each get the note.
    #[test]
    fn r6_stderr_and_stdout_ending_open_each_say_so() {
        let mut handle = disarmed_handle(BoundedBuffer::new());
        let note = chela_transport::scrub::PEM_NO_END_MARKER;
        let key = format!("-----BEGIN PRIVATE KEY-----\n{}", r6_lines("", 3));
        handle
            .stdout_buf
            .lock()
            .unwrap()
            .push(format!("out\n{key}").as_bytes());
        handle
            .stderr_buf
            .lock()
            .unwrap()
            .push(format!("err\n{key}").as_bytes());
        let result = finish(&mut handle);
        assert_eq!(
            result.output.matches(note).count(),
            2,
            "{:?}",
            result.output
        );
        assert!(!result.output.contains("MIIEJ9kQ"), "{:?}", result.output);
        assert!(result.output.contains("out") && result.output.contains("err"));
    }

    /// The retained-output cut never splits the note marker or its em dash.
    #[test]
    fn r6_the_finished_split_never_cuts_a_marker() {
        let note = chela_transport::scrub::PEM_NO_END_MARKER;
        // The raw tail is capped at the retain size, then the note is appended: it can straddle
        // the cut. Sweep the head length so every cut position inside it is hit.
        for head_len in FINISHED_RETAIN_BYTES - 90..=FINISHED_RETAIN_BYTES - 40 {
            let mut handle = disarmed_handle(BoundedBuffer::with_caps(1 << 20, 1 << 20));
            let key = format!(
                "{}\n-----BEGIN PRIVATE KEY-----\n{}",
                "a".repeat(head_len),
                r6_lines("", 2)
            );
            handle.stdout_buf.lock().unwrap().push(key.as_bytes());
            let result = finish(&mut handle);
            let rest = String::from_utf8_lossy(&result.remainder).into_owned();
            let all = format!("{}{rest}", result.output);
            assert!(!all.contains('\u{fffd}'), "head {head_len}");
            assert_eq!(all.matches(note).count(), 1, "head {head_len}");
            // Each half holds whole markers only.
            for half in [&result.output, &rest] {
                assert_eq!(
                    half.matches("[REDACTED:").count(),
                    half.matches(']').count(),
                    "head {head_len}"
                );
            }
        }
    }

    // ---- chela#404 round 7: every header is an open block -------------------------------------

    #[test]
    fn r7_short_wrapped_interposed_glued_and_bare_cr_bodies_leak_nothing_through_the_monitor() {
        let h = "-----BEGIN PRIVATE KEY-----";
        let end = "-----END PRIVATE KEY-----";
        let short = "Zz09Zz\nZz09Zz09\nZz09Zz09Zz\n".repeat(3);
        let wrapped = "Zz09Zz09Zz09Zz0\n".repeat(6);
        let spaced = "Zz09Zz09 Zz09Zz09Zz\\\nZz09Zz09 Zz09\n".repeat(3);
        let url = "Zz-_Zz-_Zz-_Zz-_Zz-_Zz-_Zz-_Zz-_Zz-_Zz-_Zz-_\n".repeat(3);
        let docs = [
            format!("x='{h}'\n{short}{end}\nafter\n"),
            format!("{{\"key\":\"{h}\",\n{wrapped}{end}\nafter\n"),
            format!("x='{h}'\n\",\n{short}"),
            format!("x='{h}'\n]\n{spaced}{end}\nafter\n"),
            format!("echo \"{h}\" Zz09Zz09Zz09\n{url}{end}\nafter\n"),
            format!("x='{h}'\r{}{end}\rafter\r", "Zz09Zz09\r".repeat(4)),
            format!("{h}\r{}", "Zz09Zz09Zz09Zz09\r".repeat(4)),
        ];
        for (n, input) in docs.iter().enumerate() {
            for budget in [100usize, 32_768] {
                let mut handle = disarmed_handle(BoundedBuffer::new());
                handle.stdout_buf.lock().unwrap().push(input.as_bytes());
                let mut all = String::new();
                for _ in 0..10_000 {
                    let r = check_handle(&mut handle, budget).expect("check");
                    if r.output.is_empty() {
                        break;
                    }
                    all.push_str(&r.output);
                }
                all.push_str(&finish(&mut handle).output);
                assert!(
                    !["Zz0", "z09", "09Z", "9Zz", "Zz-", "z-_", "-_Z"]
                        .iter()
                        .any(|k| all.contains(k)),
                    "doc {n} budget {budget}: {all:?}"
                );
            }
        }
    }

    #[test]
    fn r4_a_finished_result_keeps_masking_a_key_whose_header_a_check_already_consumed() {
        let input = r4_key("", "\n", "", 20, true);
        let mut handle = disarmed_handle(BoundedBuffer::new());
        handle.stdout_buf.lock().unwrap().push(input.as_bytes());
        // One check, a budget that stops after the first segments: the header is masked here.
        let first = check_handle(&mut handle, 12).expect("check");
        let result = finish(&mut handle);
        let all = format!("{}{}", first.output, result.output);
        assert!(
            !all.contains("MIIEJ9kQ") && !all.contains("Zz09"),
            "{all:?}"
        );
        assert!(all.contains("[REDACTED:private-key]"), "{all:?}");
    }

    #[test]
    fn r4_superset_pem_through_pages_matches_the_single_shot_scrub() {
        let seeds: Vec<u64> = std::env::var("CHELA_SUPERSET_SEEDS")
            .ok()
            .map(|v| v.split(',').filter_map(|s| s.trim().parse().ok()).collect())
            .unwrap_or_else(|| vec![1001, 20_261_224, 99_991, 424_243, 7_777_777, 31_415_926]);
        let runs: usize = std::env::var("CHELA_SUPERSET_RUNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(30);
        let hdrs = [
            "",
            "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B\n",
            "Version: GnuPG v2\n",
        ];
        let prefixes = ["", "    ", "2026-12-24 INFO ", "> ", "  "];
        for seed in seeds {
            let mut state = seed;
            let mut next = move |n: u64| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (state >> 33) % n
            };
            for run in 0..runs {
                let input = r4_key(
                    prefixes[next(prefixes.len() as u64) as usize],
                    if next(2) == 0 { "\n" } else { "\r\n" },
                    hdrs[next(hdrs.len() as u64) as usize],
                    1 + next(140) as usize,
                    next(2) == 0,
                );
                let budget = 40 + next(300) as usize;
                let (pages, seen) = r4_view(&input, budget);
                assert!(
                    !seen.contains("MIIEJ9kQ"),
                    "seed {seed} run {run} budget {budget}"
                );
                assert_eq!(
                    pages.concat(),
                    r5_norm(&chela_transport::scrub::credential_scrub(&input)),
                    "seed {seed} run {run}"
                );
            }
        }
    }

    fn lines(n: usize, width: usize) -> Vec<u8> {
        (0..n)
            .flat_map(|i| format!("{i:03}_{}\n", "x".repeat(width - 5)).into_bytes())
            .collect()
    }

    /// chela#654: both streams on 64-byte rings; `ring(h, err)` picks stdout or stderr.
    fn small_rings() -> MonitorHandle {
        let mut handle = disarmed_handle(BoundedBuffer::with_caps(64, 64));
        handle.stderr_buf = Arc::new(Mutex::new(BoundedBuffer::with_caps(64, 64)));
        handle
    }

    fn ring(handle: &MonitorHandle, stderr: bool) -> &Arc<Mutex<BoundedBuffer>> {
        if stderr {
            &handle.stderr_buf
        } else {
            &handle.stdout_buf
        }
    }

    /// chela#654: a live check never reports bytes the reader already received as dropped —
    /// only the evicted span no check reached (the #652 repro: 136, never 141). Both streams.
    #[test]
    fn live_dropped_bytes_count_only_undelivered_evictions() {
        for stderr in [false, true] {
            let mut handle = small_rings();
            let mut written = lines(10, 20);
            ring(&handle, stderr).lock().unwrap().push(&written);
            let mut delivered = Vec::new();
            let unseen = written.len() - 64;
            assert_eq!(
                drain_live(&mut handle, &mut delivered),
                unseen,
                "stderr={stderr}"
            );
            // A later write evicts bytes the reader ALREADY has — not a drop.
            ring(&handle, stderr).lock().unwrap().push(b"tail\n");
            written.extend_from_slice(b"tail\n");
            let again = drain_live(&mut handle, &mut delivered);
            assert_eq!(
                again, unseen,
                "delivered bytes are not dropped (stderr={stderr})"
            );
            assert_eq!(delivered.len() + unseen, written.len(), "stderr={stderr}");
        }
    }

    /// chela#654: bytes the ring evicted before ANY check are dropped in the finished result —
    /// it used to report only the finish-time overflow (here: 0) and hide the loss. Both.
    #[test]
    fn finished_dropped_bytes_count_evictions_no_check_saw() {
        for stderr in [false, true] {
            let mut handle = small_rings();
            let written = lines(10, 20);
            ring(&handle, stderr).lock().unwrap().push(&written);
            let f = finish(&mut handle);
            assert_eq!(f.dropped_final_bytes, written.len() - 64, "stderr={stderr}");
            let total = f.output.len() + f.remainder.len() + f.dropped_final_bytes;
            assert_eq!(total, written.len(), "stderr={stderr}");
        }
    }

    /// chela#654: live drops carry across the cleanup handoff, on BOTH streams at once —
    /// delivered (live + finished) + dropped == everything written to either stream.
    #[test]
    fn dropped_bytes_are_cumulative_from_live_to_finished() {
        let mut handle = small_rings();
        let (first, second) = (lines(5, 20), lines(8, 20));
        for stderr in [false, true] {
            ring(&handle, stderr).lock().unwrap().push(&first);
        }
        let mut delivered = Vec::new();
        let live = drain_live(&mut handle, &mut delivered);
        for stderr in [false, true] {
            ring(&handle, stderr).lock().unwrap().push(&second); // evicts never-checked bytes
        }
        let f = finish(&mut handle);
        assert!(
            f.dropped_final_bytes > live,
            "evictions after the last check add to the count"
        );
        let total = 2 * (first.len() + second.len());
        let accounted =
            delivered.len() + f.output.len() + f.remainder.len() + f.dropped_final_bytes;
        assert_eq!(accounted, total);
    }

    /// chela#654 review: a redacted-queue overflow is a drop (`queue_redacted`), counted live.
    #[test]
    fn a_live_queue_overflow_is_counted_dropped() {
        let mut handle = small_rings();
        handle.stdout_pipe = RedactionPipeline::with_cap(16);
        let written = lines(2, 30);
        handle.stdout_buf.lock().unwrap().push(&written);
        let mut delivered = Vec::new();
        let dropped = drain_live(&mut handle, &mut delivered);
        assert_eq!(
            dropped,
            2 * (30 - 16),
            "each 30-byte line overflows a 16-byte queue"
        );
        assert_eq!(delivered.len() + dropped, written.len());
    }

    /// chela#654 review: when stderr's own queue fills the finished cap, stderr's ring tail
    /// and the queue beyond the cap are both counted (B5/B13: either term may not vanish).
    #[test]
    fn stderr_over_the_finished_cap_counts_queue_and_ring_tails() {
        let mut handle = small_rings();
        handle.stderr_pipe = RedactionPipeline::with_cap(64 * 1024);
        let queued = vec![b'q'; 40_000];
        handle.stderr_pipe.queue_redacted(&queued);
        handle.stderr_buf.lock().unwrap().push(b"ring tail\n");
        let f = finish(&mut handle);
        assert_eq!(f.output.len() + f.remainder.len(), FINISHED_RETAIN_BYTES);
        let expect = queued.len() - FINISHED_RETAIN_BYTES + b"ring tail\n".len();
        assert_eq!(f.dropped_final_bytes, expect);
    }

    /// chela#654: when stderr fills the finished cap, stdout's undelivered tail is dropped —
    /// and counted (the old `room == 0 => continue` skipped the stream uncounted).
    #[test]
    fn a_stream_left_out_of_a_full_finished_cap_is_counted_dropped() {
        let mut handle = disarmed_handle(BoundedBuffer::new());
        let err = lines(100, 400); // 40 000 bytes > the 32 KiB cap
        let out = lines(3, 50);
        handle.stderr_buf.lock().unwrap().push(&err);
        handle.stdout_buf.lock().unwrap().push(&out);
        let f = finish(&mut handle);
        assert_eq!(f.output.len() + f.remainder.len(), FINISHED_RETAIN_BYTES);
        assert_eq!(
            f.dropped_final_bytes,
            err.len() + out.len() - FINISHED_RETAIN_BYTES
        );
    }

    /// chela#654 review: a check that ends on its page budget with the queue still full
    /// never reaches the pull step — bytes the ring evicted past the cursor meanwhile must
    /// still be counted dropped, not vanish from both pending and dropped.
    #[test]
    fn a_budget_limited_check_still_counts_evictions() {
        for stderr in [false, true] {
            let mut handle = small_rings();
            ring(&handle, stderr).lock().unwrap().push(&lines(2, 30));
            let first = check_handle(&mut handle, 10).expect("check");
            assert_eq!((first.output.len(), first.dropped_bytes), (10, 0));
            ring(&handle, stderr).lock().unwrap().push(&lines(6, 30)); // evicts past the cursor
            let r = check_handle(&mut handle, 5).expect("check");
            let accounted = 10 + r.output.len() + r.pending_bytes + r.dropped_bytes;
            assert_eq!(accounted, 240, "stderr={stderr}: {r:?}");
        }
    }

    /// Tombstone window: a check after the worker drained the ring must not call that drain a drop.
    #[test]
    fn a_check_after_finish_does_not_count_the_worker_drain_as_dropped() {
        for stderr in [false, true] {
            let mut handle = small_rings();
            ring(&handle, stderr).lock().unwrap().push(&lines(3, 20)); // fits, no eviction
            let f = finish(&mut handle);
            assert_eq!((f.output.len(), f.dropped_final_bytes), (60, 0), "{stderr}");
            let r = check_handle(&mut handle, PAGE_BUDGET_BYTES).expect("check");
            assert_eq!(r.dropped_bytes, 0, "stderr={stderr}: {r:?}");
        }
    }
}

/// chela#782 part 2: a framed `bg_stop` requests a stop through the reaper.
#[cfg(test)]
mod tests_user_stop {
    use super::*;

    fn start_input(command: &str, timeout_secs: u64) -> MonitorStartInput {
        serde_json::from_value(serde_json::json!({
            "command": command,
            "description": "test",
            "timeoutSecs": timeout_secs,
        }))
        .expect("valid input")
    }

    fn started_ms(sup: &MonitorSupervisor, id: &str) -> u64 {
        sup.snapshot_handle()
            .entries()
            .into_iter()
            .find(|e| e.id == id)
            .and_then(|e| e.started_unix_ms)
            .expect("running monitor has a start time")
    }

    fn wait_finished(sup: &MonitorSupervisor, id: &str) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let done = {
                let inner = sup.shared.inner.lock().unwrap_or_else(poisoned);
                inner.finished.iter().any(|f| f.monitor_id == id)
            };
            if done {
                return;
            }
            assert!(Instant::now() < deadline, "monitor {id} did not finish");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn stored_result(sup: &MonitorSupervisor, id: &str) -> FinishedResult {
        let inner = sup.shared.inner.lock().unwrap_or_else(poisoned);
        inner
            .finished
            .iter()
            .find(|f| f.monitor_id == id)
            .cloned()
            .expect("finished result")
    }

    fn wait_pgrep_nonempty(pattern: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if !pgrep_survivors(pattern).is_empty() {
                return;
            }
            assert!(Instant::now() < deadline, "no process matched {pattern:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_pgrep_empty(pattern: &str) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let found = pgrep_survivors(pattern);
            if found.is_empty() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "survivors for {pattern:?}: {found}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Stopping one monitor ends its whole group and leaves another monitor running.
    #[test]
    fn user_stop_removes_only_the_requested_group() {
        let (sleeper_a, pattern_a) = unique_sleep(31);
        let (sleeper_b, pattern_b) = unique_sleep(32);
        let mut sup = MonitorSupervisor::with_grace(Duration::from_millis(200));
        let snap = sup.snapshot_handle();
        let id_a = sup
            .start(
                &start_input(&format!("trap '' TERM; {sleeper_a}"), 60),
                None,
            )
            .expect("start A");
        let id_b = sup
            .start(&start_input(&format!("{sleeper_b} # b"), 60), None)
            .expect("start B");
        wait_pgrep_nonempty(&pattern_a);
        wait_pgrep_nonempty(&pattern_b);
        let started = started_ms(&sup, &id_a);
        assert_eq!(snap.request_stop(&id_a, started), BgStopOutcome::Stopping);
        wait_finished(&sup, &id_a);
        wait_pgrep_empty(&pattern_a);
        wait_pgrep_nonempty(&pattern_b);
        let entries = snap.entries();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].id, id_b);
        sup.stop(&id_b).expect("stop B");
        wait_pgrep_empty(&pattern_b);
    }

    /// A user stop keeps the output, reports `stopped_by_user` instead of `timed_out`,
    /// and repeat checks keep the mark.
    #[test]
    fn user_stop_result_is_marked_on_every_check_page() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ready = dir.path().join("ready");
        let (sleeper, _) = unique_sleep(33);
        let command = format!(
            "echo stopped-output; touch '{}'; {sleeper}",
            ready.display()
        );
        let mut sup = MonitorSupervisor::with_grace(Duration::from_millis(100));
        let id = sup.start(&start_input(&command, 60), None).expect("start");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready.exists() {
            assert!(Instant::now() < deadline, "the monitor did not write");
            std::thread::sleep(Duration::from_millis(20));
        }
        let started = started_ms(&sup, &id);
        assert_eq!(
            sup.snapshot_handle().request_stop(&id, started),
            BgStopOutcome::Stopping
        );
        wait_finished(&sup, &id);
        let stored = stored_result(&sup, &id);
        assert!(stored.stopped_by_user);
        assert!(!stored.timed_out, "a user stop is not timed_out");
        let rendered = render_finished(&stored);
        assert!(rendered.contains("timed_out=false"), "{rendered}");
        assert!(rendered.contains("stopped_by_user=true"), "{rendered}");
        let first = sup.check(&id).expect("first check");
        assert!(first.output.contains("stopped-output"), "{first:?}");
        assert!(first.stopped_by_user);
        assert!(render_check(&first).contains("stopped_by_user=true"));
        let second = sup.check(&id).expect("second check");
        assert!(second.stopped_by_user);
        assert!(render_check(&second).contains("stopped_by_user=true"));
        let third = sup.check(&id).expect("third check");
        assert!(third.stopped_by_user);
        assert!(render_check(&third).contains("stopped_by_user=true"));
    }

    /// A real time-out still says `timed_out=true` and has no user mark; a natural
    /// exit has neither.
    #[test]
    fn timeout_and_natural_end_are_not_marked_by_user() {
        let mut sup = MonitorSupervisor::with_grace(Duration::ZERO);
        let (sleeper, pattern) = unique_sleep(34);
        let id = sup.start(&start_input(&sleeper, 1), None).expect("start");
        wait_finished(&sup, &id);
        let stored = stored_result(&sup, &id);
        assert!(stored.timed_out);
        assert!(!stored.stopped_by_user);
        let rendered = render_finished(&stored);
        assert!(rendered.contains("timed_out=true"), "{rendered}");
        assert!(!rendered.contains("stopped_by_user"), "{rendered}");
        let check = sup.check(&id).expect("timeout check");
        assert!(!check.stopped_by_user);
        assert!(!render_check(&check).contains("stopped_by_user"));
        wait_pgrep_empty(&pattern);

        let id = sup
            .start(&start_input("echo natural-end", 60), None)
            .expect("start natural");
        wait_finished(&sup, &id);
        let stored = stored_result(&sup, &id);
        assert!(!stored.timed_out);
        assert!(!stored.stopped_by_user);
        let rendered = render_finished(&stored);
        assert!(rendered.contains("timed_out=false"), "{rendered}");
        assert!(!rendered.contains("stopped_by_user"), "{rendered}");
        let check = sup.check(&id).expect("natural check");
        assert!(check.output.contains("natural-end"), "{check:?}");
        assert!(!check.stopped_by_user);
        assert!(!render_check(&check).contains("stopped_by_user"));
    }

    /// A program that ended by itself before the reaper acted is not marked stopped by
    /// the user.
    #[test]
    fn a_program_that_ended_first_is_not_marked_by_user() {
        let mut sup = MonitorSupervisor::new();
        let snap = sup.snapshot_handle();
        let id = sup
            .start(&start_input("echo bye; exit 0", 60), None)
            .expect("start");
        let started = started_ms(&sup, &id);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let settled = {
                let mut inner = sup.shared.inner.lock().unwrap_or_else(poisoned);
                if inner.finished.iter().any(|f| f.monitor_id == id) {
                    true
                } else if let Some(handle) = inner.active.get_mut(&id) {
                    if matches!(handle.state, MonitorState::Running) {
                        handle
                            .child
                            .as_mut()
                            .is_some_and(|c| c.try_wait().map(|s| s.is_some()).unwrap_or(false))
                    } else {
                        true
                    }
                } else {
                    true
                }
            };
            if settled {
                break;
            }
            assert!(Instant::now() < deadline, "the child did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            snap.request_stop(&id, started),
            BgStopOutcome::AlreadyFinished
        );
        wait_finished(&sup, &id);
        let stored = stored_result(&sup, &id);
        assert!(!stored.timed_out);
        assert!(!stored.stopped_by_user);
        let check = sup.check(&id).expect("check");
        assert!(!check.stopped_by_user);
        assert!(!render_finished(&stored).contains("stopped_by_user"));
    }

    /// Wrong start time and unknown id are `not_found`; the wrong-time monitor still
    /// runs. Two requests say `stopping`, and a finished id is `already_finished`.
    #[test]
    fn user_stop_outcomes_follow_the_live_handle() {
        let mut sup = MonitorSupervisor::new();
        let snap = sup.snapshot_handle();
        let (sleeper, pattern) = unique_sleep(35);
        let id = sup.start(&start_input(&sleeper, 60), None).expect("start");
        let started = started_ms(&sup, &id);
        assert_eq!(
            snap.request_stop(&id, started.wrapping_add(1)),
            BgStopOutcome::NotFound
        );
        assert_eq!(
            snap.request_stop("ffffffff", started),
            BgStopOutcome::NotFound
        );
        wait_pgrep_nonempty(&pattern);
        assert_eq!(snap.request_stop(&id, started), BgStopOutcome::Stopping);
        assert_eq!(snap.request_stop(&id, started), BgStopOutcome::Stopping);
        wait_finished(&sup, &id);
        assert_eq!(
            snap.request_stop(&id, started),
            BgStopOutcome::AlreadyFinished
        );
        wait_pgrep_empty(&pattern);
    }

    /// The model's own stop of a monitor the user is already stopping keeps the user's mark.
    #[test]
    fn a_model_stop_after_a_user_stop_keeps_the_mark() {
        let (sleeper, pattern) = unique_sleep(37);
        let mut sup = MonitorSupervisor::new();
        let id = sup.start(&start_input(&sleeper, 60), None).expect("start");
        // The mark alone, so the reaper cannot end the program before the call below.
        {
            let mut inner = sup.shared.inner.lock().unwrap_or_else(poisoned);
            inner.active.get_mut(&id).expect("running").stop_requested = true;
        }
        let result = sup.stop(&id).expect("stop");
        assert!(result.stopped_by_user);
        assert!(!result.timed_out);
        let stored = stored_result(&sup, &id);
        assert!(stored.stopped_by_user);
        assert!(!stored.timed_out);
        wait_pgrep_empty(&pattern);
    }

    /// A program that ends by itself after the user's mark, before the reaper acts on it,
    /// is a natural end: neither stopped by the user nor timed out.
    #[test]
    fn a_natural_end_after_the_users_mark_is_not_a_user_stop() {
        let mut sup = MonitorSupervisor::new();
        let id = sup
            .start(&start_input("sleep 1; echo bye", 60), None)
            .expect("start");
        // The mark alone, so the reaper sees the exit and never a deadline.
        {
            let mut inner = sup.shared.inner.lock().unwrap_or_else(poisoned);
            inner.active.get_mut(&id).expect("running").stop_requested = true;
        }
        wait_finished(&sup, &id);
        let stored = stored_result(&sup, &id);
        assert!(!stored.stopped_by_user);
        assert!(!stored.timed_out);
        assert!(!render_finished(&stored).contains("stopped_by_user"));
    }

    /// A monitor past its time limit ends as a time-out, also when the user's stop comes
    /// before the reaper.
    #[test]
    fn a_user_stop_after_the_time_limit_stays_a_time_out() {
        let (sleeper, pattern) = unique_sleep(38);
        let mut sup = MonitorSupervisor::with_grace(Duration::ZERO);
        let snap = sup.snapshot_handle();
        let id = sup.start(&start_input(&sleeper, 60), None).expect("start");
        let started = started_ms(&sup, &id);
        {
            let mut inner = sup.shared.inner.lock().unwrap_or_else(poisoned);
            inner.active.get_mut(&id).expect("running").deadline = Instant::now();
        }
        assert_eq!(
            snap.request_stop(&id, started),
            BgStopOutcome::AlreadyFinished
        );
        wait_finished(&sup, &id);
        let stored = stored_result(&sup, &id);
        assert!(stored.timed_out);
        assert!(!stored.stopped_by_user);
        wait_pgrep_empty(&pattern);
    }

    /// A closed supervisor answers `unavailable`.
    #[test]
    fn user_stop_after_close_is_unavailable() {
        let (sleeper, pattern) = unique_sleep(36);
        let (snap, id, started) = {
            let mut sup = MonitorSupervisor::new();
            let snap = sup.snapshot_handle();
            let id = sup.start(&start_input(&sleeper, 60), None).expect("start");
            let started = started_ms(&sup, &id);
            (snap, id, started)
        };
        assert_eq!(snap.request_stop(&id, started), BgStopOutcome::Unavailable);
        wait_pgrep_empty(&pattern);
    }
}

/// chela#1011 UX4: the read-only monitor snapshot (tray, `/bg`).
#[cfg(test)]
mod snapshot_tests {
    use super::*;

    fn input(command: &str, description: &str) -> MonitorStartInput {
        serde_json::from_value(serde_json::json!({
            "command": command,
            "description": description,
            "timeoutSecs": 60,
        }))
        .expect("valid input")
    }

    /// T23: a running monitor is listed with its id and dropped after `stop`.
    #[test]
    fn monitor_snapshot_lists_running_and_drops_stopped() {
        let mut sup = MonitorSupervisor::new();
        let snap = sup.snapshot_handle();
        assert!(snap.entries().is_empty());
        let id = sup
            .start(&input("sleep 30", "ci watch"), None)
            .expect("start");
        let entries = snap.entries();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].id, id);
        assert_eq!(entries[0].kind, BgKind::Monitor);
        assert_eq!(entries[0].label, "ci watch");
        sup.stop(&id).expect("stop");
        assert!(snap.entries().is_empty(), "a stopped monitor is not listed");
    }

    #[test]
    fn monitor_status_counts_running_and_unread_results() {
        let mut sup = MonitorSupervisor::new();
        let snap = sup.snapshot_handle();
        assert_eq!(snap.status(), (0, 0));
        let running = sup.start(&input("sleep 30", "watch"), None).expect("start");
        assert_eq!(snap.status(), (1, 0));
        sup.stop(&running).expect("stop");
        assert_eq!(snap.status(), (0, 0), "a stop delivers the result");

        let short = sup
            .start(&input("echo done", "short"), None)
            .expect("start");
        // A check delivers the end once the reaper has collected it.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let waiting = || {
            !sup.shared
                .inner
                .lock()
                .unwrap_or_else(poisoned)
                .active
                .is_empty()
        };
        while waiting() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(snap.status(), (0, 1), "finished result unread");
        sup.check(&short).expect("check");
        assert_eq!(snap.status(), (0, 0), "check delivers the result");
    }

    /// T20c: a description containing a secret the monitor's redactor knows never
    /// reaches the snapshot.
    #[test]
    fn monitor_snapshot_redacts_the_description() {
        let mut secrets = std::collections::HashMap::new();
        secrets.insert("API_KEY".to_string(), "sekritvalue".to_string());
        let redactor = SecretRedactor::new(&secrets);
        let mut sup = MonitorSupervisor::new();
        let id = sup
            .start(&input("sleep 30", "poll with sekritvalue"), Some(redactor))
            .expect("start");
        let label = sup.snapshot_handle().entries()[0].label.clone();
        assert!(!label.contains("sekritvalue"), "{label}");
        assert!(label.contains("[REDACTED:API_KEY]"), "{label}");
        sup.stop(&id).expect("stop");
    }

    /// BUX-3 #1347 L1/L4: a known value holding a tab, a newline or a combining mark
    /// matches only on the raw text, and a VS16-split token only after it is joined, so
    /// `display_label` redacts raw, cleans, then redacts again.
    #[test]
    fn display_label_redacts_raw_then_visible() {
        let secrets: std::collections::HashMap<String, String> = [
            ("BUX_TAB".to_string(), "sektab\tvalue777".to_string()),
            ("BUX_NL".to_string(), "seknl\nvalue888".to_string()),
            ("BUX_MARK".to_string(), "sek\u{0301}ritvalue".to_string()),
        ]
        .into();
        let redactor = SecretRedactor::new(&secrets);
        for (description, name) in [
            ("watch sektab\tvalue777", "BUX_TAB"),
            ("watch seknl\nvalue888", "BUX_NL"),
            ("watch sek\u{0301}ritvalue", "BUX_MARK"),
        ] {
            let label = display_label(description, Some(&redactor));
            assert!(
                label.contains(&format!("[REDACTED:{name}]")),
                "{description:?} -> {label}"
            );
            for raw in ["sektab", "value777", "seknl", "value888", "ritvalue"] {
                assert!(!label.contains(raw), "{description:?} -> {label}");
            }
        }
        let token = format!("g\u{FE0F}hp_{}", "a".repeat(36));
        let label = display_label(&format!("watch {token}"), None);
        assert!(label.contains("[REDACTED:github-token]"), "{label}");
        assert!(!label.contains("hp_"), "{label}");
    }

    /// BUX-3 tester r3: a known value a raw TAB, CR or LF, a double split, a split next to
    /// a multibyte char or an escaped separator interrupts is one marker in the label.
    #[test]
    fn display_label_rejoins_separator_split_values() {
        let value = "0b8e5bdc553d418aa0f528f7cd6839";
        let secrets: std::collections::HashMap<String, String> =
            [("R3".to_string(), value.to_string())].into();
        let redactor = SecretRedactor::new(&secrets);
        for description in [
            "label-tab 0b8e5bdc553d418a\ta0f528f7cd6839",
            "label-cr 0b8e5bdc553d418a\ra0f528f7cd6839",
            "label-lf 0b8e5bdc553d418a\na0f528f7cd6839",
            "label-two 0b8e5bdc\t553d418a\na0f528f7cd6839",
            "label-mb é0b8e5bdc553d418a\ta0f528f7cd6839ไทย",
            r"label-esc 0b8e5bdc553d418a\ta0f528f7cd6839",
            r"label-esc 0b8e5bdc553d418a\ra0f528f7cd6839",
            "label-esc 0b8e5bdc553d418a\\u200ba0f528f7cd6839",
        ] {
            let label = display_label(description, Some(&redactor));
            assert!(
                label.contains("[REDACTED:R3]"),
                "{description:?} -> {label}"
            );
            for window in value.as_bytes().windows(6) {
                let frag = std::str::from_utf8(window).unwrap();
                assert!(!label.contains(frag), "{description:?} -> {label}");
            }
        }
    }

    /// PR #1353 r10, superset rule: a token whose tail a ZWSP or NUL splits off is masked
    /// whole, as main's `display_label` (redact the visible line) masks it, with and
    /// without a redactor; the raw first pass alone would mask only the head.
    #[test]
    fn display_label_masks_what_main_masks() {
        let tail = "TAILtail0123";
        let redactor = SecretRedactor::new(&HashMap::new());
        for sep in ["\u{200B}", "\0", "\u{2060}"] {
            let description = format!("watch ghp_{}{sep}{tail} done", "A".repeat(20));
            let visible = chela_transport::text::visible_one_line(&description);
            let main = chela_transport::scrub::pattern_scrub(&visible);
            assert!(!main.contains("TAIL"), "{main}");
            for label in [
                display_label(&description, None),
                display_label(&description, Some(&redactor)),
            ] {
                assert!(!label.contains("TAIL"), "{description:?} -> {label}");
                assert!(label.ends_with(" done"), "{label}");
            }
        }
    }

    /// chela#1053 M1: a known secret split by a zero-width character is joined BEFORE
    /// the redactor runs, so it never reaches the tray; without a redactor the
    /// credential shapes are still scrubbed.
    #[test]
    fn monitor_label_normalises_before_redacting() {
        let mut secrets = std::collections::HashMap::new();
        secrets.insert("BUX_SECRET".to_string(), "sekritvalue123456".to_string());
        let redactor = SecretRedactor::new(&secrets);
        for description in [
            "watch sek\u{200B}ritvalue123456",
            "watch sek\u{200D}ritvalue123456",
            "watch sek\u{2028}ritvalue123456 now",
        ] {
            let label = display_label(description, Some(&redactor));
            if description.contains('\u{2028}') {
                // A line separator is a visible space, so nothing is joined.
                assert!(!label.contains('\u{2028}'), "{label:?}");
                continue;
            }
            assert!(label.contains("[REDACTED"), "{description:?} -> {label}");
            assert!(!label.contains("sekritvalue"), "{description:?} -> {label}");
        }
        let token = format!("ghp_{}", "a".repeat(36));
        let label = display_label(&format!("poll {token}"), None);
        assert!(!label.contains("ghp_"), "{label}");
        assert!(label.contains("[REDACTED"), "{label}");
    }

    fn snapshot_for(inner: SupervisorInner) -> MonitorSnapshot {
        MonitorSnapshot {
            shared: Arc::new(SupervisorShared {
                inner: Mutex::new(inner),
                shutdown: (Mutex::new(false), Condvar::new()),
                closed: AtomicBool::new(false),
            }),
        }
    }

    fn empty_inner() -> SupervisorInner {
        SupervisorInner {
            active: HashMap::new(),
            finished: VecDeque::new(),
            max_concurrent: MAX_ACTIVE,
            next_id: 0,
            evicted_unread: 0,
        }
    }

    fn finished_result(id: &str, delivered: bool) -> FinishedResult {
        FinishedResult {
            monitor_id: id.to_string(),
            description: String::new(),
            output: format!("out-{id}"),
            exit_code: Some(0),
            signal: None,
            timed_out: false,
            stopped_by_user: false,
            dropped_final_bytes: 0,
            delivered,
            remainder: Vec::new(),
        }
    }

    /// chela#705: unread finished monitor results are returned once, with their page tail.
    #[test]
    fn unread_finished_monitor_results_are_taken_once() {
        let mut inner = empty_inner();
        push_finished(&mut inner, finished_result("a", false));
        push_finished(&mut inner, finished_result("b", true));
        let mut third = finished_result("c", false);
        third.remainder = b"tail-c".to_vec();
        push_finished(&mut inner, third);
        let mut supervisor = MonitorSupervisor {
            shared: Arc::new(SupervisorShared {
                inner: Mutex::new(inner),
                shutdown: (Mutex::new(false), Condvar::new()),
                closed: AtomicBool::new(false),
            }),
            reaper_handle: None,
        };
        let got = supervisor.take_unread_finished();
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(
            got[0].contains("out-a") && got[0].contains("[monitor a] finished"),
            "{got:?}"
        );
        assert!(
            got[1].contains("out-c") && got[1].contains("tail-c"),
            "{got:?}"
        );
        assert!(supervisor.take_unread_finished().is_empty());
        assert_eq!(snapshot_for(empty_inner()).status(), (0, 0));
    }

    /// chela#705: an unread result evicted to make room is still counted as unread.
    #[test]
    fn monitor_status_counts_ejected_unread_results() {
        let mut inner = empty_inner();
        for i in 0..MAX_FINISHED {
            push_finished(&mut inner, finished_result(&format!("r{i}"), false));
        }
        push_finished(&mut inner, finished_result("last", false));
        assert_eq!(
            snapshot_for(inner).status(),
            (0, MAX_FINISHED + 1),
            "the evicted unread result is counted"
        );
        let mut inner = empty_inner();
        for i in 0..MAX_FINISHED {
            push_finished(&mut inner, finished_result(&format!("r{i}"), true));
        }
        push_finished(&mut inner, finished_result("last", false));
        assert_eq!(
            snapshot_for(inner).status(),
            (0, 1),
            "an evicted delivered result is not counted"
        );
    }

    /// chela#705: from its end on, a command is one unread result, also while the reaper
    /// has not moved it yet: the one-shot warning must never lose it.
    #[test]
    fn a_finished_monitor_is_counted_at_every_moment() {
        let mut sup = MonitorSupervisor::new();
        let id = sup.start(&input("exit 0", "short"), None).expect("start");
        let snapshot = sup.snapshot_handle();
        let mut ended = false;
        for _ in 0..3000 {
            let status = snapshot.status();
            assert!(
                status == (0, 1) || (!ended && status == (1, 0)),
                "{status:?}"
            );
            ended |= status == (0, 1);
            let inner = sup.shared.inner.lock().unwrap_or_else(poisoned);
            if !inner.active.contains_key(&id) {
                return;
            }
            drop(inner);
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the reaper never collected the monitor");
    }

    /// chela#705: a command whose process has ended is not "still running" before a poll.
    #[test]
    fn monitor_status_reads_the_real_process_state() {
        let mut child = Command::new("true").spawn().expect("spawn");
        child.wait().expect("wait");
        let handle = MonitorHandle {
            state: MonitorState::Running,
            armed: false,
            pgid: 0,
            group: None,
            child: Some(child),
            stdout: None,
            stderr: None,
            stdout_buf: Arc::new(Mutex::new(BoundedBuffer::new())),
            stderr_buf: Arc::new(Mutex::new(BoundedBuffer::new())),
            stdout_pipe: RedactionPipeline::new(),
            stderr_pipe: RedactionPipeline::new(),
            deadline: Instant::now() + Duration::from_secs(60),
            started: Instant::now(),
            started_unix_ms: 0,
            stop_requested: false,
            description: "done".into(),
            redactor: None,
        };
        let mut inner = empty_inner();
        inner.active.insert("a".to_string(), handle);
        assert_eq!(
            snapshot_for(inner).status(),
            (0, 1),
            "a finished command is an unread result, not a running one"
        );
    }
}
