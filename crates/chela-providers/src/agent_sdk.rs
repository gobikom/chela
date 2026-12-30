//! Agent SDK subprocess provider for Claude Code subscription auth.
//!
//! When the model name starts with `agent/`, the HTTP path to api.anthropic.com is
//! bypassed. Instead, the `claude` binary is spawned with `--input-format stream-json`
//! and `--output-format stream-json`, and the initialize → user-message → stream
//! protocol is followed to produce `Vec<AssistantEvent>`.
//!
//! This lets chela work with Claude Code subscription tokens (which only work through
//! the Claude Code CLI infrastructure) rather than raw Anthropic API keys.

use chela_context::{ContentBlock, ConversationMessage};
use chela_kernel::conversation::AgentLiveEvent;
use chela_kernel::{AssistantEvent, LiveSink, NoLiveSink, RuntimeError, TokenUsage};
use serde_json::{json, Value};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::time::Instant;

use crate::process_group::TrackedGroup;

/// Scrub credential shapes, strip C0/C1 and Unicode bidi/invisible format characters, and
/// scrub again (one line, via `chela_transport::scrub::scrub_one_line`) before writing
/// subprocess-derived strings to the operator's terminal. Prevents token leaks (chela#1014
/// addendum E), OSC-52 clipboard writes, ANSI display spoofing, and Trojan-Source bidi
/// tricks. The scrub sees the whole line before the 512-char cut. Always appends a newline
/// so truncated lines don't merge with the next.
fn sanitize_diag(s: &str) -> String {
    let mut out: String = chela_transport::scrub::scrub_one_line(s.trim_end_matches('\n'))
        .chars()
        .take(512)
        .collect();
    out.push('\n');
    out
}

/// Finish registration, reaping a child refused during shutdown.
async fn register_group(
    child: &mut tokio::process::Child,
    registered: std::io::Result<Option<TrackedGroup>>,
) -> std::io::Result<Option<TrackedGroup>> {
    match registered {
        Ok(group) => Ok(group),
        Err(refused) => {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(crate::process_group::REAP_GRACE, child.wait()).await;
            Err(refused)
        }
    }
}

/// chela#446: run `fut` under the startup `deadline` (`None` = unbounded, the turn loop).
async fn within<T>(
    deadline: Option<Instant>,
    what: &str,
    fut: impl std::future::Future<Output = T>,
) -> Result<T, RuntimeError> {
    let Some(deadline) = deadline else {
        return Ok(fut.await);
    };
    tokio::time::timeout_at(deadline, fut)
        .await
        .map_err(|_| RuntimeError::new(format!("agent_sdk: startup deadline exceeded ({what})")))
}

/// chela#446: the whole `agent/` init handshake (reads, writes, EOF drain) gets this long.
///
/// chela#450: it is ONE fixed budget for the whole handshake, not a timer per read, and it
/// has no environment override (a decision, not an omission: a new variable would have to
/// join `INHERITED_CHILD_ENV` and the kernel source scans). A healthy cold start that needs
/// more than 30 s in total (many MCP servers to connect) fails as a transient startup
/// error and the next turn spawns afresh; tests shorten it with `with_startup_deadline`.
const STARTUP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// chela#450: how long a child that has closed stdout may take to exit before it is killed
/// (the one-shot path used to wait for it without a bound).
const EOF_EXIT_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// chela#450: the stdout/exit drain `fail_startup` allows a startup that failed without the
/// child closing stdout (a bad `initialize` response, a read error): the child is most
/// likely alive, so the full startup budget would only delay the error.
const FAILED_INIT_DRAIN: std::time::Duration = std::time::Duration::from_secs(2);

/// Every `claude` chela starts loads only the user's own settings: the work folder's
/// `.claude/settings*.json` can name commands (`apiKeyHelper`) that run with no trust prompt.
pub(crate) const USER_SETTINGS_ONLY: [&str; 2] = ["--setting-sources", "user"];

/// A `claude` without that flag exits at once; chela never retries without it.
const TOO_OLD: &str = "agent_sdk: this claude does not know --setting-sources, which chela \
                       needs to keep the work folder's settings out; update Claude Code";

/// chela#450: wait for the leader after its stdout closed, at most [`EOF_EXIT_GRACE`]; a
/// child that outlives it is killed (its group too, when it has one) and reaped.
async fn wait_after_eof(
    child: &mut tokio::process::Child,
    group: Option<&TrackedGroup>,
) -> Result<std::process::ExitStatus, RuntimeError> {
    match tokio::time::timeout(EOF_EXIT_GRACE, child.wait()).await {
        Ok(status) => {
            status.map_err(|e| RuntimeError::new(format!("agent_sdk: wait after EOF: {e}")))
        }
        Err(_) => {
            kill_tree(child, group).await;
            Err(RuntimeError::new(
                "agent_sdk: claude closed stdout but did not exit; killed",
            ))
        }
    }
}

/// chela#450: kill the child and, when it has its own process group, the whole group, then
/// reap the leader (bounded).
async fn kill_tree(child: &mut tokio::process::Child, group: Option<&TrackedGroup>) {
    #[cfg(unix)]
    if let Some(group) = group {
        crate::process_group::signal(group.pgid(), libc::SIGKILL);
    }
    #[cfg(not(unix))]
    let _ = group;
    let _ = child.start_kill();
    let _ = tokio::time::timeout(crate::process_group::REAP_GRACE, child.wait()).await;
}

/// chela#1014 addendum E: drain the subprocess's stderr line by line — each line decoded
/// lossily, so one invalid UTF-8 line neither ends the drain nor drops the next line —
/// noting an auth signal and echoing the line through [`StderrLines`] (a multi-line private
/// key withheld, every other line through [`sanitize_diag`]).
async fn drain_stderr(
    stderr: impl tokio::io::AsyncRead + Unpin,
    flag: Arc<AtomicBool>,
    too_old: Arc<AtomicBool>,
) {
    let mut reader = BufReader::new(stderr);
    let mut buf = Vec::new();
    let mut lines = StderrLines::default();
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf).await {
            Ok(0) => break,
            Ok(_) => {
                let line = String::from_utf8_lossy(&buf);
                if is_auth_signal(&line) {
                    flag.store(true, Ordering::Release);
                }
                if line.contains("unknown option '--setting-sources'") {
                    too_old.store(true, Ordering::Release);
                }
                for out in lines.line(&line) {
                    // A checked write: `eprint!` panics on EPIPE/ENOSPC, which would end this
                    // task and let the child block on a full pipe. Keep draining either way.
                    let _lost = chela_kernel::compact::write_warning_best_effort(
                        &mut chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                        &out,
                    );
                }
            }
            Err(e) => {
                let _lost = chela_kernel::compact::write_warning_best_effort(
                    &mut chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                    &format!("[agent_sdk] stderr drain error: {e}\n"),
                );
                break;
            }
        }
    }
    if let Some(out) = lines.finish() {
        let _lost = chela_kernel::compact::write_warning_best_effort(
            &mut chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
            &out,
        );
    }
}

/// The lines [`drain_stderr`] prints for the subprocess's stderr, one raw line at a time.
/// B11 r2 (N2): a private key opened on one line and continued on the next is withheld —
/// its body lines and END line are not printed, one summary line stands for them. The run
/// ends at the END line, at the first line that is not key body (printed as usual), or at
/// the end of the stream.
#[derive(Default)]
struct StderrLines {
    /// `Some(n)` inside a key, `n` lines withheld so far.
    withheld: Option<usize>,
    /// chela#1132: the cap was reached and its notice printed. The run stays open (saturated,
    /// no longer counted) so the key's tail is still withheld; only END or a non-key line ends it.
    capped: bool,
}

impl StderrLines {
    fn line(&mut self, raw: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(n) = self.withheld {
            let end = key_marker(raw, "END").is_some();
            if !end && is_prose_word(raw) {
                out.push(format!("[claude] {}", sanitize_diag(raw)));
                return out;
            }
            if end || is_key_body(raw) || is_base64_dense(raw) {
                if !self.capped {
                    self.withheld = Some(n + 1);
                }
                if end {
                    out.extend(self.finish());
                } else if !self.capped && n + 1 >= KEY_RUN_LINE_CAP {
                    // chela#1132: stop counting and say so ONCE (count only); every further
                    // key-like line stays withheld without a line of its own.
                    self.capped = true;
                    out.push(format!(
                        "[claude] [REDACTED:private-key] (line cap {KEY_RUN_LINE_CAP} reached; \
                         further key lines withheld)\n"
                    ));
                }
                return out;
            }
            out.extend(self.finish());
        }
        if let Some(end) = key_marker(raw, "BEGIN") {
            if key_marker(&raw[end..], "END").is_none() {
                self.withheld = Some(0);
            }
        }
        out.push(format!("[claude] {}", sanitize_diag(raw)));
        out
    }

    fn finish(&mut self) -> Option<String> {
        if std::mem::take(&mut self.capped) {
            self.withheld = None;
            return None; // the cap notice already stood for this run
        }
        self.withheld
            .take()
            .map(|n| format!("[claude] [REDACTED:private-key] ({n} lines withheld)\n"))
    }
}

/// chela#1132: the most lines one key run counts before its cap notice. Past it the run stays
/// open and uncounted, so the tail of a long or END-less key is still withheld.
const KEY_RUN_LINE_CAP: usize = 64;

/// chela#1132: a line this long and at least 90% base64 alphabet is key material even if one
/// stray character keeps it from being pure body. Trade-off: a long hash, URL or JWT that
/// appears inside a run is withheld too.
const BASE64_DENSE_MIN_LEN: usize = 40;

/// B37 (#1075): the one-word diagnostics the subprocess prints right after a key body. Such a
/// line is printed WITHOUT ending the withheld run (body lines after it stay withheld), so
/// a narrow-folded key cannot reopen the stream by chance. Exact match, case-insensitive; no
/// shape heuristic. Trade-off: a key body line that happens to spell one of these words
/// prints (a few characters of key); every other line keeps the old behaviour, so a short
/// all-lowercase key tail such as `abcd` stays withheld.
const PROSE_WORDS: [&str; 10] = [
    "error", "done", "failed", "ok", "warning", "fatal", "killed", "aborted", "timeout", "eof",
];

fn is_prose_word(line: &str) -> bool {
    let t = line.trim();
    PROSE_WORDS.iter().any(|w| t.eq_ignore_ascii_case(w))
}

/// The end of the first `-----<kind> … PRIVATE KEY[ BLOCK]-----` marker in `line`.
fn key_marker(line: &str, kind: &str) -> Option<usize> {
    let open = format!("-----{kind} ");
    let mut from = 0;
    while let Some(at) = line[from..].find(&open) {
        let label_start = from + at + open.len();
        let rest = &line[label_start..];
        if let Some(close) = rest.find("-----") {
            let label = &rest[..close];
            if (label.ends_with("PRIVATE KEY") || label.ends_with("PRIVATE KEY BLOCK"))
                && label.chars().all(|c| c.is_ascii_uppercase() || c == ' ')
            {
                return Some(label_start + close + 5);
            }
        }
        from = label_start;
    }
    None
}

/// chela#1132: at least [`BASE64_DENSE_MIN_LEN`] chars, at least 90% of them base64 alphabet.
fn is_base64_dense(line: &str) -> bool {
    let t = line.trim();
    let total = t.chars().count();
    let b64 = t
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        .count();
    total >= BASE64_DENSE_MIN_LEN && b64 * 10 >= total * 9
}

/// A line inside a key: empty, base64 only, or an armor header.
fn is_key_body(line: &str) -> bool {
    let t = line.trim();
    t.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        || ["Proc-Type:", "DEK-Info:", "Version:", "Comment:"]
            .iter()
            .any(|h| t.starts_with(h))
}

/// chela#1014 addendum E: the subprocess-supplied `control_request` subtype, scrubbed onto
/// one control-free line for the operator's stderr.
fn unsupported_subtype_line(subtype: &str) -> String {
    format!(
        "[agent_sdk] unsupported control_request subtype: {} — sending error",
        chela_transport::scrub::scrub_one_line(subtype)
    )
}

/// chela#1126: the warning for a stream that ended without a result event.
fn no_result_warning(collected: usize) -> AssistantEvent {
    AssistantEvent::ProviderWarning(format!(
        "claude exited without result event \u{2014} synthesizing MessageStop \
         (events collected: {collected}); response may be truncated"
    ))
}

/// Env vars that must not be inherited by the subprocess.
///
/// Mirrors the scrub-list in `chela-tools/src/bash.rs` (PR #20 review F5).
/// Uses a prefix scan for `ANTHROPIC_` and `CHELA_` so that future secrets in
/// those namespaces are covered automatically.
pub(crate) fn credential_env_keys_to_scrub() -> Vec<std::ffi::OsString> {
    // NODE_OPTIONS / NODE_EXTRA_CA_CERTS: claude is a Node program; NODE_OPTIONS
    // can inject arbitrary JS before argv parsing, defeating all isolation flags.
    // CLAUDE_ prefix: covers all CLAUDE_* vars; CLAUDE_CODE_ENTRYPOINT is set
    // after this loop (ordering trap — setting it before would remove it).
    // The shared credential list (provider API keys included, chela#1288 F6): `claude` signs
    // in from its own credential store (`ANTHROPIC_*` is scrubbed below), so it needs none.
    const EXTRA: [&str; 2] = ["NODE_OPTIONS", "NODE_EXTRA_CA_CERTS"];
    const PREFIXES: [&str; 3] = ["ANTHROPIC_", "CHELA_", "CLAUDE_"];
    std::env::vars_os()
        .map(|(key, _)| key)
        .filter(|key| {
            let name = key.to_string_lossy();
            chela_policy::child_env::CREDENTIAL_ENV_KEYS.contains(&name.as_ref())
                || EXTRA.contains(&name.as_ref())
                || PREFIXES.iter().any(|pfx| name.starts_with(pfx))
        })
        .collect()
}

/// Whether a subprocess message indicates an authentication/authorization failure.
///
/// Checked against error-event messages and stderr lines from the `claude` subprocess.
/// The patterns cover Anthropic API errors (401/403, `authentication_error`,
/// `permission_error`) and Claude CLI diagnostics (`login required`, `API key`).
///
/// Case-insensitive. Deliberately conservative: a false negative exits 1 instead of 3,
/// which is wrong but survivable. A false positive exits 3 for a non-auth failure,
/// which sends an operator down the wrong remediation path.
fn is_auth_signal(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("authentication_error")
        || lower.contains("permission_error")
        || lower.contains("api key")
        || lower.contains("api_key")
        || lower.contains("login required")
        || lower.contains("not authenticated")
        || lower.contains("not logged in")
        || (lower.contains("expired") && lower.contains("token"))
}

/// R17: a `<synthetic>` message's text, kept for a clean-EOF rejection: every piece, up to
/// a bound; `auth` once any piece (or the text so far) reads as an auth failure. A `block`
/// (an `assistant` text block) is set apart by a space; a streamed delta continues the text.
/// chela#1004: the bound is on the total, separators included: past it the oldest text goes
/// (cut on a char boundary), so the last message is kept. A block repeating the deltas
/// streamed since the last block is not added twice (B6a R1: only those, never any earlier
/// text). `recent` keeps the last pieces' tail, so an auth phrase split across two pieces
/// is still matched.
#[derive(Default)]
struct SyntheticText {
    text: String,
    recent: String,
    auth: bool,
    /// Deltas since the last block, their first `SYNTHETIC_TEXT_CAP` bytes. chela#1017: a
    /// block counts as a repeat only when these deltas START WITH it — a capped prefix
    /// never matches a longer block, so the block (the latest message) is always kept.
    streamed: String,
}

/// chela#1004: the bound on a `<synthetic>` message's kept text, and on its named tail.
const SYNTHETIC_TEXT_CAP: usize = 4096;
const SYNTHETIC_TAIL_CHARS: usize = 512;

/// The first `max` bytes of `s` at most, cut on a char boundary.
fn head_of(s: &str, max: usize) -> &str {
    let cut = (0..=max.min(s.len()))
        .rev()
        .find(|&i| s.is_char_boundary(i));
    &s[..cut.unwrap_or(0)]
}

impl SyntheticText {
    fn add(&mut self, piece: &str, block: bool) {
        let sep = if block { " " } else { "" };
        self.recent = format!("{}{sep}{piece}", self.recent);
        let keep = self
            .recent
            .char_indices()
            .rev()
            .nth(127)
            .map_or(0, |(i, _)| i);
        self.auth |= is_auth_signal(&self.recent);
        self.recent.drain(..keep);
        if !block {
            let room = SYNTHETIC_TEXT_CAP - self.streamed.len();
            self.streamed.push_str(head_of(piece, room));
        } else {
            let (streamed, piece) = (self.streamed.trim(), piece.trim());
            let repeat = !piece.is_empty() && streamed.starts_with(piece);
            self.streamed = match repeat {
                true => streamed.get(piece.len()..).unwrap_or("").to_string(),
                false => String::new(),
            };
            if repeat {
                return;
            }
        }
        if block && !self.text.is_empty() {
            self.text.push(' ');
        }
        self.text.push_str(piece);
        let over = self.text.len().saturating_sub(SYNTHETIC_TEXT_CAP);
        let over = (over..=self.text.len()).find(|&i| self.text.is_char_boundary(i));
        self.text.drain(..over.unwrap_or(0));
    }

    /// The rejection's text: the sanitized tail, which holds the last message, or a fixed
    /// phrase when nothing printable is left — never an empty name.
    fn describe(&self) -> String {
        // Addendum E: scrubbed whole, before the tail cut, so no token prefix survives.
        let kept: Vec<char> = chela_transport::scrub::scrub_one_line(&self.text)
            .chars()
            .collect();
        let tail: String = kept[kept.len().saturating_sub(SYNTHETIC_TAIL_CHARS)..]
            .iter()
            .collect();
        match tail.trim() {
            "" => "only <synthetic> frames".to_string(),
            tail => tail.to_string(),
        }
    }
}

/// The input side of `usage` — what actually occupies the context window.
fn occupancy_of(usage: TokenUsage) -> u32 {
    usage
        .input_tokens
        .saturating_add(usage.cache_creation_input_tokens)
        .saturating_add(usage.cache_read_input_tokens)
}

#[cfg(test)]
thread_local! {
    /// Counts real `claude` spawns, so a test shows a refusal spawned nothing.
    static CLAUDE_SPAWNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// chela#1178 T4: the pre-spawn gate for both `claude` subprocess sites. Off unix the
/// process tree cannot be supervised, so it refuses BEFORE the spawn rather than run a
/// subprocess nothing can reap. `supported` is a parameter so a test can drive the
/// refusal on Linux.
fn spawn_claude(
    supported: bool,
    cmd: &mut tokio::process::Command,
) -> io::Result<tokio::process::Child> {
    if !supported {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "process-tree supervision is unsupported on this OS",
        ));
    }
    #[cfg(test)]
    CLAUDE_SPAWNS.with(|n| n.set(n.get() + 1));
    chela_policy::child_env::harden_std(cmd.as_std_mut());
    cmd.spawn()
}

fn spawn_grouped_claude(
    cmd: &mut tokio::process::Command,
) -> io::Result<(tokio::process::Child, io::Result<Option<TrackedGroup>>)> {
    use chela_policy::process_registry::{begin_group_spawn, process_tree_supervision_supported};
    #[cfg(unix)]
    // SAFETY: setsid is async-signal-safe and gives the CLI no controlling terminal.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let _spawn = begin_group_spawn()?;
    let child = spawn_claude(process_tree_supervision_supported(), cmd)?;
    let registered = child.id().map(TrackedGroup::new).transpose();
    Ok((child, registered))
}

/// Read one `usage` object off the claude CLI's stream-json wire.
///
/// # Which `usage` object, and why it is not the obvious one
///
/// The stream carries two. Each `assistant` event has `message.usage` for THAT turn;
/// the terminal `result` event has a `usage` that is the whole run's running total.
/// Occupancy must come from the former, and this is measured rather than assumed
/// (chela#108, `--model haiku`, one Bash call so the subprocess took two turns):
///
/// ```text
/// assistant #1  input 10  cache_creation 3614  cache_read 17536
/// assistant #2  input  8  cache_creation  137  cache_read 21150
/// result        input 18  cache_creation 3751  cache_read 38686   <- exactly the sums
/// ```
///
/// The API re-sends the whole conversation every turn, so occupancy is the LATEST
/// turn's input side — 21295 above, not 42455. Feeding the `result` total to
/// `UsageTracker::record` would make `latest_turn` a running total, cross 100% of the
/// window after a handful of subprocess turns regardless of real occupancy, and fire
/// compaction on every turn. That is the mirror image of the bug chela#108 is about,
/// and it is no better.
///
/// COST is the trade this makes: `result.usage` is the honest figure for what the run
/// SPENT, and the last turn under-reports it. Occupancy wins because it drives a
/// control decision while cost drives a report — and today's code reports neither
/// (both cache fields are hardcoded 0, and cache dominates the bill). Tracked
/// separately rather than fixed here; folding a second usage channel into the loop is
/// its own change.
///
/// # `None` when nothing was readable, and why that is not the same as zero
///
/// Returns `None` for `"usage": null`, `{}`, or an object whose every field is missing
/// or unparseable (a float, a string, a negative, an overflow). Zero would be a
/// MEASUREMENT — and a measured zero here means "the context is empty", which sets
/// `latest_turn` to zeros, drives `context_usage_pct()` to 0.0, and silences the
/// compaction trigger for the rest of the run. The run then dies on the provider's own
/// context-length error as an opaque exit 1: the exact outcome exit 4 exists to replace.
/// `None` means "not measured", the caller emits no `Usage` event, and the previous
/// occupancy stands — which is the honest reading of "we could not tell".
fn usage_from_json(usage: &Value) -> Option<TokenUsage> {
    let mut any_readable = false;
    let mut field = |name: &str| match usage
        .get(name)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        Some(value) => {
            any_readable = true;
            value
        }
        None => 0,
    };
    let parsed = TokenUsage {
        input_tokens: field("input_tokens"),
        output_tokens: field("output_tokens"),
        cache_creation_input_tokens: field("cache_creation_input_tokens"),
        cache_read_input_tokens: field("cache_read_input_tokens"),
    };
    any_readable.then_some(parsed)
}

/// Invoke the `claude` CLI as an LLM backend and return assistant events.
///
/// Accepts the full model string including any `agent/` prefix (e.g.
/// `"agent/claude-sonnet-5"`); the prefix is stripped internally before passing
/// the model name to the `claude` binary, so the caller can pass `self.model`
/// directly without pre-processing.
///
/// # Errors
///
/// Returns `RuntimeError` on spawn failure, I/O error, timeout, non-zero child
/// exit, initialization failure, or if claude reports an error event.
///
/// Not on a shipped path (the binary drives [`AgentSession`]; only a test calls this), and it
/// predates the chela#868/#869 per-call counting rules — do not use it for cost.
#[doc(hidden)]
pub async fn stream(
    model: &str,
    system_prompt: Option<&str>,
    messages: &[ConversationMessage],
) -> Result<chela_kernel::StreamOutcome, RuntimeError> {
    let user_text = messages
        .last()
        .map(|msg| {
            msg.blocks
                .iter()
                .filter_map(|b| {
                    if let ContentBlock::Text { text } = b {
                        Some(text.as_str())
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();

    if user_text.is_empty() {
        return Err(RuntimeError::new(
            "agent_sdk: no text content in last message — cannot send empty user turn to claude",
        ));
    }

    let claude_bin = std::env::var("CLAUDE_BIN").unwrap_or_else(|_| "claude".to_string());
    // The SAME constant the two routing decisions use. This was a third independent
    // `"agent/"` literal until chela#103 M4 review round 2: routing on one value and stripping
    // on another would send the subprocess a model name still carrying the prefix.
    let stripped_model = model
        .strip_prefix(crate::AGENT_MODEL_PREFIX)
        .unwrap_or(model);

    let mut cmd = Command::new(&claude_bin);
    cmd.arg("--output-format")
        .arg("stream-json")
        .arg("--input-format")
        .arg("stream-json")
        .arg("--verbose")
        .args(USER_SETTINGS_ONLY)
        // bypassPermissions: let the subprocess execute tools without prompting.
        // Tools are enabled so claude can read/edit/bash autonomously — chela
        // delegates both LLM inference AND tool execution to the subprocess in
        // agent-sdk mode. chela's own tool loop is for the direct-API path only.
        .arg("--permission-mode")
        .arg("bypassPermissions")
        // Suppress MCP servers registered in the workspace config.
        .arg("--strict-mcp-config")
        .arg("--mcp-config")
        .arg(r#"{"mcpServers":{}}"#);

    if let Some(sys) = system_prompt {
        if !sys.is_empty() {
            cmd.arg("--system-prompt").arg(sys);
        }
    }

    if !stripped_model.is_empty() {
        cmd.arg("--model").arg(stripped_model);
    }

    // Prevent nested chela invocations from re-entering this path.
    cmd.env_remove("CLAUDECODE");

    // Scrub credential-bearing vars so they are not readable by any tool or
    // hook the subprocess might invoke. Mirrors bash.rs `harden_env!` scrub
    // (HOME pinning is intentionally omitted — the subprocess needs the real
    // HOME for credential-store discovery).
    for key in credential_env_keys_to_scrub() {
        cmd.env_remove(key);
    }

    // Set CLAUDE_CODE_ENTRYPOINT AFTER the scrub loop: "CLAUDE_" is a scrub
    // prefix (see credential_env_keys_to_scrub), so setting it before the loop
    // would immediately remove it.
    cmd.env("CLAUDE_CODE_ENTRYPOINT", "sdk-llm-provider");

    // Inherit the caller's cwd so the subprocess operates on the same workdir
    // (bench tasks need file access). No --safe-mode, bypassPermissions: unpoliced, so the
    // runtime never calls this (chela#858) — agent/ turns run through PolicyAwareBridge.

    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    // Track the CLI in both session and one-shot mode so a signal sweep can stop it.
    let session = chela_kernel::interrupt::session_token();

    let (mut child, registered) = spawn_grouped_claude(&mut cmd)
        .map_err(|e| RuntimeError::new(format!("agent_sdk: spawn claude: {e}")))?;
    let group = register_group(&mut child, registered)
        .await
        .map_err(|e| RuntimeError::new(format!("agent_sdk: spawn claude: {e}")))?;
    let drive = async {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| RuntimeError::new("agent_sdk: no stdin handle"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RuntimeError::new("agent_sdk: no stdout handle"))?;

        // Drain stderr in a background task so the subprocess never blocks on a full pipe.
        // The flag is shared so the main loop can detect auth failures from stderr when
        // the subprocess exits non-zero without emitting a structured error event (chela#151).
        let stderr_had_auth = Arc::new(AtomicBool::new(false));
        let mut stderr_task = if let Some(stderr) = child.stderr.take() {
            let flag = Arc::clone(&stderr_had_auth);
            Some(tokio::spawn(drain_stderr(stderr, flag, Arc::default())))
        } else {
            None
        };

        let mut reader = BufReader::new(stdout);
        let mut line_buf = String::new();

        // Phase 1: send initialize control request.
        let init_req = json!({
            "type": "control_request",
            "request_id": "req_init",
            "request": { "subtype": "initialize", "hooks": null }
        });
        stdin
            .write_all(init_req.to_string().as_bytes())
            .await
            .map_err(|e| RuntimeError::new(format!("agent_sdk: write initialize: {e}")))?;
        stdin
            .write_all(b"\n")
            .await
            .map_err(|e| RuntimeError::new(format!("agent_sdk: write initialize newline: {e}")))?;

        // Phase 2: wait for control_response (30 s timeout). One-shot, not on a shipped
        // path: a per-read timer here is accepted (chela#450); only `AgentSession` has the
        // whole-handshake deadline.
        loop {
            line_buf.clear();
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                reader.read_line(&mut line_buf),
            )
            .await
            .map_err(|_| RuntimeError::new("agent_sdk: timed out waiting for initialize response"))?
            .map_err(|e| RuntimeError::new(format!("agent_sdk: read initialize: {e}")))?;

            if n == 0 {
                // Subprocess died before answering initialize — the most likely real
                // trigger for an auth failure (bad/expired/revoked token). Wait for
                // the child to exit (closes stderr pipe), then join the drain task
                // so the auth flag reflects all lines. Same pattern as Phase 4 EOF.
                let _ = wait_after_eof(&mut child, group.as_ref()).await;
                if let Some(task) = stderr_task.take() {
                    let _ = tokio::time::timeout(std::time::Duration::from_millis(500), task).await;
                }
                let msg = "agent_sdk: claude exited before initialize response";
                return Err(if stderr_had_auth.load(Ordering::Acquire) {
                    RuntimeError::auth(msg.to_string())
                } else {
                    RuntimeError::new(msg)
                });
            }
            let trimmed = line_buf.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
                chela_transport::feprintln!(
                    "[agent_sdk] skipping non-JSON line during initialize: {}",
                    sanitize_diag(trimmed)
                );
                continue;
            };
            if v.get("type").and_then(Value::as_str) == Some("control_response") {
                let success = v.get("success").and_then(Value::as_bool).unwrap_or(true);
                if !success {
                    let err_msg = v
                        .pointer("/error/message")
                        .and_then(Value::as_str)
                        .unwrap_or("initialization failed");
                    let full_msg = format!("agent_sdk: claude initialize failed: {err_msg}");
                    return Err(if is_auth_signal(err_msg) {
                        RuntimeError::auth(full_msg)
                    } else {
                        RuntimeError::new(full_msg)
                    });
                }
                break;
            }
        }

        // Phase 3: send the user message, then close stdin.
        let user_msg = json!({
            "type": "user",
            "session_id": "",
            "message": { "role": "user", "content": user_text },
            "parent_tool_use_id": null,
        });
        stdin
            .write_all(user_msg.to_string().as_bytes())
            .await
            .map_err(|e| RuntimeError::new(format!("agent_sdk: write user message: {e}")))?;
        stdin
            .write_all(b"\n")
            .await
            .map_err(|e| RuntimeError::new(format!("agent_sdk: write user newline: {e}")))?;
        drop(stdin);

        // Phase 4: stream stdout events until `result` or EOF (300 s timeout per line).
        let mut events: Vec<AssistantEvent> = Vec::new();
        let mut latest_turn_usage: Option<TokenUsage> = None;
        let mut saw_result = false;
        loop {
            line_buf.clear();
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(300),
                reader.read_line(&mut line_buf),
            )
            .await
            .map_err(|_| RuntimeError::new("agent_sdk: stream timeout (300s)"))?
            .map_err(|e| RuntimeError::new(format!("agent_sdk: read stdout: {e}")))?;

            if n == 0 {
                // EOF: check the subprocess exit status. A non-zero exit (auth failure,
                // crash, bad flag) must surface as an error, not a silent empty response.
                let status = wait_after_eof(&mut child, group.as_ref()).await?;
                // Join the stderr drain so the auth flag reflects all lines. The pipe
                // is closed (process exited), so the drain loop terminates promptly.
                // Mirrors HeartbeatGuard's join-before-read pattern (chela-transport).
                if let Some(task) = stderr_task.take() {
                    let _ = tokio::time::timeout(std::time::Duration::from_millis(500), task).await;
                }
                if !status.success() {
                    let msg = format!(
                        "agent_sdk: claude subprocess exited with {} before emitting result event",
                        status
                    );
                    return Err(if stderr_had_auth.load(Ordering::Acquire) {
                        RuntimeError::auth(msg)
                    } else {
                        RuntimeError::new(msg)
                    });
                }
                break;
            }
            let trimmed = line_buf.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
                chela_transport::feprintln!(
                    "[agent_sdk] skipping non-JSON line from claude: {}",
                    sanitize_diag(trimmed)
                );
                continue;
            };

            match v.get("type").and_then(Value::as_str).unwrap_or("") {
                "assistant" => {
                    // Occupancy is read HERE, from the per-turn usage, and NOT from the
                    // `result` event below. See `latest_turn_usage` for the measurement
                    // that settled it.
                    // Assign only when something parsed AND the reading has an input side. A
                    // bare `= Some(usage_from_json(..))` lets a later event erase a good
                    // earlier reading — the same "a later zero overwrites a non-zero" bug
                    // `merge_usage` exists to prevent one crate over, and an all-zero
                    // occupancy is a MEASUREMENT of an empty context: it silences the
                    // compaction trigger for the rest of the run just as effectively as a
                    // fabricated one would. Refusing it keeps the last real reading.
                    if let Some(parsed) = v.pointer("/message/usage").and_then(usage_from_json) {
                        if occupancy_of(parsed) > 0 {
                            latest_turn_usage = Some(parsed);
                        } else if latest_turn_usage.is_some() {
                            eprintln!(
                                "[agent_sdk] warning: an assistant event reported zero input-side \
                             usage — keeping the previous occupancy reading"
                            );
                        } else {
                            // No previous reading to keep, so this is the best available —
                            // but an all-zero input side reads as an empty context and will
                            // silence the compaction trigger until a real reading arrives.
                            eprintln!(
                                "[agent_sdk] warning: the first assistant event reported zero \
                             input-side usage — occupancy will read 0% until a later turn \
                             reports one"
                            );
                            latest_turn_usage = Some(parsed);
                        }
                    }
                    let Some(blocks) = v.pointer("/message/content").and_then(Value::as_array)
                    else {
                        eprintln!(
                            "[agent_sdk] warning: assistant event has no readable \
                         content array — skipping"
                        );
                        continue;
                    };
                    for block in blocks {
                        match block.get("type").and_then(Value::as_str) {
                            Some("text") => {
                                if let Some(text) = block.get("text").and_then(Value::as_str) {
                                    if !text.is_empty() {
                                        events.push(AssistantEvent::TextDelta(text.to_string()));
                                    }
                                }
                            }
                            Some("tool_use") => {
                                if let Some(name) = block.get("name").and_then(Value::as_str) {
                                    let input = block
                                        .get("input")
                                        .map(|v| v.to_string())
                                        .unwrap_or_default();
                                    events.push(AssistantEvent::SubprocessToolCall {
                                        name: name.to_string(),
                                        input,
                                    });
                                } else {
                                    eprintln!(
                                        "[agent_sdk] warning: tool_use block missing/non-string \
                                     name — dropping"
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "result" => {
                    let result_cumulative = v.pointer("/usage").and_then(usage_from_json);
                    let last_turn = latest_turn_usage.take();

                    if let Some(turn) = last_turn {
                        events.push(AssistantEvent::Usage(turn));
                        if let Some(cum) = result_cumulative {
                            let tail = TokenUsage {
                                input_tokens: cum.input_tokens.saturating_sub(turn.input_tokens),
                                output_tokens: cum.output_tokens.saturating_sub(turn.output_tokens),
                                cache_creation_input_tokens: cum
                                    .cache_creation_input_tokens
                                    .saturating_sub(turn.cache_creation_input_tokens),
                                cache_read_input_tokens: cum
                                    .cache_read_input_tokens
                                    .saturating_sub(turn.cache_read_input_tokens),
                            };
                            if tail.total_tokens() > 0 {
                                events.push(AssistantEvent::CostTail(tail));
                            }
                        }
                    } else if let Some(cum) = result_cumulative {
                        eprintln!(
                            "[agent_sdk] warning: no assistant event carried usage — falling \
                         back to the run's CUMULATIVE total as occupancy, which over-reads"
                        );
                        events.push(AssistantEvent::Usage(cum));
                    } else {
                        eprintln!(
                            "[agent_sdk] warning: result event carried no readable usage — \
                         context occupancy not updated for this turn"
                        );
                    }
                    events.push(AssistantEvent::MessageStop);
                    saw_result = true;
                    break;
                }
                "error" => {
                    let error_obj = v.get("error");
                    let error_type = error_obj
                        .and_then(|e| e.get("type"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let msg = error_obj
                        .map(|e| {
                            e.get("message")
                                .and_then(Value::as_str)
                                .map(String::from)
                                .unwrap_or_else(|| e.to_string())
                        })
                        .unwrap_or_else(|| "unknown error from claude subprocess".to_string());
                    let full_msg = format!("agent_sdk: {msg}");
                    return Err(if is_auth_signal(error_type) || is_auth_signal(&msg) {
                        RuntimeError::auth(full_msg)
                    } else {
                        RuntimeError::new(full_msg)
                    });
                }
                _ => {}
            }
        }

        // A stream that ended without a `result` event still measured something, if any
        // assistant turn arrived. Reporting it keeps the occupancy signal alive on a
        // truncated run, where it matters most.
        if let Some(usage) = latest_turn_usage.take() {
            events.push(AssistantEvent::Usage(usage));
        }

        // If the stream ended without a result event (zero-exit clean EOF), synthesise
        // MessageStop so the kernel sees a well-formed turn. Log the fallback so
        // operators can distinguish a truncated response from a normal one.
        if !events
            .iter()
            .any(|e| matches!(e, AssistantEvent::MessageStop))
        {
            // chela#1126: in-band, so the turn observer is the one writer.
            events.push(no_result_warning(events.len()));
            events.push(AssistantEvent::MessageStop);
        }

        Ok(chela_kernel::StreamOutcome {
            events,
            provider_finished: saw_result,
        })
    };
    let (Some(token), Some(group)) = (session, group.as_ref()) else {
        return drive.await;
    };
    let finished = {
        tokio::pin!(drive);
        tokio::select! {
            biased;
            outcome = &mut drive => Some(outcome),
            () = token.cancelled_wait() => None,
        }
    };
    match finished {
        Some(outcome) => outcome,
        None => interrupted(crate::process_group::terminate(&mut child, group).await),
    }
}

/// chela#651 P1a-int: the turn's result after an interrupt teardown — a
/// leader that could not be reaped is said, not hidden.
fn interrupted(
    teardown: std::io::Result<std::process::ExitStatus>,
) -> Result<chela_kernel::StreamOutcome, RuntimeError> {
    Err(match teardown {
        Ok(_) => RuntimeError::new("agent_sdk: interrupted by the user"),
        Err(error) => RuntimeError::of_known_kind(
            format!("agent_sdk: interrupted by the user; teardown incomplete: {error}"),
            "interrupt-teardown-incomplete",
        ),
    })
}

/// Persistent Claude subprocess session that survives across conversation turns.
///
/// In interactive mode, spawning a fresh subprocess per turn costs 30-60s of init
/// overhead (CLAUDE.md load, MCP handshake, system prompt processing). `AgentSession`
/// holds the child process alive: init happens once on `spawn()`, and subsequent
/// `send_turn()` calls write a new user message on the existing stdin.
pub struct AgentSession {
    child: tokio::process::Child,
    /// The subprocess group, tracked in both one-shot and interactive mode.
    group: Option<TrackedGroup>,
    stdin: tokio::process::ChildStdin,
    reader: BufReader<tokio::process::ChildStdout>,
    stderr_task: Option<tokio::task::JoinHandle<()>>,
    stderr_had_auth: Arc<AtomicBool>,
    stderr_too_old: Arc<AtomicBool>,
    session_id: String,
    initialized: bool,
    /// chela#446: one budget for the whole init handshake (reads, writes, EOF drain).
    startup_deadline: std::time::Duration,
    /// chela#869 R6: the current turn's user message reached the subprocess; it has since
    /// sent model output (`assistant` / `stream_event`); it sent a rejecting frame (an
    /// `error` frame, an `is_error` result or a `<synthetic>` CLI frame) — a rejection only
    /// if no model output arrived at all, see [`Self::take_turn_failed_calls`].
    turn_sent: bool,
    turn_model_output: bool,
    turn_rejected: bool,
    /// chela#868/#869 R7: the current turn's model calls, one per `assistant` message id.
    turn_calls: Vec<TurnCall>,
    /// R9: this subprocess already sent a `result` (a later one may be session-cumulative).
    seen_result: bool,
}

/// chela#868/#869 R7: one model call in an `agent/` turn — the `assistant` frames of one
/// message id (the SDK can send several per message), at the model that served it, with its
/// own usage (`None` = usage-missing).
#[derive(Debug, Default)]
struct TurnCall {
    id: Option<String>,
    model: Option<String>,
    usage: Option<TokenUsage>,
    /// R9: opened by a `message_start` only, no `assistant` frame yet.
    started_only: bool,
    /// R9: the call completed (its `message_stop`, or a frame with a `stop_reason`).
    finished: bool,
    /// R13: every reading so far (`message_start`, `assistant`, `message_delta`), merged
    /// field-wise; `usage` once a priced reading arrived and an input side was reported.
    reading: TokenUsage,
    /// R13: some reading of the call reported its input side (a field present, even 0).
    input_side: bool,
    /// R13: a reading other than `message_start`'s placeholder arrived.
    read: bool,
    /// R15: some reading had a present but unreadable field: usage-missing from then on.
    unreadable: bool,
    /// R10/R13: `usage` is final — a `message_delta`'s, or an `assistant` frame's with its
    /// own `stop_reason` or after the call finished; a later frame never replaces it.
    final_usage: bool,
    /// R11: its `message_start` named its model; a later frame never replaces it.
    start_model: bool,
    /// R12: its stream, the `parent_tool_use_id` of its frames (`None` = the main thread).
    stream: Option<String>,
    /// chela#1004 B6a R1: it shared its stream with another open call, so the stream's
    /// id-less events could be either's: usage-missing for good, never a dropped ghost.
    ambiguous: bool,
}

impl TurnCall {
    /// R13: fold one reading's raw usage in by the HTTP path's `merge_usage` rule
    /// (chela-tools), field by field: a later non-zero field replaces, a zero never erases.
    /// The call is priced only once a non-placeholder reading arrived and some reading
    /// reported its input side; an absent input side is usage-missing, an explicit 0 is
    /// measured. `fin` (a delta, or a frame with its own stop) makes a priced reading final.
    /// R15: a reading with a present but unreadable field makes the call usage-missing for
    /// good, so no earlier reading stands in for it. R16: one after the final usage too —
    /// it replaces no count, but the call is no longer measured.
    fn take_reading(&mut self, raw: Option<&Value>, priced: bool, fin: bool) {
        self.unreadable |= raw.is_some_and(unreadable_field);
        let Some(new) = raw.and_then(usage_from_json).filter(|_| !self.final_usage) else {
            self.usage = self.usage.filter(|_| !self.unreadable);
            return;
        };
        let old = self.reading;
        let later_non_zero = |new: u32, old: u32| if new == 0 { old } else { new };
        self.reading = TokenUsage {
            input_tokens: later_non_zero(new.input_tokens, old.input_tokens),
            output_tokens: later_non_zero(new.output_tokens, old.output_tokens),
            cache_creation_input_tokens: later_non_zero(
                new.cache_creation_input_tokens,
                old.cache_creation_input_tokens,
            ),
            cache_read_input_tokens: later_non_zero(
                new.cache_read_input_tokens,
                old.cache_read_input_tokens,
            ),
        };
        self.input_side |= raw.is_some_and(input_reported);
        self.read |= priced;
        self.usage = (self.read && self.input_side && !self.unreadable).then_some(self.reading);
        self.final_usage = fin && self.usage.is_some();
    }
}

/// R12: each stream's last call was in flight when the turn ended without a `result`, and
/// R13: unless its usage is final, that usage may be partial — even if a usage-less stop
/// finished it. An earlier call of a stream was followed by another, so it had completed
/// (an `assistant`-only call followed by a stream on its stream key too).
fn drop_in_flight_usage(calls: &mut [TurnCall]) {
    for index in 0..calls.len() {
        let last = !calls[index + 1..]
            .iter()
            .any(|c| c.stream == calls[index].stream);
        let call = &mut calls[index];
        if last && !call.final_usage {
            call.usage = None;
        }
    }
}

/// R12: whether a usage object reports its input side (a field present, even 0). R14: only
/// a field `usage_from_json` reads counts; one it cannot (negative, non-numeric, beyond
/// `u32`) reads as 0 there, so it is not reported.
fn input_reported(usage: &Value) -> bool {
    [
        "input_tokens",
        "cache_creation_input_tokens",
        "cache_read_input_tokens",
    ]
    .iter()
    .any(|field| {
        let n = usage.get(field).and_then(Value::as_u64);
        n.is_some_and(|n| u32::try_from(n).is_ok())
    })
}

/// chela#1003: a `result`'s `modelUsage` — each serving model (`agent/`-prefixed, made inert
/// as any response-named model is; `<synthetic>` is no model call) with its own usage, `None`
/// when the entry's counts are absent, unreadable or report no input side. Sorted by model.
fn model_usage(result: &Value) -> Vec<(String, Option<TokenUsage>)> {
    let entries = result.get("modelUsage").and_then(Value::as_object);
    let mut named: Vec<_> = entries
        .into_iter()
        .flatten()
        .filter_map(|(model, entry)| {
            let model = crate::serving_model("", model)?;
            let usage = serde_json::json!({
                "input_tokens": entry.get("inputTokens"),
                "output_tokens": entry.get("outputTokens"),
                "cache_creation_input_tokens": entry.get("cacheCreationInputTokens"),
                "cache_read_input_tokens": entry.get("cacheReadInputTokens"),
            });
            // Both counts must be present; an absent one is not a measured 0.
            let has = |name: &str| entry.get(name).is_some_and(|v| !v.is_null());
            let whole = has("inputTokens")
                && has("outputTokens")
                && input_reported(&usage)
                && !unreadable_field(&usage);
            let usage = usage_from_json(&usage).filter(|_| whole);
            Some((format!("{}{model}", crate::AGENT_MODEL_PREFIX), usage))
        })
        .collect();
    named.sort_by(|a, b| a.0.cmp(&b.0));
    named
}

/// R15: a usage field present (not absent, not `null`) that `usage_from_json` cannot read.
fn unreadable_field(usage: &Value) -> bool {
    [
        "input_tokens",
        "output_tokens",
        "cache_creation_input_tokens",
        "cache_read_input_tokens",
    ]
    .iter()
    .filter_map(|field| usage.get(field).filter(|v| !v.is_null()))
    .any(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()).is_none())
}

impl AgentSession {
    /// chela#869 R6: whether the last turn, if it failed or was interrupted, counts as one
    /// usage-missing call — as an HTTP request that was issued and then failed. It counts
    /// once its user message was sent (a stream timeout, an EOF or a read error after that
    /// counts) unless the subprocess rejected the turn with an `error` frame before any model
    /// output, the equivalent of an HTTP error status. A spawn or initialize failure, or an
    /// interrupt before the user message was sent, is like a connect error: not counted.
    /// Resets the turn's flags, so a turn dropped before it ran never reads a stale one.
    /// R7: the counted calls are the turn's model calls seen so far, each at its serving
    /// model and with its usage; one usage-missing call when none was seen. R8/R9: the last
    /// one, unless it completed (`message_stop` / a `stop_reason`), was in flight when the
    /// turn failed, so its usage may be partial — it is usage-missing.
    /// R9: rejection is decided here, not when the rejecting frame arrived — the turn is
    /// rejected only if no real model output arrived at all this turn.
    pub fn take_turn_failed_calls(&mut self) -> Vec<chela_kernel::FailedCall> {
        let counted = self.turn_sent && !(self.turn_rejected && !self.turn_model_output);
        let mut calls = std::mem::take(&mut self.turn_calls);
        (self.turn_sent, self.turn_model_output, self.turn_rejected) = (false, false, false);
        if !counted {
            return Vec::new();
        }
        drop_in_flight_usage(&mut calls);
        let calls = calls.into_iter().map(|call| chela_kernel::FailedCall {
            model: call.model,
            usage: call.usage,
            flat: false,
        });
        let calls: Vec<_> = calls.collect();
        if calls.is_empty() {
            vec![chela_kernel::FailedCall::default()]
        } else {
            calls
        }
    }

    /// R7: fold an `assistant` frame into the turn's calls by message id (a frame without
    /// one is a call of its own). `<synthetic>` frames are the CLI's own, not model calls.
    /// R11: returns the call's index (`None` for a `<synthetic>` frame). R12: an id'd frame
    /// of no known call joins `bind`, its stream's current call, if that one has no id.
    fn note_call(
        &mut self,
        frame: &Value,
        started_only: bool,
        bind: Option<usize>,
    ) -> Option<usize> {
        let message = &frame["message"];
        let model = message.get("model").and_then(Value::as_str);
        if model == Some("<synthetic>") {
            return None;
        }
        let id = message.get("id").and_then(Value::as_str).map(String::from);
        let model = model.map(|m| format!("{}{m}", crate::AGENT_MODEL_PREFIX));
        let stream = frame.get("parent_tool_use_id").and_then(Value::as_str);
        let known = self
            .turn_calls
            .iter()
            .position(|call| id.is_some() && call.id == id);
        // R13: only a call still open (neither finished nor with final usage) is bound.
        let open = |call: &TurnCall| call.id.is_none() && !call.finished && !call.final_usage;
        let bound = bind.filter(|&i| id.is_some() && open(&self.turn_calls[i]));
        let known = known.or(bound);
        let index = known.unwrap_or_else(|| {
            self.turn_calls.push(TurnCall {
                stream: stream.map(String::from),
                ..TurnCall::default()
            });
            self.turn_calls.len() - 1
        });
        let call = &mut self.turn_calls[index];
        call.id = call.id.take().or(id);
        call.started_only = started_only && (call.started_only || known.is_none());
        // R13: a frame with its own stop, or one after the call finished (the complete
        // message, as R9's `finished-before-error`), carries final usage.
        let fin = !started_only
            && (call.finished || message.get("stop_reason").is_some_and(Value::is_string));
        call.finished |= message.get("stop_reason").is_some_and(Value::is_string);
        // R12: only a `message_start` that names a model fixes it, and only once.
        if !call.start_model {
            call.start_model = started_only && model.is_some();
            call.model = model.or(call.model.take());
        }
        // R8/R13: `message_start` usage is a placeholder; an all-zero reading never erases.
        call.take_reading(message.get("usage"), !started_only, fin);
        Some(index)
    }

    /// Spawn a new Claude subprocess with MCP bridge config.
    ///
    /// Keeps `kill_on_drop(true)`: the child lives across turns because `AgentSession`
    /// lives, and is auto-killed when the session is dropped.
    pub async fn spawn(
        model: &str,
        system_prompt: Option<&str>,
        bridge_tools: &[chela_kernel::BridgeTool],
    ) -> Result<Self, RuntimeError> {
        let claude_bin = std::env::var("CLAUDE_BIN").unwrap_or_else(|_| "claude".to_string());
        let stripped_model = model
            .strip_prefix(crate::AGENT_MODEL_PREFIX)
            .unwrap_or(model);

        let allowed_tools: Vec<String> = bridge_tools
            .iter()
            .map(|t| format!("mcp__chela__{}", t.bridge_name))
            .collect();

        let mut cmd = Command::new(&claude_bin);
        cmd.arg("--output-format")
            .arg("stream-json")
            .arg("--input-format")
            .arg("stream-json")
            .arg("--verbose")
            // chela#747: an `assistant` frame holds only the start's output count. The final
            // one comes in the `message_delta` stream event, sent only when asked for.
            .arg("--include-partial-messages")
            .arg("--safe-mode")
            .args(USER_SETTINGS_ONLY)
            .arg("--permission-mode")
            .arg("bypassPermissions")
            .arg("--strict-mcp-config")
            .arg("--mcp-config")
            .arg(json!({"mcpServers": {"chela": {"type": "sdk", "name": "chela"}}}).to_string())
            // chela#720 review (security-reviewer, Important #1): `--safe-mode` and
            // `--allowedTools` don't remove Claude Code's built-in tools (Bash/Edit/Write/
            // WebFetch) — under bypassPermissions they're all still callable and never reach
            // chela's PolicyAwareBridge/HookPolicyEngine. `--tools ""` disables the built-in
            // set entirely; the bridge's own tools are re-added below via `mcp__chela__*`.
            .arg("--tools")
            .arg("");

        if !allowed_tools.is_empty() {
            cmd.arg("--allowedTools").arg(allowed_tools.join(","));
        }

        if let Some(sys) = system_prompt {
            if !sys.is_empty() {
                cmd.arg("--system-prompt").arg(sys);
            }
        }

        if !stripped_model.is_empty() {
            cmd.arg("--model").arg(stripped_model);
        }

        cmd.env_remove("CLAUDECODE");
        for key in credential_env_keys_to_scrub() {
            cmd.env_remove(key);
        }
        cmd.env("CLAUDE_CODE_ENTRYPOINT", "sdk-llm-provider");

        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);

        let (mut child, registered) = spawn_grouped_claude(&mut cmd)
            .map_err(|e| RuntimeError::new(format!("agent_sdk: spawn claude (bridge): {e}")))?;
        let group = register_group(&mut child, registered)
            .await
            .map_err(|e| RuntimeError::new(format!("agent_sdk: spawn claude (bridge): {e}")))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| RuntimeError::new("agent_sdk: no stdin handle"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RuntimeError::new("agent_sdk: no stdout handle"))?;

        let stderr_had_auth = Arc::new(AtomicBool::new(false));
        let stderr_too_old = Arc::new(AtomicBool::new(false));
        let stderr_task = child.stderr.take().map(|stderr| {
            let flags = (Arc::clone(&stderr_had_auth), Arc::clone(&stderr_too_old));
            tokio::spawn(drain_stderr(stderr, flags.0, flags.1))
        });

        Ok(Self {
            child,
            group,
            stdin,
            reader: BufReader::new(stdout),
            stderr_task,
            stderr_had_auth,
            stderr_too_old,
            session_id: String::new(),
            initialized: false,
            startup_deadline: STARTUP_DEADLINE,
            turn_sent: false,
            turn_model_output: false,
            turn_rejected: false,
            turn_calls: Vec::new(),
            seen_result: false,
        })
    }

    /// chela#446: override the startup deadline (tests; the default is 30 s).
    #[doc(hidden)]
    #[must_use]
    pub fn with_startup_deadline(mut self, deadline: std::time::Duration) -> Self {
        self.startup_deadline = deadline;
        self
    }

    /// Send a user turn and stream the response, handling MCP bridge calls.
    ///
    /// On the first call, performs the stream-json protocol init handshake.
    /// Subsequent calls skip init and send the user message with the stored
    /// `session_id` so the subprocess preserves conversation context.
    pub async fn send_turn(
        &mut self,
        request: &chela_kernel::ApiRequest,
        bridge: &mut dyn chela_kernel::BridgeToolHandler,
        preamble: Option<&str>,
    ) -> Result<chela_kernel::StreamOutcome, RuntimeError> {
        self.send_turn_live(request, bridge, preamble, &mut NoLiveSink)
            .await
    }

    pub async fn send_turn_live(
        &mut self,
        request: &chela_kernel::ApiRequest,
        bridge: &mut dyn chela_kernel::BridgeToolHandler,
        preamble: Option<&str>,
        sink: &mut dyn LiveSink,
    ) -> Result<chela_kernel::StreamOutcome, RuntimeError> {
        let user_text = request
            .messages
            .last()
            .map(|msg| {
                msg.blocks
                    .iter()
                    .filter_map(|b| {
                        if let ContentBlock::Text { text } = b {
                            Some(text.as_str())
                        } else {
                            None
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();

        if user_text.is_empty() {
            return Err(RuntimeError::new(
                "agent_sdk: no text content in last message — cannot send empty user turn to claude",
            ));
        }

        self.send_turn_text(&user_text, bridge, preamble, sink)
            .await
    }

    /// chela#651 P1a-int: tear the subprocess's process group down on interrupt
    /// (`process_group::terminate`); the session is unusable afterwards.
    ///
    /// # Errors
    /// The leader could not be reaped.
    pub async fn terminate(&mut self) -> std::io::Result<()> {
        match &self.group {
            Some(group) => crate::process_group::terminate(&mut self.child, group)
                .await
                .map(|_| ()),
            None => self.child.kill().await, // no live leader to register
        }
    }

    /// Check whether the subprocess is still running.
    pub fn is_alive(&mut self) -> bool {
        match self.child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) => false,
            Err(e) => {
                chela_transport::feprintln!("[agent_sdk] warning: try_wait failed: {e}");
                false
            }
        }
    }

    /// chela#438: answer one `control_request` from the subprocess — an `mcp_message` for
    /// chela's own tool server (JSON-RPC `initialize` / `tools/list` / `tools/call`), or an
    /// error response for any other subtype. Shared by the init handshake and the turn loop:
    /// `claude` asks about the tool server at ~0.4 s, before the init `control_response`, and
    /// an unanswered request is retried at ~30 s or marks the server failed.
    /// chela#446: `startup` is `Some(deadline)` during the init handshake, `None` in the turn
    /// loop. At startup `tools/call` is refused (the server is not initialized: no tool runs,
    /// no event is raised) and every write is bounded by the deadline.
    async fn answer_control_request(
        &mut self,
        v: &Value,
        bridge: &mut dyn chela_kernel::BridgeToolHandler,
        events: &mut Vec<AssistantEvent>,
        startup: Option<Instant>,
        sink: &mut dyn LiveSink,
    ) -> Result<(), RuntimeError> {
        let request_id = v
            .get("request_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let subtype = v
            .pointer("/request/subtype")
            .and_then(Value::as_str)
            .unwrap_or("");

        if subtype == "mcp_message" {
            let mcp_msg = v
                .pointer("/request/message")
                .cloned()
                .unwrap_or(Value::Null);
            let method = mcp_msg.get("method").and_then(Value::as_str).unwrap_or("");
            let mcp_id = mcp_msg.get("id").cloned().unwrap_or(Value::Null);

            let mcp_response = match method {
                "initialize" => {
                    json!({
                        "jsonrpc": "2.0",
                        "id": mcp_id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": { "tools": {} },
                            "serverInfo": {
                                "name": "chela",
                                "version": chela_transport::BUILD_VERSION,
                            },
                        },
                    })
                }
                "notifications/initialized" => {
                    json!({ "jsonrpc": "2.0", "id": mcp_id, "result": {} })
                }
                "tools/list" => {
                    let tools = bridge.list_tools();
                    json!({
                        "jsonrpc": "2.0",
                        "id": mcp_id,
                        "result": {
                            "tools": tools.iter().map(|t| json!({
                                "name": t.bridge_name,
                                "description": t.description,
                                "inputSchema": t.input_schema,
                            })).collect::<Vec<_>>()
                        }
                    })
                }
                "tools/call" if startup.is_some() => json!({
                    "jsonrpc": "2.0",
                    "id": mcp_id,
                    "error": {
                        "code": -32002,
                        "message": "tools/call refused: server not initialized",
                    }
                }),
                "tools/call" => {
                    let params = mcp_msg.get("params").cloned().unwrap_or(Value::Null);
                    let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
                    let arguments = params
                        .get("arguments")
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "{}".to_string());

                    let mut terminal_live = None;
                    let result = if sink.agent_live() {
                        // Unique across processes: a continued session must not reuse an id.
                        let id = crate::openai::unique_id("agent-call");
                        let (result, display) =
                            bridge.call_tool_live(tool_name, &arguments, &id, &mut |name| {
                                sink.agent_event(AgentLiveEvent::ToolCall {
                                    id: &id,
                                    name,
                                    input: &arguments,
                                });
                            });
                        if matches!(
                            &result,
                            chela_kernel::BridgeCallResult::PolicyDeniedTerminal { .. }
                        ) {
                            terminal_live = Some((id, display));
                        } else {
                            sink.agent_event(AgentLiveEvent::ToolFinished {
                                position: events.len(),
                                id: &id,
                                result: &result,
                                display: display.as_ref(),
                            });
                        }
                        result
                    } else {
                        bridge.call_tool(tool_name, &arguments)
                    };
                    match result {
                        chela_kernel::BridgeCallResult::Ok(output) => {
                            json!({
                                "jsonrpc": "2.0",
                                "id": mcp_id,
                                "result": {
                                    "content": [{"type": "text", "text": output}],
                                    "isError": false,
                                }
                            })
                        }
                        chela_kernel::BridgeCallResult::ToolError(msg) => {
                            json!({
                                "jsonrpc": "2.0",
                                "id": mcp_id,
                                "result": {
                                    "content": [{"type": "text", "text": msg}],
                                    "isError": true,
                                }
                            })
                        }
                        chela_kernel::BridgeCallResult::PolicyDenied { policy_id, reason } => {
                            events.push(AssistantEvent::SubprocessPolicyBlock {
                                policy_id,
                                reason: reason.clone(),
                            });
                            json!({
                                "jsonrpc": "2.0",
                                "id": mcp_id,
                                "result": {
                                    "content": [{"type": "text", "text": reason}],
                                    "isError": true,
                                }
                            })
                        }
                        chela_kernel::BridgeCallResult::PolicyDeniedTerminal {
                            ref policy_id,
                            ref reason,
                        } => {
                            events.push(AssistantEvent::SubprocessPolicyBlock {
                                policy_id: policy_id.clone(),
                                reason: reason.clone(),
                            });
                            let deny_resp = json!({
                                "jsonrpc": "2.0",
                                "id": mcp_id,
                                "result": {
                                    "content": [{"type": "text", "text": reason}],
                                    "isError": true,
                                }
                            });
                            let response = json!({
                                "type": "control_response",
                                "response": {
                                    "request_id": request_id,
                                    "subtype": "success",
                                    "response": { "mcp_response": deny_resp }
                                }
                            });
                            let reply = response.to_string() + "\n";
                            if let Err(e) = self.stdin.write_all(reply.as_bytes()).await {
                                chela_transport::feprintln!(
                                    "[agent_sdk] warning: could not send terminal-deny \
                                     response to subprocess: {e}"
                                );
                            }
                            if let Err(e) = self.child.start_kill() {
                                chela_transport::feprintln!(
                                    "[agent_sdk] warning: start_kill failed after \
                                     terminal policy denial: {e}"
                                );
                            }
                            // No await after publication: cancellation can no longer
                            // replace the terminal outcome in the pending reply window.
                            if let Some((id, display)) = terminal_live {
                                sink.agent_event(AgentLiveEvent::ToolFinished {
                                    position: events.len() - 1,
                                    id: &id,
                                    result: &result,
                                    display: display.as_ref(),
                                });
                            }
                            return Err(RuntimeError::policy_blocked(policy_id, reason));
                        }
                    }
                }
                _ => {
                    json!({
                        "jsonrpc": "2.0",
                        "id": mcp_id,
                        "error": {
                            "code": -32601,
                            "message": format!("unsupported method '{method}'"),
                        }
                    })
                }
            };

            let response = json!({
                "type": "control_response",
                "response": {
                    "request_id": request_id,
                    "subtype": "success",
                    "response": { "mcp_response": mcp_response }
                }
            });
            let bytes = response.to_string();
            let stdin = &mut self.stdin;
            within(startup, "write control_response", async {
                stdin.write_all(bytes.as_bytes()).await.map_err(|e| {
                    RuntimeError::new(format!("agent_sdk: failed to write control_response: {e}"))
                })?;
                stdin.write_all(b"\n").await.map_err(|e| {
                    RuntimeError::new(format!(
                        "agent_sdk: failed to write control_response newline: {e}"
                    ))
                })
            })
            .await??;
        } else {
            chela_transport::feprintln!("{}", unsupported_subtype_line(subtype));
            let error_response = json!({
                "type": "control_response",
                "response": {
                    "subtype": "error",
                    "request_id": request_id,
                    "error": {
                        "code": -32601,
                        "message": format!(
                            "unsupported control_request subtype: {subtype}"
                        )
                    }
                }
            });
            let bytes = error_response.to_string();
            let stdin = &mut self.stdin;
            within(startup, "write control_response", async {
                let _ = stdin.write_all(bytes.as_bytes()).await;
                let _ = stdin.write_all(b"\n").await;
            })
            .await?;
        }
        Ok(())
    }

    /// chela#446: where a failed startup ends (chela#450: every startup exit goes through it,
    /// the bad `initialize` response and the read error included). Drains what the child still says
    /// (stdout to EOF, the exit, the stderr that may carry an auth message), each bounded by
    /// the startup deadline, kills a child that outlives it, and returns `err` — an auth
    /// failure when stderr said so. Used by the EOF, the write-failure and the timeout paths.
    async fn fail_startup(&mut self, deadline: Instant, err: RuntimeError) -> RuntimeError {
        let mut sink = String::new();
        while let Ok(Ok(n)) =
            tokio::time::timeout_at(deadline, self.reader.read_line(&mut sink)).await
        {
            sink.clear();
            if n == 0 {
                break;
            }
        }
        if tokio::time::timeout_at(deadline, self.child.wait())
            .await
            .is_err()
        {
            kill_tree(&mut self.child, self.group.as_ref()).await;
        }
        if let Some(task) = self.stderr_task.take() {
            match tokio::time::timeout(std::time::Duration::from_millis(500), task).await {
                Ok(Err(e)) => chela_transport::feprintln!(
                    "[agent_sdk] warning: stderr drain task panicked: {e}"
                ),
                Err(_) => {
                    eprintln!("[agent_sdk] warning: stderr drain did not finish within 500ms")
                }
                Ok(Ok(())) => {}
            }
        }
        if self.stderr_too_old.load(Ordering::Acquire) {
            RuntimeError::new(TOO_OLD)
        } else if err.is_auth_failure() || !self.stderr_had_auth.load(Ordering::Acquire) {
            err
        } else {
            RuntimeError::auth(err.to_string())
        }
    }

    /// Core turn handler: init handshake (if needed), send user text, stream response.
    async fn send_turn_text(
        &mut self,
        user_text: &str,
        bridge: &mut dyn chela_kernel::BridgeToolHandler,
        preamble: Option<&str>,
        sink: &mut dyn LiveSink,
    ) -> Result<chela_kernel::StreamOutcome, RuntimeError> {
        let mut line_buf = String::new();
        (self.turn_sent, self.turn_model_output, self.turn_rejected) = (false, false, false);
        self.turn_calls.clear();
        // chela#438: shared by the init handshake (a policy block raised by an early tool call)
        // and the turn loop, so no event is dropped.
        let mut events: Vec<AssistantEvent> = Vec::new();

        if !self.initialized {
            let init_req = json!({
                "type": "control_request",
                "request_id": "req_init",
                "request": { "subtype": "initialize", "hooks": null }
            });
            // chela#446: one deadline for the whole handshake, not a timer per read.
            let deadline = Instant::now() + self.startup_deadline;
            let init_line = init_req.to_string();
            let stdin = &mut self.stdin;
            let wrote = within(Some(deadline), "write initialize", async {
                stdin
                    .write_all(init_line.as_bytes())
                    .await
                    .map_err(|e| RuntimeError::new(format!("agent_sdk: write initialize: {e}")))?;
                stdin.write_all(b"\n").await.map_err(|e| {
                    RuntimeError::new(format!("agent_sdk: write initialize newline: {e}"))
                })
            })
            .await
            .and_then(|r| r);
            if let Err(e) = wrote {
                return Err(self.fail_startup(deadline, e).await);
            }

            loop {
                line_buf.clear();
                let read = within(
                    Some(deadline),
                    "read initialize",
                    self.reader.read_line(&mut line_buf),
                )
                .await;
                let n = match read {
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => {
                        let err = RuntimeError::new(format!("agent_sdk: read initialize: {e}"));
                        let drain = deadline.min(Instant::now() + FAILED_INIT_DRAIN);
                        return Err(self.fail_startup(drain, err).await);
                    }
                    Err(e) => return Err(self.fail_startup(deadline, e).await),
                };

                if n == 0 {
                    let err =
                        RuntimeError::new("agent_sdk: claude exited before initialize response");
                    return Err(self.fail_startup(deadline, err).await);
                }
                let trimmed = line_buf.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
                    chela_transport::feprintln!(
                        "[agent_sdk] skipping non-JSON line during initialize: {}",
                        sanitize_diag(trimmed)
                    );
                    continue;
                };
                if v.get("type").and_then(Value::as_str) == Some("control_request") {
                    // chela#438: answer now, then keep waiting for the init response.
                    if let Err(e) = self
                        .answer_control_request(&v, bridge, &mut events, Some(deadline), sink)
                        .await
                    {
                        return Err(self.fail_startup(deadline, e).await);
                    }
                    continue;
                }
                if v.get("type").and_then(Value::as_str) == Some("control_response") {
                    let success = v.get("success").and_then(Value::as_bool).unwrap_or(true);
                    if !success {
                        let err_msg = v
                            .pointer("/error/message")
                            .and_then(Value::as_str)
                            .unwrap_or("initialization failed");
                        let full_msg = format!("agent_sdk: claude initialize failed: {err_msg}");
                        let err = if is_auth_signal(err_msg) {
                            RuntimeError::auth(full_msg)
                        } else {
                            RuntimeError::new(full_msg)
                        };
                        let drain = deadline.min(Instant::now() + FAILED_INIT_DRAIN);
                        return Err(self.fail_startup(drain, err).await);
                    }
                    break;
                }
            }

            self.initialized = true;
        }

        // chela#1374: prepend the replay preamble to the same user frame. Absent an empty
        // preamble the content is byte-identical to before, so a first turn is unchanged.
        let content = match preamble {
            Some(block) if !block.is_empty() => format!("{block}\n\n{user_text}"),
            _ => user_text.to_string(),
        };
        let user_msg = json!({
            "type": "user",
            "session_id": self.session_id,
            "message": { "role": "user", "content": content },
            "parent_tool_use_id": null,
        });
        self.stdin
            .write_all(user_msg.to_string().as_bytes())
            .await
            .map_err(|e| RuntimeError::new(format!("agent_sdk: write user message: {e}")))?;
        self.stdin
            .write_all(b"\n")
            .await
            .map_err(|e| RuntimeError::new(format!("agent_sdk: write user newline: {e}")))?;
        self.turn_sent = true;

        let mut text_start = events.len();
        let mut latest_turn_usage: Option<TokenUsage> = None;
        // R11: each stream's current call (index), keyed by `parent_tool_use_id`.
        let mut streams: Vec<(Option<String>, usize)> = Vec::new();
        // R15: streams inside a `<synthetic>` message.
        let mut muted: Vec<Option<String>> = Vec::new();
        // chela#1004 B6a R1: streams with several open calls, and how many are still open.
        let mut shared: Vec<(Option<String>, usize)> = Vec::new();
        // R16: the `<synthetic>` message's text, named by a clean-EOF rejection. R17: all of
        // it (every block, streamed deltas too), bounded; auth-shaped anywhere is auth.
        let mut synthetic_text = SyntheticText::default();
        // chela#747: the model said or ran something; a `message_start` alone is no answer.
        let mut answered = false;
        let mut saw_result = false;
        loop {
            line_buf.clear();
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(300),
                self.reader.read_line(&mut line_buf),
            )
            .await
            .map_err(|_| RuntimeError::new("agent_sdk: stream timeout (300s)"))?
            .map_err(|e| RuntimeError::new(format!("agent_sdk: read stdout: {e}")))?;

            if n == 0 {
                let status = wait_after_eof(&mut self.child, self.group.as_ref()).await?;
                if let Some(task) = self.stderr_task.take() {
                    match tokio::time::timeout(std::time::Duration::from_millis(500), task).await {
                        Ok(Err(e)) => {
                            chela_transport::feprintln!(
                                "[agent_sdk] warning: stderr drain task panicked: {e}"
                            )
                        }
                        Err(_) => eprintln!(
                            "[agent_sdk] warning: stderr drain did not finish within 500ms"
                        ),
                        Ok(Ok(())) => {}
                    }
                }
                if !status.success() {
                    let msg = format!(
                        "agent_sdk: claude subprocess exited with {} before emitting result event",
                        status
                    );
                    return Err(if self.stderr_had_auth.load(Ordering::Acquire) {
                        RuntimeError::auth(msg)
                    } else {
                        RuntimeError::new(msg)
                    });
                }
                break;
            }
            let trimmed = line_buf.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
                chela_transport::feprintln!(
                    "[agent_sdk] skipping non-JSON line from claude: {}",
                    sanitize_diag(trimmed)
                );
                continue;
            };
            let kind = v.get("type").and_then(Value::as_str).unwrap_or("");
            // R8: a `<synthetic>` assistant frame is the CLI's own (an API error message), not
            // model output: before any model output it rejects the turn like an `error` frame.
            // R14: so is a `<synthetic>` streamed message; only a real call's stream event is
            // model output (set where the event joins a call, below).
            let synthetic = match kind {
                "assistant" => v.pointer("/message/model"),
                "stream_event" => v.pointer("/event/message/model"),
                _ => None,
            };
            let synthetic = synthetic.and_then(Value::as_str) == Some("<synthetic>");
            let is_error_result = kind == "result" && v.get("is_error") == Some(&Value::Bool(true));
            match kind {
                _ if synthetic || is_error_result => self.turn_rejected = true,
                "assistant" => (self.turn_model_output, answered) = (true, true),
                "control_request" => {
                    answered |= v.pointer("/request/message/method") == Some(&json!("tools/call"));
                }
                "error" => self.turn_rejected = true,
                _ => {}
            }

            match kind {
                "result" if is_error_result => {
                    // R8: the turn failed; the kernel never sees it as an answer.
                    // R9: no `result` text → the `errors` list, else the subtype.
                    let errors = v.get("errors").and_then(Value::as_array).map(|e| {
                        let e = e
                            .iter()
                            .map(|e| e.as_str().map_or(e.to_string(), String::from));
                        e.collect::<Vec<_>>().join("; ")
                    });
                    let subtype = v.get("subtype").and_then(Value::as_str).map(String::from);
                    let msg = v
                        .get("result")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty());
                    let msg = msg.map(String::from);
                    let msg = msg.or(errors.filter(|e| !e.is_empty())).or(subtype);
                    let msg = msg.unwrap_or_else(|| "is_error result".to_string());
                    let full_msg = format!("agent_sdk: {msg}");
                    return Err(if is_auth_signal(&msg) {
                        RuntimeError::auth(full_msg)
                    } else {
                        RuntimeError::new(full_msg)
                    });
                }
                "stream_event" => {
                    // R8: a message that started streaming is a call; its `message_start`
                    // usage is a placeholder, never final (the Anthropic HTTP rule).
                    let start = v.pointer("/event/type").and_then(Value::as_str);
                    let parent = v.get("parent_tool_use_id").and_then(Value::as_str);
                    let parent = parent.map(String::from);
                    let slot = streams.iter().position(|(key, _)| *key == parent);
                    if let Some(text) = v.pointer("/event/delta/text").and_then(Value::as_str) {
                        if muted.contains(&parent) {
                            synthetic_text.add(text, false);
                        }
                    }
                    if !synthetic && start == Some("message_start") {
                        // R16: any real `message_start` ends a mute, one with no `message` too.
                        muted.retain(|key| *key != parent);
                    }
                    if synthetic {
                        // R15: a `<synthetic>` message leaves its stream's call alone; its
                        // later events (until a real `message_start`) join no call.
                        if !muted.contains(&parent) {
                            muted.push(parent);
                        }
                    } else if let (Some("message_start"), Some(message)) =
                        (start, v.pointer("/event/message"))
                    {
                        // R11: a new message on a stream whose last one neither completed nor
                        // got its final usage abandons that one: a counted usage-missing call.
                        // chela#1004 B6a R1: then the stream's events name no call; both are
                        // ambiguous until a `message_stop` for each open one has arrived.
                        let previous = slot.map(|slot| streams[slot].1).filter(|&p| {
                            let p = &self.turn_calls[p];
                            !p.finished && !p.final_usage
                        });
                        if let Some(previous) = previous {
                            self.turn_calls[previous].usage = None;
                        }
                        let (id, model) = (message.get("id"), message.get("model"));
                        let message = serde_json::json!({ "id": id, "model": model, "usage": message.get("usage") });
                        let frame =
                            serde_json::json!({ "message": message, "parent_tool_use_id": parent });
                        if let Some(index) = self.note_call(&frame, true, None) {
                            self.turn_model_output = true;
                            let previous = previous.filter(|&p| p != index);
                            let open = shared.iter().position(|(key, _)| *key == parent);
                            if previous.is_some() || open.is_some() {
                                // chela#1017: a same-id restart of a call already on this
                                // shared stream opens no new message — not counted again.
                                let fresh = !self.turn_calls[index].ambiguous;
                                for i in previous.into_iter().chain([index]) {
                                    let call = &mut self.turn_calls[i];
                                    (call.ambiguous, call.unreadable, call.usage) =
                                        (true, true, None);
                                }
                                match open {
                                    Some(open) => shared[open].1 += usize::from(fresh),
                                    None => shared.push((parent.clone(), 2)),
                                }
                            }
                            match slot {
                                Some(slot) => streams[slot].1 = index,
                                None => streams.push((parent, index)),
                            }
                        }
                    } else if let Some(open) = shared
                        .iter()
                        .position(|(key, _)| *key == parent)
                        .filter(|_| !muted.contains(&parent))
                    {
                        // chela#1004 B6a R1: an event of a shared stream joins no call; its
                        // calls finish once each open one's `message_stop` arrived.
                        (self.turn_model_output, answered) = (true, true);
                        if start == Some("message_stop") {
                            shared[open].1 -= 1;
                            if shared[open].1 == 0 {
                                let key = shared.remove(open).0;
                                let calls = self.turn_calls.iter_mut();
                                for call in calls.filter(|c| c.ambiguous && c.stream == key) {
                                    call.finished = true;
                                }
                            }
                        }
                    } else if let Some(&(_, index)) = slot
                        .filter(|_| !muted.contains(&parent))
                        .map(|slot| &streams[slot])
                    {
                        // R9: its `message_stop` completes the streamed call. R10: so does a
                        // `message_delta` stop reason, and its usage is the call's final
                        // reading (merged onto `message_start`'s input side). R11: any content
                        // block, delta or stop shows the call produced output: never a ghost.
                        self.turn_model_output = true;
                        let call = &mut self.turn_calls[index];
                        let is_delta = start == Some("message_delta");
                        let output = is_delta
                            || start == Some("message_stop")
                            || start.is_some_and(|t| t.starts_with("content_block_"));
                        call.started_only &= !output;
                        answered |= output;
                        let stop = v
                            .pointer("/event/delta/stop_reason")
                            .is_some_and(Value::is_string);
                        call.finished |= start == Some("message_stop") || is_delta && stop;
                        // R13: a usage-less delta, or one leaving no input side reported, is
                        // not final: a later frame still has its say.
                        if let Some(delta) = v.pointer("/event/usage").filter(|_| is_delta) {
                            // Its counts are cumulative: a later delta replaces an earlier one.
                            call.final_usage &= usage_from_json(delta).is_none();
                            call.take_reading(Some(delta), true, true);
                            let usage = call.usage.filter(|u| occupancy_of(*u) > 0);
                            latest_turn_usage = usage.or(latest_turn_usage);
                        }
                    }
                }
                "assistant" => {
                    let parent = v.get("parent_tool_use_id").and_then(Value::as_str);
                    let current = streams.iter().find(|(key, _)| key.as_deref() == parent);
                    self.note_call(&v, false, current.map(|&(_, index)| index));
                    // R16: an unreadable or output-only count is no occupancy, as on `result`.
                    let usage = v.pointer("/message/usage");
                    let usage = usage.filter(|u| !synthetic && input_reported(u));
                    let usage = usage.filter(|u| !unreadable_field(u));
                    if let Some(parsed) = usage.and_then(usage_from_json) {
                        if occupancy_of(parsed) > 0 {
                            latest_turn_usage = Some(parsed);
                        } else if latest_turn_usage.is_some() {
                            eprintln!(
                                "[agent_sdk] warning: an assistant event reported zero input-side \
                                 usage — keeping the previous occupancy reading"
                            );
                        } else {
                            eprintln!(
                                "[agent_sdk] warning: the first assistant event reported zero \
                                 input-side usage — occupancy will read 0% until a later turn \
                                 reports one"
                            );
                            latest_turn_usage = Some(parsed);
                        }
                    }
                    let Some(blocks) = v.pointer("/message/content").and_then(Value::as_array)
                    else {
                        eprintln!(
                            "[agent_sdk] warning: assistant event has no readable \
                             content array — skipping"
                        );
                        continue;
                    };
                    for block in blocks {
                        match block.get("type").and_then(Value::as_str) {
                            Some("text") => {
                                if let Some(text) = block.get("text").and_then(Value::as_str) {
                                    if synthetic {
                                        synthetic_text.add(text, true);
                                    }
                                    if !text.is_empty() {
                                        events.push(AssistantEvent::TextDelta(text.to_string()));
                                    }
                                }
                            }
                            Some("tool_use") => {
                                if let Some(name) = block.get("name").and_then(Value::as_str) {
                                    let input = block
                                        .get("input")
                                        .map(|v| v.to_string())
                                        .unwrap_or_default();
                                    if sink.agent_live() {
                                        let text: String = events[text_start..]
                                            .iter()
                                            .filter_map(|event| match event {
                                                AssistantEvent::TextDelta(text) => {
                                                    Some(text.as_str())
                                                }
                                                _ => None,
                                            })
                                            .collect();
                                        sink.agent_event(AgentLiveEvent::TextBoundary {
                                            position: events.len(),
                                            text: &text,
                                        });
                                        text_start = events.len() + 1;
                                    }
                                    events.push(AssistantEvent::SubprocessToolCall {
                                        name: name.to_string(),
                                        input,
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "control_request" => {
                    self.answer_control_request(&v, bridge, &mut events, None, sink)
                        .await?;
                }
                "result" => {
                    if let Some(sid) = v.get("session_id").and_then(Value::as_str) {
                        self.session_id = sid.to_string();
                    }
                    // R14/R15: a total reporting no input side, or with an unreadable field,
                    // is neither a result-only call's usage nor occupancy (input 0 would
                    // silence compaction).
                    let raw = v.pointer("/usage");
                    let input = raw.is_some_and(|u| input_reported(u) && !unreadable_field(u));
                    let result_cumulative = raw.and_then(usage_from_json).filter(|_| input);
                    let last_turn = latest_turn_usage.take();
                    let occupancy = last_turn.or(result_cumulative);
                    if last_turn.is_none() && result_cumulative.is_some() {
                        eprintln!(
                            "[agent_sdk] warning: no assistant event carried usage — falling \
                             back to the run's CUMULATIVE total as occupancy, which over-reads"
                        );
                    } else if occupancy.is_none() {
                        eprintln!(
                            "[agent_sdk] warning: result event carried no readable input-side \
                             usage — context occupancy not updated for this turn"
                        );
                    }
                    if let Some(usage) = occupancy {
                        events.push(AssistantEvent::Usage(usage));
                    }
                    // R8: the result total cannot say which call served it, so a turn with
                    // model calls never prices it. R9: a turn with none is one call at it only
                    // on this subprocess's first `result`; a later total may be cumulative or
                    // per-turn (the SDK does not say), so that turn is one usage-missing call.
                    let first_result = !std::mem::replace(&mut self.seen_result, true);
                    // R9: an answered turn drops a call that only started (`message_start`,
                    // no `assistant` frame, not finished) — no usage-missing ghost. R10: a
                    // result-only call is at the ghosts' model when they name exactly one.
                    let calls = std::mem::take(&mut self.turn_calls).into_iter();
                    let (ghosts, calls): (Vec<_>, Vec<_>) =
                        calls.partition(|c| c.started_only && !c.finished && !c.ambiguous);
                    self.turn_calls = calls;
                    let mut models: Vec<_> = ghosts.into_iter().filter_map(|c| c.model).collect();
                    models.sort();
                    models.dedup();
                    let one_model = models.len() <= 1;
                    // A turn left with no call and no usage is one usage-missing call already.
                    if self.turn_calls.is_empty() && raw.and_then(usage_from_json).is_some() {
                        // chela#1003: `modelUsage` names the models that served the turn. One
                        // model is the call's; several, each with its own counts, are a call
                        // apiece at its own rate; a split with a gap is usage-missing.
                        let named = model_usage(&v);
                        if first_result && named.len() > 1 && named.iter().all(|n| n.1.is_some()) {
                            let call = |(model, usage)| TurnCall {
                                model: Some(model),
                                usage,
                                ..TurnCall::default()
                            };
                            self.turn_calls.extend(named.into_iter().map(call));
                        } else {
                            let known = named.len() == 1 || (named.is_empty() && one_model);
                            let model = match named.len() {
                                0 => models.pop().filter(|_| one_model),
                                1 => named.into_iter().next().map(|n| n.0),
                                _ => None,
                            };
                            self.turn_calls.push(TurnCall {
                                model,
                                usage: result_cumulative.filter(|_| first_result && known),
                                ..TurnCall::default()
                            });
                        }
                    }
                    events.push(AssistantEvent::MessageStop);
                    saw_result = true;
                    break;
                }
                "error" => {
                    let error_obj = v.get("error");
                    let error_type = error_obj
                        .and_then(|e| e.get("type"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let msg = error_obj
                        .map(|e| {
                            e.get("message")
                                .and_then(Value::as_str)
                                .map(String::from)
                                .unwrap_or_else(|| e.to_string())
                        })
                        .unwrap_or_else(|| "unknown error from claude subprocess".to_string());
                    let full_msg = format!("agent_sdk: {msg}");
                    return Err(if is_auth_signal(error_type) || is_auth_signal(&msg) {
                        RuntimeError::auth(full_msg)
                    } else {
                        RuntimeError::new(full_msg)
                    });
                }
                _ => {}
            }
        }

        if let Some(usage) = latest_turn_usage.take() {
            events.push(AssistantEvent::Usage(usage));
        }
        // R15: a clean EOF after only `<synthetic>` frames is a rejection, as with a non-zero
        // exit or an `is_error` result: an error, so the turn counts no call.
        // R16: it names the synthetic message, an auth one an auth failure (as `is_error`).
        // chela#747: so is one after a call that only started (it stays counted).
        if !saw_result && self.turn_rejected && !(self.turn_model_output && answered) {
            let what = synthetic_text.describe();
            let full_msg = format!(
                "agent_sdk: claude rejected the turn ({what}) and exited without a result event"
            );
            return Err(if synthetic_text.auth {
                RuntimeError::auth(full_msg)
            } else {
                RuntimeError::new(full_msg)
            });
        }
        // R11: a clean EOF with no `result` is no answer: its in-flight call's usage is
        // missing, as on a failed turn.
        if !saw_result {
            drop_in_flight_usage(&mut self.turn_calls);
        }
        for call in std::mem::take(&mut self.turn_calls) {
            events.push(AssistantEvent::SubprocessCall {
                model: call.model,
                usage: call.usage,
            });
        }

        if !events
            .iter()
            .any(|e| matches!(e, AssistantEvent::MessageStop))
        {
            // chela#1126: in-band, so the turn observer is the one writer.
            events.push(no_result_warning(events.len()));
            events.push(AssistantEvent::MessageStop);
        }

        Ok(chela_kernel::StreamOutcome {
            events,
            provider_finished: saw_result,
        })
    }
}

#[cfg(test)]
mod tests {
    /// chela#294 (regression pin, passes on main): the `claude` subprocess scrub lists the
    /// supervisor's grant and parent call id (the `CHELA_` prefix), and both spawns use it.
    #[test]
    fn subprocess_scrub_drops_grant_and_parent_call_id() {
        let _guard = crate::test_env_lock();
        let keys = ["CHELA_IRREVERSIBLE_GRANT", "CHELA_PARENT_CALL_ID"];
        let saved: Vec<_> = keys.iter().map(|k| (*k, std::env::var_os(k))).collect();
        for key in keys {
            std::env::set_var(key, "E5GRANT-test");
        }
        let scrubbed: Vec<String> = super::credential_env_keys_to_scrub()
            .into_iter()
            .map(|k| k.to_string_lossy().into_owned())
            .collect();
        for (key, value) in saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
        for key in keys {
            assert!(scrubbed.iter().any(|s| s == key), "{key} not scrubbed");
        }
        let production = include_str!("agent_sdk.rs")
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .expect("production part");
        assert_eq!(
            production.matches("credential_env_keys_to_scrub()").count(),
            3,
            "the definition plus the two claude spawns"
        );
    }

    /// chela#1288 F6: the subprocess drops every key of the shared credential list, provider
    /// API keys included, while `claude` keeps its own credential store. Env is process-global, so
    /// the keys are set and restored inside one test.
    #[test]
    fn subprocess_scrub_covers_provider_keys_and_keeps_home() {
        let _guard = crate::test_env_lock();
        let keys = [
            "DEEPSEEK_API_KEY",
            "OPENCODE_API_KEY",
            "OPENAI_API_KEY",
            "GLM_API_KEY",
        ];
        let saved: Vec<_> = keys.iter().map(|k| (*k, std::env::var_os(k))).collect();
        for key in keys {
            std::env::set_var(key, "fixture");
        }
        let scrubbed: Vec<String> = super::credential_env_keys_to_scrub()
            .into_iter()
            .map(|k| k.to_string_lossy().into_owned())
            .collect();
        for (key, value) in saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
        for key in keys {
            assert!(scrubbed.iter().any(|s| s == key), "{key} not scrubbed");
        }
    }

    use serde_json::Value;

    /// chela#1178 T4: an unsupported OS refuses before the spawn; the unix positive
    /// control shows the counter moves, so zero is not a dead counter.
    #[tokio::test]
    async fn spawn_claude_refuses_before_spawn_when_unsupported() {
        let before = super::CLAUDE_SPAWNS.with(std::cell::Cell::get);
        let mut cmd = tokio::process::Command::new("true");
        let refused = super::spawn_claude(false, &mut cmd);
        assert!(refused.is_err_and(|e| e.kind() == std::io::ErrorKind::Unsupported));
        assert_eq!(super::CLAUDE_SPAWNS.with(std::cell::Cell::get), before);
        #[cfg(unix)]
        {
            cmd = tokio::process::Command::new("sleep");
            cmd.arg("30");
            let (mut child, group) = super::spawn_grouped_claude(&mut cmd).expect("spawns");
            let pid = group.unwrap().unwrap().pgid();
            // SAFETY: queries our live child.
            let ids = unsafe { (libc::getsid(pid), libc::getpgid(pid)) };
            child.kill().await.unwrap();
            assert_eq!(ids, (pid, pid));
            assert_eq!(super::CLAUDE_SPAWNS.with(std::cell::Cell::get), before + 1);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_claude_clears_signal_mask_and_bash_env() {
        use std::os::unix::process::ExitStatusExt as _;
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args([
            "-c",
            "test -z \"${BASH_ENV+x}\" || exit 41; kill -TERM $$; exit 42",
        ]);
        cmd.env("BASH_ENV", "poison");
        // SAFETY: mask changes affect only this thread, and the old mask is restored before await.
        let child = unsafe {
            let mut set = std::mem::zeroed();
            let mut old = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGTERM);
            assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old), 0);
            let child = super::spawn_grouped_claude(&mut cmd);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut()),
                0
            );
            child
        };
        let (mut child, group) = child.unwrap();
        let _group = group.unwrap().unwrap();
        let status = child.wait().await.unwrap();
        assert_eq!(
            status.signal(),
            Some(libc::SIGTERM),
            "41 means BASH_ENV was inherited; 42 means SIGTERM was blocked: {status}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_block_waits_for_the_reply_write() {
        use super::{AgentLiveEvent, AgentSession, LiveSink};
        use chela_kernel::{BridgeCallResult, BridgeTool, BridgeToolHandler};
        use std::{cell::RefCell, process::Stdio, sync::Arc, time::Duration};
        use tokio::{io::BufReader, process::Command};

        struct Deny;
        impl BridgeToolHandler for Deny {
            fn list_tools(&self) -> Vec<BridgeTool> {
                Vec::new()
            }
            fn call_tool(&mut self, _: &str, _: &str) -> BridgeCallResult {
                BridgeCallResult::PolicyDeniedTerminal {
                    policy_id: "test-policy".into(),
                    // Larger than the pipe; the child never reads from it.
                    reason: "x".repeat(2 * 1024 * 1024),
                }
            }
        }

        struct Trace<'a>(&'a RefCell<Vec<&'static str>>);
        impl LiveSink for Trace<'_> {
            fn agent_live(&self) -> bool {
                true
            }
            fn agent_event(&mut self, event: AgentLiveEvent<'_>) {
                self.0.borrow_mut().push(match event {
                    AgentLiveEvent::ToolCall { .. } => "call",
                    AgentLiveEvent::ToolFinished {
                        result: BridgeCallResult::PolicyDeniedTerminal { .. },
                        ..
                    } => "terminal",
                    _ => panic!("unexpected agent event"),
                });
            }
            fn delta(&mut self, _: &str) {}
            fn discard(&mut self) {}
        }

        let mut child = Command::new("/bin/sh")
            .args(["-c", "kill -STOP $$"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = i32::try_from(child.id().unwrap()).unwrap();
        let mut session = AgentSession {
            stdin: child.stdin.take().unwrap(),
            reader: BufReader::new(child.stdout.take().unwrap()),
            child,
            group: None,
            stderr_task: None,
            stderr_had_auth: Arc::default(),
            stderr_too_old: Arc::default(),
            session_id: String::new(),
            initialized: true,
            startup_deadline: super::STARTUP_DEADLINE,
            turn_sent: true,
            turn_model_output: false,
            turn_rejected: false,
            turn_calls: Vec::new(),
            seen_result: false,
        };
        let request = serde_json::json!({
            "request_id": "test", "request": {"subtype": "mcp_message", "message": {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "test"}
            }}
        });
        let trace = RefCell::new(Vec::new());
        let (mut sink, mut events, mut bridge) = (Trace(&trace), Vec::new(), Deny);
        let reply =
            session.answer_control_request(&request, &mut bridge, &mut events, None, &mut sink);
        tokio::pin!(reply);
        assert!(futures_util::poll!(&mut reply).is_pending());
        assert_eq!(*trace.borrow(), ["call"]);

        // SAFETY: pid identifies our unreaped child; closing its pipe fails the pending write.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
        let error = tokio::time::timeout(Duration::from_secs(5), reply)
            .await
            .expect("reply write did not finish")
            .unwrap_err();
        assert_eq!(error.policy_id(), Some("test-policy"));
        assert_eq!(*trace.borrow(), ["call", "terminal"]);
    }

    /// chela#1014 addendum E (codex QA r1 #5): SDK stderr is credential-scrubbed and
    /// control-free — a token, TAB, U+061C and U+2060 go; ZWNJ/ZWJ stay. The subtype
    /// echo takes the same path. Fake token shape built at runtime.
    #[test]
    fn sdk_diag_scrubs_tokens_and_format_chars() {
        let tok = format!("ghp_{}", "T".repeat(36));
        let out = super::sanitize_diag(&format!("e {tok}\t\u{061C}x\u{2060}y \u{200C}\u{200D}\n"));
        assert_eq!(out, "e [REDACTED:github-token] xy \u{200C}\u{200D}\n");
        let sub = super::unsupported_subtype_line(&format!("a\u{1b}]52;{tok}\u{7}\nb"));
        assert_eq!(
            sub,
            "[agent_sdk] unsupported control_request subtype: a]52;[REDACTED:github-token] b \
             — sending error"
        );
    }

    /// Every line `StderrLines` prints for `input`, the end-of-stream summary included.
    fn stderr_out(input: &[&str]) -> Vec<String> {
        let mut lines = super::StderrLines::default();
        let mut out: Vec<String> = input.iter().flat_map(|l| lines.line(l)).collect();
        out.extend(lines.finish());
        out
    }

    /// B11 r2 T5 (N2, B6, B8): a private key printed over several stderr lines shows none
    /// of its body lines nor its END line — one summary line instead; prose after it
    /// prints; a one-line key leaves no state behind. Fake key built at runtime.
    #[test]
    fn drain_stderr_withholds_private_key_body() {
        let body = format!("MIIEvQIBADANBg{}", "kq".repeat(25));
        let out = stderr_out(&[
            "QA-PEM -----BEGIN RSA PRIVATE KEY-----\n",
            "Proc-Type: 4,ENCRYPTED\n",
            &format!("{body}\n"),
            "\n",
            &format!("{body}==\n"),
            "-----END RSA PRIVATE KEY-----\n",
            "after the key\n",
        ]);
        assert_eq!(
            out,
            [
                "[claude] QA-PEM [REDACTED:private-key]\n",
                "[claude] [REDACTED:private-key] (5 lines withheld)\n",
                "[claude] after the key\n",
            ]
        );
        let out = stderr_out(&[
            &format!("k -----BEGIN EC PRIVATE KEY-----{body}-----END EC PRIVATE KEY----- t\n"),
            &format!("{body}\n"),
        ]);
        assert_eq!(
            out,
            [
                "[claude] k [REDACTED:private-key] t\n".to_string(),
                format!("[claude] {body}\n"),
            ]
        );
    }

    /// B11 r2 T6 (N2, B7): with no END marker the withheld run ends at the first line that
    /// is not key body — that line IS printed — or at the end of the stream.
    #[test]
    fn drain_stderr_key_state_ends_at_prose() {
        let body = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3ODkw";
        let out = stderr_out(&[
            "-----BEGIN OPENSSH PRIVATE KEY-----\n",
            &format!("{body}\n"),
            "error: cannot load key\n",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n",
            "Version: x\n",
            &format!("{body}\n"),
        ]);
        assert_eq!(
            out,
            [
                "[claude] [REDACTED:private-key]\n",
                "[claude] [REDACTED:private-key] (1 lines withheld)\n",
                "[claude] error: cannot load key\n",
                "[claude] [REDACTED:private-key]\n",
                "[claude] [REDACTED:private-key] (2 lines withheld)\n",
            ]
        );
    }

    /// B37 (#1075): a prose word among the key lines is printed and does NOT end the
    /// run, so every body line after it stays withheld (counted in the same run).
    #[test]
    fn drain_stderr_prose_word_is_printed_without_ending_the_key_run() {
        let body = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3ODkw";
        let out = stderr_out(&[
            "-----BEGIN OPENSSH PRIVATE KEY-----\n",
            &format!("{body}\n"),
            "ok\n",
            &format!("{body}x\n"),
            &format!("{body}y\n"),
            "-----END OPENSSH PRIVATE KEY-----\n",
        ]);
        assert_eq!(
            out,
            [
                "[claude] [REDACTED:private-key]\n",
                "[claude] ok\n",
                "[claude] [REDACTED:private-key] (4 lines withheld)\n",
            ]
        );
        assert!(!out.join("").contains("QUJD"));
        for word in ["ERROR", "Done", "failed", "Eof"] {
            let out = stderr_out(&[
                "-----BEGIN OPENSSH PRIVATE KEY-----\n",
                &format!("{body}\n"),
                &format!("{word}\n"),
            ]);
            assert!(
                out.contains(&format!("[claude] {word}\n")),
                "{word}: {out:?}"
            );
        }
        // A short lowercase tail is not a prose word: it stays withheld.
        let out = stderr_out(&[
            "-----BEGIN OPENSSH PRIVATE KEY-----\n",
            &format!("{body}\n"),
            "abcd\n",
            "-----END OPENSSH PRIVATE KEY-----\n",
        ]);
        assert_eq!(
            out,
            [
                "[claude] [REDACTED:private-key]\n",
                "[claude] [REDACTED:private-key] (3 lines withheld)\n",
            ]
        );
    }

    /// chela#1132: the END line ends the run and is itself withheld; prose after it prints.
    #[test]
    fn key_run_ends_at_end_marker_and_withholds_it() {
        let body = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3ODkw";
        let out = stderr_out(&[
            "-----BEGIN PRIVATE KEY-----\n",
            &format!("{body}\n"),
            "-----END PRIVATE KEY-----\n",
            &format!("{body}\n"),
        ]);
        assert_eq!(
            out[1],
            "[claude] [REDACTED:private-key] (2 lines withheld)\n"
        );
        assert_eq!(out[2], format!("[claude] {body}\n"));
        assert!(!out[..2].join("").contains("END PRIVATE"));
    }

    /// chela#1132: past the cap the notice prints ONCE and the run stays open: every later key
    /// line (and the END line) is withheld; prose after the run still prints.
    #[test]
    fn key_run_cap_keeps_withholding_the_tail() {
        assert_eq!(super::KEY_RUN_LINE_CAP, 64);
        let body = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3ODkw";
        let mut input = vec!["-----BEGIN PRIVATE KEY-----\n".to_string()];
        input.extend((0..70).map(|_| format!("{body}\n")));
        input.push("-----END PRIVATE KEY-----\n".to_string());
        input.push("after the key\n".to_string());
        let refs: Vec<&str> = input.iter().map(String::as_str).collect();
        let out = stderr_out(&refs);
        assert_eq!(
            out,
            [
                "[claude] [REDACTED:private-key]\n",
                "[claude] [REDACTED:private-key] (line cap 64 reached; further key lines withheld)\n",
                "[claude] after the key\n",
            ]
        );
        assert!(!out.join("").contains("QUJD"));
        // An END-less capped run ends at a non-key line, which prints.
        let mut input = vec!["-----BEGIN PRIVATE KEY-----\n".to_string()];
        input.extend((0..70).map(|_| format!("{body}\n")));
        input.push("error: cannot load key\n".to_string());
        let refs: Vec<&str> = input.iter().map(String::as_str).collect();
        let out = stderr_out(&refs);
        assert_eq!(out.len(), 3, "{out:?}");
        assert_eq!(out[2], "[claude] error: cannot load key\n");
    }

    /// chela#1132: a long, almost-all-base64 line with a stray character stays withheld.
    #[test]
    fn key_run_withholds_dense_base64_line_with_stray_char() {
        let dense = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3ODkw error";
        assert!(!super::is_key_body(dense));
        let out = stderr_out(&[
            "-----BEGIN PRIVATE KEY-----\n",
            &format!("{dense}\n"),
            "-----END PRIVATE KEY-----\n",
        ]);
        assert_eq!(out.len(), 2, "{out:?}");
        assert!(!out.join("").contains("QUJD"));
        // Prose of the same length is not dense: it prints and ends the run.
        let out = stderr_out(&[
            "-----BEGIN PRIVATE KEY-----\n",
            "the subprocess could not load that key file at all\n",
        ]);
        assert!(out.contains(
            &"[claude] the subprocess could not load that key file at all\n".to_string()
        ));
    }

    /// chela#1126: no result event is an in-band warning that names the truncation.
    #[test]
    fn no_result_event_warns_in_band() {
        assert!(matches!(
            super::no_result_warning(3),
            chela_kernel::AssistantEvent::ProviderWarning(m)
                if m.contains("without result event") && m.contains("(events collected: 3)")
        ));
    }

    /// chela#1014 addendum E: an invalid UTF-8 stderr line neither ends the drain nor drops
    /// the next line — the auth signal on the line after it is still seen.
    #[tokio::test]
    async fn sdk_stderr_drain_survives_invalid_utf8() {
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let input: &[u8] = b"bad \xc2\x9b \xed\xa0\x80 line\nNot logged in \xc2\xb7 run /login\n";
        super::drain_stderr(input, flag.clone(), std::sync::Arc::default()).await;
        assert!(flag.load(std::sync::atomic::Ordering::Acquire));
    }

    #[test]
    fn parse_assistant_text_block() {
        let raw = r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"Hello world"}]}}"#;
        let v: Value = serde_json::from_str(raw).unwrap();
        let blocks = v.pointer("/message/content").unwrap().as_array().unwrap();
        let text = blocks[0].get("text").unwrap().as_str().unwrap();
        assert_eq!(text, "Hello world");
    }

    #[test]
    fn parse_result_with_usage() {
        let raw = r#"{"type":"result","session_id":"abc","usage":{"input_tokens":100,"output_tokens":50}}"#;
        let v: Value = serde_json::from_str(raw).unwrap();
        let input = v.pointer("/usage/input_tokens").unwrap().as_u64().unwrap();
        let output = v.pointer("/usage/output_tokens").unwrap().as_u64().unwrap();
        assert_eq!(input, 100);
        assert_eq!(output, 50);
    }

    #[test]
    fn usage_from_json_reads_all_four_fields_and_defaults_the_absent_ones() {
        // Both cache fields were hardcoded 0 here until chela#108, which made every
        // agent-sdk turn report near-zero occupancy — cache is where the tokens are.
        let full: Value = serde_json::from_str(
            r#"{"input_tokens":8,"output_tokens":47,"cache_creation_input_tokens":137,"cache_read_input_tokens":21150}"#,
        )
        .unwrap();
        let usage = super::usage_from_json(&full).expect("a full object is readable");
        assert_eq!(usage.input_tokens, 8);
        assert_eq!(usage.output_tokens, 47);
        assert_eq!(usage.cache_creation_input_tokens, 137);
        assert_eq!(usage.cache_read_input_tokens, 21150);

        // An older CLI that omits the cache fields must not panic or read garbage. One
        // readable field is still a measurement, so this is `Some` with zeros beside it.
        let sparse: Value = serde_json::from_str(r#"{"input_tokens":8}"#).unwrap();
        let usage = super::usage_from_json(&sparse).expect("one readable field is a reading");
        assert_eq!(usage.input_tokens, 8);
        assert_eq!(usage.cache_read_input_tokens, 0);
        assert_eq!(usage.output_tokens, 0);
    }

    /// chela#1003 review: an entry with only some of the two required counts is not a whole
    /// usage; the absent count must not become a priced 0.
    #[test]
    fn model_usage_partial_entry_is_usage_missing() {
        let usage_of = |json: &str| {
            let result: Value = serde_json::from_str(json).unwrap();
            super::model_usage(&result)
                .into_iter()
                .map(|n| n.1)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            usage_of(r#"{"modelUsage":{"claude-opus-4-10":{"inputTokens":5}}}"#),
            [None],
            "no outputTokens"
        );
        assert_eq!(
            usage_of(
                r#"{"modelUsage":{"claude-opus-4-10":{"outputTokens":5,"cacheReadInputTokens":2}}}"#
            ),
            [None],
            "no inputTokens"
        );
        let mixed = usage_of(
            r#"{"modelUsage":{"claude-opus-4-10":{"inputTokens":7,"outputTokens":3},
                "claude-haiku-5-5":{"inputTokens":5}}}"#,
        );
        assert!(mixed[0].is_none(), "partial entry: {mixed:?}");
        assert!(mixed[1].is_some(), "whole entry: {mixed:?}");
    }

    /// chela#1003: `modelUsage` entries become `agent/` models with their own usage; an
    /// entry without whole counts has none, `<synthetic>` is skipped, a hostile key is inert.
    #[test]
    fn model_usage_reads_each_entry_and_never_invents_counts() {
        let result: Value = serde_json::from_str(
            r#"{"modelUsage":{
                "claude-opus-4-10":{"inputTokens":7,"outputTokens":3,"cacheReadInputTokens":5,"cacheCreationInputTokens":2,"costUSD":1.5},
                "claude-haiku-5-5":{"outputTokens":9},
                "claude-sonnet-5-5":{"inputTokens":-1,"outputTokens":9},
                "<synthetic>":{"inputTokens":1,"outputTokens":1},
                "x\u001b y":{"costUSD":2}}}"#,
        )
        .unwrap();
        let named = super::model_usage(&result);
        let models: Vec<_> = named.iter().map(|n| n.0.as_str()).collect();
        let want = [
            "claude-haiku-5-5",
            "claude-opus-4-10",
            "claude-sonnet-5-5",
            "x??y",
        ];
        assert_eq!(models, want.map(|m| format!("agent/{m}")));
        let usage: Vec<_> = named.iter().map(|n| n.1).collect();
        let opus = usage[1].expect("whole counts");
        assert_eq!((opus.input_tokens, opus.output_tokens), (7, 3), "{usage:?}");
        assert_eq!(
            (
                opus.cache_read_input_tokens,
                opus.cache_creation_input_tokens
            ),
            (5, 2)
        );
        assert!(usage[0].is_none() && usage[2].is_none() && usage[3].is_none());
        assert!(super::model_usage(&serde_json::json!({ "modelUsage": 3 })).is_empty());
        assert!(super::model_usage(&serde_json::json!({})).is_empty());
    }

    #[test]
    fn an_unreadable_usage_object_is_not_measured_as_zero() {
        // The distinction this test exists for: a measured zero means "the context is
        // empty", which zeroes `latest_turn`, drives occupancy to 0% and silences the
        // compaction trigger for the rest of the run. Nothing-readable must be `None` so
        // the caller emits no event and the last real measurement stands.
        for raw in [
            "null",                    // "usage": null
            "{}",                      // present but empty
            r#"{"input_tokens":"8"}"#, // stringified by a proxy
            r#"{"input_tokens":8.0}"#, // re-serialised as a float
            r#"{"input_tokens":-1}"#,  // negative
            r#"{"unrelated":1}"#,      // no field we know
        ] {
            let value: Value = serde_json::from_str(raw).unwrap();
            assert_eq!(
                super::usage_from_json(&value),
                None,
                "{raw} was read as a measurement"
            );
        }

        // ...and a single good field among bad ones still counts as measured.
        let mixed: Value =
            serde_json::from_str(r#"{"input_tokens":"8","output_tokens":47}"#).expect("valid json");
        let usage = super::usage_from_json(&mixed).expect("one good field is a reading");
        assert_eq!(usage.output_tokens, 47);
        assert_eq!(usage.input_tokens, 0);
    }

    #[test]
    fn a_result_total_is_not_a_turns_occupancy() {
        // The measurement recorded on `usage_from_json`, as a fixture: `result.usage` is the
        // per-turn figures SUMMED. Occupancy is the last turn's input side (21_295 here),
        // not the total (42_455) — this test exists so that a future change reading the
        // result total for occupancy has to argue with a number rather than with a comment.
        let turn_one: Value = serde_json::from_str(
            r#"{"input_tokens":10,"output_tokens":3,"cache_creation_input_tokens":3614,"cache_read_input_tokens":17536}"#,
        ).unwrap();
        let turn_two: Value = serde_json::from_str(
            r#"{"input_tokens":8,"output_tokens":47,"cache_creation_input_tokens":137,"cache_read_input_tokens":21150}"#,
        ).unwrap();
        let result_total: Value = serde_json::from_str(
            r#"{"input_tokens":18,"output_tokens":158,"cache_creation_input_tokens":3751,"cache_read_input_tokens":38686}"#,
        ).unwrap();

        let (one, two, total) = (
            super::usage_from_json(&turn_one).expect("readable"),
            super::usage_from_json(&turn_two).expect("readable"),
            super::usage_from_json(&result_total).expect("readable"),
        );
        let occupancy = |u: chela_kernel::TokenUsage| {
            u.input_tokens + u.cache_creation_input_tokens + u.cache_read_input_tokens
        };
        assert_eq!(
            one.input_tokens + two.input_tokens,
            total.input_tokens,
            "the result total is not the sum of the turns — re-measure before trusting it"
        );
        assert_eq!(occupancy(two), 21_295);
        assert_eq!(occupancy(total), 42_455);
    }

    #[test]
    fn parse_error_event() {
        let raw = r#"{"type":"error","error":{"message":"rate limited"}}"#;
        let v: Value = serde_json::from_str(raw).unwrap();
        let msg = v["error"]["message"].as_str().unwrap();
        assert_eq!(msg, "rate limited");
    }

    #[test]
    fn is_auth_signal_detects_api_error_types() {
        assert!(super::is_auth_signal("authentication_error"));
        assert!(super::is_auth_signal("permission_error"));
        assert!(super::is_auth_signal("Unauthorized"));
        assert!(super::is_auth_signal("403 Forbidden"));
        assert!(super::is_auth_signal("invalid API key"));
        assert!(super::is_auth_signal("invalid api_key header"));
        assert!(super::is_auth_signal("login required"));
        assert!(super::is_auth_signal("not authenticated"));
        assert!(super::is_auth_signal("expired OAuth token"));
    }

    /// chela#1004: the CLI's "Not logged in" diagnostic is an auth failure.
    #[test]
    fn is_auth_signal_detects_not_logged_in() {
        assert!(super::is_auth_signal("Not logged in · Please run /login"));
    }

    /// chela#1004: a block repeating the streamed deltas is not added twice; an auth phrase
    /// split across pieces is matched; the cap is on the total, on a char boundary.
    #[test]
    fn synthetic_text_dedupes_matches_split_auth_and_caps_the_total() {
        let mut t = super::SyntheticText::default();
        t.add("API Error: ", false);
        t.add("529 overloaded", false);
        t.add("API Error: 529 overloaded", true);
        assert_eq!(t.text, "API Error: 529 overloaded");
        assert!(!t.auth);
        let mut t = super::SyntheticText::default();
        t.add("Not logged", false);
        t.add(" in", false);
        assert!(t.auth, "split across deltas");
        let mut t = super::SyntheticText::default();
        t.add(&"x".repeat(5000), true);
        t.add("Invalid API", false);
        t.add(" key", false);
        assert!(t.auth, "split past the cap");
        let mut t = super::SyntheticText::default();
        for _ in 0..3 {
            t.add(&"\u{e9}".repeat(1500), false);
        }
        assert!(
            t.text.len() <= super::SYNTHETIC_TEXT_CAP,
            "{}",
            t.text.len()
        );
        assert!(t.text.len() > super::SYNTHETIC_TEXT_CAP - 2);
    }

    /// chela#1004 B6a R1 (codex QA 2, review): past the cap the oldest text goes, so the
    /// last message is named; the total stays within the cap, the separator included — at
    /// exactly the cap too.
    #[test]
    fn synthetic_text_keeps_the_last_message_within_the_cap() {
        let cap = super::SYNTHETIC_TEXT_CAP;
        for first in [5000, cap, cap - 1] {
            for block in [true, false] {
                let mut t = super::SyntheticText::default();
                t.add(&"x".repeat(first), true);
                t.add("LATEST_MARKER", block);
                assert!(t.text.len() <= cap, "{first} {block}: {}", t.text.len());
                assert!(t.text.ends_with("LATEST_MARKER"), "{first} {block}");
                assert!(t.describe().ends_with("LATEST_MARKER"), "{first} {block}");
            }
        }
        let mut t = super::SyntheticText::default();
        t.add(&"\u{e9}".repeat(3000), true);
        t.add("LATEST_MARKER", true);
        assert!(t.text.len() <= cap && t.text.ends_with(" LATEST_MARKER"));
    }

    /// chela#1004 B6a R1 (codex QA, minor): only a block repeating the deltas streamed
    /// since the last block is dropped, never one matching any earlier text.
    #[test]
    fn synthetic_text_drops_only_a_block_repeating_the_streamed_deltas() {
        let mut t = super::SyntheticText::default();
        for block in ["start: LATEST_MARKER", "other context", "LATEST_MARKER"] {
            t.add(block, true);
        }
        assert_eq!(t.text, "start: LATEST_MARKER other context LATEST_MARKER");
        let mut t = super::SyntheticText::default();
        t.add("first ", false);
        t.add("second", false);
        t.add("first", true);
        t.add("second", true);
        t.add("second", true);
        assert_eq!(t.text, "first second second");
    }

    /// T19 (chela#1017): deltas cut at the cap, then a block LONGER than the kept prefix —
    /// the block is the latest message and is kept, not dropped as a repeat.
    #[test]
    fn synthetic_text_capped_delta_keeps_the_latest_block() {
        let mut t = super::SyntheticText::default();
        t.add(&format!("{}OLD", "x".repeat(4096)), false);
        t.add(&format!("{}LATEST_MARKER", "x".repeat(4096)), true);
        assert!(t.describe().ends_with("LATEST_MARKER"), "{}", t.describe());
        assert!(t.text.len() <= super::SYNTHETIC_TEXT_CAP);
    }

    /// T20 (chela#1017): whitespace-only deltas past the cap trim to "" — a following
    /// block is still kept.
    #[test]
    fn synthetic_text_whitespace_capped_delta_keeps_the_block() {
        let mut t = super::SyntheticText::default();
        t.add(&" ".repeat(4097), false);
        t.add("LATEST_MARKER", true);
        assert!(
            t.text.ends_with("LATEST_MARKER"),
            "{:?}",
            &t.text[t.text.len() - 20..]
        );
        assert_eq!(t.describe(), "LATEST_MARKER");
    }

    /// chela#1004: the rejection names the tail (the last message), sanitized — multi-byte
    /// text stays whole, control and bidi characters go, and an all-control text is named.
    #[test]
    fn synthetic_text_describe_names_the_sanitized_tail() {
        let mut t = super::SyntheticText::default();
        t.add(&"old ".repeat(300), true);
        t.add("ล่าสุด \u{1b}[31mlast\u{202e} message", true);
        let what = t.describe();
        assert!(what.ends_with("ล่าสุด [31mlast message"), "{what}");
        assert_eq!(what.chars().count(), super::SYNTHETIC_TAIL_CHARS);
        let mut t = super::SyntheticText::default();
        t.add("\u{1b}\u{7}\u{200b}\n", true);
        assert_eq!(t.describe(), "only <synthetic> frames");
        assert_eq!(
            super::SyntheticText::default().describe(),
            "only <synthetic> frames"
        );
    }

    #[test]
    fn is_auth_signal_rejects_non_auth() {
        assert!(!super::is_auth_signal("rate limited"));
        assert!(!super::is_auth_signal("internal server error"));
        assert!(!super::is_auth_signal("context window exceeded"));
        assert!(!super::is_auth_signal("timeout"));
        assert!(!super::is_auth_signal(""));
    }

    #[test]
    fn cost_tail_is_cumulative_minus_last_turn() {
        use chela_kernel::TokenUsage;
        let last_turn = TokenUsage {
            input_tokens: 8,
            output_tokens: 47,
            cache_creation_input_tokens: 137,
            cache_read_input_tokens: 21150,
        };
        let cumulative = TokenUsage {
            input_tokens: 18,
            output_tokens: 97,
            cache_creation_input_tokens: 3751,
            cache_read_input_tokens: 38686,
        };
        let tail = TokenUsage {
            input_tokens: cumulative
                .input_tokens
                .saturating_sub(last_turn.input_tokens),
            output_tokens: cumulative
                .output_tokens
                .saturating_sub(last_turn.output_tokens),
            cache_creation_input_tokens: cumulative
                .cache_creation_input_tokens
                .saturating_sub(last_turn.cache_creation_input_tokens),
            cache_read_input_tokens: cumulative
                .cache_read_input_tokens
                .saturating_sub(last_turn.cache_read_input_tokens),
        };
        assert_eq!(tail.input_tokens, 10);
        assert_eq!(tail.output_tokens, 50);
        assert_eq!(tail.cache_creation_input_tokens, 3614);
        assert_eq!(tail.cache_read_input_tokens, 17536);
        assert!(tail.total_tokens() > 0);
    }
}
