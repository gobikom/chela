use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

use chela_policy::{is_command_tool, Approval, PolicyContext, PolicyDecision, PolicyEngine};
use serde_json::Value;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use wait_timeout::ChildExt;

/// When the hook process fails (non-zero exit, timeout, crash).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailMode {
    /// Treat hook failure as denial.
    Closed,
    /// Treat hook failure as pass.
    Open,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct HookConfig {
    pub tool: String,
    #[serde(default, alias = "match")]
    pub match_pattern: Option<String>,
    pub command: Vec<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub fail_mode: Option<FailMode>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct CompactHookConfig {
    #[serde(default)]
    pub matcher: Option<String>,
    pub command: Vec<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub fail_mode: Option<FailMode>,
}

pub struct CompactHookPayload<'a> {
    pub trigger: &'a str,
    pub session_id: &'a str,
    pub cwd: &'a str,
    pub custom_instructions: &'a str,
    /// chela#865: a Claude-Code-shaped JSONL of the session's recent text
    /// turns, written by the kernel for this one attempt and removed after
    /// it. Empty when there is no session text or the file could not be
    /// written — the hook then sees `""`, the same as "no transcript".
    pub transcript_path: &'a str,
    /// chela#43 P6-b (shadow): the ledger digest, or the kind of its failure. `None` means the
    /// mode is off (or hermetic) and leaves the hook JSON exactly as it was.
    pub ledger_digest: Option<&'a LedgerDigestField>,
}

/// The `ledger_digest` field of a compact hook's stdin JSON. Informational: no hook may rely on
/// it for safety, and `text` is untrusted worker text, sanitized but not prompt-safe.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LedgerDigestPayload {
    pub text: String,
    pub queues: u32,
    /// Tasks `leased` or `running`.
    pub in_flight: u64,
    pub expired_unreclaimed: u64,
    pub truncated: bool,
    /// A digest cap was above its ceiling and the ceiling was used.
    pub clamped: bool,
    /// What a scoped read cannot see (chela#127, chela#134). Structured only: the prompt-bound
    /// `text` carries the scoped marker and never the cross-project counts.
    pub hidden_legacy: LedgerDigestHiddenLegacy,
}

/// `hidden_legacy` in the structured digest payload (chela#134).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct LedgerDigestHiddenLegacy {
    /// Rows stored under another spelling that resolves to this cwd.
    pub rows: u64,
    /// Rows stored under an unresolved lexical alias of this cwd.
    pub unknown: u64,
    /// Unresolved rows under a spelling that is not an alias of this cwd (another project).
    pub cross_project: u64,
    pub capped: bool,
    /// The scan failure cause, `other(<code>)` keeping the SQLite result code.
    pub failed: Option<String>,
    /// Typed resolve causes behind the scoped `unknown` rows only.
    pub unknown_causes: LedgerDigestUnknownCauses,
    /// Stored `cwd` values that are not text / not UTF-8 (never fatal to the scan).
    pub unresolvable_rows: u64,
}

/// [`LedgerDigestHiddenLegacy::unknown_causes`] (chela#134 Low: typed resolve errors).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct LedgerDigestUnknownCauses {
    pub missing: u64,
    pub not_absolute: u64,
    pub not_a_directory: u64,
    pub permission: u64,
    pub symlink_loop: u64,
    pub other: u64,
}

/// The `ledger_digest` value: the digest, or `{"error": "<kind>"}` when it could not be made, so
/// a comparator can tell a failed digest from an empty one. `kind` is a fixed token, never
/// ledger text.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(untagged)]
pub enum LedgerDigestField {
    Digest(LedgerDigestPayload),
    Failed { error: &'static str },
}

/// `input` plus the optional `ledger_digest` key.
fn compact_input(mut input: serde_json::Value, p: &CompactHookPayload<'_>) -> String {
    if let (Some(d), Some(obj)) = (p.ledger_digest, input.as_object_mut()) {
        obj.insert("ledger_digest".into(), serde_json::json!(d));
    }
    input.to_string()
}

/// chela#844 W3-3 re-plan (Invariant O): what a PreCompact gate decided, as a
/// value `run_pre_compact` RETURNS rather than a `Result` it also prints
/// through — the kernel owns every consumer (stderr, observer, wire event);
/// this function owns none of them. Rounds 1-3 each found a different place
/// where a block or a fail-open failure was lost between here and a
/// consumer; a typed, never-collapsed return is the fix for the family, not
/// another site patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreCompactOutcome {
    /// Every matched hook exited 0 (or no hook matched and ran at all —
    /// distinguished from [`Self::NoHook`] only by `matched_any`, which
    /// callers don't need: both mean "compaction proceeds, nothing to say").
    Allow,
    /// A hook exited nonzero under fail-closed: a deliberate veto.
    /// `reason` is the sanitized, capped first stderr line, or the fixed
    /// fallback when stderr was empty. chela#986: when an earlier hook in the
    /// same attempt failed to run or was overridden, its reason follows after
    /// `; earlier: ` (bounded as in `join_reasons`).
    Blocked { reason: String },
    /// The hook infrastructure itself failed — spawn error or timeout — or a
    /// nonzero exit under fail-open: compaction proceeds, but the failure is
    /// still worth signalling (it is not the same as a clean pass). Spawn
    /// error and timeout take this path UNCONDITIONALLY, regardless of the
    /// configured `fail_mode`: `fail_mode` expresses how to treat the HOOK's
    /// OWN verdict (its exit code), not whether the harness trusts its own
    /// ability to run the hook at all.
    ///
    /// chela#864: a hook's own nonzero exit under fail-open is NOT this
    /// variant any more — that is [`Self::VetoOverridden`]. This one means
    /// the infrastructure failed (spawn error or timeout). chela#986: an
    /// overridden veto in the same attempt rides along in `reason` after
    /// `; a fail-open hook also said no: `.
    HookFailedOpen { reason: String },
    /// chela#864: a hook ran and said no (nonzero exit), but its `fail_mode`
    /// is open, so compaction proceeds anyway. Distinct from
    /// [`Self::HookFailedOpen`] so a dashboard can tell "the gate said no and
    /// was overridden" from "the gate is broken". When both happen in one
    /// run, the infrastructure failure wins: it is the louder signal.
    VetoOverridden { reason: String },
    /// No PreCompact hook matched this trigger (none configured, or all
    /// filtered out by `matcher`). No signal beyond today's.
    NoHook,
}

/// What a `PostCompact` run produced — mirrors [`PreCompactOutcome`]'s typed-
/// return discipline (chela#844 W3-3 Invariant O) for the symmetric advisory
/// hook: `run_post_compact` returns the full picture instead of collapsing a
/// failure to an `eprintln!` while returning only the text. The kernel's one
/// chokepoint in `compact_with` owns stderr, the observer, and the wire event
/// for both fields — this struct owns neither.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostCompactRun {
    /// Combined, sanitized stdout across all matching hooks that produced
    /// output, capped at the hook engine's `max_output` budget. `None` when
    /// no hook matched, or every matched hook that ran produced empty
    /// stdout.
    pub text: Option<String>,
    /// Set when at least one matched hook failed (nonzero exit, timeout, or
    /// spawn failure) during this run — the sanitized, capped reason from
    /// the LAST such failure. Independent of `text`: an earlier hook can
    /// still have contributed text before a later hook failed, since a
    /// failing hook contributes nothing but does not stop the loop (B9).
    pub failure: Option<String>,
}

fn default_timeout() -> u64 {
    5
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct HooksSection {
    #[serde(default, rename = "PreCompact")]
    pub pre_compact: Vec<CompactHookConfig>,
    #[serde(default, rename = "PostCompact")]
    pub post_compact: Vec<CompactHookConfig>,
    #[serde(default, rename = "PreToolUse")]
    pub pre_tool_use: Vec<HookConfig>,
    #[serde(default, rename = "PostToolUse")]
    pub post_tool_use: Vec<HookConfig>,
}

/// Strip control, bidi-override and zero-width characters from off-process
/// hook content (the hook's own stdout/stderr) before it reaches any
/// consumer. `\t` and `\n` pass through — unlike the single-line PreCompact
/// `reason` (already reduced to its first stderr line before this runs),
/// `PostCompact` stdout is genuinely multi-line and loses its structure
/// without them. No length cap here — callers that need one (PreCompact's
/// `reason`) compose it with `.take(n)`; `PostCompact` stdout has its own
/// byte budget enforced by the truncation logic around it, and applying a
/// second, smaller cap here would silently shrink that budget.
fn strip_unsafe_chars(text: &str) -> String {
    text.chars()
        .filter(|character| {
            (*character == '\t' || *character == '\n' || !character.is_control())
                && !matches!(character,
                    '\u{061C}'
                        | '\u{180E}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2060}'..='\u{2064}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}')
        })
        .collect()
}

/// chela#986 R3: `s` cut to `max` chars, with a visible `…` when anything was cut.
fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

/// chela#986 R3: several hook reasons joined with `; `, each clipped to 72
/// chars and at most three listed, then `(+N more)`. That keeps every
/// combined reason under the 512-char terminal cap, so no hook's failure is
/// dropped by the cap without a marker.
fn join_reasons(reasons: &[String]) -> String {
    let mut out: Vec<String> = reasons.iter().take(3).map(|r| clip(r, 72)).collect();
    if reasons.len() > 3 {
        out.push(format!("(+{} more)", reasons.len() - 3));
    }
    out.join("; ")
}

/// Strip control and bidi characters, and cap the length at 512, before a
/// PreCompact hook's `reason` (the hook's own first stderr line, entirely
/// off-process content) reaches stderr, the observer, the wire event, or
/// chela-tui.
///
/// Duplicated from `chela_kernel::compact::sanitise_for_terminal` rather than
/// imported: `chela-kernel` depends on `chela-hooks`, not the other way
/// around, so importing it here would be a dependency cycle. `chela-kernel`'s
/// own copy carries the identical doc note about duplicating
/// `chela-providers`' `sanitize_diag` for the same layering reason — this is
/// that precedent applied one layer further down. (chela#849 round 5, security
/// review Important #1: the hook `reason` was length-capped but never
/// control/bidi-filtered before reaching the terminal.)
fn sanitise_for_terminal(text: &str) -> String {
    strip_unsafe_chars(text).chars().take(512).collect()
}

#[derive(Clone)]
pub struct HookEngine {
    pre_compact: Vec<CompactHookConfig>,
    post_compact: Vec<CompactHookConfig>,
    pre_hooks: Vec<HookConfig>,
    post_hooks: Vec<HookConfig>,
    max_output: usize,
}

impl HookEngine {
    #[must_use]
    pub fn new(user: HooksSection) -> Self {
        Self {
            pre_compact: user.pre_compact,
            post_compact: user.post_compact,
            pre_hooks: user.pre_tool_use,
            post_hooks: user.post_tool_use,
            max_output: 4096,
        }
    }

    #[must_use]
    pub fn has_compact_hooks(&self) -> bool {
        !self.pre_compact.is_empty() || !self.post_compact.is_empty()
    }

    /// chela#162 151.3: whether a compaction with `trigger` runs a PreCompact (`pre`) or a
    /// PostCompact hook, by the matcher rule of `run_pre_compact` / `run_post_compact`.
    #[must_use]
    pub fn runs_compact_hook(&self, pre: bool, trigger: &str) -> bool {
        let hooks = [&self.post_compact, &self.pre_compact][usize::from(pre)];
        let matches = |h: &&CompactHookConfig| h.matcher.as_deref().is_none_or(|m| m == trigger);
        hooks.iter().any(|h| matches(&h))
    }

    #[must_use]
    pub fn has_hooks(&self) -> bool {
        !self.pre_hooks.is_empty() || !self.post_hooks.is_empty()
    }

    /// Gate compaction before it rewrites history. Manual defaults closed; auto defaults open.
    ///
    /// chela#844 W3-3 re-plan (Invariant O): returns the decision as a value —
    /// never prints, never collapses it to `Result<(), String>`. The caller
    /// (the kernel's one emit function) owns stderr, the observer, and the
    /// wire event; this function owns only the decision itself.
    #[must_use]
    pub fn run_pre_compact(&self, p: &CompactHookPayload<'_>) -> PreCompactOutcome {
        let input = serde_json::json!({
            "hook_event_name": "PreCompact",
            "trigger": p.trigger,
            "session_id": p.session_id,
            "cwd": p.cwd,
            "custom_instructions": p.custom_instructions,
            "transcript_path": p.transcript_path,
        });
        let input = compact_input(input, p);
        let mut matched_any = false;
        // chela#986 R2: every failing hook's reason is kept, not just the first.
        let mut infra: Vec<String> = Vec::new();
        let mut vetoes: Vec<String> = Vec::new();
        for hook in &self.pre_compact {
            if hook.matcher.as_deref().is_some_and(|m| m != p.trigger) {
                continue;
            }
            matched_any = true;
            let mode = hook.fail_mode.unwrap_or(if p.trigger == "auto" {
                FailMode::Open
            } else {
                FailMode::Closed
            });
            match run_hook_command(
                &hook.command,
                hook.timeout_secs,
                "compact",
                "PreCompact",
                &input,
                self.max_output,
            ) {
                Ok(run) if run.code == 0 => continue,
                Ok(run) => {
                    // A deliberate veto (the hook ran and said no) — `fail_mode`
                    // decides whether that veto is honored.
                    let stderr = run.stderr.lines().next().unwrap_or("");
                    let reason = if stderr.is_empty() {
                        "blocked by PreCompact hook (no reason given)".to_string()
                    } else {
                        stderr.to_string()
                    };
                    if mode == FailMode::Closed {
                        // An earlier hook that broke or was overridden still
                        // reaches the user inside the block's reason.
                        let earlier: Vec<String> = infra.into_iter().chain(vetoes).collect();
                        let reason = if earlier.is_empty() {
                            reason
                        } else {
                            format!(
                                "{}; earlier: {}",
                                clip(&reason, 200),
                                join_reasons(&earlier)
                            )
                        };
                        return PreCompactOutcome::Blocked {
                            reason: sanitise_for_terminal(&reason),
                        };
                    }
                    vetoes.push(reason);
                }
                // The hook infrastructure itself failed (couldn't spawn, ran
                // too long) — not a verdict from the hook, so `fail_mode`
                // does not apply: this always proceeds, signalled.
                Err(err) => {
                    infra.push(err);
                }
            }
        }
        // chela#864 precedence: Blocked (returned above) > HookFailedOpen >
        // VetoOverridden > Allow/NoHook.
        // chela#986 R1 (I2): infra still outranks the veto, but a veto that
        // was overridden is never dropped — its reason rides along.
        if !infra.is_empty() {
            let mut reason = join_reasons(&infra);
            if !vetoes.is_empty() {
                reason = format!(
                    "{reason}; a fail-open hook also said no: {}",
                    join_reasons(&vetoes)
                );
            }
            return PreCompactOutcome::HookFailedOpen {
                reason: sanitise_for_terminal(&reason),
            };
        }
        if !vetoes.is_empty() {
            return PreCompactOutcome::VetoOverridden {
                reason: sanitise_for_terminal(&join_reasons(&vetoes)),
            };
        }
        if matched_any {
            PreCompactOutcome::Allow
        } else {
            PreCompactOutcome::NoHook
        }
    }

    /// PostCompact is advisory. Capped, sanitized stdout becomes context for
    /// the next request. Mirrors `run_pre_compact`: never prints, never
    /// collapses a failure to a side-effecting log line — see
    /// [`PostCompactRun`].
    #[must_use]
    pub fn run_post_compact(
        &self,
        p: &CompactHookPayload<'_>,
        tokens_before: usize,
        tokens_after: usize,
        outcome: &str,
    ) -> PostCompactRun {
        let input = serde_json::json!({
            "hook_event_name": "PostCompact",
            "trigger": p.trigger,
            "session_id": p.session_id,
            "cwd": p.cwd,
            "custom_instructions": p.custom_instructions,
            "transcript_path": p.transcript_path,
            "tokens_before": tokens_before,
            "tokens_after": tokens_after,
            "outcome": outcome,
        });
        let input = compact_input(input, p);
        let mut output = String::new();
        let mut failure: Option<String> = None;
        for hook in &self.post_compact {
            if hook.matcher.as_deref().is_some_and(|m| m != p.trigger) {
                continue;
            }
            let remaining = self.max_output.saturating_sub(output.len());
            if remaining == 0 {
                break;
            }
            match run_hook_command(
                &hook.command,
                hook.timeout_secs,
                "compact",
                "PostCompact",
                &input,
                remaining + 1,
            ) {
                Ok(run) if run.code == 0 => {
                    // chela#844 W3-4 review (security, High): the hook's own
                    // stdout is off-process content exactly like the
                    // PreCompact `reason` above — strip it the same way,
                    // but without `sanitise_for_terminal`'s 512-char cap,
                    // which would silently shrink this function's own
                    // 4096-byte budget (B8).
                    let mut text = strip_unsafe_chars(&run.stdout);
                    if text.len() > remaining {
                        let mut end = remaining;
                        while !text.is_char_boundary(end) {
                            end -= 1;
                        }
                        text.truncate(end);
                        text.push_str("\n[truncated]");
                    }
                    if !text.is_empty() {
                        output.push_str(&text);
                    }
                }
                Ok(run) => {
                    let stderr = run.stderr.lines().next().unwrap_or("");
                    failure = Some(sanitise_for_terminal(&if stderr.is_empty() {
                        format!("PostCompact hook exited {}", run.code)
                    } else {
                        format!("PostCompact hook exited {} ({stderr})", run.code)
                    }));
                }
                Err(err) => {
                    failure = Some(sanitise_for_terminal(&format!(
                        "PostCompact hook failed: {err}"
                    )));
                }
            }
        }
        PostCompactRun {
            text: if output.is_empty() {
                None
            } else {
                Some(output)
            },
            failure,
        }
    }

    /// Run PreToolUse hooks. Returns Ok(()) if all pass, Err(reason) if any deny.
    pub fn run_pre_tool_use(&self, tool_name: &str, input: &str) -> Result<(), String> {
        for hook in &self.pre_hooks {
            if !matches_tool(hook, tool_name, input) {
                continue;
            }
            let fail_mode = hook.fail_mode.unwrap_or(FailMode::Closed);
            match run_hook_process(hook, tool_name, input, self.max_output) {
                Ok((0, _output)) => continue,
                Ok((_code, output)) => {
                    let reason = if output.is_empty() {
                        format!(
                            "hook denied: {}",
                            hook.command.first().map_or("?", String::as_str)
                        )
                    } else {
                        output.lines().next().unwrap_or("denied").to_string()
                    };
                    chela_transport::feprintln!(
                        "[chela] HOOK-DENIED: tool={} hook={} reason={}",
                        tool_name,
                        hook.command.first().map_or("?", String::as_str),
                        reason
                    );
                    return Err(reason);
                }
                Err(err) => match fail_mode {
                    FailMode::Closed => return Err(format!("hook error (fail-closed): {err}")),
                    FailMode::Open => {
                        chela_transport::feprintln!(
                            "[chela] WARNING: PreToolUse hook failed (fail-open): {err}"
                        );
                    }
                },
            }
        }
        Ok(())
    }

    /// Run PostToolUse hooks. Always succeeds (advisory only).
    pub fn run_post_tool_use(&self, tool_name: &str, input: &str, output: &str, is_error: bool) {
        for hook in &self.post_hooks {
            if !matches_tool(hook, tool_name, input) {
                continue;
            }
            let payload = serde_json::json!({
                "input": input,
                "output": output,
                "is_error": is_error,
            })
            .to_string();
            if let Err(err) = run_hook_process_for_event(
                hook,
                tool_name,
                "PostToolUse",
                &payload,
                self.max_output,
            ) {
                chela_transport::feprintln!("[chela] WARNING: PostToolUse hook failed: {err}");
            }
        }
    }
}

/// Validate trigger-specific hooks before starting the runtime.
pub fn validate_compact_hooks(hooks: &[CompactHookConfig]) -> Result<(), String> {
    for (i, hook) in hooks.iter().enumerate() {
        if hook.command.is_empty() {
            return Err(format!("hook[{i}]: command is empty"));
        }
        if hook.timeout_secs == 0 {
            return Err(format!("hook[{i}]: timeout_secs must be > 0"));
        }
        if hook
            .matcher
            .as_deref()
            .is_some_and(|m| m != "auto" && m != "manual")
        {
            return Err(format!("hook[{i}]: matcher must be manual or auto"));
        }
    }
    Ok(())
}

/// Extra validation for `PostCompact` hooks, on top of `validate_compact_hooks`.
/// `fail_mode` is accepted by the shared `CompactHookConfig` struct but has no
/// effect here — `PostCompact` is advisory on every trigger (`run_post_compact`
/// never reads it). Reject it at config-validation time instead of leaving an
/// operator to discover it only by reading `README.md` (chela#844 W3-4 review,
/// Medium).
pub fn validate_post_compact_hooks(hooks: &[CompactHookConfig]) -> Result<(), String> {
    validate_compact_hooks(hooks)?;
    for (i, hook) in hooks.iter().enumerate() {
        if hook.fail_mode.is_some() {
            return Err(format!(
                "hook[{i}]: fail_mode has no effect on PostCompact (always advisory) — remove it"
            ));
        }
    }
    Ok(())
}

/// Validate hooks at load time — reject invalid configs early, not at runtime.
pub fn validate_hooks(hooks: &[HookConfig]) -> Result<(), String> {
    for (i, hook) in hooks.iter().enumerate() {
        if hook.command.is_empty() {
            return Err(format!("hook[{i}]: command is empty"));
        }
        if let Some(pattern) = &hook.match_pattern {
            regex::Regex::new(pattern)
                .map_err(|e| format!("hook[{i}]: invalid match regex '{pattern}': {e}"))?;
        }
        if hook.timeout_secs == 0 {
            return Err(format!("hook[{i}]: timeout_secs must be > 0"));
        }
    }
    Ok(())
}

fn matches_tool(hook: &HookConfig, tool_name: &str, input: &str) -> bool {
    // chela#610 (AC20): a hook configured for `bash` also fires for `monitor_start`
    // — both run an arbitrary shell command, and an operator's hook guards the
    // command text, not the tool name. `monitor_check`/`monitor_stop` take a
    // monitor_id (no command), so they are unaffected.
    if hook.tool != "*"
        && hook.tool != tool_name
        && !(hook.tool == "bash" && is_command_tool(tool_name))
    {
        return false;
    }
    if let Some(pattern) = &hook.match_pattern {
        regex::Regex::new(pattern).is_ok_and(|re| re.is_match(input))
    } else {
        true
    }
}

fn run_hook_process(
    hook: &HookConfig,
    tool_name: &str,
    input: &str,
    max_output: usize,
) -> Result<(i32, String), String> {
    run_hook_process_for_event(hook, tool_name, "PreToolUse", input, max_output)
        .map(|run| (run.code, run.stdout))
}

struct HookRun {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_hook_process_for_event(
    hook: &HookConfig,
    tool_name: &str,
    event: &str,
    input: &str,
    max_output: usize,
) -> Result<HookRun, String> {
    run_hook_command(
        &hook.command,
        hook.timeout_secs,
        tool_name,
        event,
        input,
        max_output,
    )
}

fn run_hook_command(
    command: &[String],
    timeout_secs: u64,
    tool_name: &str,
    event: &str,
    input: &str,
    max_output: usize,
) -> Result<HookRun, String> {
    if command.is_empty() {
        return Err("hook command is empty".into());
    }
    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    chela_policy::child_env::harden_std(&mut cmd);
    // chela#1288: a hook is an operator command fed model-controlled input; no provider key.
    chela_policy::child_env::scrub_credentials_std(&mut cmd);
    cmd.env("CHELA_TOOL", tool_name);
    cmd.env("CHELA_EVENT", event);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let timeout_secs = timeout_secs.clamp(1, 30);
    let timeout = Duration::from_secs(timeout_secs);
    let result = run_hook_child(cmd, timeout, input, max_output);
    if result.as_ref().is_err_and(|e| e == "hook timed out") {
        let line = format!(
            "[chela] HOOK-TIMEOUT: tool={} hook={} timeout={}s",
            tool_name, command[0], timeout_secs
        );
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        chela_policy::bounded_stderr::bounded_stderr_line(
            &chela_transport::scrub::final_mask(&line),
            chela_policy::bounded_stderr::FORCE_EXIT_STDERR_WAIT,
        );
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        chela_transport::feprintln!("{line}");
    }
    result
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn run_hook_child(
    mut cmd: Command,
    timeout: Duration,
    input: &str,
    max_output: usize,
) -> Result<HookRun, String> {
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
    let stdin_handle = {
        let mut stdin = child.stdin.take();
        let input_bytes = input.as_bytes().to_vec();
        std::thread::spawn(move || {
            if let Some(ref mut w) = stdin {
                let _ = w.write_all(&input_bytes);
            }
        })
    };

    fn drain_capped(
        pipe: Option<impl std::io::Read + Send + 'static>,
        cap: usize,
    ) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut collected = Vec::with_capacity(cap.min(4096));
            if let Some(mut r) = pipe {
                let mut buf = [0_u8; 4096];
                loop {
                    match r.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let remaining = cap.saturating_sub(collected.len());
                            collected.extend_from_slice(&buf[..n.min(remaining)]);
                        }
                        Err(_) => break,
                    }
                }
            }
            String::from_utf8_lossy(&collected).into_owned()
        })
    }

    let stdout_handle = drain_capped(child.stdout.take(), max_output);
    let stderr_handle = drain_capped(child.stderr.take(), max_output);
    match child.wait_timeout(timeout) {
        Ok(Some(status)) => {
            let _ = stdin_handle.join();
            let output = stdout_handle.join().unwrap_or_default();
            let stderr = stderr_handle.join().unwrap_or_default();
            Ok(HookRun {
                code: status.code().unwrap_or(1),
                stdout: output,
                stderr,
            })
        }
        Ok(None) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdin_handle.join();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            Err("hook timed out".into())
        }
        Err(e) => Err(format!("wait failed: {e}")),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
use unix_hook::run_hook_child;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix_hook {
    use super::*;
    use std::time::Instant;

    const INTERRUPT_GRACE: Duration = Duration::from_millis(100);

    /// A sweep can retain this owner after unregistration. The owner marks itself
    /// finished before reaping so a stale snapshot cannot signal a reused ID.
    struct HookGroup {
        pgid: i32,
        state: std::sync::Mutex<HookGroupState>,
    }

    #[derive(Default)]
    struct HookGroupState {
        finished: bool,
        swept: bool,
        interrupt_deadline: Option<Instant>,
    }

    impl HookGroup {
        fn state(&self) -> std::sync::MutexGuard<'_, HookGroupState> {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }

        fn sweep_signal(&self, sig: i32, budget: &std::cell::Cell<Duration>) -> Result<(), i32> {
            let mut state = self.state();
            if state.finished {
                return Err(libc::ESRCH);
            }
            state.swept = true;
            if sig == libc::SIGTERM && state.interrupt_deadline.is_none() {
                state.interrupt_deadline = Some(Instant::now() + INTERRUPT_GRACE);
            }
            chela_policy::process_registry::signal_group_with_budget(self.pgid, sig, budget)
        }
    }

    impl chela_policy::process_registry::SweepTarget for HookGroup {
        fn sweep_term(&self, budget: &std::cell::Cell<Duration>) -> Result<(), i32> {
            self.sweep_signal(libc::SIGTERM, budget)
        }

        fn sweep_kill(&self, budget: &std::cell::Cell<Duration>) -> Result<(), i32> {
            self.sweep_signal(libc::SIGKILL, budget)
        }

        fn sweep_gone(&self, _: &std::cell::Cell<Duration>) -> bool {
            let state = self.state();
            state.finished
                || chela_policy::process_registry::group_state(self.pgid)
                    == chela_policy::process_registry::GroupState::Gone
        }

        fn interrupt_hook(&self) {
            let mut state = self.state();
            if !state.finished && state.interrupt_deadline.is_none() {
                state.interrupt_deadline = Some(Instant::now() + INTERRUPT_GRACE);
                chela_policy::process_registry::signal(self.pgid, libc::SIGINT);
            }
        }
    }

    fn hook_exited(pid: u32) -> std::io::Result<bool> {
        // SAFETY: WNOWAIT observes our own leader without releasing its pid.
        unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            if libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            ) == 0
            {
                Ok(info.si_pid() != 0)
            } else {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    Ok(false)
                } else {
                    Err(error)
                }
            }
        }
    }

    pub(super) fn run_hook_child(
        mut cmd: Command,
        timeout: Duration,
        input: &str,
        max_output: usize,
    ) -> Result<HookRun, String> {
        use chela_policy::process_registry::{
            begin_group_spawn, signal_group, track_hook_group, SweepTarget,
        };
        use std::os::unix::process::CommandExt;
        use std::sync::Arc;

        const TICK: Duration = Duration::from_millis(10);
        const DRAIN: Duration = Duration::from_millis(100);

        cmd.process_group(0);
        // A hook requested after shutdown still runs, but is not in the sweep.
        let gate = begin_group_spawn().ok();
        let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
        let deadline = Instant::now() + timeout;
        let pid = child.id();
        let owner = Arc::new(HookGroup {
            pgid: pid as i32,
            state: Default::default(),
        });
        let target: Arc<dyn SweepTarget> = owner.clone();
        let group = track_hook_group(pid, gate, Arc::downgrade(&target));
        let mut stdin = child.stdin.take();
        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let mut input = input.as_bytes();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut until = deadline;
        let (group, ready) = match group {
            Ok(group) => (group, Ok(())),
            Err(e) => {
                owner.state().swept = true;
                (None, Err(format!("spawn failed: {e}")))
            }
        };
        let done = ready.and_then(|()| {
            for fd in [
                stdin.as_ref().map(raw_fd),
                stdout.as_ref().map(raw_fd),
                stderr.as_ref().map(raw_fd),
            ]
            .into_iter()
            .flatten()
            {
                // SAFETY: these are the parent's own pipe ends; only they become nonblocking.
                if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } == -1 {
                    return Err(format!("hook pipe: {}", std::io::Error::last_os_error()));
                }
            }
            let mut exited = false;
            loop {
                if !exited && hook_exited(pid).map_err(|e| format!("wait failed: {e}"))? {
                    exited = true;
                    stdin = None;
                    until = Instant::now() + DRAIN;
                }
                let now = Instant::now();
                if !exited
                    && owner
                        .state()
                        .interrupt_deadline
                        .is_some_and(|end| now >= end)
                {
                    return Err("hook interrupted".into());
                }
                if now >= until {
                    return if exited {
                        Ok(())
                    } else {
                        Err("hook timed out".into())
                    };
                }
                if let Some(w) = &mut stdin {
                    match w.write(input) {
                        Ok(n) => input = &input[n..],
                        Err(e) if retry_pipe(&e) => (),
                        Err(_) => stdin = None,
                    }
                    if input.is_empty() {
                        stdin = None;
                    }
                }
                read_hook_pipe(&mut stdout, &mut out, max_output);
                read_hook_pipe(&mut stderr, &mut err, max_output);
                if exited && stdout.is_none() && stderr.is_none() {
                    return Ok(());
                }
                wait_hook_pipes(
                    &stdin,
                    &stdout,
                    &stderr,
                    TICK.min(until.saturating_duration_since(Instant::now())),
                );
            }
        });
        // Kill before closing pipes so SIGPIPE cannot let the leader exit first.
        // A sweep snapshot sees `finished` under this lock even after the reap.
        let mut state = owner.state();
        let refused = state.swept || state.interrupt_deadline.is_some();
        if done.is_err() || refused {
            let _ = signal_group(owner.pgid, libc::SIGKILL);
            let _ = child.kill();
        }
        state.finished = true;
        drop(state);
        drop(group);
        drop((stdin, stdout, stderr));
        if done.is_err() {
            // Reap asynchronously if the kernel has not finished killing the leader.
            if matches!(child.try_wait(), Ok(None)) {
                let _ = std::thread::Builder::new().spawn(move || child.wait());
            }
        } else {
            let status = child.wait().map_err(|e| format!("wait failed: {e}"))?;
            if !refused {
                return Ok(HookRun {
                    code: status.code().unwrap_or(1),
                    stdout: String::from_utf8_lossy(&out).into_owned(),
                    stderr: String::from_utf8_lossy(&err).into_owned(),
                });
            }
        }
        if refused {
            // An exit trap can return zero; that is not approval, even in fail-open mode.
            Ok(HookRun {
                code: 1,
                stdout: String::new(),
                stderr: "hook stopped before it finished".into(),
            })
        } else {
            Err(done.unwrap_err())
        }
    }

    fn raw_fd(fd: &impl std::os::fd::AsRawFd) -> libc::c_int {
        fd.as_raw_fd()
    }

    fn retry_pipe(e: &std::io::Error) -> bool {
        matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
        )
    }

    fn read_hook_pipe(pipe: &mut Option<impl std::io::Read>, out: &mut Vec<u8>, cap: usize) {
        if let Some(r) = pipe {
            let mut buf = [0_u8; 8192];
            match r.read(&mut buf) {
                Ok(0) => *pipe = None,
                Ok(n) => out.extend_from_slice(&buf[..n.min(cap.saturating_sub(out.len()))]),
                Err(e) if retry_pipe(&e) => (),
                Err(_) => *pipe = None,
            }
        }
    }

    fn wait_hook_pipes(
        stdin: &Option<std::process::ChildStdin>,
        stdout: &Option<std::process::ChildStdout>,
        stderr: &Option<std::process::ChildStderr>,
        timeout: Duration,
    ) {
        let mut fds = [
            (stdin.as_ref().map(raw_fd), libc::POLLOUT),
            (stdout.as_ref().map(raw_fd), libc::POLLIN),
            (stderr.as_ref().map(raw_fd), libc::POLLIN),
        ]
        .map(|(fd, events)| libc::pollfd {
            fd: fd.unwrap_or(-1),
            events,
            revents: 0,
        });
        // SAFETY: fds is live for this poll; negative descriptors are ignored.
        unsafe {
            libc::poll(
                fds.as_mut_ptr(),
                fds.len() as libc::nfds_t,
                timeout.as_millis() as i32,
            );
        }
    }
}

/// Wraps an inner PolicyEngine and layers PreToolUse hooks on top.
/// Core policy runs FIRST — hooks only fire on Allow decisions.
pub struct HookPolicyEngine {
    inner: Box<dyn PolicyEngine>,
    hook_engine: HookEngine,
}

impl HookPolicyEngine {
    #[must_use]
    pub fn new(inner: Box<dyn PolicyEngine>, hook_engine: HookEngine) -> Self {
        Self { inner, hook_engine }
    }

    #[must_use]
    pub fn hook_engine(&self) -> &HookEngine {
        &self.hook_engine
    }
}

impl PolicyEngine for HookPolicyEngine {
    fn check(&self, tool_name: &str, input: &Value, ctx: Option<&PolicyContext>) -> PolicyDecision {
        let core_decision = self.inner.check(tool_name, input, ctx);
        if !matches!(core_decision, PolicyDecision::Allow) {
            return core_decision;
        }
        match self
            .hook_engine
            .run_pre_tool_use(tool_name, &input.to_string())
        {
            Ok(()) => PolicyDecision::Allow,
            Err(reason) => PolicyDecision::Deny {
                policy_id: "hook.pre-tool-use".into(),
                reason,
            },
        }
    }

    fn policy_id(&self) -> &'static str {
        "hook-policy"
    }

    /// chela#651 P1b: hooks still run on an `Ask` — a hook denial is a non-tier deny
    /// and wins over the request; a core denial is returned unchanged.
    fn check_with_approval(
        &self,
        tool_name: &str,
        input: &Value,
        ctx: Option<&PolicyContext>,
    ) -> Approval {
        let core = self.inner.check_with_approval(tool_name, input, ctx);
        if matches!(core, Approval::Decided(ref d) if !matches!(d, PolicyDecision::Allow)) {
            return core;
        }
        match self
            .hook_engine
            .run_pre_tool_use(tool_name, &input.to_string())
        {
            Ok(()) => core,
            Err(reason) => Approval::Decided(PolicyDecision::Deny {
                policy_id: "hook.pre-tool-use".into(),
                reason,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_policy::AllowAllPolicy;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn hook(tool: &str, command: Vec<String>) -> HookConfig {
        HookConfig {
            tool: tool.to_string(),
            match_pattern: None,
            command,
            timeout_secs: 5,
            fail_mode: None,
        }
    }

    // chela#610 (AC20): a bash-configured hook with a command pattern fires for
    // monitor_start carrying the same command text.
    #[test]
    fn ac20_bash_hook_fires_for_monitor_start() {
        let h = HookConfig {
            tool: "bash".to_string(),
            match_pattern: Some("git@push".replace('@', " ")),
            command: vec!["/bin/false".to_string()],
            timeout_secs: 5,
            fail_mode: None,
        };
        assert!(matches_tool(
            &h,
            "bash",
            "git@push origin main".replace('@', " ").as_str()
        ));
        assert!(matches_tool(
            &h,
            "monitor_start",
            r#"{"command": "git push origin main", "description": "x"}"#
        ));
        assert!(!matches_tool(&h, "monitor_check", r#"{"monitor_id": "x"}"#));
        assert!(!matches_tool(&h, "monitor_stop", r#"{"monitor_id": "x"}"#));
        assert!(!matches_tool(&h, "read_file", r#"{"path": "/x"}"#));
    }

    #[test]
    fn matches_tool_wildcard() {
        assert!(matches_tool(
            &hook("*", vec!["true".into()]),
            "bash",
            "anything"
        ));
    }

    #[test]
    fn matches_tool_specific() {
        let h = hook("bash", vec!["true".into()]);
        assert!(matches_tool(&h, "bash", "x"));
        assert!(!matches_tool(&h, "read_file", "x"));
    }

    #[test]
    fn matches_tool_with_regex() {
        let mut h = hook("bash", vec!["true".into()]);
        h.match_pattern = Some("git push.*main".into());
        assert!(matches_tool(&h, "bash", "git push origin main"));
        assert!(!matches_tool(&h, "bash", "git status"));
    }

    #[test]
    fn pre_hook_blocks_on_nonzero_exit() {
        let engine = HookEngine::new(HooksSection {
            pre_tool_use: vec![hook(
                "bash",
                vec!["sh".into(), "-c".into(), "echo nope; exit 1".into()],
            )],
            post_tool_use: vec![],
            ..Default::default()
        });
        assert_eq!(engine.run_pre_tool_use("bash", "{}").unwrap_err(), "nope");
    }

    #[test]
    fn pre_hook_passes_on_zero_exit() {
        let engine = HookEngine::new(HooksSection {
            pre_tool_use: vec![hook(
                "bash",
                vec!["sh".into(), "-c".into(), "exit 0".into()],
            )],
            post_tool_use: vec![],
            ..Default::default()
        });
        assert!(engine.run_pre_tool_use("bash", "{}").is_ok());
    }

    #[test]
    fn pre_hook_fail_closed_on_error() {
        let engine = HookEngine::new(HooksSection {
            pre_tool_use: vec![hook("bash", vec!["/definitely/missing/chela-hook".into()])],
            post_tool_use: vec![],
            ..Default::default()
        });
        assert!(engine
            .run_pre_tool_use("bash", "{}")
            .unwrap_err()
            .contains("fail-closed"));
    }

    #[test]
    fn pre_hook_fail_open_on_error() {
        let mut h = hook("bash", vec!["/definitely/missing/chela-hook".into()]);
        h.fail_mode = Some(FailMode::Open);
        let engine = HookEngine::new(HooksSection {
            pre_tool_use: vec![h],
            post_tool_use: vec![],
            ..Default::default()
        });
        assert!(engine.run_pre_tool_use("bash", "{}").is_ok());
    }

    struct CountingDenyPolicy(Arc<AtomicUsize>);
    impl PolicyEngine for CountingDenyPolicy {
        fn check(
            &self,
            _tool_name: &str,
            _input: &Value,
            _ctx: Option<&PolicyContext>,
        ) -> PolicyDecision {
            self.0.fetch_add(1, Ordering::SeqCst);
            PolicyDecision::Deny {
                policy_id: "core".into(),
                reason: "core denied".into(),
            }
        }
        fn policy_id(&self) -> &'static str {
            "counting-deny"
        }
    }

    #[test]
    fn hook_policy_engine_core_deny_skips_hooks() {
        let count = Arc::new(AtomicUsize::new(0));
        let hooks = HookEngine::new(HooksSection {
            pre_tool_use: vec![hook(
                "bash",
                vec!["sh".into(), "-c".into(), "echo hook; exit 1".into()],
            )],
            post_tool_use: vec![],
            ..Default::default()
        });
        let engine = HookPolicyEngine::new(Box::new(CountingDenyPolicy(count.clone())), hooks);
        assert!(matches!(
            engine.check("bash", &serde_json::json!({}), None),
            PolicyDecision::Deny { .. }
        ));
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    fn require_approval_for_bash() -> Box<dyn PolicyEngine> {
        Box::new(chela_policy::TierPolicy::new(
            [("bash".to_string(), chela_policy::ToolTier::RequireApproval)].into(),
            chela_policy::ToolTier::AutoAllow,
        ))
    }

    /// chela#651 P1b: the hook layer forwards an `Ask`, and still runs its hooks on
    /// one — a hook denial is a non-tier deny and wins over the request.
    #[test]
    fn hook_policy_engine_forwards_ask_and_a_hook_deny_wins() {
        let input = serde_json::json!({"command": "ls"});
        let passing = HookEngine::new(HooksSection {
            pre_tool_use: vec![hook(
                "bash",
                vec!["sh".into(), "-c".into(), "exit 0".into()],
            )],
            post_tool_use: vec![],
            ..Default::default()
        });
        let engine = HookPolicyEngine::new(require_approval_for_bash(), passing);
        assert!(matches!(
            engine.check_with_approval("bash", &input, None),
            Approval::Ask { .. }
        ));
        let denying = HookEngine::new(HooksSection {
            pre_tool_use: vec![hook(
                "bash",
                vec!["sh".into(), "-c".into(), "exit 1".into()],
            )],
            post_tool_use: vec![],
            ..Default::default()
        });
        let engine = HookPolicyEngine::new(require_approval_for_bash(), denying);
        assert!(matches!(
            engine.check_with_approval("bash", &input, None),
            Approval::Decided(PolicyDecision::Deny { ref policy_id, .. }) if policy_id == "hook.pre-tool-use"
        ));
    }

    #[test]
    fn hook_policy_engine_core_allow_runs_hooks() {
        let hooks = HookEngine::new(HooksSection {
            pre_tool_use: vec![hook(
                "bash",
                vec!["sh".into(), "-c".into(), "echo hook-deny; exit 1".into()],
            )],
            post_tool_use: vec![],
            ..Default::default()
        });
        let engine = HookPolicyEngine::new(Box::new(AllowAllPolicy), hooks);
        assert_eq!(
            engine.check("bash", &serde_json::json!({}), None),
            PolicyDecision::Deny {
                policy_id: "hook.pre-tool-use".into(),
                reason: "hook-deny".into()
            }
        );
    }

    #[test]
    fn user_hooks_stay_in_configured_order() {
        let engine = HookEngine::new(HooksSection {
            pre_tool_use: vec![
                hook("bash", vec!["first".into()]),
                hook("bash", vec!["second".into()]),
            ],
            post_tool_use: vec![],
            ..Default::default()
        });
        assert_eq!(engine.pre_hooks[0].command[0], "first");
        assert_eq!(engine.pre_hooks[1].command[0], "second");
    }

    #[test]
    fn validate_rejects_empty_command() {
        assert!(validate_hooks(&[hook("bash", vec![])])
            .unwrap_err()
            .contains("command is empty"));
    }

    #[test]
    fn validate_rejects_invalid_regex() {
        let mut h = hook("bash", vec!["true".into()]);
        h.match_pattern = Some("(".into());
        assert!(validate_hooks(&[h])
            .unwrap_err()
            .contains("invalid match regex"));
    }

    #[test]
    fn validate_rejects_zero_timeout() {
        let mut h = hook("bash", vec!["true".into()]);
        h.timeout_secs = 0;
        assert!(validate_hooks(&[h]).unwrap_err().contains("timeout_secs"));
    }

    #[test]
    fn hook_timeout_kills_and_drains() {
        let mut h = hook("bash", vec!["sh".into(), "-c".into(), "sleep 2".into()]);
        h.timeout_secs = 1;
        assert!(run_hook_process(&h, "bash", "", 4096)
            .unwrap_err()
            .contains("timed out"));
    }

    #[test]
    fn large_output_capped() {
        let h = hook(
            "bash",
            vec!["sh".into(), "-c".into(), "yes x | head -c 10000".into()],
        );
        let (_code, output) = run_hook_process(&h, "bash", "", 4096).unwrap();
        assert_eq!(output.len(), 4096);
    }

    #[test]
    fn post_hook_is_advisory() {
        let engine = HookEngine::new(HooksSection {
            pre_tool_use: vec![],
            post_tool_use: vec![hook("*", vec!["/definitely/missing/chela-hook".into()])],
            ..Default::default()
        });
        engine.run_post_tool_use("bash", "{}", "out", false);
    }
    fn compact_hook(script: &str) -> CompactHookConfig {
        CompactHookConfig {
            matcher: None,
            command: vec!["sh".into(), "-c".into(), script.into()],
            timeout_secs: 5,
            fail_mode: None,
        }
    }

    fn payload(trigger: &str) -> CompactHookPayload<'_> {
        CompactHookPayload {
            trigger,
            session_id: "session-1",
            cwd: "/tmp",
            custom_instructions: "remember this",
            transcript_path: "/tmp/t.jsonl",
            ledger_digest: None,
        }
    }

    fn compact_engine(hook: CompactHookConfig) -> HookEngine {
        HookEngine::new(HooksSection {
            pre_compact: vec![hook],
            ..Default::default()
        })
    }

    #[test]
    fn pre_compact_manual_nonzero_blocks_with_stderr() {
        let engine = compact_engine(compact_hook(
            "echo ignored; echo 'not ready: handoff stale' >&2; exit 2",
        ));
        assert!(engine.has_compact_hooks());
        assert!(!engine.has_hooks());
        assert_eq!(
            engine.run_pre_compact(&payload("manual")),
            PreCompactOutcome::Blocked {
                reason: "not ready: handoff stale".into()
            }
        );
    }

    #[test]
    fn pre_compact_manual_nonzero_empty_stderr_uses_fallback() {
        let engine = compact_engine(compact_hook("exit 2"));
        assert_eq!(
            engine.run_pre_compact(&payload("manual")),
            PreCompactOutcome::Blocked {
                reason: "blocked by PreCompact hook (no reason given)".into()
            }
        );
    }

    #[test]
    fn pre_compact_auto_nonzero_is_advisory() {
        // chela#864: reclassified from HookFailedOpen — the hook said no and
        // fail-open overrode it; nothing failed.
        assert_eq!(
            compact_engine(compact_hook("echo no >&2; exit 2")).run_pre_compact(&payload("auto")),
            PreCompactOutcome::VetoOverridden {
                reason: "no".into()
            }
        );
    }

    #[test]
    fn fail_open_nonzero_exit_is_veto_overridden() {
        let mut hook = compact_hook("echo 'state stale' >&2; exit 2");
        hook.fail_mode = Some(FailMode::Open);
        assert_eq!(
            compact_engine(hook).run_pre_compact(&payload("manual")),
            PreCompactOutcome::VetoOverridden {
                reason: "state stale".into()
            }
        );
    }

    #[test]
    fn infra_failure_outranks_overridden_veto() {
        let mut veto = compact_hook("echo no >&2; exit 2");
        veto.fail_mode = Some(FailMode::Open);
        let mut slow = compact_hook("exec sleep 2");
        slow.timeout_secs = 1;
        for order in [vec![veto.clone(), slow.clone()], vec![slow, veto]] {
            let engine = HookEngine::new(HooksSection {
                pre_compact: order,
                ..Default::default()
            });
            assert_eq!(
                engine.run_pre_compact(&payload("auto")),
                PreCompactOutcome::HookFailedOpen {
                    reason: "hook timed out; a fail-open hook also said no: no".into()
                }
            );
        }
    }

    #[test]
    fn block_carries_earlier_failures_and_every_reason_is_kept() {
        let mut slow = compact_hook("exec sleep 2");
        slow.timeout_secs = 1;
        let mut open = compact_hook("echo meh >&2; exit 2");
        open.fail_mode = Some(FailMode::Open);
        let mut closed = compact_hook("echo stop >&2; exit 2");
        closed.fail_mode = Some(FailMode::Closed);
        let engine = HookEngine::new(HooksSection {
            pre_compact: vec![slow.clone(), open.clone(), closed],
            ..Default::default()
        });
        assert_eq!(
            engine.run_pre_compact(&payload("auto")),
            PreCompactOutcome::Blocked {
                reason: "stop; earlier: hook timed out; meh".into()
            }
        );
        let mut open2 = compact_hook("echo nope >&2; exit 2");
        open2.fail_mode = Some(FailMode::Open);
        let engine = HookEngine::new(HooksSection {
            pre_compact: vec![slow.clone(), open.clone(), slow, open2.clone()],
            ..Default::default()
        });
        assert_eq!(
            engine.run_pre_compact(&payload("auto")),
            PreCompactOutcome::HookFailedOpen {
                reason: "hook timed out; hook timed out; a fail-open hook also said no: meh; nope"
                    .into()
            }
        );
        let engine = HookEngine::new(HooksSection {
            pre_compact: vec![open, open2],
            ..Default::default()
        });
        assert_eq!(
            engine.run_pre_compact(&payload("auto")),
            PreCompactOutcome::VetoOverridden {
                reason: "meh; nope".into()
            }
        );
    }

    #[test]
    fn long_reasons_are_clipped_visibly_never_dropped_by_the_cap() {
        let long = "x".repeat(600);
        let mut slow = compact_hook("exec sleep 2");
        slow.timeout_secs = 1;
        let mut closed = compact_hook(&format!("echo {long} >&2; exit 2"));
        closed.fail_mode = Some(FailMode::Closed);
        let engine = HookEngine::new(HooksSection {
            pre_compact: vec![slow, closed],
            ..Default::default()
        });
        let PreCompactOutcome::Blocked { reason } = engine.run_pre_compact(&payload("auto")) else {
            panic!("expected Blocked");
        };
        assert_eq!(
            reason,
            format!("{}…; earlier: hook timed out", "x".repeat(200))
        );
        // Only vetoes before the block, and more than three of them.
        let mut hooks = Vec::new();
        for i in 0..5 {
            let mut h = compact_hook(&format!("echo v{i}{long} >&2; exit 2"));
            h.fail_mode = Some(FailMode::Open);
            hooks.push(h);
        }
        let engine = HookEngine::new(HooksSection {
            pre_compact: hooks.clone(),
            ..Default::default()
        });
        let PreCompactOutcome::VetoOverridden { reason } = engine.run_pre_compact(&payload("auto"))
        else {
            panic!("expected VetoOverridden");
        };
        assert!(reason.ends_with("; (+2 more)"), "{reason}");
        assert!(reason.chars().count() < 512, "{}", reason.len());
        let mut closed = compact_hook("echo stop >&2; exit 2");
        closed.fail_mode = Some(FailMode::Closed);
        let engine = HookEngine::new(HooksSection {
            pre_compact: vec![hooks[0].clone(), closed],
            ..Default::default()
        });
        let PreCompactOutcome::Blocked { reason } = engine.run_pre_compact(&payload("auto")) else {
            panic!("expected Blocked");
        };
        assert_eq!(reason, format!("stop; earlier: v0{}…", "x".repeat(70)));
    }

    #[test]
    fn payload_json_carries_transcript_path() {
        let script = "cat > \"$OUT\"";
        for event in ["pre", "post"] {
            let out = std::env::temp_dir().join(format!(
                "chela-hooks-payload-{}-{event}.json",
                std::process::id()
            ));
            let hook = CompactHookConfig {
                matcher: None,
                command: vec![
                    "sh".into(),
                    "-c".into(),
                    script.replace("$OUT", &out.display().to_string()),
                ],
                timeout_secs: 5,
                fail_mode: None,
            };
            let engine = if event == "pre" {
                compact_engine(hook)
            } else {
                HookEngine::new(HooksSection {
                    post_compact: vec![hook],
                    ..Default::default()
                })
            };
            if event == "pre" {
                let _ = engine.run_pre_compact(&payload("manual"));
            } else {
                let _ = engine.run_post_compact(&payload("manual"), 10, 5, "summarised");
            }
            let v: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
            assert_eq!(v["transcript_path"], "/tmp/t.jsonl", "{event}");
            let _ = std::fs::remove_file(&out);
        }
    }

    #[test]
    fn pre_compact_auto_fail_closed_blocks() {
        let mut hook = compact_hook("echo stop >&2; exit 2");
        hook.fail_mode = Some(FailMode::Closed);
        assert_eq!(
            compact_engine(hook).run_pre_compact(&payload("auto")),
            PreCompactOutcome::Blocked {
                reason: "stop".into()
            }
        );
    }

    // chela#849 round 5, security review Important #1: a hook's stderr line
    // is off-process, attacker-controlled content. An OSC 52 escape (ESC ] 52
    // ; c ; <base64> BEL) and a bidi override character (U+202E) must both be
    // stripped before the reason reaches any consumer.
    #[test]
    fn pre_compact_sanitizes_an_osc52_and_bidi_reason() {
        let engine = compact_engine(compact_hook(
            "printf 'danger\\033]52;c;SGVsbG8=\\007\\342\\200\\256 end' >&2; exit 2",
        ));
        assert_eq!(
            engine.run_pre_compact(&payload("manual")),
            PreCompactOutcome::Blocked {
                reason: "danger]52;c;SGVsbG8= end".into()
            }
        );
    }

    // chela#844 W3-3 re-plan: spawn error / timeout are harness-side failures,
    // not a hook's own deliberate verdict — they always fail open, regardless
    // of trigger or configured fail_mode (unlike a nonzero exit, which does
    // respect fail_mode).
    #[test]
    fn pre_compact_timeout_always_fails_open() {
        let mut hook = compact_hook("exec sleep 2");
        hook.timeout_secs = 1;
        let engine = compact_engine(hook.clone());
        assert_eq!(
            engine.run_pre_compact(&payload("manual")),
            PreCompactOutcome::HookFailedOpen {
                reason: "hook timed out".into()
            }
        );
        hook.fail_mode = Some(FailMode::Closed);
        assert_eq!(
            compact_engine(hook).run_pre_compact(&payload("auto")),
            PreCompactOutcome::HookFailedOpen {
                reason: "hook timed out".into()
            }
        );
    }

    #[test]
    fn pre_compact_spawn_error_always_fails_open() {
        let mut hook = compact_hook("");
        hook.command = vec!["/definitely/missing/chela-hook".into()];
        let manual = compact_engine(hook.clone()).run_pre_compact(&payload("manual"));
        match manual {
            PreCompactOutcome::HookFailedOpen { reason } => {
                assert!(reason.contains("spawn failed"))
            }
            other => panic!("expected HookFailedOpen, got {other:?}"),
        }
        hook.fail_mode = Some(FailMode::Closed);
        let auto = compact_engine(hook).run_pre_compact(&payload("auto"));
        assert!(matches!(auto, PreCompactOutcome::HookFailedOpen { .. }));
    }

    #[test]
    fn pre_compact_matcher_filters_trigger() {
        let mut hook = compact_hook("exit 2");
        hook.matcher = Some("manual".into());
        assert_eq!(
            compact_engine(hook).run_pre_compact(&payload("auto")),
            PreCompactOutcome::NoHook
        );
    }

    /// chela#162 151.3: `runs_compact_hook` answers per event and by the matcher rule the run
    /// functions apply, so a cwd failure is charged only to a hook that would have run.
    #[test]
    fn runs_compact_hook_is_per_event_and_per_trigger() {
        let mut manual = compact_hook("exit 0");
        manual.matcher = Some("manual".into());
        let pre = compact_engine(manual.clone());
        let post = HookEngine::new(HooksSection {
            post_compact: vec![manual, compact_hook("exit 0")],
            ..Default::default()
        });
        let ask = |e: &HookEngine| {
            [
                (true, "manual"),
                (true, "auto"),
                (false, "manual"),
                (false, "auto"),
            ]
            .map(|(p, t)| e.runs_compact_hook(p, t))
        };
        assert_eq!(ask(&pre), [true, false, false, false]);
        assert_eq!(ask(&post), [false, false, true, true]);
    }

    #[test]
    fn pre_compact_payload_shape() {
        let engine = compact_engine(compact_hook(
            "test \"$CHELA_EVENT\" = PreCompact && test \"$CHELA_TOOL\" = compact && cat",
        ));
        // stdout is captured and available to compact hooks; inspect the exact JSON via a rejecting hook.
        let mut hook = compact_hook(
            "test \"$CHELA_EVENT\" = PreCompact && test \"$CHELA_TOOL\" = compact && cat 1>&2; exit 2",
        );
        hook.fail_mode = Some(FailMode::Closed);
        let actual = match compact_engine(hook).run_pre_compact(&payload("manual")) {
            PreCompactOutcome::Blocked { reason } => reason,
            other => panic!("expected Blocked, got {other:?}"),
        };
        let json: serde_json::Value = serde_json::from_str(&actual).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"hook_event_name":"PreCompact", "trigger":"manual", "session_id":"session-1", "cwd":"/tmp", "custom_instructions":"remember this", "transcript_path":"/tmp/t.jsonl"})
        );
        assert_eq!(
            engine.run_pre_compact(&payload("manual")),
            PreCompactOutcome::Allow
        );
    }

    #[test]
    fn validate_compact_hooks_rejects_bad_config() {
        for (hook, fragment) in [
            (
                CompactHookConfig {
                    command: vec![],
                    ..compact_hook("")
                },
                "command is empty",
            ),
            (
                CompactHookConfig {
                    timeout_secs: 0,
                    ..compact_hook("")
                },
                "timeout_secs",
            ),
            (
                CompactHookConfig {
                    matcher: Some("sometimes".into()),
                    ..compact_hook("")
                },
                "matcher",
            ),
        ] {
            assert!(validate_compact_hooks(&[hook])
                .unwrap_err()
                .contains(fragment));
        }
    }
    #[test]
    fn post_compact_stdout_capped_and_injected_once() {
        let hook = compact_hook("yes x | head -c 10240");
        let engine = HookEngine::new(HooksSection {
            post_compact: vec![hook],
            ..Default::default()
        });
        let run = engine.run_post_compact(&payload("auto"), 100, 10, "summarised");
        let text = run.text.unwrap();
        assert!(text.starts_with("x\n"));
        assert!(text.ends_with("\n[truncated]"));
        assert_eq!(text.len(), 4096 + "\n[truncated]".len());
        assert_eq!(run.failure, None);
    }

    #[test]
    fn post_compact_stdout_is_sanitized() {
        let hook = compact_hook("printf 'safe\\342\\200\\213\\342\\200\\256text'");
        let engine = HookEngine::new(HooksSection {
            post_compact: vec![hook],
            ..Default::default()
        });
        let run = engine.run_post_compact(&payload("auto"), 100, 10, "summarised");
        assert_eq!(run.text.unwrap(), "safetext");
    }

    #[test]
    fn post_compact_failure_keeps_compaction() {
        let engine = HookEngine::new(HooksSection {
            post_compact: vec![compact_hook("echo no; exit 2")],
            ..Default::default()
        });
        let run = engine.run_post_compact(&payload("manual"), 100, 10, "summarised");
        assert_eq!(run.text, None);
        assert!(run.failure.unwrap().contains("exited 2"));

        let mut timeout = compact_hook("exec sleep 2");
        timeout.timeout_secs = 1;
        let engine = HookEngine::new(HooksSection {
            post_compact: vec![timeout],
            ..Default::default()
        });
        let run = engine.run_post_compact(&payload("auto"), 100, 10, "summarised");
        assert_eq!(run.text, None);
        assert!(run.failure.is_some());
    }

    #[test]
    fn post_compact_failure_surfaces_stderr() {
        // chela#844 W3-4 review round 1 (silent-failure-hunter, Important): a
        // nonzero-exit hook's own stderr was discarded here, unlike the
        // sibling `run_pre_compact` veto path — the operator saw only the
        // exit code, not why the hook failed.
        let engine = HookEngine::new(HooksSection {
            post_compact: vec![compact_hook("echo 'disk full' >&2; exit 2")],
            ..Default::default()
        });
        let run = engine.run_post_compact(&payload("manual"), 100, 10, "summarised");
        assert_eq!(run.text, None);
        let failure = run.failure.unwrap();
        assert!(failure.contains("exited 2"));
        assert!(failure.contains("disk full"));
    }

    #[test]
    fn validate_post_compact_hooks_rejects_fail_mode() {
        let mut hook = compact_hook("exit 0");
        hook.fail_mode = Some(FailMode::Open);
        assert!(validate_post_compact_hooks(&[hook])
            .unwrap_err()
            .contains("fail_mode"));
    }

    /// chela#893 AC3: a hook child starts with an empty signal mask even when the spawning
    /// thread has SIGTERM blocked. The control proves the probe can see a non-empty mask.
    #[cfg(target_os = "linux")]
    #[test]
    fn ac3_signal_mask_cleared_hook() {
        let probe = || -> u64 {
            let run = run_hook_command(
                &["grep".into(), "SigBlk".into(), "/proc/self/status".into()],
                5,
                "bash",
                "PreToolUse",
                "",
                4096,
            )
            .expect("hook runs");
            sig_blocked(&run.stdout)
        };
        let (hook_mask, control_mask) = on_sigterm_blocked(|| {
            let control = std::process::Command::new("grep")
                .args(["SigBlk", "/proc/self/status"])
                .output()
                .expect("control");
            (
                probe(),
                sig_blocked(&String::from_utf8_lossy(&control.stdout)),
            )
        });
        assert_ne!(
            control_mask, 0,
            "control child must inherit the blocked mask"
        );
        assert_eq!(hook_mask, 0, "hook child inherited a blocked signal mask");
    }

    /// chela#893 AC3: no inherited startup-injection variable reaches a hook child.
    #[test]
    fn ac3_env_scrubbed_hook() {
        let _guard = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let planted = [
            "BASH_ENV",
            "ENV",
            "BASH_FUNC_chela_probe%%",
            "SHELLOPTS",
            "BASHOPTS",
            "PS4",
        ];
        for key in planted {
            std::env::set_var(key, "x");
        }
        let run = run_hook_command(&["env".into()], 5, "bash", "PreToolUse", "", 1 << 16);
        for key in planted {
            std::env::remove_var(key);
        }
        let stdout = run.expect("hook runs").stdout;
        for key in [
            "BASH_ENV=",
            "ENV=",
            "BASH_FUNC_",
            "SHELLOPTS=",
            "BASHOPTS=",
            "PS4=",
        ] {
            assert!(
                !stdout.lines().any(|line| line.starts_with(key)),
                "{key} reached the hook child"
            );
        }
        assert!(
            stdout.contains("CHELA_TOOL=bash"),
            "hook env still set: {stdout}"
        );
    }

    /// chela#1288: a hook child inherits none of the provider keys (the shared
    /// `CREDENTIAL_ENV_KEYS` list plus the `ANTHROPIC_` family) but keeps its own env.
    #[test]
    fn hook_child_gets_no_provider_keys() {
        let _guard = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut planted: Vec<&str> = chela_policy::child_env::CREDENTIAL_ENV_KEYS.to_vec();
        planted.extend([
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CHELA_IRREVERSIBLE_GRANT",
            "CHELA_TERMINAL_CHAT",
            "CHELA_INPUT_EVENTS",
        ]);
        let control = "B49_HOOK_CONTROL";
        let saved: Vec<(&str, Option<std::ffi::OsString>)> = planted
            .iter()
            .chain(std::iter::once(&control))
            .map(|k| (*k, std::env::var_os(k)))
            .collect();
        for key in &planted {
            std::env::set_var(key, "fixture-secret");
        }
        std::env::set_var(control, "kept");
        let run = run_hook_command(&["env".into()], 5, "bash", "PreToolUse", "", 1 << 16);
        for (key, value) in &saved {
            match value {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
        let stdout = run.expect("hook runs").stdout;
        let env: std::collections::BTreeMap<String, String> = stdout
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let leaked: Vec<&str> = planted
            .iter()
            .copied()
            .filter(|k| env.contains_key(*k))
            .collect();
        assert_eq!(leaked, Vec::<&str>::new());
        assert_eq!(env.get(control).map(String::as_str), Some("kept"));
        assert_eq!(env.get("CHELA_TOOL").map(String::as_str), Some("bash"));
        assert_eq!(
            env.get("CHELA_EVENT").map(String::as_str),
            Some("PreToolUse")
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    mod process_tests {
        use super::*;
        use std::io::{BufRead, BufReader};
        use std::os::unix::process::CommandExt;
        use std::path::Path;
        use std::process::Child;
        use std::sync::mpsc;
        use std::time::Instant;

        const LIMIT: Duration = Duration::from_secs(30);

        fn shell(script: &str, marker: &Path) -> Vec<String> {
            vec![
                "/bin/sh".into(),
                "-c".into(),
                script.into(),
                "hook".into(),
                marker.to_str().unwrap().into(),
            ]
        }

        fn started(marker: &Path) -> Vec<i32> {
            let start = Instant::now();
            loop {
                if let Ok(text) = std::fs::read_to_string(marker) {
                    if text.ends_with('\n') {
                        return text
                            .split_whitespace()
                            .map(|id| id.parse().unwrap())
                            .collect();
                    }
                }
                assert!(start.elapsed() < LIMIT, "hook did not start");
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        fn pid_alive(pid: i32) -> bool {
            // SAFETY: probe the exact pid of a process this test started.
            (unsafe { libc::kill(pid, 0) }) == 0
                && !Command::new("ps")
                    .args(["-o", "stat=", "-p", &pid.to_string()])
                    .output()
                    .is_ok_and(|out| {
                        !out.status.success()
                            || String::from_utf8_lossy(&out.stdout)
                                .trim_start()
                                .starts_with('Z')
                    })
        }

        fn kill(pid: i32) {
            if pid_alive(pid) {
                // SAFETY: this is the exact pid reported by our test hook.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }

        fn hold_pipes(
            tag: &str,
            script: &str,
            timeout: u64,
            input: String,
        ) -> (Result<HookRun, String>, bool) {
            let dir = capture_dir(tag);
            let marker = dir.join("started");
            let command = shell(script, &marker);
            let (tx, rx) = mpsc::channel();
            let run = std::thread::spawn(move || {
                let _ = tx.send(run_hook_command(
                    &command,
                    timeout,
                    "test",
                    "PostToolUse",
                    &input,
                    4096,
                ));
            });
            let pids = started(&marker);
            let result = rx.recv_timeout(LIMIT);
            // A killed process can stay visible for a moment on a busy machine.
            let end = Instant::now() + Duration::from_millis(500);
            while pid_alive(pids[0]) && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(10));
            }
            let alive = pid_alive(pids[0]);
            kill(pids[0]);
            let _ = run.join();
            std::fs::remove_dir_all(dir).unwrap();
            (result.expect("hook waited for an inherited pipe"), alive)
        }

        #[test]
        fn timeout_kills_the_hook_group() {
            let (run, alive) = hold_pipes(
                "timeout-group",
                "sleep 300 & echo $! > \"$1\"; wait",
                1,
                String::new(),
            );
            assert_eq!(run.err().as_deref(), Some("hook timed out"));
            assert!(!alive, "the hook's background child survived timeout");
        }

        #[test]
        fn normal_exit_returns_output_without_waiting_for_background_child() {
            let (run, alive) = hold_pipes(
                "keep-background",
                "printf stdout; printf stderr >&2; sleep 300 & echo $! > \"$1\"; exit 7",
                30,
                String::new(),
            );
            let run = run.unwrap();
            assert_eq!(
                (run.code, run.stdout.as_str(), run.stderr.as_str()),
                (7, "stdout", "stderr")
            );
            assert!(alive, "normal exit killed the background child");
        }

        #[test]
        fn timeout_closes_pipes_even_if_the_holder_left_the_group() {
            let dir = capture_dir("escaped-pipes");
            let marker = dir.join("started");
            let command = vec![
                "/bin/sh".into(), "-c".into(),
                "\"$1\" --ignored --exact tests::process_tests::isolated_hook_process --nocapture & wait".into(),
                "hook".into(), std::env::current_exe().unwrap().to_str().unwrap().into(),
            ];
            // Set the helper's environment on a wrapper command, not the test process.
            let mut wrapped = vec![
                "/usr/bin/env".into(),
                format!("HOOK_TEST_MARKER={}", marker.display()),
                "HOOK_TEST_SCENARIO=escaped".into(),
            ];
            wrapped.extend(command);
            let (tx, rx) = mpsc::channel();
            let run = std::thread::spawn(move || {
                let _ = tx.send(run_hook_command(
                    &wrapped,
                    5,
                    "test",
                    "PostToolUse",
                    "",
                    4096,
                ));
            });
            let pid = started(&marker)[0];
            let result = rx.recv_timeout(LIMIT);
            let alive = pid_alive(pid);
            kill(pid);
            run.join().unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            assert_eq!(
                result
                    .expect("escaped process kept the pipe open")
                    .err()
                    .as_deref(),
                Some("hook timed out")
            );
            assert!(alive, "the escaped holder should be outside the group");
        }

        #[test]
        fn normal_exit_does_not_wait_for_unread_stdin() {
            let (run, alive) = hold_pipes(
                "unread-stdin",
                "exec 3<&0; sleep 300 0<&3 >/dev/null 2>&1 & echo $! > \"$1\"; exit 7",
                30,
                "x".repeat(1 << 20),
            );
            assert_eq!(run.unwrap().code, 7);
            assert!(alive);
        }

        fn isolated(marker: &Path, scenario: &str) -> Child {
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "tests::process_tests::isolated_hook_process",
                    "--nocapture",
                ])
                .env("HOOK_TEST_MARKER", marker)
                .env("HOOK_TEST_SCENARIO", scenario)
                .process_group(0)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap()
        }

        #[test]
        fn exit_sweep_kills_hook_and_cannot_approve() {
            let dir = capture_dir("exit-sweep");
            let marker = dir.join("started");
            let mut process = isolated(&marker, "exit");
            let pids = started(&marker);
            let (tx, rx) = mpsc::channel();
            let output = process.stdout.take().unwrap();
            let reader = std::thread::spawn(move || {
                for line in BufReader::new(output).lines().map_while(Result::ok) {
                    if line == "sweep complete" {
                        let _ = tx.send(());
                    }
                }
            });
            std::fs::write(marker.with_extension("signal"), "1\n").unwrap();
            let swept = rx.recv_timeout(LIMIT);
            let survived = pids.iter().any(|pid| pid_alive(*pid));
            for pid in pids {
                kill(pid);
            }
            let status = process.wait().unwrap();
            reader.join().unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            swept.expect("exit sweep did not finish");
            assert!(!survived, "hook or its background child survived the sweep");
            assert!(status.success(), "a swept pre-tool hook must deny");
        }

        #[test]
        fn a_hook_refused_by_a_fast_exit_cannot_approve() {
            let dir = capture_dir("fast-exit");
            let status = isolated(&dir.join("unused"), "fast").wait();
            std::fs::remove_dir_all(dir).unwrap();
            assert!(status.unwrap().success());
        }

        /// Hooks keep starting while a fast exit begins. One whose spawn it refuses reports a
        /// nonzero result: an error would approve the call in fail-open mode.
        fn hook_refused_by_a_fast_exit() -> ! {
            use std::sync::atomic::{AtomicI32, Ordering};
            static STOPPED: AtomicI32 = AtomicI32::new(0);
            static ERRORS: AtomicI32 = AtomicI32::new(0);
            for _ in 0..8 {
                std::thread::spawn(|| loop {
                    let command = ["/usr/bin/true".to_string()];
                    match run_hook_command(&command, 30, "test", "PreToolUse", "", 4096) {
                        Ok(run) => STOPPED.fetch_add(i32::from(run.code != 0), Ordering::SeqCst),
                        Err(error) => {
                            println!("{error}");
                            ERRORS.fetch_add(1, Ordering::SeqCst)
                        }
                    };
                });
            }
            std::thread::sleep(Duration::from_millis(100));
            // The sweep keeps the spawn gate until the process ends, so the result is read here.
            chela_policy::process_registry::fast_sweep_for_exit(|| {
                std::thread::sleep(Duration::from_millis(300));
                println!("stopped {}", STOPPED.load(Ordering::SeqCst));
                std::process::exit(ERRORS.load(Ordering::SeqCst).min(1));
            })
        }

        #[test]
        #[ignore = "runs in its own test process to isolate the exit sweep"]
        fn isolated_hook_process() {
            let marker = std::path::PathBuf::from(std::env::var_os("HOOK_TEST_MARKER").unwrap());
            if std::env::var("HOOK_TEST_SCENARIO").as_deref() == Ok("escaped") {
                // SAFETY: this subprocess is not a group leader and leaves the hook group.
                assert!(unsafe { libc::setsid() } > 0);
                std::fs::write(marker, format!("{}\n", std::process::id())).unwrap();
                std::thread::sleep(Duration::from_secs(300));
                return;
            }
            if std::env::var("HOOK_TEST_SCENARIO").as_deref() == Ok("fast") {
                hook_refused_by_a_fast_exit();
            }
            // SAFETY: initialize a private signal set and block SIGTERM in this thread.
            let set = unsafe {
                let mut set = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGTERM);
                assert_eq!(
                    libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()),
                    0
                );
                set
            };
            // SAFETY: user-generated test signal, sent only to the waiting test thread.
            let target = unsafe { libc::pthread_self() };
            let trigger = marker.with_extension("signal");
            std::thread::spawn(move || {
                started(&trigger);
                assert_eq!(unsafe { libc::pthread_kill(target, libc::SIGTERM) }, 0);
            });
            let ready = marker.with_extension("ready");
            let mut config = hook(
                "test",
                shell(
                    "trap 'exit 0' TERM; sleep 300 & echo $$ $! > \"$1\"; wait",
                    &ready,
                ),
            );
            config.timeout_secs = 30;
            config.fail_mode = Some(FailMode::Open);
            let hook = std::thread::spawn(move || {
                HookEngine::new(HooksSection {
                    pre_tool_use: vec![config],
                    ..Default::default()
                })
                .run_pre_tool_use("test", "")
            });
            started(&ready);
            std::fs::rename(ready, &marker).unwrap();
            // SAFETY: the helper thread sends SIGTERM to this waiting thread only.
            let mut signal = 0;
            assert_eq!(unsafe { libc::sigwait(&set, &mut signal) }, 0);
            let (failures, _gate) =
                chela_policy::process_registry::sweep_for_exit(Duration::from_millis(250));
            assert!(failures.is_empty(), "{failures:?}");
            println!("sweep complete");
            assert!(
                hook.join().unwrap().is_err(),
                "a zero-exit TERM trap must not approve"
            );
            let late = run_hook_command(
                &shell("printf '%s:' \"$CHELA_EVENT\"; cat", &marker),
                5,
                "test",
                "PostToolUse",
                "late input",
                4096,
            )
            .unwrap();
            assert_eq!(late.stdout, "PostToolUse:late input");
        }
    }

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A PreCompact and a PostCompact hook that each write their stdin to `<dir>/<event>.json`.
    fn capture_engine(dir: &std::path::Path) -> HookEngine {
        let rec = |name: &str| CompactHookConfig {
            command: vec![
                "sh".into(),
                "-c".into(),
                format!("cat > '{}/{name}.json'", dir.display()),
            ],
            ..compact_hook("true")
        };
        HookEngine::new(HooksSection {
            pre_compact: vec![rec("pre")],
            post_compact: vec![rec("post")],
            ..Default::default()
        })
    }

    fn capture_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("chela-hooks-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn captured(dir: &std::path::Path, name: &str) -> String {
        std::fs::read_to_string(dir.join(format!("{name}.json"))).unwrap()
    }

    #[test]
    fn off_hook_payload_unchanged() {
        let dir = capture_dir("off");
        let engine = capture_engine(&dir);
        let p = payload("manual");
        assert_eq!(engine.run_pre_compact(&p), PreCompactOutcome::Allow);
        let _ = engine.run_post_compact(&p, 10, 4, "compacted");
        // Golden: the exact bytes of the payload before P6-b.
        assert_eq!(
            captured(&dir, "pre"),
            r#"{"custom_instructions":"remember this","cwd":"/tmp","hook_event_name":"PreCompact","session_id":"session-1","transcript_path":"/tmp/t.jsonl","trigger":"manual"}"#
        );
        assert_eq!(
            captured(&dir, "post"),
            r#"{"custom_instructions":"remember this","cwd":"/tmp","hook_event_name":"PostCompact","outcome":"compacted","session_id":"session-1","tokens_after":4,"tokens_before":10,"transcript_path":"/tmp/t.jsonl","trigger":"manual"}"#
        );
    }

    #[test]
    fn shadow_payload_adds_only_the_digest_field() {
        let dir = capture_dir("shadow");
        let engine = capture_engine(&dir);
        let digest = LedgerDigestField::Digest(LedgerDigestPayload {
            text: "queue q: queued=1\n".into(),
            queues: 1,
            in_flight: 2,
            expired_unreclaimed: 3,
            truncated: true,
            clamped: true,
            hidden_legacy: LedgerDigestHiddenLegacy {
                rows: 4,
                unknown: 5,
                cross_project: 6,
                capped: false,
                failed: Some("other(261)".into()),
                unknown_causes: LedgerDigestUnknownCauses {
                    missing: 1,
                    not_absolute: 2,
                    not_a_directory: 0,
                    permission: 0,
                    symlink_loop: 0,
                    other: 3,
                },
                unresolvable_rows: 7,
            },
        });
        let p = CompactHookPayload {
            ledger_digest: Some(&digest),
            ..payload("auto")
        };
        let _ = engine.run_pre_compact(&p);
        let _ = engine.run_post_compact(&p, 10, 4, "compacted");
        let want = serde_json::json!({
            "text": "queue q: queued=1\n", "queues": 1, "in_flight": 2,
            "expired_unreclaimed": 3, "truncated": true, "clamped": true,
            "hidden_legacy": {
                "rows": 4, "unknown": 5, "cross_project": 6, "capped": false,
                "failed": "other(261)",
                "unknown_causes": {
                    "missing": 1, "not_absolute": 2, "not_a_directory": 0,
                    "permission": 0, "symlink_loop": 0, "other": 3
                },
                "unresolvable_rows": 7
            }
        });
        for name in ["pre", "post"] {
            let mut v: serde_json::Value = serde_json::from_str(&captured(&dir, name)).unwrap();
            assert_eq!(
                v.as_object_mut().unwrap().remove("ledger_digest"),
                Some(want.clone())
            );
            assert_eq!(v["trigger"], "auto");
            assert_eq!(v["session_id"], "session-1");
        }
    }

    #[test]
    fn failed_digest_is_an_error_field_not_an_absent_one() {
        let dir = capture_dir("failed");
        let engine = capture_engine(&dir);
        let field = LedgerDigestField::Failed {
            error: "missing_db",
        };
        let p = CompactHookPayload {
            ledger_digest: Some(&field),
            ..payload("auto")
        };
        let _ = engine.run_pre_compact(&p);
        let _ = engine.run_post_compact(&p, 10, 4, "compacted");
        for name in ["pre", "post"] {
            let v: serde_json::Value = serde_json::from_str(&captured(&dir, name)).unwrap();
            assert_eq!(
                v["ledger_digest"],
                serde_json::json!({"error": "missing_db"})
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn sig_blocked(status: &str) -> u64 {
        status
            .lines()
            .find_map(|line| line.strip_prefix("SigBlk:"))
            .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
            .expect("SigBlk line")
    }

    /// Run `f` on a fresh thread whose mask blocks SIGTERM, as chela's own threads do.
    #[cfg(target_os = "linux")]
    fn on_sigterm_blocked<T: Send>(f: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    // SAFETY: a local set, applied to this test thread only.
                    unsafe {
                        let mut set: libc::sigset_t = std::mem::zeroed();
                        libc::sigemptyset(&mut set);
                        libc::sigaddset(&mut set, libc::SIGTERM);
                        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
                    }
                    f()
                })
                .join()
                .expect("blocked thread")
        })
    }
}
