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
use chela_kernel::{AssistantEvent, RuntimeError, TokenUsage};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

use crate::process_group::TrackedGroup;

/// Strip C0/C1 and Unicode bidi/invisible control characters before writing
/// subprocess-derived strings to the operator's terminal. Prevents OSC-52
/// clipboard writes, ANSI display spoofing, and Trojan-Source bidi tricks.
/// Always appends a newline so truncated lines don't merge with the next.
fn sanitize_diag(s: &str) -> String {
    let body = s.trim_end_matches('\n');
    let bidi_or_invisible = |c: char| {
        matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
    };
    let mut out: String = body
        .chars()
        .filter(|c| (*c == '\t' || !c.is_control()) && !bidi_or_invisible(*c))
        .take(512)
        .collect();
    out.push('\n');
    out
}

/// Env vars that must not be inherited by the subprocess.
///
/// Mirrors the scrub-list in `chela-tools/src/bash.rs` (PR #20 review F5).
/// Uses a prefix scan for `ANTHROPIC_` and `CHELA_` so that future secrets in
/// those namespaces are covered automatically.
fn credential_env_keys_to_scrub() -> Vec<std::ffi::OsString> {
    // NODE_OPTIONS / NODE_EXTRA_CA_CERTS: claude is a Node program; NODE_OPTIONS
    // can inject arbitrary JS before argv parsing, defeating all isolation flags.
    // CLAUDE_ prefix: covers all CLAUDE_* vars; CLAUDE_CODE_ENTRYPOINT is set
    // after this loop (ordering trap — setting it before would remove it).
    const EXACT: [&str; 4] = [
        "CLAUDE_CONFIG_HOME",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "NODE_OPTIONS",
        "NODE_EXTRA_CA_CERTS",
    ];
    const PREFIXES: [&str; 3] = ["ANTHROPIC_", "CHELA_", "CLAUDE_"];
    std::env::vars_os()
        .map(|(key, _)| key)
        .filter(|key| {
            let name = key.to_string_lossy();
            EXACT.contains(&name.as_ref()) || PREFIXES.iter().any(|pfx| name.starts_with(pfx))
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
        || (lower.contains("expired") && lower.contains("token"))
}

/// The input side of `usage` — what actually occupies the context window.
fn occupancy_of(usage: TokenUsage) -> u32 {
    usage
        .input_tokens
        .saturating_add(usage.cache_creation_input_tokens)
        .saturating_add(usage.cache_read_input_tokens)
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
    // chela#651 P1a-int: whenever a process-wide token is installed — session
    // mode, and plain `--interactive` since chela#827 PR-A — its own process
    // group, so an interrupt can tear the whole tree down (AC-A6 depends on
    // this for plain mode's subagent teardown). A one-shot `-p` run installs
    // no token and keeps sharing chela's foreground group.
    let session = chela_kernel::interrupt::session_token();
    if session.is_some() {
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| RuntimeError::new(format!("agent_sdk: spawn claude: {e}")))?;
    let group = session.and_then(|_| child.id()).map(TrackedGroup::new);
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
            Some(tokio::spawn(async move {
                let mut reader = BufReader::new(stderr);
                let mut line = String::new();
                loop {
                    match reader.read_line(&mut line).await {
                        Ok(0) => break,
                        Ok(_) => {
                            if is_auth_signal(&line) {
                                flag.store(true, Ordering::Release);
                            }
                            eprint!("[claude] {}", sanitize_diag(&line));
                            line.clear();
                        }
                        Err(e) => {
                            eprintln!("[agent_sdk] stderr drain error: {e}");
                            break;
                        }
                    }
                }
            }))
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

        // Phase 2: wait for control_response (30 s timeout).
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
                let _ = child.wait().await;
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
                eprintln!(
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
                let status = child
                    .wait()
                    .await
                    .map_err(|e| RuntimeError::new(format!("agent_sdk: wait after EOF: {e}")))?;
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
                eprintln!(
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
            eprintln!(
                "[agent_sdk] warning: claude exited without result event — \
             synthesizing MessageStop (events collected: {})",
                events.len()
            );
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
    /// chela#651 P1a-int: the subprocess's own process group, installed
    /// whenever a process-wide interrupt token is present — session mode or
    /// plain `--interactive` (chela#827 PR-A).
    group: Option<TrackedGroup>,
    stdin: tokio::process::ChildStdin,
    reader: BufReader<tokio::process::ChildStdout>,
    stderr_task: Option<tokio::task::JoinHandle<()>>,
    stderr_had_auth: Arc<AtomicBool>,
    session_id: String,
    initialized: bool,
}

impl AgentSession {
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
            .arg("--safe-mode")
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
        // chela#651 P1a-int: session mode and plain `--interactive` alike
        // (chela#827 PR-A) — see the comment on the other call site above.
        let in_session = chela_kernel::interrupt::session_token().is_some();
        if in_session {
            cmd.process_group(0);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| RuntimeError::new(format!("agent_sdk: spawn claude (bridge): {e}")))?;
        let group = in_session
            .then(|| child.id())
            .flatten()
            .map(TrackedGroup::new);

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| RuntimeError::new("agent_sdk: no stdin handle"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RuntimeError::new("agent_sdk: no stdout handle"))?;

        let stderr_had_auth = Arc::new(AtomicBool::new(false));
        let stderr_task = child.stderr.take().map(|stderr| {
            let flag = Arc::clone(&stderr_had_auth);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr);
                let mut line = String::new();
                loop {
                    match reader.read_line(&mut line).await {
                        Ok(0) => break,
                        Ok(_) => {
                            if is_auth_signal(&line) {
                                flag.store(true, Ordering::Release);
                            }
                            eprint!("[claude] {}", sanitize_diag(&line));
                            line.clear();
                        }
                        Err(e) => {
                            eprintln!("[agent_sdk] stderr drain error: {e}");
                            break;
                        }
                    }
                }
            })
        });

        Ok(Self {
            child,
            group,
            stdin,
            reader: BufReader::new(stdout),
            stderr_task,
            stderr_had_auth,
            session_id: String::new(),
            initialized: false,
        })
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

        self.send_turn_text(&user_text, bridge).await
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
            None => self.child.kill().await, // not a session: no group was made
        }
    }

    /// Check whether the subprocess is still running.
    pub fn is_alive(&mut self) -> bool {
        match self.child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) => false,
            Err(e) => {
                eprintln!("[agent_sdk] warning: try_wait failed: {e}");
                false
            }
        }
    }

    /// Core turn handler: init handshake (if needed), send user text, stream response.
    async fn send_turn_text(
        &mut self,
        user_text: &str,
        bridge: &mut dyn chela_kernel::BridgeToolHandler,
    ) -> Result<chela_kernel::StreamOutcome, RuntimeError> {
        let mut line_buf = String::new();

        if !self.initialized {
            let init_req = json!({
                "type": "control_request",
                "request_id": "req_init",
                "request": { "subtype": "initialize", "hooks": null }
            });
            self.stdin
                .write_all(init_req.to_string().as_bytes())
                .await
                .map_err(|e| RuntimeError::new(format!("agent_sdk: write initialize: {e}")))?;
            self.stdin.write_all(b"\n").await.map_err(|e| {
                RuntimeError::new(format!("agent_sdk: write initialize newline: {e}"))
            })?;

            loop {
                line_buf.clear();
                let n = tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    self.reader.read_line(&mut line_buf),
                )
                .await
                .map_err(|_| {
                    RuntimeError::new("agent_sdk: timed out waiting for initialize response")
                })?
                .map_err(|e| RuntimeError::new(format!("agent_sdk: read initialize: {e}")))?;

                if n == 0 {
                    let _ = self.child.wait().await;
                    if let Some(task) = self.stderr_task.take() {
                        match tokio::time::timeout(std::time::Duration::from_millis(500), task)
                            .await
                        {
                            Ok(Err(e)) => {
                                eprintln!("[agent_sdk] warning: stderr drain task panicked: {e}")
                            }
                            Err(_) => eprintln!(
                                "[agent_sdk] warning: stderr drain did not finish within 500ms"
                            ),
                            Ok(Ok(())) => {}
                        }
                    }
                    let msg = "agent_sdk: claude exited before initialize response";
                    return Err(if self.stderr_had_auth.load(Ordering::Acquire) {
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
                    eprintln!(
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

            self.initialized = true;
        }

        let user_msg = json!({
            "type": "user",
            "session_id": self.session_id,
            "message": { "role": "user", "content": user_text },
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

        let mut events: Vec<AssistantEvent> = Vec::new();
        let mut latest_turn_usage: Option<TokenUsage> = None;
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
                let status =
                    self.child.wait().await.map_err(|e| {
                        RuntimeError::new(format!("agent_sdk: wait after EOF: {e}"))
                    })?;
                if let Some(task) = self.stderr_task.take() {
                    match tokio::time::timeout(std::time::Duration::from_millis(500), task).await {
                        Ok(Err(e)) => {
                            eprintln!("[agent_sdk] warning: stderr drain task panicked: {e}")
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
                eprintln!(
                    "[agent_sdk] skipping non-JSON line from claude: {}",
                    sanitize_diag(trimmed)
                );
                continue;
            };

            match v.get("type").and_then(Value::as_str).unwrap_or("") {
                "assistant" => {
                    if let Some(parsed) = v.pointer("/message/usage").and_then(usage_from_json) {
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
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "control_request" => {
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
                                            "version": env!("CARGO_PKG_VERSION"),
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
                            "tools/call" => {
                                let params = mcp_msg.get("params").cloned().unwrap_or(Value::Null);
                                let tool_name =
                                    params.get("name").and_then(Value::as_str).unwrap_or("");
                                let arguments = params
                                    .get("arguments")
                                    .map(|v| v.to_string())
                                    .unwrap_or_else(|| "{}".to_string());

                                match bridge.call_tool(tool_name, &arguments) {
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
                                    chela_kernel::BridgeCallResult::PolicyDenied {
                                        policy_id,
                                        reason,
                                    } => {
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
                                        policy_id,
                                        reason,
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
                                        if let Err(e) = self
                                            .stdin
                                            .write_all(response.to_string().as_bytes())
                                            .await
                                        {
                                            eprintln!(
                                                "[agent_sdk] warning: could not send terminal-deny \
                                                 response to subprocess: {e}"
                                            );
                                        }
                                        let _ = self.stdin.write_all(b"\n").await;
                                        if let Err(e) = self.child.start_kill() {
                                            eprintln!(
                                                "[agent_sdk] warning: start_kill failed after \
                                                 terminal policy denial: {e}"
                                            );
                                        }
                                        return Err(RuntimeError::policy_blocked(
                                            &policy_id, &reason,
                                        ));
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
                        if let Err(e) = self.stdin.write_all(response.to_string().as_bytes()).await
                        {
                            return Err(RuntimeError::new(format!(
                                "agent_sdk: failed to write control_response: {e}"
                            )));
                        }
                        if let Err(e) = self.stdin.write_all(b"\n").await {
                            return Err(RuntimeError::new(format!(
                                "agent_sdk: failed to write control_response newline: {e}"
                            )));
                        }
                    } else {
                        eprintln!(
                            "[agent_sdk] unsupported control_request subtype: \
                             {subtype} — sending error"
                        );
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
                        let _ = self
                            .stdin
                            .write_all(error_response.to_string().as_bytes())
                            .await;
                        let _ = self.stdin.write_all(b"\n").await;
                    }
                }
                "result" => {
                    if let Some(sid) = v.get("session_id").and_then(Value::as_str) {
                        self.session_id = sid.to_string();
                    }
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

        if let Some(usage) = latest_turn_usage.take() {
            events.push(AssistantEvent::Usage(usage));
        }

        if !events
            .iter()
            .any(|e| matches!(e, AssistantEvent::MessageStop))
        {
            eprintln!(
                "[agent_sdk] warning: claude exited without result event — \
                 synthesizing MessageStop (events collected: {})",
                events.len()
            );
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
    use serde_json::Value;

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
