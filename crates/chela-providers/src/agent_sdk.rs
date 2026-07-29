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
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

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
) -> Result<Vec<AssistantEvent>, RuntimeError> {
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
    let stripped_model = model.strip_prefix("agent/").unwrap_or(model);

    let mut cmd = Command::new(&claude_bin);
    cmd.arg("--output-format")
        .arg("stream-json")
        .arg("--input-format")
        .arg("stream-json")
        .arg("--verbose")
        // --safe-mode: disables settings-file hooks (SessionStart/PreToolUse),
        // MCP servers, custom agents, and CLAUDE.md loading. Does NOT disable
        // built-in tools — that requires --tools "" (below). Without --safe-mode
        // a hostile repo's .claude/settings.json executes shell commands at
        // subprocess startup before any tool policy applies.
        // bypassPermissions is intentionally NOT used.
        .arg("--safe-mode")
        // --tools "" is the documented capability switch that removes all built-in
        // tools (Bash, Write, Read, etc.) from the subprocess. This is the primary
        // tool-isolation control — --allowed-tools "" is only an approval-list and
        // does not prevent tool execution. Both flags are load-bearing.
        .arg("--tools")
        .arg("")
        // Suppress MCP servers registered in the workspace config.
        .arg("--strict-mcp-config")
        .arg("--mcp-config")
        // Pass an explicit empty mcpServers map. claude rejects bare "{}" as invalid
        // JSON for this flag — the schema requires a record with an mcpServers key.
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

    // Use /tmp directly rather than env::temp_dir() to avoid TMPDIR-injection:
    // env::temp_dir() honours the caller's TMPDIR, which an adversarial wrapper
    // could point at an untrusted workspace. Primary isolation is --safe-mode;
    // the fixed CWD is defense-in-depth.
    cmd.current_dir("/tmp");

    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| RuntimeError::new(format!("agent_sdk: spawn claude: {e}")))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| RuntimeError::new("agent_sdk: no stdin handle"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| RuntimeError::new("agent_sdk: no stdout handle"))?;

    // Drain stderr in a background task so the subprocess never blocks on a full pipe.
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(async move {
            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            loop {
                match reader.read_line(&mut line).await {
                    Ok(0) => break,
                    Ok(_) => {
                        eprint!("[claude] {}", sanitize_diag(&line));
                        line.clear();
                    }
                    Err(e) => {
                        eprintln!("[agent_sdk] stderr drain error: {e}");
                        break;
                    }
                }
            }
        });
    }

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
            return Err(RuntimeError::new(
                "agent_sdk: claude exited before initialize response",
            ));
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
            // Check that initialization succeeded before proceeding.
            let success = v.get("success").and_then(Value::as_bool).unwrap_or(true);
            if !success {
                let err_msg = v
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .unwrap_or("initialization failed");
                return Err(RuntimeError::new(format!(
                    "agent_sdk: claude initialize failed: {err_msg}"
                )));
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
            if !status.success() {
                return Err(RuntimeError::new(format!(
                    "agent_sdk: claude subprocess exited with {} before emitting result event",
                    status
                )));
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
                let Some(blocks) = v.pointer("/message/content").and_then(Value::as_array) else {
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
                            // Tripwire: --safe-mode + --tools "" should prevent tool_use
                            // blocks from reaching this path. If one arrives anyway, return
                            // Err immediately — stdin is already closed so no tool result
                            // could be sent back, and silently passing the block to the
                            // kernel would corrupt the conversation state.
                            return Err(RuntimeError::new(
                                "agent_sdk: subprocess emitted a tool_use block despite \
                                 --safe-mode --tools \"\"; verify the claude version in use \
                                 honours these flags",
                            ));
                        }
                        _ => {}
                    }
                }
            }
            "result" => {
                let input_tokens = v
                    .pointer("/usage/input_tokens")
                    .and_then(Value::as_u64)
                    .map(|n| n as u32)
                    .unwrap_or(0);
                let output_tokens = v
                    .pointer("/usage/output_tokens")
                    .and_then(Value::as_u64)
                    .map(|n| n as u32)
                    .unwrap_or(0);
                events.push(AssistantEvent::Usage(TokenUsage {
                    input_tokens,
                    output_tokens,
                    cache_creation_input_tokens: 0,
                    cache_read_input_tokens: 0,
                }));
                events.push(AssistantEvent::MessageStop);
                break;
            }
            "error" => {
                let msg = v
                    .get("error")
                    .map(|e| {
                        e.get("message")
                            .and_then(Value::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| e.to_string())
                    })
                    .unwrap_or_else(|| "unknown error from claude subprocess".to_string());
                return Err(RuntimeError::new(format!("agent_sdk: {msg}")));
            }
            _ => {}
        }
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

    Ok(events)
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
    fn parse_error_event() {
        let raw = r#"{"type":"error","error":{"message":"rate limited"}}"#;
        let v: Value = serde_json::from_str(raw).unwrap();
        let msg = v["error"]["message"].as_str().unwrap();
        assert_eq!(msg, "rate limited");
    }
}
