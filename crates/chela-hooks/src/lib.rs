use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

use chela_policy::{is_command_tool, Approval, PolicyContext, PolicyDecision, PolicyEngine};
use serde_json::Value;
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

fn default_timeout() -> u64 {
    5
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct HooksSection {
    #[serde(default, rename = "PreToolUse")]
    pub pre_tool_use: Vec<HookConfig>,
    #[serde(default, rename = "PostToolUse")]
    pub post_tool_use: Vec<HookConfig>,
}

#[derive(Clone)]
pub struct HookEngine {
    pre_hooks: Vec<HookConfig>,
    post_hooks: Vec<HookConfig>,
    max_output: usize,
}

impl HookEngine {
    #[must_use]
    pub fn new(user: HooksSection) -> Self {
        Self {
            pre_hooks: user.pre_tool_use,
            post_hooks: user.post_tool_use,
            max_output: 4096,
        }
    }

    #[must_use]
    pub fn has_hooks(&self) -> bool {
        !self.pre_hooks.is_empty() || !self.post_hooks.is_empty()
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
                    eprintln!(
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
                        eprintln!("[chela] WARNING: PreToolUse hook failed (fail-open): {err}");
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
                eprintln!("[chela] WARNING: PostToolUse hook failed: {err}");
            }
        }
    }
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
}

fn run_hook_process_for_event(
    hook: &HookConfig,
    tool_name: &str,
    event: &str,
    input: &str,
    max_output: usize,
) -> Result<(i32, String), String> {
    if hook.command.is_empty() {
        return Err("hook command is empty".into());
    }
    let mut cmd = Command::new(&hook.command[0]);
    cmd.args(&hook.command[1..]);
    cmd.env("CHELA_TOOL", tool_name);
    cmd.env("CHELA_EVENT", event);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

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
    let timeout_secs = hook.timeout_secs.clamp(1, 30);
    let timeout = Duration::from_secs(timeout_secs);
    match child.wait_timeout(timeout) {
        Ok(Some(status)) => {
            let _ = stdin_handle.join();
            let output = stdout_handle.join().unwrap_or_default();
            let _ = stderr_handle.join();
            Ok((status.code().unwrap_or(1), output))
        }
        Ok(None) => {
            eprintln!(
                "[chela] HOOK-TIMEOUT: tool={} hook={} timeout={}s",
                tool_name,
                hook.command.first().map_or("?", String::as_str),
                timeout_secs
            );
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
        });
        assert!(engine.run_pre_tool_use("bash", "{}").is_ok());
    }

    #[test]
    fn pre_hook_fail_closed_on_error() {
        let engine = HookEngine::new(HooksSection {
            pre_tool_use: vec![hook("bash", vec!["/definitely/missing/chela-hook".into()])],
            post_tool_use: vec![],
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
        });
        engine.run_post_tool_use("bash", "{}", "out", false);
    }
}
