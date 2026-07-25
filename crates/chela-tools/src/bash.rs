//! `bash` tool: subprocess execution with an optional namespace sandbox.
//!
//! Derived from claw-code `runtime/bash.rs` (283 LOC). Divergences, each logged in
//! PATCHES.md — unnumbered on purpose, so adding one does not leave a stale total behind:
//!
//! - how the sandbox profile is sourced (see `sandbox_status_for_input`)
//! - unconditional environment hardening for every child (see `harden_env!`)

use std::env;
use std::io;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::process::Command as TokioCommand;
use tokio::runtime::Builder;
use tokio::time::timeout;

use crate::sandbox::{
    build_linux_sandbox_command, resolve_sandbox_status_for_request, FilesystemIsolationMode,
    SandboxConfig, SandboxStatus,
};

/// Env vars scrubbed from every `bash` child, by exact name.
const SCRUBBED_ENV_KEYS: [&str; 2] = ["CLAUDE_CONFIG_HOME", "CLAUDE_CODE_OAUTH_TOKEN"];

/// Env var prefixes scrubbed from every `bash` child.
///
/// Prefix matching rather than an exact list so a future `ANTHROPIC_*` secret does not
/// silently start leaking the day it is introduced.
const SCRUBBED_ENV_PREFIXES: [&str; 2] = ["ANTHROPIC_", "CHELA_"];

/// Names of the variables this process would leak to a child, for the hardening step.
fn env_keys_to_scrub() -> Vec<std::ffi::OsString> {
    std::env::vars_os()
        .map(|(key, _)| key)
        .filter(|key| {
            let name = key.to_string_lossy();
            SCRUBBED_ENV_KEYS.contains(&name.as_ref())
                || SCRUBBED_ENV_PREFIXES
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
        })
        .collect()
}

/// Strip credential-bearing vars and pin `HOME`/`TMPDIR` into the workspace.
///
/// Applies to EVERY spawned child, sandboxed or not. Two reasons it is unconditional
/// (PR #20 review F5):
///
/// 1. `HOME` was redirected only when `filesystem_active` was set. When the sandbox
///    default flipped to off, that redirection silently stopped happening.
/// 2. Neither branch cleared inherited env, so `ANTHROPIC_API_KEY`,
///    `ANTHROPIC_AUTH_TOKEN`, and `CHELA_HOME` were readable by any tool call.
///
/// # This is NOT a credential boundary
///
/// An earlier version of this comment said `HOME` is pinned because the real `$HOME` "is
/// exactly where credentials.json lives", implying this function protects the credential
/// store. **It does not** (PR #20 review R2-H2). It is defense-in-depth against env-var
/// scraping, nothing more. Two reasons it cannot be a boundary:
///
/// - The file tools do not go through here at all. Credential-store protection comes from
///   workspace confinement in `file_ops::normalize_path`.
/// - Pinning `HOME` is cosmetic without filesystem isolation: a child can still name any
///   absolute path, and `/proc/<pid>/environ` of the parent still holds the pre-scrub
///   environment. Accepted residual of the sanctioned `enabled: false` default; the real
///   boundary at bench time is the external bwrap wrapper (Phase 0 design). Recorded in
///   PATCHES.md.
///
/// This is a scrub-list, not an allowlist: `PATH` and friends still pass through because
/// `sh -lc` needs them. A full allowlist belongs with the v1 policy engine.
macro_rules! harden_env {
    ($command:expr, $cwd:expr) => {{
        for key in env_keys_to_scrub() {
            $command.env_remove(key);
        }
        prepare_sandbox_dirs($cwd);
        $command.env("HOME", $cwd.join(".sandbox-home"));
        $command.env("TMPDIR", $cwd.join(".sandbox-tmp"));
    }};
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BashCommandInput {
    pub command: String,
    pub timeout: Option<u64>,
    pub description: Option<String>,
    #[serde(rename = "run_in_background")]
    pub run_in_background: Option<bool>,
    #[serde(rename = "dangerouslyDisableSandbox")]
    pub dangerously_disable_sandbox: Option<bool>,
    #[serde(rename = "namespaceRestrictions")]
    pub namespace_restrictions: Option<bool>,
    #[serde(rename = "isolateNetwork")]
    pub isolate_network: Option<bool>,
    #[serde(rename = "filesystemMode")]
    pub filesystem_mode: Option<FilesystemIsolationMode>,
    #[serde(rename = "allowedMounts")]
    pub allowed_mounts: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BashCommandOutput {
    pub stdout: String,
    pub stderr: String,
    #[serde(rename = "rawOutputPath")]
    pub raw_output_path: Option<String>,
    pub interrupted: bool,
    #[serde(rename = "isImage")]
    pub is_image: Option<bool>,
    #[serde(rename = "backgroundTaskId")]
    pub background_task_id: Option<String>,
    #[serde(rename = "backgroundedByUser")]
    pub backgrounded_by_user: Option<bool>,
    #[serde(rename = "assistantAutoBackgrounded")]
    pub assistant_auto_backgrounded: Option<bool>,
    #[serde(rename = "dangerouslyDisableSandbox")]
    pub dangerously_disable_sandbox: Option<bool>,
    #[serde(rename = "returnCodeInterpretation")]
    pub return_code_interpretation: Option<String>,
    #[serde(rename = "noOutputExpected")]
    pub no_output_expected: Option<bool>,
    #[serde(rename = "structuredContent")]
    pub structured_content: Option<Vec<serde_json::Value>>,
    #[serde(rename = "persistedOutputPath")]
    pub persisted_output_path: Option<String>,
    #[serde(rename = "persistedOutputSize")]
    pub persisted_output_size: Option<u64>,
    #[serde(rename = "sandboxStatus")]
    pub sandbox_status: Option<SandboxStatus>,
}

pub fn execute_bash(input: BashCommandInput) -> io::Result<BashCommandOutput> {
    let cwd = env::current_dir()?;
    let sandbox_status = sandbox_status_for_input(&input, &cwd);

    if input.run_in_background.unwrap_or(false) {
        let mut child = prepare_command(&input.command, &cwd, &sandbox_status, false);
        let child = child
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;

        return Ok(BashCommandOutput {
            stdout: String::new(),
            stderr: String::new(),
            raw_output_path: None,
            interrupted: false,
            is_image: None,
            background_task_id: Some(child.id().to_string()),
            backgrounded_by_user: Some(false),
            assistant_auto_backgrounded: Some(false),
            dangerously_disable_sandbox: input.dangerously_disable_sandbox,
            return_code_interpretation: None,
            no_output_expected: Some(true),
            structured_content: None,
            persisted_output_path: None,
            persisted_output_size: None,
            sandbox_status: Some(sandbox_status),
        });
    }

    let runtime = Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(execute_bash_async(input, sandbox_status, cwd))
}

async fn execute_bash_async(
    input: BashCommandInput,
    sandbox_status: SandboxStatus,
    cwd: std::path::PathBuf,
) -> io::Result<BashCommandOutput> {
    let mut command = prepare_tokio_command(&input.command, &cwd, &sandbox_status, true);

    let output_result = if let Some(timeout_ms) = input.timeout {
        match timeout(Duration::from_millis(timeout_ms), command.output()).await {
            Ok(result) => (result?, false),
            Err(_) => {
                return Ok(BashCommandOutput {
                    stdout: String::new(),
                    stderr: format!("Command exceeded timeout of {timeout_ms} ms"),
                    raw_output_path: None,
                    interrupted: true,
                    is_image: None,
                    background_task_id: None,
                    backgrounded_by_user: None,
                    assistant_auto_backgrounded: None,
                    dangerously_disable_sandbox: input.dangerously_disable_sandbox,
                    return_code_interpretation: Some(String::from("timeout")),
                    no_output_expected: Some(true),
                    structured_content: None,
                    persisted_output_path: None,
                    persisted_output_size: None,
                    sandbox_status: Some(sandbox_status),
                });
            }
        }
    } else {
        (command.output().await?, false)
    };

    let (output, interrupted) = output_result;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let no_output_expected = Some(stdout.trim().is_empty() && stderr.trim().is_empty());
    let return_code_interpretation = output.status.code().and_then(|code| {
        if code == 0 {
            None
        } else {
            Some(format!("exit_code:{code}"))
        }
    });

    Ok(BashCommandOutput {
        stdout,
        stderr,
        raw_output_path: None,
        interrupted,
        is_image: None,
        background_task_id: None,
        backgrounded_by_user: None,
        assistant_auto_backgrounded: None,
        dangerously_disable_sandbox: input.dangerously_disable_sandbox,
        return_code_interpretation,
        no_output_expected,
        structured_content: None,
        persisted_output_path: None,
        persisted_output_size: None,
        sandbox_status: Some(sandbox_status),
    })
}

fn sandbox_status_for_input(input: &BashCommandInput, cwd: &std::path::Path) -> SandboxStatus {
    // Upstream read the sandbox profile through `ConfigLoader`, which lives in
    // chela-kernel and would make chela-kernel <-> chela-tools circular. v0 has
    // no per-project sandbox profile to read: the defaults are off and bench
    // isolation is the external bwrap wrapper. Per-request overrides below still
    // work. See PATCHES.md.
    let config = SandboxConfig::default();
    let request = config.resolve_request(
        input.dangerously_disable_sandbox.map(|disabled| !disabled),
        input.namespace_restrictions,
        input.isolate_network,
        input.filesystem_mode,
        input.allowed_mounts.clone(),
    );
    resolve_sandbox_status_for_request(&request, cwd)
}

fn prepare_command(
    command: &str,
    cwd: &std::path::Path,
    sandbox_status: &SandboxStatus,
    create_dirs: bool,
) -> Command {
    if create_dirs {
        prepare_sandbox_dirs(cwd);
    }

    if let Some(launcher) = build_linux_sandbox_command(command, cwd, sandbox_status) {
        let mut prepared = Command::new(launcher.program);
        prepared.args(launcher.args);
        prepared.current_dir(cwd);
        prepared.envs(launcher.env);
        harden_env!(prepared, cwd);
        return prepared;
    }

    let mut prepared = Command::new("sh");
    prepared.arg("-lc").arg(command).current_dir(cwd);
    harden_env!(prepared, cwd);
    prepared
}

fn prepare_tokio_command(
    command: &str,
    cwd: &std::path::Path,
    sandbox_status: &SandboxStatus,
    create_dirs: bool,
) -> TokioCommand {
    if create_dirs {
        prepare_sandbox_dirs(cwd);
    }

    if let Some(launcher) = build_linux_sandbox_command(command, cwd, sandbox_status) {
        let mut prepared = TokioCommand::new(launcher.program);
        prepared.args(launcher.args);
        prepared.current_dir(cwd);
        prepared.envs(launcher.env);
        harden_env!(prepared, cwd);
        return prepared;
    }

    let mut prepared = TokioCommand::new("sh");
    prepared.arg("-lc").arg(command).current_dir(cwd);
    harden_env!(prepared, cwd);
    prepared
}

fn prepare_sandbox_dirs(cwd: &std::path::Path) {
    let _ = std::fs::create_dir_all(cwd.join(".sandbox-home"));
    let _ = std::fs::create_dir_all(cwd.join(".sandbox-tmp"));
}

#[cfg(test)]
mod tests {
    use super::{execute_bash, BashCommandInput};
    use crate::sandbox::FilesystemIsolationMode;

    fn input(command: &str) -> BashCommandInput {
        BashCommandInput {
            command: command.to_string(),
            timeout: Some(10_000),
            description: None,
            run_in_background: Some(false),
            dangerously_disable_sandbox: Some(false),
            namespace_restrictions: Some(false),
            isolate_network: Some(false),
            filesystem_mode: Some(FilesystemIsolationMode::WorkspaceOnly),
            allowed_mounts: None,
        }
    }

    #[test]
    fn executes_simple_command() {
        let output = execute_bash(input("printf 'hello'")).expect("bash command should execute");

        assert_eq!(output.stdout, "hello");
        assert!(!output.interrupted);
        assert!(output.sandbox_status.is_some());
    }

    #[test]
    fn disables_sandbox_when_requested() {
        let mut request = input("printf 'hello'");
        request.dangerously_disable_sandbox = Some(true);
        request.namespace_restrictions = None;
        request.isolate_network = None;
        request.filesystem_mode = None;
        let output = execute_bash(request).expect("bash command should execute");

        assert!(!output.sandbox_status.expect("sandbox status").enabled);
    }

    // ---------------------------------------------------------- env hardening (F5)

    /// Regression for PR #20 review F5. These vars must never reach a tool child, and
    /// `HOME` must point into the workspace rather than at the real home directory —
    /// unconditionally, whatever the sandbox is doing.
    #[test]
    fn scrubs_credential_env_and_pins_home_for_every_child() {
        let _guard = crate::test_env_lock();
        let saved: Vec<(&str, Option<String>)> = [
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CHELA_HOME",
            "CLAUDE_CONFIG_HOME",
            "CLAUDE_CODE_OAUTH_TOKEN",
        ]
        .iter()
        .map(|key| (*key, std::env::var(key).ok()))
        .collect();
        for (key, _) in &saved {
            std::env::set_var(key, format!("SENTINEL_{key}"));
        }

        let real_home = std::env::var("HOME").unwrap_or_default();
        let output = execute_bash(input(
            "printf '%s|%s|%s|%s|%s|%s' \
                \"${ANTHROPIC_API_KEY-unset}\" \
                \"${ANTHROPIC_AUTH_TOKEN-unset}\" \
                \"${CHELA_HOME-unset}\" \
                \"${CLAUDE_CONFIG_HOME-unset}\" \
                \"${CLAUDE_CODE_OAUTH_TOKEN-unset}\" \
                \"$HOME\"",
        ))
        .expect("bash command should execute");

        for (key, value) in saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }

        let fields = output.stdout.split('|').collect::<Vec<_>>();
        assert_eq!(fields.len(), 6, "unexpected output: {:?}", output.stdout);
        for (index, name) in [
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CHELA_HOME",
            "CLAUDE_CONFIG_HOME",
            "CLAUDE_CODE_OAUTH_TOKEN",
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(
                fields[index], "unset",
                "{name} leaked into the tool child as {:?}",
                fields[index]
            );
        }

        let child_home = fields[5];
        assert!(
            child_home.ends_with(".sandbox-home"),
            "HOME must be pinned into the workspace, got {child_home:?}"
        );
        if !real_home.is_empty() {
            assert_ne!(
                child_home, real_home,
                "tool child must not see the real home directory"
            );
        }
    }

    #[test]
    fn pins_home_even_when_the_sandbox_is_disabled() {
        // The F5 bug was precisely that this case skipped the redirection.
        let mut request = input("printf '%s' \"$HOME\"");
        request.dangerously_disable_sandbox = Some(true);
        request.filesystem_mode = Some(FilesystemIsolationMode::Off);
        let output = execute_bash(request).expect("bash command should execute");

        assert!(
            output.stdout.ends_with(".sandbox-home"),
            "HOME must be pinned with the sandbox off too, got {:?}",
            output.stdout
        );
    }

    #[test]
    fn tmpdir_is_pinned_into_the_workspace() {
        let output =
            execute_bash(input("printf '%s' \"$TMPDIR\"")).expect("bash command should execute");

        assert!(
            output.stdout.ends_with(".sandbox-tmp"),
            "TMPDIR must be pinned into the workspace, got {:?}",
            output.stdout
        );
    }
}
