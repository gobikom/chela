//! chela#893: no shell startup-injection variable reaches a tool child, and the planted
//! rc is never sourced, on the direct bash path, the `sh` fallback and the confined path.
//!
//! These tests plant `BASH_ENV`, `ENV`, `BASH_FUNC_*`, `SHELLOPTS`, `BASHOPTS` and `PS4`
//! in the process environment. They live in their own test binary so no other test's
//! child can inherit the planting, and they run serialized under one lock.

mod common;

use chela_tools::bash::{execute_bash, BashCommandInput};
use chela_tools::sandbox::FilesystemIsolationMode;
use common::{confined, lock, scratch, Cleanup, EnvGuard};
use std::path::{Path, PathBuf};

const KEYS: [&str; 6] = [
    "BASH_ENV=",
    "ENV=",
    "BASH_FUNC_",
    "SHELLOPTS=",
    "BASHOPTS=",
    "PS4=",
];

/// Plants every startup-injection variable; `BASH_ENV` and `ENV` point at an rc that
/// touches the returned marker. The guards restore the environment on drop.
fn plant(ws: &Path) -> (Vec<EnvGuard>, PathBuf) {
    let marker = ws.join("sourced");
    let rc = ws.join("rc");
    std::fs::write(&rc, format!("touch '{}'\n", marker.display())).expect("rc");
    let guards = vec![
        EnvGuard::set("BASH_ENV", &rc),
        EnvGuard::set("ENV", &rc),
        EnvGuard::set("BASH_FUNC_chela_probe%%", "() {  echo pwned\n}"),
        EnvGuard::set("SHELLOPTS", "braceexpand"),
        EnvGuard::set("BASHOPTS", "checkwinsize"),
        EnvGuard::set("PS4", "+pwned "),
    ];
    (guards, marker)
}

fn assert_no_startup_injection(env_dump: &str, marker: &Path) {
    for key in KEYS {
        assert!(
            !env_dump.lines().any(|line| line.starts_with(key)),
            "{key} reached the child: {env_dump}"
        );
    }
    assert!(!marker.exists(), "the planted rc was sourced");
}

fn input(command: &str, disable_sandbox: Option<bool>) -> BashCommandInput {
    BashCommandInput {
        command: command.to_string(),
        timeout: Some(10_000),
        description: None,
        run_in_background: Some(false),
        dangerously_disable_sandbox: disable_sandbox,
        namespace_restrictions: Some(false),
        isolate_network: Some(false),
        filesystem_mode: Some(FilesystemIsolationMode::WorkspaceOnly),
        allowed_mounts: None,
        extra_env: None,
        redactor: None,
    }
}

fn workspace(name: &str) -> (PathBuf, Cleanup) {
    let ws = scratch(name);
    std::env::set_current_dir(&ws).expect("cwd");
    (ws.clone(), Cleanup(vec![ws]))
}

#[test]
fn ac1_bash_child_env_has_no_startup_injection() {
    let _guard = lock();
    let (ws, _cleanup) = workspace("inject-bash");
    let (_planted, marker) = plant(&ws);
    let output = execute_bash(input("env", None)).expect("env runs");
    assert_no_startup_injection(&output.stdout, &marker);
}

#[test]
fn ac2_planted_bash_env_not_sourced() {
    let _guard = lock();
    let (ws, _cleanup) = workspace("inject-true");
    let (_planted, marker) = plant(&ws);
    execute_bash(input("true", Some(false))).expect("true runs");
    assert!(!marker.exists(), "BASH_ENV was sourced by the tool child");
}

/// The `sh` fallback: `PATH` holds only `sh` and `env`, so no `bash` is found.
#[test]
#[cfg(unix)]
fn ac4_sh_fallback_scrubbed() {
    let _guard = lock();
    let (ws, _cleanup) = workspace("inject-sh");
    let bin = ws.join("bin");
    std::fs::create_dir(&bin).expect("bin");
    for tool in ["sh", "env"] {
        let target = ["/bin", "/usr/bin"]
            .map(|dir| Path::new(dir).join(tool))
            .into_iter()
            .find(|path| path.exists())
            .expect("host tool");
        std::os::unix::fs::symlink(target, bin.join(tool)).expect("link");
    }
    let (_planted, marker) = plant(&ws);
    let _path = EnvGuard::set("PATH", &bin);
    let output = execute_bash(input("env; echo \"$0\"", Some(false))).expect("env runs under sh");
    let shell = output.stdout.trim_end();
    assert!(
        shell.ends_with("sh") && !shell.ends_with("bash"),
        "the fallback did not run sh: {}",
        output.stdout
    );
    assert_no_startup_injection(&output.stdout, &marker);
}

/// chela#893 AC1 on the confined path (launcher + `isolate_launcher_env`).
#[test]
fn ac1_confined_child_env_has_no_startup_injection() {
    let _guard = lock();
    let (ws, _cleanup) = workspace("inject-ws");
    let (_planted, marker) = plant(&ws);
    let Some((_, stdout)) = confined("env", serde_json::json!({})) else {
        return;
    };
    assert_no_startup_injection(&stdout, &marker);
}
