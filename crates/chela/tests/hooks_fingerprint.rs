//! chela#712: the hooks fingerprint a session passes to its sub-agents.
//!
//! Runs the real binary without a provider: a refusal exits 10 with the fixed message before
//! authentication (so no provider call); a matching fingerprint gets past the check and stops
//! at the missing credential (exit 3).
#![cfg(unix)]

use std::path::Path;
use std::process::{Command, Output};

use chela_kernel::capability::{HOOKS_CHANGED, HOOKS_FINGERPRINT_MISSING};
use serde_json::{json, Value};

fn hooks(value: &Value) -> String {
    chela_kernel::config::hooks_fingerprint(value)
}

fn run(root: &Path, config: &Value, args: &[&str], env: &[(&str, &str)]) -> Output {
    let home = root.join("home");
    let chela_home = root.join("chela-home");
    let tmp = root.join("tmp");
    let work = root.join("work");
    for dir in [&home, &chela_home, &tmp, &work] {
        std::fs::create_dir_all(dir).expect("sandbox");
    }
    std::fs::write(chela_home.join("config.json"), config.to_string()).expect("config");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
    cmd.args(args)
        .current_dir(&work)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &home)
        .env("CHELA_HOME", &chela_home)
        .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
        .env("TMPDIR", &tmp)
        .env("CHELA_MODEL", "claude-opus-5");
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd.stdin(std::process::Stdio::null())
        .output()
        .expect("run chela")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn removed_added_and_edited_hooks_refuse_before_any_provider_call() {
    let root = tempfile::tempdir().unwrap();
    let original = json!({
        "hooks": {
            "PreToolUse": [
                {"tool": "bash", "command": ["/bin/true"], "timeout_secs": 5}
            ]
        }
    });
    let fp = hooks(&original["hooks"]);
    let changed = [
        json!({}), // removed
        json!({"hooks": {"PreToolUse": [                // added
            {"tool": "bash", "command": ["/bin/true"]},
            {"tool": "bash", "command": ["/bin/true"]}
        ]}}),
        json!({"hooks": {"PreToolUse": [                // edited
            {"tool": "bash", "command": ["/bin/false"]}
        ]}}),
    ];
    for config in changed {
        let out = run(
            root.path(),
            &config,
            &[
                "-p",
                "hi",
                "--output-format",
                "text",
                "--hooks-fingerprint",
                &fp,
            ],
            &[],
        );
        let err = stderr(&out);
        assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
        assert!(err.contains(HOOKS_CHANGED), "stderr:\n{err}");
        assert_eq!(
            err.matches(HOOKS_CHANGED).count(),
            1,
            "the refusal is stated once:\n{err}"
        );
    }
}

#[test]
fn hooks_changed_to_invalid_config_refuse_before_validation() {
    let root = tempfile::tempdir().unwrap();
    let config = json!({"hooks": {"PreToolUse": "not a list"}});
    let fp = hooks(&Value::Null);
    let result = root.path().join("result.json");
    let args = [
        "-p",
        "hi",
        "--output-format",
        "text",
        "--result",
        result.to_str().unwrap(),
    ];
    let out = run(root.path(), &config, &args, &[]);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(10), "{err}");
    assert!(err.contains("invalid hooks config:"), "{err}");
    assert!(result.is_file());

    let mut child_args = args.to_vec();
    child_args.extend(["--tools", "", "--hooks-fingerprint", &fp]);
    let out = run(
        root.path(),
        &config,
        &child_args,
        &[("CHELA_SUBAGENT", "1")],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(10), "{err}");
    assert!(
        err.lines()
            .any(|line| line
                == format!("❌ startup failed (exit code 10): [config] {HOOKS_CHANGED}")),
        "{err}"
    );
    assert!(!result.exists(), "a hooks refusal must not write a result");
}

#[test]
fn unchanged_hooks_key_order_and_empty_section_pass_the_check() {
    let root = tempfile::tempdir().unwrap();
    let config = json!({
        "hooks": {
            "PostToolUse": [],
            "PreToolUse": [{"command": ["/bin/true"], "tool": "bash"}]
        }
    });
    let fp = hooks(&json!({
        "PreToolUse": [{"tool": "bash", "command": ["/bin/true"]}],
        "PostToolUse": []
    }));
    for (config, flag) in [(&config, Some(fp.as_str())), (&json!({}), None)] {
        let mut args = vec!["-p", "hi", "--output-format", "text"];
        if let Some(fp) = flag {
            args.extend(["--hooks-fingerprint", fp]);
        }
        let out = run(root.path(), config, &args, &[]);
        let err = stderr(&out);
        assert_eq!(out.status.code(), Some(3), "stderr:\n{err}");
        assert!(!err.contains("hooks in config.json"), "stderr:\n{err}");
    }
    // No hooks and an empty section have one fingerprint, also for a rendered sub-agent.
    let empty = hooks(&Value::Null);
    let out = run(
        root.path(),
        &json!({"hooks": {}}),
        &[
            "-p",
            "hi",
            "--output-format",
            "text",
            "--tools",
            "",
            "--hooks-fingerprint",
            &empty,
        ],
        &[("CHELA_SUBAGENT", "1")],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(3), "stderr:\n{err}");
    assert!(!err.contains("hooks"), "stderr:\n{err}");
}

#[test]
fn plain_user_run_ignores_the_fingerprint_while_an_old_parent_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let config = json!({"hooks": {"PreToolUse": [{"tool": "bash", "command": ["/bin/true"]}]}});
    // A plain `chela -p` typed by the user carries no fingerprint and starts unchanged.
    let out = run(
        root.path(),
        &config,
        &["-p", "hi", "--output-format", "text"],
        &[],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(3), "stderr:\n{err}");
    assert!(!err.contains("hooks"), "stderr:\n{err}");
    // A rendered sub-agent (marker and --tools) without the new flag refuses clearly.
    let result = root.path().join("result.json");
    let out = run(
        root.path(),
        &config,
        &[
            "-p",
            "hi",
            "--output-format",
            "text",
            "--tools",
            "",
            "--result",
            result.to_str().unwrap(),
        ],
        &[("CHELA_SUBAGENT", "1")],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(err.contains(HOOKS_FINGERPRINT_MISSING), "stderr:\n{err}");
    assert!(!result.exists(), "a hooks refusal must not write a result");
}

#[test]
fn matching_hooks_and_a_matching_fingerprint_start_a_subagent() {
    let root = tempfile::tempdir().unwrap();
    let config = json!({"hooks": {"PreToolUse": [{"tool": "bash", "command": ["/bin/true"]}]}});
    let fp = hooks(&config["hooks"]);
    let out = run(
        root.path(),
        &config,
        &[
            "-p",
            "hi",
            "--output-format",
            "text",
            "--tools",
            "",
            "--hooks-fingerprint",
            &fp,
        ],
        &[("CHELA_SUBAGENT", "1")],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(3), "stderr:\n{err}");
    assert!(!err.contains("hooks"), "stderr:\n{err}");
}
