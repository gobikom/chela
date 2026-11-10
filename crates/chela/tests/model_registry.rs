//! Binary-level contract vectors and lookup precedence, with sandboxed HOME.
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
const FIXTURE: &str = include_str!("../../chela-providers/tests/fixtures/models.v1.yaml");
const BAD_CWD: &str = "/nonexistent-chela-registry";
fn run(home: &Path, env: &[(&str, &str)], args: &[&str], input: &str) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
    cmd.args(args)
        .env_clear()
        .env("HOME", home)
        .env("CHELA_HOME", home)
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .env("OPENAI_API_KEY", "sk-openai-mock")
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in env {
        cmd.env(key, value);
    }
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}
fn sandbox(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("chela-registry-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
fn error_text(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}
fn probe(home: &Path, env: &[(&str, &str)], args: &[&str]) -> String {
    let mut argv = vec!["-p", "ping", "--model", "claude-sonnet-5", "--cwd", BAD_CWD];
    argv.extend_from_slice(args);
    error_text(&run(home, env, &argv, ""))
}
// V5: the warning fires the same way for --model and for the CHELA_MODEL env fallback
// (review round 1, silent-failure-hunter — the two used to diverge).
#[test]
fn v5_missing_registry_alias_passes_through_with_warning() {
    for env in [vec![], vec![("CHELA_MODEL", "gpt-default")]] {
        let args: &[&str] = if env.is_empty() {
            &["-p", "ping", "--model", "gpt-default", "--cwd", BAD_CWD]
        } else {
            &["-p", "ping", "--cwd", BAD_CWD]
        };
        let home = sandbox("v5");
        let err = error_text(&run(&home, &env, args, ""));
        assert!(
            err.contains("model registry not found; using 'gpt-default' as-is"),
            "{err}"
        );
        std::fs::remove_dir_all(home).unwrap();
    }
}
#[test]
fn v6_invalid_registry_warns_once_and_passes_through() {
    let home = sandbox("v6");
    let path = home.join("bad.yaml");
    std::fs::write(&path, "version: 2\n").unwrap();
    let err = probe(&home, &[], &["--model-registry", path.to_str().unwrap()]);
    assert_eq!(
        err.matches("invalid: version must be 1").count(),
        1,
        "{err}"
    );
    std::fs::remove_dir_all(home).unwrap();
}
#[test]
fn v12_explicit_missing_exits_like_usage_error() {
    let home = sandbox("v12");
    let out = run(
        &home,
        &[],
        &["-p", "ping", "--model-registry", "/missing-chela-registry"],
        "",
    );
    assert_eq!(out.status.code(), Some(10));
    assert!(error_text(&out).contains("model registry /missing-chela-registry not found"));
    std::fs::remove_dir_all(home).unwrap();
}
/// Review round 5 (agent-devops#1348): the env form of the orchestrate/supervise
/// registry guard, run as a subprocess so the suite keeps ZERO in-process writers
/// of `CHELA_MODEL_REGISTRY` — an in-process writer races unlocked sibling
/// `Cli::parse` tests (the chela#346 parallel-env-race class; moved here from the
/// unit test in src/main.rs, whose in-module half now covers the flag form only).
#[test]
fn env_registry_rejected_for_orchestrate() {
    let home = sandbox("env-guard");
    let out = run(
        &home,
        &[("CHELA_MODEL_REGISTRY", "/tmp/registry.yaml")],
        &["--orchestrate", "--tasks", "t.json"],
        "",
    );
    assert_eq!(out.status.code(), Some(10));
    let err = error_text(&out);
    assert!(
        err.contains("--model-registry/CHELA_MODEL_REGISTRY is not forwarded"),
        "{err}"
    );
    std::fs::remove_dir_all(home).unwrap();
}
#[test]
fn no_registry_known_literal_keeps_stderr_clean() {
    let home = sandbox("literal");
    assert!(!probe(&home, &[], &[]).contains("model registry"));
    std::fs::remove_dir_all(home).unwrap();
}
#[test]
fn list_shows_paid_alias_only_when_registry_loaded() {
    let home = sandbox("list");
    let path = home.join("models.yaml");
    std::fs::write(&path, FIXTURE).unwrap();
    let out = run(
        &home,
        &[],
        &[
            "--interactive",
            "--model",
            "claude-sonnet-5",
            "--model-registry",
            path.to_str().unwrap(),
            "--output-format",
            "text",
        ],
        "/model --list\n/exit\n",
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("aliases:")
            && text.contains("claude-sonnet-5-5-api → claude-sonnet-5-5 [paid]"),
        "{text}"
    );
    std::fs::remove_dir_all(home).unwrap();
}
#[test]
fn xdg_config_home_is_used_for_registry_lookup() {
    let home = sandbox("xdg");
    let xdg = home.join("xdg/soul-orchestra");
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::write(xdg.join("models.lastgood.yaml"), "version: 2\n").unwrap();
    let err = probe(
        &home,
        &[("XDG_CONFIG_HOME", home.join("xdg").to_str().unwrap())],
        &[],
    );
    assert!(
        err.contains("models.lastgood.yaml invalid: version must be 1"),
        "{err}"
    );
    std::fs::remove_dir_all(home).unwrap();
}
#[test]
fn env_registry_path_beats_default_and_flag_beats_env() {
    let home = sandbox("precedence");
    let default = home.join(".config/soul-orchestra/models.lastgood.yaml");
    std::fs::create_dir_all(default.parent().unwrap()).unwrap();
    std::fs::write(&default, "version: 2\n").unwrap();
    let env = home.join("env.yaml");
    std::fs::write(&env, "version: 2\n").unwrap();
    let flag = home.join("flag.yaml");
    std::fs::write(&flag, FIXTURE).unwrap();
    let err = probe(
        &home,
        &[("CHELA_MODEL_REGISTRY", env.to_str().unwrap())],
        &[],
    );
    assert!(
        err.contains("env.yaml invalid: version must be 1")
            && !err.contains("models.lastgood.yaml invalid"),
        "{err}"
    );
    assert!(!probe(
        &home,
        &[("CHELA_MODEL_REGISTRY", env.to_str().unwrap())],
        &["--model-registry", flag.to_str().unwrap()]
    )
    .contains("model registry"));
    std::fs::remove_dir_all(home).unwrap();
}
#[test]
fn no_registry_model_list_has_no_aliases() {
    let home = sandbox("no-list");
    let out = run(
        &home,
        &[],
        &[
            "--interactive",
            "--model",
            "claude-sonnet-5",
            "--output-format",
            "text",
        ],
        "/model --list\n/exit\n",
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("Models (grouped by provider") && !text.contains("aliases:"),
        "{text}"
    );
    std::fs::remove_dir_all(home).unwrap();
}
#[test]
fn model_alias_switches_existing_candidate() {
    let home = sandbox("switch");
    let path = home.join("models.yaml");
    std::fs::write(&path, FIXTURE).unwrap();
    let out = run(
        &home,
        &[("CODEX_HOME", home.to_str().unwrap())],
        &[
            "--interactive",
            "--model",
            "claude-sonnet-5",
            "--fallback",
            "gpt-default",
            "--model-registry",
            path.to_str().unwrap(),
            "--output-format",
            "text",
        ],
        "/model gpt-default\n/exit\n",
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("chatgpt-codex/gpt-6-sol")
            || error_text(&out).contains("chatgpt-codex/gpt-6-sol")
    );
    std::fs::remove_dir_all(home).unwrap();
}

// Warn-parity: a loaded registry with an unresolved alias-shaped name warns like V5.
#[test]
fn loaded_registry_warns_on_unresolved_alias_shaped_name() {
    let home = sandbox("unresolved-alias");
    let path = home.join("models.yaml");
    std::fs::write(&path, FIXTURE).unwrap();
    let err = error_text(&run(
        &home,
        &[],
        &[
            "-p",
            "ping",
            "--model",
            "a1-typo-unresolvable",
            "--model-registry",
            path.to_str().unwrap(),
            "--cwd",
            BAD_CWD,
        ],
        "",
    ));
    assert!(
        err.contains("model registry has no alias 'a1-typo-unresolvable'; using it as-is"),
        "{err}"
    );
    std::fs::remove_dir_all(home).unwrap();
}

// Empty env value means unset (non_empty_env), matching default_home's precedent.
#[test]
fn empty_chela_model_registry_env_falls_through_to_default() {
    let home = sandbox("empty-env-registry");
    let err = error_text(&run(
        &home,
        &[("CHELA_MODEL_REGISTRY", "")],
        &["-p", "ping", "--model", "claude-sonnet-5", "--cwd", BAD_CWD],
        "",
    ));
    assert!(!err.contains("model registry"), "{err}");
    std::fs::remove_dir_all(home).unwrap();
}
