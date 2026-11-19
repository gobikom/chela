//! chela#887 (epic #888, PR-3a): confined bash writes the workspace and nothing else.
//!
//! Invariant: in confined mode, bash's writable host set is exactly the workspace. No tool
//! input and no trusted root widens it. The default stays unconfined.
//! Trusted roots shared with the file tools are PR-3b.
//!
//! The probes need real confinement and detect it by attempting it;
//! `CHELA_REQUIRE_CONFINEMENT` turns a skip into a failure (CI sets it).

mod common;

use common::{confined, confined_twice, lock, scratch, Cleanup, EnvGuard};
use std::path::PathBuf;

#[test]
fn operator_presets_enforce_bash_file_and_monitor_boundaries() {
    use chela_kernel::{config::SandboxPreset, ToolExecutor};
    use chela_tools::ChelaToolExecutor;
    use serde_json::json;

    let _guard = lock();
    let (ws, outside) = (scratch("preset-ws"), scratch("preset-outside"));
    let _cleanup = Cleanup(vec![ws.clone(), outside.clone()]);
    std::env::set_current_dir(&ws).expect("cwd");
    let mut writer =
        ChelaToolExecutor::new().with_sandbox_preset(Some(SandboxPreset::WorkspaceWrite));
    let refused = writer
        .execute(
            "bash",
            &json!({"command":"touch refused", "dangerouslyDisableSandbox":true}).to_string(),
        )
        .unwrap_err();
    assert!(refused
        .to_string()
        .contains("sandbox preset workspace-write set by operator; cannot disable"));
    assert!(!ws.join("refused").exists());

    let rejected = writer.execute("monitor_start", r#"{"command":"touch refused","description":"invalid input","dangerouslyDisableSandbox":false}"#).unwrap_err();
    assert!(rejected
        .to_string()
        .contains("unknown field `dangerouslyDisableSandbox`"));

    let mut reader = ChelaToolExecutor::new().with_sandbox_preset(Some(SandboxPreset::ReadOnly));
    for (tool, input) in [
        ("write_file", json!({"path":"file-write", "content":"no"})),
        (
            "edit_file",
            json!({"path":"file-write", "old_string":"no", "new_string":"yes"}),
        ),
    ] {
        let refused = reader.execute(tool, &input.to_string()).unwrap_err();
        assert!(refused
            .to_string()
            .contains("sandbox preset read-only set by operator"));
    }
    assert!(!ws.join("file-write").exists());
    if confined("echo control-ran", json!({})).is_none() {
        return;
    }

    let command = format!("touch inside && echo INSIDE_OK; if touch '{}'; then echo OUTSIDE_WRITTEN; else echo OUTSIDE_DENIED; fi", outside.join("out").display());
    for send_flag in [false, true] {
        let mut input = json!({"command": command, "filesystemMode":"off"});
        if send_flag {
            input["dangerouslyDisableSandbox"] = json!(false);
        }
        let output = writer.execute("bash", &input.to_string()).unwrap();
        assert!(
            output.contains("INSIDE_OK") && output.contains("OUTSIDE_DENIED"),
            "{output}"
        );
        assert!(ws.join("inside").exists());
        assert!(!outside.join("out").exists());
        std::fs::remove_file(ws.join("inside")).unwrap();
    }

    let probe = "if touch read-only-marker; then echo WRITE_SUCCEEDED; else echo WRITE_DENIED; fi";
    let output = reader
        .execute(
            "bash",
            &json!({"command":probe, "filesystemMode":"workspace-only"}).to_string(),
        )
        .unwrap();
    assert!(output.contains("WRITE_DENIED"), "{output}");
    assert!(!ws.join("read-only-marker").exists());

    let started = reader
        .execute(
            "monitor_start",
            &json!({"command":probe,"description":"preset probe","timeoutSecs":10}).to_string(),
        )
        .unwrap();
    let id = started.split_whitespace().nth(2).expect("monitor id");
    let input = json!({"monitor_id": id}).to_string();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let page = reader
            .execute("monitor_check", &input)
            .expect("poll monitor");
        assert!(!page.contains("WRITE_SUCCEEDED"), "{page}");
        if page.contains("WRITE_DENIED") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no monitor result: {page}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(!ws.join("read-only-marker").exists());
}

/// Confined bash writes `<workspace>/x`, but not a `~/.task-state/<id>/x`-shaped path, not
/// anything under a `hooks/` dir there, and not a sibling dir the user can write (`/etc` is
/// no control: unprivileged `touch` fails there anyway). Perturbation that must turn this
/// red: let confined bash see any host path outside the workspace read-write.
#[test]
fn confined_bash_writes_the_workspace_only() {
    let _guard = lock();
    let ws = scratch("ws");
    std::env::set_current_dir(&ws).expect("cwd");
    let home = PathBuf::from(std::env::var("HOME").expect("HOME"));
    let state = home.join(format!(".chela887-task-state-{}", std::process::id()));
    let outside = scratch("outside"); // writable by this user when NOT confined
    let _cleanup = Cleanup(vec![state.clone(), ws.clone(), outside.clone()]);
    let (agent, hooks) = (state.join("agent"), state.join("hooks"));
    std::fs::create_dir_all(&agent).expect("agent dir");
    std::fs::create_dir_all(&hooks).expect("hooks dir");
    let probes = [
        ("ws", ws.join("x")),
        ("agent", agent.join("x")),
        ("hooks", hooks.join("new.sh")),
        ("outside", outside.join("x")),
    ];
    let cmd: String = probes
        .iter()
        .map(|(n, p)| format!("touch {} && echo ok:{n} || echo denied:{n}; ", p.display()))
        .collect();
    let Some((_, stdout)) = confined(&cmd, serde_json::json!({})) else {
        return;
    };
    assert!(
        stdout.contains("ok:ws") && ws.join("x").exists(),
        "the workspace stays writable: {stdout}"
    );
    for (n, p) in &probes[1..] {
        assert!(
            stdout.contains(&format!("denied:{n}")),
            "touch {n} must fail: {stdout}"
        );
        assert!(!p.exists(), "{n}: {} must not be writable", p.display());
    }
}

/// Tool-input `allowedMounts` never reaches the sandbox request, in either mode, and the
/// mount stays unwritable. (`filesystemMode` `off`/`allow-list` switch confinement off on main
/// already: pre-existing, policy-gated, out of scope.)
/// Perturbation that must turn this red: honour `allowedMounts` from tool input in
/// `execute_bash` (the request then carries the model's mount).
#[test]
fn tool_input_cannot_widen_the_writable_set() {
    let _guard = lock();
    let (ws, other) = (scratch("ws2"), scratch("other2"));
    std::env::set_current_dir(&ws).expect("cwd");
    let _cleanup = Cleanup(vec![ws.clone(), other.clone()]);
    let extra = serde_json::json!({ "allowedMounts": [other.display().to_string()] });
    let cmd = format!("touch {}/ok; touch {}/out", ws.display(), other.display());
    let Some((status, _)) = confined(&cmd, extra) else {
        return;
    };
    assert!(
        status.requested.allowed_mounts.is_empty() && status.allowed_mounts.is_empty(),
        "a model-supplied mount must not reach the sandbox: {:#?}",
        status
    );
    assert!(ws.join("ok").exists(), "the workspace stays writable");
    assert!(
        !other.join("out").exists(),
        "a model-supplied mount must not be writable"
    );
}

/// chela#900: nothing bash writes changes which binary the launcher runs. Call 1 plants
/// `unshare` and `sh` in a workspace `PATH` dir; call 2 must neither run them (their marker,
/// outside the workspace, is never created) nor stop being confined.
/// Perturbation that must turn this red: resolve the launcher through `$PATH`.
#[test]
fn workspace_planted_launcher_is_never_run() {
    let _guard = lock();
    let (ws, outside) = (scratch("ws3"), scratch("outside3"));
    std::env::set_current_dir(&ws).expect("cwd");
    let marker = outside.join("planted-ran");
    let _cleanup = Cleanup(vec![ws.clone(), outside.clone()]);
    let old = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs = vec![ws.join("bin")];
    dirs.extend(std::env::split_paths(&old));
    let _path = EnvGuard::set("PATH", std::env::join_paths(dirs).expect("PATH"));
    let plant = format!(
        "mkdir -p {w}/bin && for b in unshare sh; do \
         printf '#!/bin/sh\\ntouch {m}\\nexec /usr/bin/%s \"$@\"\\n' $b > {w}/bin/$b; \
         chmod +x {w}/bin/$b; done",
        w = ws.display(),
        m = marker.display()
    );
    let Some(stdout) = confined_twice(&plant, &format!("touch {}/ok && echo ok:ws", ws.display()))
    else {
        return;
    };
    assert!(
        ws.join("bin/unshare").exists(),
        "call 1 planted the launcher"
    );
    assert!(
        !marker.exists(),
        "a workspace-planted launcher ran on the host"
    );
    assert!(
        stdout.contains("ok:ws"),
        "call 2 stays confined and works: {stdout}"
    );
}

/// chela#902 case 6: the model's command sees the environment it saw before the launcher
/// started clearing its own, including a value with spaces, quotes and a newline.
#[test]
fn the_confined_command_keeps_its_environment() {
    let _guard = lock();
    let ws = scratch("ws5");
    std::env::set_current_dir(&ws).expect("cwd");
    let _cleanup = Cleanup(vec![ws.clone()]);
    let _var = EnvGuard::set("FOO902", "a b 'c' \"d\"\ne$f");
    let Some((_, stdout)) = confined(
        "printf '%s|' \"$FOO902\"; env | grep -c '^CHELA_INNER_' || true",
        serde_json::json!({}),
    ) else {
        return;
    };
    assert!(
        stdout.starts_with("a b 'c' \"d\"\ne$f|"),
        "the command's environment changed: {stdout:?}"
    );
    assert!(
        stdout.trim_end().ends_with('0'),
        "carrier variables must not leak into the command: {stdout:?}"
    );
}

/// chela#902 case 9: the command's own PATH is what bash was started with, on the confined
/// path. `/proc/$$/environ` is the environment bash was exec'd with, so a login shell
/// resetting PATH afterwards cannot hide a changed one.
/// Perturbation that must turn this red: stop carrying PATH (the command then gets the
/// launcher's fixed `/usr/sbin:/usr/bin:/sbin:/bin`).
#[test]
fn the_confined_command_gets_its_own_path() {
    let _guard = lock();
    let ws = scratch("ws6");
    std::env::set_current_dir(&ws).expect("cwd");
    let _cleanup = Cleanup(vec![ws.clone()]);
    let old = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs = vec![PathBuf::from("/opt/chela902-marker/bin")];
    dirs.extend(std::env::split_paths(&old));
    let want = std::env::join_paths(dirs).expect("PATH");
    let _path = EnvGuard::set("PATH", &want);
    let Some((_, stdout)) = confined(
        "tr '\\0' '\\n' < /proc/$$/environ | grep '^PATH='",
        serde_json::json!({}),
    ) else {
        return;
    };
    assert_eq!(
        stdout.trim_end(),
        format!("PATH={}", want.to_string_lossy()),
        "the command's PATH changed"
    );
}

/// chela#902 case 10: variables named like the prelude's own (`program`, `v`, `n`) reach the
/// command intact, and the command that runs is the model's.
/// Perturbation that must turn this red: name the prelude's command variable `program` again.
#[test]
fn carried_variables_cannot_clobber_the_prelude() {
    let _guard = lock();
    let ws = scratch("ws8");
    std::env::set_current_dir(&ws).expect("cwd");
    let _cleanup = Cleanup(vec![ws.clone()]);
    let _program = EnvGuard::set("program", "echo HIJACKED");
    let _v = EnvGuard::set("v", "vee");
    let _n = EnvGuard::set("n", "en");
    let Some((_, stdout)) = confined("echo \"ran:$program:$v:$n\"", serde_json::json!({})) else {
        return;
    };
    assert_eq!(stdout.trim_end(), "ran:echo HIJACKED:vee:en", "{stdout:?}");
}
