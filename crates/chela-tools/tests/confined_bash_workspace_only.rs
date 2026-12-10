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
#[cfg(unix)]
fn confined_gh_checks_all_existing_store_candidates() {
    let _guard = lock();
    let (ws, allow) = (scratch("gh-candidates-ws"), scratch("gh-candidates-allow"));
    let _cleanup = Cleanup(vec![ws.clone(), allow.clone()]);
    std::env::set_current_dir(&ws).unwrap();
    let explicit = ws.join("explicit-gh");
    let home = ws.join("operator-home");
    let workspace_xdg = ws.join("workspace-xdg");
    let _home = EnvGuard::set("HOME", &home);
    let _explicit = EnvGuard::set("GH_CONFIG_DIR", &explicit);
    let _xdg = EnvGuard::set("XDG_CONFIG_HOME", "workspace-xdg");
    let xdg_store = workspace_xdg.join("gh");
    std::fs::create_dir_all(&xdg_store).unwrap();
    if confined("echo relative-xdg-ignored", serde_json::json!({})).is_none() {
        return;
    }
    let _absolute_xdg = EnvGuard::set("XDG_CONFIG_HOME", &workspace_xdg);
    let store_error = |expected: &std::path::Path| {
        use chela_kernel::{config::SandboxPreset, ToolExecutor};
        use chela_tools::ChelaToolExecutor;

        let err = ChelaToolExecutor::new()
            .with_sandbox_preset(Some(SandboxPreset::WorkspaceWrite))
            .execute("bash", r#"{"command":"touch ran"}"#)
            .unwrap_err()
            .to_string();
        let expected = expected.canonicalize().unwrap();
        assert!(
            err.contains(&format!(
                "would expose the gh credential store {} through mount",
                expected.display()
            )),
            "{err}"
        );
        assert!(!ws.join("ran").exists());
    };
    store_error(&xdg_store);
    std::fs::create_dir(&explicit).unwrap();
    store_error(&explicit);
    std::fs::remove_dir(&explicit).unwrap();
    std::fs::remove_dir(&xdg_store).unwrap();
    let default = home.join(".config/gh");
    std::fs::create_dir_all(&default).unwrap();
    store_error(&default);
    std::fs::remove_dir(&default).unwrap();
    let (_, stdout) = confined("echo no-existing-store", serde_json::json!({})).unwrap();
    assert_eq!(stdout, "no-existing-store\n");
    std::os::unix::fs::symlink(allow.join("missing"), &explicit).unwrap();
    use chela_kernel::{config::SandboxPreset, ToolExecutor};
    let err = chela_tools::ChelaToolExecutor::new()
        .with_sandbox_preset(Some(SandboxPreset::WorkspaceWrite))
        .execute("bash", r#"{"command":"touch ran"}"#)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot resolve the gh credential store"),
        "{err}"
    );
    assert!(!ws.join("ran").exists());
}

#[test]
#[cfg(unix)]
fn confined_gh_token_mode_never_falls_back() {
    use chela_kernel::{
        config::{SandboxGh, SandboxPreset},
        ToolExecutor,
    };
    use chela_tools::{bash::BashCommandOutput, ChelaToolExecutor};
    use std::os::unix::fs::{symlink, PermissionsExt};

    let _guard = lock();
    let (ws, host) = (scratch("gh-ws"), scratch("gh-host"));
    let _cleanup = Cleanup(vec![ws.clone(), host.clone()]);
    std::env::set_current_dir(&ws).unwrap();
    let config = host.join("operator-config");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(config.join("hosts.yml"), "test login").unwrap();
    let _home = EnvGuard::set("HOME", &host);
    let _gh_dir = EnvGuard::set("GH_CONFIG_DIR", &config);
    let _ambient = EnvGuard::set("GITHUB_TOKEN", "ambient-test-token");
    if confined("echo control-ran", serde_json::json!({})).is_none() {
        return;
    }
    let exec = |enabled, file: Option<&std::path::Path>, command: &str| {
        ChelaToolExecutor::new()
            .with_sandbox_preset(Some(SandboxPreset::WorkspaceWrite))
            .with_sandbox_gh(SandboxGh {
                enabled,
                token_file: file.map(|path| path.to_str().unwrap().into()),
            })
            .execute("bash", &serde_json::json!({"command": command}).to_string())
    };
    assert!(
        exec(None, None, "test -z \"${GH_CONFIG_DIR+x}${GH_TOKEN+x}\"").is_ok_and(|text| {
            serde_json::from_str::<BashCommandOutput>(&text)
                .unwrap()
                .return_code_interpretation
                .is_none()
        })
    );
    // chela#1231: Linux does not mount the host store (absent); Seatbelt allows
    // file-read-metadata everywhere, so on macOS the proof is that its contents are unreadable.
    #[cfg(target_os = "linux")]
    let hidden = "test ! -e";
    #[cfg(not(target_os = "linux"))]
    let hidden = "! { : <";
    #[cfg(target_os = "linux")]
    let close = "";
    #[cfg(not(target_os = "linux"))]
    let close = "; } 2>/dev/null";
    let absent = format!(
        "{hidden} '{}'{close} && test -z \"${{GH_CONFIG_DIR+x}}${{GITHUB_TOKEN+x}}\"",
        config.join("hosts.yml").display()
    );
    let token = host.join("token");
    std::fs::write(&token, "  chela-gh-fixture-token\n").unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(
        ws.join("gh"),
        "#!/bin/sh\ntest \"$*\" = 'api user' && test -n \"$GH_TOKEN\" && echo token-present\n",
    )
    .unwrap();
    std::fs::set_permissions(ws.join("gh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    for (enabled, tail) in [
        (None, "./gh api user"),
        (Some(false), "test -z \"${GH_TOKEN+x}\""),
    ] {
        let file = enabled.is_none().then_some(token.as_path());
        let text = exec(enabled, file, &format!("{absent} && {tail}")).unwrap();
        let out: BashCommandOutput = serde_json::from_str(&text).unwrap();
        assert_eq!(out.return_code_interpretation, None, "{}", out.stderr);
        assert_eq!(out.stdout.contains("token-present"), enabled.is_none());
        assert!(!text.contains("chela-gh-fixture-token"));
    }
    let conflict = exec(Some(false), Some(&token), "touch ran").unwrap_err();
    assert!(conflict.to_string().contains("--no-gh conflicts"));
    {
        let _default_config = EnvGuard::set("GH_CONFIG_DIR", "");
        let default = host.join(".config/gh");
        std::fs::create_dir_all(&default).unwrap();
        std::fs::write(default.join("hosts.yml"), "fake login").unwrap();
        std::env::set_current_dir(&host).unwrap();
        for file in [None, Some(token.as_path())] {
            let err = exec(None, file, "touch ran").unwrap_err();
            assert!(
                err.to_string()
                    .contains("would expose the gh credential store"),
                "{err}"
            );
        }
        assert!(!host.join("ran").exists());
        std::fs::remove_dir_all(default).unwrap();
        let run = |command| {
            let text = exec(None, None, command).unwrap();
            let out: BashCommandOutput = serde_json::from_str(&text).unwrap();
            assert_eq!(out.return_code_interpretation, None, "{}", out.stderr);
            out.stdout
        };
        assert_eq!(run("echo absent-store"), "absent-store\n");
        let _unset = EnvGuard::set("HOME", "");
        std::env::remove_var("HOME");
        assert_eq!(run("echo unset-home"), "unset-home\n");
        std::env::set_current_dir(&ws).unwrap();
    }
    {
        let store = ws.join("gh-config");
        std::fs::create_dir(&store).unwrap();
        let _override = EnvGuard::set("GH_CONFIG_DIR", &store);
        let err = exec(None, None, "touch ran").unwrap_err();
        assert!(
            err.to_string()
                .contains("would expose the gh credential store"),
            "{err}"
        );
    }
    let empty = host.join("empty");
    let public = host.join("public");
    let symlink_path = host.join("link");
    let unreadable = host.join("unreadable");
    for (path, text, mode) in [
        (&empty, " \n", 0o600),
        (&public, "token", 0o604),
        (&unreadable, "token", 0o000),
        (&ws.join("token"), "token", 0o600),
    ] {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    symlink(&token, &symlink_path).unwrap();
    for invalid in [
        host.join("missing"),
        empty,
        public,
        symlink_path,
        unreadable,
        ws.join("token"),
        PathBuf::from("relative"),
    ] {
        let err = exec(None, Some(&invalid), "touch ran").unwrap_err();
        assert!(err.to_string().contains("sandbox.gh_token_file"), "{err}");
        assert!(!ws.join("ran").exists());
    }
}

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
/// Linux-only: reads /proc/$$/environ (no procfs on macOS; chela#1231).
#[test]
#[cfg(target_os = "linux")]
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

/// chela#938: the operator preset alone sets the effective sandbox state of a bash call; the
/// 12 cells are preset {none, read-only, workspace-write, danger-full-access} x
/// `dangerouslyDisableSandbox` {omitted, true, false}. Confined cells skip loudly on a host
/// that cannot confine (and fail under `CHELA_REQUIRE_CONFINEMENT`).
#[test]
fn operator_preset_wins_grid() {
    use chela_kernel::{config::SandboxPreset, ToolExecutor};
    use chela_tools::{bash::BashCommandOutput, ChelaToolExecutor};

    #[derive(Debug, PartialEq)]
    enum Want {
        Unconfined,
        ReadOnly,
        Writable,
        Refused,
    }
    let _guard = lock();
    let (ws, outside) = (scratch("grid-ws"), scratch("grid-outside"));
    let _cleanup = Cleanup(vec![ws.clone(), outside.clone()]);
    std::env::set_current_dir(&ws).expect("cwd");
    let can_confine = confined("true", serde_json::json!({})).is_some();
    let note = "dangerouslyDisableSandbox: false ignored";
    let probe = format!(
        "if echo x > {ws}/a; then echo WS_OK; else echo WS_DENIED; fi; \
         if echo x > {out}/b; then echo OUT_OK; else echo OUT_DENIED; fi",
        ws = ws.display(),
        out = outside.display()
    );
    let presets = [
        None,
        Some(SandboxPreset::ReadOnly),
        Some(SandboxPreset::WorkspaceWrite),
        Some(SandboxPreset::DangerFullAccess),
    ];
    let mut cells = 0;
    for preset in presets {
        for field in [None, Some(true), Some(false)] {
            let want = match (preset, field) {
                (Some(SandboxPreset::ReadOnly | SandboxPreset::WorkspaceWrite), Some(true)) => {
                    Want::Refused
                }
                (Some(SandboxPreset::ReadOnly), _) => Want::ReadOnly,
                (Some(SandboxPreset::WorkspaceWrite), _) => Want::Writable,
                _ => Want::Unconfined,
            };
            let cell = format!("{preset:?} x {field:?}");
            for p in [ws.join("a"), outside.join("b")] {
                let _ = std::fs::remove_file(p);
            }
            let mut input = serde_json::json!({ "command": probe });
            if let Some(flag) = field {
                input["dangerouslyDisableSandbox"] = serde_json::json!(flag);
            }
            let result = ChelaToolExecutor::new()
                .with_sandbox_preset(preset)
                .execute("bash", &input.to_string());
            if want == Want::Refused {
                let error = result.expect_err(&cell).to_string();
                assert!(error.contains("cannot disable"), "{cell}: {error}");
                assert!(!ws.join("a").exists(), "{cell}: nothing may run");
                cells += 1;
                continue;
            }
            if want != Want::Unconfined && !can_confine {
                println!("SKIPPED {cell}: host cannot confine");
                continue;
            }
            let out: BashCommandOutput =
                serde_json::from_str(&result.expect(&cell)).expect("bash output");
            let (ws_line, out_line) = match want {
                Want::Unconfined => ("WS_OK", "OUT_OK"),
                Want::ReadOnly => ("WS_DENIED", "OUT_DENIED"),
                _ => ("WS_OK", "OUT_DENIED"),
            };
            assert!(
                out.stdout.contains(ws_line) && out.stdout.contains(out_line),
                "{cell}: {}",
                out.stdout
            );
            assert_eq!(ws.join("a").exists(), ws_line == "WS_OK", "{cell}");
            assert_eq!(outside.join("b").exists(), out_line == "OUT_OK", "{cell}");
            let confined_now = out.sandbox_status.is_some_and(|s| s.filesystem_active);
            assert_eq!(confined_now, want != Want::Unconfined, "{cell}");
            let noted = out.stderr.matches(note).count();
            let want_note = usize::from(want == Want::Unconfined && field == Some(false));
            assert_eq!(noted, want_note, "{cell}: {}", out.stderr);
            cells += 1;
        }
    }
    if can_confine {
        assert_eq!(cells, 12, "every cell must have run");
    }
}

/// Operator option b (2026-11-22): `--trusted-path` widens the file tools only. Confined bash,
/// on an executor holding a trusted root, still cannot write into it, while `write_file` on
/// the same executor can. Perturbation that must turn this red: bind a trusted root into
/// the bash sandbox read-write.
#[test]
fn bash_cannot_write_trusted_root_under_workspace_write() {
    use chela_kernel::{config::SandboxPreset, ToolExecutor};
    use chela_tools::{file_ops::ConfinementContext, ChelaToolExecutor};

    let _guard = lock();
    let (ws, trusted) = (scratch("tr-ws"), scratch("tr-root"));
    let _cleanup = Cleanup(vec![ws.clone(), trusted.clone()]);
    std::env::set_current_dir(&ws).expect("cwd");
    if confined("true", serde_json::json!({})).is_none() {
        return;
    }
    let ctx = ConfinementContext::with_trusted(vec![trusted.clone()]).expect("ctx");
    let mut executor = ChelaToolExecutor::new()
        .with_confinement(ctx)
        .with_sandbox_preset(Some(SandboxPreset::WorkspaceWrite));
    let command = format!(
        "if echo x > {}/z; then echo TRUSTED_WRITTEN; else echo TRUSTED_DENIED; fi",
        trusted.display()
    );
    let output = executor
        .execute(
            "bash",
            &serde_json::json!({ "command": command }).to_string(),
        )
        .expect("confined bash runs");
    assert!(output.contains("TRUSTED_DENIED"), "{output}");
    assert!(!trusted.join("z").exists(), "bash reached the trusted root");
    let path = trusted.join("w").display().to_string();
    executor
        .execute(
            "write_file",
            &serde_json::json!({ "path": path, "content": "ok" }).to_string(),
        )
        .expect("write_file keeps the trusted root");
    assert!(trusted.join("w").exists());
}
