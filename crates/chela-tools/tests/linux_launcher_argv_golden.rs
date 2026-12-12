//! chela#1178 T4 PR-1a: pins the Linux `unshare` launcher argv, env and program for the
//! read-only, workspace-write and allow-list modes. Written BEFORE the per-OS portability
//! work so any later change that moves a Linux byte fails here. Set `BLESS_GOLDEN=1` to
//! rewrite the fixtures (never in CI).
#![cfg(target_os = "linux")]

use chela_tools::sandbox::{
    build_linux_sandbox_command, FilesystemIsolationMode, SandboxRequest, SandboxStatus,
};
use std::path::Path;

const CWD: &str = "/workspace";

fn status(mode: FilesystemIsolationMode, mounts: &[&str]) -> SandboxStatus {
    SandboxStatus {
        enabled: true,
        requested: SandboxRequest {
            enabled: true,
            namespace_restrictions: true,
            network_isolation: false,
            filesystem_mode: mode,
            allowed_mounts: mounts.iter().map(ToString::to_string).collect(),
        },
        supported: true,
        active: true,
        namespace_supported: true,
        namespace_active: true,
        network_supported: true,
        network_active: false,
        filesystem_mode: mode,
        filesystem_active: true,
        allowed_mounts: mounts.iter().map(ToString::to_string).collect(),
        fallback_reason: None,
    }
}

/// One line per argv element / env pair, with the host's trusted `unshare` and `sh` paths
/// replaced by placeholders so the fixture does not depend on which trusted dir holds them.
fn render(mode: FilesystemIsolationMode, mounts: &[&str]) -> String {
    let launcher =
        build_linux_sandbox_command("echo golden", Path::new(CWD), &status(mode, mounts), None)
            .expect("launcher built");
    assert_eq!(launcher.refusal, None, "launcher must not be refused");
    let program = launcher.program.clone();
    let sh = launcher
        .args
        .iter()
        .find(|a| a.ends_with("/sh") && Path::new(a).is_absolute())
        .cloned()
        .expect("sh path in argv");
    let norm = |s: &str| {
        if s == program {
            "<unshare>".to_string()
        } else if s == sh {
            "<sh>".to_string()
        } else {
            s.to_string()
        }
    };
    let mut out = format!("program: {}\nrefusal: none\n", norm(&launcher.program));
    for arg in &launcher.args {
        out.push_str(&format!("arg: {:?}\n", norm(arg)));
    }
    for (k, v) in &launcher.env {
        out.push_str(&format!("env: {k}={v:?}\n"));
    }
    out
}

fn check(name: &str, mode: FilesystemIsolationMode, mounts: &[&str]) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    let got = render(mode, mounts);
    if std::env::var_os("BLESS_GOLDEN").is_some() {
        assert!(
            std::env::var_os("CI").is_none(),
            "BLESS_GOLDEN must never be set in CI: it would pass without comparing"
        );
        std::fs::write(&path, &got).expect("write golden");
        return;
    }
    let want = std::fs::read_to_string(&path).expect("golden fixture");
    assert_eq!(got, want, "Linux launcher output drifted from {name}");
}

#[test]
fn read_only_launcher_is_pinned() {
    check(
        "linux_launcher_read_only.txt",
        FilesystemIsolationMode::WorkspaceReadOnly,
        &[],
    );
}

#[test]
fn workspace_write_launcher_is_pinned() {
    check(
        "linux_launcher_workspace_write.txt",
        FilesystemIsolationMode::WorkspaceOnly,
        &[],
    );
}

#[test]
fn allow_list_launcher_is_pinned() {
    check(
        "linux_launcher_allow_list.txt",
        FilesystemIsolationMode::AllowList,
        &["/opt/data", "/srv/shared"],
    );
}
