//! chela#162 144.L3: the `tool_tiers.msg_send` startup warning at the real call site.
//!
//! The pure helper is unit-tested in `main.rs`; these runs drive the binary, so a call site
//! that passes the wrong flag (always exempt, or the subagent marker) is caught. No model
//! call succeeds: the warning is printed at startup, and the provider URL refuses connections.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("chela-162-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["home", "chela-home/codex-auth", "tmp", "cwd"] {
            std::fs::create_dir_all(root.join(sub)).expect("sandbox dir");
        }
        let auth_dir = root.join("chela-home/codex-auth");
        std::fs::set_permissions(&auth_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let auth = auth_dir.join("default.json");
        std::fs::write(
            &auth,
            r#"{"access_token":"fake","refresh_token":"fake","expires_at":4102444800,"account_id":"fake"}"#,
        )
        .unwrap();
        std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(
            root.join("chela-home/config.json"),
            r#"{"tool_tiers":{"msg_send":"auto_allow"}}"#,
        )
        .unwrap();
        Self(root)
    }

    /// Stderr of one `-p` run; the provider is a closed loopback port.
    fn stderr(&self, extra: &[&str]) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(["-p", "go"])
            .args(extra)
            .current_dir(self.0.join("cwd"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.0.join("home"))
            .env("CHELA_HOME", self.0.join("chela-home"))
            .env("TMPDIR", self.0.join("tmp"))
            .env("CHELA_MODEL", "chatgpt-codex/gpt-5.5")
            .env("CHATGPT_CODEX_BASE_URL", "http://127.0.0.1:1")
            .env("NO_PROXY", "127.0.0.1")
            .stdin(Stdio::null())
            .output()
            .expect("run chela");
        String::from_utf8_lossy(&out.stderr).into_owned()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A process with no `agent` tool (`--tools`, as every child is launched) and no mail route
/// is told the tier is unused, and the line is not the typo message (chela#162 r544 L3).
/// Reds a call site that always exempts (base behaviour).
#[test]
fn restricted_tools_get_the_no_route_warning_not_the_typo_one() {
    let err = Sandbox::new("tools").stderr(&["--tools", "bash"]);
    assert!(
        err.contains("`msg_send` but this process has no mail route"),
        "{err}"
    );
    assert!(!err.contains("Check for typos"), "{err}");
}

/// A parent that offers `agent` (no `--tools`) says nothing about the key. Reds a call site
/// that passes the `subagent` flag instead of the agent offer.
#[test]
fn parent_offering_agent_does_not_warn_for_the_msg_send_tier() {
    let err = Sandbox::new("parent").stderr(&[]);
    assert!(!err.contains("msg_send"), "{err}");
}
