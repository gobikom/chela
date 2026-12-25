//! chela#157 item 248: an MCP server whose command launches an agent CLI is an agent launch.
//! A sub-agent (`CHELA_SUBAGENT`) or ledger-supervised child (`CHELA_PARENT_CALL_ID=ledger-…`)
//! does not start one unless the operator set `allow_agent_launch: true` on it; an ordinary
//! server still starts, and the parent (the operator's own process) is unchanged. Each probe
//! server writes a marker file when it is started, then exits (startup continues past it).
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("chela-f248-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in [
            "home",
            "base/chela-home",
            "base/.task-state",
            "bin",
            "cwd",
            "marks",
        ] {
            std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
        }
        let root = root.canonicalize().expect("canonical sandbox");
        // An agent CLI by name, at an absolute path; it only records that it was started.
        let codex = root.join("bin/codex");
        std::fs::write(&codex, "#!/bin/sh\nprintf started > \"$2\"\n").expect("probe");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&codex, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let mark = |name: &str| root.join("marks").join(name);
        let config = serde_json::json!({"mcp_servers": {
            "codex": {"command": codex, "args": ["mcp-server", mark("codex")]},
            "wrapped": {"command": "/usr/bin/env", "args": [codex, "mcp-server", mark("wrapped")]},
            "trusted": {"command": codex, "args": ["mcp-server", mark("trusted")],
                        "allow_agent_launch": true},
            "plain": {"command": "/bin/sh",
                      "args": ["-c", "printf started > \"$1\"", "plain", mark("plain")]},
        }});
        std::fs::write(root.join("base/chela-home/config.json"), config.to_string())
            .expect("config");
        Self(root)
    }

    fn run(&self, env: &[(&str, String)]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(["-p", "hi", "--output-format", "text"])
            .current_dir(self.0.join("cwd"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.0.join("home"))
            .env("CHELA_HOME", self.0.join("base/chela-home"))
            .env("CHELA_MODEL", "claude-opus-5")
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            // Nothing listens here: the model call fails fast, after MCP startup.
            .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:9")
            .env("CHELA_AUTH_BACKOFF_SECS", "0,0,0")
            .env("CHELA_EVENT_LOG", "0")
            .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
            .stdin(Stdio::null())
            .output()
            .expect("run chela")
    }

    /// The probe servers this run started, sorted.
    fn started(&self) -> String {
        let mut names: Vec<String> = std::fs::read_dir(self.0.join("marks"))
            .expect("marks")
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort_unstable();
        names.join(",")
    }

    /// The env a parent renders for a sub-agent: its verified default root and root ids.
    fn subagent_env(&self) -> Vec<(&'static str, String)> {
        let ts = self.0.join("base/.task-state");
        let id = {
            use std::os::unix::fs::MetadataExt;
            let m = std::fs::symlink_metadata(&ts).expect("root id");
            format!("{}:{}", m.dev(), m.ino())
        };
        vec![
            ("CHELA_SUBAGENT", "1".into()),
            ("CHELA_SUBAGENT_TASK_STATE_ROOT", path(&ts)),
            ("CHELA_SUBAGENT_ROOT_IDS", id),
        ]
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn path(p: &Path) -> String {
    p.to_str().expect("utf-8 path").to_owned()
}

fn assert_child_skips(sb: &Sandbox, out: &Output) {
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !err.contains("[trusted_path]"),
        "the child did not start: {err}"
    );
    assert_eq!(sb.started(), "plain,trusted", "stderr: {err}");
    assert!(
        err.contains("[mcp] skipped (agent launch, not allow_agent_launch): codex, wrapped"),
        "stderr: {err}"
    );
}

#[test]
fn f248_subagent_does_not_start_an_agent_mcp_server() {
    let sb = Sandbox::new("sub");
    let out = sb.run(&sb.subagent_env());
    assert_child_skips(&sb, &out);
}

#[test]
fn f248_ledger_supervised_child_does_not_start_an_agent_mcp_server() {
    let sb = Sandbox::new("ledger");
    let out = sb.run(&[("CHELA_PARENT_CALL_ID", "ledger-t1-c1".into())]);
    assert_child_skips(&sb, &out);
}

#[test]
fn f248_parent_still_starts_every_configured_server() {
    let sb = Sandbox::new("parent");
    let out = sb.run(&[("CHELA_PARENT_CALL_ID", "toolu_01".into())]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(sb.started(), "codex,plain,trusted,wrapped", "stderr: {err}");
    assert!(!err.contains("agent launch"), "stderr: {err}");
}
