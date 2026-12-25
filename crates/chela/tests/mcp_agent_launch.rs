//! chela#157 item 248: a supervised child (sub-agent `CHELA_SUBAGENT`, ledger worker
//! `CHELA_PARENT_CALL_ID=ledger-…`, orchestrate/supervise worker `CHELA_MCP_CHILD`) starts only
//! the MCP servers whose entry sets `allow_in_children: true`, by every startup path: autoload,
//! `--mcp`, `memory_servers` and `--recall`. The parent (the operator's own process) is
//! unchanged. Each probe server writes a marker file when it is started, then exits (startup
//! continues past it).
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}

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
        // Any server at all; it only records that it was started.
        let probe = root.join("bin/probe");
        exec_support::write_executable(&probe, "#!/bin/sh\nprintf started > \"$1\"\n");
        let server = |name: &str, extra: serde_json::Value| {
            let mut entry =
                serde_json::json!({"command": probe, "args": [root.join("marks").join(name)]});
            entry
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            entry
        };
        let config = serde_json::json!({
            "mcp_servers": {
                "plain": server("plain", serde_json::json!({})),
                "kept": server("kept", serde_json::json!({"allow_in_children": true})),
                "mem": server("mem", serde_json::json!({"autoload": false})),
            },
            "memory_servers": {"mem": {"recall_tool": "recall", "learn_tool": "learn"}},
        });
        std::fs::write(root.join("base/chela-home/config.json"), config.to_string())
            .expect("config");
        Self(root)
    }

    fn run(&self, flags: &[&str], env: &[(&str, String)]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(["-p", "hi", "--output-format", "text"])
            .args(flags)
            .current_dir(self.0.join("cwd"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.0.join("home"))
            .env("CHELA_HOME", self.0.join("base/chela-home"))
            .env("CHELA_MODEL", "claude-opus-5")
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            // The model call fails fast (400, not retried), after MCP startup.
            .env("ANTHROPIC_BASE_URL", bad_request_provider())
            .env("CHELA_AUTH_BACKOFF_SECS", "0,0,0")
            .env("CHELA_EVENT_LOG", "0")
            .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
            .stdin(Stdio::null())
            .output()
            .expect("run chela")
    }

    /// The probe servers started since the last call, sorted; the markers are cleared.
    fn started(&self) -> String {
        let mut names: Vec<String> = std::fs::read_dir(self.0.join("marks"))
            .expect("marks")
            .map(|e| {
                let e = e.unwrap();
                std::fs::remove_file(e.path()).unwrap();
                e.file_name().to_string_lossy().into_owned()
            })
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

    /// Every startup path, as a child: only `kept` ever starts.
    fn assert_child(&self, env: &[(&str, String)]) {
        let runs: [&[&str]; 4] = [
            &[],
            &["--mcp", "plain,kept,mem"],
            &["--mcp", "kept", "--recall", "mem"],
            &["--mcp", "none", "--recall", "mem"],
        ];
        for (flags, want) in runs.iter().zip(["kept", "kept", "kept", ""]) {
            let out = self.run(flags, env);
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(
                !err.contains("[trusted_path]"),
                "the child did not start: {err}"
            );
            assert_eq!(self.started(), want, "{flags:?} stderr: {err}");
            assert!(
                err.contains("[mcp] child: skipped (no allow_in_children): mem, plain"),
                "stderr: {err}"
            );
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A loopback provider that answers every request `400 Bad Request` without reading it.
fn bad_request_provider() -> String {
    use std::io::Write;
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let body = r#"{"type":"error","error":{"type":"invalid_request_error","message":"x"}}"#;
            let _ = write!(
                stream,
                "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    url
}

fn path(p: &Path) -> String {
    p.to_str().expect("utf-8 path").to_owned()
}

#[test]
fn f248_subagent_starts_only_allowlisted_mcp_servers() {
    let sb = Sandbox::new("sub");
    sb.assert_child(&sb.subagent_env());
}

#[test]
fn f248_ledger_worker_starts_only_allowlisted_mcp_servers() {
    let sb = Sandbox::new("ledger");
    sb.assert_child(&[("CHELA_PARENT_CALL_ID", "ledger-t1-c1".into())]);
}

#[test]
fn f248_orchestrate_or_supervise_worker_starts_only_allowlisted_mcp_servers() {
    let sb = Sandbox::new("orch");
    sb.assert_child(&[("CHELA_MCP_CHILD", "1".into())]);
}

#[test]
fn f248_parent_still_starts_every_selected_server() {
    let sb = Sandbox::new("parent");
    let env = [("CHELA_PARENT_CALL_ID", "toolu_01".into())];
    let out = sb.run(&[], &env);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(sb.started(), "kept,plain", "stderr: {err}");
    let out = sb.run(&["--mcp", "kept", "--recall", "mem"], &env);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(sb.started(), "kept,mem", "stderr: {err}");
    assert!(!err.contains("allow_in_children"), "stderr: {err}");
}
