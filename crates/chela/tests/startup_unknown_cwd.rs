//! chela#162 (Q5, fail closed): a run started in a directory that no longer exists never
//! guesses its cwd. A `-p --result` run writes no result record and says why on stderr (before,
//! the startup-failure record named the empty cwd, and its task id matched no directory the
//! parent knows), and a confined `--allow-tmux` socket is refused instead of checked against `/`.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Runs chela with `args` in a removed cwd under a fresh `root` (`home/`, a private `out/`).
fn chela_in_removed_cwd(tag: &str, args: &[&str]) -> (PathBuf, Output) {
    let root = std::env::temp_dir().join(format!("chela-162-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for dir in ["home", "out", "gone"] {
        std::fs::create_dir_all(root.join(dir)).expect("create sandbox");
    }
    // --result refuses a parent others can write to; a umask may leave it group-writable.
    let private = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700);
    std::fs::set_permissions(root.join("out"), private).expect("chmod out");
    // The shell enters the directory, removes it, then becomes chela: its cwd is unknown.
    let out = Command::new("sh")
        .args(["-c", r#"cd "$1" && rmdir "$1" && shift && exec "$@""#, "sh"])
        .arg(root.join("gone"))
        .arg(env!("CARGO_BIN_EXE_chela"))
        .args(
            args.iter()
                .map(|a| a.replace("{root}", &root.display().to_string())),
        )
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("home"))
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .output()
        .expect("spawn chela");
    (root, out)
}

fn cleanup(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn startup_in_an_unknown_cwd_writes_no_result_record() {
    let (root, out) =
        chela_in_removed_cwd("result", &["-p", "hi", "--result", "{root}/out/r.json"]);
    let written = std::fs::read_to_string(root.join("out/r.json")).ok();
    cleanup(&root);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert_eq!(written, None, "a record was written; stderr:\n{err}");
    assert!(
        err.contains("[chela] ERROR: cannot read the current directory (No such file or directory")
            && err.contains("no --result record written"),
        "stderr:\n{err}"
    );
}

#[test]
fn confined_tmux_socket_in_an_unknown_cwd_is_refused() {
    let args = [
        "-p",
        "hi",
        "--sandbox",
        "read-only",
        "--allow-tmux",
        "{root}/sock",
    ];
    let (root, out) = chela_in_removed_cwd("tmux", &args);
    cleanup(&root);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(10), "stdout:\n{stdout}");
    assert!(
        stdout.contains(r#""code":"sandbox_tmux""#)
            && stdout.contains("cannot read the current directory: No such file or directory"),
        "stdout:\n{stdout}"
    );
}

/// One plain `end_turn` text answer from the loopback Anthropic mock.
const TEXT_SSE: &str = concat!(
    "event: message_start\n",
    r#"data: {"type":"message_start","message":{"id":"m1","type":"message","role":"assistant","content":[],"model":"mock","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":9,"output_tokens":1}}}"#,
    "\n\nevent: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
    "\n\nevent: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}"#,
    "\n\nevent: content_block_stop\n",
    r#"data: {"type":"content_block_stop","index":0}"#,
    "\n\nevent: message_delta\n",
    r#"data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"input_tokens":9,"output_tokens":2}}"#,
    "\n\nevent: message_stop\n",
    r#"data: {"type":"message_stop"}"#,
    "\n\n",
);

/// A loopback mock that removes `dir` when the first request arrives, then answers each
/// request with [`TEXT_SSE`]: the run started in `dir` loses its cwd mid-run.
fn mock_removing(dir: PathBuf) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while let Ok(n @ 1..) = stream.read(&mut chunk) {
                buf.extend_from_slice(&chunk[..n]);
                let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                    continue;
                };
                let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                let len: usize = (head.lines())
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    break;
                }
            }
            let _ = std::fs::remove_dir(&dir);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{TEXT_SSE}"
            );
        }
    });
    url
}

/// The cwd removed after startup: the finished run's `--result` record is not written either.
#[test]
fn a_run_whose_cwd_is_removed_mid_run_writes_no_result_record() {
    let root = std::env::temp_dir().join(format!("chela-162-midrun-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for dir in ["home", "out", "gone"] {
        std::fs::create_dir_all(root.join(dir)).expect("create sandbox");
    }
    let private = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700);
    std::fs::set_permissions(root.join("out"), private).expect("chmod out");
    let result = root.join("out/r.json");
    let out = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(["-p", "hi", "--result"])
        .arg(&result)
        .current_dir(root.join("gone"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("home"))
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .env("ANTHROPIC_BASE_URL", mock_removing(root.join("gone")))
        .output()
        .expect("spawn chela");
    let written = std::fs::read_to_string(&result).ok();
    cleanup(&root);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(written, None, "a record was written; stderr:\n{err}");
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(
        err.contains("[chela] ERROR: cannot read the current directory (No such file or directory")
            && err.contains("no --result record written"),
        "stderr:\n{err}"
    );
}
