//! chela#574: whether Claude Code is signed in, asked of `claude auth status --json`.
//!
//! Only `loggedIn`, `authMethod` and `apiProvider` are read; the rest (account, e-mail, plan, tokens) is never
//! deserialised, logged or forwarded, and a failure is a fixed reason code, never its output.

use std::ffi::OsStr;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;

const STATUS_TIMEOUT: Duration = Duration::from_secs(5);
/// The most output read; a longer one is cut and then fails to parse.
const MAX_STATUS_BYTES: u64 = 64 * 1024;

/// What `claude auth status --json` said, as `auth status` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaudeLogin {
    SignedIn,
    SignedOut,
    /// No answer: `claude_missing`, `claude_timeout`, `claude_error` or `claude_unparsable`.
    Unknown(&'static str),
}

impl ClaudeLogin {
    /// The `(signed_in, source)` pair of an `auth status` row.
    #[must_use]
    pub fn row(self) -> (Option<bool>, &'static str) {
        match self {
            Self::SignedIn => (Some(true), "claude_cli"),
            Self::SignedOut => (Some(false), "claude_cli"),
            Self::Unknown(reason) => (None, reason),
        }
    }
}

/// The fields read from the CLI's JSON; serde skips every other one unread.
#[derive(serde::Deserialize)]
struct Status {
    #[serde(rename = "loggedIn")]
    logged_in: bool,
    /// chela#815: how it signed in. An API key or key helper also reads as signed in.
    #[serde(rename = "authMethod", default)]
    auth_method: Option<String>,
    #[serde(rename = "apiProvider", default)]
    api_provider: Option<String>,
}

/// [`claude_login_with`] for the binary the `agent/` provider would spawn (`CLAUDE_BIN`, else
/// `claude` on `PATH`) and the default timeout.
#[must_use]
pub fn claude_login() -> ClaudeLogin {
    claude_subscription(STATUS_TIMEOUT).0
}

/// chela#815: [`claude_login`] under the caller's deadline, and whether that sign-in is a
/// subscription. Anything the CLI does not name as one counts as paid.
#[must_use]
pub fn claude_subscription(timeout: Duration) -> (ClaudeLogin, bool) {
    let bin = std::env::var_os("CLAUDE_BIN").unwrap_or_else(|| "claude".into());
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime.block_on(claude_status(&bin, timeout)),
        Err(_) => (ClaudeLogin::Unknown("claude_error"), false),
    }
}

/// Run `<bin> auth status --json` and read `loggedIn`. The child gets the environment the
/// `agent/` spawn gives it (credential and `CLAUDE_*` variables removed), no stdin and no
/// stderr, and is killed when the timeout ends the wait.
pub async fn claude_login_with(bin: &OsStr, timeout: Duration) -> ClaudeLogin {
    claude_status(bin, timeout).await.0
}

async fn claude_status(bin: &OsStr, timeout: Duration) -> (ClaudeLogin, bool) {
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(crate::agent_sdk::USER_SETTINGS_ONLY);
    cmd.args(["auth", "status", "--json"]);
    for key in crate::agent_sdk::credential_env_keys_to_scrub() {
        cmd.env_remove(key);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (ClaudeLogin::Unknown("claude_missing"), false)
        }
        Err(_) => return (ClaudeLogin::Unknown("claude_error"), false),
    };
    let Some(stdout) = child.stdout.take() else {
        return (ClaudeLogin::Unknown("claude_error"), false);
    };
    // One deadline for the read and the exit. The bytes read so far survive it, so a valid
    // answer is still used when a descendant holds the pipe open after `claude` exited.
    let deadline = tokio::time::Instant::now() + timeout;
    let mut out = Vec::new();
    let read = tokio::time::timeout_at(
        deadline,
        stdout.take(MAX_STATUS_BYTES).read_to_end(&mut out),
    )
    .await;
    let exit = match read {
        Ok(Ok(_)) => tokio::time::timeout_at(deadline, child.wait()).await.ok(),
        Ok(Err(_)) => return (ClaudeLogin::Unknown("claude_error"), false),
        Err(_) => child.try_wait().transpose(),
    };
    let Some(exit) = exit else {
        // Still running at the deadline: kill it and reap it (no zombie).
        let parsed = serde_json::from_slice::<Status>(&out);
        let _ = child.kill().await;
        return match parsed {
            Ok(Status {
                logged_in: false, ..
            }) => (ClaudeLogin::SignedOut, false),
            _ => (ClaudeLogin::Unknown("claude_timeout"), false),
        };
    };
    // A clean `loggedIn: false` counts whatever the exit status, a deliberate choice over the
    // issue's "non-zero exit is unknown" (the CLI may exit 1 when signed out); `true` needs a
    // clean exit.
    match (
        serde_json::from_slice::<Status>(&out),
        exit.map(|e| e.success()),
    ) {
        (
            Ok(Status {
                logged_in: true,
                auth_method,
                api_provider,
            }),
            Ok(true),
        ) => (
            ClaudeLogin::SignedIn,
            // `oauth_token` is also a gateway token from the settings' env block: paid.
            matches!(auth_method.as_deref(), Some("claude.ai"))
                && matches!(api_provider.as_deref(), None | Some("firstParty")),
        ),
        (
            Ok(Status {
                logged_in: false, ..
            }),
            _,
        ) => (ClaudeLogin::SignedOut, false),
        (Err(_), Ok(true)) => (ClaudeLogin::Unknown("claude_unparsable"), false),
        _ => (ClaudeLogin::Unknown("claude_error"), false),
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    // chela#395: the shared ETXTBSY-safe `write_executable`.
    #[allow(dead_code)]
    mod exec_support {
        include!("../../../test-support/write_executable.rs");
    }

    /// A stub `claude` running `body` as a shell script, in a scratch directory of its own.
    fn stub(name: &str, body: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("chela-574-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("claude");
        exec_support::write_executable(&path, format!("#!/bin/sh\n{body}\n"));
        path
    }

    fn login(name: &str, body: &str) -> ClaudeLogin {
        let bin = stub(name, body);
        let got = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(claude_login_with(bin.as_os_str(), Duration::from_secs(30)));
        std::fs::remove_dir_all(bin.parent().unwrap()).ok();
        got
    }

    #[test]
    fn logged_in_true_and_false_are_read() {
        let signed = |b: bool| format!(r#"echo '{{"loggedIn":{b}}}'"#);
        assert_eq!(login("in", &signed(true)), ClaudeLogin::SignedIn);
        assert_eq!(login("out", &signed(false)), ClaudeLogin::SignedOut);
        assert_eq!(ClaudeLogin::SignedIn.row(), (Some(true), "claude_cli"));
        assert_eq!(ClaudeLogin::SignedOut.row(), (Some(false), "claude_cli"));
    }

    /// Only a claude.ai login with Anthropic itself is a subscription.
    #[test]
    fn only_a_first_party_claude_ai_login_is_a_subscription() {
        for (name, fields, subscription) in [
            (
                "sub",
                r#""authMethod":"claude.ai","apiProvider":"firstParty""#,
                true,
            ),
            ("sub-bare", r#""authMethod":"claude.ai""#, true),
            (
                "sub-other",
                r#""authMethod":"claude.ai","apiProvider":"bedrock""#,
                false,
            ),
            (
                "gateway",
                r#""authMethod":"oauth_token","apiProvider":"firstParty""#,
                false,
            ),
            ("key", r#""authMethod":"api_key""#, false),
            ("unnamed", r#""apiProvider":"firstParty""#, false),
        ] {
            let bin = stub(name, &format!(r#"echo '{{"loggedIn":true,{fields}}}'"#));
            let got = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(claude_status(bin.as_os_str(), Duration::from_secs(30)));
            std::fs::remove_dir_all(bin.parent().unwrap()).ok();
            assert_eq!(got, (ClaudeLogin::SignedIn, subscription), "{name}");
        }
    }

    /// The CLI is asked for exactly `auth status --json`, with user settings only.
    #[test]
    fn the_cli_is_asked_for_auth_status_json() {
        let body = r#"[ "$*" = "--setting-sources user auth status --json" ] && echo '{"loggedIn":true}' || echo '{"loggedIn":false}'"#;
        assert_eq!(login("args", body), ClaudeLogin::SignedIn);
    }

    /// Account, e-mail, org and token-like fields are not part of the result type at all.
    #[test]
    fn extra_personal_fields_are_ignored() {
        let body = r#"echo '{"loggedIn":true,"email":"jane@example.test","orgName":"Acme","accessToken":"tok-canary","subscriptionType":"max"}'"#;
        let got = login("extra", body);
        assert_eq!(got, ClaudeLogin::SignedIn);
        assert!(!format!("{got:?}{:?}", got.row()).contains("canary"));
    }

    #[test]
    fn a_missing_binary_is_unknown_missing() {
        let got = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(claude_login_with(
                OsStr::new("/nonexistent-chela-574/claude"),
                Duration::from_secs(30),
            ));
        assert_eq!(got, ClaudeLogin::Unknown("claude_missing"));
        assert_eq!(got.row(), (None, "claude_missing"));
    }

    #[test]
    fn garbage_a_bad_type_and_an_empty_answer_are_unparsable() {
        for (name, body) in [
            ("garbage", "echo 'not json at all'"),
            ("string", r#"echo '{"loggedIn":"yes"}'"#),
            ("absent", r#"echo '{"email":"jane@example.test"}'"#),
            ("empty", "true"),
        ] {
            assert_eq!(
                login(name, body),
                ClaudeLogin::Unknown("claude_unparsable"),
                "{name}"
            );
        }
    }

    /// A failing run is `claude_error` even when its output claims `loggedIn: true` or is
    /// empty; only a clean `loggedIn: false` survives a non-zero exit (signed out exits 1).
    #[test]
    fn a_non_zero_exit_is_unknown_error_unless_it_says_signed_out() {
        let body = r#"echo '{"loggedIn":true}'; echo 'secret-canary' >&2; exit 3"#;
        assert_eq!(login("exit", body), ClaudeLogin::Unknown("claude_error"));
        assert_eq!(
            login("exit-empty", "exit 1"),
            ClaudeLogin::Unknown("claude_error")
        );
        assert_eq!(
            login("exit-junk", "echo junk; exit 1"),
            ClaudeLogin::Unknown("claude_error")
        );
        let out = r#"echo '{"loggedIn":false}'; exit 1"#;
        assert_eq!(login("exit-out", out), ClaudeLogin::SignedOut);
    }

    /// `claude` exits with its answer but a descendant keeps the pipe open: the answer counts.
    #[test]
    fn a_descendant_holding_the_pipe_does_not_hide_a_valid_answer() {
        let dir = std::env::temp_dir().join(format!("chela-574-{}-holder", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("never");
        let pid_file = dir.join("pid");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let body = format!(
            "read x < '{}' &\necho $! > '{}'\necho '{{\"loggedIn\":true}}'",
            fifo.display(),
            pid_file.display()
        );
        let bin = stub("holder", &body);
        let got = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(claude_login_with(bin.as_os_str(), Duration::from_secs(3)));
        // Kill only the holder this test started.
        if let Ok(pid) = std::fs::read_to_string(&pid_file) {
            std::process::Command::new("kill")
                .arg(pid.trim())
                .status()
                .unwrap();
        }
        assert_eq!(got, ClaudeLogin::SignedIn);
        std::fs::remove_dir_all(bin.parent().unwrap()).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A stub that never answers: it blocks opening a FIFO nobody writes to, so the only way
    /// out is the timeout (which kills it). Nothing sleeps and nothing is polled.
    #[test]
    fn a_stub_that_never_exits_times_out() {
        let dir = std::env::temp_dir().join(format!("chela-574-{}-fifo", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("never");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let bin = stub("timeout", &format!("read line < '{}'", fifo.display()));
        let started = std::time::Instant::now();
        let got = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(claude_login_with(
                bin.as_os_str(),
                Duration::from_millis(200),
            ));
        assert_eq!(got, ClaudeLogin::Unknown("claude_timeout"));
        assert!(started.elapsed() < Duration::from_secs(20));
        std::fs::remove_dir_all(bin.parent().unwrap()).ok();
        std::fs::remove_dir_all(&dir).ok();
    }
}
