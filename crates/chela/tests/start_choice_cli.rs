//! chela#815: `models --choices` over a scratch home with fake sign-ins, and a piped short name.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}

/// A scratch home, and a stub `claude` that leaves a mark when it is asked.
struct Home(PathBuf);

impl Home {
    fn new(tag: &str, claude: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("chela-815-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        exec_support::write_executable(
            &dir.join("claude"),
            format!("#!/bin/sh\n: > \"$HOME/asked\"\necho '{claude}'\n"),
        );
        Self(dir)
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.0.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// A Codex CLI login whose token carries `exp`.
    fn codex_cli(&self, exp: &str, refresh: &str) {
        let tokens = format!(
            r#"{{"tokens":{{"access_token":"x.{exp}.y","refresh_token":"{refresh}","account_id":"fake"}}}}"#
        );
        self.write(".codex/auth.json", &tokens);
    }

    /// chela's own `codex` or `grok` store, long expired.
    fn lapsed_store(&self, id: &str, refresh: &str) {
        let auth = format!(
            r#"{{"access_token":"fake","refresh_token":"{refresh}","expires_at":1,"account_id":"fake"}}"#
        );
        self.write(&format!(".chela/{id}-auth/default.json"), &auth);
    }

    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(args)
            .env_clear()
            .env("HOME", &self.0)
            .env("PATH", "/usr/bin:/bin")
            .env("CLAUDE_BIN", self.0.join("claude"))
            .envs(env.iter().copied())
            .current_dir(&self.0)
            .output()
            .unwrap()
    }

    fn choices(&self, env: &[(&str, &str)]) -> serde_json::Value {
        let out = self.run(&["models", "--choices", "--json"], env);
        assert!(out.status.success(), "{out:?}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("fake"));
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn files(&self) -> Vec<PathBuf> {
        fn walk(dir: &Path, found: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, found);
                }
                found.push(path);
            }
        }
        let mut found = Vec::new();
        walk(&self.0, &mut found);
        found.sort();
        found
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn row<'a>(report: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    let rows = report["providers"].as_array().unwrap();
    rows.iter().find(|row| row["id"] == id).unwrap()
}

const SIGNED_OUT: &str = r#"{"loggedIn":false,"authMethod":"none"}"#;
/// `{"exp":4102444800}` and `{"exp":1}`.
const LIVE: &str = "eyJleHAiOjQxMDI0NDQ4MDB9";
const PAST: &str = "eyJleHAiOjF9";

#[test]
fn a_codex_cli_login_is_ready_and_nothing_is_written() {
    let home = Home::new("codex", SIGNED_OUT);
    home.codex_cli(LIVE, "fake");
    let mut before = home.files();
    let report = home.choices(&[]);
    assert_eq!(report["schema"], 1);
    assert_eq!(report["decision"]["kind"], "one");
    assert_eq!(report["decision"]["model"], "chatgpt-codex/gpt-6.2-sol");
    assert_eq!(row(&report, "codex")["state"], "ready");
    assert_eq!(row(&report, "codex")["source"], "codex_cli");
    assert_eq!(row(&report, "claude_code")["state"], "signed_out");
    before.push(home.0.join("asked"));
    before.sort();
    assert_eq!(home.files(), before, "no import, no config, no store");
}

#[test]
fn a_lapsed_token_counts_only_with_a_refresh_token() {
    for (refresh, state, kind) in [("fake", "ready", "one"), ("", "expired", "none")] {
        for id in ["codex_cli", "codex", "grok"] {
            let home = Home::new(&format!("lapsed-{id}-{state}"), SIGNED_OUT);
            match id {
                "codex_cli" => home.codex_cli(PAST, refresh),
                _ => home.lapsed_store(id, refresh),
            }
            let before = home.files();
            let report = home.choices(&[]);
            let provider = id.trim_end_matches("_cli");
            assert_eq!(row(&report, provider)["state"], state, "{id}");
            assert_eq!(report["decision"]["kind"], kind, "{id}");
            // Nothing refreshed or imported: only the stub's mark is new.
            let mut after = home.files();
            after.retain(|path| !path.ends_with("asked"));
            assert_eq!(after, before, "{id}");
        }
    }
}

#[test]
fn only_a_claude_subscription_is_picked() {
    for (method, api, kind, paid) in [
        ("claude.ai", "firstParty", "one", false),
        ("claude.ai", "bedrock", "ask", true),
        ("oauth_token", "firstParty", "ask", true),
        ("api_key_helper", "firstParty", "ask", true),
        ("api_key", "firstParty", "ask", true),
    ] {
        let home = Home::new(
            &format!("{method}-{api}"),
            &format!(r#"{{"loggedIn":true,"authMethod":"{method}","apiProvider":"{api}"}}"#),
        );
        let report = home.choices(&[]);
        assert_eq!(report["decision"]["kind"], kind, "{method}");
        assert_eq!(row(&report, "claude_code")["paid"], paid, "{method}");
    }
}

#[test]
fn paid_keys_are_said_or_asked() {
    let home = Home::new("paid", SIGNED_OUT);
    let report = home.choices(&[("OPENAI_API_KEY", "fake-not-a-key")]);
    assert_eq!(report["decision"]["kind"], "paid_default");
    let report = home.choices(&[("ANTHROPIC_API_KEY", "fake-not-a-key")]);
    assert_eq!(report["decision"]["kind"], "ask");
    assert_eq!(report["decision"]["model"], serde_json::Value::Null);
}

#[test]
fn a_configured_model_does_not_ask_claude() {
    let home = Home::new("set", SIGNED_OUT);
    home.write(".chela/config.json", r#"{"model":"glm-5.2"}"#);
    let report = home.choices(&[]);
    assert_eq!(report["decision"]["kind"], "configured");
    assert_eq!(report["decision"]["model"], "glm-5.2");
    assert!(!home.0.join("asked").exists());
    let report = home.choices(&[("CHELA_MODEL", "gpt-5.5")]);
    assert_eq!(report["decision"]["kind"], "configured");
}

#[test]
fn piped_start_unchanged() {
    let home = Home::new("piped", SIGNED_OUT);
    home.codex_cli(LIVE, "fake");
    let out = home.run(&["sol"], &[]);
    assert_eq!(out.status.code(), Some(10));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.starts_with("chela: unrecognised argument: sol\n"),
        "{err}"
    );
    assert!(!home.0.join("asked").exists());
}

#[test]
fn a_lapsed_codex_file_with_no_refresh_field_is_expired() {
    let home = Home::new("norefresh", SIGNED_OUT);
    home.write(
        ".codex/auth.json",
        &format!(r#"{{"tokens":{{"access_token":"h.{PAST}.s","account_id":"fake"}}}}"#),
    );
    let report = home.choices(&[]);
    assert_eq!(row(&report, "codex")["state"], "expired");
}
