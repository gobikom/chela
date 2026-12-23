//! chela#50 part A: binary-level `chela logout` contracts. Credentials are synthetic and every
//! store lives in a temp dir; no network.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};

const FUTURE: i64 = 4_102_444_800;
const CANARIES: [&str; 6] = [
    "fake-codex-access-canary",
    "fake-codex-refresh-canary",
    "fake-grok-access-canary",
    "fake-grok-refresh-canary",
    "fake-anthropic-access-canary",
    "fake-anthropic-refresh-canary",
];

struct Sandbox {
    _root: tempfile::TempDir,
    base: PathBuf,
    home: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        for dir in ["home", "chela-home", "cwd", "tmp"] {
            fs::create_dir(base.join(dir)).unwrap();
        }
        let home = base.join("chela-home");
        set_mode(&home, 0o700);
        Self {
            _root: root,
            base,
            home,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
        cmd.args(args)
            .current_dir(self.base.join("cwd"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.base.join("home"))
            .env("CHELA_HOME", &self.home)
            .env("TMPDIR", self.base.join("tmp"));
        cmd
    }

    fn run(&self, args: &[&str], code: i32) -> Output {
        self.run_with(self.command(args), code)
    }

    fn run_with(&self, mut cmd: Command, code: i32) -> Output {
        let out = cmd.output().expect("run chela");
        assert_eq!(
            out.status.code(),
            Some(code),
            "{cmd:?}\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn write(&self, path: &Path, value: &Value) {
        let parent = path.parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        set_mode(parent, 0o700);
        fs::write(path, value.to_string()).unwrap();
        set_mode(path, 0o600);
    }

    fn device_auth(&self, provider: &str) -> PathBuf {
        let path = self.home.join(format!("{provider}-auth/default.json"));
        self.write(
            &path,
            &json!({
                "access_token": format!("fake-{provider}-access-canary"),
                "refresh_token": format!("fake-{provider}-refresh-canary"),
                "account_id": format!("fake-{provider}-account-canary"),
                "expires_at": FUTURE,
            }),
        );
        path
    }

    fn oauth(&self, extra: Option<(&str, Value)>) -> PathBuf {
        let path = self.home.join("credentials.json");
        let mut root = json!({"oauth": {
            "accessToken": "fake-anthropic-access-canary",
            "refreshToken": "fake-anthropic-refresh-canary",
            "expiresAt": FUTURE,
        }});
        if let Some((key, value)) = extra {
            root[key] = value;
        }
        self.write(&path, &root);
        path
    }
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn object(out: &Output) -> Value {
    let text = std::str::from_utf8(&out.stdout).unwrap();
    let line = text.strip_suffix('\n').expect("stdout ends in a newline");
    assert!(!line.contains('\n'), "expected one stdout line: {text:?}");
    serde_json::from_str(line).expect("stdout is JSON")
}

fn assert_hidden(out: &Output, home: &Path) {
    let home = home.to_str().unwrap();
    for stream in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(stream);
        for needle in CANARIES.into_iter().chain(["account-canary", home]) {
            assert!(
                !text.contains(needle),
                "logout leaked credential material or a store path"
            );
        }
    }
}

#[test]
fn logout_codex_and_grok_remove_only_their_own_store_and_report_state() {
    let s = Sandbox::new();
    let codex = s.device_auth("codex");
    let grok = s.device_auth("grok");
    let doc = object(&s.run(&["logout", "codex", "--json"], 0));
    assert_eq!(
        doc,
        json!({"schema":1,"provider":"codex","result":"signed_out",
               "signed_in":false,"source":"none"})
    );
    assert!(!codex.exists());
    assert!(
        grok.exists(),
        "grok store must not be touched by codex logout"
    );
    let doc = object(&s.run(&["logout", "--json", "grok"], 0));
    assert_eq!(
        doc,
        json!({"schema":1,"provider":"grok","result":"signed_out",
               "signed_in":false,"source":"none"})
    );
    assert!(!grok.exists());
}

#[test]
fn logout_when_nothing_is_stored_is_already_signed_out_and_creates_nothing() {
    let s = Sandbox::new();
    for provider in ["codex", "grok", "claude"] {
        let doc = object(&s.run(&["logout", provider, "--json"], 0));
        assert_eq!(doc["result"], "already_signed_out", "{provider}");
        assert_eq!(doc["signed_in"], false);
        assert_eq!(doc["source"], "none");
    }
    assert_eq!(fs::read_dir(&s.home).unwrap().count(), 0, "nothing created");
    let out = s.run(&["logout", "codex"], 0);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "codex: already signed out\n"
    );
}

#[test]
fn logout_claude_clears_only_chela_oauth_key_and_never_claude_code_files() {
    let s = Sandbox::new();
    let own = s.oauth(Some(("other", json!({"keep": "me"}))));
    let cc = s.base.join("home/.claude/.credentials.json");
    let cc_body = json!({"claudeAiOauth": {
        "accessToken": "fake-anthropic-access-canary", "expiresAt": FUTURE
    }});
    s.write(&cc, &cc_body);
    let cc_before = fs::read(&cc).unwrap();
    let doc = object(&s.run(&["logout", "anthropic", "--json"], 0));
    assert_eq!(doc["provider"], "anthropic");
    assert_eq!(doc["result"], "signed_out");
    let after: Value = serde_json::from_str(&fs::read_to_string(&own).unwrap()).unwrap();
    assert_eq!(after, json!({"other": {"keep": "me"}}));
    assert_eq!(
        fs::read(&cc).unwrap(),
        cc_before,
        "Claude Code file untouched"
    );
    // The Claude Code credential still signs the provider in, and logout says so.
    assert_eq!(doc["signed_in"], true);
    assert_eq!(doc["source"], "oauth");
}

#[test]
fn logout_reports_an_env_key_that_keeps_the_provider_signed_in() {
    let s = Sandbox::new();
    s.oauth(None);
    let mut cmd = s.command(&["logout", "claude-sub", "--json"]);
    cmd.env("ANTHROPIC_API_KEY", "fake-env-key-canary");
    let out = s.run_with(cmd, 0);
    let doc = object(&out);
    assert_eq!(doc["result"], "signed_out");
    assert_eq!(doc["signed_in"], true);
    assert_eq!(doc["source"], "env");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("fake-env-key-canary"));
    let text = s.run(&["logout", "claude"], 0);
    assert!(String::from_utf8_lossy(&text.stdout).starts_with("anthropic: "));
}

#[test]
fn logout_unsupported_and_unknown_providers_are_a_fixed_usage_error() {
    let s = Sandbox::new();
    for name in ["openai", "zai", "deepseek", "opencode", "nope"] {
        let out = s.run(&["logout", name, "--json"], 2);
        assert_eq!(
            object(&out),
            json!({"schema":1,"result":"failed","code":"unsupported_provider"}),
            "{name}"
        );
        assert!(
            out.stderr.is_empty(),
            "{name}: json mode keeps stderr quiet"
        );
        let out = s.run(&["logout", name], 2);
        assert!(out.stdout.is_empty());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("logout supports claude, codex and grok"),
            "{err}"
        );
        assert!(
            !err.contains(name) || name == "nope" && !err.contains("nope: "),
            "{err}"
        );
    }
}

#[test]
fn logout_usage_errors_exit_2_with_empty_stdout() {
    let s = Sandbox::new();
    for args in [
        &["logout"][..],
        &["logout", "--json"],
        &["logout", "codex", "grok"],
        &["logout", "codex", "--json", "--json"],
        &["logout", "codex", "--bogus"],
    ] {
        let out = s.run(args, 2);
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("usage: chela logout"),
            "{args:?}"
        );
    }
}

#[test]
fn logout_output_never_carries_credential_material_or_paths() {
    let s = Sandbox::new();
    for json_mode in [true, false] {
        for provider in ["codex", "grok", "claude"] {
            s.device_auth("codex");
            s.device_auth("grok");
            s.oauth(None);
            let mut args = vec!["logout", provider];
            if json_mode {
                args.push("--json");
            }
            let out = s.run(&args, 0);
            assert_hidden(&out, &s.home);
        }
    }
}

#[test]
fn logout_clear_failure_is_a_fixed_code_and_leaks_nothing() {
    let s = Sandbox::new();
    // A directory where the profile file should be: removing it as a file fails.
    let blocked = s.home.join("codex-auth/default.json");
    fs::create_dir_all(blocked.join("inner")).unwrap();
    set_mode(&s.home.join("codex-auth"), 0o700);
    let out = s.run(&["logout", "codex", "--json"], 10);
    assert_eq!(
        object(&out),
        json!({"schema":1,"provider":"codex","result":"failed","code":"store_clear_failed"})
    );
    assert_hidden(&out, &s.home);
    let out = s.run(&["logout", "codex"], 10);
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("codex: could not clear"));
    assert_hidden(&out, &s.home);
    // An unreadable credentials file is reported and left untouched.
    let own = s.home.join("credentials.json");
    fs::write(&own, "{ not json fake-anthropic-access-canary").unwrap();
    set_mode(&own, 0o600);
    let out = s.run(&["logout", "claude", "--json"], 10);
    assert_eq!(object(&out)["code"], "store_clear_failed");
    assert_hidden(&out, &s.home);
    assert_eq!(
        fs::read_to_string(&own).unwrap(),
        "{ not json fake-anthropic-access-canary"
    );
}

/// Text mode is untouched: these stay the parse errors they are on
/// main (exit 10, same stdout event and stderr), and none starts a network login.
#[test]
fn login_text_forms_are_unchanged() {
    let s = Sandbox::new();
    for (args, first_line) in [
        (
            &["login", "unknown"][..],
            "chela: unknown login target \"unknown\" — supported: `login` (claude-sub), \
             `login codex`, `login grok`",
        ),
        (
            &["login", "codex", "extra"],
            "chela: login codex takes no further arguments, got [\"extra\"]",
        ),
        (
            &["login", "grok", "extra"],
            "chela: login grok takes no further arguments, got [\"extra\"]",
        ),
    ] {
        let out = s.run(args, 10);
        // Text-mode parse errors still print the legacy stream-json error event on stdout.
        let event: Value =
            serde_json::from_slice(out.stdout.split(|b| *b == b'\n').next().unwrap()).unwrap();
        assert_eq!(
            (event["type"].as_str(), event["code"].as_str()),
            (Some("error"), Some("usage")),
            "{args:?}"
        );
        assert_eq!(
            format!("chela: {}", event["message"].as_str().unwrap()),
            first_line,
            "{args:?}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stderr.lines().next(), Some(first_line), "{args:?}");
        assert!(
            stderr.contains("chela login codex         # ChatGPT/Codex"),
            "usage text kept"
        );
        assert!(
            !stderr.contains("--json  # NDJSON"),
            "usage text is byte-identical to main"
        );
    }
}

fn login_failed_line(out: &Output, provider: Option<&str>, code: &str, retryable: bool) {
    let mut want = json!({"schema":1,"event":"login_failed","code":code,"retryable":retryable});
    if let Some(provider) = provider {
        want["provider"] = json!(provider);
    }
    assert_eq!(object(out), want);
}

#[test]
fn login_json_for_unsupported_targets_is_one_fixed_failed_event_and_exit_2() {
    let s = Sandbox::new();
    s.oauth(None);
    for (args, provider) in [
        (&["login", "openai", "--json"][..], None),
        (&["login", "--json", "nope"], None),
    ] {
        let out = s.run(args, 2);
        login_failed_line(&out, provider, "unsupported_provider", false);
        assert!(out.stderr.is_empty(), "{args:?}");
        assert_hidden(&out, &s.home);
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains("nope"),
            "name is not echoed"
        );
    }
    assert!(
        s.home.join("credentials.json").exists(),
        "claude login state untouched"
    );
}

#[test]
fn login_json_usage_errors_exit_2_with_empty_stdout() {
    let s = Sandbox::new();
    for args in [
        &["login", "codex", "grok", "--json"][..],
        &["login", "codex", "--json", "--json"],
        &["login", "--bogus", "--json"],
        &["login", "codex", "extra", "--json"],
    ] {
        let out = s.run(args, 2);
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("usage: chela login"));
    }
    assert!(!s.home.join("codex-auth").exists() && !s.home.join("grok-auth").exists());
}

#[test]
fn help_documents_logout_and_the_running_session_caveat() {
    let s = Sandbox::new();
    let out = s.run(&["--help"], 0);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("chela logout <claude|codex|grok> [--json]"));
    assert!(text.contains("A running session keeps its in-memory token until it exits;"));
    assert!(text.contains("does not\n    write the cleared login back"));
    assert!(text.contains("clears after about 30 s, so retry."));
    assert!(text.contains("chela login [claude|codex|grok] --json"));
    assert!(text.contains("exactly one of `login_complete`\n    or `login_failed`"));
    assert!(text.contains("`authorized`"));
    assert!(text.contains("End of output with no `login_complete` or `login_failed` means the"));
    assert!(text.contains("`browser` (`opened` true, or false with the one-time"));
    assert!(text.contains("`config_invalid`"));
}

fn failed(out: &Output, provider: &str, code: &str) {
    assert_eq!(
        object(out),
        json!({"schema":1,"provider":provider,"result":"failed","code":code})
    );
}

fn assert_no_path(out: &Output, paths: &[&Path]) {
    for stream in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(stream);
        for path in paths {
            assert!(!text.contains(path.to_str().unwrap()), "a path was printed");
        }
    }
}

#[test]
fn logout_fails_closed_when_the_profile_lock_is_held() {
    let s = Sandbox::new();
    for (provider, dir) in [("codex", "codex-auth"), ("grok", "grok-auth")] {
        let store = s.device_auth(provider);
        let lock = s.home.join(dir).join("default.lock");
        fs::write(&lock, "foreign-holder").unwrap();
        set_mode(&lock, 0o600);
        let out = s.run(&["logout", provider, "--json"], 10);
        failed(&out, provider, "store_locked");
        assert!(out.stderr.is_empty(), "{provider}: no warning line");
        assert!(store.exists(), "{provider}: the login must stay");
        assert_hidden(&out, &s.home);
    }
}

#[test]
fn logout_claude_fails_closed_when_the_credentials_lock_is_held() {
    let s = Sandbox::new();
    let own = s.oauth(None);
    let before = fs::read(&own).unwrap();
    let lock = s.home.join("credentials.lock");
    fs::write(&lock, "foreign-holder").unwrap();
    set_mode(&lock, 0o600);
    let out = s.run(&["logout", "claude", "--json"], 10);
    failed(&out, "anthropic", "store_locked");
    assert_eq!(fs::read(&own).unwrap(), before);
    let text = s.run(&["logout", "claude"], 10);
    let err = String::from_utf8_lossy(&text.stderr);
    assert!(err.contains("retry") && err.contains("about 30 s"), "{err}");
    assert_no_path(&text, &[&s.base]);
    assert_hidden(&out, &s.home);
}

#[test]
fn logout_refuses_a_symlinked_store_directory_and_prints_no_path() {
    let s = Sandbox::new();
    let elsewhere = s.base.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    set_mode(&elsewhere, 0o700);
    let target = elsewhere.join("default.json");
    fs::write(
        &target,
        json!({"access_token":"fake-codex-access-canary","refresh_token":"fake-codex-refresh-canary",
               "account_id":"a","expires_at":FUTURE})
        .to_string(),
    )
    .unwrap();
    std::os::unix::fs::symlink(&elsewhere, s.home.join("codex-auth")).unwrap();
    for json_mode in [true, false] {
        let args = if json_mode {
            vec!["logout", "codex", "--json"]
        } else {
            vec!["logout", "codex"]
        };
        let out = s.run(&args, 10);
        if json_mode {
            failed(&out, "codex", "store_unsafe");
        }
        assert!(
            out.stderr.is_empty() || !json_mode,
            "no stderr in json mode"
        );
        assert!(target.exists(), "the link target must not be deleted");
        assert_no_path(&out, &[&s.home, &elsewhere, &s.base]);
        assert_hidden(&out, &s.home);
    }
}

#[test]
fn logout_refuses_a_symlinked_store_file() {
    let s = Sandbox::new();
    let real = s.base.join("dotfiles-codex.json");
    fs::write(
        &real,
        json!({"access_token":"fake-codex-access-canary","refresh_token":"fake-codex-refresh-canary",
               "account_id":"a","expires_at":FUTURE})
        .to_string(),
    )
    .unwrap();
    set_mode(&real, 0o600);
    let dir = s.home.join("codex-auth");
    fs::create_dir(&dir).unwrap();
    set_mode(&dir, 0o700);
    let link = dir.join("default.json");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let out = s.run(&["logout", "codex", "--json"], 10);
    failed(&out, "codex", "store_unsafe");
    assert!(real.exists() && fs::symlink_metadata(&link).is_ok());
    assert_no_path(&out, &[&s.base]);
}

#[test]
fn logout_claude_refuses_a_symlinked_credentials_file() {
    let s = Sandbox::new();
    let real = s.base.join("dotfiles-creds.json");
    fs::write(
        &real,
        json!({"oauth":{"accessToken":"fake-anthropic-access-canary","refreshToken":
               "fake-anthropic-refresh-canary","expiresAt":FUTURE},"other":1})
        .to_string(),
    )
    .unwrap();
    set_mode(&real, 0o600);
    let link = s.home.join("credentials.json");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let before = fs::read(&real).unwrap();
    let out = s.run(&["logout", "claude", "--json"], 10);
    failed(&out, "anthropic", "store_unsafe");
    assert_eq!(fs::read(&real).unwrap(), before, "target untouched");
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the link is not replaced"
    );
    assert_no_path(&out, &[&s.base]);
}

#[test]
fn logout_claude_null_or_empty_oauth_is_already_signed_out() {
    let s = Sandbox::new();
    for placeholder in [json!(null), json!({}), json!("")] {
        let own = s.home.join("credentials.json");
        s.write(&own, &json!({"oauth": placeholder, "other": 7}));
        let doc = object(&s.run(&["logout", "claude", "--json"], 0));
        assert_eq!(doc["result"], "already_signed_out", "{placeholder}");
        let after: Value = serde_json::from_str(&fs::read_to_string(&own).unwrap()).unwrap();
        assert_eq!(after["other"], 7);
    }
}

#[test]
fn logout_claude_keeps_every_other_key_and_refuses_an_unparseable_file() {
    let s = Sandbox::new();
    let own = s.oauth(Some(("zeta", json!({"a": [1, 2, {"b": null}]}))));
    let mut root: Value = serde_json::from_str(&fs::read_to_string(&own).unwrap()).unwrap();
    root["alpha"] = json!("x");
    s.write(&own, &root);
    s.run(&["logout", "claude", "--json"], 0);
    let after: Value = serde_json::from_str(&fs::read_to_string(&own).unwrap()).unwrap();
    assert_eq!(
        after,
        json!({"zeta": {"a": [1, 2, {"b": null}]}, "alpha": "x"})
    );
    fs::write(
        &own,
        "{\"oauth\": {\"accessToken\": \"fake-anthropic-access-canary\"",
    )
    .unwrap();
    let before = fs::read(&own).unwrap();
    let out = s.run(&["logout", "claude", "--json"], 10);
    failed(&out, "anthropic", "store_clear_failed");
    assert_eq!(fs::read(&own).unwrap(), before, "never rewritten");
    assert_hidden(&out, &s.home);
}

/// A free loopback port, released again so the chela under test can bind it.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

const CLAUDE_TARGETS: [&[&str]; 4] = [
    &["login", "--json"],
    &["login", "claude", "--json"],
    &["login", "--json", "anthropic"],
    &["login", "claude-sub", "--json"],
];

/// The command with an empty PATH: no browser opener exists, so the flow falls back to the
/// manual URL step and nothing real is ever opened.
fn no_opener(s: &Sandbox, args: &[&str]) -> Command {
    let mut cmd = s.command(args);
    cmd.env("PATH", "").env("DISPLAY", ":0");
    cmd
}

fn write_oauth_config(s: &Sandbox, authorize: &str, port: u16) {
    s.write(
        &s.home.join("config.json"),
        &json!({"oauth": {
            "client_id": "cid",
            "authorize_url": authorize,
            "token_url": "https://evil.example.test/fake-config-canary/token",
            "callback_port": port
        }}),
    );
}

/// chela#50 part C. An off-host configured authorize URL is not refused up front: the pin is
/// applied where the URL would be emitted. With no browser (no display here) the flow reaches
/// the manual step, which refuses it with a fixed code and no URL on either stream.
#[test]
fn login_claude_json_off_host_url_with_manual_fallback_is_config_invalid_without_a_url() {
    let canary = "fake-config-canary";
    for target in CLAUDE_TARGETS {
        let s = Sandbox::new();
        write_oauth_config(
            &s,
            &format!("https://evil.example.test/{canary}/authorize"),
            free_port(),
        );
        let out = s.run_with(no_opener(&s, target), 10);
        login_failed_line(&out, Some("anthropic"), "config_invalid", false);
        assert_hidden(&out, &s.home);
        for stream in [&out.stdout, &out.stderr] {
            let text = String::from_utf8_lossy(stream);
            assert!(
                !text.contains(canary) && !text.contains("evil") && !text.contains("state="),
                "{target:?}: {text}"
            );
        }
        assert!(!s.home.join("credentials.json").exists());
    }
    // It got as far as the listener: with the port taken, the failure is the bind, not a
    // refusal before it.
    let s = Sandbox::new();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    write_oauth_config(&s, "https://evil.example.test/authorize", port);
    let out = s.run_with(no_opener(&s, &["login", "claude", "--json"]), 10);
    login_failed_line(&out, Some("anthropic"), "callback_unavailable", true);
}

/// An off-host configured URL with a browser that opens reaches the flow and never emits the
/// URL: the same configured issuer works in JSON mode as in text mode. A fake opener on PATH
/// records the URL it was handed; the test answers the callback with a denial for that state.
#[test]
fn login_claude_json_off_host_url_with_a_browser_reaches_the_flow() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::Stdio;

    let s = Sandbox::new();
    let port = free_port();
    write_oauth_config(&s, "https://evil.example.test/authorize", port);
    let bin = s.base.join("bin");
    fs::create_dir(&bin).unwrap();
    let seen = s.base.join("opened-url");
    for opener in ["open", "xdg-open", "www-browser"] {
        let script = bin.join(opener);
        exec_support::write_executable(
            &script,
            format!("#!/bin/sh\nprintf '%s' \"$1\" > '{}'\n", seen.display()),
        );
    }
    let path = bin.display().to_string();
    let mut cmd = s.command(&["login", "claude", "--json"]);
    cmd.env("PATH", path)
        .env("DISPLAY", ":0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut first = String::new();
    stdout.read_line(&mut first).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&first).unwrap(),
        json!({"schema":1,"event":"browser","provider":"anthropic","opened":true}),
        "reached the flow and opened the browser"
    );
    let mut url = String::new();
    for _ in 0..100 {
        url = fs::read_to_string(&seen).unwrap_or_default();
        if !url.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let state = url
        .split(['?', '&'])
        .find_map(|kv| kv.strip_prefix("state="))
        .expect("opener was handed a state")
        .to_string();
    let mut conn = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        conn,
        "GET /callback?error=access_denied&state={state} HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n"
    )
    .unwrap();
    let mut reply = Vec::new();
    let _ = conn.read_to_end(&mut reply);
    let mut rest = String::new();
    stdout.read_to_string(&mut rest).unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(3), "{rest}");
    assert_eq!(
        serde_json::from_str::<Value>(rest.trim()).unwrap(),
        json!({"schema":1,"event":"login_failed","provider":"anthropic",
               "code":"authorization_denied","retryable":true})
    );
    assert!(!rest.contains("evil") && !rest.contains(&state));
    assert!(!s.home.join("credentials.json").exists());
}

/// A configured authorize URL with a hidden or control character anywhere is refused before
/// the listener binds (the port is taken, so a bind would show as `callback_unavailable`).
#[test]
fn login_claude_json_refuses_a_hidden_character_in_the_configured_url_before_bind() {
    for url in [
        "https://platform.claude.com\u{200b}/oauth/authorize",
        "https://plat\u{200d}form.claude.com/oauth/authorize",
        "https://platform.claude.com/oauth/auth\u{ad}orize",
        "https://platform.claude.com/oauth/authorize\u{202e}",
        "https://platform.claude.com/oauth/authorize\u{0}",
        "https://platform.claude.com/oauth/authorize\u{feff}",
        "https://platform.claude.com/oauth/authorize ",
    ] {
        let s = Sandbox::new();
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        write_oauth_config(&s, url, taken.local_addr().unwrap().port());
        let out = s.run(&["login", "claude", "--json"], 10);
        login_failed_line(&out, Some("anthropic"), "config_invalid", false);
        assert!(out.stderr.is_empty(), "{url:?}");
        assert_hidden(&out, &s.home);
        assert!(!s.home.join("credentials.json").exists());
    }
}

#[test]
fn login_claude_json_with_an_unreadable_config_is_config_invalid_without_a_path() {
    let s = Sandbox::new();
    fs::write(s.home.join("config.json"), b"{ not json fake-config-canary").unwrap();
    let out = s.run(&["login", "claude", "--json"], 10);
    login_failed_line(&out, Some("anthropic"), "config_invalid", false);
    assert!(out.stderr.is_empty());
    assert_hidden(&out, &s.home);
    assert!(!String::from_utf8_lossy(&out.stdout).contains("fake-config-canary"));
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
