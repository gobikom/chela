//! Binary-level status contracts. All credentials are synthetic; provider URLs are loopback.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};

const PROVIDERS: [&str; 7] = [
    "anthropic",
    "openai",
    "zai",
    "codex",
    "grok",
    "deepseek",
    "opencode",
];
const KEY_ENVS: [&str; 8] = [
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "OPENAI_API_KEY",
    "GLM_API_KEY",
    "CHATGPT_CODEX_TOKEN",
    "GROK_SUB_TOKEN",
    "DEEPSEEK_API_KEY",
    "OPENCODE_API_KEY",
];
const BASE_ENVS: [&str; 7] = [
    "ANTHROPIC_BASE_URL",
    "OPENAI_BASE_URL",
    "GLM_BASE_URL",
    "CHATGPT_CODEX_BASE_URL",
    "GROK_SUB_BASE_URL",
    "DEEPSEEK_BASE_URL",
    "OPENCODE_BASE_URL",
];
const CLOSED_URL: &str = "http://127.0.0.1:9/status-base-canary";
const FUTURE: i64 = 4_102_444_800;

struct Sandbox {
    root: tempfile::TempDir,
    home: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        for dir in ["home", "chela-home", "cwd", "tmp"] {
            fs::create_dir(path.join(dir)).unwrap();
        }
        let home = path.join("chela-home");
        #[cfg(unix)]
        set_mode(&home, 0o700);
        Self { root, home }
    }

    fn command(&self, args: &[&str]) -> Command {
        let root = self.home.parent().unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
        cmd.args(args)
            .current_dir(root.join("cwd"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", root.join("home"))
            .env("CHELA_HOME", &self.home)
            .env("TMPDIR", root.join("tmp"))
            .env("CHELA_GROK_CLIENT_VERSION", "1.2.3")
            // chela#574: `auth status` asks this binary; it is absent unless a test writes a
            // stub (`claude_stub`), so the real `claude` never runs here.
            .env("CLAUDE_BIN", root.join("claude"));
        for name in BASE_ENVS {
            cmd.env(name, CLOSED_URL);
        }
        cmd
    }

    fn write(&self, relative: &str, value: Value) {
        let path = self.home.join(relative);
        let parent = path.parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        #[cfg(unix)]
        set_mode(parent, 0o700);
        fs::write(&path, value.to_string()).unwrap();
        #[cfg(unix)]
        set_mode(&path, 0o600);
    }

    fn device_auth(&self, provider: &str, expires: i64) {
        self.write(
            &format!("{provider}-auth/default.json"),
            json!({
                "access_token": format!("fake-{provider}-access-canary"),
                "refresh_token": format!("fake-{provider}-refresh-canary"),
                "account_id": format!("fake-{provider}-account-canary"),
                "expires_at": expires,
            }),
        );
    }

    /// A stub `claude` that runs `body` as a shell script.
    #[cfg(unix)]
    fn claude_stub(&self, body: &str) {
        let path = self.home.parent().unwrap().join("claude");
        exec_support::write_executable(&path, format!("#!/bin/sh\n{body}\n"));
    }

    fn oauth(&self) {
        self.write(
            "credentials.json",
            json!({"oauth": {
                "accessToken": "fake-anthropic-access-canary",
                "refreshToken": "fake-anthropic-refresh-canary",
                "expiresAt": FUTURE,
            }}),
        );
    }

    fn run(&self, args: &[&str], code: i32) -> Output {
        run(self.command(args), code)
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn run(mut cmd: Command, code: i32) -> Output {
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

fn object(out: &Output) -> Value {
    let text = std::str::from_utf8(&out.stdout).unwrap();
    let line = text.strip_suffix('\n').expect("stdout ends in a newline");
    assert!(
        !line.contains(['\r', '\n']),
        "expected one stdout line: {text:?}"
    );
    let value: Value = serde_json::from_str(line).expect("stdout is JSON");
    assert!(value.is_object(), "expected a JSON object: {value}");
    value
}

fn provider<'a>(value: &'a Value, name: &str) -> &'a Value {
    value["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["provider"] == name)
        .unwrap_or_else(|| panic!("missing {name} provider in {value}"))
}

fn assert_hidden(out: &Output, home: &Path, canaries: &[&str]) {
    let home = home.to_str().unwrap();
    for stream in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(stream);
        for needle in canaries.iter().copied().chain([home]) {
            assert!(
                !text.contains(needle),
                "status leaked synthetic credential material or its store path"
            );
        }
    }
}

#[test] // T1
fn status_commands_accept_supported_forms_and_reject_extras() {
    let s = Sandbox::new();
    for args in [
        &["models", "--json"][..],
        &["auth", "status", "--json"],
        &["usage", "--json"],
    ] {
        object(&s.run(args, 0));
    }
    assert!(!s.run(&["auth", "status"], 0).stdout.is_empty());
    let grok = object(&s.run(&["usage", "grok", "--json"], 3));
    assert_eq!(grok["provider"], "grok");
    assert_eq!(grok["status"], "signed_out");
    for args in [
        &["models", "--json", "extra"][..],
        &["auth"],
        &["auth", "foo"],
        &["auth", "status", "--bogus"],
        &["usage", "--json", "grok"],
        &["usage", "grok", "--json", "extra"],
    ] {
        assert!(s.run(args, 2).stdout.is_empty(), "{args:?}");
    }
}

#[test] // T2
fn models_uses_config_and_groups_the_deduplicated_fallback_chain() {
    let s = Sandbox::new();
    s.write("config.json", json!({"model": "chatgpt-codex/gpt-x"}));
    let value = object(&s.run(
        &[
            "models",
            "--fallback",
            "grok-sub/y,chatgpt-codex/gpt-x,grok-sub/y",
            "--json",
        ],
        0,
    ));
    assert_eq!(
        value,
        json!({"registry":"missing", "providers":[
            {"provider":"codex", "models":[{"model":"chatgpt-codex/gpt-x", "active":true}]},
            {"provider":"grok", "models":[{"model":"grok-sub/y", "active":false}]},
        ]})
    );
}

#[test]
fn models_pictures_resolves_aliases_and_preserves_query_keys() {
    let s = Sandbox::new();
    let registry = s.root.path().join("pictures-registry.yaml");
    fs::write(
        &registry,
        "version: 1\naliases:\n  vision: {provider: openai-codex, model: chatgpt-codex/gpt-6.2-sol, auth: subscription-oauth}\nfallbacks: {}\nplatform_defaults: {}\n",
    )
    .unwrap();
    let mut cmd = s.command(&[
        "models",
        "--pictures",
        "vision",
        "sonnet",
        "chatgpt-codex/gpt-6.1-terra",
        "gpt-6.2-sol",
        "chatgpt-codex/gpt-6.2-sol-preview",
        "agent/claude-sonnet-5",
        "unknown-model",
        "claude-unknown-model",
        "claude-sonnet-unknown",
        "claude-3-5-sonnet-20241022",
        "--json",
    ]);
    cmd.env("CHELA_MODEL_REGISTRY", &registry);
    let offline = object(&run(cmd, 0));
    assert_eq!(
        offline,
        json!({"pictures": {
            "vision": true,
            "sonnet": false,
            "chatgpt-codex/gpt-6.1-terra": true,
            "gpt-6.2-sol": false,
            "chatgpt-codex/gpt-6.2-sol-preview": false,
            "agent/claude-sonnet-5": false,
            "unknown-model": false,
            "claude-unknown-model": true,
            "claude-sonnet-unknown": true,
            "claude-3-5-sonnet-20241022": true,
        }})
    );
    s.device_auth("codex", FUTURE);
    for (name, expected) in offline["pictures"].as_object().unwrap() {
        let mut live = s.command(&[
            "--interactive",
            "--output-format",
            "stream-json",
            "--policy",
            "allow-all",
            "--model",
            name,
        ]);
        live.env("CHELA_MODEL_REGISTRY", &registry)
            .env("ANTHROPIC_API_KEY", "synthetic-anthropic-key")
            .env("OPENAI_API_KEY", "synthetic-openai-key")
            .stdin(std::process::Stdio::null());
        let output = run(live, 0);
        let start = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|event| event["type"] == "process_start")
            .unwrap_or_else(|| panic!("no process_start for {name}"));
        assert_eq!(&start["pictures"], expected, "{name}");
    }
    for args in [
        &["models", "--pictures", "--json"][..],
        &["models", "--pictures", "vision"],
        &["models", "--pictures", "--model", "vision", "--json"],
    ] {
        assert!(s.run(args, 2).stdout.is_empty(), "{args:?}");
    }
    for count in [600, 601] {
        let mut cmd = s.command(&["models", "--pictures"]);
        cmd.args(std::iter::repeat_n("unknown-model", count))
            .arg("--json");
        let out = run(cmd, if count == 600 { 0 } else { 2 });
        if count == 600 {
            assert_eq!(object(&out), json!({"pictures": {"unknown-model": false}}));
        } else {
            assert!(out.stdout.is_empty());
        }
    }
    let help = s.run(&["models", "--help"], 0);
    assert!(String::from_utf8_lossy(&help.stdout).contains("--pictures"));
}

#[test] // T2b, T2c
fn models_reports_registry_state_and_keeps_unknown_model_under_anthropic() {
    let s = Sandbox::new();
    s.write("config.json", json!({"model":"unknown-status-model"}));
    let registry = s.root.path().join("test-registry.yaml");
    for state in ["missing", "invalid"] {
        if state == "invalid" {
            fs::write(&registry, "version: [").unwrap();
        }
        let mut cmd = s.command(&["models", "--json"]);
        cmd.env("CHELA_MODEL_REGISTRY", &registry);
        assert_eq!(
            object(&run(cmd, 0)),
            json!({"registry":state, "providers":[
                {"provider":"anthropic", "models":[{"model":"unknown-status-model", "active":true}]},
            ]})
        );
    }
}

#[test] // T3, T3b, T3c
fn auth_distinguishes_signed_out_expired_and_nonempty_env() {
    let s = Sandbox::new();
    let args = ["auth", "status", "--json"];
    let signed_out: Vec<_> = PROVIDERS
        .iter()
        .map(|name| {
            json!({
                "provider": name, "signed_in":false, "source":"none",
            })
        })
        .collect();
    // chela#574: no `claude` binary: unknown, with a fixed reason.
    let signed_out: Vec<_> = signed_out
        .into_iter()
        .chain([json!({"provider":"claude_code", "signed_in":null, "source":"claude_missing"})])
        .collect();
    assert_eq!(object(&s.run(&args, 0)), json!({"providers":signed_out}));

    s.device_auth("codex", 1);
    for (key, signed_in, source) in [("", false, "none"), ("fake-openai-key", true, "env")] {
        let mut cmd = s.command(&args);
        cmd.env("OPENAI_API_KEY", key);
        let value = object(&run(cmd, 0));
        assert_eq!(
            provider(&value, "codex"),
            &json!({"provider":"codex", "signed_in":false, "source":"device_auth_expired"})
        );
        assert_eq!(
            provider(&value, "openai"),
            &json!({"provider":"openai", "signed_in":signed_in, "source":source})
        );
    }

    // chela#1429: an env credential still authenticates when the stored Anthropic login is
    // expired or unreadable; with no env the row stays oauth_expired / unknown.
    let anthropic = |s: &Sandbox, env: Option<(&str, &str)>| {
        let mut cmd = s.command(&args);
        if let Some((name, value)) = env {
            cmd.env(name, value);
        }
        provider(&object(&run(cmd, 0)), "anthropic").clone()
    };
    let expired = Sandbox::new();
    expired.write(
        "credentials.json",
        json!({"oauth": {
            "accessToken": "fake-anthropic-access-canary",
            "refreshToken": "fake-anthropic-refresh-canary",
            "expiresAt": 1,
        }}),
    );
    let broken = Sandbox::new();
    fs::write(broken.home.join("credentials.json"), "{ not json").unwrap();
    #[cfg(unix)]
    set_mode(&broken.home.join("credentials.json"), 0o600);
    let row = |signed_in: Value, source: &str| json!({"provider":"anthropic", "signed_in":signed_in, "source":source});
    assert_eq!(
        anthropic(&expired, None),
        row(json!(false), "oauth_expired")
    );
    assert_eq!(anthropic(&broken, None), row(Value::Null, "unknown"));
    for (name, value) in [
        ("ANTHROPIC_AUTH_TOKEN", "fake-auth-token"),
        ("ANTHROPIC_API_KEY", "fake-anthropic-key"),
    ] {
        for sandbox in [&expired, &broken] {
            assert_eq!(
                anthropic(sandbox, Some((name, value))),
                row(json!(true), "env"),
                "{name}"
            );
        }
        assert_eq!(
            anthropic(&expired, Some((name, ""))),
            row(json!(false), "oauth_expired")
        );
    }
}

// chela#574: the `claude_code` row is Claude Code's own `loggedIn`, and nothing else of its output.
#[cfg(unix)]
#[test]
fn auth_status_reports_claude_code_login_and_never_its_other_output() {
    let canaries = [
        "jane@example.test",
        "acme-org-canary",
        "claude-token-canary",
        "claude-stderr-canary",
    ];
    let personal = |logged_in: &str| {
        format!(
            r#"echo '{{"loggedIn":{logged_in},"email":"jane@example.test","orgName":"acme-org-canary","accessToken":"claude-token-canary"}}'; echo claude-stderr-canary >&2"#
        )
    };
    let cases = [
        (personal("true"), json!(true), "claude_cli"),
        (personal("false"), json!(false), "claude_cli"),
        (
            "echo 'claude-token-canary is not json'".to_string(),
            Value::Null,
            "claude_unparsable",
        ),
        (
            format!("{}; exit 1", personal("true")),
            Value::Null,
            "claude_error",
        ),
        (
            format!("{}; exit 1", personal("false")),
            json!(false),
            "claude_cli",
        ),
    ];
    for (body, signed_in, source) in cases {
        let s = Sandbox::new();
        s.claude_stub(&body);
        for args in [&["auth", "status", "--json"][..], &["auth", "status"]] {
            let out = run(s.command(args), 0);
            assert_hidden(&out, &s.home, &canaries);
            if args.contains(&"--json") {
                assert_eq!(
                    provider(&object(&out), "claude_code"),
                    &json!({"provider":"claude_code", "signed_in":signed_in, "source":source})
                );
            } else {
                let status = match signed_in.as_bool() {
                    Some(true) => "signed in",
                    Some(false) => "signed out",
                    None => "unknown",
                };
                let text = String::from_utf8_lossy(&out.stdout);
                assert!(
                    text.lines()
                        .any(|line| line == format!("claude_code: {status} ({source})")),
                    "{text}"
                );
            }
        }
    }
}

#[cfg(unix)]
#[test] // T3d (r1)
fn auth_and_models_do_not_repair_or_write_the_credential_directory() {
    use std::os::unix::fs::PermissionsExt;
    let s = Sandbox::new();
    s.oauth();
    set_mode(&s.home, 0o755);
    let listing = || {
        let mut files: Vec<_> = fs::read_dir(&s.home)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        files.sort();
        files
    };
    let before = listing();
    let credential = s.home.join("credentials.json");
    let contents = fs::read(&credential).unwrap();
    for args in [&["auth", "status", "--json"][..], &["models", "--json"]] {
        object(&s.run(args, 0));
        assert_eq!(
            fs::metadata(&s.home).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(listing(), before);
        assert_eq!(fs::read(&credential).unwrap(), contents);
    }
}

#[test] // T4 (r1/r2)
fn status_outputs_hide_store_and_environment_canaries() {
    let s = Sandbox::new();
    s.oauth();
    s.device_auth("codex", FUTURE);
    s.device_auth("grok", FUTURE);
    let canaries = [
        "fake-anthropic-access-canary",
        "fake-anthropic-refresh-canary",
        "fake-codex-access-canary",
        "fake-codex-refresh-canary",
        "fake-codex-account-canary",
        "fake-grok-access-canary",
        "fake-grok-refresh-canary",
        "fake-grok-account-canary",
        "fake-credential-env-canary",
        "status-base-canary",
    ];
    for args in [
        &["auth", "status"][..],
        &["auth", "status", "--json"],
        &["models", "--json"],
        &["usage", "--json"],
    ] {
        let mut cmd = s.command(args);
        for name in KEY_ENVS {
            cmd.env(name, "fake-credential-env-canary");
        }
        let out = run(cmd, 0);
        assert_hidden(&out, &s.home, &canaries);
        if args == ["usage", "--json"] {
            assert_eq!(provider(&object(&out), "grok")["status"], "error");
        }
        if args == ["auth", "status", "--json"] {
            let value = object(&out);
            for (name, source) in [
                ("anthropic", "oauth"),
                ("codex", "device_auth"),
                ("grok", "device_auth"),
            ] {
                assert_eq!(provider(&value, name)["source"], source);
                assert_eq!(provider(&value, name)["signed_in"], true);
            }
        }
    }
}

// chela#1412: a bare `--result name.json` (the resume hint's form) passes path validation in a
// private writable cwd; it used to fail with "parent not found".
#[cfg(unix)]
#[test]
fn bare_result_filename_passes_path_validation() {
    let s = Sandbox::new();
    set_mode(&s.root.path().canonicalize().unwrap().join("cwd"), 0o700);
    let out = s
        .command(&["-p", "hi", "--result", "chela-continue-abc.json"])
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!text.contains("parent not found"), "{text}");
    assert!(!text.contains("result_path"), "{text}");
}

// chela#1429: expired and malformed Anthropic stores with env credentials leak nothing.
#[test]
fn status_outputs_hide_canaries_for_expired_and_malformed_stores() {
    let canaries = [
        "fake-anthropic-access-canary",
        "fake-anthropic-refresh-canary",
        "fake-credential-env-canary",
    ];
    let expired = Sandbox::new();
    expired.write(
        "credentials.json",
        json!({"oauth": {
            "accessToken": "fake-anthropic-access-canary",
            "refreshToken": "fake-anthropic-refresh-canary",
            "expiresAt": 1,
        }}),
    );
    let malformed = Sandbox::new();
    let path = malformed.home.join("credentials.json");
    fs::write(
        &path,
        "{ fake-anthropic-access-canary fake-anthropic-refresh-canary",
    )
    .unwrap();
    #[cfg(unix)]
    set_mode(&path, 0o600);
    for s in [&expired, &malformed] {
        for args in [&["auth", "status"][..], &["auth", "status", "--json"]] {
            let mut cmd = s.command(args);
            for name in KEY_ENVS {
                cmd.env(name, "fake-credential-env-canary");
            }
            let out = run(cmd, 0);
            assert_hidden(&out, &s.home, &canaries);
            if args.contains(&"--json") {
                let value = object(&out);
                assert_eq!(provider(&value, "anthropic")["source"], "env");
            }
        }
    }
}

// chela#1429: a non-UTF-8 Anthropic token is unreadable at startup, so status must not say env.
#[cfg(unix)]
#[test]
fn auth_status_treats_a_non_utf8_anthropic_token_as_absent() {
    use std::os::unix::ffi::OsStrExt;
    let s = Sandbox::new();
    let mut cmd = s.command(&["auth", "status", "--json"]);
    cmd.env(
        "ANTHROPIC_AUTH_TOKEN",
        std::ffi::OsStr::from_bytes(&[0xff, 0xfe, 0x41]),
    );
    let out = run(cmd, 0);
    assert_eq!(
        provider(&object(&out), "anthropic"),
        &json!({"provider":"anthropic", "signed_in":false, "source":"none"})
    );
}

#[cfg(unix)]
#[test] // T6
fn one_shot_process_start_names_its_provider() {
    let s = Sandbox::new();
    s.write("config.json", json!({"max_retries":0}));
    let out = s
        .command(&[
            "-p",
            "hi",
            "--model",
            "claude-opus-5",
            "--output-format",
            "stream-json",
            "--policy",
            "allow-all",
        ])
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .output()
        .expect("run chela");
    assert!(
        !out.status.success(),
        "the loopback provider is unreachable"
    );
    let stdout = std::str::from_utf8(&out.stdout).unwrap();
    let start = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("stream-json event"))
        .find(|event| event["type"] == "process_start")
        .unwrap_or_else(|| {
            panic!(
                "missing process_start: {stdout}\n{}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
    assert_eq!(start["model"], "claude-opus-5");
    assert_eq!(start["provider"], "anthropic");
}

#[test] // T7
fn signed_out_usage_lists_all_providers_without_connecting() {
    let s = Sandbox::new();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut cmd = s.command(&["usage", "--json"]);
    cmd.env(
        "GROK_SUB_BASE_URL",
        format!("http://{}/v1/responses", listener.local_addr().unwrap()),
    );
    let out = run(cmd, 0);
    let value = object(&out);
    let expected: Vec<_> = PROVIDERS
        .iter()
        .map(|&name| {
            json!({
                "provider":name, "status":if name == "grok" { "signed_out" } else { "unsupported" },
            })
        })
        .collect();
    assert_eq!(value["providers"].as_array().unwrap().len(), expected.len());
    for row in expected {
        assert_eq!(provider(&value, row["provider"].as_str().unwrap()), &row);
    }
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        listener
            .accept()
            .expect_err("signed-out usage must not connect")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test] // T7b
fn signed_in_usage_network_error_is_a_fixed_enum_not_display_text() {
    let s = Sandbox::new();
    s.device_auth("grok", FUTURE);
    let expected = json!({"provider":"grok", "status":"error", "error_kind":"network"});
    for (args, code) in [
        (&["usage", "--json"][..], 0),
        (&["usage", "grok", "--json"][..], 1),
    ] {
        let out = s.run(args, code);
        assert_hidden(
            &out,
            &s.home,
            &[
                "fake-grok-access-canary",
                "fake-grok-refresh-canary",
                "fake-grok-account-canary",
                "status-base-canary",
            ],
        );
        let value = object(&out);
        if code == 0 {
            assert_eq!(provider(&value, "grok"), &expected);
        } else {
            assert_eq!(value, expected);
        }
    }
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
