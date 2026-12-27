#![cfg(unix)]

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

fn streams(home: &Path, args: &[&str], code: i32) -> (String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_chela"))
        .env("CHELA_HOME", home)
        .env("NO_PROXY", "127.0.0.1")
        .env_remove("no_proxy")
        .arg("mcp")
        .args(args)
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    for stream in [&stdout, &stderr] {
        assert!(
            !stream.contains("CANARY-") && !stream.contains("SYNTHETIC_CANARY"),
            "mcp {} exposed a secret canary",
            args[0]
        );
    }
    assert_eq!(output.status.code(), Some(code), "{stdout}{stderr}");
    (stdout, stderr)
}

fn cli(home: &Path, args: &[&str], code: i32) -> String {
    let (stdout, stderr) = streams(home, args, code);
    stdout + &stderr
}

fn cli_json(home: &Path, args: &[&str], code: i32) -> Value {
    let (stdout, _) = streams(home, args, code);
    assert_eq!(stdout.lines().count(), 1, "{stdout:?}");
    serde_json::from_str(&stdout).unwrap_or_else(|err| panic!("{args:?}: {err}: {stdout:?}"))
}

fn config(home: &Path, servers: Value) {
    fs::write(
        home.join("config.json"),
        json!({"mcp_servers": servers}).to_string(),
    )
    .unwrap();
}

fn backup_count(home: &Path) -> usize {
    fs::read_dir(home)
        .unwrap()
        .map(Result::unwrap)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("config.json.bak-")
        })
        .count()
}

#[test]
fn round_trip_preserves_values_and_hides_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let path = home.join("config.json");
    let original = json!({"unknown":{"nested":[1,2]},"mcp_servers":{"keep":{"url":"https://example.test/secret-path?q=hidden","auth_token":"CANARY-TOK-929","env":{"Z":"CANARY-ENV-929","A":"CANARY-ENV-929"},"future":42}}});
    fs::write(&path, original.to_string()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    let add = cli(
        home,
        &["add", "new", "--command", "sh", "--arg", "--help"],
        0,
    );
    assert!(add.contains("running sessions are unaffected"));
    let listed = cli(home, &["list"], 0);
    assert!(listed.contains("new stdio sh args=1") && listed.contains("auth_token=set env=[A,Z]"));
    assert!(!listed.contains("--help"));
    assert!(!listed.contains("secret-path") && !listed.contains("hidden"));
    cli(
        home,
        &["add", "new", "--url", "https://example.test", "--replace"],
        0,
    );
    let after: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        after["mcp_servers"]["new"],
        json!({"url":"https://example.test"})
    );
    cli(home, &["remove", "new"], 0);
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
        original
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let backups: Vec<_> = fs::read_dir(home)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("config.json.bak-")
        })
        .collect();
    assert_eq!(backups.len(), 3);
    assert!(backups
        .iter()
        .all(|e| e.metadata().unwrap().permissions().mode() & 0o777 == 0o600));
    assert!(!home.join("logs").exists());
}

#[test]
fn diagnostics_identify_bad_input_without_echoing_values() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let path = home.join("config.json");
    let original = b"{}";
    fs::write(&path, original).unwrap();
    let secret = "CANARY-TOK-929";
    let bad_url = "invalid value for --url: expected http(s) URL";
    let duplicate = "--command given more than once";
    let unknown = "unknown option (argument 3)";
    for (flags, expected) in [
        (&["--url", secret][..], bad_url),
        (&["--command", "sh", "--command", secret][..], duplicate),
        (&["--url"][..], bad_url),
        (&["--command", "sh", secret][..], unknown),
    ] {
        assert!(cli(home, &[&["add", "srv"][..], flags].concat(), 2).contains(expected));
    }
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(fs::read_dir(home).unwrap().count(), 1);
    for (json, expected) in [
        ("{\n  CANARY-TOK-929\n}", "invalid JSON at line 2, column 3"),
        (
            r#"{"mcp_servers":{"srv":{"command":"sh","timeout_secs":"CANARY-ENV-929"}}}"#,
            "rejected by loader: invalid field mcp_servers.srv.timeout_secs",
        ),
    ] {
        fs::write(&path, json).unwrap();
        assert!(cli(home, &["list"], 2).contains(expected));
    }
}

#[test]
fn invalid_inputs_leave_original_bytes_and_no_backup() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let path = home.join("config.json");
    let original = br#"{ "mcp_servers": {"taken":{"command":"sh"}} }"#;
    fs::write(&path, original).unwrap();
    for args in [
        vec!["a b", "--command", "sh"],
        vec!["a/b", "--command", "sh"],
        vec!["", "--command", "sh"],
        vec!["a", "--command", "sh", "--url", "https://example.test"],
        vec!["a"],
        vec!["a", "--url", "ftp://example.test"],
        vec!["a", "--command", "sh", "--timeout-secs", "0"],
        vec!["a", "--command", "sh", "--timeout-secs", "x"],
        vec!["a", "--command", "sh", "--autoload", "yes"],
        vec!["taken", "--command", "sh"],
        vec![
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--command",
            "sh",
        ],
    ] {
        cli(home, &[&["add"][..], &args].concat(), 2);
    }
    assert_eq!(fs::read(&path).unwrap(), original);
    assert!(!fs::read_dir(home)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().contains(".bak-")));
}

#[test]
fn config_path_errors_distinguish_symlink_directory_and_open_failure() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let link = root.join("link");
    let directory = root.join("directory");
    let file = root.join("file");
    fs::create_dir(&link).unwrap();
    std::os::unix::fs::symlink("missing", link.join("config.json")).unwrap();
    fs::create_dir_all(directory.join("config.json")).unwrap();
    fs::write(&file, b"{}").unwrap();
    let symlink = "config.json is a symlink; chela mcp does not follow it";
    let add = &["add", "srv", "--command", "sh"][..];
    let list = &["list"][..];
    let open = "config.json: cannot open: NotADirectory";
    for (home, args, expected) in [
        (&link, list, symlink),
        (&link, &["remove", "srv"][..], symlink),
        (&link, add, symlink),
        (&directory, list, "config.json: not a regular file"),
        (&file, list, open),
        (&file, add, "nothing written"),
    ] {
        assert!(cli(home, args, 3).contains(expected));
    }
    assert_eq!(fs::read(file).unwrap(), b"{}");
}

#[test]
fn missing_config_and_first_add() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let path = home.join("config.json");
    assert!(cli(home, &["list"], 0).contains("no MCP servers configured"));
    cli(home, &["remove", "absent"], 2);
    cli(home, &["add", "valid", "--command", "sh"], 0);
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::write(path, r#"{"mcp_servers":{"bad":{"url":"CANARY-TOK-929"}}}"#).unwrap();
    let text = cli(home, &["list"], 0);
    assert!(text.contains("bad http <invalid URL>"));
    assert!(text.contains("warning: server bad: url is not http(s)"));
}

#[test]
fn check_reports_sorted_offline_results() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    assert_eq!(cli(home, &["check"], 0).trim(), "no MCP servers configured");
    let path = home.join("config.json");
    let executable = home.join("executable");
    let ordinary = home.join("ordinary");
    exec_support::write_executable_mode(&executable, "not an executable image", 0o700);
    fs::write(&ordinary, b"").unwrap();
    let entries = json!({"mcp_servers": {
        "a-abs": {"command": executable}, "b-path": {"command": "sh"},
        "c-missing": {"command": home.join("missing")}, "d-mode": {"command": ordinary},
        "e-url": {"url": "CANARY-TOK-929"}, "f-http": {"url": "https://example.test"}
    }})
    .to_string();
    fs::write(&path, &entries).unwrap();
    let text = cli(home, &["check"], 1);
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 6);
    assert_eq!(&lines[..2], ["a-abs: ok", "b-path: ok"]);
    assert!(lines[2].starts_with("c-missing: error: cannot check command: NotFound"));
    assert_eq!(
        &lines[3..],
        [
            "d-mode: error: command is not a regular executable file",
            "e-url: error: url is not http(s)",
            "f-http: ok"
        ]
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), entries);
    fs::write(path, "{").unwrap();
    assert!(cli(home, &["check"], 2).contains("config.json: invalid JSON"));
}

#[test]
fn token_file_and_dash_prefix_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let config = home.join("config.json");
    let token = home.join("token");
    let path = token.to_str().unwrap();
    let add = [
        "add",
        "remote",
        "--url",
        "https://example.test",
        "--auth-token-file",
        path,
    ];
    fs::write(&config, b"{}").unwrap();
    assert!(cli(home, &add, 2).contains(&format!("--auth-token-file {path}: not found")));
    std::os::unix::fs::symlink("missing", &token).unwrap();
    assert!(cli(home, &add, 2).contains("symlink (not followed)"));
    fs::remove_file(&token).unwrap();
    fs::create_dir(&token).unwrap();
    assert!(cli(home, &add, 2).contains("not a regular file"));
    fs::remove_dir(&token).unwrap();
    for (bytes, cause) in [
        (&[b'x'; 8193][..], "larger than 8 KiB"),
        (&[0xff][..], "not UTF-8"),
        (&b"\n"[..], "empty"),
    ] {
        fs::write(&token, bytes).unwrap();
        assert!(cli(home, &add, 2).contains(&format!("--auth-token-file {path}: {cause}")));
    }
    fs::set_permissions(&token, fs::Permissions::from_mode(0o000)).unwrap();
    // Root can open mode-000 files; the normal-user suite exercises actual EACCES.
    if fs::File::open(&token).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied) {
        assert!(cli(home, &add, 2).contains("permission denied"));
    }
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(cli(
        home,
        &[
            "add",
            "remote",
            "--url",
            "https://example.test",
            "--auth-token-file",
            home.join("token/child").to_str().unwrap()
        ],
        2
    )
    .contains("cannot read: NotADirectory"));
    for (flag, expected) in [
        ("--command", "non-empty command"),
        ("--url", "http(s) URL"),
        ("--auth-token-file", "non-empty file path"),
    ] {
        assert!(cli(home, &["add", "remote", flag, "-CANARY-TOK-929"], 2)
            .contains(&format!("invalid value for {flag}: expected {expected}")));
    }
    fs::write(&token, "CANARY-TOK-929\r\n").unwrap();
    assert!(cli(
        home,
        &[
            "add",
            "remote",
            "--command",
            "sh",
            "--auth-token-file",
            path
        ],
        2
    )
    .contains("--auth-token-file requires --url"));
    assert_eq!(fs::read(&config).unwrap(), b"{}");
    assert_eq!(fs::read_dir(home).unwrap().count(), 2);
    cli(home, &add, 0);
    let value: Value = serde_json::from_slice(&fs::read(config).unwrap()).unwrap();
    assert_eq!(
        value["mcp_servers"]["remote"]["auth_token"],
        "CANARY-TOK-929"
    );
    assert!(cli(home, &["list"], 0).contains("auth_token=set"));
    assert_eq!(cli(home, &["check"], 0).trim(), "remote: ok");
    assert!(cli(home, &add, 2).contains("server already exists"));
    assert!(!home.join("logs").exists());
}

#[test]
fn management_commands_parse_only_their_documented_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    config(home, json!({"x": {"command": "/usr/bin/true"}}));
    cli_json(home, &["list", "--json"], 0);
    cli(home, &["enable", "x"], 0);
    cli(home, &["disable", "x"], 0);
    cli(home, &["test", "missing"], 1);
    cli_json(home, &["test", "missing", "--json"], 1);
    for args in [
        &["test"][..],
        &["enable", "a", "b"],
        &["list", "--json", "extra"],
        &["disable", "--json", "x"],
        &["test", "missing", "--json", "extra"],
    ] {
        let (stdout, _) = streams(home, args, 2);
        assert!(stdout.is_empty());
    }
}

#[test]
fn list_json_round_trips_sorted_servers_with_stable_fields() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    assert_eq!(
        cli_json(home, &["list", "--json"], 0),
        json!({"servers": []})
    );
    cli(
        home,
        &["add", "z-http", "--url", "https://example.test/path"],
        0,
    );
    cli(
        home,
        &[
            "add",
            "a-stdio",
            "--command",
            "/usr/bin/true",
            "--timeout-secs",
            "4",
        ],
        0,
    );
    assert_eq!(
        cli_json(home, &["list", "--json"], 0),
        json!({"servers": [
            {"name":"a-stdio", "valid":true, "transport":"stdio", "target":"true", "enabled":true,
             "auth_token":false, "env_keys":[], "invalid_env_keys":0, "timeout_secs":4},
            {"name":"z-http", "valid":true, "transport":"http", "target":"https://example.test", "enabled":true,
             "auth_token":false, "env_keys":[], "invalid_env_keys":0, "timeout_secs":null}
        ]})
    );
}

#[test]
fn list_text_and_json_emit_only_public_labels() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    config(
        home,
        json!({
            "a-stdio": {"command":"/tmp/CANARY-DIR-1333/srv", "args":["--key", "CANARY-ARG-1333"],
                "cwd":"/tmp/CANARY-CWD-1333", "env":{"Z":"CANARY-ENV-1333", "A":"CANARY-ENV-1333",
                "TOKEN=SYNTHETIC_CANARY":"hidden"}, "auth_token":"CANARY-TOK-1333"},
            "b-http": {"url":"https://CANARY-USER:CANARY-PW@h.example/CANARY-PATH?k=CANARY-Q#CANARY-FRAG"},
            "c CANARY-NAME": {"command":"/usr/bin/true"},
            "d-command": {"command":"/x/y/sk-CANARY-CMD?bad"},
            "e-url": {"url":"CANARY-BAD-URL"}
        }),
    );
    let text = cli(home, &["list"], 0);
    assert!(text.contains("a-stdio stdio srv args=2"));
    assert!(text.contains("auth_token=set env=[A,Z] (+1 invalid)"));
    assert!(text.contains("b-http http https://h.example"));
    assert!(text.contains("<server> stdio"));
    assert!(text.contains("d-command stdio <command>"));
    assert!(!text.contains("--key"));

    let result = cli_json(home, &["list", "--json"], 0);
    let rows = result["servers"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    assert_eq!(
        rows[0],
        json!({"name":"a-stdio", "valid":true, "transport":"stdio", "target":"srv",
        "enabled":true, "auth_token":true, "env_keys":["A", "Z"], "invalid_env_keys":1,
        "timeout_secs":null})
    );
    assert_eq!(rows[1]["target"], "https://h.example");
    assert_eq!(rows[2]["name"], Value::Null);
    assert_eq!(rows[2]["valid"], false);
    for row in &rows[3..] {
        assert_eq!(row.get("target"), Some(&Value::Null));
    }
}

#[test]
fn list_show_paths_adds_the_stored_command_only_for_stdio_json_rows() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    config(
        home,
        json!({
            "a-stdio": {"command":"/opt/tools/bin/srv", "args":["--key", "CANARY-ARG-381"],
                "cwd":"/tmp/CANARY-CWD-381", "env":{"A":"CANARY-ENV-381"}, "auth_token":"CANARY-TOK-381"},
            "b-http": {"url":"https://h.example/p?k=1", "auth_token":"CANARY-TOK-381"}
        }),
    );
    let plain = cli(home, &["list", "--json"], 0);
    assert!(!plain.contains("/opt/tools"), "{plain}");
    assert!(!cli(home, &["list"], 0).contains("/opt/tools"));
    let paths = cli_json(home, &["list", "--json", "--show-paths"], 0);
    let swapped = cli_json(home, &["list", "--show-paths", "--json"], 0);
    assert_eq!(paths, swapped);
    let rows = paths["servers"].as_array().unwrap();
    assert_eq!(
        rows[0],
        json!({"name":"a-stdio", "valid":true, "transport":"stdio", "target":"srv",
        "command":"/opt/tools/bin/srv", "enabled":true, "auth_token":true, "env_keys":["A"],
        "invalid_env_keys":0, "timeout_secs":null})
    );
    assert!(rows[1].get("command").is_none(), "{}", rows[1]);
    let mut stripped = paths.clone();
    stripped["servers"][0]
        .as_object_mut()
        .unwrap()
        .remove("command");
    assert_eq!(
        stripped,
        serde_json::from_str::<Value>(plain.trim()).unwrap()
    );
}

#[test]
fn list_show_paths_requires_json_and_is_not_repeatable() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    config(home, json!({"x": {"command": "/usr/bin/true"}}));
    let twice = "--show-paths given more than once";
    for (args, reason) in [
        (
            &["list", "--show-paths"][..],
            "--show-paths requires --json",
        ),
        (&["list", "--show-paths", "--show-paths"], twice),
        (&["list", "--json", "--show-paths", "--show-paths"], twice),
        (
            &["list", "--json", "--json", "--show-paths"],
            "--json given more than once",
        ),
        (
            &["list", "--json", "--show-paths", "extra"],
            "Usage: chela mcp list",
        ),
    ] {
        let (stdout, stderr) = streams(home, args, 2);
        assert!(stdout.is_empty(), "{args:?}");
        assert!(stderr.contains(reason), "{args:?}: {stderr}");
    }
}

#[test]
fn toggles_persist_autoload_without_rewriting_on_noop() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let path = home.join("config.json");
    config(
        home,
        json!({"x": {"command":"/usr/bin/true", "future":42, "env":{"A":"CANARY-TOGGLE"}}}),
    );
    assert_eq!(cli(home, &["disable", "x"], 0).trim(), "disabled x");
    let disabled = fs::read(&path).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&disabled).unwrap()["mcp_servers"]["x"],
        json!({"command":"/usr/bin/true", "future":42, "env":{"A":"CANARY-TOGGLE"}, "autoload":false})
    );
    assert_eq!(
        cli_json(home, &["list", "--json"], 0)["servers"][0]["enabled"],
        false
    );
    assert_eq!(backup_count(home), 1);
    assert_eq!(
        cli_json(home, &["disable", "x", "--json"], 0),
        json!({"name":"x", "enabled":false, "changed":false})
    );
    assert_eq!(fs::read(&path).unwrap(), disabled);
    assert_eq!(backup_count(home), 1);
    assert_eq!(
        cli_json(home, &["enable", "x", "--json"], 0),
        json!({"name":"x", "enabled":true, "changed":true})
    );
    assert_eq!(
        cli_json(home, &["list", "--json"], 0)["servers"][0]["enabled"],
        true
    );
    assert_eq!(backup_count(home), 2);
}

#[test]
fn unknown_toggle_leaves_config_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let original = b"{ \"mcp_servers\": {} }\n";
    let path = home.join("config.json");
    fs::write(&path, original).unwrap();
    for action in ["enable", "disable"] {
        assert!(cli(home, &[action, "nosuch"], 1).contains("error: unknown server"));
    }
    assert_eq!(fs::read(path).unwrap(), original);
    assert_eq!(backup_count(home), 0);
}

#[test]
fn add_env_file_preserves_values_without_echoing_them() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let env = home.join("env");
    fs::write(
        &env,
        "# CANARY-COMMENT\r\n\r\nA=CANARY-ENV-2\r\nB=x=y\r\n_C=  CANARY-SPACES  \r\nEMPTY=\r\n",
    )
    .unwrap();
    let (stdout, stderr) = streams(
        home,
        &[
            "add",
            "s",
            "--command",
            "/usr/bin/true",
            "--env-file",
            env.to_str().unwrap(),
        ],
        0,
    );
    assert_eq!(stdout.trim_end(), "added s");
    assert!(stderr.is_empty());
    assert!(!stdout.contains("x=y") && !stderr.contains("x=y"));
    let value: Value =
        serde_json::from_slice(&fs::read(home.join("config.json")).unwrap()).unwrap();
    assert_eq!(
        value["mcp_servers"]["s"]["env"],
        json!({"A":"CANARY-ENV-2", "B":"x=y", "_C":"  CANARY-SPACES  ", "EMPTY":""})
    );
}

#[test]
fn bad_env_files_fail_without_disclosing_contents_or_editing_config() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let path = home.join("config.json");
    let original = b"{ \"mcp_servers\": {} }\n";
    fs::write(&path, original).unwrap();
    let env = home.join("CANARY-ENV-FILE");
    let args = [
        "add",
        "s",
        "--command",
        "/usr/bin/true",
        "--env-file",
        env.to_str().unwrap(),
    ];
    let check_unchanged = || {
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(backup_count(home), 0);
    };
    // Missing and symlink inputs are deterministic even when the test runs as root.
    assert!(cli(home, &args, 1).contains("error: cannot read --env-file"));
    check_unchanged();
    let real = home.join("real-env");
    fs::write(&real, "A=CANARY-SYMLINK").unwrap();
    std::os::unix::fs::symlink(real, &env).unwrap();
    assert!(cli(home, &args, 1).contains("error: cannot read --env-file"));
    check_unchanged();
    fs::remove_file(&env).unwrap();
    fs::create_dir(&env).unwrap();
    assert!(cli(home, &args, 1).contains("error: cannot read --env-file"));
    check_unchanged();
    fs::remove_dir(&env).unwrap();
    for contents in [
        "# comment\nCANARY-MISSING-EQUALS\n",
        "A=first\nA=CANARY-DUPLICATE\n",
        "\n1A=CANARY-INVALID-KEY\n",
    ] {
        fs::write(&env, contents).unwrap();
        assert!(cli(home, &args, 1).contains("line 2"));
        check_unchanged();
    }
}

fn probe(home: &Path, name: &str, status: &str, tools: Option<usize>) {
    let result = cli_json(home, &["test", name, "--json"], i32::from(status != "ok"));
    assert_eq!(result["name"], name);
    assert_eq!(result["status"], status);
    assert_eq!(result.get("tool_count"), Some(&json!(tools)));
    assert!(result["elapsed_ms"].is_u64(), "{result}");
    assert_eq!(result.as_object().unwrap().len(), 4);
}

#[test]
fn probe_missing_and_invalid_config_have_fixed_statuses() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    probe(home, "nosuch", "not_found", None);
    fs::write(home.join("config.json"), "{ CANARY-BROKEN-CONFIG").unwrap();
    probe(home, "x", "invalid_config", None);
}

#[test]
fn probe_missing_command_reports_spawn_failed() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    config(
        home,
        json!({"x": {"command":home.join("CANARY-MISSING-DIR/server")}}),
    );
    probe(home, "x", "spawn_failed", None);
    assert_eq!(cli(home, &["test", "x"], 1).trim(), "x: spawn_failed");
}

#[test]
fn probe_honors_configured_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    // Wait for EOF without replying or spawning a descendant that could keep a pipe open.
    config(
        home,
        json!({"x": {"command":"/bin/sh", "args":["-c", "while IFS= read -r line; do :; done"], "timeout_secs":1}}),
    );
    let start = Instant::now();
    probe(home, "x", "timeout", None);
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "elapsed: {:?}",
        start.elapsed()
    );
}

#[test]
fn probe_closed_loopback_port_reports_io_error() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    config(
        home,
        json!({"x": {"url":format!("http://{addr}/CANARY-HTTP-PATH"), "timeout_secs":2}}),
    );
    drop(listener);
    probe(home, "x", "io_error", None);
}

// The fixture uses only POSIX sh and newline-delimited JSON-RPC. Echo request IDs
// from the compact client messages so the fixture need not know their sequence.
const STDIO_SERVER: &str = r#"
mode=$1
while IFS= read -r line; do
    id=${line#*'"id":'}
    id=${id%%[!0-9]*}
    case $line in
        *'"method":"initialize"'*)
            case $mode in
                error)
                    printf '%s\n' 'CANARY-SERR' >&2
                    printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32603,"message":"CANARY-ERR"}}\n' "$id"
                    continue ;;
                noisy)
                    printf '%s\n' 'CANARY-RAW' '{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"CANARY-NOTE"}}' ;;
            esac
            printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}}\n' "$id" ;;
        *'"method":"tools/list"'*)
            printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"one","inputSchema":{"type":"object"}},{"name":"two","inputSchema":{"type":"object"}}]}}\n' "$id" ;;
        *'"method":"shutdown"'*) exit 0 ;;
    esac
 done
"#;

fn fake_server(home: &Path, mode: &str) {
    let script = home.join("fixture.sh");
    fs::write(&script, STDIO_SERVER).unwrap();
    config(
        home,
        json!({"x": {"command":"/bin/sh", "args":[json!(script), json!(mode)],
        "timeout_secs":2, "autoload":false}}),
    );
}

#[test]
fn probe_protocol_error_does_not_leak_server_stderr_or_error_text() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    fake_server(home, "error");
    probe(home, "x", "protocol_error", None);
    assert_eq!(cli(home, &["test", "x"], 1).trim(), "x: protocol_error");
}

#[test]
fn probe_suppresses_malformed_lines_and_notifications() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    fake_server(home, "noisy");
    probe(home, "x", "ok", Some(2));
}

#[test]
fn probe_counts_tools_even_for_disabled_servers() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    fake_server(home, "quiet");
    probe(home, "x", "ok", Some(2));
    assert_eq!(cli(home, &["test", "x"], 0).trim(), "x: ok (2 tools)");
}

fn file_id(path: &Path) -> String {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(path).unwrap();
    format!("{}:{}", meta.dev(), meta.ino())
}

#[test]
fn expected_file_identity_is_enforced_on_the_descriptor_read() {
    let dir = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(dir.path()).unwrap();
    let token = home.join("token");
    let envfile = home.join("env");
    fs::write(&token, "CANARY-TOK\n").unwrap();
    fs::write(&envfile, "A=CANARY-ENV\n").unwrap();
    let (tok, env) = (token.to_str().unwrap(), envfile.to_str().unwrap());
    let (tid, eid) = (file_id(&token), file_id(&envfile));
    let remote = |id: &str, path: &str, code| {
        let args = [
            "add",
            "r",
            "--url",
            "https://example.test",
            "--auth-token-file",
            path,
        ];
        cli(
            &home,
            &[&args[..], &["--auth-token-file-id", id, "--replace"]].concat(),
            code,
        )
    };
    remote(&tid, tok, 0);
    assert!(fs::read_to_string(home.join("config.json"))
        .unwrap()
        .contains("CANARY-TOK"));
    let before = fs::read(home.join("config.json")).unwrap();
    // Wrong inode, another file's identity and malformed ids are refused.
    assert!(remote("1:1", tok, 2).contains("file identity mismatch"));
    assert!(remote(&eid, tok, 2).contains("file identity mismatch"));
    for bad in [
        "x",
        "1",
        "1:",
        ":1",
        "-1:2",
        "1:2:3",
        "99999999999999999999:1",
        "1:99999999999999999999",
    ] {
        assert!(remote(bad, tok, 2).contains("<dev>:<ino>"), "{bad}");
    }
    // A replaced file (same path, new inode) is refused.
    // The replacement exists while the original inode is still allocated, then is renamed over it.
    let other = home.join("other");
    fs::write(&other, "CANARY-OTHER\n").unwrap();
    fs::rename(&other, &token).unwrap();
    assert!(remote(&tid, tok, 2).contains("file identity mismatch"));
    // Non-regular files are refused even when the identity matches.
    let sub = home.join("dir");
    fs::create_dir(&sub).unwrap();
    assert!(remote(&file_id(&sub), sub.to_str().unwrap(), 2).contains("not a regular file"));
    // A symlinked parent component and a symlinked last component are refused.
    let link = home.join("link");
    std::os::unix::fs::symlink(&home, &link).unwrap();
    let via = link.join("token");
    let tid = file_id(&token);
    assert!(remote(&tid, via.to_str().unwrap(), 2).contains("symlink in path"));
    let last = home.join("last");
    std::os::unix::fs::symlink(&token, &last).unwrap();
    assert!(remote(&tid, last.to_str().unwrap(), 2).contains("symlink in path"));
    // Trailing `/` and `/.`, `..`, and a socket are refused, not normalised into the file.
    fs::create_dir(home.join("sub")).unwrap();
    for (spelled, why) in [
        (format!("{tok}/"), "must name a file"),
        (format!("{tok}/."), "must name a file"),
        (
            format!("{}/sub/../token", home.display()),
            "must not contain ..",
        ),
    ] {
        assert!(remote(&tid, &spelled, 2).contains(why), "{spelled}");
    }
    let socket = home.join("sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    assert!(remote(&file_id(&socket), socket.to_str().unwrap(), 2).contains("not a regular file"));
    assert_eq!(fs::read(home.join("config.json")).unwrap(), before);
    // The id flag needs its file flag; without an id behaviour is unchanged.
    let lone = [
        "add",
        "r",
        "--url",
        "https://example.test",
        "--auth-token-file-id",
        &tid,
    ];
    assert!(cli(&home, &lone, 2).contains("requires"));
    let plain = [
        "add",
        "r",
        "--url",
        "https://example.test",
        "--auth-token-file",
    ];
    cli(
        &home,
        &[&plain[..], &[via.to_str().unwrap(), "--replace"]].concat(),
        0,
    );
    // --env-file-id: match, mismatch, symlinked parent.
    let env_add = |id: &str, path: &str, code| {
        let args = ["add", "s", "--command", "/usr/bin/true", "--env-file", path];
        cli(
            &home,
            &[&args[..], &["--env-file-id", id, "--replace"]].concat(),
            code,
        )
    };
    env_add(&eid, env, 0);
    assert!(env_add("1:1", env, 2).contains("file identity mismatch"));
    assert!(env_add(&eid, link.join("env").to_str().unwrap(), 2).contains("symlink in path"));
}

#[test]
fn file_identity_refusals_name_the_cause_and_never_leak_the_secret() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(dir.path()).unwrap();
    let token = home.join("token");
    let envfile = home.join("env");
    fs::write(&token, "CANARY-TOK\n").unwrap();
    fs::write(&envfile, "A=CANARY-ENV\n").unwrap();
    let (tid, eid) = (file_id(&token), file_id(&envfile));
    let tok_add = |id: &str, path: &Path, code| {
        let p = path.to_str().unwrap();
        let args = [
            "add",
            "r",
            "--url",
            "https://example.test",
            "--auth-token-file",
            p,
        ];
        cli(
            &home,
            &[&args[..], &["--auth-token-file-id", id, "--replace"]].concat(),
            code,
        )
    };
    let env_add = |id: &str, path: &Path, code| {
        let p = path.to_str().unwrap();
        let args = ["add", "s", "--command", "/usr/bin/true", "--env-file", p];
        cli(
            &home,
            &[&args[..], &["--env-file-id", id, "--replace"]].concat(),
            code,
        )
    };
    // A hardlink is the same inode: accepted.
    let hard = home.join("hard");
    fs::hard_link(&token, &hard).unwrap();
    tok_add(&tid, &hard, 0);
    // A regular file used as a directory component is refused.
    assert!(tok_add(&tid, &hard.join("x"), 2).contains("cannot read"));
    // A FIFO is refused without blocking, for both flags.
    let fifo = home.join("fifo");
    assert!(std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let fid = file_id(&fifo);
    assert!(tok_add(&fid, &fifo, 2).contains("not a regular file"));
    assert!(env_add(&fid, &fifo, 2).contains("not a regular file"));
    // A token file over 8 KiB is refused with the id flag.
    let big = home.join("big");
    fs::write(&big, "CANARY-BIG".repeat(1000)).unwrap();
    let out = tok_add(&file_id(&big), &big, 2);
    assert!(out.contains("larger than 8 KiB"));
    assert!(!out.contains("CANARY"), "{out}");
    // Unreadable files exit 2 with a cause for both flags (root ignores modes).
    if unsafe { libc::geteuid() } != 0 {
        for f in [&token, &envfile] {
            fs::set_permissions(f, fs::Permissions::from_mode(0o000)).unwrap();
        }
        let out = tok_add(&tid, &token, 2);
        assert!(out.contains("permission denied"), "{out}");
        assert!(!out.contains("CANARY"), "{out}");
        let out = env_add(&eid, &envfile, 2);
        assert!(out.contains("permission denied"), "{out}");
        assert!(!out.contains("CANARY"), "{out}");
    }
    // A missing env file with the id flag also exits 2.
    assert!(env_add(&eid, &home.join("gone"), 2).contains("not found"));
    // Mismatch refusals do not echo contents.
    fs::set_permissions(&envfile, fs::Permissions::from_mode(0o600)).unwrap();
    let out = env_add("1:1", &envfile, 2);
    assert!(out.contains("file identity mismatch"));
    assert!(!out.contains("CANARY"), "{out}");
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}

// chela#372: what `chela mcp test` leaves behind. A server leaves a descendant that ignores
// SIGTERM; the assertions look at that descendant before anything kills it, and the cleanup
// guard runs only after them, so a command that leaves it alive fails the test.
const LEAKY_SERVER: &str = r#"#!/bin/sh
echo $$ > "$1.leader"
sh -c 'trap "" TERM; echo $$ > "$0"; while :; do sleep 1; done' "$1" &
i=0
while [ ! -s "$1" ] && [ "$i" -lt 400 ]; do sleep 0.025; i=$((i + 1)); done
case "$2" in
  hang) while IFS= read -r line; do :; done ;;
  exit) exit 0 ;;
esac
"#;

// A descendant that records its SIGTERM cleanup (builtins only, so it needs no fork inside the
// grace on a loaded machine). The leader exits first, but only once the descendant has set its
// trap and written its pid (a readiness marker, polled with a 10 s deadline, not a fixed sleep).
// The descendant's stdio is /dev/null, so the leader's exit closes the connector's stdout and
// the probe fails at once, without the timeout.
const GRACEFUL_SERVER: &str = r#"#!/bin/sh
sh -c 'trap "echo cleaned > \"$0.done\"; exit 0" TERM; echo $$ > "$0"; while :; do sleep 1; done' "$1" </dev/null >/dev/null 2>&1 &
i=0
while [ ! -s "$1" ] && [ "$i" -lt 400 ]; do sleep 0.025; i=$((i + 1)); done
exit 0
"#;

struct Descendant(Option<i32>);

/// The connector leader's group, killed when a signal test ends, so a failing test does not
/// leave the leader orphaned (r585c6 L4). The leader is the group leader (pgid == pid).
struct LeaderGroup(Option<i32>);

impl LeaderGroup {
    fn of(pid_file: &Path) -> Self {
        let mut leader = pid_file.as_os_str().to_owned();
        leader.push(".leader");
        Self(Descendant::read(Path::new(&leader)).filter(|pid| *pid > 1))
    }
}

impl Drop for LeaderGroup {
    fn drop(&mut self) {
        if let Some(pgid) = self.0 {
            // SAFETY: cleanup of the connector group this test started.
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
        }
    }
}

impl Descendant {
    fn read(pid_file: &Path) -> Option<i32> {
        fs::read_to_string(pid_file).ok()?.trim().parse().ok()
    }
    fn wait_started(pid_file: &Path) -> i32 {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(pid) = Self::read(pid_file) {
                return pid;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the server never started its descendant");
    }
    fn alive(pid: i32) -> bool {
        // SAFETY: signal 0 only probes the pid.
        unsafe { libc::kill(pid, 0) == 0 }
    }
    fn gone_within(pid: i32, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            if !Self::alive(pid) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        !Self::alive(pid)
    }
}

impl Drop for Descendant {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            // SAFETY: cleanup of a test fixture process.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
}

fn leaky(home: &Path, script: &str, mode: &str, timeout: u64) -> std::path::PathBuf {
    let path = home.join("leaky.sh");
    fs::write(&path, script).unwrap();
    let pid_file = home.join("descendant.pid");
    config(
        home,
        json!({"x": {"command":"/bin/sh", "args":[json!(path), json!(pid_file), mode],
        "timeout_secs":timeout, "autoload":false}}),
    );
    pid_file
}

fn start_probe(home: &Path) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_chela"))
        .env("CHELA_HOME", home)
        .args(["mcp", "test", "x", "--json"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
fn probe_timeout_leaves_no_descendant() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let pid_file = leaky(home, LEAKY_SERVER, "hang", 3);
    probe(home, "x", "timeout", None);
    let guard = Descendant(Descendant::read(&pid_file));
    let pid = guard.0.expect("the descendant started");
    assert!(
        Descendant::gone_within(pid, Duration::from_secs(3)),
        "descendant {pid} outlived `mcp test`"
    );
}

// The group answers EPERM on macOS while a member is exiting. That used to end the wait with the
// SIGTERM cleanup unfinished, on most runs, so the check repeats.
#[test]
fn probe_leader_exit_still_gives_a_live_descendant_its_term_grace() {
    for round in 0..6 {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let pid_file = leaky(home, GRACEFUL_SERVER, "exit", 15);
        let _ = cli_json(home, &["test", "x", "--json"], 1);
        let guard = Descendant(Descendant::read(&pid_file));
        let pid = guard.0.expect("the descendant started");
        assert!(
            Descendant::gone_within(pid, Duration::from_secs(3)),
            "round {round}: descendant {pid} outlived `mcp test`"
        );
        let mut done = pid_file.into_os_string();
        done.push(".done");
        assert_eq!(
            fs::read_to_string(done).ok().as_deref().map(str::trim),
            Some("cleaned"),
            "round {round}: the wait ended before the descendant finished its SIGTERM cleanup"
        );
    }
}

fn signal_sweeps_the_group(sig: i32) {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let pid_file = leaky(home, LEAKY_SERVER, "hang", 20);
    let mut chela = start_probe(home);
    let pid = Descendant::wait_started(&pid_file);
    let guard = Descendant(Some(pid));
    let _leader = LeaderGroup::of(&pid_file);
    // SAFETY: signals the chela child this test started.
    unsafe { libc::kill(chela.id() as i32, sig) };
    let status = chela.wait().unwrap();
    assert_eq!(status.code(), Some(128 + sig), "{status:?}");
    assert!(
        Descendant::gone_within(pid, Duration::from_secs(3)),
        "descendant {pid} outlived signal {sig}"
    );
    drop(guard);
}

#[test]
fn sigterm_during_probe_sweeps_the_connector_group() {
    signal_sweeps_the_group(libc::SIGTERM);
}

#[test]
fn sigint_during_probe_sweeps_the_connector_group() {
    signal_sweeps_the_group(libc::SIGINT);
}

#[test]
fn sighup_during_probe_sweeps_the_connector_group() {
    signal_sweeps_the_group(libc::SIGHUP);
}

// A connector that dies on the sweep's SIGTERM at once: the probe sees it fail before the sweep
// returns, and the status must still be the signal's, every time (r585a M1).
const PLAIN_SERVER: &str = r#"#!/bin/sh
echo $$ > "$1"
while IFS= read -r line; do :; done
"#;

#[test]
fn signal_status_holds_when_the_connector_dies_at_once() {
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        for round in 0..3 {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path();
            let pid_file = leaky(home, PLAIN_SERVER, "hang", 20);
            let mut chela = start_probe(home);
            let _leader = LeaderGroup(Some(Descendant::wait_started(&pid_file)));
            // SAFETY: signals the chela child this test started.
            unsafe { libc::kill(chela.id() as i32, sig) };
            let status = chela.wait().unwrap();
            assert_eq!(status.code(), Some(128 + sig), "signal {sig} round {round}");
        }
    }
}
