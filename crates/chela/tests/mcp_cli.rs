#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};

fn cli(home: &Path, args: &[&str], code: i32) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_chela"))
        .env("CHELA_HOME", home)
        .arg("mcp")
        .args(args)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.code(), Some(code), "{text}");
    assert!(!text.contains("CANARY-TOK-929") && !text.contains("CANARY-ENV-929"));
    text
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
    assert!(listed.contains("new stdio sh --help") && listed.contains("auth_token=set env=[A,Z]"));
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
    fs::write(&executable, "not an executable image").unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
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
