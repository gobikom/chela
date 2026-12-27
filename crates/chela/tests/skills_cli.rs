#![cfg(unix)]

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};

const CANARY: &str = "sk-ant-api03-Q7wZk2LmN8pRt4VxY6bC1dF3gH5jK9sA0eU2iO4";

struct Fixture {
    _dir: tempfile::TempDir,
    home: std::path::PathBuf,
    project: std::path::PathBuf,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let (home, project) = (root.join("home"), root.join("project"));
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(project.join("sub")).unwrap();
    fs::write(project.join(".git"), "gitdir: ../elsewhere\n").unwrap();
    Fixture {
        _dir: dir,
        home,
        project,
    }
}

fn skill(dir: &Path, name: &str, description: &str) {
    let file = dir.join(".claude/commands").join(format!("{name}.md"));
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(
        file,
        format!("---\ndescription: {description}\n---\nbody\n"),
    )
    .unwrap();
}

fn run(f: &Fixture, cwd: &Path, args: &[&str], code: i32) -> (String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_chela"))
        .env("CHELA_HOME", &f.home)
        .env("SKILLS_CLI_ENV_CANARY", CANARY)
        .current_dir(cwd)
        .arg("skills")
        .args(args)
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    for stream in [&stdout, &stderr] {
        assert!(!stream.contains(CANARY), "secret on {args:?}: {stream}");
        assert!(!stream.contains("/project"), "path on {args:?}: {stream}");
    }
    assert_eq!(output.status.code(), Some(code), "{stdout}{stderr}");
    (stdout, stderr)
}

fn json_out(f: &Fixture, cwd: &Path, args: &[&str], code: i32) -> Value {
    let (stdout, _) = run(f, cwd, args, code);
    assert_eq!(stdout.lines().count(), 1, "{stdout:?}");
    serde_json::from_str(&stdout).unwrap()
}

fn config(f: &Fixture) -> Value {
    serde_json::from_slice(&fs::read(f.home.join("config.json")).unwrap()).unwrap()
}

fn row<'a>(list: &'a Value, name: &str) -> &'a Value {
    list["skills"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == name)
        .unwrap_or_else(|| panic!("{name} not in {list}"))
}

#[test]
fn list_shape_location_and_disabled_rows() {
    let f = fixture();
    skill(&f.project, "recap", "Recap the day\nsecond line");
    skill(&f.project.join("sub"), "near", "Nearby");
    let package = f.project.join(".claude/skills/pkg");
    fs::create_dir_all(&package).unwrap();
    fs::write(package.join("SKILL.md"), "---\ndescription: Package\n---\n").unwrap();
    let sub = f.project.join("sub");
    let list = json_out(&f, &sub, &["list", "--json"], 0);
    assert_eq!(list["scope"], "global");
    assert_eq!(
        (list["hidden"].as_u64(), list["truncated"].as_bool()),
        (Some(0), Some(false))
    );
    assert_eq!(list["disabled_unknown"], json!([]));
    assert_eq!(row(&list, "recap")["description"], "Recap the day");
    assert_eq!(row(&list, "recap")["location"], "parent");
    assert_eq!(row(&list, "near")["location"], "cwd");
    assert_eq!(row(&list, "pkg")["source"], "project_skills");
    assert_eq!(row(&list, "recap")["source"], "project_commands");
    assert_eq!(row(&list, "recap")["enabled"], true);
    let builtins: Vec<_> = list["builtins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        builtins,
        ["plan", "implement", "review-agents", "review-fix"]
    );
    // A disabled skill is still listed, with enabled:false; an unknown name is reported apart.
    fs::write(
        f.home.join("config.json"),
        json!({"disabled_skills": ["recap", "old-name"]}).to_string(),
    )
    .unwrap();
    let list = json_out(&f, &sub, &["list", "--json"], 0);
    assert_eq!(row(&list, "recap")["enabled"], false);
    assert_eq!(row(&list, "near")["enabled"], true);
    assert_eq!(list["disabled_unknown"], json!(["old-name"]));
    let (text, _) = run(&f, &sub, &["list"], 0);
    assert!(
        text.contains("recap disabled project_commands parent"),
        "{text}"
    );
}

#[test]
fn list_redacts_and_hides_secret_shaped_text() {
    let f = fixture();
    skill(&f.project, "fine", &format!("reads {CANARY} then stops"));
    skill(
        &f.project,
        CANARY.to_lowercase().as_str(),
        "key-shaped name",
    );
    let list = json_out(&f, &f.project, &["list", "--json"], 0);
    assert_eq!(list["hidden"], 1);
    let description = row(&list, "fine")["description"].as_str().unwrap();
    assert!(description.contains("[REDACTED"), "{description}");
    assert_eq!(list["skills"].as_array().unwrap().len(), 1);
}

#[test]
fn toggle_is_idempotent_and_keeps_the_rest_of_the_config() {
    let f = fixture();
    skill(&f.project, "recap", "d");
    let original = json!({"mcp_servers": {"keep": {"command": "sh"}}, "unknown": {"n": [1]}});
    fs::write(f.home.join("config.json"), original.to_string()).unwrap();
    let off = json_out(&f, &f.project, &["disable", "recap", "--json"], 0);
    assert_eq!(
        off,
        json!({"name": "recap", "enabled": false, "changed": true})
    );
    let again = json_out(&f, &f.project, &["disable", "recap", "--json"], 0);
    assert_eq!(again["changed"], false);
    let after = config(&f);
    assert_eq!(after["disabled_skills"], json!(["recap"]));
    assert_eq!(after["mcp_servers"], original["mcp_servers"]);
    assert_eq!(after["unknown"], original["unknown"]);
    let backups = fs::read_dir(&f.home)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("config.json.bak-")
        })
        .count();
    assert_eq!(backups, 1);
    let on = json_out(&f, &f.project, &["enable", "recap", "--json"], 0);
    assert_eq!(
        on,
        json!({"name": "recap", "enabled": true, "changed": true})
    );
    assert!(config(&f).get("disabled_skills").is_none());
    assert_eq!(
        json_out(&f, &f.project, &["enable", "recap", "--json"], 0)["changed"],
        false
    );
    // The skill file itself was never touched.
    assert!(
        fs::read_to_string(f.project.join(".claude/commands/recap.md"))
            .unwrap()
            .contains("body")
    );
}

#[test]
fn failures_are_coded_and_say_nothing_else() {
    let f = fixture();
    skill(&f.project, "recap", CANARY);
    let cases: [(&[&str], i32, &str); 6] = [
        (&["disable", "nope", "--json"], 1, "not_found"),
        (&["enable", "nope", "--json"], 1, "not_found"),
        (&["disable", "plan", "--json"], 1, "not_toggleable"),
        (&["enable", "review-fix", "--json"], 1, "not_toggleable"),
        (&["disable", "Bad Name", "--json"], 2, "invalid_name"),
        (&["frobnicate", "--json"], 2, "usage"),
    ];
    for (args, code, error) in cases {
        let (stdout, stderr) = run(&f, &f.project, args, code);
        assert_eq!(
            serde_json::from_str::<Value>(&stdout).unwrap(),
            json!({"ok": false, "error": error})
        );
        assert!(
            stderr.starts_with(&format!("chela skills: {error}\n")),
            "{stderr}"
        );
    }
    assert!(!f.home.join("config.json").exists());
    // A rejected document is invalid_config (exit 3) for both a read and a write.
    fs::write(
        f.home.join("config.json"),
        r#"{"disabled_skills": "recap"}"#,
    )
    .unwrap();
    for args in [&["list", "--json"][..], &["disable", "recap", "--json"]] {
        let (stdout, _) = run(&f, &f.project, args, 3);
        assert_eq!(
            serde_json::from_str::<Value>(&stdout).unwrap(),
            json!({"ok": false, "error": "invalid_config"})
        );
    }
    let (stdout, stderr) = run(&f, &f.project, &["disable", "nope"], 1);
    assert!(
        stdout.is_empty() && stderr == "chela skills: not_found\n",
        "{stderr}"
    );
}

#[test]
fn unreadable_skill_dir_prints_nothing_to_stderr() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture();
    skill(&f.project, "kept", "d");
    let package = f.project.join(".claude/skills/ok");
    fs::create_dir_all(&package).unwrap();
    fs::write(package.join("SKILL.md"), "---\ndescription: d\n---\n").unwrap();
    let dir = f.project.join(".claude/commands");
    // exec-ok: a directory made unreadable, never executed.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::read_dir(&dir).is_ok(); // root reads it anyway
    let (list, stderr) = run(&f, &f.project, &["list", "--json"], 0);
    let (_, toggle_stderr) = run(&f, &f.project, &["disable", "ok", "--json"], 0);
    // exec-ok: the same directory made readable again.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        stderr.is_empty() && toggle_stderr.is_empty(),
        "{stderr}{toggle_stderr}"
    );
    if !readable {
        assert!(!list.contains("\"kept\""), "{list}");
    }
}

#[test]
fn enable_cleans_a_name_that_is_only_on_the_list() {
    let f = fixture();
    fs::write(
        f.home.join("config.json"),
        json!({"disabled_skills": ["old-name", "plan"]}).to_string(),
    )
    .unwrap();
    let list = json_out(&f, &f.project, &["list", "--json"], 0);
    // A built-in name on the list shows once, as a built-in.
    assert_eq!(list["disabled_unknown"], json!(["old-name"]));
    assert_eq!(
        list["builtins"][0],
        json!({"name": "plan", "enabled": false})
    );
    let gone = json_out(&f, &f.project, &["enable", "old-name", "--json"], 0);
    assert_eq!(
        gone,
        json!({"name": "old-name", "enabled": true, "changed": true})
    );
    let plan = json_out(&f, &f.project, &["enable", "plan", "--json"], 0);
    assert_eq!(
        plan,
        json!({"name": "plan", "enabled": true, "changed": true})
    );
    assert!(config(&f).get("disabled_skills").is_none());
    // Off the list, a built-in stays untouched, and is never disabled.
    run(&f, &f.project, &["enable", "plan", "--json"], 1);
    run(&f, &f.project, &["disable", "plan", "--json"], 1);
    // An enable of a name that is neither discovered nor listed is not_found.
    run(&f, &f.project, &["enable", "old-name", "--json"], 1);
}

#[test]
fn key_shaped_names_are_hidden_and_not_toggleable() {
    let f = fixture();
    let key = CANARY.to_lowercase();
    fs::write(
        f.home.join("config.json"),
        json!({"disabled_skills": [key]}).to_string(),
    )
    .unwrap();
    skill(&f.project, &key, "d");
    let list = json_out(&f, &f.project, &["list", "--json"], 0);
    // One hidden for the discovered skill; the listed name is hidden too, not echoed.
    assert_eq!(
        (list["hidden"].as_u64(), &list["skills"]),
        (Some(1), &json!([]))
    );
    assert_eq!(list["disabled_unknown"], json!([]));
    let other = fixture();
    fs::write(
        other.home.join("config.json"),
        json!({"disabled_skills": [key]}).to_string(),
    )
    .unwrap();
    let list = json_out(&other, &other.project, &["list", "--json"], 0);
    assert_eq!(
        (list["hidden"].as_u64(), &list["disabled_unknown"]),
        (Some(1), &json!([]))
    );
    let (stdout, _) = run(&f, &f.project, &["disable", &key, "--json"], 2);
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap(),
        json!({"ok": false, "error": "invalid_name"})
    );
}

#[test]
fn a_missing_name_is_usage_and_the_257th_is_too_many() {
    let f = fixture();
    for args in [
        &["disable", "--json"][..],
        &["enable", "--json"],
        &["disable", "-x"],
    ] {
        let (stdout, stderr) = run(&f, &f.project, args, 2);
        assert!(stderr.starts_with("chela skills: usage\n"), "{stderr}");
        if args.contains(&"--json") {
            assert_eq!(
                serde_json::from_str::<Value>(&stdout).unwrap(),
                json!({"ok": false, "error": "usage"})
            );
        }
    }
    let names: Vec<String> = (0..256).map(|n| format!("s{n}")).collect();
    for name in &names {
        skill(&f.project, name, "d");
    }
    skill(&f.project, "extra", "d");
    fs::write(
        f.home.join("config.json"),
        json!({"disabled_skills": names}).to_string(),
    )
    .unwrap();
    let before = fs::read(f.home.join("config.json")).unwrap();
    let (stdout, _) = run(&f, &f.project, &["disable", "extra", "--json"], 1);
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap(),
        json!({"ok": false, "error": "too_many"})
    );
    assert_eq!(fs::read(f.home.join("config.json")).unwrap(), before);
    assert_eq!(
        json_out(&f, &f.project, &["disable", "s0", "--json"], 0)["changed"],
        false
    );
}
