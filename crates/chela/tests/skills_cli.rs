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
        .env("HOME", &f.home)
        .env("XDG_CONFIG_HOME", &f.home)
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

/// A skill source outside the project, under the fixture root.
fn source(f: &Fixture, name: &str) -> std::path::PathBuf {
    let path = f.project.parent().unwrap().join("src").join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    path
}

const SKILL_MD: &str = "---\ndescription: Imported one\n---\nbody\n";

#[test]
fn create_starter_in_cwd() {
    let f = fixture();
    let sub = f.project.join("sub");
    assert_eq!(
        json_out(&f, &sub, &["create", "recap", "--json"], 0),
        json!({"name": "recap", "location": "cwd", "enabled": true})
    );
    let dir = sub.join(".claude/skills/recap");
    let file = dir.join("SKILL.md");
    let text = fs::read_to_string(&file).unwrap();
    assert!(text.starts_with("---\nname: \"recap\"\ndescription: Replace"));
    for heading in ["## When to use", "## Steps", "## Checks"] {
        assert!(text.contains(heading), "{text}");
    }
    assert_eq!(mode(&dir), 0o755);
    assert_eq!(mode(&file), 0o644);
    let list = json_out(&f, &sub, &["list", "--json"], 0);
    assert_eq!(row(&list, "recap")["location"], "cwd");
    let before = json!({"disabled_skills": ["off"]}).to_string();
    fs::write(f.home.join("config.json"), &before).unwrap();
    assert_eq!(
        json_out(&f, &sub, &["create", "off", "--json"], 0),
        json!({"name": "off", "location": "cwd", "enabled": false})
    );
    assert_eq!(
        fs::read_to_string(f.home.join("config.json")).unwrap(),
        before
    );
}

#[test]
fn create_starter_refuses_taken_reserved_bad_and_replace() {
    let f = fixture();
    skill(&f.project, "command", "d");
    let taken = f.project.join(".claude/skills/package");
    fs::create_dir_all(&taken).unwrap();
    fs::write(taken.join("SKILL.md"), SKILL_MD).unwrap();
    for (name, code, error) in [
        ("command", 1, "exists"),
        ("package", 1, "exists"),
        ("plan", 1, "reserved"),
        ("Bad Name", 2, "invalid_name"),
    ] {
        refused(&f, &["create", name, "--json"], code, error);
    }
    refused(
        &f,
        &["create", "package", "--replace", "--json"],
        2,
        "usage",
    );
    assert_eq!(
        fs::read_to_string(taken.join("SKILL.md")).unwrap(),
        SKILL_MD
    );
    assert_eq!(fs::read_dir(taken.parent().unwrap()).unwrap().count(), 1);
}

#[test]
fn create_starter_refuses_target_links() {
    for link in [".claude", ".claude/skills", ".claude/skills/recap"] {
        let f = fixture();
        let outside = source(&f, "outside");
        fs::create_dir(&outside).unwrap();
        let link = f.project.join(link);
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, link).unwrap();
        refused(&f, &["create", "recap", "--json"], 1, "symlink");
        assert_eq!(fs::read_dir(outside).unwrap().count(), 0);
    }
}

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn refused(f: &Fixture, args: &[&str], code: i32, error: &str) {
    let (stdout, stderr) = run(f, &f.project, args, code);
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap(),
        json!({"ok": false, "error": error}),
        "{args:?}"
    );
    assert!(
        stderr.starts_with(&format!("chela skills: {error}\n")),
        "{stderr}"
    );
}

/// Nothing is left behind by a refused import: no skill, no staging directory, no moved-aside copy.
fn assert_untouched(f: &Fixture) {
    for dir in [".claude/skills", ".claude"] {
        let left: Vec<_> = fs::read_dir(f.project.join(dir))
            .map(|d| d.flatten().map(|e| e.file_name()).collect())
            .unwrap_or_default();
        assert!(
            left.iter()
                .all(|n| !n.to_string_lossy().starts_with(".chela-import")),
            "{left:?}"
        );
    }
}

#[test]
fn import_a_file_and_a_directory_then_list_them() {
    let f = fixture();
    let file = source(&f, "one.md");
    fs::write(&file, SKILL_MD).unwrap();
    let out = json_out(
        &f,
        &f.project,
        &["import", "--json", file.to_str().unwrap()],
        0,
    );
    assert_eq!(
        out,
        json!({"name": "one", "location": "cwd", "files": 1, "replaced": false, "enabled": true})
    );
    let dir = source(&f, "pack");
    fs::create_dir_all(dir.join("docs/deep")).unwrap();
    fs::create_dir_all(dir.join("empty")).unwrap();
    fs::write(dir.join("SKILL.md"), SKILL_MD).unwrap();
    fs::write(dir.join("docs/deep/a.txt"), "a").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let exec = fs::Permissions::from_mode(
            // exec-ok: a source file given the exec bit to prove the copy drops it; never run.
            0o755,
        );
        fs::set_permissions(dir.join("docs/deep/a.txt"), exec).unwrap();
    }
    let sub = f.project.join("sub");
    let out = json_out(&f, &sub, &["import", dir.to_str().unwrap(), "--json"], 0);
    assert_eq!(out["files"], 2);
    // Imported from `sub`, it lands in sub's project folder (cwd), not the repository root.
    let skills = sub.join(".claude/skills");
    assert_eq!(
        fs::read_to_string(skills.join("pack/SKILL.md")).unwrap(),
        SKILL_MD
    );
    assert_eq!(mode(&skills.join("pack/docs/deep/a.txt")), 0o644);
    assert_eq!(mode(&skills.join("pack/SKILL.md")), 0o644);
    assert_eq!(mode(&skills.join("pack/docs")), 0o755);
    assert_eq!(mode(&skills.join("pack")), 0o755);
    assert!(skills.join("pack/empty").is_dir());
    let list = json_out(&f, &sub, &["list", "--json"], 0);
    assert_eq!(row(&list, "pack")["description"], "Imported one");
    assert_eq!(row(&list, "pack")["location"], "cwd");
    assert_eq!(row(&list, "one")["location"], "parent");
    // `--name` renames; the human output names the skill and nothing else.
    let (text, _) = run(
        &f,
        &f.project,
        &["import", dir.to_str().unwrap(), "--name", "other"],
        0,
    );
    assert_eq!(text, "imported other\n");
    assert_untouched(&f);
    assert!(!f.home.join("config.json").exists());
}

#[test]
fn replace_swaps_the_whole_skill_and_exists_is_refused_without_it() {
    let f = fixture();
    let dir = source(&f, "pack");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("SKILL.md"), SKILL_MD).unwrap();
    fs::write(dir.join("old.txt"), "old").unwrap();
    let path = dir.to_str().unwrap();
    json_out(&f, &f.project, &["import", path, "--json"], 0);
    fs::remove_file(dir.join("old.txt")).unwrap();
    fs::write(dir.join("SKILL.md"), "---\ndescription: v2\n---\n").unwrap();
    refused(&f, &["import", path, "--json"], 1, "exists");
    assert!(f.project.join(".claude/skills/pack/old.txt").exists());
    let out = json_out(&f, &f.project, &["import", path, "--replace", "--json"], 0);
    assert_eq!(
        (out["replaced"].as_bool(), out["files"].as_u64()),
        (Some(true), Some(1))
    );
    assert!(!f.project.join(".claude/skills/pack/old.txt").exists());
    let list = json_out(&f, &f.project, &["list", "--json"], 0);
    assert_eq!(row(&list, "pack")["description"], "v2");
    // A replace whose new copy is refused keeps the old skill.
    fs::write(dir.join("SKILL.md"), [0xff, 0xfe]).unwrap();
    refused(
        &f,
        &["import", path, "--replace", "--json"],
        1,
        "invalid_skill",
    );
    assert_eq!(
        json_out(&f, &f.project, &["list", "--json"], 0)["skills"][0]["description"],
        "v2"
    );
    assert_untouched(&f);
}

#[test]
fn a_command_of_the_same_name_at_this_level_is_exists() {
    let f = fixture();
    skill(&f.project, "recap", "d");
    let file = source(&f, "recap.md");
    fs::write(&file, SKILL_MD).unwrap();
    for extra in [&[][..], &["--replace"]] {
        let mut args = vec!["import", file.to_str().unwrap(), "--json"];
        args.extend_from_slice(extra);
        refused(&f, &args, 1, "exists");
    }
    assert!(!f.project.join(".claude/skills").exists());
}

#[test]
fn import_reports_a_disabled_name_and_leaves_the_config_alone() {
    let f = fixture();
    let before = json!({"disabled_skills": ["one"], "keep": 1}).to_string();
    fs::write(f.home.join("config.json"), &before).unwrap();
    let file = source(&f, "one.md");
    fs::write(&file, SKILL_MD).unwrap();
    let out = json_out(
        &f,
        &f.project,
        &["import", file.to_str().unwrap(), "--json"],
        0,
    );
    assert_eq!(out["enabled"], false);
    assert_eq!(
        fs::read_to_string(f.home.join("config.json")).unwrap(),
        before
    );
    let (text, _) = run(
        &f,
        &f.project,
        &["import", file.to_str().unwrap(), "--replace"],
        0,
    );
    assert_eq!(
        text,
        "replaced one\none is disabled; chela skills enable one turns it on\n"
    );
}

#[test]
fn import_failures_are_coded_and_leave_nothing() {
    let f = fixture();
    let (md, pack) = (source(&f, "ok.md"), source(&f, "pack"));
    fs::write(&md, SKILL_MD).unwrap();
    fs::create_dir_all(&pack).unwrap();
    fs::write(pack.join("SKILL.md"), SKILL_MD).unwrap();
    let (md, pack) = (md.to_str().unwrap(), pack.to_str().unwrap());
    let missing = source(&f, "missing.md");
    let text = source(&f, "notes.txt");
    fs::write(&text, "x").unwrap();
    let bare = source(&f, "bare");
    fs::create_dir_all(&bare).unwrap();
    let bad_utf8 = source(&f, "bad.md");
    fs::write(&bad_utf8, [0xc3, 0x28]).unwrap();
    let upper = source(&f, "Upper.md");
    fs::write(&upper, SKILL_MD).unwrap();
    let plan = source(&f, "plan.md");
    fs::write(&plan, SKILL_MD).unwrap();
    let key = source(&f, &format!("{}.md", CANARY.to_lowercase()));
    fs::write(&key, SKILL_MD).unwrap();
    let cases: [(Vec<&str>, i32, &str); 14] = [
        (vec!["import"], 2, "usage"),
        (vec!["import", md, pack], 2, "usage"),
        (vec!["import", md, "--name"], 2, "usage"),
        (vec!["import", md, "--bogus"], 2, "usage"),
        (vec!["import", md, "--replace", "--replace"], 2, "usage"),
        (vec!["import", upper.to_str().unwrap()], 2, "invalid_name"),
        (vec!["import", key.to_str().unwrap()], 2, "invalid_name"),
        (vec!["import", md, "--name", "Bad Name"], 2, "invalid_name"),
        (vec!["import", plan.to_str().unwrap()], 1, "reserved"),
        (vec!["import", missing.to_str().unwrap()], 1, "not_found"),
        (vec!["import", text.to_str().unwrap()], 1, "invalid_skill"),
        (vec!["import", bare.to_str().unwrap()], 1, "invalid_skill"),
        (
            vec!["import", bad_utf8.to_str().unwrap()],
            1,
            "invalid_skill",
        ),
        (vec!["import", md, "--name", "plan"], 1, "reserved"),
    ];
    for (mut args, code, error) in cases {
        args.push("--json");
        refused(&f, &args, code, error);
    }
    let (stdout, stderr) = run(&f, &f.project, &["import", "--bogus"], 2);
    assert!(
        stdout.is_empty() && stderr.starts_with("chela skills: usage\nUsage: "),
        "{stderr}"
    );
    assert!(
        !f.project.join(".claude/skills").exists()
            || fs::read_dir(f.project.join(".claude/skills"))
                .unwrap()
                .next()
                .is_none()
    );
    assert_untouched(&f);
}

#[test]
fn import_limits_refuse_instead_of_skipping() {
    let f = fixture();
    let make = |name: &str, files: &[(&str, usize)]| {
        let dir = source(&f, name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("SKILL.md"), SKILL_MD).unwrap();
        for (rel, size) in files {
            let path = dir.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, vec![b'x'; *size]).unwrap();
        }
        dir
    };
    let many: Vec<(String, usize)> = (0..64).map(|n| (format!("f{n}"), 1)).collect();
    let many: Vec<(&str, usize)> = many.iter().map(|(n, s)| (n.as_str(), *s)).collect();
    let cases = [
        ("big", make("big", &[("blob", (1 << 20) + 1)])),
        ("many", make("many", &many)),
        ("deep", make("deep", &[("a/b/c/d/e.txt", 1)])),
    ];
    for (name, dir) in &cases {
        refused(
            &f,
            &["import", dir.to_str().unwrap(), "--json"],
            1,
            "too_large",
        );
        assert!(!f.project.join(".claude/skills").join(name).exists());
    }
    // The edges still import: 4 components deep, and exactly 1 MiB with SKILL.md counted.
    let edge = make("edge", &[("a/b/c/d.txt", 1)]);
    json_out(
        &f,
        &f.project,
        &["import", edge.to_str().unwrap(), "--json"],
        0,
    );
    let sized = make("sized", &[("blob", (1 << 20) - SKILL_MD.len())]);
    json_out(
        &f,
        &f.project,
        &["import", sized.to_str().unwrap(), "--json"],
        0,
    );
    assert_untouched(&f);
}

#[test]
fn import_never_follows_a_symlink() {
    use std::os::unix::fs::symlink;
    let f = fixture();
    let outside = source(&f, "outside.txt");
    fs::write(&outside, "secret").unwrap();
    let real = source(&f, "real.md");
    fs::write(&real, SKILL_MD).unwrap();
    let link = source(&f, "link.md");
    symlink(&real, &link).unwrap();
    refused(
        &f,
        &["import", link.to_str().unwrap(), "--json"],
        1,
        "symlink",
    );
    // A symlinked directory, with and without a trailing slash.
    let pack = source(&f, "pack");
    fs::create_dir_all(&pack).unwrap();
    fs::write(pack.join("SKILL.md"), SKILL_MD).unwrap();
    let dirlink = source(&f, "dirlink");
    symlink(&pack, &dirlink).unwrap();
    for arg in [
        dirlink.to_str().unwrap().to_owned(),
        format!("{}/", dirlink.display()),
    ] {
        refused(&f, &["import", &arg, "--json"], 1, "symlink");
    }
    // A symlink inside the source, even a dangling one.
    for target in [outside.as_path(), Path::new("/nonexistent-chela-target")] {
        let inner = source(&f, "inner");
        let _ = fs::remove_dir_all(&inner);
        fs::create_dir_all(inner.join("sub")).unwrap();
        fs::write(inner.join("SKILL.md"), SKILL_MD).unwrap();
        symlink(target, inner.join("sub/x")).unwrap();
        refused(
            &f,
            &["import", inner.to_str().unwrap(), "--json"],
            1,
            "symlink",
        );
    }
    // The target's parents: `.claude/skills` and `.claude` as links, and the skill itself.
    let elsewhere = source(&f, "elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::create_dir_all(f.project.join(".claude")).unwrap();
    symlink(&elsewhere, f.project.join(".claude/skills")).unwrap();
    refused(
        &f,
        &["import", real.to_str().unwrap(), "--json"],
        1,
        "symlink",
    );
    fs::remove_file(f.project.join(".claude/skills")).unwrap();
    fs::create_dir(f.project.join(".claude/skills")).unwrap();
    symlink(&elsewhere, f.project.join(".claude/skills/real")).unwrap();
    refused(
        &f,
        &["import", real.to_str().unwrap(), "--replace", "--json"],
        1,
        "symlink",
    );
    fs::remove_file(f.project.join(".claude/skills/real")).unwrap();
    fs::remove_dir(f.project.join(".claude/skills")).unwrap();
    fs::remove_dir(f.project.join(".claude")).unwrap();
    symlink(&elsewhere, f.project.join(".claude")).unwrap();
    refused(
        &f,
        &["import", real.to_str().unwrap(), "--json"],
        1,
        "symlink",
    );
    assert_eq!(
        fs::read_dir(&elsewhere).unwrap().count(),
        0,
        "written through a link"
    );
    assert_eq!(fs::read_to_string(&outside).unwrap(), "secret");
}

#[test]
fn a_refused_enable_takes_no_lock_and_creates_nothing() {
    let f = fixture();
    // No CHELA_HOME at all: a refusal must not create it.
    fs::remove_dir(&f.home).unwrap();
    for (name, error) in [("plan", "not_toggleable"), ("nope", "not_found")] {
        refused(&f, &["enable", name, "--json"], 1, error);
        assert!(!f.home.exists(), "{name} created CHELA_HOME");
    }
    // With the home present: no lock file and no config.json either.
    fs::create_dir(&f.home).unwrap();
    refused(&f, &["enable", "plan", "--json"], 1, "not_toggleable");
    assert_eq!(fs::read_dir(&f.home).unwrap().count(), 0);
    // A name on the list still enables (the editor takes its lock then).
    fs::write(
        f.home.join("config.json"),
        json!({"disabled_skills": ["old"]}).to_string(),
    )
    .unwrap();
    assert_eq!(
        json_out(&f, &f.project, &["enable", "old", "--json"], 0)["changed"],
        true
    );
    // A bad document is still reported, not mistaken for a refusal.
    fs::write(f.home.join("config.json"), "{").unwrap();
    refused(&f, &["enable", "plan", "--json"], 3, "invalid_config");
}

#[test]
fn refused_skill_toggles_leave_no_lock_file() {
    let f = fixture();
    skill(&f.project, "local", "A local skill");
    let config = f.home.join("config.json");
    let lock = f.home.join(".config.json.lock");
    let full = json!({"disabled_skills": (0..256).map(|i| format!("old-{i}")).collect::<Vec<_>>()});
    fs::write(&config, full.to_string()).unwrap();
    refused(&f, &["disable", "local", "--json"], 1, "too_many");
    assert!(!lock.exists(), "a full disable list left a lock file");
    for verb in ["enable", "disable"] {
        fs::write(&config, "{").unwrap();
        refused(&f, &[verb, "local", "--json"], 3, "invalid_config");
        assert!(!lock.exists(), "refused {verb} left a lock file");
        assert_eq!(fs::read_to_string(&config).unwrap(), "{");
    }
}

#[test]
fn a_hard_linked_source_file_is_refused() {
    let f = fixture();
    let file = source(&f, "one.md");
    fs::write(&file, SKILL_MD).unwrap();
    let elsewhere = source(&f, "elsewhere.md");
    fs::hard_link(&file, &elsewhere).unwrap();
    refused(
        &f,
        &["import", file.to_str().unwrap(), "--json"],
        1,
        "hardlink",
    );
    let pack = source(&f, "pack");
    fs::create_dir_all(&pack).unwrap();
    fs::write(pack.join("SKILL.md"), SKILL_MD).unwrap();
    fs::hard_link(pack.join("SKILL.md"), pack.join("copy.md")).unwrap();
    refused(
        &f,
        &["import", pack.to_str().unwrap(), "--json"],
        1,
        "hardlink",
    );
    assert_untouched(&f);
    assert!(!f.project.join(".claude/skills").exists());
}

#[test]
fn a_broken_config_is_invalid_config_for_import() {
    let f = fixture();
    fs::write(f.home.join("config.json"), "{").unwrap();
    let file = source(&f, "one.md");
    fs::write(&file, SKILL_MD).unwrap();
    refused(
        &f,
        &["import", file.to_str().unwrap(), "--json"],
        3,
        "invalid_config",
    );
    assert!(!f.project.join(".claude").exists());
}

/// A package holding only SKILL.md, to which a test adds what it needs.
fn package(f: &Fixture, name: &str) -> std::path::PathBuf {
    let dir = source(f, name);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("SKILL.md"), SKILL_MD).unwrap();
    dir
}

#[test]
fn import_skips_ds_store_files_at_any_depth_and_no_other_dotfile() {
    let f = fixture();
    let dir = package(&f, "pack");
    // `a/b/c/d/.DS_Store` is one component past the depth limit.
    fs::create_dir_all(dir.join("a/b/c/d")).unwrap();
    fs::create_dir_all(dir.join("other")).unwrap();
    for skipped in [".DS_Store", "a/.DS_Store", "a/b/c/d/.DS_Store"] {
        fs::write(dir.join(skipped), "finder").unwrap();
    }
    // `.ds_store` sits apart: macOS volumes usually fold case.
    let kept = [".env", ".gitignore", ".DS_Store.bak", "other/.ds_store"];
    for rel in kept {
        fs::write(dir.join(rel), rel).unwrap();
    }
    let out = json_out(
        &f,
        &f.project,
        &["import", dir.to_str().unwrap(), "--json"],
        0,
    );
    assert_eq!(out["files"], 1 + kept.len());
    let target = f.project.join(".claude/skills/pack");
    for skipped in [".DS_Store", "a/.DS_Store", "a/b/c/d/.DS_Store"] {
        assert!(!target.join(skipped).exists(), "{skipped} was copied");
    }
    for rel in kept {
        assert_eq!(fs::read_to_string(target.join(rel)).unwrap(), rel);
    }
}

#[test]
fn import_does_not_count_ds_store_toward_the_limits() {
    let f = fixture();
    // Exactly 64 entries (SKILL.md and 63 files), then one `.DS_Store` more.
    let many = package(&f, "many");
    for n in 0..63 {
        fs::write(many.join(format!("f{n}")), "x").unwrap();
    }
    fs::write(many.join(".DS_Store"), "x").unwrap();
    // Exactly 1 MiB, then a `.DS_Store` with bytes of its own.
    let sized = package(&f, "sized");
    fs::write(sized.join("blob"), vec![b'x'; (1 << 20) - SKILL_MD.len()]).unwrap();
    fs::write(sized.join(".DS_Store"), "finder").unwrap();
    for (dir, files) in [(many, 64), (sized, 2)] {
        let out = json_out(
            &f,
            &f.project,
            &["import", dir.to_str().unwrap(), "--json"],
            0,
        );
        assert_eq!(out["files"], files);
    }
    assert_untouched(&f);
}

#[test]
fn a_ds_store_that_is_not_a_lone_regular_file_is_treated_as_before() {
    let f = fixture();
    let linked = package(&f, "linked");
    std::os::unix::fs::symlink(linked.join("SKILL.md"), linked.join(".DS_Store")).unwrap();
    let hard = package(&f, "hard");
    let outside = source(&f, "outside.txt");
    fs::write(&outside, "secret").unwrap();
    fs::hard_link(&outside, hard.join(".DS_Store")).unwrap();
    let fifo = package(&f, "fifo");
    let made = Command::new("mkfifo").arg(fifo.join(".DS_Store")).status();
    assert!(made.unwrap().success());
    for (dir, error) in [
        (linked, "symlink"),
        (hard, "hardlink"),
        (fifo, "invalid_skill"),
    ] {
        refused(&f, &["import", dir.to_str().unwrap(), "--json"], 1, error);
    }
    assert!(!f.project.join(".claude/skills").exists());
    // A directory of that name is copied, and what it holds is counted.
    let named = package(&f, "named");
    fs::create_dir(named.join(".DS_Store")).unwrap();
    fs::write(named.join(".DS_Store/inner.txt"), "inner").unwrap();
    let out = json_out(
        &f,
        &f.project,
        &["import", named.to_str().unwrap(), "--json"],
        0,
    );
    assert_eq!(out["files"], 2);
    let copied = f.project.join(".claude/skills/named/.DS_Store/inner.txt");
    assert_eq!(fs::read_to_string(copied).unwrap(), "inner");
}
