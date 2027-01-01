#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chela_context::store::SessionStore;
use chela_context::{ContentBlock, ConversationMessage as Msg, Session, Spend};
use chela_kernel::{SkillRegistry, ToolExecutor as _};
use serde_json::{json, Value};

const SECRET: &str = "fictionalZuluValueForDraftOnly123";

struct Fixture {
    _root: tempfile::TempDir,
    home: PathBuf,
    cwd: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let (home, cwd) = (root.path().join("home"), root.path().join("work"));
        fs::create_dir(&home).unwrap();
        fs::create_dir(&cwd).unwrap();
        fs::write(cwd.join(".git"), "gitdir: x\n").unwrap();
        Self {
            _root: root,
            home,
            cwd: cwd.canonicalize().unwrap(),
        }
    }

    fn seed(&self, cwd: &Path, messages: Vec<Msg>) -> String {
        let mut store = SessionStore::open_or_create(
            &self.home.join("sessions.db"),
            "mock",
            cwd.to_str().unwrap(),
        )
        .unwrap();
        let mut session = Session::new();
        for message in messages {
            session.push(message);
        }
        store.save_turn(&session, 1, &Spend::default()).unwrap();
        store.session_id().to_owned()
    }

    fn run(&self, args: &[&str], code: i32) -> (String, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_chela"))
            .env_clear()
            .env("HOME", &self.home)
            .env("CHELA_HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("xdg"))
            .env("TMPDIR", self._root.path())
            .env("OPENAI_API_KEY", SECRET)
            .current_dir(&self.cwd)
            .arg("skills")
            .args(args)
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(code), "{stdout}{stderr}");
        (stdout, stderr)
    }

    fn draft(&self, name: &str, code: i32, expected: Value) {
        let (stdout, stderr) = self.run(&["create", name, "--from-last-task", "--json"], code);
        assert_eq!(stdout.lines().count(), 1);
        assert_eq!(serde_json::from_str::<Value>(&stdout).unwrap(), expected);
        if code == 0 {
            assert!(stderr.is_empty(), "{stderr}");
        } else {
            assert_eq!(
                stderr,
                format!("chela skills: {}\n", expected["error"].as_str().unwrap())
            );
        }
    }

    fn create(&self, name: &str) -> String {
        self.draft(
            name,
            0,
            json!({"name": name, "location": "cwd", "enabled": false, "from_last_task": true}),
        );
        fs::read_to_string(self.cwd.join(".claude/skills").join(name).join("SKILL.md")).unwrap()
    }

    fn config(&self) -> Value {
        serde_json::from_slice(&fs::read(self.home.join("config.json")).unwrap()).unwrap()
    }
}

#[test]
fn draft_uses_the_newest_local_typed_task_and_only_its_first_prompt_and_tool_counts() {
    let f = Fixture::new();
    let tool = |id: &str, name: &str| ContentBlock::ToolUse {
        id: id.into(),
        name: name.into(),
        input: json!({"path": "/tmp/TOOL-ARGUMENT"}).to_string(),
    };
    f.seed(&f.cwd, vec![Msg::user_text("OLDER-LOCAL-PROMPT")]);
    let mut bridge = Msg::assistant(vec![ContentBlock::Text {
        text: "ASSISTANT-ANSWER".into(),
    }]);
    Msg::push_bridge_tool(&mut bridge.bridge_tools, "write_file");
    let id = f.seed(
        &f.cwd,
        vec![
            Msg::injected_text("INJECTED-NOTE"),
            Msg::user_text("[continuation]"),
            Msg::user_text(format!(
                "Earlier\nrequest \u{1b}[31mplain\u{200b} with ``````` and {SECRET}"
            )),
            Msg::assistant(vec![
                tool("a", "read_file"),
                tool("b", "read_file"),
                tool("c", "bash"),
            ]),
            Msg::tool_result("a", "read_file", "PRIVATE-TOOL-OUTPUT", false),
            Msg::user_text("LATER-PROMPT"),
            bridge,
        ],
    );
    let other = f.cwd.join("other");
    fs::create_dir(&other).unwrap();
    f.seed(&other, vec![Msg::user_text("OTHER-FOLDER-PROMPT")]);
    f.seed(&f.cwd, vec![Msg::user_text("[continuation]")]);
    let text = f.create("recap");
    assert!(text.starts_with("---\nname: \"recap\"\ndescription: Replace"));
    assert!(
        text.contains("earlier request") && text.contains("rewrite"),
        "{text}"
    );
    assert!(
        text.contains("\n````````\nEarlier request [31mplain with ``````` and [REDACTED:"),
        "{text}"
    );
    let fenced: Vec<_> = text
        .lines()
        .skip_while(|line| *line != "````````")
        .take(3)
        .collect();
    assert_eq!(fenced.len(), 3, "{text}");
    assert_eq!(fenced[2], fenced[0], "{text}");
    for row in ["- read_file: 2", "- bash: 1", "- write_file: 1"] {
        assert!(text.lines().any(|line| line == row), "{text}");
    }
    for forbidden in [
        SECRET,
        "\u{1b}",
        "\u{200b}",
        "OLDER-LOCAL-PROMPT",
        "INJECTED-NOTE",
        "[continuation]",
        "/tmp/TOOL-ARGUMENT",
        "PRIVATE-TOOL-OUTPUT",
        "ASSISTANT-ANSWER",
        "LATER-PROMPT",
        "OTHER-FOLDER-PROMPT",
        &id,
    ] {
        assert!(
            !text.contains(forbidden),
            "unexpected {forbidden:?} in {text}"
        );
    }
    let (stdout, _) = f.run(&["create", "another", "--from-last-task"], 0);
    for phrase in [
        ".claude/skills/another/SKILL.md",
        "edit",
        "chela skills enable another",
        "earlier request",
        "before committing",
    ] {
        assert!(stdout.contains(phrase), "{stdout}");
    }
}

fn assert_draft_skips_non_typed_prompt(non_typed: Msg) {
    let f = Fixture::new();
    f.seed(&f.cwd, vec![Msg::user_text("Older typed prompt")]);
    f.seed(
        &f.cwd,
        vec![
            non_typed.clone(),
            Msg::user_text("Typed after the non-typed row"),
        ],
    );
    let same_session = f.create("same-session");
    f.seed(&f.cwd, vec![non_typed]);
    let older_session = f.create("older-session");
    for text in [&same_session, &older_session] {
        assert!(text.contains("Typed after the non-typed row"), "{text}");
    }
}

#[test]
fn draft_skips_injected_steers() {
    use chela_kernel::steering::STEERING_PREFIX;
    assert_draft_skips_non_typed_prompt(Msg::injected_text(format!(
        "{STEERING_PREFIX}\nSteer, not a task prompt"
    )));
}

#[test]
fn draft_skips_wake_prompts() {
    use chela_kernel::wake::{render, WakeEvent, WakeSource};
    assert_draft_skips_non_typed_prompt(Msg::user_text(render(&WakeEvent {
        sources: vec![WakeSource::Mail],
        dropped: 0,
    })));
}

#[test]
fn draft_skips_messages_from_other_agents() {
    for head in [
        "[Ping from peer | tmux:peer | reply:/made-up/mail]",
        " [Reply from peer | re: a question]",
        "[chela mail #1 from peer nonce=0]\n",
    ] {
        assert_draft_skips_non_typed_prompt(Msg::user_text(format!("{head} not typed here")));
    }
}

#[test]
fn draft_refuses_an_incomplete_secret_list_without_writing() {
    for second in [
        None,
        Some("SECOND_NAME a-made-up-value\n"),
        Some("SECOND_NAME=a-made-up-value # note\n"),
    ] {
        assert_draft_refuses_incomplete_secrets(second);
    }
}

/// `second` is the text of the second source; `None` leaves that file out.
fn assert_draft_refuses_incomplete_secrets(second: Option<&str>) {
    let f = Fixture::new();
    let secret = "fictionalRegisteredValueForDraftOnly456";
    let good_source = f.home.join("good.env");
    fs::write(&good_source, format!("DRAFT_TEST_SECRET={secret}\n")).unwrap();
    if let Some(text) = second {
        fs::write(f.home.join("second.env"), text).unwrap();
    }
    let secrets_dir = f.home.join("xdg/chela");
    fs::create_dir_all(&secrets_dir).unwrap();
    fs::write(
        secrets_dir.join("secrets.json"),
        json!({"sources": [{"path": good_source}, {"path": f.home.join("second.env")}]})
            .to_string(),
    )
    .unwrap();
    f.seed(&f.cwd, vec![Msg::user_text(format!("Look at {secret}"))]);
    let config = f.home.join("config.json");
    let start = b"{\"disabled_skills\":[\"already-off\"],\"keep\":1}\n";
    fs::write(&config, start).unwrap();
    let (stdout, stderr) = f.run(&["create", "recap", "--from-last-task", "--json"], 3);
    assert!(!stdout.contains(secret) && !stderr.contains(secret));
    assert_eq!(stdout.lines().count(), 1);
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap(),
        json!({"ok": false, "error": "secrets_unavailable"})
    );
    assert_eq!(stderr, "chela skills: secrets_unavailable\n");
    assert_eq!(fs::read(config).unwrap(), start);
    assert!(!f.cwd.join(".claude").exists());
    assert!(!f.home.join(".config.json.lock").exists());
}

#[test]
fn draft_searches_past_the_session_list_display_cap() {
    let f = Fixture::new();
    f.seed(&f.cwd, vec![Msg::user_text("Use this older typed prompt")]);
    let db = rusqlite::Connection::open(f.home.join("sessions.db")).unwrap();
    db.execute(
        "WITH RECURSIVE series(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM series WHERE n<51)
         INSERT INTO sessions (id, created_at, updated_at, model, cwd)
         SELECT 'empty-' || n, '2099-01-01', '2099-01-01', 'mock', ?1 FROM series",
        [f.cwd.to_str().unwrap()],
    )
    .unwrap();
    assert!(f.create("recap").contains("Use this older typed prompt"));
}

#[test]
fn draft_masks_before_cutting_at_2000_characters_and_keeps_markers_whole() {
    let f = Fixture::new();
    let lead = format!("{} ", "é".repeat(1994));
    f.seed(
        &f.cwd,
        vec![Msg::user_text(format!("{lead}{SECRET} after cut"))],
    );
    let text = f.create("recap");
    assert!(text.contains(&format!("\n```\n{lead}…\n```\n")), "{text}");
    for forbidden in ["fict", "[REDACTED", "after cut"] {
        assert!(!text.contains(forbidden));
    }
}

#[test]
fn draft_without_a_local_typed_task_writes_nothing() {
    let f = Fixture::new();
    let no_task = || {
        f.draft("recap", 1, json!({"ok": false, "error": "no_task"}));
        assert!(!f.cwd.join(".claude").exists());
        assert!(!f.home.join("config.json").exists());
        assert!(!f.home.join(".config.json.lock").exists());
    };
    no_task();
    assert!(!f.home.join("sessions.db").exists());
    let other = f.cwd.join("other");
    fs::create_dir(&other).unwrap();
    f.seed(&other, vec![Msg::user_text("a prompt elsewhere")]);
    no_task();
    f.seed(&f.cwd, vec![Msg::user_text("[continuation]")]);
    no_task();
}

#[test]
fn draft_is_refused_by_the_skill_tool_until_enabled() {
    let f = Fixture::new();
    f.seed(&f.cwd, vec![Msg::user_text("Inspect the draft fixture")]);
    f.create("recap");
    let call = || {
        let disabled =
            serde_json::from_value(f.config()["disabled_skills"].clone()).unwrap_or_default();
        let registry = SkillRegistry::discover(&f.cwd).without(&disabled);
        chela_tools::ChelaToolExecutor::new()
            .with_skill_registry(registry)
            .execute_call("call", "skill", r#"{"skill":"recap"}"#)
    };
    let Err(error) = call() else {
        panic!("the skill tool served the draft");
    };
    assert!(
        error.to_string().contains("skill disabled: recap"),
        "{error}"
    );
    f.run(&["enable", "recap"], 0);
    assert!(call().is_ok());
}

#[test]
fn draft_config_write_failure_does_not_publish_the_file() {
    let f = Fixture::new();
    f.seed(&f.cwd, vec![Msg::user_text("a prompt")]);
    fs::create_dir(f.home.join(".config.json.lock")).unwrap();
    f.draft("recap", 3, json!({"ok": false, "error": "io_error"}));
    assert!(!f.cwd.join(".claude").exists());
    assert!(!f.home.join("config.json").exists());
}

#[test]
fn draft_file_failure_rolls_back_only_a_new_disabled_name() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    f.seed(&f.cwd, vec![Msg::user_text("a prompt")]);
    let skills = f.cwd.join(".claude/skills");
    fs::create_dir_all(&skills).unwrap();
    // exec-ok: directory mode only; test a real staging failure as a non-root user.
    fs::set_permissions(&skills, fs::Permissions::from_mode(0o555)).unwrap();
    if fs::File::create(skills.join("probe")).is_ok() {
        return; // A privileged process can write anyway; the unit test covers injected failure.
    }
    let start = json!({"disabled_skills": ["already-off"], "keep": 1});
    fs::write(f.home.join("config.json"), start.to_string()).unwrap();
    for name in ["new", "already-off"] {
        f.draft(name, 3, json!({"ok": false, "error": "io_error"}));
        assert_eq!(f.config(), start);
        assert_eq!(fs::read_dir(&skills).unwrap().count(), 0);
    }
    // exec-ok: restore the directory for TempDir cleanup.
    fs::set_permissions(&skills, fs::Permissions::from_mode(0o755)).unwrap();
}
