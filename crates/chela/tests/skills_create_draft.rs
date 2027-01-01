#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chela_context::store::SessionStore;
use chela_context::{ContentBlock, ConversationMessage as Msg, Session, Spend};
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
            json!({"name": name, "location": "cwd", "enabled": true, "from_last_task": true}),
        );
        fs::read_to_string(self.cwd.join(".claude/skills").join(name).join("SKILL.md")).unwrap()
    }
}

fn tool(name: &str) -> ContentBlock {
    ContentBlock::ToolUse {
        id: "a".into(),
        name: name.into(),
        input: json!({"path": "/tmp/TOOL-ARGUMENT"}).to_string(),
    }
}

const TOOLS: &str = "\n## Tools the last task used\n\n";

#[test]
fn draft_is_the_starter_plus_tool_names_of_the_newest_local_task_and_no_text() {
    let f = Fixture::new();
    f.seed(&f.cwd, vec![Msg::assistant(vec![tool("glob_search")])]);
    let mut bridge = Msg::assistant(vec![ContentBlock::Text {
        text: "ASSISTANT-ANSWER".into(),
    }]);
    Msg::push_bridge_tool(&mut bridge.bridge_tools, "write_file");
    f.seed(
        &f.cwd,
        vec![
            Msg::injected_text("INJECTED-NOTE"),
            Msg::user_text(format!("FIRST-PROMPT {SECRET}")),
            Msg::assistant(vec![
                tool("read_file"),
                tool("read_file"),
                tool("bash"),
                tool("a name\nwith text"),
                tool(SECRET),
            ]),
            Msg::tool_result("a", "read_file", "PRIVATE-TOOL-OUTPUT", false),
            Msg::user_text("LATER-PROMPT"),
            bridge,
        ],
    );
    let other = f.cwd.join("other");
    fs::create_dir(&other).unwrap();
    f.seed(&other, vec![Msg::assistant(vec![tool("web_fetch")])]);
    f.seed(&f.cwd, vec![Msg::user_text("no tool was used here")]);

    f.run(&["create", "plain"], 0);
    let starter = fs::read_to_string(f.cwd.join(".claude/skills/plain/SKILL.md")).unwrap();
    let text = f.create("recap");
    let (head, tools) = text.split_once(TOOLS).unwrap();
    assert_eq!(head, starter.replace("\"plain\"", "\"recap\""));
    let mut rows: Vec<_> = tools.lines().collect();
    rows.sort_unstable();
    assert_eq!(
        rows,
        [
            "- [REDACTED:OPENAI_API_KEY]",
            "- bash",
            "- read_file",
            "- write_file"
        ]
    );
    assert!(!text.contains(SECRET), "{text}");

    let (stdout, _) = f.run(&["create", "another", "--from-last-task"], 0);
    assert_eq!(stdout, "created another\n");
}

#[test]
fn draft_skips_a_session_with_a_non_utf8_id() {
    let f = Fixture::new();
    f.seed(&f.cwd, vec![Msg::assistant(vec![tool("bash")])]);
    let bad = f.seed(&f.cwd, vec![Msg::assistant(vec![tool("read_file")])]);
    let db = rusqlite::Connection::open(f.home.join("sessions.db")).unwrap();
    db.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
    assert_eq!(
        db.execute(
            "UPDATE sessions SET id=CAST(X'FF' AS TEXT), updated_at='9999' WHERE id=?1",
            [&bad],
        )
        .unwrap(),
        1
    );
    assert!(f.create("recap").ends_with("- bash\n"));
}

#[test]
fn draft_reports_an_unreadable_store() {
    let f = Fixture::new();
    fs::write(f.home.join("sessions.db"), "not a database").unwrap();
    f.draft("recap", 3, json!({"ok": false, "error": "io_error"}));
    assert!(!f.cwd.join(".claude").exists());
}

#[test]
fn draft_help_names_the_newest_task_that_used_a_tool() {
    let f = Fixture::new();
    let output = Command::new(env!("CARGO_BIN_EXE_chela"))
        .env_clear()
        .env("HOME", &f.home)
        .env("CHELA_HOME", &f.home)
        .env("XDG_CONFIG_HOME", f.home.join("xdg"))
        .current_dir(&f.cwd)
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.lines().any(|line| line.contains(
        "--from-last-task adds the tool names from the newest task in this folder that used a tool"
    )));
}

#[test]
fn draft_keeps_the_switch_as_it_is() {
    let f = Fixture::new();
    f.seed(&f.cwd, vec![Msg::assistant(vec![tool("bash")])]);
    let config = f.home.join("config.json");
    let before = json!({"disabled_skills": ["recap"]}).to_string();
    fs::write(&config, &before).unwrap();
    f.draft(
        "recap",
        0,
        json!({"name": "recap", "location": "cwd", "enabled": false, "from_last_task": true}),
    );
    assert_eq!(fs::read_to_string(&config).unwrap(), before);
}

#[test]
fn draft_without_a_local_task_that_used_tools_writes_nothing() {
    let f = Fixture::new();
    let no_task = || {
        f.draft("recap", 1, json!({"ok": false, "error": "no_task"}));
        assert!(!f.cwd.join(".claude").exists());
        assert!(!f.home.join("config.json").exists());
    };
    no_task();
    assert!(!f.home.join("sessions.db").exists());
    let other = f.cwd.join("other");
    fs::create_dir(&other).unwrap();
    f.seed(&other, vec![Msg::assistant(vec![tool("bash")])]);
    no_task();
    f.seed(&f.cwd, vec![Msg::user_text("only text")]);
    no_task();
    // The newest task that used a tool decides, also when no name of it can be shown.
    f.seed(&f.cwd, vec![Msg::assistant(vec![tool("bash")])]);
    f.seed(
        &f.cwd,
        vec![Msg::assistant(vec![tool("a name\nwith text")])],
    );
    no_task();
}
