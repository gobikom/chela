use std::{fs, io::ErrorKind, path::Path};

/// This guard checks literal strings only, not indirect calls or runtime behavior.
#[test]
fn i4_no_legacy_coupling() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for file in [
        "chela-context/src/ledger.rs",
        "chela-context/src/mailbox.rs",
        "chela-kernel/src/conversation/inbound.rs",
        "chela-kernel/src/gate.rs",
        "chela-kernel/src/gate_rules.rs",
        "chela-kernel/src/supervisor.rs",
        "chela-kernel/src/worker.rs",
        "chela-tools/src/exec_kind.rs",
        "chela-tools/src/msg_send.rs",
        "chela-tools/src/worker_exec.rs",
        "chela-tools/src/worker_inproc.rs",
        "chela/src/supervisor_cli.rs",
        "chela/src/orchestrate_cli.rs",
        "chela/src/orchestrate_issues.rs",
        "chela/src/tasks_cli.rs",
    ] {
        let path = crates.join(file);
        check_source(&path);

        // A file module can have children in a sibling directory with the same stem.
        let children = path.with_extension("");
        match fs::read_dir(&children) {
            Ok(entries) => check_submodules(&children, entries),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => panic!("read {}: {e}", children.display()),
        }
    }

    let cli = include_str!("../src/supervisor_cli.rs");
    let main = include_str!("../src/main.rs");
    assert_eq!(supervisor_violation(cli, main), None);
}

fn production(source: &str) -> &str {
    source.split("\n#[cfg(test)]\nmod ").next().unwrap()
}

fn function<'a>(source: &'a str, name: &str) -> &'a str {
    let (_, body) = source
        .split_once(&format!("\nfn {name}("))
        .unwrap_or_else(|| panic!("missing supervisor function {name}"));
    body.split_once("\n}").expect("function end").0
}

fn supervisor_violation(cli: &str, main: &str) -> Option<(&'static str, &'static str)> {
    let main = production(main);
    for (name, source, mode_selected_here) in [
        ("supervisor_cli.rs", production(cli), true),
        (
            "supervisor_subagent_context",
            function(main, "supervisor_subagent_context"),
            true,
        ),
        (
            "resolve_startup_confinement",
            function(main, "resolve_startup_confinement"),
            false,
        ),
        (
            "build_subagent_context",
            function(main, "build_subagent_context"),
            false,
        ),
        (
            "subagent_ceiling",
            function(main, "subagent_ceiling"),
            false,
        ),
    ] {
        // Ignore line comments and tokenize so spacing and line breaks do not matter.
        let code = source
            .lines()
            .map(|line| line.split("//").next().unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let tokens: Vec<_> = code
            .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
            .filter(|token| !token.is_empty())
            .collect();
        for (label, pair) in [
            ("LegacyRoots::Include", ["LegacyRoots", "Include"]),
            ("task_state_root: Some", ["task_state_root", "Some"]),
            ("ping_reply_root: Some", ["ping_reply_root", "Some"]),
        ] {
            // Shared helpers must still handle Include for ordinary CLI startup.
            if (mode_selected_here || pair[0] != "LegacyRoots")
                && tokens.windows(2).any(|w| w == pair)
            {
                return Some((name, label));
            }
        }
    }
    None
}

#[test]
fn supervisor_guard_catches_each_mutation() {
    let cli = include_str!("../src/supervisor_cli.rs");
    let main = include_str!("../src/main.rs");
    for (before, after, label) in [
        (
            "crate::LegacyRoots::Exclude",
            "crate::LegacyRoots::Include",
            "LegacyRoots::Include",
        ),
        (
            "let legacy = LegacyRoots::Exclude;",
            "let legacy = LegacyRoots::Include;",
            "LegacyRoots::Include",
        ),
        (
            "        task_state_root,\n        // chela#131",
            "        task_state_root:\n            Some(root),\n        // chela#131",
            "task_state_root: Some",
        ),
        (
            "ping_reply_root: (legacy == LegacyRoots::Include)",
            "ping_reply_root: Some(root).or((legacy == LegacyRoots::Include).then(|| root))",
            "ping_reply_root: Some",
        ),
    ] {
        let mutated_cli = cli.replacen(before, after, 1);
        let mutated_main = main.replacen(before, after, 1);
        assert_eq!(
            supervisor_violation(&mutated_cli, &mutated_main).map(|(_, form)| form),
            Some(label)
        );
    }
    let test_only = format!(
        "{}\n#[cfg(test)]\nmod tests {{ fn fixture() {{ let _ = LegacyRoots::Include; }} }}",
        production(cli)
    );
    assert_eq!(supervisor_violation(&test_only, main), None);
}

fn check_submodules(dir: &Path, entries: fs::ReadDir) {
    for entry in entries {
        let entry = entry.unwrap_or_else(|e| panic!("read entry in {}: {e}", dir.display()));
        let path = entry.path();
        let kind = entry
            .file_type()
            .unwrap_or_else(|e| panic!("read type of {}: {e}", path.display()));
        if kind.is_dir() {
            let entries =
                fs::read_dir(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            check_submodules(&path, entries);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            check_source(&path);
        }
    }
}

fn check_source(path: &Path) {
    let source =
        fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    assert!(
        !source.trim().is_empty(),
        "{} has no source",
        path.display()
    );
    for literal in ["task-state", "ping-reply", "soul-orchestra", "gg-replies"] {
        assert!(
            !source.contains(literal),
            "{} contains forbidden I4 literal {literal:?}",
            path.display()
        );
    }
}
