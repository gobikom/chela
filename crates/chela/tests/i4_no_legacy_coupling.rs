use std::{fs, io::ErrorKind, path::Path};

/// The literal scan is string-only; the supervisor scope check is token-based.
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

/// Production source: drops only the balanced block (or `;`) of each `#[cfg(test)] mod`,
/// so code after a test module is still scanned. Other `#[cfg(test)]` items stay in scope.
fn production(source: &str) -> String {
    const ATTR: &str = "#[cfg(test)]";
    let (mut out, mut rest) = (String::new(), source);
    while let Some(at) = rest.find(&format!("\n{ATTR}\n")) {
        out.push_str(&rest[..=at]);
        let mut after = &rest[at + 1 + ATTR.len()..];
        let mut kept = String::from(ATTR);
        // Further attributes, such as `#[cfg(unix)]`, may sit between the cfg and the item.
        while after.trim_start().starts_with("#[") {
            let end = after.find("]\n").map_or(after.len(), |e| e + 1);
            kept.push_str(&after[..end]);
            after = &after[end..];
        }
        let item = after.trim_start();
        let is_mod = item.strip_prefix("mod ").is_some();
        if is_mod {
            let open = item
                .find(['{', ';'])
                .expect("`#[cfg(test)] mod` without a body");
            rest = if item.as_bytes()[open] == b';' {
                &item[open + 1..]
            } else {
                &item[open + skip_block(&item[open..])..]
            };
        } else {
            out.push_str(&kept);
            rest = after;
        }
    }
    out + rest
}

/// Byte length of the balanced `{ ... }` block at the start of `s`, ignoring braces in
/// comments, strings, raw strings and char literals. Panics when it never closes.
fn skip_block(s: &str) -> usize {
    let c: Vec<(usize, char)> = s.char_indices().collect();
    let at = |i: usize| c.get(i).map_or('\0', |&(_, ch)| ch);
    let (mut i, mut depth) = (0, 0usize);
    while i < c.len() {
        match at(i) {
            '/' if at(i + 1) == '/' => {
                while i < c.len() && at(i) != '\n' {
                    i += 1;
                }
            }
            '/' if at(i + 1) == '*' => {
                let mut nest = 0;
                loop {
                    assert!(i < c.len(), "unterminated block comment");
                    match (at(i), at(i + 1)) {
                        ('/', '*') => (nest, i) = (nest + 1, i + 2),
                        ('*', '/') => {
                            (nest, i) = (nest - 1, i + 2);
                            if nest == 0 {
                                break;
                            }
                        }
                        _ => i += 1,
                    }
                }
            }
            // `r"`, `r#"`, and the `br`/`cr` byte and C raw forms (`b"`/`c"` need no arm).
            'r' if {
                let ident = |k: usize| at(k).is_alphanumeric() || at(k) == '_';
                (i == 0
                    || !ident(i - 1)
                    || (matches!(at(i - 1), 'b' | 'c') && (i == 1 || !ident(i - 2))))
                    && matches!(at(i + 1), '"' | '#')
                    && {
                        let mut k = i + 1;
                        while at(k) == '#' {
                            k += 1;
                        }
                        at(k) == '"'
                    }
            } =>
            {
                let mut hashes = 0;
                i += 1;
                while at(i) == '#' {
                    (hashes, i) = (hashes + 1, i + 1);
                }
                i += 1;
                while !(at(i) == '"' && (1..=hashes).all(|h| at(i + h) == '#')) {
                    assert!(i < c.len(), "unterminated raw string");
                    i += 1;
                }
                i += 1 + hashes;
            }
            '"' => {
                i += 1;
                while at(i) != '"' {
                    assert!(i < c.len(), "unterminated string");
                    i += if at(i) == '\\' { 2 } else { 1 };
                }
                i += 1;
            }
            '\'' => {
                // A char literal closes within one char or an escape; a lifetime does not.
                if at(i + 1) == '\\' {
                    i += 2;
                    while at(i) != '\'' {
                        assert!(i < c.len(), "unterminated char literal");
                        i += 1;
                    }
                    i += 1;
                } else if at(i + 2) == '\'' {
                    i += 3;
                } else {
                    i += 1;
                }
            }
            '{' => (depth, i) = (depth + 1, i + 1),
            '}' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return c.get(i).map_or(s.len(), |&(b, _)| b);
                }
            }
            _ => i += 1,
        }
    }
    panic!("unterminated `#[cfg(test)] mod` block")
}

/// Body of the one production `fn name` (or `pub(crate) fn name`). A `#[cfg(test)]` item of
/// the same name is skipped, so it cannot shadow the real one; zero or several production
/// matches panic (fail closed).
fn function<'a>(source: &'a str, name: &str) -> &'a str {
    let needle = format!("fn {name}(");
    let mut found = Vec::new();
    for (at, _) in source.match_indices(&needle) {
        let line_start = source[..at].rfind('\n').map_or(0, |n| n + 1);
        if !matches!(&source[line_start..at], "" | "pub(crate) ") {
            continue;
        }
        let under_cfg_test = source[..line_start]
            .lines()
            .rev()
            .take_while(|line| line.trim_start().starts_with("#["))
            .any(|line| line.trim() == "#[cfg(test)]");
        if !under_cfg_test {
            found.push(at + needle.len());
        }
    }
    assert!(!found.is_empty(), "missing supervisor function {name}");
    assert!(found.len() == 1, "several production fn {name}");
    source[found[0]..]
        .split_once("\n}")
        .expect("function end")
        .0
}

fn supervisor_violation(cli: &str, main: &str) -> Option<(&'static str, &'static str)> {
    let (main, cli) = (&production(main), &production(cli));
    for (name, source, mode_selected_here) in [
        ("supervisor_cli.rs", cli.as_str(), true),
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
        (
            "foreign_supervisor_ceiling",
            function(main, "foreign_supervisor_ceiling"),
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
    // L1: a test module early in the file hides nothing after its own block, even when its
    // body holds braces in strings and chars.
    let include = cli.replacen(
        "crate::LegacyRoots::Exclude",
        "crate::LegacyRoots::Include",
        1,
    );
    for early in [
        "#[cfg(test)]\nmod early {}",
        "#[cfg(test)]\n#[cfg(unix)]\nmod early { const S: &str = \"{\"; const C: char = '{'; fn f<'a>(_: &'a str) {} }",
        "#[cfg(test)]\nmod early { const R: &str = r#\"}}\"#; /* } */ // }\n}",
    ] {
        let mutated = format!("\n{early}\n{include}");
        assert_eq!(
            supervisor_violation(&mutated, main),
            Some(("supervisor_cli.rs", "LegacyRoots::Include")),
            "{early}"
        );
    }
    // Review A M1: byte and C raw strings are strings, so their quotes cannot desync the
    // lexer and hide production code that follows a test module.
    for lit in [
        "br#\"a\"b\"#",
        "cr#\"a\"b\"#",
        "br\"a\\\"",
        "cr\"a\\\"",
        "b\"a\\\"{\"",
        "c\"a{\"",
        "r#\"a\"b\"#",
    ] {
        let hidden = format!(
            "\n#[cfg(test)]\nmod t {{ const X: &[u8] = {lit}; }}\nfn prod() {{ let _ = LegacyRoots::Include; let _s = '\"'; }}\n"
        );
        assert_eq!(
            supervisor_violation(&hidden, main),
            Some(("supervisor_cli.rs", "LegacyRoots::Include")),
            "{lit}"
        );
    }
    // Review A M2: a `#[cfg(test)]` fn with the same name cannot shadow the real one.
    let real = "\npub(crate) fn foreign_supervisor_ceiling(";
    let decoy = format!("\n#[cfg(test)]\nfn foreign_supervisor_ceiling() {{}}\n{real}");
    let shadowed = main
        .replacen(
            "task_state_root: None, ping_reply_root: None",
            "task_state_root: Some(PathBuf::from(\"/\")), ping_reply_root: None",
            1,
        )
        .replacen(real, &decoy, 1);
    assert!(shadowed.contains("fn foreign_supervisor_ceiling() {}"));
    assert_eq!(
        supervisor_violation(cli, &shadowed),
        Some(("foreign_supervisor_ceiling", "task_state_root: Some"))
    );
    // L2: `foreign_supervisor_ceiling` (a `pub(crate) fn`) is scanned.
    let mutated_main = main.replacen(
        "task_state_root: None, ping_reply_root: None",
        "task_state_root: Some(PathBuf::from(\"/\")), ping_reply_root: None",
        1,
    );
    assert_ne!(mutated_main, main);
    assert_eq!(
        supervisor_violation(cli, &mutated_main),
        Some(("foreign_supervisor_ceiling", "task_state_root: Some"))
    );
}

#[test]
#[should_panic(expected = "several production fn")]
fn function_fails_closed_on_duplicate_production_fn() {
    function("\nfn a() {\n}\nfn a() {\n}\n", "a");
}

#[test]
#[should_panic(expected = "missing supervisor function")]
fn function_fails_closed_when_only_cfg_test_fn_exists() {
    function("\n#[cfg(test)]\nfn a() {\n}\n", "a");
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
