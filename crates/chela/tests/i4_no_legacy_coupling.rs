use std::{fs, path::Path};

#[test]
fn i4_no_legacy_coupling() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let prefixes = ["ledger", "supervisor", "worker_", "exec_kind", "gate"];
    let forbidden = ["task-state", "ping-reply", "soul-orchestra", "gg-replies"];
    let mut matched = [false; 5];
    let mut found_tasks_cli = false;

    for entry in fs::read_dir(crates).expect("read crates directory") {
        let krate = entry.expect("read crate entry").path();
        let src = krate.join("src");
        if !src.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&src).unwrap_or_else(|e| panic!("read {}: {e}", src.display())) {
            let path = entry.expect("read source entry").path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if !name.ends_with(".rs") {
                continue;
            }
            if let Some(i) = prefixes.iter().position(|prefix| name.starts_with(prefix)) {
                matched[i] = true;
            } else if name == "tasks_cli.rs" {
                found_tasks_cli = true;
            } else {
                continue;
            }

            let source = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            assert!(
                !source.trim().is_empty(),
                "{} has no source",
                path.display()
            );
            for literal in forbidden {
                assert!(
                    !source.contains(literal),
                    "{} contains forbidden I4 literal {literal:?}",
                    path.display()
                );
            }
        }
    }

    for (prefix, found) in prefixes.into_iter().zip(matched) {
        assert!(found, "no source matches crates/*/src/{prefix}*.rs");
    }
    assert!(
        found_tasks_cli,
        "no source matches crates/*/src/tasks_cli.rs"
    );
}
