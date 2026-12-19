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
        "chela-kernel/src/supervisor.rs",
        "chela-kernel/src/worker.rs",
        "chela-tools/src/exec_kind.rs",
        "chela-tools/src/msg_send.rs",
        "chela-tools/src/worker_exec.rs",
        "chela-tools/src/worker_inproc.rs",
        "chela/src/supervisor_cli.rs",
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
