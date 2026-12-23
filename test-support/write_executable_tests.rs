// Unit tests of `write_executable.rs` (chela#395). Included ONCE, from chela-orchestrate's
// `test_support`, so they run once per workspace test run instead of once per includer.

use crate::exec_support::{staging_path, try_install, write_executable};
use std::path::{Path, PathBuf};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("chela-395-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn staging_names_are_unique_under_concurrency() {
    let target = Path::new("/x/fake");
    let handles: Vec<_> = (0..8)
        .map(|_| {
            std::thread::spawn(move || (0..64).map(|_| staging_path(target)).collect::<Vec<_>>())
        })
        .collect();
    let names: Vec<PathBuf> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    let unique: std::collections::HashSet<_> = names.iter().collect();
    assert_eq!(unique.len(), names.len(), "staging names collided");
}

#[test]
fn writes_an_executable_and_leaves_no_staging_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("ok");
    let fake = dir.join("fake");
    write_executable(&fake, "#!/bin/sh\nexit 0\n");
    assert_eq!(fake.metadata().unwrap().permissions().mode() & 0o777, 0o755);
    assert!(std::process::Command::new(&fake)
        .status()
        .unwrap()
        .success());
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert_eq!(left.len(), 1, "only the script may remain: {left:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_failed_install_removes_the_staging_file() {
    let dir = scratch("fail");
    // `false` ignores its arguments and exits 1: the install step fails after staging.
    let result = try_install("false", &dir.join("fake"), b"#!/bin/sh\n", 0o755);
    assert!(result.is_err());
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert!(left.is_empty(), "staging file leaked: {left:?}");
    // A failed STAGING write (directory missing) is an error too, with nothing created.
    let missing = dir.join("nope").join("fake");
    assert!(try_install("install", &missing, b"x", 0o755).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// chela#395 lint guard: no test may write a script and then `chmod` it in-process (the
/// ETXTBSY race); it must use `write_executable`. Heuristic, line-based, ~30 lines:
///
/// FLAGGED: a line holding `from_mode(0o7XY)` (an owner-readable mode, so a script or a dir)
/// when one of the 8 lines above it holds `fs::write(` or `File::create(`.
/// FALSE POSITIVES (a directory chmod, or a file that is never executed): put
/// `// exec-ok: <reason>` on that line or the line above it. FALSE NEGATIVES: a chmod through
/// a helper (`mode(..)`, `chmod(..)`), a write more than 8 lines above, `OpenOptions` + mode.
#[test]
fn no_test_chmods_a_script_it_just_wrote() {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    walk(&crates, &mut files);
    assert!(files.len() > 50, "the walk found {} files", files.len());
    let mut hits = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let chmods = line.split("from_mode(0o7").nth(1).is_some_and(|rest| {
                rest.len() > 2 && rest[..2].bytes().all(|b| (b'0'..=b'7').contains(&b))
            });
            let exempt = line.contains("exec-ok:") || (i > 0 && lines[i - 1].contains("exec-ok:"));
            let wrote = lines[i.saturating_sub(8)..i]
                .iter()
                .any(|l| l.contains("fs::write(") || l.contains("File::create("));
            if chmods && wrote && !exempt {
                hits.push(format!("{}:{}", file.display(), i + 1));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "write + chmod without write_executable: {hits:#?}"
    );
}
