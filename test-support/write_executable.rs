// Shared test helper: write an executable fake script without the ETXTBSY race
// (chela#384, chela#395). ONE source file, included by every crate's tests through
// `include!` inside a `mod exec_support` (src unit tests under `#[cfg(test)]`, or a `tests/*.rs`
// binary), so the logic exists once. It cannot hold inner attributes: `include!` forbids them.
// Its own unit tests are `write_executable_tests.rs`, included once (chela-orchestrate).
//
// Test-only: it is only ever compiled as a `#[cfg(test)]` or `tests/` module, so none of it
// is production LOC. It lives outside `crates/` on purpose (no new crate, no new dependency).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

/// Write `content` to `path` as an executable (mode 755) fake. Panics on failure.
///
/// Never `fs::write` + `chmod` + exec in-process: tests run threaded in one process, and any
/// other test's `fork` that lands while this thread holds the script open for write copies
/// that descriptor into the child until its `exec`. Executing the script in that window fails
/// with ETXTBSY ("Text file busy") and the test flakes. The script is instead created by a
/// short-lived child (`install`), whose write descriptor never exists in this process, so no
/// sibling fork can inherit it. The staging copy is never executed, so a leaked handle on it
/// is harmless.
pub(crate) fn write_executable(path: &Path, content: impl AsRef<[u8]>) {
    write_executable_mode(path, content, 0o755);
}

/// Same as [`write_executable`] with an explicit file mode (for tests of the trust checks).
pub(crate) fn write_executable_mode(path: &Path, content: impl AsRef<[u8]>, mode: u32) {
    if let Err(error) = try_install("install", path, content.as_ref(), mode) {
        panic!("write_executable({path:?}) failed: {error}");
    }
}

/// The staging path for `path`: same directory, a name unique per process and per call, so
/// concurrent tests (even for the same target name) never share a staging file.
pub(crate) fn staging_path(path: &Path) -> PathBuf {
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
    path.with_file_name(format!(
        ".{}.{}.{seq}.staging",
        name.as_deref().unwrap_or("script"),
        std::process::id()
    ))
}

/// Stage `content`, then have `installer` (normally `install`) create `path` from it. The
/// staging file is removed on EVERY exit, so a failed write or install leaves nothing behind.
pub(crate) fn try_install(
    installer: &str,
    path: &Path,
    content: &[u8],
    mode: u32,
) -> io::Result<()> {
    let staging = staging_path(path);
    let result = std::fs::write(&staging, content).and_then(|()| {
        let status = std::process::Command::new(installer)
            .arg("-m")
            .arg(format!("{mode:o}"))
            .arg(&staging)
            .arg(path)
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "{installer} exited with {status}"
            )))
        }
    });
    let _ = std::fs::remove_file(&staging);
    result
}
