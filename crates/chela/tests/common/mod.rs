//! Fixtures shared by the integration tests of this crate.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// chela#1025: a tmux socket dir owned by one test. A child launched with
/// `TMUX_TMPDIR` set to [`OwnedTmux::dir`] (and no `TMUX`) reaches only a server
/// under it — never the ambient or the default socket, where a session that
/// happens to carry the test's target name would receive the test's input.
/// No server is started; Drop kills one if the test started it, then removes
/// the dir. Nothing in the test process's own environment is changed.
pub struct OwnedTmux(PathBuf);

impl OwnedTmux {
    pub fn new() -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        // Short: the socket path (<dir>/tmux-<uid>/default) must fit sun_path (104 on macOS).
        let dir = std::env::temp_dir().join(format!("cotmux-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("test-owned TMUX_TMPDIR");
        Self(dir)
    }

    pub fn dir(&self) -> &Path {
        &self.0
    }
}

impl Drop for OwnedTmux {
    fn drop(&mut self) {
        // "no server running" is the usual answer; a missing tmux is fine too.
        let _ = std::process::Command::new("tmux")
            .arg("kill-server")
            .env("TMUX_TMPDIR", &self.0)
            .env_remove("TMUX")
            .env_remove("TMUX_PANE")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The chela binary a session spawns. macOS offers the approval channel only to a
/// hardened-runtime build (chela#609), so there a channel session runs a signed copy.
#[allow(dead_code)]
pub fn chela_bin(approval_channel: bool) -> PathBuf {
    #[cfg(target_os = "macos")]
    if approval_channel {
        static SIGNED: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        return SIGNED.get_or_init(signed_chela).clone();
    }
    let _ = approval_channel;
    PathBuf::from(env!("CARGO_BIN_EXE_chela"))
}

/// Copies the built binary and signs the copy with `scripts/sign-macos.sh`. The path has a
/// space on purpose. Signing goes to a private name first and is renamed into place, so a
/// test process running the previous copy keeps its own file.
#[cfg(target_os = "macos")]
fn signed_chela() -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("signed chela");
    std::fs::create_dir_all(&dir).expect("signed dir");
    let staged = dir.join(format!("chela.{}", std::process::id()));
    let signed = dir.join("chela");
    let _ = std::fs::remove_file(&staged);
    std::fs::copy(env!("CARGO_BIN_EXE_chela"), &staged).expect("copy chela");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/sign-macos.sh");
    let status = std::process::Command::new(script)
        .arg(&staged)
        .status()
        .expect("sign-macos.sh");
    assert!(status.success(), "sign-macos.sh failed: {status}");
    // Each test process signs its own copy under one final name.
    std::fs::rename(&staged, &signed).expect("publish signed chela");
    signed
}
