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
