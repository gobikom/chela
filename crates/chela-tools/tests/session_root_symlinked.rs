//! chela#41: file tools refuse once the pinned root's path became a symlink.
#![cfg(unix)]
mod session_root_support;
use session_root_support::{assert_all_refused, pinned};

#[test]
fn file_tools_refuse_after_the_session_root_is_replaced_by_a_symlink() {
    let s = pinned("symlinked");
    let away = s.base.join("away");
    std::fs::rename(&s.ws, &away).expect("rename the root");
    std::os::unix::fs::symlink(&away, &s.ws).expect("symlink at the old path");
    // The symlink leads to the moved original, which holds the real file; plant the
    // sentinel there (through the link) and check nothing reached it.
    s.plant_sentinel();
    assert_all_refused(&s.ctx());
    s.assert_standin_untouched();
}
