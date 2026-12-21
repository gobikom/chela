//! chela#41: file tools refuse once the pinned session root is renamed away.
#![cfg(unix)]
mod session_root_support;
use session_root_support::{assert_all_refused, pinned};

#[test]
fn file_tools_refuse_after_the_session_root_is_renamed() {
    let s = pinned("renamed");
    let ctx = s.ctx();
    std::fs::rename(&s.ws, s.base.join("away")).expect("rename the root");
    assert_all_refused(&ctx);
    s.finish();
}
