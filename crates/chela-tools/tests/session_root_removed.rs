//! chela#41: file tools refuse once the pinned session root was removed.
#![cfg(unix)]
mod session_root_support;
use session_root_support::{assert_all_refused, pinned};

#[test]
fn file_tools_refuse_after_the_session_root_is_removed() {
    let s = pinned("removed");
    let ctx = s.ctx();
    std::fs::remove_dir_all(&s.ws).expect("remove the root");
    assert_all_refused(&ctx);
    assert!(!s.ws.exists(), "nothing was recreated at the old path");
}
