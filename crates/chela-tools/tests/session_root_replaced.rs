//! chela#41: file tools refuse once another directory took the pinned root's place.
#![cfg(unix)]
mod session_root_support;
use session_root_support::{assert_all_refused, pinned};

#[test]
fn file_tools_refuse_after_the_session_root_is_replaced_by_another_dir() {
    let s = pinned("replaced");
    let before = s.ctx();
    std::fs::rename(&s.ws, s.base.join("away")).expect("rename the root");
    std::fs::create_dir(&s.ws).expect("stand-in");
    s.plant_sentinel();
    assert_all_refused(&before);
    s.assert_standin_untouched();
    // A context built afterwards from the stand-in cwd is refused too.
    std::env::set_current_dir(&s.ws).expect("cwd into the stand-in");
    assert_all_refused(&s.ctx());
    s.assert_standin_untouched();
}
