//! chela#41: with the pin intact the file tools work as before.
#![cfg(unix)]
mod session_root_support;
use chela_tools::file_ops::{
    glob_search_with_ctx, read_file_fingerprinted_with_ctx, write_file_with_ctx,
};
use session_root_support::pinned;

#[test]
fn file_tools_work_while_the_pinned_root_is_intact() {
    let s = pinned("intact");
    let ctx = s.ctx();
    let (read, _) = read_file_fingerprinted_with_ctx("a.txt", None, None, &ctx).expect("read");
    assert_eq!(read.file.content, "hello");
    write_file_with_ctx("sub/new.txt", "x", &ctx).expect("create under a new dir");
    write_file_with_ctx("a.txt", "y", &ctx).expect("overwrite");
    assert!(glob_search_with_ctx("*.txt", None, &ctx, None).is_ok());
    s.finish();
}
