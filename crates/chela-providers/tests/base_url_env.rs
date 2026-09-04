//! chela#127 — prove ANTHROPIC_BASE_URL env var reaches the request path.
//!
//! This is a separate test binary so the env var is process-isolated and
//! cannot race with tests in the main binary. The two tests within this
//! binary share a mutex because they mutate the same process-global var
//! and `cargo test` runs them on parallel threads (chela#430).

use std::net::TcpListener;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn env_var_redirects_read_base_url() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let url = format!("http://127.0.0.1:{}", addr.port());

    unsafe { std::env::set_var("ANTHROPIC_BASE_URL", &url) };
    let result = chela_providers::read_base_url().expect("read_base_url");
    unsafe { std::env::remove_var("ANTHROPIC_BASE_URL") };

    assert_eq!(result, url, "read_base_url must return the env var's value");
}

#[test]
fn env_var_absent_returns_default() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());

    unsafe { std::env::remove_var("ANTHROPIC_BASE_URL") };
    let result = chela_providers::read_base_url().expect("read_base_url");
    assert!(
        result.contains("anthropic.com"),
        "absent env var must return the default: {result}"
    );
}
