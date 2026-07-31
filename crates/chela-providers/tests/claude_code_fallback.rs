//! chela#38 — the read-only Claude Code credential fallback, which was dead on every host.
//!
//! # What was broken, in two places at once
//!
//! `claude_code_credentials_path()` resolved to `~/.claude/credentials.json`. Claude Code writes
//! `~/.claude/`**`.`**`credentials.json`, with a leading dot. And even with the filename fixed,
//! the reader looked for a top-level `oauth` key while the real file uses `claudeAiOauth`.
//!
//! **Fixing either alone changes nothing observable**, which is what let this sit through two
//! milestones reading as "not logged in" when the truth was "looked in the wrong place". Those
//! are the same output, and that is the defect — not the filename.
//!
//! # Why these live in `tests/` and not beside the code
//!
//! They need `$CHELA_HOME` and `$CLAUDE_CONFIG_HOME` pointed at fixtures, and PR #41 established
//! the rule the hard way: a test that reads the developer's real credential store printed a live
//! OAuth token into CI-visible output. Every test here pins both, and none of them can reach a
//! real store even if the pinning is removed — the paths are constructed, not defaulted.
//!
//! The fixture token values are sentinel strings. If one ever appears in a failure message,
//! that is a leak and the assertion that produced it is wrong.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use chela_providers::{load_oauth_credentials_with_source, Credential, CredentialStore};

const SENTINEL: &str = "sk-ant-oat01-SENTINEL-fallback-fixture-not-a-real-token";

/// `CHELA_HOME` / `CLAUDE_CONFIG_HOME` are process-global, so every test here takes a turn.
fn env_lock() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn scratch(label: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time moves forward")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("chela-fallback-{label}-{unique}"));
    fs::create_dir_all(&path).expect("scratch dir");
    path
}

/// Pin BOTH stores at a fixture root and run `body`, restoring afterwards.
///
/// Returns the roots so a test can seed files: `.0` is chela's own store dir, `.1` is the
/// stand-in for `~/.claude`.
fn with_stores<T>(label: &str, body: impl FnOnce(&Path, &Path) -> T) -> T {
    let _guard = env_lock();
    let root = scratch(label);
    let own = root.join("chela-home");
    let claude = root.join("claude-home");
    fs::create_dir_all(&own).expect("own store dir");
    fs::create_dir_all(&claude).expect("claude store dir");
    std::env::set_var("CHELA_HOME", &own);
    std::env::set_var("CLAUDE_CONFIG_HOME", &claude);
    std::env::remove_var("ANTHROPIC_API_KEY");
    std::env::remove_var("ANTHROPIC_AUTH_TOKEN");

    let outcome = body(&own, &claude);

    // Left pinned at an absent path rather than unset: unsetting restores the hazard of
    // resolving to the real `$HOME` for whatever runs next (PR #41 review).
    std::env::set_var("CHELA_HOME", root.join("absent"));
    std::env::set_var("CLAUDE_CONFIG_HOME", root.join("absent"));
    fs::remove_dir_all(&root).expect("cleanup");
    outcome
}

/// Write a credential file at 0600, the mode the loader requires.
fn write_store(path: &Path, body: &str) {
    fs::write(path, body).expect("write fixture");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod fixture");
    }
}

/// The real file's shape, recorded from `~/.claude/.credentials.json` on this host by reading
/// its KEY NAMES only. The extra fields are the point: chela models none of them, and a reader
/// that rejected unknown fields would fail on every real Claude Code credential.
fn claude_code_body() -> String {
    format!(
        r#"{{"mcpOAuth": {{"some": "other-thing"}},
            "claudeAiOauth": {{
              "accessToken": "{SENTINEL}",
              "refreshToken": "{SENTINEL}-refresh",
              "expiresAt": 4102444800000,
              "refreshTokenExpiresAt": 4102444800000,
              "scopes": ["user:inference", "user:profile"],
              "subscriptionType": "max",
              "rateLimitTier": "default"
            }}}}"#
    )
}

#[test]
fn the_dotted_filename_and_the_claude_ai_oauth_key_are_both_required() {
    // The two halves of #38 in one test, because fixing either alone changes nothing: the file
    // is at the dotted name AND its key is `claudeAiOauth`. If either lookup regressed, this
    // finds no credential — which is exactly what the bug looked like for two milestones.
    with_stores("both-halves", |_own, claude| {
        write_store(&claude.join(".credentials.json"), &claude_code_body());

        let (token, source) = load_oauth_credentials_with_source()
            .expect("a readable store must not be an error")
            .expect("the credential must be FOUND — this is the whole of #38");

        assert_eq!(source.store, CredentialStore::ClaudeCode);
        assert!(
            source.path.ends_with(".credentials.json"),
            "{:?}",
            source.path
        );
        assert_eq!(source.key, "claudeAiOauth");
        assert_eq!(token.access_token, Credential::new(SENTINEL));
        assert_eq!(token.scopes, vec!["user:inference", "user:profile"]);
        assert!(token.refresh_token.is_some());
    });
}

#[test]
fn unknown_inner_fields_are_tolerated() {
    // `refreshTokenExpiresAt`, `subscriptionType` and `rateLimitTier` are in every real Claude
    // Code credential and in none of chela's types. Rejecting unknown fields would fail on the
    // only file this fallback exists to read.
    with_stores("unknown-fields", |_own, claude| {
        write_store(&claude.join(".credentials.json"), &claude_code_body());
        let loaded = load_oauth_credentials_with_source().expect("must parse");
        assert!(loaded.is_some(), "unknown inner fields must not be fatal");
    });
}

#[test]
fn the_undotted_name_still_works_and_the_dotted_one_wins() {
    // The undotted name is what M1 looked for; dropping it would silently break any host where
    // that IS the filename. Both present: the dotted one is tried first and must win.
    with_stores("both-names", |_own, claude| {
        write_store(
            &claude.join("credentials.json"),
            &format!(r#"{{"oauth": {{"accessToken": "{SENTINEL}-undotted"}}}}"#),
        );
        let (token, source) = load_oauth_credentials_with_source()
            .expect("readable")
            .expect("the undotted name must still be read");
        assert_eq!(source.key, "oauth");
        assert_eq!(
            token.access_token,
            Credential::new(format!("{SENTINEL}-undotted"))
        );

        write_store(&claude.join(".credentials.json"), &claude_code_body());
        let (token, source) = load_oauth_credentials_with_source()
            .expect("readable")
            .expect("found");
        assert!(source.path.ends_with(".credentials.json"));
        assert_eq!(
            token.access_token,
            Credential::new(SENTINEL),
            "the dotted file must take precedence"
        );
    });
}

#[test]
fn chelas_own_store_is_preferred_over_the_fallback() {
    // The fallback is a fallback. A credential chela minted itself must win, or a `chela login`
    // would appear to do nothing on a host that also has Claude Code installed.
    with_stores("own-wins", |own, claude| {
        write_store(&claude.join(".credentials.json"), &claude_code_body());
        write_store(
            &own.join("credentials.json"),
            &format!(r#"{{"oauth": {{"accessToken": "{SENTINEL}-own"}}}}"#),
        );

        let (token, source) = load_oauth_credentials_with_source()
            .expect("readable")
            .expect("found");
        assert_eq!(source.store, CredentialStore::Chela);
        assert_eq!(
            token.access_token,
            Credential::new(format!("{SENTINEL}-own"))
        );
    });
}

#[test]
fn absence_advances_to_the_next_candidate_but_a_failure_stops() {
    // PR #20 review F3, preserved across two candidate paths: a file that is not there moves on
    // to the next; a file that IS there and cannot be understood is an ERROR naming it. The
    // second half is what stops "corrupt store" being reported as "not logged in".
    with_stores("absence-advances", |_own, claude| {
        // Only the undotted one exists — absence of the dotted name must not be fatal.
        write_store(
            &claude.join("credentials.json"),
            &format!(r#"{{"oauth": {{"accessToken": "{SENTINEL}-second"}}}}"#),
        );
        let found = load_oauth_credentials_with_source().expect("absence is not an error");
        assert!(
            found.is_some(),
            "absence of the FIRST candidate must advance"
        );
    });

    with_stores("failure-stops", |_own, claude| {
        write_store(&claude.join(".credentials.json"), "{ not json at all");
        write_store(
            &claude.join("credentials.json"),
            &format!(r#"{{"oauth": {{"accessToken": "{SENTINEL}-second"}}}}"#),
        );
        let error = load_oauth_credentials_with_source()
            .expect_err("a corrupt store must be an error, not a silent skip");
        let rendered = error.to_string();
        assert!(
            rendered.contains(".credentials.json"),
            "the error must name the file that failed: {rendered}"
        );
        assert!(
            !rendered.contains("sk-ant"),
            "no credential material in an error message"
        );
    });
}

#[test]
fn a_store_behind_a_symlink_is_refused() {
    // "Do not follow symlinks out of ~/.claude" (chela#38). Refusing every symlink is stronger
    // than checking where it points, and it is what keeps the search inside the directory.
    #[cfg(unix)]
    with_stores("symlink", |_own, claude| {
        let outside = claude.join("elsewhere.json");
        write_store(&outside, &claude_code_body());
        std::os::unix::fs::symlink(&outside, claude.join(".credentials.json"))
            .expect("create symlink");

        let error = load_oauth_credentials_with_source()
            .expect_err("a symlinked credential store must be refused");
        assert!(
            error.to_string().contains("symlink"),
            "the refusal must say why: {error}"
        );
    });
}

#[test]
fn a_group_writable_store_is_refused() {
    // A credential file anyone can replace is substitutable, and reading it is how an attacker
    // gets chela to use their token. Read-only-to-us does not make it safe to read.
    #[cfg(unix)]
    with_stores("lax-mode", |_own, claude| {
        use std::os::unix::fs::PermissionsExt;
        let path = claude.join(".credentials.json");
        fs::write(&path, claude_code_body()).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).expect("chmod");

        let error = load_oauth_credentials_with_source()
            .expect_err("a world-writable credential store must be refused");
        assert!(error.to_string().contains("writable"), "{error}");
    });
}
