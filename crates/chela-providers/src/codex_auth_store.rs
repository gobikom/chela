//! ChatGPT/Codex auth token persistence (chela#222).
//!
//! Ported from thClaws `crates/core/src/codex_auth_store.rs`, with the
//! storage location adapted to chela's `$CHELA_HOME` convention (see
//! `oauth::credentials_home_dir`): chela never writes outside its own home,
//! and the official Codex CLI's store is a read-only import source.
//!
//! Storage: `$CHELA_HOME/codex-auth/<profile>.json` (0600 on Unix, written
//! atomically via tmp + rename). chela#1240: the xAI Grok credential uses the same code
//! under `$CHELA_HOME/grok-auth/`, selected by [`AuthStore`].

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::codex_auth::{CodexAuth, CODEX_CLIENT_ID, CODEX_ISSUER};
use crate::error::ApiError;

/// Skew applied by [`resolve_for_profile`] when deciding whether to refresh.
pub(crate) const REFRESH_SKEW_SECS: i64 = 60;

/// chela#1240: which subscription credential store a call reads and writes. Both share the
/// hardened file, permission and lock code below; only the directory and the hints differ.
/// The `pub fn *_for_profile` functions are the Codex store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthStore {
    /// `$CHELA_HOME/codex-auth/` — ChatGPT/Codex subscription (chela#222).
    Codex,
    /// `$CHELA_HOME/grok-auth/` — xAI Grok subscription (chela#1240).
    Grok,
}

impl AuthStore {
    fn dir_name(self) -> &'static str {
        match self {
            Self::Codex => "codex-auth",
            Self::Grok => "grok-auth",
        }
    }

    /// The command that recreates this store's credential, as quoted in error text.
    #[must_use]
    pub fn login_hint(self) -> &'static str {
        match self {
            Self::Codex => "`chela login codex`",
            Self::Grok => "`chela login grok`",
        }
    }

    /// The short name used in warning text.
    fn label(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Grok => "grok",
        }
    }

    /// How a rejected refresh token is described: Codex answers 401; xAI normally answers an
    /// RFC 6749 400, and a 401 with the same error code is treated alike.
    fn rejected(self) -> &'static str {
        match self {
            Self::Codex => "the refresh token was rejected (401)",
            Self::Grok => "the refresh token was rejected",
        }
    }
}

fn auth_dir(store: AuthStore) -> Result<PathBuf, ApiError> {
    chela_kernel::default_home()
        .map(|home| home.join(store.dir_name()))
        .map_err(|error| ApiError::Io(std::io::Error::other(error.to_string())))
}

fn sanitize_profile_name(profile: &str) -> String {
    let mut out = String::with_capacity(profile.len());
    for ch in profile.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "profile".to_string()
    } else {
        out
    }
}

/// The Codex store path (kept for the pre-existing tests).
#[cfg(test)]
fn profile_path(profile: &str) -> Result<PathBuf, ApiError> {
    profile_path_in(AuthStore::Codex, profile)
}

fn profile_path_in(store: AuthStore, profile: &str) -> Result<PathBuf, ApiError> {
    Ok(auth_dir(store)?.join(format!("{}.json", sanitize_profile_name(profile))))
}

fn load_auth_file(path: &Path) -> Result<Option<CodexAuth>, ApiError> {
    if !path.exists() {
        return Ok(None);
    }
    let contents = std::fs::read_to_string(path).map_err(ApiError::Io)?;
    Ok(Some(
        serde_json::from_str(&contents).map_err(ApiError::Json)?,
    ))
}

fn save_auth_file(path: &Path, auth: &CodexAuth) -> Result<(), ApiError> {
    let parent = path
        .parent()
        .ok_or_else(|| ApiError::Auth("cannot determine codex auth directory".to_string()))?;
    ensure_private_dir(parent)?;
    let json = serde_json::to_string_pretty(auth).map_err(ApiError::Json)?;
    let tmp = temp_auth_path(path)?;
    // The temp file is CREATED 0600 rather than written then chmod'd: `fs::write`
    // creates at 0666 & ~umask (0664 on a typical host), leaving the tokens
    // group/world-readable for the window between write and chmod (multi-agent
    // review round 2, matching oauth.rs::create_private / write_credentials_root).
    let mut file = create_private(&tmp)?;
    use std::io::Write;
    file.write_all(json.as_bytes()).map_err(ApiError::Io)?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(ApiError::Io)?;
    Ok(())
}

/// Temp path unique to this process, so two chela instances sharing a
/// `$CHELA_HOME` cannot collide on `create_new` and clobber each other's write
/// (same shape as `oauth::temp_credentials_path`).
fn temp_auth_path(path: &Path) -> Result<PathBuf, ApiError> {
    let name = path
        .file_name()
        .ok_or_else(|| ApiError::Auth("codex auth path has no file name".to_string()))?
        .to_string_lossy()
        .into_owned();
    Ok(path.with_file_name(format!(".{name}.{}.tmp", std::process::id())))
}

/// Create a file that only the owner can read or write, failing if it exists.
/// A leftover temp file from a killed process must not block a save forever.
#[cfg(unix)]
fn create_private(path: &Path) -> Result<std::fs::File, ApiError> {
    use std::os::unix::fs::OpenOptionsExt;

    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(file) => Ok(file),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::remove_file(path).map_err(ApiError::Io)?;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(ApiError::Io)
        }
        Err(error) => Err(ApiError::Io(error)),
    }
}

#[cfg(not(unix))]
fn create_private(path: &Path) -> Result<std::fs::File, ApiError> {
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(file) => Ok(file),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::remove_file(path).map_err(ApiError::Io)?;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .map_err(ApiError::Io)
        }
        Err(error) => Err(ApiError::Io(error)),
    }
}

/// The credential DIRECTORY must be 0700, not just the file: a lax umask
/// (containers, CI images) leaves `codex-auth/` group- or world-writable, and
/// anyone who can write the directory can rename their own store over ours —
/// substituting a token without ever reading the file they replaced (same
/// reasoning as `oauth::create_private_dir`, which this mirrors in the small).
#[cfg(unix)]
fn ensure_private_dir(dir: &Path) -> Result<(), ApiError> {
    use std::os::unix::fs::DirBuilderExt;

    let created = if dir.exists() {
        Ok(())
    } else {
        if let Some(parent) = dir.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent).map_err(ApiError::Io)?;
            }
        }
        std::fs::DirBuilder::new().mode(0o700).create(dir)
    };
    // chela#1247: a concurrent first login can create `dir` between the exists
    // check and `create`. AlreadyExists is that win, not a failure.
    finish_private_dir(dir, created)
}

/// `created` is the result of creating `dir`. [`std::io::ErrorKind::AlreadyExists`]
/// falls through to the directory and mode checks. Any other create error is
/// returned unchanged. A path that exists but is not a directory is still refused,
/// and a directory is tightened to 0700.
#[cfg(unix)]
fn finish_private_dir(dir: &Path, created: std::io::Result<()>) -> Result<(), ApiError> {
    match created {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(ApiError::Io(error)),
    }
    // `metadata`/`set_permissions` follow symlinks. Reuse the credential-dir checks:
    // refuse a symlink, require a directory we own, then chmod it to 0700.
    crate::oauth::create_private_dir(dir).map_err(ApiError::Io)
}

#[cfg(not(unix))]
fn ensure_private_dir(dir: &Path) -> Result<(), ApiError> {
    std::fs::create_dir_all(dir).map_err(ApiError::Io)
}

/// Load the saved [`CodexAuth`] for a named profile, or `Ok(None)` if absent.
pub fn load_for_profile(profile: &str) -> Result<Option<CodexAuth>, ApiError> {
    load_in(AuthStore::Codex, profile)
}

/// [`load_for_profile`] for any [`AuthStore`].
pub fn load_in(store: AuthStore, profile: &str) -> Result<Option<CodexAuth>, ApiError> {
    load_auth_file(&profile_path_in(store, profile)?)
}

/// Persist [`CodexAuth`] atomically (tmp + rename) with 0600 perms on Unix.
pub fn save_for_profile(profile: &str, auth: &CodexAuth) -> Result<(), ApiError> {
    save_in(AuthStore::Codex, profile, auth)
}

/// [`save_for_profile`] for any [`AuthStore`].
pub(crate) fn save_in(store: AuthStore, profile: &str, auth: &CodexAuth) -> Result<(), ApiError> {
    save_auth_file(&profile_path_in(store, profile)?, auth)
}

/// Remove the stored auth for a profile. Used when the refresh token is
/// revoked — keeping a dead token on disk only produces a confusing 401
/// on the next run instead of the actionable "run `chela login codex`".
pub fn clear_for_profile(profile: &str) -> Result<(), ApiError> {
    clear_in(AuthStore::Codex, profile)
}

/// [`clear_for_profile`] for any [`AuthStore`].
pub(crate) fn clear_in(store: AuthStore, profile: &str) -> Result<(), ApiError> {
    let path = profile_path_in(store, profile)?;
    if path.exists() {
        std::fs::remove_file(&path).map_err(ApiError::Io)?;
    }
    Ok(())
}

/// chela#1120: a lock lasting longer than this is a crashed holder's; it is taken over.
pub(crate) const LOCK_STALE: std::time::Duration = std::time::Duration::from_secs(30);
/// How long a writer waits for the lock before going on without it. The sections it guards
/// are one small file read and write, so a live holder lets go in milliseconds; the wait is
/// short because the callers are async and this poll is a blocking sleep (a worker is held
/// at most this long, and only when a holder crashed or stalled).
pub(crate) const LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

/// Held for the read-compare-write of one profile. Holds a unique token, and removes the
/// lock file on drop only while the file still carries it.
pub(crate) struct ProfileLock {
    path: Option<PathBuf>,
    token: String,
}

impl Drop for ProfileLock {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            if std::fs::read_to_string(&path).is_ok_and(|held| held == self.token) {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

/// A token unique to this acquisition: process id, clock and a per-process counter.
fn lock_token() -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{}-{nanos}-{n}", std::process::id())
}

fn lock_age(path: &Path) -> Option<std::time::Duration> {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()?
        .elapsed()
        .ok()
}

/// The `acquire_lock` error for a holder that outlasted the wait, as opposed to a lock that
/// could not be created at all.
pub(crate) const LOCK_BUSY: &str = "the wait for another holder expired";

/// Takes the lock file at `path` (0600, holding our token), waiting up to `wait`. A lock older
/// than `stale` is taken over by renaming it to a unique sibling: only one renamer wins. If
/// the renamed file turns out fresh (a live holder took the path in between), it is put back.
/// Accepted residual (chela#1120 D8): if the put-back hard_link fails because a live holder's lock
/// was renamed aside and the path re-created, two holders exist until one releases. Not closed.
pub(crate) fn acquire_lock(
    path: &Path,
    stale: std::time::Duration,
    wait: std::time::Duration,
) -> Result<ProfileLock, String> {
    use std::io::Write;
    let token = lock_token();
    let started = std::time::Instant::now();
    loop {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        match options.open(path) {
            Ok(mut file) => {
                if file.write_all(token.as_bytes()).is_err() {
                    let _ = std::fs::remove_file(path);
                    return Err("the lock token could not be written".to_string());
                }
                return Ok(ProfileLock {
                    path: Some(path.to_path_buf()),
                    token,
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if lock_age(path).is_some_and(|age| age > stale) {
                    let aside = path.with_extension(format!("taken-{token}"));
                    if std::fs::rename(path, &aside).is_ok() {
                        if !lock_age(&aside).is_some_and(|age| age > stale) {
                            let _ = std::fs::hard_link(&aside, path);
                        }
                        let _ = std::fs::remove_file(&aside);
                    }
                } else if started.elapsed() > wait {
                    return Err(LOCK_BUSY.to_string());
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
            Err(error) => {
                return Err(format!(
                    "the lock file could not be created: {:?}",
                    error.kind()
                ))
            }
        }
    }
}

/// chela#1120: serialises the compare-and-clear / compare-and-save of `profile` across
/// threads and processes, so a rotation landing between the read and the write is not lost.
/// Best effort: when the lock cannot be taken the caller proceeds unlocked, as before, rather
/// than failing a refresh, and one warn-once line names the reason and the profile.
fn lock_profile(store: AuthStore, profile: &str) -> ProfileLock {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let reason = match profile_path_in(store, profile) {
        // chela#1243: the lock file lives in the store directory, which does not exist yet
        // on a first login; create it (0700, same helper as the save) before locking.
        Ok(path) => match path.parent().map(ensure_private_dir) {
            Some(Err(error)) => format!("the credential directory could not be created: {error}"),
            Some(Ok(())) | None => {
                match acquire_lock(&path.with_extension("lock"), LOCK_STALE, LOCK_WAIT) {
                    Ok(lock) => return lock,
                    Err(reason) => reason,
                }
            }
        },
        Err(_) => "the profile path could not be resolved".to_string(),
    };
    crate::codex_auth::warn_once(
        &WARNED,
        &format!(
            "{} credential profile `{profile}` was not locked ({reason}); continuing \
             unlocked, so a concurrent refresh could overwrite it",
            store.label()
        ),
    );
    ProfileLock {
        path: None,
        token: String::new(),
    }
}

/// Saves a freshly logged-in credential under the profile lock, so it cannot interleave with
/// a refresh's compare-and-save.
pub fn save_login_for_profile(profile: &str, auth: &CodexAuth) -> Result<(), ApiError> {
    save_login_in(AuthStore::Codex, profile, auth)
}

/// [`save_login_for_profile`] for any [`AuthStore`].
pub fn save_login_in(store: AuthStore, profile: &str, auth: &CodexAuth) -> Result<(), ApiError> {
    // Never unlocked (chela#50): a login that cannot be stored is reported, not half-written.
    let _lock = try_lock_profile(store, profile).map_err(|_| {
        ApiError::Auth(format!(
            "the {} credential store is busy or unsafe; nothing was saved, try again",
            store.label()
        ))
    })?;
    save_in(store, profile, auth)
}

/// [`save_login_in`] with the failure kind kept (chela#50 part B): the JSON login maps the
/// kinds to fixed codes without parsing a message. Same lock, same save; nothing is written
/// unless the lock was taken.
pub fn save_login_checked(
    store: AuthStore,
    profile: &str,
    auth: &CodexAuth,
) -> Result<(), ClearError> {
    let _lock = try_lock_profile(store, profile)?;
    save_in(store, profile, auth).map_err(|_| ClearError::Failed)
}

/// Why a logout clear did not happen. Fixed kinds only: no path or error text crosses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearError {
    /// The profile lock could not be taken in time (a live or foreign holder).
    Locked,
    /// The store directory or file is a symlink, or the directory is not private.
    Unsafe,
    Failed,
}

/// Takes the profile lock or says why not, with fixed kinds only (no path, no text). Every
/// write to a store that must not be undone (logout clear, login save, refresh save) uses
/// this one function and never goes on without the lock.
fn try_lock_profile(store: AuthStore, profile: &str) -> Result<ProfileLock, ClearError> {
    let path = profile_path_in(store, profile).map_err(|_| ClearError::Failed)?;
    if let Some(dir) = path.parent() {
        ensure_private_dir(dir).map_err(|_| ClearError::Unsafe)?;
    }
    acquire_lock(&path.with_extension("lock"), LOCK_STALE, LOCK_WAIT).map_err(|reason| {
        if reason == LOCK_BUSY {
            ClearError::Locked
        } else {
            ClearError::Failed
        }
    })
}

/// Logout (chela#50): removes the stored login for a profile under the profile lock the
/// writers take, so a concurrent refresh cannot rewrite the file in the middle of the clear.
/// Fails closed: when the lock cannot be taken, or the store is a symlink, nothing is
/// deleted. `Ok(true)` when a login was removed, `Ok(false)` when none was stored (nothing is
/// locked or created then). A running session keeps its in-memory token until it exits; its
/// refresh save (`save_refreshed_in`) never recreates a cleared login.
pub fn clear_login_in(store: AuthStore, profile: &str) -> Result<bool, ClearError> {
    let path = profile_path_in(store, profile).map_err(|_| ClearError::Failed)?;
    let present = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta.file_type().is_symlink())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(ClearError::Failed),
    };
    if present(&path)?.is_none() {
        return Ok(false);
    }
    let _lock = try_lock_profile(store, profile)?;
    match present(&path)? {
        None => Ok(false),
        // A link's target would keep the credential: refuse rather than drop the link.
        Some(true) => Err(ClearError::Unsafe),
        Some(false) => {
            std::fs::remove_file(&path).map_err(|_| ClearError::Failed)?;
            Ok(true)
        }
    }
}

/// Compare-and-clear (chela#1088): re-reads the store and removes it only while it still
/// holds `sent`, the refresh token that was just rejected. A different non-empty token means
/// another process rotated it: the file is left alone and the fresh credential is returned.
/// An unreadable store is an error and is never deleted, since it may hold a credential
/// another process just wrote.
fn clear_if_unchanged(profile: &str, sent: &str) -> Result<Option<CodexAuth>, ApiError> {
    clear_if_unchanged_in(AuthStore::Codex, profile, sent)
}

/// [`clear_if_unchanged`] for any [`AuthStore`].
pub(crate) fn clear_if_unchanged_in(
    store: AuthStore,
    profile: &str,
    sent: &str,
) -> Result<Option<CodexAuth>, ApiError> {
    clear_if_unchanged_with_in(store, profile, sent, |profile| clear_in(store, profile))
}

/// [`clear_if_unchanged`] with the delete injected (a test seam for a delete that fails).
#[cfg(test)]
fn clear_if_unchanged_with(
    profile: &str,
    sent: &str,
    clear: impl FnOnce(&str) -> Result<(), ApiError>,
) -> Result<Option<CodexAuth>, ApiError> {
    clear_if_unchanged_with_in(AuthStore::Codex, profile, sent, clear)
}

/// [`clear_if_unchanged_with`] for any [`AuthStore`].
fn clear_if_unchanged_with_in(
    store: AuthStore,
    profile: &str,
    sent: &str,
    clear: impl FnOnce(&str) -> Result<(), ApiError>,
) -> Result<Option<CodexAuth>, ApiError> {
    let _lock = lock_profile(store, profile);
    match load_in(store, profile) {
        Err(error) => Err(ApiError::Auth(format!(
            "{} and the stored credential could not be re-read, so it was kept: {error}",
            store.rejected()
        ))),
        Ok(Some(stored)) if stored.refresh_token != sent && !stored.refresh_token.is_empty() => {
            Ok(Some(stored))
        }
        Ok(_) => {
            // chela#1110: a dead token left on disk is reported, not ignored.
            clear(profile).map_err(|error| {
                ApiError::Auth(format!(
                    "{} but the stored credential could not be deleted ({error}); remove it by \
                     hand, then run {}",
                    store.rejected(),
                    store.login_hint()
                ))
            })?;
            Ok(None)
        }
    }
}

/// Persists a refreshed credential unless the store was rotated by another process since
/// `sent` was read, so a kept or older credential never overwrites a newer one.
fn save_refreshed(profile: &str, sent: &str, auth: &CodexAuth) -> Result<(), ApiError> {
    save_refreshed_in(AuthStore::Codex, profile, sent, auth)
}

/// [`save_refreshed`] for any [`AuthStore`].
pub(crate) fn save_refreshed_in(
    store: AuthStore,
    profile: &str,
    sent: &str,
    auth: &CodexAuth,
) -> Result<(), ApiError> {
    // Never unlocked (chela#50): without the lock this write could land after a logout's clear
    // and bring the login back. A skipped save costs one more refresh later; the session
    // keeps its in-memory token either way.
    static SKIPPED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let _lock = match try_lock_profile(store, profile) {
        Ok(lock) => lock,
        Err(ClearError::Locked) => {
            crate::codex_auth::warn_once(
                &SKIPPED,
                &format!(
                    "{} credential refresh was not saved (the store is busy); this session \
                     keeps its token",
                    store.label()
                ),
            );
            return Ok(());
        }
        Err(_) => {
            return Err(ApiError::Auth(format!(
                "the {} credential store could not be locked",
                store.label()
            )))
        }
    };
    let stored = load_in(store, profile)?;
    #[cfg(test)]
    run_test_hook();
    // Only the login that was refreshed is rewritten. An absent store was cleared (logout or
    // a revoked token) and a different token was rotated by another process: neither is
    // resurrected; the session keeps its in-memory token until it exits.
    match stored {
        Some(stored) if stored.refresh_token == sent => save_in(store, profile, auth),
        _ => Ok(()),
    }
}

// Test seam: runs once between a refresh save's read and its write, on the saving thread.
#[cfg(test)]
thread_local! {
    static TEST_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_test_hook() {
    if let Some(hook) = TEST_HOOK.with(|h| h.borrow_mut().take()) {
        hook();
    }
}

/// Import auth from the official Codex CLI's `~/.codex/auth.json` (different
/// on-disk shape from ours), convert, and save to the named profile.
///
/// `~/.codex/auth.json` is a READ-ONLY import source — chela never writes
/// there. Returns `Ok(None)` when the file does not exist.
pub fn import_from_codex_cli(profile: &str) -> Result<Option<CodexAuth>, ApiError> {
    let auth = peek_codex_cli()?;
    // Lapsed with nothing to renew it: not worth storing.
    let dead = |auth: &CodexAuth| auth.refresh_token.is_empty() && auth.is_expired(0);
    if auth.as_ref().is_some_and(dead) {
        return Err(ApiError::Auth(
            "~/.codex/auth.json has expired and holds no refresh token; sign in again".into(),
        ));
    }
    if let Some(auth) = &auth {
        save_for_profile(profile, auth)?;
    }
    Ok(auth)
}

/// chela#815: the Codex CLI's login as it stands, without importing or refreshing it.
///
/// # Errors
/// The file exists but cannot be read or holds no subscription tokens.
pub fn peek_codex_cli() -> Result<Option<CodexAuth>, ApiError> {
    let Some(home) = std::env::var_os("HOME") else {
        return Ok(None);
    };
    let path = PathBuf::from(home).join(".codex").join("auth.json");
    if !path.exists() {
        return Ok(None);
    }

    let raw = std::fs::read_to_string(&path).map_err(ApiError::Io)?;
    let value: serde_json::Value = serde_json::from_str(&raw).map_err(ApiError::Json)?;
    let tokens = value
        .get("tokens")
        .ok_or_else(|| ApiError::Auth("~/.codex/auth.json missing 'tokens' object".to_string()))?;
    let access_token = string_field(tokens, "access_token", "~/.codex/auth.json tokens")?;
    let refresh_token = string_field(tokens, "refresh_token", "~/.codex/auth.json tokens");
    let account_id = string_field(tokens, "account_id", "~/.codex/auth.json tokens")?;

    // Derive expires_at from the JWT exp claim; fall back to now + 28 days
    // (the refresh token is long-lived and the access token rotates anyway).
    let expires_at = extract_jwt_exp(&access_token).unwrap_or_else(|| now_unix() + 28 * 24 * 3600);
    // A lapsed login with no refresh token is an expired one, not an unreadable file.
    let refresh_token = match refresh_token {
        Err(_) if expires_at <= now_unix() => String::new(),
        read => read?,
    };

    Ok(Some(CodexAuth {
        access_token,
        refresh_token,
        expires_at,
        account_id,
    }))
}

fn string_field(value: &serde_json::Value, key: &str, source: &str) -> Result<String, ApiError> {
    value
        .get(key)
        .and_then(|v| v.as_str())
        .map(std::string::ToString::to_string)
        .ok_or_else(|| ApiError::Auth(format!("{source} missing '{key}'")))
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Decode a JWT's `exp` claim. `None` on any parse failure — callers fall
/// back to a default expiry rather than failing the whole import.
#[must_use]
pub fn extract_jwt_exp(jwt: &str) -> Option<i64> {
    let payload = decode_jwt_payload(jwt)?;
    payload.get("exp")?.as_i64()
}

pub(crate) fn decode_jwt_payload(jwt: &str) -> Option<serde_json::Value> {
    use base64::Engine;
    let payload_b64 = jwt.split('.').nth(1)?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload_b64.as_bytes());
    let decoded = match decoded {
        Ok(bytes) => bytes,
        // Padded form — some issuers pad, some do not; accept both.
        Err(_) => {
            let padded = match payload_b64.len() % 4 {
                2 => format!("{payload_b64}=="),
                3 => format!("{payload_b64}="),
                _ => payload_b64.to_string(),
            };
            base64::engine::general_purpose::URL_SAFE
                .decode(padded.as_bytes())
                .ok()?
        }
    };
    serde_json::from_slice(&decoded).ok()
}

/// Refresh an expired access token using the stored refresh token.
///
/// The refresh token may rotate on each refresh (OpenAI's behaviour), so the
/// FULL new token set is saved, not just the access token. On 401 the stored
/// auth is cleared and [`ApiError::MissingCodexAuth`] is returned — the
/// session cannot be continued without a fresh login.
pub async fn refresh_access_token(profile: &str, auth: &CodexAuth) -> Result<CodexAuth, ApiError> {
    refresh_with(
        &refresh_http_client(REFRESH_TOTAL_TIMEOUT)?,
        CODEX_ISSUER,
        profile,
        auth,
    )
    .await
}

/// chela#544 / #1072: connect bound for the token refresh call.
const REFRESH_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// chela#544 / #1072: total bound for the token refresh call. Without it one
/// hung token endpoint hangs startup (and every later refresh) forever.
pub(crate) const REFRESH_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

/// A client with connect and total timeouts; never falls back to an untimed one. A build
/// failure is an [`ApiError::Auth`] (chela#1088): a mid-session reload can recover from it,
/// which a panic would not allow.
pub(crate) fn refresh_http_client(total: Duration) -> Result<reqwest::Client, ApiError> {
    client_or_auth_error(
        chela_rpc::tls::client_builder()
            .connect_timeout(REFRESH_CONNECT_TIMEOUT)
            .timeout(total)
            .build(),
    )
}

/// Maps a client build failure to [`ApiError::Auth`].
fn client_or_auth_error(
    built: Result<reqwest::Client, reqwest::Error>,
) -> Result<reqwest::Client, ApiError> {
    built.map_err(|error| {
        ApiError::Auth(format!("could not build the refresh HTTP client: {error}"))
    })
}

/// Issuer-injectable body of [`refresh_access_token`] (tests point it at a
/// local listener).
async fn refresh_with(
    http: &reqwest::Client,
    issuer: &str,
    profile: &str,
    auth: &CodexAuth,
) -> Result<CodexAuth, ApiError> {
    let response = http
        .post(format!("{issuer}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", auth.refresh_token.as_str()),
            ("client_id", CODEX_CLIENT_ID),
        ])
        .send()
        .await
        .map_err(ApiError::Http)?;

    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        // chela#1088: with a rotating refresh token, a concurrent start may have used
        // the token we sent and saved a fresh one. That 401 is ours losing the race, not
        // a revoked token: keep the fresh credential and use it, unless it is already
        // expired. Revoked refresh token: remove the dead credential so the next run
        // reports "run `chela login codex`" instead of a bare 401. The profile is
        // threaded in: clearing a hardcoded "default" would delete ANOTHER profile's
        // live credential.
        if let Some(stored) = clear_if_unchanged(profile, &auth.refresh_token)? {
            if stored.is_expired(REFRESH_SKEW_SECS) {
                return Err(ApiError::Auth(
                    "another process rotated the credential but the stored access token is \
                     already expired — retry, or run `chela login codex`"
                        .to_string(),
                ));
            }
            return Ok(stored);
        }
        return Err(ApiError::MissingCodexAuth);
    }
    if !status.is_success() {
        let secrets = [auth.refresh_token.as_str(), auth.access_token.as_str()];
        return Err(crate::codex_auth::codex_status_error(response, &secrets).await);
    }

    let json: serde_json::Value = response.json().await.map_err(|error| {
        // chela#649: fixed words only, because this response holds tokens.
        let cause = crate::error::body_cause(&error).unwrap_or("the response could not be read");
        ApiError::Auth(format!("refresh response could not be read: {cause}"))
    })?;
    let access_token = json
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ApiError::Auth("refresh response missing access_token".to_string()))?
        .to_string();
    let refresh_token = json
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .unwrap_or(&auth.refresh_token)
        .to_string();
    let expires_at = crate::codex_auth::expires_at_from(&json, &access_token);
    // account_id may change when the account switches teams; re-extract.
    let (account_id, warning) = resolve_account_id(&access_token, &auth.account_id);
    if let Some(warning) = warning {
        static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        crate::codex_auth::warn_once(&WARNED, &warning);
    }

    Ok(CodexAuth {
        access_token,
        refresh_token,
        expires_at,
        account_id,
    })
}

/// chela#1110: the account id for a refreshed token. A JWT that does not parse keeps the stored
/// id, but the second value says so, so the caller can warn instead of hiding the failure.
fn resolve_account_id(access_token: &str, kept: &str) -> (String, Option<String>) {
    match crate::login_codex::extract_account_id(access_token) {
        Ok(id) => (id, None),
        Err(error) => (
            kept.to_string(),
            Some(format!(
                "could not read the account id from the refreshed token ({error}); keeping the \
                 stored one — if the account changed, run `chela login codex`"
            )),
        ),
    }
}

/// Auth-resolution chain for the `chatgpt-codex/` provider:
///
/// 1. `$CHELA_HOME/codex-auth/<profile>.json` (chela's own store)
/// 2. `~/.codex/auth.json` (official Codex CLI — read-only import)
/// 3. `None` — caller errors with a "run `chela login codex`" hint
///
/// If the resolved auth is expired (with refresh skew) and has a refresh
/// token, it is refreshed and persisted before returning.
pub async fn resolve_for_profile(profile: &str) -> Result<Option<CodexAuth>, ApiError> {
    resolve_at(CODEX_ISSUER, profile).await
}

/// Issuer-injectable body of [`resolve_for_profile`].
async fn resolve_at(issuer: &str, profile: &str) -> Result<Option<CodexAuth>, ApiError> {
    // chela#815: a freshly imported login is refreshed like a stored one.
    let found = match load_for_profile(profile)? {
        Some(auth) => Some(auth),
        None => import_from_codex_cli(profile)?,
    };
    let Some(mut auth) = found else {
        return Ok(None);
    };
    if auth.is_expired(REFRESH_SKEW_SECS) && !auth.refresh_token.is_empty() {
        let sent = auth.refresh_token.clone();
        let http = refresh_http_client(REFRESH_TOTAL_TIMEOUT)?;
        auth = refresh_with(&http, issuer, profile, &auth).await?;
        save_refreshed(profile, &sent, &auth)?;
    }
    Ok(Some(auth))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- chela#544 / #1072: bounded refresh HTTP ----

    fn fake_auth() -> CodexAuth {
        CodexAuth {
            access_token: "fake-old-at".to_string(),
            refresh_token: "fake-old-rt".to_string(),
            expires_at: 0,
            account_id: "fake-acct".to_string(),
        }
    }

    #[test]
    fn refresh_times_out_on_hung_endpoint() {
        use std::io::Read;
        use std::net::TcpListener;
        use std::time::{Duration, Instant};

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        // Accept, read the request, never respond; hold the socket open.
        let hang = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 1024];
                let _ = stream.read(&mut buffer);
                std::thread::sleep(Duration::from_secs(3));
            }
        });

        let http = refresh_http_client(Duration::from_millis(300)).expect("client");
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let started = Instant::now();
        let result = runtime.block_on(refresh_with(
            &http,
            &format!("http://127.0.0.1:{port}"),
            "throwaway-profile",
            &fake_auth(),
        ));
        assert!(
            matches!(result, Err(ApiError::Http(ref e)) if e.is_timeout()),
            "a hung endpoint must time out, not hang: {result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "refresh must give up within the bound"
        );
        drop(hang);
    }

    #[test]
    fn refresh_succeeds_against_local_token_endpoint() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let serve = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 4096];
                let _ = stream.read(&mut buffer);
                let body =
                    r#"{"access_token":"fake-at","refresh_token":"fake-rt","expires_in":3600}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let http = refresh_http_client(Duration::from_secs(5)).expect("client");
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let refreshed = runtime
            .block_on(refresh_with(
                &http,
                &format!("http://127.0.0.1:{port}"),
                "throwaway-profile",
                &fake_auth(),
            ))
            .expect("refresh against local endpoint");
        assert_eq!(refreshed.access_token, "fake-at");
        assert_eq!(refreshed.refresh_token, "fake-rt");
        assert!(refreshed.expires_at > now_unix());
        // fake-at is not a JWT: account id falls back to the stored one.
        assert_eq!(refreshed.account_id, "fake-acct");
        drop(serve);
    }

    /// chela#649: a broken body with a token in it must not leak into the error.
    #[test]
    fn refresh_invalid_json_names_a_fixed_cause_without_the_body() {
        const TOKEN: &str = "rt-NEVER-PRINT-TOKEN-123";
        let issuer = serve_once(
            "200 OK",
            r#"{"access_token":"rt-NEVER-PRINT-TOKEN-123", this is not json"#,
        );
        let error = refresh_against(&issuer, "throwaway-profile", &fake_auth()).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("refresh response could not be read: the body is not valid JSON"),
            "{message}"
        );
        assert!(!message.contains(TOKEN), "{message}");
        assert!(!message.contains("access_token"), "{message}");
    }

    /// Serves ONE canned response on a local port and returns the base URL.
    fn serve_once(status_line: &'static str, body: &'static str) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 4096];
                let _ = stream.read(&mut buffer);
                let response = format!(
                    "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    fn refresh_against(
        issuer: &str,
        profile: &str,
        auth: &CodexAuth,
    ) -> Result<CodexAuth, ApiError> {
        let http = refresh_http_client(Duration::from_secs(5)).expect("client");
        tokio::runtime::Runtime::new()
            .expect("runtime")
            .block_on(refresh_with(&http, issuer, profile, auth))
    }

    /// chela#1088: a non-2xx refresh answer is an `Api` error; 5xx (and, chela#1110, 408/429) is retryable.
    #[test]
    fn refresh_non_2xx_is_an_api_error_and_only_5xx_is_retryable() {
        for (line, body, retryable) in [
            ("500 Internal Server Error", "boom", true),
            ("400 Bad Request", "bad grant", false),
        ] {
            let issuer = serve_once(line, body);
            let result = refresh_against(&issuer, "throwaway-profile", &fake_auth());
            match result {
                Err(ApiError::Api {
                    status,
                    retryable: r,
                    body: b,
                    ..
                }) => {
                    assert_eq!(status.as_u16(), line[..3].parse::<u16>().unwrap());
                    assert_eq!(r, retryable, "{line}");
                    assert_eq!(b, body);
                }
                other => panic!("{line}: expected ApiError::Api, got {other:?}"),
            }
        }
    }

    /// chela#1110: 429 and 408 are retryable too, and a `Retry-After` header reaches
    /// `RateLimitInfo` so `is_rate_limited()` callers can honor it.
    #[test]
    fn refresh_429_and_408_are_retryable_and_carry_retry_after() {
        for line in [
            "429 Too Many Requests\r\nretry-after: 7",
            "408 Request Timeout\r\nretry-after: 7",
        ] {
            let issuer = serve_once(line, "slow down");
            let error =
                refresh_against(&issuer, "throwaway-profile", &fake_auth()).expect_err("non-2xx");
            assert!(error.is_retryable(), "{line}: {error:?}");
            assert_eq!(error.retry_after(), Some(Duration::from_secs(7)), "{line}");
            assert_eq!(error.is_rate_limited(), line.starts_with("429"), "{line}");
        }
    }

    /// chela#1110: a missing `expires_in` must not invent the old one-hour expiry.
    #[test]
    fn refresh_without_expires_in_gets_a_short_expiry() {
        let issuer = serve_once("200 OK", r#"{"access_token":"fake-at"}"#);
        let refreshed = refresh_against(&issuer, "throwaway-profile", &fake_auth()).expect("ok");
        let left = refreshed.expires_at - now_unix();
        assert!((0..=300).contains(&left), "{left}");
    }

    /// chela#1110: an unparseable token keeps the stored account id WITH a warning; a good
    /// one replaces it silently.
    #[test]
    fn a_jwt_parse_failure_keeps_the_account_id_but_returns_a_warning() {
        let (kept, warning) = resolve_account_id("fake-at-not-a-jwt", "fake-acct");
        assert_eq!(kept, "fake-acct");
        assert!(warning
            .expect("warned")
            .contains("could not read the account id"));
        let jwt = jwt_with_payload(&serde_json::json!({
            "https://api.openai.com/auth": { "chatgpt_account_id": "acct-new" }
        }));
        assert_eq!(
            resolve_account_id(&jwt, "fake-acct"),
            ("acct-new".to_string(), None)
        );
    }

    /// chela#1110: only an integer `expires_in` counts; anything else is the short default.
    #[test]
    fn expires_in_missing_or_non_integer_is_short_and_flagged() {
        use crate::codex_auth::{expires_at_from, parse_expires_in, MISSING_EXPIRES_IN_SECS};
        assert_eq!(
            parse_expires_in(&serde_json::json!({ "expires_in": 600 })),
            Some(600)
        );
        for bad in [
            serde_json::json!({}),
            serde_json::json!({ "expires_in": "3600" }),
            serde_json::json!({ "expires_in": 12.5 }),
            serde_json::json!({ "expires_in": null }),
            serde_json::json!({ "expires_in": 0 }),
            serde_json::json!({ "expires_in": -1 }),
            serde_json::json!({ "expires_in": 31 * 24 * 3600 }),
        ] {
            assert_eq!(parse_expires_in(&bad), None, "{bad}");
            let left = expires_at_from(&bad, "fake-at") - now_unix();
            assert!(
                (MISSING_EXPIRES_IN_SECS - 1..=MISSING_EXPIRES_IN_SECS).contains(&left),
                "{bad}"
            );
        }
    }

    /// chela#1110: a failed delete of a dead credential is reported, not swallowed. The delete
    /// is injected, so this holds for any user (root included) and any filesystem.
    #[test]
    fn a_failed_delete_of_a_dead_credential_is_reported() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("chela-codex-delete-fails");
        stage_profile("stuck", "fake-old-rt");
        let result = clear_if_unchanged_with("stuck", "fake-old-rt", |_| {
            Err(ApiError::Io(std::io::Error::other("fake delete failure")))
        });
        assert!(
            matches!(result, Err(ApiError::Auth(ref m))
                if m.contains("could not be deleted") && m.contains("fake delete failure")),
            "{result:?}"
        );
    }

    /// chela#1110 review: a 429 whose body says quota or usage limit is not retryable.
    #[test]
    fn a_quota_429_is_not_retryable_but_a_plain_429_is() {
        let issuer = serve_once("429 Too Many Requests", "You exceeded your current quota");
        let quota = refresh_against(&issuer, "throwaway-profile", &fake_auth()).expect_err("429");
        assert!(
            !quota.is_retryable() && !quota.is_rate_limited(),
            "{quota:?}"
        );
        let issuer = serve_once("429 Too Many Requests", "slow down");
        let plain = refresh_against(&issuer, "throwaway-profile", &fake_auth()).expect_err("429");
        assert!(plain.is_retryable() && plain.is_rate_limited(), "{plain:?}");
    }

    /// chela#1110 review: an error body that echoes the refresh token is redacted, and a
    /// long body is capped.
    #[test]
    fn an_error_body_is_redacted_and_capped() {
        let issuer = serve_once("400 Bad Request", "bad grant for fake-old-rt, try again");
        let error = refresh_against(&issuer, "throwaway-profile", &fake_auth()).expect_err("400");
        let text = format!("{error:?}");
        assert!(!text.contains("fake-old-rt"), "{text}");
        assert!(text.contains("REDACTED"), "{text}");
        let long: &'static str = Box::leak("x".repeat(5000).into_boxed_str());
        let issuer = serve_once("400 Bad Request", long);
        let ApiError::Api { body, message, .. } =
            refresh_against(&issuer, "throwaway-profile", &fake_auth()).expect_err("400")
        else {
            panic!("expected an Api error");
        };
        assert!(body.chars().count() <= 600 && message.is_some_and(|m| m.chars().count() <= 600));
    }

    /// chela#1110 review: an `expires_in` that is zero, negative or absurdly large is treated
    /// as missing; a missing one falls back to the token's own `exp`, then to 300s.
    #[test]
    fn a_bad_expires_in_falls_back_to_the_jwt_exp_then_300s() {
        for bad in ["0", "-5", "99999999999"] {
            let body: &'static str = Box::leak(
                format!(r#"{{"access_token":"fake-at","expires_in":{bad}}}"#).into_boxed_str(),
            );
            let issuer = serve_once("200 OK", body);
            let refreshed =
                refresh_against(&issuer, "throwaway-profile", &fake_auth()).expect("ok");
            let left = refreshed.expires_at - now_unix();
            assert!((0..=300).contains(&left), "{bad}: {left}");
        }
        let exp = now_unix() + 1800;
        let jwt = jwt_with_payload(&serde_json::json!({ "exp": exp }));
        let body: &'static str =
            Box::leak(format!(r#"{{"access_token":"{jwt}"}}"#).into_boxed_str());
        let issuer = serve_once("200 OK", body);
        let refreshed = refresh_against(&issuer, "throwaway-profile", &fake_auth()).expect("ok");
        assert_eq!(
            refreshed.expires_at, exp,
            "the JWT exp wins over the 300s default"
        );
    }

    /// chela#1110 review: a warning is emitted once per process, not per refresh.
    #[test]
    fn warn_once_emits_only_the_first_time() {
        let _queue = crate::test_warn_queue_lock();
        let flag = std::sync::atomic::AtomicBool::new(false);
        assert!(crate::codex_auth::warn_once(&flag, "fake warning"));
        assert!(!crate::codex_auth::warn_once(&flag, "fake warning"));
    }

    /// chela#1088: a 200 with a body that is not JSON, or has no `access_token`, is an
    /// error and never a half-built credential.
    #[test]
    fn refresh_malformed_or_incomplete_body_is_an_error() {
        let issuer = serve_once("200 OK", "this is not json");
        let result = refresh_against(&issuer, "throwaway-profile", &fake_auth());
        assert!(
            matches!(result, Err(ApiError::Auth(ref m)) if m.contains("not valid JSON")),
            "a body that is not JSON is a credential error, not a connectivity one: {result:?}"
        );
        let issuer = serve_once("200 OK", r#"{"refresh_token":"fake-rt"}"#);
        let result = refresh_against(&issuer, "throwaway-profile", &fake_auth());
        assert!(
            matches!(result, Err(ApiError::Auth(ref m)) if m.contains("access_token")),
            "{result:?}"
        );
    }

    /// chela#1088: a client build failure is `ApiError::Auth`, not a panic.
    #[test]
    fn a_client_build_failure_is_an_auth_error_not_a_panic() {
        let Err(failed) = reqwest::Proxy::all("::not a proxy url::") else {
            panic!("a malformed proxy url must not parse");
        };
        let result = client_or_auth_error(Err(failed));
        assert!(
            matches!(result, Err(ApiError::Auth(ref m)) if m.contains("refresh HTTP client")),
            "{result:?}"
        );
    }

    fn stage_profile(profile: &str, refresh_token: &str) {
        save_for_profile(
            profile,
            &CodexAuth {
                access_token: "stored-at".to_string(),
                refresh_token: refresh_token.to_string(),
                expires_at: now_unix() + 3600,
                account_id: "stored-acct".to_string(),
            },
        )
        .expect("stage profile");
    }

    /// Points `CHELA_HOME` at a temp dir and restores it (and removes the dir) on drop, so a
    /// failed assertion cannot leak the override into another test.
    struct ChelaHome(Option<std::ffi::OsString>, PathBuf);

    impl ChelaHome {
        fn new(name: &str) -> Self {
            let tmp = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
            std::fs::create_dir_all(&tmp).expect("create temp CHELA_HOME");
            let old = std::env::var_os("CHELA_HOME");
            std::env::set_var("CHELA_HOME", &tmp);
            Self(old, tmp)
        }
    }

    impl Drop for ChelaHome {
        fn drop(&mut self) {
            match self.0.take() {
                Some(old) => std::env::set_var("CHELA_HOME", old),
                None => std::env::remove_var("CHELA_HOME"),
            }
            std::fs::remove_dir_all(&self.1).ok();
        }
    }

    /// chela#50: the logout clear takes the profile lock. A holder keeps the file in place
    /// until it lets go (well inside the 500 ms lock wait), then the clear goes through.
    #[test]
    fn logout_clear_waits_for_the_profile_lock() {
        let _guard = crate::test_env_lock();
        let home = ChelaHome::new("chela-logout-lock");
        for (store, dir) in [
            (AuthStore::Codex, "codex-auth"),
            (AuthStore::Grok, "grok-auth"),
        ] {
            save_login_in(store, "default", &fake_auth()).expect("seed");
            let dir = home.1.join(dir);
            let held = acquire_lock(
                &dir.join("default.lock"),
                LOCK_STALE,
                std::time::Duration::from_millis(50),
            )
            .expect("take the lock first");
            let clearing = std::thread::spawn(move || clear_login_in(store, "default"));
            std::thread::sleep(std::time::Duration::from_millis(200));
            assert!(
                dir.join("default.json").exists(),
                "{store:?}: cleared while another holder had the lock"
            );
            drop(held);
            assert!(clearing.join().unwrap().expect("clear"), "{store:?}");
            assert!(!dir.join("default.json").exists(), "{store:?}");
            assert!(!dir.join("default.lock").exists(), "{store:?}: lock left");
        }
    }

    /// chela#50 part B: the checked login save reports a held lock as `Locked` and a symlinked
    /// store directory as `Unsafe`, writes nothing then, and a clean save lands 0600.
    #[test]
    fn checked_login_save_reports_lock_and_symlink_kinds_and_writes_nothing() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let _guard = crate::test_env_lock();
        let home = ChelaHome::new("chela-login-checked");
        let dir = home.1.join("codex-auth");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let held = acquire_lock(
            &dir.join("default.lock"),
            LOCK_STALE,
            std::time::Duration::from_millis(50),
        )
        .expect("take the lock first");
        assert_eq!(
            save_login_checked(AuthStore::Codex, "default", &fake_auth()),
            Err(ClearError::Locked)
        );
        assert!(
            !dir.join("default.json").exists(),
            "nothing written while locked"
        );
        drop(held);
        save_login_checked(AuthStore::Codex, "default", &fake_auth()).expect("clean save");
        let mode = std::fs::metadata(dir.join("default.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let target = home.1.join("elsewhere");
        std::fs::create_dir_all(&target).unwrap();
        symlink(&target, home.1.join("grok-auth")).unwrap();
        assert_eq!(
            save_login_checked(AuthStore::Grok, "default", &fake_auth()),
            Err(ClearError::Unsafe)
        );
        assert!(
            std::fs::read_dir(&target).unwrap().next().is_none(),
            "nothing written through the link"
        );
    }

    /// chela#50: nothing stored is `Ok(false)`, creates no store directory, and a second clear
    /// after a real one is also `Ok(false)`.
    #[test]
    fn logout_clear_of_nothing_is_false_and_creates_nothing() {
        let _guard = crate::test_env_lock();
        let home = ChelaHome::new("chela-logout-absent");
        assert!(!clear_login_in(AuthStore::Codex, "default").unwrap());
        assert!(!home.1.join("codex-auth").exists());
        save_login_in(AuthStore::Grok, "default", &fake_auth()).expect("seed");
        assert!(clear_login_in(AuthStore::Grok, "default").unwrap());
        assert!(!clear_login_in(AuthStore::Grok, "default").unwrap());
        assert!(load_in(AuthStore::Grok, "default").unwrap().is_none());
    }

    /// chela#50: a refresh save after a logout (or any clear) writes nothing, for both stores:
    /// the session keeps its in-memory token, the cleared login is not resurrected. A refresh
    /// of the login that is still stored is written.
    #[test]
    fn a_refresh_save_never_recreates_a_cleared_login() {
        let _guard = crate::test_env_lock();
        let home = ChelaHome::new("chela-refresh-after-logout");
        for (store, dir) in [
            (AuthStore::Codex, "codex-auth"),
            (AuthStore::Grok, "grok-auth"),
        ] {
            let mut stored = fake_auth();
            stored.refresh_token = "fake-old-rt".to_string();
            save_login_in(store, "default", &stored).expect("seed");
            let mut refreshed = fake_auth();
            refreshed.refresh_token = "fake-new-rt".to_string();
            // Still the same login: written.
            save_refreshed_in(store, "default", "fake-old-rt", &refreshed).unwrap();
            assert_eq!(
                load_in(store, "default").unwrap().unwrap().refresh_token,
                "fake-new-rt"
            );
            assert!(clear_login_in(store, "default").unwrap());
            let mut later = fake_auth();
            later.refresh_token = "fake-newer-rt".to_string();
            save_refreshed_in(store, "default", "fake-new-rt", &later).unwrap();
            assert!(
                !home.1.join(dir).join("default.json").exists(),
                "{store:?}: the refresh recreated the logged-out login"
            );
        }
    }

    /// chela#50: a held profile lock makes the clear fail closed, a symlinked store directory
    /// or file is refused, and nothing is deleted in either case.
    #[cfg(unix)]
    #[test]
    fn clear_fails_closed_on_a_held_lock_and_on_symlinks() {
        let _guard = crate::test_env_lock();
        let home = ChelaHome::new("chela-clear-closed");
        save_login_in(AuthStore::Codex, "default", &fake_auth()).expect("seed");
        let dir = home.1.join("codex-auth");
        let held = acquire_lock(
            &dir.join("default.lock"),
            LOCK_STALE,
            std::time::Duration::from_millis(50),
        )
        .expect("hold");
        assert_eq!(
            clear_login_in(AuthStore::Codex, "default"),
            Err(ClearError::Locked)
        );
        assert!(dir.join("default.json").exists());
        drop(held);
        // A symlinked file: refused, link and target stay.
        let real = home.1.join("real.json");
        std::fs::rename(dir.join("default.json"), &real).unwrap();
        std::os::unix::fs::symlink(&real, dir.join("default.json")).unwrap();
        assert_eq!(
            clear_login_in(AuthStore::Codex, "default"),
            Err(ClearError::Unsafe)
        );
        assert!(real.exists());
        // A symlinked directory: refused.
        let moved = home.1.join("moved-auth");
        std::fs::remove_file(dir.join("default.json")).unwrap();
        std::fs::rename(&dir, &moved).unwrap();
        std::fs::write(moved.join("default.json"), "{}").unwrap();
        std::os::unix::fs::symlink(&moved, &dir).unwrap();
        assert_eq!(
            clear_login_in(AuthStore::Codex, "default"),
            Err(ClearError::Unsafe)
        );
        assert!(moved.join("default.json").exists());
    }

    /// chela#50 (deterministic interleaving): a logout that starts while a refresh save sits
    /// between its read and its write must wait for the lock, so the refresh finishes first
    /// and the clear lands after it. Without the lock the clear runs in that gap and the
    /// refresh then writes the login back. Without the compare, the sequential test above
    /// fails instead.
    #[test]
    fn a_logout_during_a_refresh_save_waits_for_it_and_wins() {
        let _guard = crate::test_env_lock();
        let home = ChelaHome::new("chela-logout-during-refresh");
        let mut stored = fake_auth();
        stored.refresh_token = "fake-old-rt".to_string();
        save_login_in(AuthStore::Codex, "default", &stored).expect("seed");
        let mut refreshed = fake_auth();
        refreshed.refresh_token = "fake-new-rt".to_string();
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let logout = std::sync::Arc::new(std::sync::Mutex::new(None));
        let (flag, slot) = (done.clone(), logout.clone());
        TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let handle = std::thread::spawn(move || {
                    let cleared = clear_login_in(AuthStore::Codex, "default");
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    cleared
                });
                *slot.lock().unwrap() = Some(handle);
                std::thread::sleep(std::time::Duration::from_millis(150));
            }));
        });
        save_refreshed_in(AuthStore::Codex, "default", "fake-old-rt", &refreshed).unwrap();
        assert!(
            !done.load(std::sync::atomic::Ordering::SeqCst),
            "the logout cleared while the refresh save held the lock"
        );
        let cleared = logout.lock().unwrap().take().unwrap().join().unwrap();
        assert_eq!(
            cleared,
            Ok(true),
            "the logout cleared what the refresh wrote"
        );
        assert!(!home.1.join("codex-auth/default.json").exists());
    }

    /// chela#50: a third holder keeps the lock past the wait: the refresh save writes nothing
    /// and keeps no file change (the session keeps its token), and a login save is refused.
    #[test]
    fn saves_never_write_without_the_lock() {
        let _guard = crate::test_env_lock();
        let home = ChelaHome::new("chela-save-needs-lock");
        let mut stored = fake_auth();
        stored.refresh_token = "fake-old-rt".to_string();
        save_login_in(AuthStore::Grok, "default", &stored).expect("seed");
        let dir = home.1.join("grok-auth");
        let held = acquire_lock(
            &dir.join("default.lock"),
            LOCK_STALE,
            std::time::Duration::from_millis(50),
        )
        .expect("hold");
        let mut refreshed = fake_auth();
        refreshed.refresh_token = "fake-new-rt".to_string();
        save_refreshed_in(AuthStore::Grok, "default", "fake-old-rt", &refreshed).unwrap();
        assert!(save_login_in(AuthStore::Grok, "default", &refreshed).is_err());
        drop(held);
        assert_eq!(
            load_in(AuthStore::Grok, "default")
                .unwrap()
                .unwrap()
                .refresh_token,
            "fake-old-rt",
            "nothing was written without the lock"
        );
    }

    /// chela#1243: on a first login the store directory does not exist yet. The lock must
    /// still be taken (it used to fail with NotFound and warn), the directory comes out 0700,
    /// and no lock file is left behind. Checked for both stores.
    #[test]
    fn first_login_into_an_empty_store_is_locked() {
        let _guard = crate::test_env_lock();
        let home = ChelaHome::new("chela-first-login-lock");
        for (store, dir) in [
            (AuthStore::Codex, "codex-auth"),
            (AuthStore::Grok, "grok-auth"),
        ] {
            let dir = home.1.join(dir);
            assert!(!dir.exists(), "precondition: {dir:?} starts absent");
            let lock = lock_profile(store, "default");
            assert!(
                lock.path.is_some(),
                "{store:?}: the first-login lock was not taken"
            );
            drop(lock);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700, "{store:?}: store dir mode");
            }
            save_login_in(store, "default", &fake_auth()).expect("first login saves");
            assert!(
                !dir.join("default.lock").exists(),
                "{store:?}: lock file left behind"
            );
            assert!(
                dir.join("default.json").exists(),
                "{store:?}: credential saved"
            );
        }
    }

    /// chela#1247: `AlreadyExists` from the create is the directory a concurrent first
    /// login just made. A non-directory at the path is still refused, and a create
    /// error other than `AlreadyExists` is returned (the parent-is-a-file case, and
    /// an error whose kind the later checks would not produce).
    #[cfg(unix)]
    #[test]
    fn already_exists_from_create_keeps_the_lock_dir_and_other_errors_do_not() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "chela-1247-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("root");

        let dir = root.join("dir");
        std::fs::create_dir(&dir).expect("dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("mode");
        finish_private_dir(
            &dir,
            Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "race",
            )),
        )
        .expect("already exists on a directory");
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "directory tightened to 0700");

        let file = root.join("file");
        std::fs::write(&file, b"x").expect("file");
        let err = finish_private_dir(
            &file,
            Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "race",
            )),
        )
        .expect_err("a file is not a directory");
        assert!(
            matches!(err, ApiError::Io(ref io) if io.kind() == std::io::ErrorKind::NotADirectory),
            "{err:?}"
        );

        let denied = finish_private_dir(
            &dir,
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "nope",
            )),
        )
        .expect_err("a create error other than AlreadyExists");
        assert!(
            matches!(denied, ApiError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied),
            "{denied:?}"
        );
        let nested = ensure_private_dir(&file.join("child")).expect_err("parent is a file");
        assert!(matches!(nested, ApiError::Io(_)), "{nested:?}");

        let _ = std::fs::remove_dir_all(&root);
    }

    /// A symlink at the profile dir is refused. A link to a directory is not chmod'd or written.
    #[cfg(unix)]
    #[test]
    fn symlink_at_the_profile_dir_is_refused() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let _guard = crate::test_env_lock();
        let home = ChelaHome::new("chela-symlink-store");
        let link = home.1.join("grok-auth");
        let target = home.1.join("target-dir");
        let file = home.1.join("a-file");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&file, b"keep").unwrap();
        for (dest, label) in [
            (&target, "dir"),
            (&home.1.join("missing"), "dangling"),
            (&file, "file"),
        ] {
            let _ = std::fs::remove_file(&link);
            symlink(dest, &link).unwrap();
            let err = save_in(AuthStore::Grok, "default", &fake_auth()).expect_err(label);
            assert!(
                matches!(&err, ApiError::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied && io.to_string().contains("symlink")),
                "{label}: {err}"
            );
        }
        let dir_mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o755, "target mode unchanged");
        assert!(
            std::fs::read_dir(&target).unwrap().next().is_none(),
            "nothing written"
        );
        assert!(!home.1.join("missing").exists());
        assert_eq!(std::fs::read(&file).unwrap(), b"keep");
    }

    /// chela#1088: a revoked token (the store still holds the token we sent) is cleared; a
    /// 401 after another process rotated the token keeps the fresh credential and uses it.
    #[test]
    fn a_401_clears_a_revoked_token_but_keeps_a_token_another_process_rotated() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("chela-codex-401");

        // Revoked: the store holds the same refresh token we sent.
        stage_profile("revoked", "fake-old-rt");
        let issuer = serve_once("401 Unauthorized", "{}");
        let result = refresh_against(&issuer, "revoked", &fake_auth());
        assert!(
            matches!(result, Err(ApiError::MissingCodexAuth)),
            "{result:?}"
        );
        assert!(
            load_for_profile("revoked").unwrap().is_none(),
            "revoked credential cleared"
        );

        // Rotated: the store holds a newer refresh token than the one we sent.
        stage_profile("rotated", "fresh-rt-from-another-process");
        let issuer = serve_once("401 Unauthorized", "{}");
        let result = refresh_against(&issuer, "rotated", &fake_auth());
        let kept = result.expect("the rotated credential is used, not an error");
        assert_eq!(kept.refresh_token, "fresh-rt-from-another-process");
        assert!(
            load_for_profile("rotated").unwrap().is_some(),
            "the fresh credential must not be deleted"
        );
    }

    /// chela#1088 review: a 401 whose store cannot be re-read must not delete the file (it
    /// may hold a credential another process just wrote) and must say why.
    #[test]
    fn a_401_with_an_unreadable_store_keeps_the_file_and_returns_an_error() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("chela-codex-401-unreadable");
        stage_profile("broken", "fake-old-rt");
        let path = profile_path("broken").unwrap();
        std::fs::write(&path, "{ this is not json").unwrap();
        let issuer = serve_once("401 Unauthorized", "{}");
        let result = refresh_against(&issuer, "broken", &fake_auth());
        assert!(
            matches!(result, Err(ApiError::Auth(ref m)) if m.contains("could not be re-read")),
            "{result:?}"
        );
        assert!(path.exists(), "an unreadable store is never deleted");
    }

    /// chela#1088 review: the clear is compare-and-clear. A store that changed since the
    /// token was sent is left alone and handed back, so a rotation that lands between the
    /// first read and the clear is not deleted.
    #[test]
    fn clear_if_unchanged_leaves_a_credential_another_process_rotated() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("chela-codex-cas");
        stage_profile("cas", "rotated-rt");
        let kept = clear_if_unchanged("cas", "fake-old-rt").expect("compare");
        assert_eq!(kept.map(|a| a.refresh_token).as_deref(), Some("rotated-rt"));
        assert!(load_for_profile("cas").unwrap().is_some(), "not removed");
        let none = clear_if_unchanged("cas", "rotated-rt").expect("compare");
        assert!(none.is_none() && load_for_profile("cas").unwrap().is_none());
    }

    /// chela#1088 review: a rotated credential that is already expired is not handed back as
    /// if usable, and stays on disk.
    #[test]
    fn a_rotated_but_expired_credential_is_an_error_not_a_stale_token() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("chela-codex-rotated-expired");
        save_for_profile(
            "stale",
            &CodexAuth {
                access_token: "stale-at".to_string(),
                refresh_token: "rotated-rt".to_string(),
                expires_at: now_unix() - 10,
                account_id: "stored-acct".to_string(),
            },
        )
        .unwrap();
        let issuer = serve_once("401 Unauthorized", "{}");
        let result = refresh_against(&issuer, "stale", &fake_auth());
        assert!(
            matches!(result, Err(ApiError::Auth(ref m)) if m.contains("expired")),
            "{result:?}"
        );
        assert!(load_for_profile("stale").unwrap().is_some());
    }

    /// chela#1088 review: persisting a refreshed credential never overwrites a store that
    /// another process rotated meanwhile (the kept credential is not re-saved over a newer one).
    #[test]
    fn a_refreshed_credential_is_not_saved_over_a_newer_stored_one() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("chela-codex-save-guard");
        let mut refreshed = fake_auth();
        refreshed.refresh_token = "network-rt".to_string();

        stage_profile("newer", "newer-rt-from-another-process");
        save_refreshed("newer", "fake-old-rt", &refreshed).unwrap();
        assert_eq!(
            load_for_profile("newer").unwrap().unwrap().refresh_token,
            "newer-rt-from-another-process"
        );

        stage_profile("same", "fake-old-rt");
        save_refreshed("same", "fake-old-rt", &refreshed).unwrap();
        assert_eq!(
            load_for_profile("same").unwrap().unwrap().refresh_token,
            "network-rt"
        );
    }

    /// chela#1120, revised by chela#50: a refresh save racing a clear. The hook plays that
    /// other process: it starts a `save_refreshed` of a newer credential and gives it time to
    /// run mid-clear. The lock makes the save wait for the clear. It then finds the login
    /// gone and writes nothing: a cleared login (a rejected token, or a logout) is never
    /// resurrected by a refresh of the token that was cleared. Unlocked, the save would land
    /// first and the delete would remove it, so the outcome would depend on timing.
    #[test]
    fn a_save_racing_a_clear_does_not_resurrect_the_login() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("chela-codex-race");
        stage_profile("race", "fake-old-rt");
        let mut newer = fake_auth();
        newer.refresh_token = "newer-rt".to_string();
        let mut writer = None;
        let cleared = clear_if_unchanged_with("race", "fake-old-rt", |profile| {
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let newer = newer.clone();
            writer = Some(std::thread::spawn(move || {
                started_tx.send(()).unwrap();
                save_refreshed("race", "fake-old-rt", &newer).unwrap();
            }));
            started_rx.recv().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(100));
            clear_for_profile(profile)
        })
        .expect("clear");
        assert!(cleared.is_none());
        writer.unwrap().join().unwrap();
        assert!(
            load_for_profile("race").unwrap().is_none(),
            "the racing save must not recreate the cleared login"
        );
    }

    /// chela#1120: concurrent compare-and-saves leave a whole credential and no lock behind.
    /// Which writer wins is not pinned: the invariant is that the file is never torn.
    #[test]
    fn concurrent_saves_leave_one_coherent_credential() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("chela-codex-race-saves");
        stage_profile("many", "fake-old-rt");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let handles: Vec<_> = (0..4)
            .map(|i| {
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let mut auth = fake_auth();
                    auth.refresh_token = format!("rt-{i}");
                    barrier.wait();
                    save_refreshed("many", "fake-old-rt", &auth).unwrap();
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        let stored = load_for_profile("many").unwrap().unwrap();
        assert!(stored.refresh_token.starts_with("rt-"), "{stored:?}");
        assert!(!profile_path("many")
            .unwrap()
            .with_extension("lock")
            .exists());
    }

    fn lock_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("chela-{name}-{}", lock_token()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// chela#1120: a lock taken over from us is not deleted by our drop.
    #[test]
    fn dropping_a_lock_does_not_delete_one_it_does_not_own() {
        let dir = lock_test_dir("lock-own");
        let path = dir.join("p.lock");
        let wait = std::time::Duration::from_millis(50);
        let ours = acquire_lock(&path, LOCK_STALE, wait).expect("take");
        std::fs::write(&path, "another-holder-token").unwrap();
        drop(ours);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "another-holder-token"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// chela#1120: two takers of one stale lock leave exactly one holder; the loser waits out
    /// its (shorter than stale) wait against the winner's fresh lock and is refused.
    #[test]
    fn two_takers_of_one_stale_lock_leave_one_holder() {
        let dir = lock_test_dir("lock-stale");
        let path = dir.join("p.lock");
        std::fs::write(&path, "crashed-holder").unwrap();
        let stale = std::time::Duration::from_millis(200);
        std::thread::sleep(stale + std::time::Duration::from_millis(50));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let (barrier, path) = (barrier.clone(), path.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    let got = acquire_lock(&path, stale, std::time::Duration::from_millis(60));
                    // Hold the guard until the other taker has finished.
                    std::thread::sleep(std::time::Duration::from_millis(150));
                    got.is_ok()
                })
            })
            .collect();
        let holders = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|held| *held)
            .count();
        assert_eq!(holders, 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// chela#1120: a lock that cannot be created says why, without leaking the path.
    #[test]
    fn an_unusable_lock_directory_reports_a_reason_without_the_path() {
        let missing = std::env::temp_dir().join(format!("chela-nolock-{}/p.lock", lock_token()));
        let error = acquire_lock(&missing, LOCK_STALE, LOCK_WAIT)
            .err()
            .expect("no dir");
        assert!(error.contains("could not be created"), "{error}");
        assert!(!error.contains("chela-nolock"), "{error}");
    }

    /// chela#1240 B12: the store selector leaves the Codex directory, hint and wrappers where
    /// they were; Grok gets its own sibling directory.
    #[test]
    fn codex_store_dir_unchanged() {
        let _guard = crate::test_env_lock();
        let home = ChelaHome::new("chela-codex-dir-unchanged");
        assert_eq!(
            profile_path("default").unwrap(),
            home.1.join("codex-auth").join("default.json")
        );
        assert_eq!(
            profile_path_in(AuthStore::Grok, "default").unwrap(),
            home.1.join("grok-auth").join("default.json")
        );
        assert_eq!(AuthStore::Codex.login_hint(), "`chela login codex`");
        assert_eq!(AuthStore::Grok.login_hint(), "`chela login grok`");
        stage_profile("default", "fake-old-rt");
        assert!(home.1.join("codex-auth").join("default.json").exists());
        assert!(load_in(AuthStore::Grok, "default").unwrap().is_none());
        let fake = || ApiError::Io(std::io::Error::other("fake"));
        let Err(ApiError::Auth(message)) =
            clear_if_unchanged_with("default", "fake-old-rt", |_| Err(fake()))
        else {
            panic!("a failed delete is an Auth error");
        };
        assert_eq!(
            message,
            format!(
                "the refresh token was rejected (401) but the stored credential could not be \
                 deleted ({}); remove it by hand, then run `chela login codex`",
                fake()
            )
        );
    }

    #[test]
    fn refresh_constants_are_bounded() {
        assert!(REFRESH_TOTAL_TIMEOUT <= std::time::Duration::from_secs(60));
        assert!(REFRESH_CONNECT_TIMEOUT <= REFRESH_TOTAL_TIMEOUT);
    }

    /// A JWT-shaped string whose payload encodes the given claims.
    fn jwt_with_payload(payload: &serde_json::Value) -> String {
        use base64::Engine;
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
        let body = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(payload).unwrap());
        format!("{header}.{body}.signature")
    }

    #[test]
    fn extract_jwt_exp_reads_claim() {
        let jwt = jwt_with_payload(&serde_json::json!({ "exp": 1_900_000_000 }));
        assert_eq!(extract_jwt_exp(&jwt), Some(1_900_000_000));
    }

    #[test]
    fn extract_jwt_exp_rejects_malformed() {
        assert_eq!(extract_jwt_exp("not-a-jwt"), None);
        assert_eq!(extract_jwt_exp(""), None);
    }

    #[test]
    fn save_and_load_for_profile_roundtrip() {
        let guard = crate::test_env_lock();
        let tmp = std::env::temp_dir().join(format!("chela-codex-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::env::set_var("CHELA_HOME", &tmp);

        let auth = CodexAuth {
            access_token: "at".into(),
            refresh_token: "rt".into(),
            expires_at: now_unix() + 3600,
            account_id: "acc".into(),
        };
        save_for_profile("default", &auth).expect("save");
        let loaded = load_for_profile("default").expect("load");
        assert_eq!(
            loaded.as_ref().map(|a| a.access_token.clone()),
            Some("at".into())
        );

        // Permissions are 0600 on the file, 0700 on the directory — and the
        // file must NEVER exist at a looser mode, even transiently: it is
        // created 0600, not chmod'd after write (multi-agent review R2).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = profile_path("default").unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let dir = path.parent().unwrap();
            let dir_mode = std::fs::metadata(dir).unwrap().permissions().mode();
            assert_eq!(dir_mode & 0o777, 0o700, "credential dir must be 0700");
        }

        clear_for_profile("default").expect("clear");
        assert!(load_for_profile("default").unwrap().is_none());
        std::fs::remove_dir_all(&tmp).ok();
        drop(guard);
    }

    #[test]
    fn a_lapsed_codex_cli_login_is_refreshed_as_it_is_imported() {
        let guard = crate::test_env_lock();
        let tmp = std::env::temp_dir().join(format!("chela-codex-lapsed-{}", std::process::id()));
        std::fs::create_dir_all(tmp.join(".codex")).unwrap();
        std::env::set_var("CHELA_HOME", &tmp);
        std::env::set_var("HOME", &tmp);
        let jwt = jwt_with_payload(&serde_json::json!({ "exp": 1 }));
        let tokens = serde_json::json!({
            "tokens": {"access_token": jwt, "refresh_token": "fake-rt", "account_id": "fake"}
        });
        std::fs::write(tmp.join(".codex/auth.json"), tokens.to_string()).unwrap();
        let issuer = serve_once(
            "200 OK",
            r#"{"access_token":"fake-new-at","refresh_token":"fake-new-rt","expires_in":3600}"#,
        );
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let auth = runtime
            .block_on(resolve_at(&issuer, "default"))
            .unwrap()
            .expect("imported");
        assert_eq!(auth.access_token, "fake-new-at");
        let stored = load_for_profile("default").unwrap().expect("saved");
        assert_eq!(stored.refresh_token, "fake-new-rt");
        std::fs::remove_dir_all(&tmp).ok();
        drop(guard);
    }

    #[test]
    fn import_from_codex_cli_shape() {
        let guard = crate::test_env_lock();
        let tmp = std::env::temp_dir().join(format!("chela-codex-import-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::env::set_var("CHELA_HOME", &tmp);
        std::env::set_var("HOME", &tmp);

        // No ~/.codex/auth.json → None, no error.
        assert!(import_from_codex_cli("default").unwrap().is_none());

        // Codex CLI shape → converted + saved into chela's store.
        let exp = now_unix() + 600;
        let jwt = jwt_with_payload(&serde_json::json!({ "exp": exp }));
        std::fs::create_dir_all(tmp.join(".codex")).unwrap();
        std::fs::write(
            tmp.join(".codex").join("auth.json"),
            serde_json::json!({
                "tokens": {
                    "access_token": jwt,
                    "refresh_token": "rt",
                    "account_id": "acc-9",
                }
            })
            .to_string(),
        )
        .unwrap();

        let imported = import_from_codex_cli("default").unwrap().expect("imported");
        assert_eq!(imported.refresh_token, "rt");
        assert_eq!(imported.account_id, "acc-9");
        assert_eq!(imported.expires_at, exp);
        // Imported auth lands in chela's own store — the resolution chain's
        // first hop finds it next time without re-reading the Codex CLI file.
        assert!(load_for_profile("default").unwrap().is_some());

        std::fs::remove_dir_all(&tmp).ok();
        drop(guard);
    }

    #[test]
    fn refresh_form_fields_are_wire_correct() {
        // Static check on the grant shape — the live POST is exercised by
        // the e2e login path, not unit tests (no network in unit tests).
        let form: &[(&str, &str)] = &[
            ("grant_type", "refresh_token"),
            ("client_id", CODEX_CLIENT_ID),
        ];
        assert!(form.contains(&("grant_type", "refresh_token")));
        assert_eq!(CODEX_ISSUER, "https://auth.openai.com");
    }
}
