use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use chela_kernel::{default_home, OAuthConfig};

use crate::secret::Credential;

// `OAuthTokenSet` deliberately does NOT derive `Serialize`/`Deserialize` (chela#79). It used
// to derive both, which let it satisfy `chela_context::render_tool_output<T: Serialize>` — a
// stdout rendering path with no `Debug` anywhere in it, so the hand-written redacted `Debug`
// below never ran. Removing the derive turns that leak into a compile error: nothing at rustc
// level can pass this type where a `Serialize` bound is required. `StoredOAuthCredentials`
// below is the only `Serialize`/`Deserialize` type in this pair; it is the on-disk shape, and
// its bare `String` fields are the recorded, deliberate exception (see its doc comment).
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthTokenSet {
    pub access_token: Credential,
    pub refresh_token: Option<Credential>,
    pub expires_at: Option<u64>,
    pub scopes: Vec<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PkceCodePair {
    pub verifier: Credential,
    pub challenge: String,
    pub challenge_method: PkceChallengeMethod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkceChallengeMethod {
    S256,
}

impl PkceChallengeMethod {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::S256 => "S256",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthAuthorizationRequest {
    pub authorize_url: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub state: String,
    pub code_challenge: String,
    pub code_challenge_method: PkceChallengeMethod,
    pub extra_params: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct OAuthTokenExchangeRequest {
    pub grant_type: &'static str,
    pub code: Credential,
    pub redirect_uri: String,
    pub client_id: String,
    pub code_verifier: Credential,
    pub state: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct OAuthRefreshRequest {
    pub grant_type: &'static str,
    pub refresh_token: Credential,
    pub client_id: String,
    pub scopes: Vec<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct OAuthCallbackParams {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

/// The on-disk credential shape (chela#79). Deliberately bare `String`, not `Credential`:
/// this is the ONE place a `Credential` must leave the type to become the JSON blob that gets
/// written to `credentials.json` — the `From<OAuthTokenSet>` impl below is the audited
/// boundary, and the shape here (field names, `camelCase`, optional fields defaulting) is
/// UNCHANGED from before this issue, proven by
/// `stored_oauth_credentials_shape_is_unchanged_by_the_credential_newtype` in `oauth_tests`.
/// Existing `credentials.json` files must keep loading after this lands.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredOAuthCredentials {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    scopes: Vec<String>,
}

// ---------------------------------------------------------------- redacted Debug
//
// These types carry bearer tokens, refresh tokens, PKCE verifiers, and authorization
// codes. Upstream derived `Debug`, which prints them in cleartext under `{:?}`. v0 has no
// sink that formats them today, but M2 adds the CLI and the stream-json emitter, and AC4
// requires that no plaintext token ever reaches output or logs — a derive one `{:?}` away
// from breaking that is not worth keeping (PR #20 review F8). `masked_authorization_header`
// upstream shows the intended posture; the derives defeated it.
//
// Shape is preserved (field names, presence, non-secret values) so `{:?}` stays useful for
// debugging: you can see whether a refresh token exists without learning what it is.

/// Renders `Some(_) -> "[REDACTED]"`, `None -> "None"` without revealing length.
fn redacted_opt<T>(value: Option<&T>) -> &'static str {
    if value.is_some() {
        "[REDACTED]"
    } else {
        "None"
    }
}

impl std::fmt::Debug for OAuthTokenSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthTokenSet")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &redacted_opt(self.refresh_token.as_ref()))
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl std::fmt::Debug for StoredOAuthCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredOAuthCredentials")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &redacted_opt(self.refresh_token.as_ref()))
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl std::fmt::Debug for PkceCodePair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The challenge is derived from the verifier, so it is a distinguisher for it.
        f.debug_struct("PkceCodePair")
            .field("verifier", &"[REDACTED]")
            .field("challenge", &"[REDACTED]")
            .field("challenge_method", &self.challenge_method)
            .finish()
    }
}

impl std::fmt::Debug for OAuthTokenExchangeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthTokenExchangeRequest")
            .field("grant_type", &self.grant_type)
            .field("code", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field("client_id", &self.client_id)
            .field("code_verifier", &"[REDACTED]")
            .field("state", &"[REDACTED]")
            .finish()
    }
}

impl std::fmt::Debug for OAuthRefreshRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthRefreshRequest")
            .field("grant_type", &self.grant_type)
            .field("refresh_token", &"[REDACTED]")
            .field("client_id", &self.client_id)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl std::fmt::Debug for OAuthCallbackParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthCallbackParams")
            .field("code", &redacted_opt(self.code.as_ref()))
            .field("state", &redacted_opt(self.state.as_ref()))
            // Error text is diagnostic, not secret — keep it readable.
            .field("error", &self.error)
            .field("error_description", &self.error_description)
            .finish()
    }
}

impl From<OAuthTokenSet> for StoredOAuthCredentials {
    fn from(value: OAuthTokenSet) -> Self {
        Self {
            // The audited exposure boundary (chela#79): a `Credential` becomes a plaintext
            // `String` here because this is the on-disk JSON shape — see the struct's doc
            // comment. `grep -rn expose_secret` must find both of these.
            access_token: value.access_token.expose_secret().to_string(),
            refresh_token: value
                .refresh_token
                .map(|token| token.expose_secret().to_string()),
            expires_at: value.expires_at,
            scopes: value.scopes,
        }
    }
}

impl From<StoredOAuthCredentials> for OAuthTokenSet {
    fn from(value: StoredOAuthCredentials) -> Self {
        Self {
            access_token: Credential::new(value.access_token),
            refresh_token: value.refresh_token.map(Credential::new),
            expires_at: value.expires_at,
            scopes: value.scopes,
        }
    }
}

impl OAuthAuthorizationRequest {
    #[must_use]
    pub fn from_config(
        config: &OAuthConfig,
        redirect_uri: impl Into<String>,
        state: impl Into<String>,
        pkce: &PkceCodePair,
    ) -> Self {
        Self {
            authorize_url: config.authorize_url.clone(),
            client_id: config.client_id.clone(),
            redirect_uri: redirect_uri.into(),
            scopes: config.scopes.clone(),
            state: state.into(),
            code_challenge: pkce.challenge.clone(),
            code_challenge_method: pkce.challenge_method,
            extra_params: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_extra_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_params.insert(key.into(), value.into());
        self
    }

    #[must_use]
    pub fn build_url(&self) -> String {
        let mut params = vec![
            ("response_type", "code".to_string()),
            ("client_id", self.client_id.clone()),
            ("redirect_uri", self.redirect_uri.clone()),
            ("scope", self.scopes.join(" ")),
            ("state", self.state.clone()),
            ("code_challenge", self.code_challenge.clone()),
            (
                "code_challenge_method",
                self.code_challenge_method.as_str().to_string(),
            ),
        ];
        params.extend(
            self.extra_params
                .iter()
                .map(|(key, value)| (key.as_str(), value.clone())),
        );
        let query = params
            .into_iter()
            .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(&value)))
            .collect::<Vec<_>>()
            .join("&");
        format!(
            "{}{}{}",
            self.authorize_url,
            if self.authorize_url.contains('?') {
                '&'
            } else {
                '?'
            },
            query
        )
    }
}

impl OAuthTokenExchangeRequest {
    /// `code` and `verifier` are already secrets by the time this is called — `verifier` comes
    /// straight from a `PkceCodePair`, which only ever holds a `Credential` (chela#79) — so
    /// `verifier` is typed `Credential` here rather than `impl Into<String>` to avoid an
    /// unwrap-then-rewrap through `expose_secret`. `code` still arrives as a plain string from
    /// the OAuth callback (`OAuthCallbackParams::code`, out of this issue's scope) and is
    /// wrapped here, at construction — the earliest point it can be.
    #[must_use]
    pub fn from_config(
        config: &OAuthConfig,
        code: impl Into<String>,
        state: impl Into<String>,
        verifier: Credential,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            grant_type: "authorization_code",
            code: Credential::new(code.into()),
            redirect_uri: redirect_uri.into(),
            client_id: config.client_id.clone(),
            code_verifier: verifier,
            state: state.into(),
        }
    }

    /// `pub(crate)`, not `pub` (security review, chela#79 round 1): the return type is a bare
    /// `BTreeMap<&str, String>` — `Serialize` AND `Debug` — so exposing this beyond the crate
    /// would let an external caller reach `render_tool_output`/`{:?}` through it, defeating
    /// the very guarantee this issue exists to add on `code`/`code_verifier`. Called only from
    /// `client::AnthropicClient::exchange_oauth_code`, to build the HTTP form body, which is
    /// the one place this plaintext legitimately needs to exist.
    #[must_use]
    pub(crate) fn form_params(&self) -> BTreeMap<&str, String> {
        BTreeMap::from([
            ("grant_type", self.grant_type.to_string()),
            ("code", self.code.expose_secret().to_string()),
            ("redirect_uri", self.redirect_uri.clone()),
            ("client_id", self.client_id.clone()),
            (
                "code_verifier",
                self.code_verifier.expose_secret().to_string(),
            ),
            ("state", self.state.clone()),
        ])
    }
}

impl OAuthRefreshRequest {
    #[must_use]
    pub fn from_config(
        config: &OAuthConfig,
        refresh_token: Credential,
        scopes: Option<Vec<String>>,
    ) -> Self {
        Self {
            grant_type: "refresh_token",
            refresh_token,
            client_id: config.client_id.clone(),
            scopes: scopes.unwrap_or_else(|| config.scopes.clone()),
        }
    }

    /// `pub(crate)` — see the note on `OAuthTokenExchangeRequest::form_params`; same reasoning,
    /// same caller (`client::AnthropicClient::refresh_oauth_token`).
    #[must_use]
    pub(crate) fn form_params(&self) -> BTreeMap<&str, String> {
        BTreeMap::from([
            ("grant_type", self.grant_type.to_string()),
            (
                "refresh_token",
                self.refresh_token.expose_secret().to_string(),
            ),
            ("client_id", self.client_id.clone()),
            ("scope", self.scopes.join(" ")),
        ])
    }
}

pub fn generate_pkce_pair() -> io::Result<PkceCodePair> {
    let verifier = generate_random_token(32)?;
    let challenge = code_challenge_s256(&verifier);
    Ok(PkceCodePair {
        verifier: Credential::new(verifier),
        challenge,
        challenge_method: PkceChallengeMethod::S256,
    })
}

pub fn generate_state() -> io::Result<String> {
    generate_random_token(32)
}

#[must_use]
pub fn code_challenge_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64url_encode(&digest)
}

#[must_use]
pub fn loopback_redirect_uri(port: u16) -> String {
    // ┌───────────────────────────────────────────────────────────────────────────────────┐
    // │ THIS VALUE IS REGISTERED SERVER-SIDE. DO NOT CHANGE IT ON LOCAL REASONING ALONE.  │
    // └───────────────────────────────────────────────────────────────────────────────────┘
    //
    // The `localhost` form is not a style choice and not an oversight in the code we vendored.
    // It is half of a contract with an authorization server we do not control: the redirect
    // URI is registered against the public client_id, and the registration accepts this form.
    //
    // WE ALREADY GOT THIS WRONG ONCE. M2's security review changed it to the literal
    // `127.0.0.1` citing RFC 8252 §8.3, which recommends exactly that. The advice is correct
    // in the abstract and wrong here. Every check we had passed — 174 unit tests, four CI
    // self-tests, two review rounds by three independent agents, one of which read this line
    // specifically and confirmed no `localhost` remained — and the first real login failed at
    // the server:
    //
    //     Redirect URI http://127.0.0.1:54545/callback is not supported by client.
    //
    // Nothing in this repository could have caught it, because the fact that makes it wrong
    // lives on Anthropic's server. See PATCHES.md, "the R2-F3 regression".
    //
    // The security concern behind the RFC advice is real and is NOT solved by this string:
    // on a dual-stack host the browser may resolve `localhost` to ::1, and any local UID may
    // bind there. It is solved in `bind_loopback_listeners`, which binds BOTH 127.0.0.1 and
    // ::1 so there is no address left for a squatter to own. Change that function, not this
    // one.
    format!("http://localhost:{port}/callback")
}

pub fn credentials_path() -> io::Result<PathBuf> {
    Ok(credentials_home_dir()?.join("credentials.json"))
}

/// Load the OAuth credential: chela's own store first, then Claude Code's read-only.
///
/// # Errors
/// Propagates any I/O or parse failure. **Absence** is `Ok(None)`; a store that
/// exists but cannot be read or understood is an error.
///
/// The distinction matters: an earlier version swallowed every fallback error with
/// `.unwrap_or(None)`, so a corrupt or permission-denied `~/.claude/credentials.json`
/// looked identical to "never logged in" and silently forced a fresh login instead of
/// saying what was wrong (PR #20 review F3).
pub fn load_oauth_credentials() -> io::Result<Option<OAuthTokenSet>> {
    let Some((token_set, source)) = load_oauth_credentials_with_source()? else {
        return Ok(None);
    };
    // Reported for the FALLBACK only: "found one at X" and "not logged in" were the same
    // output, which is how #38 hid for two milestones — but a line on every ordinary run is
    // noise. Prints a path and a key name, never a secret.
    if source.store == CredentialStore::ClaudeCode {
        chela_transport::feprintln!("chela: {}", source.describe());
    }
    Ok(Some(token_set))
}

/// Which store a credential came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialStore {
    /// chela's own store — `$CHELA_HOME`, else `~/.chela`. The only one chela writes to.
    Chela,
    /// Claude Code's store, read-only.
    ClaudeCode,
}

/// Where a loaded credential actually came from (#38: the fallback looked for a filename that
/// does not exist here, and "found nothing" was indistinguishable from "never logged in").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSource {
    pub store: CredentialStore,
    pub path: PathBuf,
    /// The top-level JSON key the credential was found under.
    pub key: &'static str,
}

impl CredentialSource {
    /// One line naming the store, the path and the key. Carries no secret.
    #[must_use]
    pub fn describe(&self) -> String {
        let store = match self.store {
            CredentialStore::Chela => "own store",
            CredentialStore::ClaudeCode => "Claude Code store (read-only)",
        };
        format!(
            "using the credential from the {store} at {} (key `{}`)",
            self.path.display(),
            self.key
        )
    }
}

/// Filenames Claude Code is known to use, in the order tried. Dotted first: that is what it
/// writes here, verified on disk. The undotted name is kept because it is what M1 looked for.
const CLAUDE_CODE_CREDENTIAL_FILES: [&str; 2] = [".credentials.json", "credentials.json"];

/// Keys accepted in Claude Code's store, in the order tried. `claudeAiOauth` is what the real
/// file uses; `oauth` is chela's spelling. Fixing only the filename or only the key changes
/// nothing observable — which is what made #38 survive a partial fix.
const CLAUDE_CODE_OAUTH_KEYS: [&str; 2] = ["claudeAiOauth", "oauth"];

/// The key chela writes, and the only one accepted in its own store.
const CHELA_OAUTH_KEY: &str = "oauth";

/// Inspect the first OAuth credential in the normal search order without repairing directories,
/// refreshing credentials, or returning token data. `Ok(None)` means absent; `Ok(Some(None))`
/// means present without an expiry timestamp.
///
/// # Errors
/// Returns only the I/O error kind on unreadable or invalid stores, not the path or contents.
pub fn peek_oauth_expiry() -> io::Result<Option<Option<u64>>> {
    fn peek() -> io::Result<Option<Option<u64>>> {
        let own = credentials_path()?;
        if let Some(parent) = own.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            ensure_not_substitutable(parent)?;
        }
        let candidates = std::iter::once((own, [CHELA_OAUTH_KEY].as_slice())).chain(
            claude_code_credential_paths()
                .into_iter()
                .map(|path| (path, CLAUDE_CODE_OAUTH_KEYS.as_slice())),
        );
        for (path, keys) in candidates {
            ensure_not_substitutable(&path)?;
            if let Some((stored, _)) = read_oauth_credentials_at(&path, keys)? {
                return Ok(Some(stored.expires_at));
            }
        }
        Ok(None)
    }
    peek().map_err(|error| error.kind().into())
}

/// Load the OAuth credential and say where it came from.
///
/// # Errors
/// As [`load_oauth_credentials`]: absence is `Ok(None)`, a store that exists but cannot be
/// read or understood is an error.
pub fn load_oauth_credentials_with_source() -> io::Result<Option<(OAuthTokenSet, CredentialSource)>>
{
    let own = credentials_path()?;

    // HARDEN BEFORE THE FIRST READ, not only when writing.
    //
    // `create_private_dir` had exactly one caller — `write_credentials_root` — so the 0700
    // repair only ran on the WRITE path. A normal `chela -p` run loads a credential and never
    // writes one unless a refresh fires, so it read the token out of a still-lax directory
    // and used it; the repair happened after the substituted token had already been sent.
    // That is the substitution threat the mode fix was for, left open on the path that
    // actually runs.
    //
    // Only an EXISTING directory is verified here: a read must not conjure `$CHELA_HOME` into
    // being, and a read-only home should still be able to report "not logged in".
    if let Some(parent) = own.parent() {
        if !parent.as_os_str().is_empty() && fs::symlink_metadata(parent).is_ok() {
            create_private_dir(parent)?;
        }
    }
    ensure_not_substitutable(&own)?;

    if let Some((stored, key)) = read_oauth_credentials_at(&own, &[CHELA_OAUTH_KEY])? {
        return Ok(Some((
            stored.into(),
            CredentialSource {
                store: CredentialStore::Chela,
                path: own,
                key,
            },
        )));
    }

    // Claude Code's store, read-only. The rule between candidates is PR #20 F3's:
    // **absence advances, failure stops.** Continuing past a failure would be that swallow
    // reintroduced as "try the other one".
    for fallback in claude_code_credential_paths() {
        // A token READ from a file anyone can replace is as substitutable as one of our own.
        // We do not repair that directory — not ours to chmod. This also refuses symlinks
        // outright, which is what keeps the search inside `~/.claude`.
        ensure_not_substitutable(&fallback)?;
        match read_oauth_credentials_at(&fallback, &CLAUDE_CODE_OAUTH_KEYS) {
            Ok(Some((stored, key))) => {
                return Ok(Some((
                    stored.into(),
                    CredentialSource {
                        store: CredentialStore::ClaudeCode,
                        path: fallback,
                        key,
                    },
                )))
            }
            // Not there, or there without any credential key in it. Normal — try the next.
            Ok(None) => {}
            // Corrupt JSON, permission denied, a directory where a file belongs — reported
            // with the path, so the operator can fix the real problem.
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "cannot read the Claude Code credential store at {}: {error}",
                        fallback.display()
                    ),
                ))
            }
        }
    }
    Ok(None)
}

/// Read a credential from `path`, accepting the first of `keys` that holds one, and returning
/// which key matched — with two accepted spellings that stops being answerable by reading.
fn read_oauth_credentials_at(
    path: &PathBuf,
    keys: &[&'static str],
) -> io::Result<Option<(StoredOAuthCredentials, &'static str)>> {
    let root = read_credentials_root(path)?;
    for key in keys {
        let Some(oauth) = root.get(*key) else {
            continue;
        };
        if oauth.is_null() {
            continue;
        }
        // Unknown inner fields are tolerated (no `deny_unknown_fields`): Claude Code sends
        // `refreshTokenExpiresAt`, `subscriptionType`, `rateLimitTier`. A key that is present
        // and MALFORMED is still an error — a credential that exists and cannot be understood.
        let stored = serde_json::from_value::<StoredOAuthCredentials>(oauth.clone())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        return Ok(Some((stored, key)));
    }
    Ok(None)
}

/// The one write path to chela's credentials file (chela#50): every save, refresh save and
/// logout clear takes the file's lock (`credentials.lock`), then reads, changes and writes the
/// root under it, so no writer's change is lost to another. No write ever goes on without the
/// lock: a lock that cannot be taken is `WouldBlock` and nothing is changed. `strict` (logout)
/// also refuses a symlinked file (`PermissionDenied`), because replacing the link would leave
/// the token at its target; a save keeps the old behaviour and replaces the link. An
/// unparseable file is refused, never rewritten. `change` returns whether the root was
/// modified; the file is not rewritten otherwise.
fn update_credentials(
    strict: bool,
    change: impl FnOnce(&mut Map<String, Value>) -> io::Result<bool>,
) -> io::Result<bool> {
    let path = credentials_path()?;
    let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    match fs::symlink_metadata(&path) {
        Ok(meta) if strict && meta.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the credentials file is a symlink",
            ))
        }
        Err(error) if strict && error.kind() == io::ErrorKind::NotFound => return Ok(false),
        _ => {}
    }
    if let Some(parent) = parent {
        create_private_dir(parent)?;
    }
    let _lock = crate::codex_auth_store::acquire_lock(
        &path.with_extension("lock"),
        crate::codex_auth_store::LOCK_STALE,
        crate::codex_auth_store::LOCK_WAIT,
    )
    .map_err(|reason| {
        let kind = if reason == crate::codex_auth_store::LOCK_BUSY {
            io::ErrorKind::WouldBlock
        } else {
            io::ErrorKind::Other
        };
        io::Error::new(kind, "the credentials lock could not be taken")
    })?;
    let mut root = read_credentials_root(&path)?;
    #[cfg(test)]
    TEST_HOOK.with(|hook| hook.borrow_mut().take().map(|hook| hook()));
    if !change(&mut root)? {
        return Ok(false);
    }
    write_credentials_root(&path, &root)?;
    Ok(true)
}

// Test seam: runs once between the locked read and the write, on the writing thread.
#[cfg(test)]
thread_local! {
    static TEST_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

pub fn save_oauth_credentials(token_set: &OAuthTokenSet) -> io::Result<()> {
    let value = serde_json::to_value(StoredOAuthCredentials::from(token_set.clone()))
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    update_credentials(false, |root| {
        root.insert(CHELA_OAUTH_KEY.to_string(), value);
        Ok(true)
    })
    .map(drop)
}

/// Saves a refreshed credential only while, under the lock, chela's store still holds the
/// login that was refreshed (`sent` is its refresh token). A cleared (logged-out) or replaced
/// login is not written back: the caller keeps its in-memory token. A token read from Claude
/// Code's store has no chela entry yet, and is written when that store still holds `sent`.
/// Returns whether anything was written; a busy lock skips the save (warn-once, no path).
///
/// # Errors
/// As [`save_oauth_credentials`], except a busy lock.
pub fn save_refreshed_oauth_credentials(sent: &str, token_set: &OAuthTokenSet) -> io::Result<bool> {
    let value = serde_json::to_value(StoredOAuthCredentials::from(token_set.clone()))
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let written = update_credentials(false, |root| {
        let same = match root.get(CHELA_OAUTH_KEY).filter(|v| !v.is_null()) {
            Some(own) => serde_json::from_value::<StoredOAuthCredentials>(own.clone())
                .is_ok_and(|own| own.refresh_token.as_deref() == Some(sent)),
            None => claude_code_credential_paths().iter().any(|path| {
                read_oauth_credentials_at(path, &CLAUDE_CODE_OAUTH_KEYS).is_ok_and(|found| {
                    found.is_some_and(|(cc, _)| cc.refresh_token.as_deref() == Some(sent))
                })
            }),
        };
        if same {
            root.insert(CHELA_OAUTH_KEY.to_string(), value);
        }
        Ok(same)
    });
    // Never written unlocked: a busy lock skips the save and the caller keeps its token.
    match written {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            static SKIPPED: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            crate::codex_auth::warn_once(
                &SKIPPED,
                "anthropic credential refresh was not saved (the store is busy); this session \
                 keeps its token",
            );
            Ok(false)
        }
        other => other,
    }
}

/// Logout (chela#50): removes chela's own `oauth` key and nothing else in the file, under
/// the credentials lock. Returns whether a login was present: an absent, `null` or empty
/// value is "already signed out" (a `null` placeholder is still dropped). Nothing is created
/// when the file is absent.
///
/// # Errors
/// `WouldBlock` when the lock is held, `PermissionDenied` for a symlinked file or directory,
/// `InvalidData` for an unparseable file (never rewritten), or the I/O failure.
pub fn clear_chela_oauth_credentials() -> io::Result<bool> {
    let mut had_login = false;
    update_credentials(true, |root| {
        let Some(old) = root.remove(CHELA_OAUTH_KEY) else {
            return Ok(false);
        };
        had_login = !(old.is_null()
            || old.as_str().is_some_and(str::is_empty)
            || old.as_object().is_some_and(Map::is_empty));
        Ok(true)
    })?;
    Ok(had_login)
}

pub fn clear_oauth_credentials() -> io::Result<()> {
    let path = credentials_path()?;
    let mut root = read_credentials_root(&path)?;
    root.remove(CHELA_OAUTH_KEY);
    write_credentials_root(&path, &root)
}

pub fn parse_oauth_callback_request_target(target: &str) -> Result<OAuthCallbackParams, String> {
    let (path, query) = target
        .split_once('?')
        .map_or((target, ""), |(path, query)| (path, query));
    if path != "/callback" {
        return Err(format!("unexpected callback path: {path}"));
    }
    parse_oauth_callback_query(query)
}

pub fn parse_oauth_callback_query(query: &str) -> Result<OAuthCallbackParams, String> {
    let mut params = BTreeMap::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair
            .split_once('=')
            .map_or((pair, ""), |(key, value)| (key, value));
        params.insert(percent_decode(key)?, percent_decode(value)?);
    }
    Ok(OAuthCallbackParams {
        code: params.get("code").cloned(),
        state: params.get("state").cloned(),
        error: params.get("error").cloned(),
        error_description: params.get("error_description").cloned(),
    })
}

fn generate_random_token(bytes: usize) -> io::Result<String> {
    let mut buffer = vec![0_u8; bytes];
    File::open("/dev/urandom")?.read_exact(&mut buffer)?;
    Ok(base64url_encode(&buffer))
}

/// chela's own credential directory — `$CHELA_HOME`, else `~/.chela`.
///
/// Diverges from claw-code, which wrote to `$CLAUDE_CONFIG_HOME`/`~/.claude`.
/// chela never writes into Claude Code's store: one credential store per
/// `$CHELA_HOME` gives the pool per-agent isolation with no shared global
/// default (design §"Security & credential handling").
///
/// Fails closed when neither variable is set, exactly as upstream did — see
/// [`chela_kernel::default_home`].
fn credentials_home_dir() -> io::Result<PathBuf> {
    default_home().map_err(|error| io::Error::new(io::ErrorKind::NotFound, error.to_string()))
}

/// Claude Code's credential file, consulted **read-only** as a fallback.
///
/// v0 scope allows reusing an existing valid Claude Code credential rather than
/// forcing a fresh login. Reads only — a refreshed or newly issued token is
/// always written to chela's own store.
///
/// `pub` (chela#103 M1a) so a caller reporting "does a credential exist that this
/// process can actually use" — e.g. `chela_policy::PolicyContext` — can include this
/// fallback alongside [`credentials_path`], not just chela's own store.
///
/// As of chela#103 M1b round 2 (gobikom/chela#114), `crates/chela/src/main.rs`'s
/// `known_credential_paths` DOES also use this for the `--policy` auto-detect *trigger*,
/// not only for `PolicyContext`: the narrower chela-own-store-only trigger this comment
/// used to describe was closed once `bench/run.py` (PR #109) started passing `--policy
/// allow-all` explicitly, making that narrower trigger's bench-compatibility reason moot.
/// Codex subscription auth files that may exist, in resolution order:
/// chela's own store first, the official Codex CLI's file second.
///
/// `~/.codex/auth.json` is READ-ONLY here — it exists for the
/// `--policy` headless detection the same way `claude_code_credential_paths`
/// does, and as an import source for
/// [`crate::codex_auth_store::import_from_codex_cli`]; chela never writes it.
pub fn codex_credential_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(home) = credentials_home_dir() {
        paths.push(home.join("codex-auth").join("default.json"));
    }
    if let Some(home) = std::env::var_os("HOME") {
        paths.push(PathBuf::from(home).join(".codex").join("auth.json"));
    }
    paths
}

/// The Grok subscription store (`chela login grok`, chela#1240). Listed so the policy
/// auto-detect and the credential-path gates protect it like the Codex store.
pub fn grok_credential_paths() -> Vec<PathBuf> {
    credentials_home_dir()
        .map(|home| vec![home.join("grok-auth").join("default.json")])
        .unwrap_or_default()
}

pub fn claude_code_credential_paths() -> Vec<PathBuf> {
    let home = if let Some(path) = std::env::var_os("CLAUDE_CONFIG_HOME") {
        PathBuf::from(path)
    } else {
        let Some(home) = std::env::var_os("HOME") else {
            return Vec::new();
        };
        PathBuf::from(home).join(".claude")
    };
    CLAUDE_CODE_CREDENTIAL_FILES
        .iter()
        .map(|name| home.join(name))
        .collect()
}

fn read_credentials_root(path: &PathBuf) -> io::Result<Map<String, Value>> {
    match fs::read_to_string(path) {
        Ok(contents) => {
            if contents.trim().is_empty() {
                return Ok(Map::new());
            }
            serde_json::from_str::<Value>(&contents)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
                .as_object()
                .cloned()
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "credentials file must contain a JSON object",
                    )
                })
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Map::new()),
        Err(error) => Err(error),
    }
}

fn write_credentials_root(path: &PathBuf, root: &Map<String, Value>) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    let rendered = serde_json::to_string_pretty(&Value::Object(root.clone()))
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

    // Write to a private temp file, then rename over the target. The temp file is
    // CREATED 0600 rather than chmod'd afterwards: `fs::write` would create it at
    // 0666 & ~umask (0664 on this host), leaving the token group/world-readable for
    // the window between create and chmod (PR #20 review F4).
    let temp_path = temp_credentials_path(path)?;
    let write_result = (|| -> io::Result<()> {
        let mut file = create_private(&temp_path)?;
        file.write_all(format!("{rendered}\n").as_bytes())?;
        file.sync_all()
    })();
    if let Err(error) = write_result {
        // Never leave a partially written credential behind.
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }
    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }
    Ok(())
}

/// Create the credential directory owner-only, verify it, and repair a lax mode.
///
/// The credential FILE is 0600, but that alone is not enough: the directory was created at
/// the process umask, so a lax umask (containers, CI images) leaves `$CHELA_HOME` group- or
/// world-WRITABLE. Anyone who can write the directory can rename their own store over ours,
/// substituting a token without ever reading the file they replaced.
///
/// # Why this works through a file descriptor
///
/// The first version used `exists()`, `metadata()` and `set_permissions()` — three path-based
/// calls, each of which FOLLOWS SYMLINKS, with a race between every pair. In exactly the
/// environment the repair targets (lax umask, writable parent) that made this a
/// chmod-to-0700 primitive against any directory the process could reach, and let credentials
/// be written wherever an attacker pointed the link.
///
/// So: refuse a symlink outright, then `fstat`/`fchmod` through an open descriptor, and
/// confirm the descriptor is the same object `symlink_metadata` inspected. The FILE path
/// already had this treatment via `create_new` + `O_EXCL`; the directory path did not.
#[cfg(unix)]
pub(crate) fn create_private_dir(dir: &std::path::Path) -> io::Result<()> {
    use std::fs::{DirBuilder, File};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    if fs::symlink_metadata(dir).is_err() {
        // `create` rather than `create_all` for the leaf so the mode applies to it; parents
        // are created first without it, which is correct — they are not the credential dir.
        if let Some(parent) = dir.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)?;
            }
        }
        DirBuilder::new().mode(0o700).create(dir)?;
    }

    let link = fs::symlink_metadata(dir)?;
    if link.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is a symlink; refusing to use it as the credential directory",
                dir.display()
            ),
        ));
    }

    let handle = File::open(dir)?;
    let meta = handle.metadata()?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("{} is not a directory", dir.display()),
        ));
    }
    // If the path was swapped between the two inspections, the descriptor is a different
    // object and the mode we are about to set would land somewhere we never checked.
    if meta.dev() != link.dev() || meta.ino() != link.ino() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} changed while it was being checked", dir.display()),
        ));
    }
    // Mode alone does not establish trust: a directory someone else owns can be 0700 and
    // still be theirs to replace.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is owned by uid {}, not by this process (uid {euid}); refusing to use it",
                dir.display(),
                meta.uid()
            ),
        ));
    }
    if meta.mode() & 0o077 != 0 {
        handle.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Refuse a credential file that anyone else can REPLACE.
///
/// This is the substitution threat stated precisely: a group- or world-writable credential
/// file (or one we do not own) can be swapped for an attacker's token. Read permission is
/// deliberately NOT policed here — see the caller for why the two stores differ.
#[cfg(unix)]
fn ensure_not_substitutable(path: &std::path::Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        // Absence is not a fault; the caller maps it to "not logged in".
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is a symlink; refusing to read a credential through it",
                path.display()
            ),
        ));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is writable by other users (mode {:o}); refusing to use it — run: chmod 600 {}",
                path.display(),
                meta.mode() & 0o777,
                path.display()
            ),
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is owned by uid {}, not by this process (uid {euid}); refusing to use it",
                path.display(),
                meta.uid()
            ),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_not_substitutable(_path: &std::path::Path) -> io::Result<()> {
    Ok(())
}

#[cfg(not(unix))]
fn create_private_dir(dir: &std::path::Path) -> io::Result<()> {
    fs::create_dir_all(dir)
}

/// A temp path unique to this process, so two chela instances sharing a `$CHELA_HOME`
/// cannot collide on `create_new` and clobber each other's write.
fn temp_credentials_path(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "credential path has no file name",
            )
        })?
        .to_string_lossy()
        .into_owned();
    Ok(path.with_file_name(format!(".{name}.{}.tmp", std::process::id())))
}

/// Create a file that only the owner can read or write, failing if it already exists.
#[cfg(unix)]
fn create_private(path: &PathBuf) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(file) => Ok(file),
        // A leftover temp file from a killed process must not block a login forever.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            fs::remove_file(path)?;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
        }
        Err(error) => Err(error),
    }
}

#[cfg(not(unix))]
fn create_private(path: &PathBuf) -> io::Result<File> {
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(file) => Ok(file),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            fs::remove_file(path)?;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
        }
        Err(error) => Err(error),
    }
}

fn base64url_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::new();
    let mut index = 0;
    while index + 3 <= bytes.len() {
        let block = (u32::from(bytes[index]) << 16)
            | (u32::from(bytes[index + 1]) << 8)
            | u32::from(bytes[index + 2]);
        output.push(TABLE[((block >> 18) & 0x3F) as usize] as char);
        output.push(TABLE[((block >> 12) & 0x3F) as usize] as char);
        output.push(TABLE[((block >> 6) & 0x3F) as usize] as char);
        output.push(TABLE[(block & 0x3F) as usize] as char);
        index += 3;
    }
    match bytes.len().saturating_sub(index) {
        1 => {
            let block = u32::from(bytes[index]) << 16;
            output.push(TABLE[((block >> 18) & 0x3F) as usize] as char);
            output.push(TABLE[((block >> 12) & 0x3F) as usize] as char);
        }
        2 => {
            let block = (u32::from(bytes[index]) << 16) | (u32::from(bytes[index + 1]) << 8);
            output.push(TABLE[((block >> 18) & 0x3F) as usize] as char);
            output.push(TABLE[((block >> 12) & 0x3F) as usize] as char);
            output.push(TABLE[((block >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    output
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(char::from(byte));
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(&mut encoded, "%{byte:02X}");
            }
        }
    }
    encoded
}

fn percent_decode(value: &str) -> Result<String, String> {
    let mut decoded = Vec::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hi = decode_hex(bytes[index + 1])?;
                let lo = decode_hex(bytes[index + 2])?;
                decoded.push((hi << 4) | lo);
                index += 3;
            }
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).map_err(|error| error.to_string())
}

fn decode_hex(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid percent-encoding byte: {byte}")),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::TEST_HOOK;

    #[cfg_attr(not(unix), allow(unused_imports))] // Value is used by unix-only tests
    use super::{
        claude_code_credential_paths, clear_chela_oauth_credentials, clear_oauth_credentials,
        code_challenge_s256, credentials_path, generate_pkce_pair, generate_state,
        load_oauth_credentials, loopback_redirect_uri, parse_oauth_callback_query,
        parse_oauth_callback_request_target, read_credentials_root, save_oauth_credentials,
        save_refreshed_oauth_credentials, Credential, OAuthAuthorizationRequest,
        OAuthCallbackParams, OAuthConfig, OAuthRefreshRequest, OAuthTokenExchangeRequest,
        OAuthTokenSet, PkceChallengeMethod, PkceCodePair, StoredOAuthCredentials, Value,
        CHELA_OAUTH_KEY,
    };

    fn sample_config() -> OAuthConfig {
        OAuthConfig {
            client_id: "runtime-client".to_string(),
            authorize_url: "https://console.test/oauth/authorize".to_string(),
            token_url: "https://console.test/oauth/token".to_string(),
            callback_port: Some(4545),
            manual_redirect_url: Some("https://console.test/oauth/callback".to_string()),
            scopes: vec!["org:read".to_string(), "user:write".to_string()],
        }
    }

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::test_env_lock()
    }

    fn temp_config_home() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "runtime-oauth-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ))
    }

    #[cfg(unix)]
    #[test]
    fn oauth_expiry_peek_is_read_only_and_prefers_the_first_credential() {
        use std::os::unix::fs::PermissionsExt;
        use std::{env, fs, io};

        let _guard = env_lock();
        let root = temp_config_home();
        let own = root.join("chela");
        let claude = root.join("claude");
        let previous = ["CHELA_HOME", "CLAUDE_CONFIG_HOME"].map(|key| (key, env::var_os(key)));
        env::set_var("CHELA_HOME", &own);
        env::set_var("CLAUDE_CONFIG_HOME", &claude);
        let absent = super::peek_oauth_expiry();
        assert!(!root.exists());
        fs::create_dir_all(&claude).unwrap();
        // Match the production store's permissions even under a group-writable umask.
        let write_credential = |path: &std::path::Path, contents: &str| {
            fs::write(path, contents).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        };
        write_credential(
            &claude.join("credentials.json"),
            r#"{"oauth":{"accessToken":"fake","expiresAt":30}}"#,
        );
        write_credential(
            &claude.join(".credentials.json"),
            r#"{"claudeAiOauth":{"accessToken":"fake","expiresAt":20}}"#,
        );
        let fallback = super::peek_oauth_expiry();
        fs::create_dir(&own).unwrap();
        fs::set_permissions(&own, fs::Permissions::from_mode(0o755)).unwrap();
        let credential = own.join("credentials.json");
        write_credential(&credential, r#"{"oauth":{"accessToken":"fake"}}"#);
        let present = super::peek_oauth_expiry();
        let mode = fs::metadata(&own).unwrap().permissions().mode() & 0o777;
        let file_count = fs::read_dir(&own).unwrap().count();
        write_credential(&credential, r#"{"oauth":{"accessToken":42}}"#);
        let invalid = super::peek_oauth_expiry();
        for (key, value) in previous {
            match value {
                Some(value) => env::set_var(key, value),
                None => env::remove_var(key),
            }
        }
        fs::remove_dir_all(root).unwrap();
        assert_eq!(absent.unwrap(), None);
        assert_eq!(fallback.unwrap(), Some(Some(20)));
        assert_eq!(present.unwrap(), Some(None));
        assert_eq!(mode, 0o755);
        assert_eq!(file_count, 1);
        assert_eq!(invalid.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn s256_challenge_matches_expected_vector() {
        assert_eq!(
            code_challenge_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn generates_pkce_pair_and_state() {
        let pair = generate_pkce_pair().expect("pkce pair");
        let state = generate_state().expect("state");
        assert!(!pair.verifier.expose_secret().is_empty());
        assert!(!pair.challenge.is_empty());
        assert!(!state.is_empty());
    }

    #[test]
    fn builds_authorize_url_and_form_requests() {
        let config = sample_config();
        let pair = generate_pkce_pair().expect("pkce");
        let url = OAuthAuthorizationRequest::from_config(
            &config,
            loopback_redirect_uri(4545),
            "state-123",
            &pair,
        )
        .with_extra_param("login_hint", "user@example.com")
        .build_url();
        assert!(url.starts_with("https://console.test/oauth/authorize?"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("client_id=runtime-client"));
        assert!(url.contains("scope=org%3Aread%20user%3Awrite"));
        assert!(url.contains("login_hint=user%40example.com"));

        let exchange = OAuthTokenExchangeRequest::from_config(
            &config,
            "auth-code",
            "state-123",
            pair.verifier,
            loopback_redirect_uri(4545),
        );
        assert_eq!(
            exchange.form_params().get("grant_type").map(String::as_str),
            Some("authorization_code")
        );

        let refresh =
            OAuthRefreshRequest::from_config(&config, Credential::new("refresh-token"), None);
        assert_eq!(
            refresh.form_params().get("scope").map(String::as_str),
            Some("org:read user:write")
        );
    }

    #[test]
    fn clear_chela_oauth_reports_presence_and_leaves_other_keys_byte_identical() {
        let _guard = env_lock();
        let config_home = temp_config_home();
        std::env::set_var("CHELA_HOME", &config_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", config_home.join("no-claude-store"));
        let path = credentials_path().expect("credentials path");
        assert!(!clear_chela_oauth_credentials().expect("absent file"));
        assert!(!path.exists(), "an absent file is not created");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
        std::fs::write(&path, "{\"other\":\"value\"}\n").expect("seed");
        assert!(!clear_chela_oauth_credentials().expect("no oauth key"));
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"other\":\"value\"}\n"
        );
        let token_set = OAuthTokenSet {
            access_token: Credential::new("access-token"),
            refresh_token: None,
            expires_at: Some(123),
            scopes: vec![],
        };
        save_oauth_credentials(&token_set).expect("save");
        assert!(clear_chela_oauth_credentials().expect("clear"));
        let after: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(after, serde_json::json!({"other": "value"}));
    }

    /// chela#50: the refresh save writes only the login that was refreshed. A logout in
    /// between, or a different login, is not overwritten; a token that came from Claude
    /// Code's store (no chela entry yet) is written.
    #[test]
    fn refresh_save_writes_only_the_login_it_refreshed() {
        let _guard = env_lock();
        let config_home = temp_config_home();
        std::env::set_var("CHELA_HOME", &config_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", config_home.join("cc"));
        let token = |refresh: &str| OAuthTokenSet {
            access_token: Credential::new("access"),
            refresh_token: Some(Credential::new(refresh)),
            expires_at: Some(123),
            scopes: vec![],
        };
        let path = credentials_path().unwrap();
        save_oauth_credentials(&token("rt-1")).unwrap();
        assert!(save_refreshed_oauth_credentials("rt-1", &token("rt-2")).unwrap());
        assert!(!save_refreshed_oauth_credentials("rt-1", &token("rt-x")).unwrap());
        assert_eq!(
            read_credentials_root(&path).unwrap()[CHELA_OAUTH_KEY]["refreshToken"],
            "rt-2"
        );
        assert!(clear_chela_oauth_credentials().unwrap());
        assert!(!save_refreshed_oauth_credentials("rt-2", &token("rt-3")).unwrap());
        assert_eq!(
            read_credentials_root(&path).unwrap().get(CHELA_OAUTH_KEY),
            None
        );
        // Claude Code's login: no chela entry, the refreshed token is written.
        let cc = config_home.join("cc");
        std::fs::create_dir_all(&cc).unwrap();
        let cc_file = claude_code_credential_paths().remove(0);
        std::fs::write(
            &cc_file,
            r#"{"claudeAiOauth":{"accessToken":"a","refreshToken":"cc-rt","expiresAt":1}}"#,
        )
        .unwrap();
        assert!(save_refreshed_oauth_credentials("cc-rt", &token("cc-rt-2")).unwrap());
    }

    /// chela#50: the shared credentials file is never replaced through a symlink, and a held
    /// lock makes the logout clear fail closed while a save goes on.
    #[cfg(unix)]
    #[test]
    fn clear_refuses_symlinks_and_a_held_lock_but_saves_still_work() {
        let _guard = env_lock();
        let config_home = temp_config_home();
        std::env::set_var("CHELA_HOME", &config_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", config_home.join("cc"));
        let token = OAuthTokenSet {
            access_token: Credential::new("access"),
            refresh_token: None,
            expires_at: None,
            scopes: vec![],
        };
        save_oauth_credentials(&token).unwrap();
        let path = credentials_path().unwrap();
        let lock = path.with_extension("lock");
        std::fs::write(&lock, "foreign").unwrap();
        let error = clear_chela_oauth_credentials().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(read_credentials_root(&path)
            .unwrap()
            .contains_key(CHELA_OAUTH_KEY));
        assert_eq!(
            save_oauth_credentials(&token).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "a save never writes without the lock"
        );
        assert!(!save_refreshed_oauth_credentials("x", &token).unwrap());
        std::fs::remove_file(&lock).unwrap();
        let real = config_home.join("real.json");
        std::fs::rename(&path, &real).unwrap();
        std::os::unix::fs::symlink(&real, &path).unwrap();
        let error = clear_chela_oauth_credentials().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(read_credentials_root(&real)
            .unwrap()
            .contains_key(CHELA_OAUTH_KEY));
    }

    /// chela#50: saves behave as on main for a symlinked credentials file (the link is
    /// replaced by a regular file, no new failure); logout still refuses it.
    #[cfg(unix)]
    #[test]
    fn saves_through_a_symlinked_credentials_file_still_work() {
        let _guard = env_lock();
        let config_home = temp_config_home();
        std::env::set_var("CHELA_HOME", &config_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", config_home.join("cc"));
        let token = |refresh: &str| OAuthTokenSet {
            access_token: Credential::new("access"),
            refresh_token: Some(Credential::new(refresh)),
            expires_at: None,
            scopes: vec![],
        };
        let path = credentials_path().unwrap();
        let real = config_home.join("dot-creds.json");
        std::fs::create_dir_all(&config_home).unwrap();
        std::fs::write(&real, "{\"other\":1}").unwrap();
        std::os::unix::fs::symlink(&real, &path).unwrap();
        save_oauth_credentials(&token("rt-1")).expect("login save through a link");
        assert!(!std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&real, &path).unwrap();
        std::fs::write(
            &real,
            "{\"oauth\":{\"accessToken\":\"a\",\"refreshToken\":\"rt-1\"}}",
        )
        .unwrap();
        assert!(save_refreshed_oauth_credentials("rt-1", &token("rt-2")).expect("refresh save"));
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&real, &path).unwrap();
        assert_eq!(
            clear_chela_oauth_credentials().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    /// chela#50 (deterministic interleaving): a logout that starts while a refresh save sits
    /// between its locked read and its write waits for it. Without the lock the clear runs in
    /// that gap and the refresh writes the login back.
    #[test]
    fn a_logout_during_a_refresh_save_waits_for_it_and_wins() {
        let _guard = env_lock();
        let config_home = temp_config_home();
        std::env::set_var("CHELA_HOME", &config_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", config_home.join("cc"));
        let token = |refresh: &str| OAuthTokenSet {
            access_token: Credential::new("access"),
            refresh_token: Some(Credential::new(refresh)),
            expires_at: None,
            scopes: vec![],
        };
        save_oauth_credentials(&token("rt-1")).unwrap();
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let handle = std::sync::Arc::new(std::sync::Mutex::new(None));
        let (flag, slot) = (done.clone(), handle.clone());
        TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                *slot.lock().unwrap() = Some(std::thread::spawn(move || {
                    let cleared = clear_chela_oauth_credentials();
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    cleared
                }));
                std::thread::sleep(std::time::Duration::from_millis(150));
            }));
        });
        assert!(save_refreshed_oauth_credentials("rt-1", &token("rt-2")).unwrap());
        assert!(
            !done.load(std::sync::atomic::Ordering::SeqCst),
            "cleared mid-save"
        );
        let cleared = handle.lock().unwrap().take().unwrap().join().unwrap();
        assert!(
            cleared.unwrap(),
            "the logout cleared what the refresh wrote"
        );
        let path = credentials_path().unwrap();
        assert_eq!(
            read_credentials_root(&path).unwrap().get(CHELA_OAUTH_KEY),
            None
        );
    }

    #[test]
    fn oauth_credentials_round_trip_and_clear_preserves_other_fields() {
        let _guard = env_lock();
        let config_home = temp_config_home();
        std::env::set_var("CHELA_HOME", &config_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", config_home.join("no-claude-store"));
        let path = credentials_path().expect("credentials path");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
        std::fs::write(&path, "{\"other\":\"value\"}\n").expect("seed credentials");

        let token_set = OAuthTokenSet {
            access_token: Credential::new("access-token"),
            refresh_token: Some(Credential::new("refresh-token")),
            expires_at: Some(123),
            scopes: vec!["scope:a".to_string()],
        };
        save_oauth_credentials(&token_set).expect("save credentials");
        assert_eq!(
            load_oauth_credentials().expect("load credentials"),
            Some(token_set)
        );
        let saved = std::fs::read_to_string(&path).expect("read saved file");
        assert!(saved.contains("\"other\": \"value\""));
        assert!(saved.contains("\"oauth\""));

        clear_oauth_credentials().expect("clear credentials");
        assert_eq!(load_oauth_credentials().expect("load cleared"), None);
        let cleared = std::fs::read_to_string(&path).expect("read cleared file");
        assert!(cleared.contains("\"other\": \"value\""));
        assert!(!cleared.contains("\"oauth\""));

        std::env::remove_var("CHELA_HOME");
        std::env::remove_var("CLAUDE_CONFIG_HOME");
        std::fs::remove_dir_all(config_home).expect("cleanup temp dir");
    }

    /// AC3 (chela#79): the on-disk shape must not change. This is the exact bytes a
    /// PRE-#79 `chela login` wrote — `StoredOAuthCredentials`'s fields and `#[serde(...)]`
    /// attributes are untouched by this issue, so this fixture is what both the old and the
    /// new code produce; the test exists to make that an assertion instead of an assumption
    /// a future edit to `StoredOAuthCredentials` could silently invalidate.
    #[cfg(unix)]
    #[test]
    fn stored_oauth_credentials_shape_is_unchanged_by_the_credential_newtype() {
        const OLD_FORMAT_FIXTURE: &str = r#"{
            "accessToken": "pre-79-access-token",
            "refreshToken": "pre-79-refresh-token",
            "expiresAt": 1735689600,
            "scopes": ["user:inference", "user:profile"]
        }"#;

        // 1. The old bytes must still deserialize into the on-disk type.
        let stored: StoredOAuthCredentials =
            serde_json::from_str(OLD_FORMAT_FIXTURE).expect("old-format fixture must parse");

        // 2. Loading it into the in-memory type must expose the same values through
        //    `Credential`, not silently drop or rename anything.
        let token_set: OAuthTokenSet = stored.clone().into();
        assert_eq!(
            token_set.access_token.expose_secret(),
            "pre-79-access-token"
        );
        assert_eq!(
            token_set
                .refresh_token
                .as_ref()
                .map(Credential::expose_secret),
            Some("pre-79-refresh-token")
        );
        assert_eq!(token_set.expires_at, Some(1_735_689_600));
        assert_eq!(token_set.scopes, vec!["user:inference", "user:profile"]);

        // 3. Round-tripping back through the store type and re-serializing must reproduce
        //    the SAME JSON structure as the original fixture — compared as `Value`, not as
        //    bytes, because key order is a struct-field-order property this test does not
        //    want to also be pinning.
        let round_tripped: StoredOAuthCredentials = token_set.into();
        assert_eq!(
            round_tripped, stored,
            "on-disk struct must round-trip exactly"
        );
        let original_value: Value =
            serde_json::from_str(OLD_FORMAT_FIXTURE).expect("fixture parses as Value");
        let round_tripped_value =
            serde_json::to_value(&round_tripped).expect("round-tripped value serializes");
        assert_eq!(
            round_tripped_value, original_value,
            "chela#79 must not change the on-disk credential JSON shape"
        );

        // 4. The same thing through the real load/save functions, not just the struct
        //    conversion in isolation — a credentials.json written before this issue landed
        //    must still be readable, and writing it back must not perturb its shape.
        let _guard = env_lock();
        let config_home = temp_config_home();
        std::env::set_var("CHELA_HOME", &config_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", config_home.join("no-claude-store"));
        let path = credentials_path().expect("credentials path");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
        write_credential_fixture(&path, &format!("{{\"oauth\":{OLD_FORMAT_FIXTURE}}}"));

        let loaded = load_oauth_credentials()
            .expect("pre-#79 file must still load")
            .expect("credential present");
        assert_eq!(loaded.access_token.expose_secret(), "pre-79-access-token");

        save_oauth_credentials(&loaded).expect("re-save");
        let rewritten = std::fs::read_to_string(&path).expect("read rewritten file");
        let rewritten_oauth: Value = serde_json::from_str::<Value>(&rewritten)
            .expect("rewritten file is valid JSON")
            .get("oauth")
            .cloned()
            .expect("oauth key present");
        assert_eq!(
            rewritten_oauth, original_value,
            "re-saving a pre-#79 credential must reproduce the same on-disk shape"
        );

        std::env::remove_var("CHELA_HOME");
        std::env::remove_var("CLAUDE_CONFIG_HOME");
        std::fs::remove_dir_all(config_home).expect("cleanup temp dir");
    }

    #[cfg(unix)]
    #[test]
    fn writes_to_chela_store_and_reads_claude_code_store_read_only() {
        let _guard = env_lock();
        let root = temp_config_home();
        let chela_home = root.join("chela");
        let claude_home = root.join("claude");
        std::fs::create_dir_all(&claude_home).expect("claude home");
        std::env::set_var("CHELA_HOME", &chela_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", &claude_home);

        // Only Claude Code has a credential: chela reads it rather than forcing
        // a fresh login.
        write_credential_fixture(
            &claude_home.join("credentials.json"),
            "{\"oauth\":{\"accessToken\":\"borrowed\",\"scopes\":[]}}\n",
        );
        assert_eq!(
            load_oauth_credentials()
                .expect("load")
                .expect("fallback credential")
                .access_token,
            Credential::new("borrowed")
        );

        // Saving writes to chela's own store and never touches Claude Code's.
        let mine = OAuthTokenSet {
            access_token: Credential::new("mine"),
            refresh_token: None,
            expires_at: None,
            scopes: Vec::new(),
        };
        save_oauth_credentials(&mine).expect("save");
        assert_eq!(
            load_oauth_credentials()
                .expect("load")
                .expect("own credential"),
            mine,
            "chela's own store must win over the fallback"
        );
        let foreign = std::fs::read_to_string(claude_home.join("credentials.json"))
            .expect("claude store still readable");
        assert!(
            foreign.contains("borrowed") && !foreign.contains("mine"),
            "claude code store must be read-only: {foreign}"
        );

        std::env::remove_var("CHELA_HOME");
        std::env::remove_var("CLAUDE_CONFIG_HOME");
        std::fs::remove_dir_all(root).expect("cleanup temp dir");
    }

    #[cfg(unix)]
    #[test]
    fn credential_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = env_lock();
        let config_home = temp_config_home();
        std::env::set_var("CHELA_HOME", &config_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", config_home.join("no-claude-store"));

        save_oauth_credentials(&OAuthTokenSet {
            access_token: Credential::new("secret"),
            refresh_token: None,
            expires_at: None,
            scopes: Vec::new(),
        })
        .expect("save");

        let path = credentials_path().expect("credentials path");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "credential file must be 0600");

        // F4: the temp file must be CREATED private, not created world-readable and
        // chmod'd afterwards. Assert on create_private directly, since the real temp
        // file is renamed away too fast to stat from this thread.
        let probe = path.with_file_name("perm-probe.tmp");
        let _ = std::fs::remove_file(&probe);
        drop(super::create_private(&probe).expect("create_private"));
        let probe_mode = std::fs::metadata(&probe)
            .expect("probe metadata")
            .permissions()
            .mode();
        assert_eq!(
            probe_mode & 0o777,
            0o600,
            "temp credential file must be created 0600, leaving no readable window"
        );
        std::fs::remove_file(&probe).expect("cleanup probe");

        // And no temp file may be left behind after a successful save.
        let leftovers = std::fs::read_dir(path.parent().expect("parent"))
            .expect("read home")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0, "save must not leave temp files behind");

        std::env::remove_var("CHELA_HOME");
        std::env::remove_var("CLAUDE_CONFIG_HOME");
        std::fs::remove_dir_all(config_home).expect("cleanup temp dir");
    }

    #[cfg(unix)]
    #[test]
    fn fallback_reports_a_corrupt_claude_code_store_instead_of_forcing_relogin() {
        // Regression for PR #20 review F3: `.unwrap_or(None)` made a corrupt foreign
        // store indistinguishable from "never logged in".
        let _guard = env_lock();
        let root = temp_config_home();
        let chela_home = root.join("chela");
        let claude_home = root.join("claude");
        std::fs::create_dir_all(&claude_home).expect("claude home");
        std::env::set_var("CHELA_HOME", &chela_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", &claude_home);
        write_credential_fixture(&claude_home.join("credentials.json"), "{ not json at all");

        let outcome = load_oauth_credentials();

        std::env::remove_var("CHELA_HOME");
        std::env::remove_var("CLAUDE_CONFIG_HOME");
        std::fs::remove_dir_all(&root).expect("cleanup");

        let error = outcome.expect_err("a corrupt store must not read as 'no credential'");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(
            error.to_string().contains("Claude Code credential store"),
            "error should name the store: {error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fallback_reports_an_unreadable_claude_code_store() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = env_lock();
        let root = temp_config_home();
        let chela_home = root.join("chela");
        let claude_home = root.join("claude");
        std::fs::create_dir_all(&claude_home).expect("claude home");
        let foreign = claude_home.join("credentials.json");
        std::fs::write(
            &foreign,
            "{\"oauth\":{\"accessToken\":\"x\",\"scopes\":[]}}",
        )
        .expect("seed store");
        std::fs::set_permissions(&foreign, std::fs::Permissions::from_mode(0o000))
            .expect("make unreadable");
        std::env::set_var("CHELA_HOME", &chela_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", &claude_home);

        let outcome = load_oauth_credentials();

        std::env::remove_var("CHELA_HOME");
        std::env::remove_var("CLAUDE_CONFIG_HOME");
        let _ = std::fs::set_permissions(&foreign, std::fs::Permissions::from_mode(0o600));
        std::fs::remove_dir_all(&root).expect("cleanup");

        // Running as root bypasses file permissions, so only assert when the OS
        // actually enforced them.
        if let Err(error) = outcome {
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(error.to_string().contains("Claude Code credential store"));
        }
    }

    #[test]
    fn absent_claude_code_store_is_still_just_no_credential() {
        let _guard = env_lock();
        let root = temp_config_home();
        std::env::set_var("CHELA_HOME", root.join("chela"));
        std::env::set_var("CLAUDE_CONFIG_HOME", root.join("no-claude-store"));

        let outcome = load_oauth_credentials();

        std::env::remove_var("CHELA_HOME");
        std::env::remove_var("CLAUDE_CONFIG_HOME");

        assert_eq!(
            outcome.expect("absence must not be an error"),
            None,
            "a missing store is the normal not-logged-in case"
        );
    }

    #[test]
    fn debug_never_prints_secrets() {
        // Regression for PR #20 review F8. Every one of these types derived Debug and
        // would print tokens, PKCE verifiers, and auth codes in cleartext under {:?}.
        // AC4 requires no plaintext token in output or logs; this keeps the guarantee
        // structural instead of relying on nobody ever formatting one.
        const SECRET: &str = "sk-ant-SUPERSECRET-do-not-print";

        let token_set = OAuthTokenSet {
            access_token: Credential::new(SECRET),
            refresh_token: Some(Credential::new(SECRET)),
            expires_at: Some(42),
            scopes: vec!["user:inference".to_string()],
        };
        let pkce = PkceCodePair {
            verifier: Credential::new(SECRET),
            challenge: SECRET.to_string(),
            challenge_method: PkceChallengeMethod::S256,
        };
        let config = sample_config();
        let exchange = OAuthTokenExchangeRequest::from_config(
            &config,
            SECRET,
            SECRET,
            Credential::new(SECRET),
            "http://localhost:4545/callback",
        );
        let refresh = OAuthRefreshRequest::from_config(&config, Credential::new(SECRET), None);
        let callback = OAuthCallbackParams {
            code: Some(SECRET.to_string()),
            state: Some(SECRET.to_string()),
            error: Some("access_denied".to_string()),
            error_description: Some("user declined".to_string()),
        };
        let stored = StoredOAuthCredentials::from(token_set.clone());

        let rendered = [
            format!("{token_set:?}"),
            format!("{pkce:?}"),
            format!("{exchange:?}"),
            format!("{refresh:?}"),
            format!("{callback:?}"),
            format!("{stored:?}"),
            // Nested inside collections and Options too.
            format!("{:?}", vec![token_set.clone()]),
            format!("{:?}", Some(&pkce)),
        ];

        for output in &rendered {
            assert!(
                !output.contains(SECRET),
                "secret leaked through Debug: {output}"
            );
            assert!(
                output.contains("REDACTED"),
                "Debug should say a value was withheld: {output}"
            );
        }

        // Non-secret context is still visible, or the redaction is useless for debugging.
        let token_debug = format!("{token_set:?}");
        assert!(token_debug.contains("42"), "{token_debug}");
        assert!(token_debug.contains("user:inference"), "{token_debug}");
        let callback_debug = format!("{callback:?}");
        assert!(callback_debug.contains("access_denied"), "{callback_debug}");
    }

    // ---------------------------------------------------------------------------------------
    // chela#79 AC4 / AC7 — the SECOND rendering path, which `debug_never_prints_secrets`
    // above cannot see.
    //
    // `chela_context::render_tool_output<T: Serialize>` (crates/chela-context/src/render.rs)
    // terminates on stdout and its ENTIRE admission bound is `T: Serialize` — no `Debug`
    // anywhere in it. Before this issue, `OAuthTokenSet` derived `Serialize`, so every
    // redacted `Debug` impl above was irrelevant to this path. A type that provably does not
    // implement `Serialize` provably cannot satisfy that bound, which is provably-cannot-reach
    // `render_tool_output` — a claim about the ONLY bound that function has.
    //
    // This is deliberately NOT a `compile_fail` doctest. `secret.rs`'s own TRAIT-ABSENCE
    // PROBES section (and PATCHES.md's chela#42 round-1 entry) already found and documented
    // that `compile_fail` passes for ANY compilation failure — rustdoc has no
    // expected-diagnostic matching on stable, so a typo silently turns the test into a
    // no-op. The mechanism below is the same one `secret.rs` uses for `Display` /
    // `AsRef<str>` / `Deref<str>` / `Into<String>`, reapplied to `Serialize`: the inherent
    // method exists only when its bound holds, so when it does not, method resolution autorefs
    // past it to the trait default — a runtime `bool`, assertable and falsifiable by rustc
    // itself, not by string-matching a diagnostic.
    // ---------------------------------------------------------------------------------------

    struct SerializeProbe<T>(std::marker::PhantomData<T>);

    impl<T> SerializeProbe<T> {
        fn new() -> Self {
            Self(std::marker::PhantomData)
        }
    }

    impl<T: serde::Serialize> SerializeProbe<T> {
        fn is_serialize(&self) -> bool {
            true
        }
    }

    trait NotSerialize {
        fn is_serialize(&self) -> bool {
            false
        }
    }
    impl<T> NotSerialize for &SerializeProbe<T> {}

    // Must expand at the call site with a CONCRETE type — see secret.rs's `probe!` for why a
    // generic `fn probe<T>()` would answer "false" for everything, including the control.
    macro_rules! probe_serialize {
        ($t:ty) => {{
            (&SerializeProbe::<$t>::new()).is_serialize()
        }};
    }

    #[test]
    fn oauth_credential_types_cannot_satisfy_render_tool_outputs_serialize_bound() {
        // CONTROLS FIRST. A probe that answers "false" for everything — the failure mode that
        // makes the assertions below vacuous — must be caught here, not below.
        assert!(probe_serialize!(String), "control: String is Serialize");
        assert!(
            probe_serialize!(StoredOAuthCredentials),
            "control: StoredOAuthCredentials is DELIBERATELY still Serialize — it is the \
             on-disk shape (chela#79 AC3) and is private to this module, so it cannot reach \
             render_tool_output from outside chela-providers. This control fails if a future \
             edit makes it non-Serialize by accident, which would be a silent behavior change \
             to the credential store."
        );

        // THE PROPERTY. Each of these is one of the four types chela#79 names: before this
        // issue, all four derived Serialize over bare String/Option<String> fields.
        assert!(
            !probe_serialize!(OAuthTokenSet),
            "OAuthTokenSet must not implement Serialize (chela#79) — it would satisfy \
             render_tool_output's only bound and print its Credential fields... except \
             Credential itself has no Serialize impl either, so this would already be a \
             second, independent compile error. Restated here as the direct claim about the \
             sink, not an indirect one about the field type."
        );
        assert!(
            !probe_serialize!(PkceCodePair),
            "PkceCodePair must not implement Serialize (chela#79)"
        );
        assert!(
            !probe_serialize!(OAuthTokenExchangeRequest),
            "OAuthTokenExchangeRequest must not implement Serialize (chela#79)"
        );
        assert!(
            !probe_serialize!(OAuthRefreshRequest),
            "OAuthRefreshRequest must not implement Serialize (chela#79)"
        );

        // REFERENCE-TYPE ROWS (review round 1 finding on this PR). The value-level assertions
        // above are not enough on their own — chela#42 round 2 proved the identical coherence
        // gap for `Credential`/`Display`: `impl Display for &Credential` compiled without
        // conflicting with any blanket impl, because `Credential` itself was not `Display`
        // (secret.rs's own reference-type probe rows exist for exactly this reason). `serde`
        // ships `impl<T: ?Sized + Serialize> Serialize for &T`, which does NOT cover
        // `&OAuthTokenSet` while `OAuthTokenSet: !Serialize` — so a future in-crate
        // `impl Serialize for &OAuthTokenSet` would compile, would satisfy
        // `render_tool_output`'s bound for a caller holding a reference, and would be
        // invisible to the assertions above, which only ever instantiate
        // `SerializeProbe<OAuthTokenSet>`, never `SerializeProbe<&OAuthTokenSet>`.
        //
        // Controls first, same discipline as above: `&String`/`&&String` and
        // `&StoredOAuthCredentials`/`&&StoredOAuthCredentials` must still read as `Serialize`
        // via the blanket impl, or the property rows below would be vacuous.
        for (label, ok) in [
            ("&String", probe_serialize!(&String)),
            ("&&String", probe_serialize!(&&String)),
            (
                "&StoredOAuthCredentials",
                probe_serialize!(&StoredOAuthCredentials),
            ),
            (
                "&&StoredOAuthCredentials",
                probe_serialize!(&&StoredOAuthCredentials),
            ),
        ] {
            assert!(ok, "control: {label} must still be Serialize");
        }
        for (label, ok) in [
            ("&OAuthTokenSet", probe_serialize!(&OAuthTokenSet)),
            ("&&OAuthTokenSet", probe_serialize!(&&OAuthTokenSet)),
            ("&PkceCodePair", probe_serialize!(&PkceCodePair)),
            ("&&PkceCodePair", probe_serialize!(&&PkceCodePair)),
            (
                "&OAuthTokenExchangeRequest",
                probe_serialize!(&OAuthTokenExchangeRequest),
            ),
            (
                "&&OAuthTokenExchangeRequest",
                probe_serialize!(&&OAuthTokenExchangeRequest),
            ),
            (
                "&OAuthRefreshRequest",
                probe_serialize!(&OAuthRefreshRequest),
            ),
            (
                "&&OAuthRefreshRequest",
                probe_serialize!(&&OAuthRefreshRequest),
            ),
        ] {
            assert!(!ok, "{label} must not implement Serialize (chela#79)");
        }
    }

    #[cfg(unix)]
    #[test]
    fn credential_directory_is_owner_only_and_repaired_if_lax() {
        // The FILE was already 0600, but the directory was created at the process umask. A
        // lax umask leaves $CHELA_HOME group- or world-WRITABLE, and whoever can write the
        // directory can rename their own store over ours — substituting a token without ever
        // reading the one they replaced.
        use std::os::unix::fs::PermissionsExt;

        let _guard = env_lock();
        let root = temp_config_home();
        let home = root.join("chela");
        std::env::set_var("CHELA_HOME", &home);
        std::env::set_var("CLAUDE_CONFIG_HOME", root.join("no-claude-store"));

        // Created fresh → 0700.
        save_oauth_credentials(&OAuthTokenSet {
            access_token: Credential::new("x"),
            refresh_token: None,
            expires_at: None,
            scopes: Vec::new(),
        })
        .expect("save");
        let mode = std::fs::metadata(&home)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "fresh credential dir must be 0700");

        // Already exists and world-writable → repaired, not left as found. This is the common
        // case: a store from an earlier run under a different umask.
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o777)).expect("loosen");
        save_oauth_credentials(&OAuthTokenSet {
            access_token: Credential::new("y"),
            refresh_token: None,
            expires_at: None,
            scopes: Vec::new(),
        })
        .expect("save again");
        let mode = std::fs::metadata(&home)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o077,
            0,
            "existing lax credential dir must be repaired: {mode:o}"
        );

        std::env::remove_var("CHELA_HOME");
        std::env::remove_var("CLAUDE_CONFIG_HOME");
        std::fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn parses_callback_query_and_target() {
        let params =
            parse_oauth_callback_query("code=abc123&state=state-1&error_description=needs%20login")
                .expect("parse query");
        assert_eq!(params.code.as_deref(), Some("abc123"));
        assert_eq!(params.state.as_deref(), Some("state-1"));
        assert_eq!(params.error_description.as_deref(), Some("needs login"));

        let params = parse_oauth_callback_request_target("/callback?code=abc&state=xyz")
            .expect("parse callback target");
        assert_eq!(params.code.as_deref(), Some("abc"));
        assert_eq!(params.state.as_deref(), Some("xyz"));
        assert!(parse_oauth_callback_request_target("/wrong?code=abc").is_err());
    }

    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::io;

    /// Write a credential fixture the way a credential store is actually created — 0600.
    ///
    /// These fixtures used `fs::write`, which lands at the process umask (0664 here). That is
    /// group-writable, and a group-writable credential file is now REFUSED as substitutable,
    /// so the fixtures were modelling a store that must not be accepted.
    #[cfg(unix)]
    fn write_credential_fixture(path: &std::path::Path, contents: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, contents).expect("fixture");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    /// Scratch directory OUTSIDE the repository tree. Standing rule: probes that create or
    /// delete directories never run inside the working tree, not even transiently.
    #[cfg(unix)]
    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "chela-oauth-test-{}-{}-{:?}",
            tag,
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    #[cfg(unix)]
    #[test]
    fn a_lax_credential_directory_is_repaired_before_it_is_read() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("lax-dir");
        let dir = root.join("home");
        fs::create_dir_all(&dir).expect("dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o775)).expect("chmod");

        super::create_private_dir(&dir).expect("verify");

        let mode = fs::metadata(&dir).expect("stat").permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o700,
            "a group-writable credential dir must be repaired"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_credential_directory_is_refused_not_chmodded() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("symlink-dir");
        let victim = root.join("victim");
        fs::create_dir_all(&victim).expect("victim");
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o755)).expect("chmod");
        let link = root.join("home");
        std::os::unix::fs::symlink(&victim, &link).expect("symlink");

        let error = super::create_private_dir(&link).expect_err("a symlink must be refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        // The point of the finding: the old path-based code would have chmodded the TARGET.
        let mode = fs::metadata(&victim).expect("stat").permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o755,
            "refusing must not have modified the symlink target"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_world_writable_credential_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("lax-file");
        let path = root.join("credentials.json");
        fs::write(&path, "{}").expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).expect("chmod");

        let error = super::ensure_not_substitutable(&path).expect_err("must refuse");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            error.to_string().contains("chmod 600"),
            "the error must name the fix: {error}"
        );

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        super::ensure_not_substitutable(&path).expect("0600 must be accepted");
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn an_absent_credential_file_is_not_a_substitution_fault() {
        let root = scratch("absent");
        super::ensure_not_substitutable(&root.join("nope.json"))
            .expect("absence is 'not logged in', not a permission fault");
        let _ = fs::remove_dir_all(&root);
    }
}
