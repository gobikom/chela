use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use chela_kernel::{default_home, OAuthConfig};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokenSet {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<u64>,
    pub scopes: Vec<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PkceCodePair {
    pub verifier: String,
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
    pub code: String,
    pub redirect_uri: String,
    pub client_id: String,
    pub code_verifier: String,
    pub state: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct OAuthRefreshRequest {
    pub grant_type: &'static str,
    pub refresh_token: String,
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
fn redacted_opt(value: Option<&String>) -> &'static str {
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
            access_token: value.access_token,
            refresh_token: value.refresh_token,
            expires_at: value.expires_at,
            scopes: value.scopes,
        }
    }
}

impl From<StoredOAuthCredentials> for OAuthTokenSet {
    fn from(value: StoredOAuthCredentials) -> Self {
        Self {
            access_token: value.access_token,
            refresh_token: value.refresh_token,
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
    #[must_use]
    pub fn from_config(
        config: &OAuthConfig,
        code: impl Into<String>,
        state: impl Into<String>,
        verifier: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            grant_type: "authorization_code",
            code: code.into(),
            redirect_uri: redirect_uri.into(),
            client_id: config.client_id.clone(),
            code_verifier: verifier.into(),
            state: state.into(),
        }
    }

    #[must_use]
    pub fn form_params(&self) -> BTreeMap<&str, String> {
        BTreeMap::from([
            ("grant_type", self.grant_type.to_string()),
            ("code", self.code.clone()),
            ("redirect_uri", self.redirect_uri.clone()),
            ("client_id", self.client_id.clone()),
            ("code_verifier", self.code_verifier.clone()),
            ("state", self.state.clone()),
        ])
    }
}

impl OAuthRefreshRequest {
    #[must_use]
    pub fn from_config(
        config: &OAuthConfig,
        refresh_token: impl Into<String>,
        scopes: Option<Vec<String>>,
    ) -> Self {
        Self {
            grant_type: "refresh_token",
            refresh_token: refresh_token.into(),
            client_id: config.client_id.clone(),
            scopes: scopes.unwrap_or_else(|| config.scopes.clone()),
        }
    }

    #[must_use]
    pub fn form_params(&self) -> BTreeMap<&str, String> {
        BTreeMap::from([
            ("grant_type", self.grant_type.to_string()),
            ("refresh_token", self.refresh_token.clone()),
            ("client_id", self.client_id.clone()),
            ("scope", self.scopes.join(" ")),
        ])
    }
}

pub fn generate_pkce_pair() -> io::Result<PkceCodePair> {
    let verifier = generate_random_token(32)?;
    Ok(PkceCodePair {
        challenge: code_challenge_s256(&verifier),
        verifier,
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
    if let Some(token_set) = read_oauth_credentials_at(&credentials_path()?)? {
        return Ok(Some(token_set));
    }
    // Fall back to Claude Code's store, read-only.
    let Some(fallback) = claude_code_credentials_path() else {
        return Ok(None);
    };
    match read_oauth_credentials_at(&fallback) {
        Ok(token_set) => Ok(token_set),
        // Not being logged into Claude Code is the normal case, not a failure.
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        // Anything else — corrupt JSON, permission denied, a directory where a file
        // belongs — is reported with the path, so the operator can fix the real problem.
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!(
                "cannot read the Claude Code credential store at {}: {error}",
                fallback.display()
            ),
        )),
    }
}

fn read_oauth_credentials_at(path: &PathBuf) -> io::Result<Option<OAuthTokenSet>> {
    let root = read_credentials_root(path)?;
    let Some(oauth) = root.get("oauth") else {
        return Ok(None);
    };
    if oauth.is_null() {
        return Ok(None);
    }
    let stored = serde_json::from_value::<StoredOAuthCredentials>(oauth.clone())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok(Some(stored.into()))
}

pub fn save_oauth_credentials(token_set: &OAuthTokenSet) -> io::Result<()> {
    let path = credentials_path()?;
    let mut root = read_credentials_root(&path)?;
    root.insert(
        "oauth".to_string(),
        serde_json::to_value(StoredOAuthCredentials::from(token_set.clone()))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
    );
    write_credentials_root(&path, &root)
}

pub fn clear_oauth_credentials() -> io::Result<()> {
    let path = credentials_path()?;
    let mut root = read_credentials_root(&path)?;
    root.remove("oauth");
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
fn claude_code_credentials_path() -> Option<PathBuf> {
    let home = if let Some(path) = std::env::var_os("CLAUDE_CONFIG_HOME") {
        PathBuf::from(path)
    } else {
        PathBuf::from(std::env::var_os("HOME")?).join(".claude")
    };
    Some(home.join("credentials.json"))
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
        fs::create_dir_all(parent)?;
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

/// A temp path unique to this process, so two chela instances sharing a `$CHELA_HOME`
/// cannot collide on `create_new` and clobber each other's write.
fn temp_credentials_path(path: &PathBuf) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "credential path has no file name"))?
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
    match fs::OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(file) => Ok(file),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            fs::remove_file(path)?;
            fs::OpenOptions::new().write(true).create_new(true).open(path)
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

    use super::{
        clear_oauth_credentials, code_challenge_s256, credentials_path, generate_pkce_pair,
        generate_state, load_oauth_credentials, loopback_redirect_uri, parse_oauth_callback_query,
        parse_oauth_callback_request_target, save_oauth_credentials, OAuthAuthorizationRequest,
        OAuthCallbackParams, OAuthConfig, OAuthRefreshRequest, OAuthTokenExchangeRequest,
        OAuthTokenSet, PkceChallengeMethod, PkceCodePair, StoredOAuthCredentials,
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
        assert!(!pair.verifier.is_empty());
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

        let refresh = OAuthRefreshRequest::from_config(&config, "refresh-token", None);
        assert_eq!(
            refresh.form_params().get("scope").map(String::as_str),
            Some("org:read user:write")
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
            access_token: "access-token".to_string(),
            refresh_token: Some("refresh-token".to_string()),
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
        std::fs::write(
            claude_home.join("credentials.json"),
            "{\"oauth\":{\"accessToken\":\"borrowed\",\"scopes\":[]}}\n",
        )
        .expect("seed claude credentials");
        assert_eq!(
            load_oauth_credentials()
                .expect("load")
                .expect("fallback credential")
                .access_token,
            "borrowed"
        );

        // Saving writes to chela's own store and never touches Claude Code's.
        let mine = OAuthTokenSet {
            access_token: "mine".to_string(),
            refresh_token: None,
            expires_at: None,
            scopes: Vec::new(),
        };
        save_oauth_credentials(&mine).expect("save");
        assert_eq!(
            load_oauth_credentials().expect("load").expect("own credential"),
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
            access_token: "secret".to_string(),
            refresh_token: None,
            expires_at: None,
            scopes: Vec::new(),
        })
        .expect("save");

        let path = credentials_path().expect("credentials path");
        let mode = std::fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "credential file must be 0600");

        // F4: the temp file must be CREATED private, not created world-readable and
        // chmod'd afterwards. Assert on create_private directly, since the real temp
        // file is renamed away too fast to stat from this thread.
        let probe = path.with_file_name("perm-probe.tmp");
        let _ = std::fs::remove_file(&probe);
        drop(super::create_private(&probe).expect("create_private"));
        let probe_mode = std::fs::metadata(&probe).expect("probe metadata").permissions().mode();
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
        std::fs::write(claude_home.join("credentials.json"), "{ not json at all")
            .expect("seed corrupt store");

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
        std::fs::write(&foreign, "{\"oauth\":{\"accessToken\":\"x\",\"scopes\":[]}}")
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
            access_token: SECRET.to_string(),
            refresh_token: Some(SECRET.to_string()),
            expires_at: Some(42),
            scopes: vec!["user:inference".to_string()],
        };
        let pkce = PkceCodePair {
            verifier: SECRET.to_string(),
            challenge: SECRET.to_string(),
            challenge_method: PkceChallengeMethod::S256,
        };
        let config = sample_config();
        let exchange = OAuthTokenExchangeRequest::from_config(
            &config,
            SECRET,
            SECRET,
            SECRET,
            "http://localhost:4545/callback",
        );
        let refresh = OAuthRefreshRequest::from_config(&config, SECRET, None);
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
}
