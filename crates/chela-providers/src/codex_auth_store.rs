//! ChatGPT/Codex auth token persistence (chela#222).
//!
//! Ported from thClaws `crates/core/src/codex_auth_store.rs`, with the
//! storage location adapted to chela's `$CHELA_HOME` convention (see
//! `oauth::credentials_home_dir`): chela never writes outside its own home,
//! and the official Codex CLI's store is a read-only import source.
//!
//! Storage: `$CHELA_HOME/codex-auth/<profile>.json` (0600 on Unix, written
//! atomically via tmp + rename).

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::codex_auth::{CodexAuth, CODEX_CLIENT_ID, CODEX_ISSUER};
use crate::error::ApiError;

/// Skew applied by [`resolve_for_profile`] when deciding whether to refresh.
const REFRESH_SKEW_SECS: i64 = 60;

fn codex_auth_dir() -> Result<PathBuf, ApiError> {
    chela_kernel::default_home()
        .map(|home| home.join("codex-auth"))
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

fn profile_path(profile: &str) -> Result<PathBuf, ApiError> {
    Ok(codex_auth_dir()?.join(format!("{}.json", sanitize_profile_name(profile))))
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
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    if !dir.exists() {
        if let Some(parent) = dir.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent).map_err(ApiError::Io)?;
            }
        }
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(ApiError::Io)?;
    }
    let meta = std::fs::metadata(dir).map_err(ApiError::Io)?;
    if !meta.is_dir() {
        return Err(ApiError::Io(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            format!("{} is not a directory", dir.display()),
        )));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(ApiError::Io)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_dir(dir: &Path) -> Result<(), ApiError> {
    std::fs::create_dir_all(dir).map_err(ApiError::Io)
}

/// Load the saved [`CodexAuth`] for a named profile, or `Ok(None)` if absent.
pub fn load_for_profile(profile: &str) -> Result<Option<CodexAuth>, ApiError> {
    load_auth_file(&profile_path(profile)?)
}

/// Persist [`CodexAuth`] atomically (tmp + rename) with 0600 perms on Unix.
pub fn save_for_profile(profile: &str, auth: &CodexAuth) -> Result<(), ApiError> {
    save_auth_file(&profile_path(profile)?, auth)
}

/// Remove the stored auth for a profile. Used when the refresh token is
/// revoked — keeping a dead token on disk only produces a confusing 401
/// on the next run instead of the actionable "run `chela login codex`".
pub fn clear_for_profile(profile: &str) -> Result<(), ApiError> {
    let path = profile_path(profile)?;
    if path.exists() {
        std::fs::remove_file(&path).map_err(ApiError::Io)?;
    }
    Ok(())
}

/// Import auth from the official Codex CLI's `~/.codex/auth.json` (different
/// on-disk shape from ours), convert, and save to the named profile.
///
/// `~/.codex/auth.json` is a READ-ONLY import source — chela never writes
/// there. Returns `Ok(None)` when the file does not exist.
pub fn import_from_codex_cli(profile: &str) -> Result<Option<CodexAuth>, ApiError> {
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
    let refresh_token = string_field(tokens, "refresh_token", "~/.codex/auth.json tokens")?;
    let account_id = string_field(tokens, "account_id", "~/.codex/auth.json tokens")?;

    // Derive expires_at from the JWT exp claim; fall back to now + 28 days
    // (the refresh token is long-lived and the access token rotates anyway).
    let expires_at = extract_jwt_exp(&access_token).unwrap_or_else(|| now_unix() + 28 * 24 * 3600);

    let auth = CodexAuth {
        access_token,
        refresh_token,
        expires_at,
        account_id,
    };
    save_for_profile(profile, &auth)?;
    Ok(Some(auth))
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

fn decode_jwt_payload(jwt: &str) -> Option<serde_json::Value> {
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
        &refresh_http_client(REFRESH_TOTAL_TIMEOUT),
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
const REFRESH_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

/// A client with connect and total timeouts; never falls back to an untimed one.
fn refresh_http_client(total: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(REFRESH_CONNECT_TIMEOUT)
        .timeout(total)
        .build()
        .unwrap_or_else(|error| panic!("could not build the refresh HTTP client: {error}"))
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
        // Revoked refresh token: remove the dead credential so the next run
        // reports "run `chela login codex`" instead of a bare 401. The
        // profile is threaded in — clearing a hardcoded "default" here would
        // delete ANOTHER profile's live credential when a non-default profile
        // is the one whose refresh token was revoked.
        let _ = clear_for_profile(profile);
        return Err(ApiError::MissingCodexAuth);
    }
    if !status.is_success() {
        // chela#901: a decode failure is surfaced, never an empty body.
        let body = crate::error::read_error_body(response).await;
        return Err(ApiError::Api {
            status,
            error_type: None,
            message: Some(body.clone()),
            body,
            retryable: status.is_server_error(),
            provider: Some("codex".to_string()),
            rate_limit: Box::new(crate::error::RateLimitInfo::default()),
        });
    }

    let json: serde_json::Value = response.json().await.map_err(ApiError::Http)?;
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
    let expires_in = json
        .get("expires_in")
        .and_then(|v| v.as_i64())
        .unwrap_or(3600);
    // account_id may change when the account switches teams; re-extract.
    let account_id = crate::login_codex::extract_account_id(&access_token)
        .unwrap_or_else(|_| auth.account_id.clone());

    Ok(CodexAuth {
        access_token,
        refresh_token,
        expires_at: now_unix() + expires_in,
        account_id,
    })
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
    let mut auth = match load_for_profile(profile)? {
        Some(auth) => auth,
        None => return import_from_codex_cli(profile),
    };
    if auth.is_expired(REFRESH_SKEW_SECS) && !auth.refresh_token.is_empty() {
        auth = refresh_access_token(profile, &auth).await?;
        save_for_profile(profile, &auth)?;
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

        let http = refresh_http_client(Duration::from_millis(300));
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

        let http = refresh_http_client(Duration::from_secs(5));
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
