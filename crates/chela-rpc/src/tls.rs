//! chela#402: the one way chela builds a reqwest client. Server certificates are verified by
//! the OS (rustls-platform-verifier) plus any roots in `CHELA_CA_BUNDLE`; the bundled
//! webpki-roots are used only when the platform verifier cannot start.
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use rustls::pki_types::{pem::PemObject, CertificateDer};

pub const CA_BUNDLE_ENV: &str = "CHELA_CA_BUNDLE";
const BUNDLE_MAX_BYTES: u64 = 4 * 1024 * 1024;
const RENDER_MAX_CHARS: usize = 600;

enum Mode {
    Platform(Box<rustls::ClientConfig>),
    Bundled(Vec<reqwest::Certificate>),
}

struct TlsSetup {
    mode: Mode,
    bundle: Option<PathBuf>,
    bundle_problem: Option<String>,
    platform_problem: Option<String>,
}

type PlatformFn =
    dyn Fn(Vec<CertificateDer<'static>>) -> Result<rustls::ClientConfig, rustls::Error>;

/// A reqwest builder that trusts the OS store, plus `CHELA_CA_BUNDLE`. Every chela client starts
/// here: a bare `reqwest::Client::builder()` is denied by clippy.toml.
#[allow(clippy::disallowed_methods)]
pub fn client_builder() -> reqwest::ClientBuilder {
    apply(reqwest::Client::builder(), setup())
}

static SETUP: OnceLock<TlsSetup> = OnceLock::new();

fn setup() -> &'static TlsSetup {
    SETUP.get_or_init(|| {
        let setup = setup_from(
            bundle_path(std::env::var_os(CA_BUNDLE_ENV)),
            &platform_config,
        );
        let path = setup.bundle.as_deref().map(|p| p.display().to_string());
        if let (Some(reason), Some(path)) = (&setup.bundle_problem, path) {
            warn(&format!("{CA_BUNDLE_ENV} not used: {reason} ({path})"));
        }
        if let Some(problem) = &setup.platform_problem {
            warn(&format!(
                "system trust store unavailable ({problem}); using bundled root certificates"
            ));
        }
        setup
    })
}

fn warn(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "[chela] WARNING: {text}");
}

/// Pure seam for tests: the platform verifier is injected.
fn setup_from(bundle: Option<PathBuf>, platform: &PlatformFn) -> TlsSetup {
    let (extra, mut bundle_problem) = match bundle.as_deref().map(load_bundle) {
        Some(Ok(certs)) => (certs, None),
        Some(Err(reason)) => (Vec::new(), Some(reason)),
        None => (Vec::new(), None),
    };
    let (mode, platform_problem) = match platform(extra.clone()) {
        Ok(config) => (Mode::Platform(Box::new(config)), None),
        Err(rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))
            if !extra.is_empty() =>
        {
            // macOS rejects a DER the PEM parser accepted: drop the bundle, keep the OS store.
            bundle_problem = Some(REJECTED.to_string());
            match platform(Vec::new()) {
                Ok(config) => (Mode::Platform(Box::new(config)), None),
                Err(error) => (Mode::Bundled(Vec::new()), Some(error.to_string())),
            }
        }
        Err(error) => {
            // `build()` fails on an unparseable root, so keep only anchors rustls accepts.
            let certs = extra
                .iter()
                .filter(|der| rustls::RootCertStore::empty().add((*der).clone()).is_ok())
                .filter_map(|der| reqwest::Certificate::from_der(der).ok())
                .collect();
            (Mode::Bundled(certs), Some(error.to_string()))
        }
    };
    TlsSetup {
        mode,
        bundle,
        bundle_problem,
        platform_problem,
    }
}

const REJECTED: &str = "a certificate in it was rejected by the system verifier";

fn platform_config(
    extra: Vec<CertificateDer<'static>>,
) -> Result<rustls::ClientConfig, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        rustls_platform_verifier::Verifier::new_with_extra_roots(extra, provider.clone())?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous() // rustls hosts the custom-verifier hook here; the platform verifier is not a bypass
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    // reqwest sets no ALPN on a preconfigured config; keep HTTP/1.1 as before.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

fn apply(builder: reqwest::ClientBuilder, setup: &TlsSetup) -> reqwest::ClientBuilder {
    match &setup.mode {
        Mode::Platform(config) => {
            builder.use_preconfigured_tls(rustls::ClientConfig::clone(config))
        }
        Mode::Bundled(certs) => certs
            .iter()
            .cloned()
            .fold(builder, |b, c| b.add_root_certificate(c)),
    }
}

fn bundle_path(raw: Option<OsString>) -> Option<PathBuf> {
    let raw = raw?;
    let text = raw.to_string_lossy();
    if text.trim().is_empty() {
        return None;
    }
    Some(PathBuf::from(raw))
}

fn load_bundle(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let read_err = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::NotFound => "file not found".to_string(),
        kind => format!("cannot read it ({kind})"),
    };
    let meta = std::fs::metadata(path).map_err(read_err)?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    if meta.len() > BUNDLE_MAX_BYTES {
        return Err("larger than 4 MiB".into());
    }
    let bytes = std::fs::read(path).map_err(read_err)?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "not valid PEM".to_string())?;
    if certs.is_empty() {
        return Err("no CERTIFICATE block in it".into());
    }
    Ok(certs)
}

/// `error.to_string()`, and for a send error (`is_request()`, rendered `error sending request ...`)
/// `": "` + its cause. The prefix is load-bearing: chela-app and fallback.rs match
/// `http error: error sending request` (chela#402).
pub fn render_send_error(error: &reqwest::Error) -> String {
    // `get`, not `setup()`: a render must never trigger a keychain load.
    render_with(error, SETUP.get().and_then(|s| s.bundle_problem.as_deref()))
}

fn render_with(error: &reqwest::Error, bundle_problem: Option<&str>) -> String {
    let head = error.to_string();
    if !error.is_request() {
        return head;
    }
    let mut parts: Vec<String> = Vec::new();
    let mut node = std::error::Error::source(error);
    while let Some(n) = node {
        if let Some(rustls::Error::InvalidCertificate(detail)) = rustls_cause(n) {
            let detail = rustls::Error::InvalidCertificate(detail.clone());
            let mut text = format!(
                "untrusted TLS certificate ({detail}) \u{2014} a network proxy may be intercepting TLS; trust its root CA in the system store or set {CA_BUNDLE_ENV} to a PEM file"
            );
            if let Some(reason) = bundle_problem {
                text.push_str(&format!("; {CA_BUNDLE_ENV} not used: {reason}"));
            }
            return format!("{head}: {}", bound(&text));
        }
        let text = n.to_string();
        if parts.last().is_none_or(|prev| !prev.contains(&text)) {
            parts.push(text);
        }
        node = n.source();
    }
    if parts.is_empty() {
        return head;
    }
    format!("{head}: {}", bound(&parts.join(": ")))
}

/// The rustls error behind `node`: `node` itself, or inside the (possibly nested) `io::Error`
/// that hyper-rustls and tokio-rustls wrap it in. `io::Error::source()` skips that inner error,
/// so it is reached through `get_ref()`.
fn rustls_cause<'a>(node: &'a (dyn std::error::Error + 'static)) -> Option<&'a rustls::Error> {
    let mut current = node;
    loop {
        if let Some(error) = current.downcast_ref::<rustls::Error>() {
            return Some(error);
        }
        current = current.downcast_ref::<std::io::Error>()?.get_ref()?;
    }
}

fn bound(text: &str) -> String {
    match text.char_indices().nth(RENDER_MAX_CHARS) {
        Some((end, _)) => format!("{}\u{2026}", &text[..end]),
        None => text.to_string(),
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use rcgen::{
        date_time_ymd, BasicConstraints, CertificateParams, CertifiedIssuer,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
    };
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    type Ca = CertifiedIssuer<'static, KeyPair>;
    const DAY: Duration = Duration::from_secs(86_400);

    fn window(params: &mut CertificateParams) {
        let now = date_time_ymd(1970, 1, 1) + SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        params.not_before = now - DAY;
        params.not_after = now + 30 * DAY;
    }

    fn test_ca() -> Ca {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        window(&mut params);
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
    }

    // Apple policy: SAN + serverAuth EKU + short validity, or macOS runs fail for the wrong reason.
    fn leaf(ca: &Ca, dns: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut params = CertificateParams::new(vec![dns.to_string()]).unwrap();
        params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        window(&mut params);
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, ca).unwrap();
        let der = PrivatePkcs8KeyDer::from(key.serialize_der());
        (cert.der().clone(), PrivateKeyDer::from(der))
    }

    fn ca_file(pem: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(pem.as_bytes()).unwrap();
        file
    }

    fn serve_tls(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> u16 {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((tcp, _)) = listener.accept() else {
                return;
            };
            let conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if tls.read(&mut byte).unwrap_or(0) == 0 {
                    return; // the untrusted case aborts the handshake
                }
                head.push(byte[0]);
            }
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
            let _ = tls.flush();
        });
        port
    }

    /// Plain-TCP server answering with `reply`, for the non-TLS error shapes.
    fn serve_plain(reply: &'static [u8]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut tcp, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = tcp.read(&mut buf);
                let _ = tcp.write_all(reply);
            }
        });
        port
    }

    fn closed_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn run<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn get(setup: &TlsSetup, url: &str, port: u16) -> Result<String, reqwest::Error> {
        let client = apply(
            reqwest::Client::builder()
                .no_proxy()
                .resolve("localhost", ([127, 0, 0, 1], port).into()),
            setup,
        )
        .build()
        .expect("client builds");
        run(async { client.get(url).send().await?.text().await })
    }

    fn https(setup: &TlsSetup, port: u16) -> Result<String, reqwest::Error> {
        get(setup, &format!("https://localhost:{port}/"), port)
    }

    fn real(bundle: Option<PathBuf>) -> TlsSetup {
        setup_from(bundle, &platform_config)
    }

    fn assert_cert_failure(error: &reqwest::Error, bundle_problem: Option<&str>) {
        let text = render_with(error, bundle_problem);
        assert!(text.starts_with(&error.to_string()), "{text}");
        assert!(text.starts_with("error sending request"), "{text}");
        assert!(text.contains("untrusted TLS certificate"), "{text}");
        assert!(text.contains(CA_BUNDLE_ENV), "{text}");
    }

    #[test]
    fn untrusted_issuer_is_rejected_and_classified() {
        let (cert, key) = leaf(&test_ca(), "localhost");
        let error = https(&real(None), serve_tls(cert, key)).unwrap_err();
        assert_cert_failure(&error, None);
    }

    #[test]
    fn bundle_root_is_trusted() {
        let ca = test_ca();
        let other = test_ca();
        // CRLF line endings, plus an unrelated second certificate.
        let pem = format!("{}{}", ca.pem(), other.pem()).replace('\n', "\r\n");
        let file = ca_file(&pem);
        let (cert, key) = leaf(&ca, "localhost");
        let setup = real(Some(file.path().to_path_buf()));
        assert_eq!(setup.bundle_problem, None);
        assert_eq!(https(&setup, serve_tls(cert, key)).unwrap(), "ok");
    }

    #[test]
    fn bad_bundle_never_widens_trust() {
        let dir = tempfile::tempdir().unwrap();
        let key_only = ca_file(&KeyPair::generate().unwrap().serialize_pem());
        let bad_base64 =
            ca_file("-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n");
        let (empty, garbage) = (ca_file(""), ca_file("garbage"));
        let oversize = ca_file("");
        oversize.as_file().set_len(BUNDLE_MAX_BYTES + 1).unwrap();
        let cases: Vec<(PathBuf, &str)> = vec![
            (dir.path().join("missing.pem"), "file not found"),
            (dir.path().to_path_buf(), "not a regular file"),
            (empty.path().to_path_buf(), "no CERTIFICATE block in it"),
            (garbage.path().to_path_buf(), "no CERTIFICATE block in it"),
            (key_only.path().to_path_buf(), "no CERTIFICATE block in it"),
            (bad_base64.path().to_path_buf(), "not valid PEM"),
            (oversize.path().to_path_buf(), "larger than 4 MiB"),
        ];
        for (path, reason) in cases {
            let setup = real(Some(path.clone()));
            assert_eq!(setup.bundle_problem.as_deref(), Some(reason), "{path:?}");
            let (cert, key) = leaf(&test_ca(), "localhost");
            let error = https(&setup, serve_tls(cert, key)).unwrap_err();
            assert_cert_failure(&error, setup.bundle_problem.as_deref());
            assert!(render_with(&error, setup.bundle_problem.as_deref())
                .contains("CHELA_CA_BUNDLE not used"));
        }
    }

    #[test]
    fn undecodable_certificate_in_bundle_is_dropped() {
        // PEM-valid, DER-garbage: the platform verifier or the fallback rejects it; never a panic.
        let file = ca_file("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        let setup = real(Some(file.path().to_path_buf()));
        let (cert, key) = leaf(&test_ca(), "localhost");
        assert!(https(&setup, serve_tls(cert, key)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_bundle_path_does_not_panic() {
        use std::os::unix::ffi::OsStringExt;
        let path = bundle_path(Some(OsString::from_vec(vec![b'/', 0xff, 0xfe]))).unwrap();
        assert_eq!(
            real(Some(path)).bundle_problem.as_deref(),
            Some("file not found")
        );
    }

    #[test]
    fn empty_bundle_env_is_unset() {
        assert_eq!(bundle_path(None), None);
        assert_eq!(bundle_path(Some("".into())), None);
        assert_eq!(bundle_path(Some("  ".into())), None);
        assert_eq!(bundle_path(Some("/x".into())), Some(PathBuf::from("/x")));
    }

    #[test]
    fn hostname_mismatch_rejected_even_with_bundle() {
        let ca = test_ca();
        let file = ca_file(&ca.pem());
        let (cert, key) = leaf(&ca, "other.test");
        let setup = real(Some(file.path().to_path_buf()));
        // The URL host is `localhost`, which the certificate does not carry.
        let error = https(&setup, serve_tls(cert, key)).unwrap_err();
        assert_cert_failure(&error, None);
    }

    #[test]
    fn webpki_fallback_still_verifies() {
        let ca = test_ca();
        let file = ca_file(&ca.pem());
        let no_roots =
            |_: Vec<CertificateDer<'static>>| Err(rustls::Error::General("no roots".into()));
        let setup = setup_from(Some(file.path().to_path_buf()), &no_roots);
        assert!(matches!(setup.mode, Mode::Bundled(_)));
        assert!(setup.platform_problem.is_some());
        let (cert, key) = leaf(&ca, "localhost");
        assert_eq!(https(&setup, serve_tls(cert, key)).unwrap(), "ok");
        let (cert, key) = leaf(&ca, "localhost");
        let bare = setup_from(None, &no_roots);
        assert_cert_failure(&https(&bare, serve_tls(cert, key)).unwrap_err(), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_native_roots_loaded() {
        assert!(platform_config(Vec::new()).is_ok());
    }

    #[test]
    fn refused_connect_keeps_prefix_and_appends_chain() {
        let port = closed_port();
        let error = get(&real(None), &format!("http://127.0.0.1:{port}/"), port).unwrap_err();
        let text = render_send_error(&error);
        assert!(text.starts_with(&error.to_string()), "{text}");
        assert!(text.len() > error.to_string().len(), "{text}");
        assert!(text[error.to_string().len()..].starts_with(": "), "{text}");
    }

    #[test]
    fn non_request_errors_render_unchanged() {
        let port =
            serve_plain(b"HTTP/1.1 200 OK\r\ncontent-length: 64\r\nconnection: close\r\n\r\nshort");
        let error = get(&real(None), &format!("http://127.0.0.1:{port}/"), port).unwrap_err();
        assert!(!error.is_request());
        assert_eq!(render_send_error(&error), error.to_string());
    }

    #[test]
    fn render_is_bounded() {
        let long = "x".repeat(RENDER_MAX_CHARS * 2);
        let cut = bound(&long);
        assert_eq!(cut.chars().count(), RENDER_MAX_CHARS + 1);
        assert!(cut.ends_with('\u{2026}'));
        assert_eq!(bound("short"), "short");
        let wide = "\u{e9}".repeat(RENDER_MAX_CHARS + 5);
        assert!(bound(&wide).starts_with('\u{e9}'));
    }
}
