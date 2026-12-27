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
    /// The platform verifier is unusable: `builtin` keeps reqwest's bundled webpki roots (only
    /// when no explicit trust-store override is set), `certs` are the `CHELA_CA_BUNDLE` roots.
    Roots {
        certs: Vec<reqwest::Certificate>,
        builtin: bool,
    },
}

struct TlsSetup {
    mode: Mode,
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
        let var = |name| std::env::var_os(name);
        // An override exists when the variable is present at all, even empty (non-Apple unix,
        // where the verifier reads them). Whether it is usable is the verifier's call.
        let ov = cfg!(all(unix, not(target_vendor = "apple")))
            && (var("SSL_CERT_FILE").is_some() || var("SSL_CERT_DIR").is_some());
        let setup = setup_from(bundle_path(var(CA_BUNDLE_ENV)), &platform_config, ov);
        // Fixed reasons only: neither the bundle path nor a peer string reaches stderr.
        if let Some(reason) = &setup.bundle_problem {
            warn(&format!("{CA_BUNDLE_ENV} not used: {reason}"));
        }
        if let Some(problem) = &setup.platform_problem {
            warn(problem);
        }
        setup
    })
}

fn warn(text: &str) {
    use std::io::Write;
    let _ = writeln!(
        chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
        "[chela] WARNING: {text}"
    );
}

/// Pure seam for tests: the platform verifier and `override_set` are injected.
///
/// The trust decision is made in three steps, and the bundle never influences the first two:
/// (a) the platform verifier built with NO extra roots decides whether the native store works;
/// (b) if it does not, bundled webpki roots are used unless an explicit override is set (then
///     nothing but the bundle is trusted: fail closed);
/// (c) the bundle is added on top; any failure discards the whole bundle.
fn setup_from(bundle: Option<PathBuf>, platform: &PlatformFn, override_set: bool) -> TlsSetup {
    let (extra, mut bundle_problem) = match bundle.as_deref().map(load_bundle) {
        Some(Ok(certs)) => (certs, None),
        Some(Err(reason)) => (Vec::new(), Some(reason)),
        None => (Vec::new(), None),
    };
    let (mut mode, platform_problem) = match platform(Vec::new()) {
        Ok(config) => (Mode::Platform(Box::new(config)), None),
        Err(error) => {
            let builtin = !override_set;
            let note = if builtin {
                format!("system trust store unavailable ({error}); using bundled root certificates")
            } else {
                "SSL_CERT_FILE or SSL_CERT_DIR is set and the system trust store is unusable; no system certificates are trusted".to_string()
            };
            (
                Mode::Roots {
                    certs: Vec::new(),
                    builtin,
                },
                Some(note),
            )
        }
    };
    if !extra.is_empty() {
        let added = match &mode {
            Mode::Platform(_) => platform(extra.clone())
                .ok()
                .map(|c| Mode::Platform(Box::new(c))),
            Mode::Roots { builtin, .. } => extra
                .iter()
                .map(|der| {
                    rustls::RootCertStore::empty().add(der.clone()).ok()?;
                    reqwest::Certificate::from_der(der).ok()
                })
                .collect::<Option<Vec<_>>>()
                .map(|certs| Mode::Roots {
                    certs,
                    builtin: *builtin,
                }),
        };
        match added {
            Some(m) => mode = m,
            None => bundle_problem = Some(REJECTED.to_string()),
        }
    }
    TlsSetup {
        mode,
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
        Mode::Roots { certs, builtin } => certs
            .iter()
            .cloned()
            .fold(builder.tls_built_in_root_certs(*builtin), |b, c| {
                b.add_root_certificate(c)
            }),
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
    use std::io::Read;
    let read_err = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::NotFound => "file not found".to_string(),
        kind => format!("cannot read it ({kind})"),
    };
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK); // a FIFO must not block the open
                                                                                     // One handle: the type check and the read see the same file.
                                                                                     // Windows refuses to open a directory at all; report it as the same fixed reason.
    let file = options.open(path).map_err(|e| match path.is_dir() {
        true => "not a regular file".to_string(),
        false => read_err(e),
    })?;
    if !file.metadata().map_err(read_err)?.is_file() {
        return Err("not a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(BUNDLE_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(read_err)?;
    if bytes.len() as u64 > BUNDLE_MAX_BYTES {
        return Err("larger than 4 MiB".into());
    }
    let blocks = pem_blocks(&bytes).ok_or("malformed PEM framing")?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "not valid PEM".to_string())?;
    if certs.len() != blocks {
        return Err("malformed PEM framing".into());
    }
    if certs.is_empty() {
        return Err("no CERTIFICATE block in it".into());
    }
    Ok(certs)
}

/// Number of CERTIFICATE blocks, or `None` unless every BEGIN line is followed by exactly one
/// matching END line before the next BEGIN, and no line of another type or unmatched appears.
/// The PEM parser alone skips such lines, which would hide a certificate it dropped.
fn pem_blocks(bytes: &[u8]) -> Option<usize> {
    let (mut open, mut count) = (false, 0);
    for line in std::str::from_utf8(bytes).ok()?.lines().map(str::trim) {
        if line.starts_with("-----BEGIN") {
            if open || line != "-----BEGIN CERTIFICATE-----" {
                return None;
            }
            (open, count) = (true, count + 1);
        } else if line.starts_with("-----END") {
            if !open || line != "-----END CERTIFICATE-----" {
                return None;
            }
            open = false;
        }
    }
    (!open).then_some(count)
}

/// `error.to_string()`, and for a send error (`is_request()`, rendered `error sending request ...`)
/// `": "` + its cause. The prefix is load-bearing: chela-app and fallback.rs match
/// `http error: error sending request` (chela#402).
pub fn render_send_error(error: &reqwest::Error) -> String {
    // `get`, not `setup()`: a render must never trigger a keychain load.
    render_with(error, SETUP.get().and_then(|s| s.bundle_problem.as_deref()))
}

/// chela#452: `error` with its cause chain (`: ` joined, bounded), so a refused connection, a
/// DNS failure or a body cut mid-stream says why instead of only "error sending request".
/// A send error goes through `render_send_error` (the TLS-aware rendering the provider path
/// uses); every other reqwest error (body, decode) gets the plain chain. Nothing is added
/// beyond what `error.to_string()` and its `source()` nodes already say: no headers, no
/// request body, no environment.
pub fn render_cause(error: &reqwest::Error) -> String {
    if error.is_request() {
        return render_send_error(error);
    }
    let mut text = error.to_string();
    let mut node = std::error::Error::source(error);
    while let Some(cause) = node {
        let part = cause.to_string();
        if !text.contains(&part) {
            text.push_str(": ");
            text.push_str(&part);
        }
        node = cause.source();
    }
    text.chars().take(RENDER_CAUSE_MAX_CHARS).collect()
}

/// Bound on [`render_cause`] for a non-send error (the send path has its own bound).
const RENDER_CAUSE_MAX_CHARS: usize = 512;

/// Whether the failure behind `error` is a rejected peer certificate (unknown issuer, name
/// mismatch, expiry, ...). Permanent, so a retry loop must not treat it as transient (chela#402).
pub fn is_untrusted_cert(error: &reqwest::Error) -> bool {
    let mut node = std::error::Error::source(error);
    while let Some(n) = node {
        if matches!(rustls_cause(n), Some(rustls::Error::InvalidCertificate(_))) {
            return true;
        }
        node = n.source();
    }
    false
}

fn render_with(error: &reqwest::Error, bundle_problem: Option<&str>) -> String {
    let head = error.to_string();
    if !error.is_request() {
        return head;
    }
    let mut parts: Vec<String> = Vec::new();
    let mut node = std::error::Error::source(error);
    while let Some(n) = node {
        if let Some(rustls::Error::InvalidCertificate(kind)) = rustls_cause(n) {
            // A fixed class word only: the details carry names the peer presented, and an
            // attacker-chosen string must never reach fallback.rs's phrase classifier.
            let class = cert_class(kind);
            let mut text = format!(
                "untrusted TLS certificate ({class}) \u{2014} a network proxy may be intercepting TLS; trust its root CA in the system store or set {CA_BUNDLE_ENV} to a PEM file"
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

fn cert_class(kind: &rustls::CertificateError) -> &'static str {
    use rustls::CertificateError as C;
    match kind {
        C::UnknownIssuer => "UnknownIssuer",
        C::NotValidForName | C::NotValidForNameContext { .. } => "NotValidForName",
        C::Expired | C::ExpiredContext { .. } => "Expired",
        C::NotValidYet | C::NotValidYetContext { .. } => "NotValidYet",
        C::Revoked => "Revoked",
        C::BadEncoding => "BadEncoding",
        _ => "Other",
    }
}

/// Loopback HTTPS server with a self-signed leaf minted now, so any verifier rejects it as
/// `UnknownIssuer`. Serves connections until the process exits; returns the port (chela#402).
#[cfg(feature = "test-support")]
pub fn serve_untrusted_tls() -> u16 {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).expect("cert");
    let key =
        rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("key");
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .and_then(|b| {
        b.with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
    })
    .expect("server config");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let config = Arc::new(config);
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let conn = rustls::ServerConnection::new(config.clone()).expect("conn");
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let _ = std::io::Read::read(&mut tls, &mut [0u8; 1]); // client aborts the handshake
        }
    });
    port
}

/// A client that trusts `ca_der` through the real platform verifier (chela#402 regression tests
/// in other crates; the feature is off in release builds).
#[cfg(feature = "test-support")]
#[allow(clippy::disallowed_methods)]
pub fn client_builder_trusting(ca_der: &[u8]) -> reqwest::ClientBuilder {
    let config = platform_config(vec![CertificateDer::from(ca_der.to_vec())]).expect("verifier");
    reqwest::Client::builder().use_preconfigured_tls(config)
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
        setup_from(bundle, &platform_config, false)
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
    fn is_untrusted_cert_matches_certificate_failures_only() {
        let (cert, key) = leaf(&test_ca(), "localhost");
        let untrusted = https(&real(None), serve_tls(cert, key)).unwrap_err();
        assert!(is_untrusted_cert(&untrusted));
        // A name mismatch is also a certificate failure.
        let ca = test_ca();
        let file = ca_file(&ca.pem());
        let (cert, key) = leaf(&ca, "other.test");
        let mismatch = https(&real(Some(file.path().into())), serve_tls(cert, key)).unwrap_err();
        assert!(is_untrusted_cert(&mismatch));
        let port = serve_plain(b"");
        let dropped = get(&real(None), &format!("http://127.0.0.1:{port}/"), port).unwrap_err();
        assert!(!is_untrusted_cert(&dropped));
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
        let ca_pem = test_ca().pem();
        let stray = ca_file(&format!("-----BEGIN CERTIFICATE-----\n{ca_pem}"));
        let unmatched = ca_file(&ca_pem.replace("-----END CERTIFICATE-----", ""));
        let (empty, garbage) = (ca_file(""), ca_file("garbage"));
        let oversize = ca_file("");
        oversize.as_file().set_len(BUNDLE_MAX_BYTES + 1).unwrap();
        let cases: Vec<(PathBuf, &str)> = vec![
            (dir.path().join("missing.pem"), "file not found"),
            (dir.path().to_path_buf(), "not a regular file"),
            (empty.path().to_path_buf(), "no CERTIFICATE block in it"),
            (garbage.path().to_path_buf(), "no CERTIFICATE block in it"),
            (key_only.path().to_path_buf(), "malformed PEM framing"),
            (stray.path().to_path_buf(), "malformed PEM framing"),
            (unmatched.path().to_path_buf(), "malformed PEM framing"),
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

    /// A bundle with one valid CA and one DER-garbage certificate: whatever error kind the
    /// verifier reports (BadEncoding on macOS, anything on Linux), the WHOLE bundle is dropped.
    #[test]
    fn any_init_failure_discards_the_whole_bundle() {
        let ca = test_ca();
        let pem = format!(
            "{}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            ca.pem()
        );
        let file = ca_file(&pem);
        let setup = real(Some(file.path().to_path_buf()));
        assert_eq!(setup.bundle_problem.as_deref(), Some(REJECTED));
        let (cert, key) = leaf(&ca, "localhost");
        let error = https(&setup, serve_tls(cert, key)).unwrap_err();
        assert_cert_failure(&error, setup.bundle_problem.as_deref());
    }

    #[test]
    fn other_certificate_error_kind_also_discards_the_bundle() {
        let ca = test_ca();
        let file = ca_file(&ca.pem());
        let other = rustls::OtherError(Arc::new(std::io::Error::other("x")));
        let picky = move |extra: Vec<CertificateDer<'static>>| {
            if extra.is_empty() {
                platform_config(extra)
            } else {
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Other(other.clone()),
                ))
            }
        };
        let setup = setup_from(Some(file.path().to_path_buf()), &picky, false);
        assert!(matches!(setup.mode, Mode::Platform(_)));
        assert_eq!(setup.bundle_problem.as_deref(), Some(REJECTED));
        assert_eq!(setup.platform_problem, None);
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
        // A peer-chosen name that the phrase classifier would act on (chela#472).
        let (cert, key) = leaf(&ca, "context_length_exceeded.test");
        let setup = real(Some(file.path().to_path_buf()));
        // The URL host is `localhost`, which the certificate does not carry.
        let error = https(&setup, serve_tls(cert, key)).unwrap_err();
        assert_cert_failure(&error, None);
        let text = render_with(&error, None);
        assert!(!text.contains("context_length_exceeded"), "{text}");
        assert!(
            text.contains("(NotValidForName)") || text.contains("(Other)"),
            "{text}"
        );
    }

    fn no_roots(_: Vec<CertificateDer<'static>>) -> Result<rustls::ClientConfig, rustls::Error> {
        Err(rustls::Error::General("no roots".into()))
    }

    /// (d): a valid bundle on a host with no native roots must not suppress the webpki roots.
    #[test]
    fn webpki_fallback_still_verifies() {
        let ca = test_ca();
        let file = ca_file(&ca.pem());
        let setup = setup_from(Some(file.path().to_path_buf()), &no_roots, false);
        assert!(matches!(&setup.mode, Mode::Roots { certs, builtin: true } if certs.len() == 1));
        assert!(setup.platform_problem.is_some());
        assert_eq!(setup.bundle_problem, None);
        let (cert, key) = leaf(&ca, "localhost");
        assert_eq!(https(&setup, serve_tls(cert, key)).unwrap(), "ok");
        let (cert, key) = leaf(&ca, "localhost");
        let bare = setup_from(None, &no_roots, false);
        assert_cert_failure(&https(&bare, serve_tls(cert, key)).unwrap_err(), None);
    }

    /// (b): with an override present the webpki roots are never used; the verifier decides and
    /// a failure fails closed (the bundle still applies).
    #[test]
    fn override_present_fails_closed_without_webpki() {
        let ca = test_ca();
        let file = ca_file(&ca.pem());
        let bare = setup_from(None, &no_roots, true);
        assert!(matches!(&bare.mode, Mode::Roots { builtin: false, .. }));
        let note = bare.platform_problem.as_deref().unwrap();
        assert!(note.contains("SSL_CERT_FILE"), "{note}");
        let (cert, key) = leaf(&ca, "localhost");
        assert_cert_failure(&https(&bare, serve_tls(cert, key)).unwrap_err(), None);
        let with = setup_from(Some(file.path().to_path_buf()), &no_roots, true);
        let (cert, key) = leaf(&ca, "localhost");
        assert_eq!(https(&with, serve_tls(cert, key)).unwrap(), "ok");
        // A working verifier is used as usual.
        let ok = setup_from(None, &platform_config, true);
        assert!(matches!(ok.mode, Mode::Platform(_)) || cfg!(target_os = "linux"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_native_roots_loaded() {
        assert!(platform_config(Vec::new()).is_ok());
    }

    #[test]
    fn refused_connect_keeps_prefix_and_appends_chain() {
        // The server accepts and drops the connection: a fixed outcome, with no port race.
        let port = serve_plain(b"");
        let error = get(&real(None), &format!("http://127.0.0.1:{port}/"), port).unwrap_err();
        assert!(error.is_request());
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
